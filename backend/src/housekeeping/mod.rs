// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Part C (session 19): weekly housekeeping — old logs, closed threats past their retention,
//! leftover update downloads, `PRAGMA optimize` and a guarded `VACUUM` — with Admin settings and a
//! report. Contract: `omnia-agent-notes/session19-spec.md`.
//!
//! - Schedule: Sundays 03:30 local time; a run missed while the server was off is caught up about
//!   10 minutes after the next start. Off under the test environment and with `OMNIA_HOUSEKEEPING=off`
//!   (the "run now" route still works).
//! - Settings (`update_settings`): `hk_enabled` (default 1), `hk_threat_days` (default 365, min 90),
//!   `hk_log_days` (default 90, min 30); the last run in `hk_last_run_at` / `hk_last_report`, one
//!   `housekeeping` row of `update_history` per run.
//! - Routes (Admin only, `/api/updates/` in `access_control`): `GET` / `PUT /api/updates/housekeeping`,
//!   `POST /api/updates/housekeeping/run` (202, 409 `busy`). Refusals `{"detail","msg"}`.

mod work;

pub use work::{clean_files, delete_closed_threats, prune_logs, vacuum_decision, Vacuum, CLOSED_STATUSES};

use crate::context::AppContext;
use crate::server_msg::Msg;
use crate::updates::db;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, Datelike, Local, NaiveTime, TimeZone, Utc};
use serde_json::{json, Map, Value};
use sqlx::SqlitePool;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;
use std::time::Duration;

pub const ENV: &str = "OMNIA_HOUSEKEEPING";
pub const DEFAULT_THREAT_DAYS: i64 = 365;
pub const MIN_THREAT_DAYS: i64 = 90;
pub const DEFAULT_LOG_DAYS: i64 = 90;
pub const MIN_LOG_DAYS: i64 = 30;
pub const MAX_DAYS: i64 = 3650;
const KEY_ENABLED: &str = "hk_enabled";
const KEY_THREAT_DAYS: &str = "hk_threat_days";
const KEY_LOG_DAYS: &str = "hk_log_days";
const KEY_LAST_RUN: &str = "hk_last_run_at";
const KEY_LAST_REPORT: &str = "hk_last_report";
/// How often the job looks whether a run is due (also the delay of a catch-up after a start).
const TICK: Duration = Duration::from_secs(600);
const RUN_HOUR: u32 = 3;
const RUN_MINUTE: u32 = 30;

static RUNNING: AtomicBool = AtomicBool::new(false);
static STARTED: OnceLock<DateTime<Utc>> = OnceLock::new();

/// Held while a run goes on: one at a time in the whole process.
pub struct RunGuard(());

impl Drop for RunGuard {
    fn drop(&mut self) {
        RUNNING.store(false, Ordering::SeqCst);
    }
}

pub fn try_begin() -> Option<RunGuard> {
    (!RUNNING.swap(true, Ordering::SeqCst)).then_some(RunGuard(()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settings {
    pub enabled: bool,
    pub threat_days: i64,
    pub log_days: i64,
}

async fn setting(pool: &SqlitePool, key: &str) -> Option<String> {
    db::get_setting(pool, key).await.ok().flatten()
}

fn days(raw: Option<String>, default: i64, min: i64) -> i64 {
    raw.and_then(|v| v.trim().parse::<i64>().ok()).unwrap_or(default).clamp(min, MAX_DAYS)
}

impl Settings {
    /// Stored values, defaults when missing, clamped to the allowed range (never creates the schema).
    pub async fn load(pool: &SqlitePool) -> Self {
        Self {
            enabled: setting(pool, KEY_ENABLED).await.is_none_or(|v| v.trim() != "0"),
            threat_days: days(setting(pool, KEY_THREAT_DAYS).await, DEFAULT_THREAT_DAYS, MIN_THREAT_DAYS),
            log_days: days(setting(pool, KEY_LOG_DAYS).await, DEFAULT_LOG_DAYS, MIN_LOG_DAYS),
        }
    }
}

/// One `update_history` row (finished now).
pub(crate) struct HistoryRow<'a> {
    pub kind: &'a str,
    pub from_version: &'a str,
    pub to_version: &'a str,
    pub started_at: &'a str,
    pub result: &'a str,
    pub code: &'a str,
    pub detail: &'a Value,
}

/// Writes one history row (`update_history`, schema created on first use).
pub(crate) async fn insert_history(pool: &SqlitePool, row: HistoryRow<'_>) -> Result<(), sqlx::Error> {
    db::ensure_schema(pool).await?;
    sqlx::query(
        "INSERT INTO update_history (kind, from_version, to_version, started_at, finished_at, result, code, detail_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(row.kind)
    .bind(row.from_version)
    .bind(row.to_version)
    .bind(row.started_at)
    .bind(Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
    .bind(row.result)
    .bind(row.code)
    .bind(row.detail.to_string())
    .execute(pool)
    .await
    .map(|_| ())
}

fn at_run_time<Tz: TimeZone>(tz: &Tz, day: chrono::NaiveDate) -> DateTime<Tz> {
    let naive = day.and_time(NaiveTime::from_hms_opt(RUN_HOUR, RUN_MINUTE, 0).unwrap_or_default());
    tz.from_local_datetime(&naive).earliest().unwrap_or_else(|| tz.from_utc_datetime(&naive))
}

/// The latest scheduled run (Sunday 03:30 in `now`'s time zone) at or before `now`.
pub fn last_slot<Tz: TimeZone>(now: &DateTime<Tz>) -> DateTime<Tz> {
    let tz = now.timezone();
    let sunday = now.date_naive() - chrono::Duration::days(i64::from(now.weekday().num_days_from_sunday()));
    let slot = at_run_time(&tz, sunday);
    if slot <= *now {
        slot
    } else {
        at_run_time(&tz, sunday - chrono::Duration::days(7))
    }
}

/// Due when the last run (or, never run, the server start) is before the latest slot: the weekly
/// run, or the catch-up of one missed while the server was off.
pub fn is_due<Tz: TimeZone>(last_run: Option<DateTime<Utc>>, since: DateTime<Utc>, now: &DateTime<Tz>) -> bool {
    last_run.unwrap_or(since) < last_slot(now).with_timezone(&Utc)
}

/// When the next run happens: now when due, else the next Sunday 03:30.
pub fn next_run<Tz: TimeZone>(last_run: Option<DateTime<Utc>>, since: DateTime<Utc>, now: &DateTime<Tz>) -> DateTime<Tz> {
    if is_due(last_run, since, now) {
        return now.clone();
    }
    let last = last_slot(now);
    at_run_time(&now.timezone(), last.date_naive() + chrono::Duration::days(7))
}

fn env_on() -> bool {
    crate::util_parse::switch_is_on(std::env::var(ENV).ok().as_deref())
}

fn started() -> DateTime<Utc> {
    *STARTED.get_or_init(Utc::now)
}

async fn last_run(pool: &SqlitePool) -> Option<DateTime<Utc>> {
    let raw = setting(pool, KEY_LAST_RUN).await?;
    DateTime::parse_from_rfc3339(&raw).ok().map(|d| d.with_timezone(&Utc))
}

/// Starts the weekly job (server start).
pub fn spawn(ctx: AppContext) {
    started();
    if crate::threats::is_test_env() || !env_on() {
        return;
    }
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(TICK).await;
            if !Settings::load(&ctx.pool).await.enabled || !is_due(last_run(&ctx.pool).await, started(), &Local::now()) {
                continue;
            }
            if let Some(guard) = try_begin() {
                work::run_locked(&ctx).await;
                drop(guard);
            }
        }
    });
}

/// Runs now and returns the report (tests and tools; the route runs it in the background).
/// `None` while another run goes on.
pub async fn run_now(ctx: &AppContext) -> Option<Value> {
    let guard = try_begin()?;
    let report = work::run_locked(ctx).await;
    drop(guard);
    Some(report)
}

/// `{"enabled","threat_days","log_days","last_run_at","next_run_at","last_report"}` (the GET
/// answer; also A's status `housekeeping`). `next_run_at` is null while switched off.
pub async fn summary(ctx: &AppContext) -> Value {
    let settings = Settings::load(&ctx.pool).await;
    let last = last_run(&ctx.pool).await;
    let report = setting(&ctx.pool, KEY_LAST_REPORT).await.and_then(|r| serde_json::from_str::<Value>(&r).ok()).filter(Value::is_object);
    let next = (settings.enabled && env_on()).then(|| next_run(last, started(), &Local::now()).to_rfc3339_opts(chrono::SecondsFormat::Secs, false));
    json!({
        "enabled": settings.enabled,
        "threat_days": settings.threat_days,
        "log_days": settings.log_days,
        "last_run_at": last.map(|d| d.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)),
        "next_run_at": next,
        "last_report": report,
    })
}

/// `/api/updates/housekeeping...` routes (literal paths).
pub fn routes() -> Router<AppContext> {
    Router::new()
        .route("/api/updates/housekeeping", get(get_settings).put(put_settings))
        .route("/api/updates/housekeeping/run", post(run_route))
}

fn refuse(status: StatusCode, code: &str) -> Response {
    let msg = match code {
        "busy" => Msg::new("updates.error.busy"),
        "storage_error" => Msg::new("updates.error.storage_error"),
        _ => Msg::new("updates.error.invalid_input"),
    };
    (status, Json(json!({ "detail": code, "msg": msg }))).into_response()
}

async fn audit(ctx: &AppContext, peer: SocketAddr, headers: &HeaderMap, path: &str, action: &str, text: &str) {
    crate::vuln::routes::audit(ctx, peer, headers, path, action, text).await;
}

async fn get_settings(State(ctx): State<AppContext>) -> Response {
    Json(summary(&ctx).await).into_response()
}

/// The PUT body: exactly `enabled` (bool), `threat_days` (90..=3650), `log_days` (30..=3650).
pub fn parse_settings(body: &[u8]) -> Option<Settings> {
    let map: Map<String, Value> = match serde_json::from_slice::<Value>(body).ok()? {
        Value::Object(map) => map,
        _ => return None,
    };
    if map.len() != 3 {
        return None;
    }
    let days = |key: &str, min: i64| map.get(key).and_then(Value::as_i64).filter(|d| (min..=MAX_DAYS).contains(d));
    Some(Settings { enabled: map.get("enabled")?.as_bool()?, threat_days: days("threat_days", MIN_THREAT_DAYS)?, log_days: days("log_days", MIN_LOG_DAYS)? })
}

async fn save(pool: &SqlitePool, s: Settings) -> Result<(), sqlx::Error> {
    db::set_setting(pool, KEY_ENABLED, if s.enabled { "1" } else { "0" }).await?;
    db::set_setting(pool, KEY_THREAT_DAYS, &s.threat_days.to_string()).await?;
    db::set_setting(pool, KEY_LOG_DAYS, &s.log_days.to_string()).await
}

async fn put_settings(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    let Some(settings) = parse_settings(&body) else { return refuse(StatusCode::BAD_REQUEST, "invalid_input") };
    if let Err(e) = save(&ctx.pool, settings).await {
        tracing::warn!("Housekeeping settings not saved: {e}");
        return refuse(StatusCode::INTERNAL_SERVER_ERROR, "storage_error");
    }
    let text = format!("Housekeeping settings: enabled={}, threat_days={}, log_days={}", settings.enabled, settings.threat_days, settings.log_days);
    audit(&ctx, peer, &headers, "/api/updates/housekeeping", "HOUSEKEEPING_SETTINGS_CHANGED", &text).await;
    Json(summary(&ctx).await).into_response()
}

async fn run_route(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap) -> Response {
    let Some(guard) = try_begin() else { return refuse(StatusCode::CONFLICT, "busy") };
    audit(&ctx, peer, &headers, "/api/updates/housekeeping/run", "HOUSEKEEPING_RUN_STARTED", "Housekeeping started").await;
    tokio::spawn(async move {
        work::run_locked(&ctx).await;
        drop(guard);
    });
    (StatusCode::ACCEPTED, Json(json!({ "started": true }))).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::FixedOffset;

    fn at(s: &str) -> DateTime<FixedOffset> {
        DateTime::parse_from_rfc3339(s).unwrap()
    }

    fn utc(s: &str) -> DateTime<Utc> {
        at(s).with_timezone(&Utc)
    }

    #[test]
    fn the_slot_is_sunday_half_past_three_local() {
        // 2026-11-08 is a Sunday
        assert_eq!(last_slot(&at("2026-11-10T12:00:00+01:00")), at("2026-11-08T03:30:00+01:00"));
        assert_eq!(last_slot(&at("2026-11-08T03:30:00+01:00")), at("2026-11-08T03:30:00+01:00"));
        assert_eq!(last_slot(&at("2026-11-08T03:29:59+01:00")), at("2026-11-01T03:30:00+01:00"));
        assert_eq!(last_slot(&at("2026-11-14T23:59:00+01:00")), at("2026-11-08T03:30:00+01:00"));
    }

    #[test]
    fn due_weekly_and_after_a_missed_sunday() {
        let since = utc("2026-11-03T08:00:00Z");
        let now = at("2026-11-10T12:00:00+01:00");
        // ran on the last Sunday: not due, next one the coming Sunday
        assert!(!is_due(Some(utc("2026-11-08T02:31:00Z")), since, &now));
        assert_eq!(next_run(Some(utc("2026-11-08T02:31:00Z")), since, &now), at("2026-11-15T03:30:00+01:00"));
        // the server was off on Sunday: caught up
        assert!(is_due(Some(utc("2026-11-01T02:31:00Z")), since, &now));
        assert_eq!(next_run(Some(utc("2026-11-01T02:31:00Z")), since, &now), now);
        // never run: the first Sunday after the start, not right away
        assert!(!is_due(None, utc("2026-11-09T08:00:00Z"), &now));
        assert!(is_due(None, since, &now));
    }

    #[test]
    fn settings_body_needs_exact_keys_and_ranges() {
        assert_eq!(
            parse_settings(br#"{"enabled":false,"threat_days":90,"log_days":30}"#),
            Some(Settings { enabled: false, threat_days: 90, log_days: 30 })
        );
        for bad in [
            r#"{"enabled":true,"threat_days":89,"log_days":30}"#,
            r#"{"enabled":true,"threat_days":365,"log_days":29}"#,
            r#"{"enabled":true,"threat_days":365,"log_days":3651}"#,
            r#"{"enabled":"yes","threat_days":365,"log_days":90}"#,
            r#"{"enabled":true,"threat_days":365.5,"log_days":90}"#,
            r#"{"enabled":true,"threat_days":365}"#,
            r#"{"enabled":true,"threat_days":365,"log_days":90,"extra":1}"#,
            r#"[]"#,
            "nope",
        ] {
            assert_eq!(parse_settings(bad.as_bytes()), None, "{bad}");
        }
    }

    #[tokio::test]
    async fn settings_default_and_clamp_without_creating_the_schema() {
        let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
        assert_eq!(Settings::load(&pool).await, Settings { enabled: true, threat_days: 365, log_days: 90 });
        assert!(!db::schema_present(&pool).await.unwrap());
        db::set_setting(&pool, KEY_THREAT_DAYS, "10").await.unwrap();
        db::set_setting(&pool, KEY_ENABLED, "0").await.unwrap();
        assert_eq!(Settings::load(&pool).await, Settings { enabled: false, threat_days: 90, log_days: 90 });
    }
}
