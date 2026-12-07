// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Nightly automatic backup (session 19l): once a day, at the time an Admin sets (02:30 server
//! local time by default), a full `.zip` backup is written to `data/backups/` with the code of
//! `POST /api/system/backup/create` (`backup_routes::create_automatic`) and only the newest
//! `keep` automatic copies are kept (7 by default).
//!
//! The retention deletes only files named like an automatic copy (`omnia_auto_full_<YYYYMMDD_HHMMSS>.zip`
//! and its `.meta.json`): manual backups, uploads, safety copies and any other file are never
//! touched. On by default; a backup missed while the server was down runs at a later tick of the
//! same day, never on the next day. A failed backup is recorded, audited and alerted through the
//! existing channels (e-mail, webhook, Telegram); the next day runs again.
//!
//! The loop is off under `threats::is_test_env()` unless `OMNIA_AUTO_BACKUP=on`, and
//! `OMNIA_AUTO_BACKUP=off` stops it anywhere. Tests call `tick` with a fixed time.
//!
//! - `routes`: `GET /api/system/backup/auto`, `PUT /api/system/backup/auto/settings` (Admin)

pub mod routes;

#[cfg(test)]
mod tests;

use crate::context::AppContext;
use crate::digest_schedule::int_setting;
use crate::threats::ThreatRecord;
use chrono::{Local, NaiveDate, NaiveDateTime, TimeZone, Timelike};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

pub const ENABLE_ENV: &str = "OMNIA_AUTO_BACKUP";
pub const TICK: Duration = Duration::from_secs(60);
/// File names of the automatic copies: `omnia_auto_full_20261112_023000.zip`.
pub const AUTO_PREFIX: &str = "omnia_auto_full_";
const AUTO_SUFFIX: &str = ".zip";
const META_SUFFIX: &str = ".meta.json";
/// `system_settings` keys.
pub const ENABLED_KEY: &str = "auto_backup_enabled";
pub const HOUR_KEY: &str = "auto_backup_hour";
pub const MINUTE_KEY: &str = "auto_backup_minute";
pub const KEEP_KEY: &str = "auto_backup_keep";
const LAST_RUN_KEY: &str = "auto_backup_last_run";
const LAST_RESULT_KEY: &str = "auto_backup_last_result";
pub const DEFAULT_HOUR: u32 = 2;
pub const DEFAULT_MINUTE: u32 = 30;
pub const DEFAULT_KEEP: u32 = 7;
pub const MAX_KEEP: u32 = 30;
pub const ALERT_TYPE: &str = "AUTOMATIC_BACKUP_FAILED";
const DATE_FORMAT: &str = "%Y-%m-%d";

/// Whether this process runs the nightly loop (set by `spawn`).
static LOOP_RUNNING: AtomicBool = AtomicBool::new(false);

/// The Admin settings, read from `system_settings` with their defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settings {
    pub enabled: bool,
    pub hour: u32,
    pub minute: u32,
    pub keep: u32,
}

impl Settings {
    pub async fn load(ctx: &AppContext) -> Settings {
        Settings {
            enabled: int_setting(ctx, ENABLED_KEY, 1, 0, 1).await == 1,
            hour: int_setting(ctx, HOUR_KEY, DEFAULT_HOUR, 0, 23).await,
            minute: int_setting(ctx, MINUTE_KEY, DEFAULT_MINUTE, 0, 59).await,
            keep: int_setting(ctx, KEEP_KEY, DEFAULT_KEEP, 1, MAX_KEEP).await,
        }
    }
}

/// The name of the automatic copy taken at `timestamp` (`%Y%m%d_%H%M%S`).
pub fn auto_file_name(timestamp: &str) -> String {
    format!("{AUTO_PREFIX}{timestamp}{AUTO_SUFFIX}")
}

/// Whether `name` is exactly an automatic copy: the prefix, `YYYYMMDD_HHMMSS`, `.zip`.
pub fn is_auto_copy(name: &str) -> bool {
    let Some(stamp) = name.strip_prefix(AUTO_PREFIX).and_then(|rest| rest.strip_suffix(AUTO_SUFFIX)) else { return false };
    stamp.len() == 15 && stamp.char_indices().all(|(i, c)| if i == 8 { c == '_' } else { c.is_ascii_digit() })
}

/// The automatic copies in `dir`, newest first (the timestamp in the name orders them).
pub fn auto_copies(dir: &Path) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = std::fs::read_dir(dir)
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
                .map(|e| e.path())
                .filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(is_auto_copy))
                .collect()
        })
        .unwrap_or_default();
    found.sort_by(|a, b| b.file_name().cmp(&a.file_name()));
    found
}

/// Deletes the automatic copies beyond the newest `keep` (and their metadata files); nothing
/// else. Returns how many copies were deleted.
pub fn apply_retention(dir: &Path, keep: u32) -> usize {
    let mut deleted = 0;
    for path in auto_copies(dir).into_iter().skip(keep.max(1) as usize) {
        if std::fs::remove_file(&path).is_ok() {
            deleted += 1;
        }
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or_default();
        let meta = dir.join(format!("{}{META_SUFFIX}", name.trim_end_matches(AUTO_SUFFIX)));
        let _ = std::fs::remove_file(meta);
    }
    deleted
}

/// Whether the backup is due at local time `now`: from the set time until midnight, once a day.
pub fn due(now: NaiveDateTime, hour: u32, minute: u32, last_run: Option<NaiveDate>) -> bool {
    (now.hour(), now.minute()) >= (hour, minute) && last_run != Some(now.date())
}

/// When the next backup will start (local time), given the day of the last run.
pub fn next_run(now: NaiveDateTime, hour: u32, minute: u32, last_run: Option<NaiveDate>) -> NaiveDateTime {
    if due(now, hour, minute, last_run) {
        return now;
    }
    let at = |day: NaiveDate| day.and_hms_opt(hour, minute, 0).unwrap_or_else(|| day.and_hms_opt(0, 0, 0).expect("midnight"));
    let today = at(now.date());
    if now < today && last_run != Some(now.date()) {
        today
    } else {
        at(now.date().succ_opt().unwrap_or(now.date()))
    }
}

pub(crate) async fn setting(ctx: &AppContext, key: &str) -> Option<String> {
    sqlx::query_scalar::<_, String>("SELECT value FROM system_settings WHERE key = ?").bind(key).fetch_optional(&ctx.pool).await.ok().flatten()
}

pub(crate) async fn save_setting(ctx: &AppContext, key: &str, value: &str) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO system_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
        .bind(key)
        .bind(value)
        .execute(&ctx.pool)
        .await
        .map(|_| ())
}

async fn last_run(ctx: &AppContext) -> Option<NaiveDate> {
    setting(ctx, LAST_RUN_KEY).await.and_then(|v| NaiveDate::parse_from_str(v.trim(), DATE_FORMAT).ok())
}

/// The result of the last automatic backup (`null` before the first one).
pub async fn last_result(ctx: &AppContext) -> Value {
    setting(ctx, LAST_RESULT_KEY).await.and_then(|raw| serde_json::from_str(&raw).ok()).unwrap_or(Value::Null)
}

fn local_secs(at: NaiveDateTime) -> Option<i64> {
    Local.from_local_datetime(&at).earliest().map(|t| t.timestamp())
}

/// The status the backup card shows.
pub async fn status(ctx: &AppContext) -> Value {
    let settings = Settings::load(ctx).await;
    let now = Local::now().naive_local();
    let running = LOOP_RUNNING.load(Ordering::Relaxed);
    let next = if settings.enabled && running { local_secs(next_run(now, settings.hour, settings.minute, last_run(ctx).await)) } else { None };
    let dir = crate::system_routes::backup_dir(ctx);
    let copies: Vec<Value> = auto_copies(&dir)
        .iter()
        .map(|p| {
            let meta = std::fs::metadata(p).ok();
            json!({
                "filename": p.file_name().and_then(|n| n.to_str()).unwrap_or_default(),
                "size_kb": meta.as_ref().map_or(0.0, |m| crate::py_compat::round(m.len() as f64 / 1024.0, 2)),
            })
        })
        .collect();
    json!({
        "enabled": settings.enabled,
        "loop_running": running,
        "hour": settings.hour,
        "minute": settings.minute,
        "keep": settings.keep,
        "max_keep": MAX_KEEP,
        "next_run_at": next,
        "last": last_result(ctx).await,
        "copies": copies,
    })
}

fn alert(ctx: &AppContext, error: &str) {
    crate::notifier::send_threat_alert(
        ctx.pool.clone(),
        ThreatRecord {
            id: None,
            threat_type: ALERT_TYPE.into(),
            source_ip: String::new(),
            source_mac: String::new(),
            hostname: "Omnia".into(),
            vendor: String::new(),
            switch_port: None,
            severity: "HIGH".into(),
            details: format!("The automatic backup failed: {error}"),
            status: "active".into(),
            timestamp: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        },
    );
}

/// One automatic backup now, then the retention; records the result. Returns it.
pub async fn run_once(ctx: &AppContext, keep: u32) -> Value {
    let started = crate::util_time::now_secs();
    let result = match crate::backup_routes::create_automatic(ctx).await {
        Ok(created) => {
            let dir = crate::system_routes::backup_dir(ctx);
            let removed = tokio::task::spawn_blocking(move || apply_retention(&dir, keep)).await.unwrap_or(0);
            let file = created["filename"].as_str().unwrap_or_default().to_string();
            crate::audit_chain::chain_here(&ctx.pool, "backup_created", &format!("Automatic backup '{file}' created, {removed} older automatic copies removed")).await;
            json!({ "status": "ok", "at": started, "file": file, "size_kb": created["size_kb"], "removed": removed, "error": null })
        }
        Err(error) => {
            tracing::warn!("Automatic backup failed: {error}");
            crate::audit_chain::chain_here(&ctx.pool, "backup_failed", &format!("Automatic backup failed: {error}")).await;
            alert(ctx, &error);
            json!({ "status": "failed", "at": started, "file": null, "size_kb": null, "removed": 0, "error": error })
        }
    };
    if let Err(e) = save_setting(ctx, LAST_RESULT_KEY, &result.to_string()).await {
        tracing::warn!("Automatic backup: result not saved: {e}");
    }
    result
}

/// One tick at local time `now`: runs the backup when it is switched on and due. The day is
/// marked even after a failure, so a broken disk does not retry every minute.
pub async fn tick(ctx: &AppContext, now: NaiveDateTime) -> Option<Value> {
    let settings = Settings::load(ctx).await;
    if !settings.enabled || !due(now, settings.hour, settings.minute, last_run(ctx).await) {
        return None;
    }
    let result = run_once(ctx, settings.keep).await;
    if let Err(e) = save_setting(ctx, LAST_RUN_KEY, &now.date().format(DATE_FORMAT).to_string()).await {
        tracing::warn!("Automatic backup: last run day not saved: {e}");
    }
    Some(result)
}

/// Whether this process may run the loop: `OMNIA_AUTO_BACKUP=off` stops it; under test it runs
/// only with `OMNIA_AUTO_BACKUP=on`.
pub fn loop_allowed(test_env: bool, env: Option<&str>) -> bool {
    let explicit_on = env.is_some_and(|v| v.trim().eq_ignore_ascii_case("on"));
    crate::util_parse::switch_is_on(env) && (!test_env || explicit_on)
}

/// Starts the nightly loop (server start).
pub fn spawn(ctx: AppContext) {
    if !loop_allowed(crate::threats::is_test_env(), std::env::var(ENABLE_ENV).ok().as_deref()) {
        tracing::info!("Automatic backup loop off.");
        return;
    }
    LOOP_RUNNING.store(true, Ordering::Relaxed);
    tokio::spawn(async move {
        loop {
            tick(&ctx, Local::now().naive_local()).await;
            tokio::time::sleep(TICK).await;
        }
    });
}
