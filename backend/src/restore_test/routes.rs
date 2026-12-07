// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! `/api/system/backup/restore-test*`, Admin only (`/api/system/backup` in `access_control`):
//!
//! - `GET /api/system/backup/restore-test`: schedule, switches and the latest results
//! - `PUT /api/system/backup/restore-test/settings`: `{enabled?, weekday?, hour?}` (bool, 1-7, 0-23)
//! - `POST /api/system/backup/restore-test/run`: one test now; answers the recorded result
//!
//! Refusals are `{"detail": <English text>, "code": <fixed code>}`.

use super::store::{self, Trigger};
use crate::context::AppContext;
use crate::digest_schedule::{self, Schedule};
use axum::body::Bytes;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use std::net::SocketAddr;

/// Results shown in the backup card.
const HISTORY: i64 = 10;
const PATH: &str = "/api/system/backup/restore-test";

fn refused(status: StatusCode, text: &str, code: &str) -> Response {
    (status, Json(json!({ "detail": text, "code": code }))).into_response()
}

fn storage_error(e: impl std::fmt::Display) -> Response {
    tracing::warn!("restore test storage error: {e}");
    refused(StatusCode::INTERNAL_SERVER_ERROR, "Storage error", "storage")
}

async fn audit(ctx: &AppContext, peer: SocketAddr, headers: &HeaderMap, action: &str, text: &str) {
    let user = crate::security_routes::current_user(ctx, peer, headers, PATH).await;
    let ip = crate::firewall::client_ip(peer.ip(), headers);
    ctx.audit.record(action, &format!("{text} (by '{user}')"), &ip);
}

async fn settings_json(ctx: &AppContext) -> Value {
    let (weekday, hour) = match digest_schedule::schedule_of(ctx, &super::JOB).await {
        Schedule::Weekly { weekday, hour } => (weekday, hour),
        Schedule::Daily { hour } => (super::DEFAULT_WEEKDAY, hour),
    };
    json!({ "enabled": super::admin_enabled(ctx).await, "env_enabled": super::env_enabled(), "weekday": weekday, "hour": hour })
}

/// `GET /api/system/backup/restore-test`
pub async fn status(State(ctx): State<AppContext>) -> Response {
    let history = match store::recent(&ctx.pool, HISTORY).await {
        Ok(rows) => rows,
        Err(e) => return storage_error(e),
    };
    let mut body = settings_json(&ctx).await;
    body["latest"] = history.first().map_or(Value::Null, |r| json!(r));
    body["history"] = json!(history);
    body["space_factor"] = json!(super::check::SPACE_FACTOR);
    body["evidence_max_age_days"] = json!(crate::compliance::evidence::RESTORE_TEST_MAX_AGE_DAYS);
    Json(body).into_response()
}

/// The settings a PUT carries; each one optional.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Update {
    pub enabled: Option<bool>,
    pub weekday: Option<u32>,
    pub hour: Option<u32>,
}

/// Parses `{enabled?, weekday?, hour?}`: a boolean, an integer 1-7, an integer 0-23; any other
/// key or value is refused.
pub fn parse_update(body: &[u8]) -> Result<Update, &'static str> {
    let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(body) else { return Err("bad_json") };
    let mut update = Update::default();
    for (key, value) in &map {
        let int_in = |min: u64, max: u64| value.as_u64().filter(|v| (min..=max).contains(v)).map(|v| v as u32);
        match key.as_str() {
            "enabled" => update.enabled = Some(value.as_bool().ok_or("bad_enabled")?),
            "weekday" => update.weekday = Some(int_in(1, 7).ok_or("bad_weekday")?),
            "hour" => update.hour = Some(int_in(0, 23).ok_or("bad_hour")?),
            _ => return Err("unknown_field"),
        }
    }
    Ok(update)
}

async fn save_setting(ctx: &AppContext, key: &str, value: String) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO system_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
        .bind(key)
        .bind(value)
        .execute(&ctx.pool)
        .await
        .map(|_| ())
}

/// `PUT /api/system/backup/restore-test/settings`
pub async fn put_settings(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    let update = match parse_update(&body) {
        Ok(u) => u,
        Err(code) => return refused(StatusCode::BAD_REQUEST, "Expected {enabled: bool, weekday: 1-7, hour: 0-23}", code),
    };
    let values = [
        (super::ENABLED_KEY, update.enabled.map(|e| if e { "1".to_string() } else { "0".to_string() })),
        (super::WEEKDAY_KEY, update.weekday.map(|d| d.to_string())),
        (super::HOUR_KEY, update.hour.map(|h| h.to_string())),
    ];
    for (key, value) in values {
        if let Some(value) = value {
            if let Err(e) = save_setting(&ctx, key, value).await {
                return storage_error(e);
            }
        }
    }
    let saved = settings_json(&ctx).await;
    let text = format!("Backup restore test schedule set: enabled {}, weekday {}, hour {}", saved["enabled"], saved["weekday"], saved["hour"]);
    audit(&ctx, peer, &headers, "RESTORE_TEST_SETTINGS", &text).await;
    Json(saved).into_response()
}

/// `POST /api/system/backup/restore-test/run`: waits for the test (and for a backup being taken).
pub async fn run_now(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap) -> Response {
    audit(&ctx, peer, &headers, "RESTORE_TEST_RUN", "Backup restore test started by hand").await;
    if let Err(e) = super::check::run_and_record(&ctx, Trigger::Manual).await {
        return storage_error(e);
    }
    match store::recent(&ctx.pool, 1).await {
        Ok(rows) => Json(json!({ "result": rows.first() })).into_response(),
        Err(e) => storage_error(e),
    }
}
