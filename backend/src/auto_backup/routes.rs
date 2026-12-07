// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! `/api/system/backup/auto*`, Admin only (`/api/system/backup` in `access_control`):
//!
//! - `GET /api/system/backup/auto`: switch, time, copies kept, last result, next run, the copies
//! - `PUT /api/system/backup/auto/settings`: `{enabled?, hour?, minute?, keep?}` (bool, 0-23, 0-59, 1-30)
//!
//! Refusals are `{"detail": <English text>, "code": <fixed code>}`.

use super::{save_setting, status, Settings, ENABLED_KEY, HOUR_KEY, KEEP_KEY, MAX_KEEP, MINUTE_KEY};
use crate::context::AppContext;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};

fn refused(status: StatusCode, text: &str, code: &str) -> Response {
    (status, Json(json!({ "detail": text, "code": code }))).into_response()
}

/// `GET /api/system/backup/auto`
pub async fn get_status(State(ctx): State<AppContext>) -> Response {
    Json(status(&ctx).await).into_response()
}

/// The settings a PUT carries; each one optional.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Update {
    pub enabled: Option<bool>,
    pub hour: Option<u32>,
    pub minute: Option<u32>,
    pub keep: Option<u32>,
}

/// Parses `{enabled?, hour?, minute?, keep?}`; any other key or value is refused with its code.
pub fn parse_update(body: &[u8]) -> Result<Update, &'static str> {
    let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(body) else { return Err("bad_json") };
    let mut update = Update::default();
    for (key, value) in &map {
        let int_in = |min: u64, max: u64| value.as_u64().filter(|v| (min..=max).contains(v)).map(|v| v as u32);
        match key.as_str() {
            "enabled" => update.enabled = Some(value.as_bool().ok_or("bad_enabled")?),
            "hour" => update.hour = Some(int_in(0, 23).ok_or("bad_hour")?),
            "minute" => update.minute = Some(int_in(0, 59).ok_or("bad_minute")?),
            "keep" => update.keep = Some(int_in(1, u64::from(MAX_KEEP)).ok_or("bad_keep")?),
            _ => return Err("unknown_field"),
        }
    }
    Ok(update)
}

/// `PUT /api/system/backup/auto/settings`
pub async fn put_settings(State(ctx): State<AppContext>, body: Bytes) -> Response {
    let update = match parse_update(&body) {
        Ok(u) => u,
        Err(code) => return refused(StatusCode::BAD_REQUEST, "Expected {enabled: bool, hour: 0-23, minute: 0-59, keep: 1-30}", code),
    };
    let values = [
        (ENABLED_KEY, update.enabled.map(|e| if e { "1".to_string() } else { "0".to_string() })),
        (HOUR_KEY, update.hour.map(|h| h.to_string())),
        (MINUTE_KEY, update.minute.map(|m| m.to_string())),
        (KEEP_KEY, update.keep.map(|k| k.to_string())),
    ];
    for (key, value) in values {
        if let Some(value) = value {
            if let Err(e) = save_setting(&ctx, key, &value).await {
                tracing::warn!("automatic backup setting not saved: {e}");
                return refused(StatusCode::INTERNAL_SERVER_ERROR, "Storage error", "storage");
            }
        }
    }
    let saved = Settings::load(&ctx).await;
    let text = format!(
        "Automatic backup set: enabled {}, time {:02}:{:02}, keep {} copies",
        saved.enabled, saved.hour, saved.minute, saved.keep
    );
    crate::audit_chain::record_here(&ctx.pool, "backup_settings_changed", &text).await;
    Json(status(&ctx).await).into_response()
}
