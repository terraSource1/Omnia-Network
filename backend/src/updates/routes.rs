// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Part A: the `/api/updates/...` routes of the spec (literal paths in `.route(...)`). Admin only,
//! reads included (`access_control`); every write is audited with versions only.
//!
//! - `GET /api/updates/status`: running version, settings, the verified newer version, state
//! - `PUT /api/updates/settings` `{"channel","check_enabled","rules_auto"}` → status
//! - `POST /api/updates/check` → status (409 `busy`)
//! - `POST /api/updates/download` `{"version"}` → 202 `{"started":true}`
//! - `POST /api/updates/install` `{"version"}` → 202 `{"restarting":true}` (409 `not_ready`, 422 `manual_update_needed`)
//! - `POST /api/updates/dismiss`: clears a `rolled_back` state → status
//! - `GET /api/updates/history?kind=&limit=`: items with `source` (`"import"` for a version imported
//!   by hand, `null` otherwise)
//! - `POST /api/updates/import`: in `import.rs`
//!
//! Refusals are `{"detail": "<code>", "msg": {...}}` (`server_msg.updates.error.<code>`).

use super::apply::{self, InstallError};
use super::check::{self, KEY_CHANNEL, KEY_CHECK_ENABLED, KEY_LAST_CHECK_AT, KEY_LAST_CHECK_CODE, KEY_RULES_AUTO};
use super::manifest::{self, valid_version, NOTE_LANGUAGES, PLATFORM, VERSION};
use super::{db, UpdateError};
use crate::context::AppContext;
use crate::server_msg::Msg;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::net::SocketAddr;

const HISTORY_DEFAULT_LIMIT: i64 = 50;
const HISTORY_MAX_LIMIT: i64 = 200;
const HISTORY_KINDS: [&str; 3] = ["app", "rules", "housekeeping"];

pub fn routes() -> Router<AppContext> {
    Router::new()
        .route("/api/updates/status", get(status))
        .route("/api/updates/settings", put(save_settings))
        .route("/api/updates/check", post(check_now))
        .route("/api/updates/download", post(download))
        .route("/api/updates/install", post(install))
        .route("/api/updates/dismiss", post(dismiss))
        .route("/api/updates/history", get(history))
}

/// The translatable text of a refusal code (one literal per code, `server_msg.updates.error.<code>`).
pub fn error_msg(code: &str) -> Msg {
    match code {
        "network" => Msg::new("updates.error.network"),
        "not_allowed_host" => Msg::new("updates.error.not_allowed_host"),
        "not_found" => Msg::new("updates.error.not_found"),
        "rate_limited" => Msg::new("updates.error.rate_limited"),
        "bad_answer" => Msg::new("updates.error.bad_answer"),
        "too_large" => Msg::new("updates.error.too_large"),
        "bad_signature" => Msg::new("updates.error.bad_signature"),
        "bad_checksum" => Msg::new("updates.error.bad_checksum"),
        "bad_manifest" => Msg::new("updates.error.bad_manifest"),
        "no_update" => Msg::new("updates.error.no_update"),
        "not_ready" => Msg::new("updates.error.not_ready"),
        "busy" => Msg::new("updates.error.busy"),
        "disk_full" => Msg::new("updates.error.disk_full"),
        "manual_update_needed" => Msg::new("updates.error.manual_update_needed"),
        "backup_failed" => Msg::new("updates.error.backup_failed"),
        "install_failed" => Msg::new("updates.error.install_failed"),
        "storage_error" => Msg::new("updates.error.storage_error"),
        _ => Msg::new("updates.error.invalid_input"),
    }
}

fn refuse(status: StatusCode, code: &str) -> Response {
    (status, Json(json!({ "detail": code, "msg": error_msg(code) }))).into_response()
}

fn invalid() -> Response {
    refuse(StatusCode::BAD_REQUEST, "invalid_input")
}

fn storage_error(e: sqlx::Error) -> Response {
    tracing::warn!("Updates storage error: {e}");
    refuse(StatusCode::INTERNAL_SERVER_ERROR, "storage_error")
}

fn update_refusal(e: UpdateError) -> Response {
    let status = match e {
        UpdateError::Busy | UpdateError::NotReady | UpdateError::NoUpdate => StatusCode::CONFLICT,
        UpdateError::NotFound => StatusCode::NOT_FOUND,
        UpdateError::ManualUpdateNeeded => StatusCode::UNPROCESSABLE_ENTITY,
        UpdateError::DiskFull => StatusCode::INSUFFICIENT_STORAGE,
        _ => StatusCode::BAD_GATEWAY,
    };
    refuse(status, e.code())
}

async fn audit(ctx: &AppContext, peer: SocketAddr, headers: &HeaderMap, path: &str, action: &str, text: &str) {
    crate::vuln::routes::audit(ctx, peer, headers, path, action, text).await;
}

/// The JSON object of a body with exactly `keys` (all present, nothing else).
fn exact_object(body: &Bytes, keys: &[&str]) -> Option<Map<String, Value>> {
    let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(body) else { return None };
    (map.len() == keys.len() && keys.iter().all(|k| map.contains_key(*k))).then_some(map)
}

/// `{"version": "<valid version>"}`.
fn version_of(body: &Bytes) -> Option<String> {
    let map = exact_object(body, &["version"])?;
    let version = map.get("version")?.as_str()?;
    valid_version(version).then(|| version.to_string())
}

// ---- status -----------------------------------------------------------------------------------

/// The status object of the spec (also the answer of settings, check and dismiss).
pub async fn status_object(ctx: &AppContext) -> Result<Value, sqlx::Error> {
    let pool = &ctx.pool;
    let settings = check::settings(pool).await?;
    let latest = check::latest(pool).await;
    let root = &ctx.settings.project_root;
    let manual_reason = apply::manual_reason(root);
    let latest_json = latest.as_ref().map(|m| {
        let notes: Map<String, Value> = NOTE_LANGUAGES.iter().map(|l| (l.to_string(), json!(m.notes.get(*l).cloned().unwrap_or_default()))).collect();
        json!({
            "version": m.version,
            "channel": m.channel,
            "published_at": m.published_at,
            "security": m.security,
            "notes": notes,
            "size": m.asset_for(PLATFORM).map(|a| a.size),
        })
    });
    Ok(json!({
        "version": VERSION,
        "platform": PLATFORM,
        "channel": settings.channel,
        "check_enabled": settings.check_enabled,
        "rules_auto": settings.rules_auto,
        "last_check_at": db::get_setting(pool, KEY_LAST_CHECK_AT).await?,
        "last_check_code": db::get_setting(pool, KEY_LAST_CHECK_CODE).await?,
        "latest": latest_json,
        "state": apply::state_label(root, latest.as_ref().map(|m| m.version.as_str())),
        "can_self_update": manual_reason.is_none(),
        "manual_reason": manual_reason,
        "rules": check::rules_status(ctx).await,
        "housekeeping": housekeeping_summary(ctx).await,
    }))
}

async fn housekeeping_summary(ctx: &AppContext) -> Value {
    crate::housekeeping::summary(ctx).await
}

async fn status_response(ctx: &AppContext) -> Response {
    match status_object(ctx).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => storage_error(e),
    }
}

async fn status(State(ctx): State<AppContext>) -> Response {
    status_response(&ctx).await
}

// ---- settings and check -----------------------------------------------------------------------

async fn save_settings(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    let Some(map) = exact_object(&body, &["channel", "check_enabled", "rules_auto"]) else { return invalid() };
    let channel = map.get("channel").and_then(Value::as_str).filter(|c| manifest::CHANNELS.contains(c));
    let (Some(channel), Some(check_enabled), Some(rules_auto)) = (channel, map.get("check_enabled").and_then(Value::as_bool), map.get("rules_auto").and_then(Value::as_bool))
    else {
        return invalid();
    };
    let flag = |b: bool| if b { "1" } else { "0" };
    let saved = async {
        let before = check::settings(&ctx.pool).await?;
        db::set_setting(&ctx.pool, KEY_CHANNEL, channel).await?;
        db::set_setting(&ctx.pool, KEY_CHECK_ENABLED, flag(check_enabled)).await?;
        db::set_setting(&ctx.pool, KEY_RULES_AUTO, flag(rules_auto)).await?;
        // a newer version found on the other channel no longer applies
        if before.channel != channel {
            check::forget_latest(&ctx.pool).await?;
        }
        Ok::<_, sqlx::Error>(())
    };
    if let Err(e) = saved.await {
        return storage_error(e);
    }
    let on = |b: bool| if b { "on" } else { "off" };
    let note = format!("Update settings: channel {channel}, check {}, rules {}", on(check_enabled), on(rules_auto));
    audit(&ctx, peer, &headers, "/api/updates/settings", "UPDATE_SETTINGS_CHANGED", &note).await;
    status_response(&ctx).await
}

async fn check_now(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap) -> Response {
    match check::check_now(&ctx).await {
        Err(UpdateError::Busy) => return refuse(StatusCode::CONFLICT, "busy"),
        // other outcomes are in the status (`last_check_code`)
        Ok(()) | Err(_) => {}
    }
    audit(&ctx, peer, &headers, "/api/updates/check", "UPDATE_CHECK", "Update check run").await;
    status_response(&ctx).await
}

// ---- download, install, dismiss ---------------------------------------------------------------

async fn download(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    let Some(version) = version_of(&body) else { return invalid() };
    if let Err(e) = apply::start_download(&ctx, &version).await {
        return update_refusal(e);
    }
    audit(&ctx, peer, &headers, "/api/updates/download", "UPDATE_DOWNLOAD_STARTED", &format!("Update {version} download started")).await;
    (StatusCode::ACCEPTED, Json(json!({ "started": true }))).into_response()
}

async fn install(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    let Some(version) = version_of(&body) else { return invalid() };
    match apply::install(&ctx, &version).await {
        Ok(_) => {}
        Err(InstallError::Manual(reason)) => {
            let msg = Msg::new("updates.error.manual_update_needed").with("reason", reason);
            return (StatusCode::UNPROCESSABLE_ENTITY, Json(json!({ "detail": "manual_update_needed", "msg": msg, "reason": reason }))).into_response();
        }
        Err(InstallError::Update(e)) => return update_refusal(e),
        Err(e) => return refuse(StatusCode::INTERNAL_SERVER_ERROR, e.code()),
    }
    audit(&ctx, peer, &headers, "/api/updates/install", "UPDATE_INSTALLED", &format!("Update from {VERSION} to {version} installed, restarting")).await;
    // the exit comes ~2 s after this answer
    apply::schedule_restart(ctx.clone());
    (StatusCode::ACCEPTED, Json(json!({ "restarting": true }))).into_response()
}

async fn dismiss(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap) -> Response {
    if apply::dismiss(&ctx.settings.project_root) {
        audit(&ctx, peer, &headers, "/api/updates/dismiss", "UPDATE_ROLLBACK_DISMISSED", "Update rollback notice dismissed").await;
    }
    status_response(&ctx).await
}

// ---- history ----------------------------------------------------------------------------------

type HistoryRow = (i64, String, String, String, String, Option<String>, String, String, Option<String>);

async fn history(State(ctx): State<AppContext>, Query(params): Query<HashMap<String, String>>) -> Response {
    let kind = params.get("kind").map(String::as_str).unwrap_or("");
    if !kind.is_empty() && !HISTORY_KINDS.contains(&kind) {
        return invalid();
    }
    let limit = match params.get("limit").map(String::as_str).filter(|l| !l.is_empty()) {
        None => HISTORY_DEFAULT_LIMIT,
        Some(raw) => match raw.parse::<i64>() {
            Ok(n) if (1..=HISTORY_MAX_LIMIT).contains(&n) => n,
            _ => return invalid(),
        },
    };
    let rows: Vec<HistoryRow> = match db::schema_present(&ctx.pool).await {
        Ok(false) => Vec::new(),
        Ok(true) => {
            let read = sqlx::query_as(
                "SELECT id, kind, from_version, to_version, started_at, finished_at, result, code, json_extract(detail_json, '$.source') FROM update_history \
                 WHERE (? = '' OR kind = ?) ORDER BY id DESC LIMIT ?",
            )
            .bind(kind)
            .bind(kind)
            .bind(limit)
            .fetch_all(&ctx.pool)
            .await;
            match read {
                Ok(rows) => rows,
                Err(e) => return storage_error(e),
            }
        }
        Err(e) => return storage_error(e),
    };
    let items: Vec<Value> = rows
        .into_iter()
        .map(|(id, kind, from_version, to_version, started_at, finished_at, result, code, source)| {
            json!({ "id": id, "kind": kind, "from_version": from_version, "to_version": to_version, "started_at": started_at,
                    "finished_at": finished_at, "result": result, "code": code, "source": source })
        })
        .collect();
    Json(json!({ "items": items })).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bodies_need_exact_keys() {
        assert_eq!(version_of(&Bytes::from_static(br#"{"version":"1.2.0"}"#)).as_deref(), Some("1.2.0"));
        for bad in [r#"{"version":"1.2"}"#, r#"{"version":"1.2.0","x":1}"#, r#"{}"#, r#"[]"#, r#"{"version":1}"#, "nope", r#"{"version":"../1.2.0"}"#] {
            assert!(version_of(&Bytes::from(bad.to_string())).is_none(), "{bad}");
        }
        assert!(exact_object(&Bytes::from_static(br#"{"channel":"beta","check_enabled":true,"rules_auto":false}"#), &["channel", "check_enabled", "rules_auto"]).is_some());
        assert!(exact_object(&Bytes::from_static(br#"{"channel":"beta","check_enabled":true}"#), &["channel", "check_enabled", "rules_auto"]).is_none());
    }

    #[test]
    fn every_update_error_has_its_own_text() {
        use UpdateError::*;
        for e in [Network, NotAllowedHost, NotFound, RateLimited, BadAnswer, TooLarge, BadSignature, BadChecksum, BadManifest, NoUpdate, NotReady, Busy, DiskFull, ManualUpdateNeeded] {
            assert_eq!(error_msg(e.code()).code, format!("updates.error.{}", e.code()));
        }
        assert_eq!(error_msg("whatever").code, "updates.error.invalid_input");
    }
}
