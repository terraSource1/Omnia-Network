// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Routes under `/api/netconfig/`, all Admin, reads included (`access_control` prefix
//! `/api/netconfig/`: device credentials and configurations map the network's weak points). Only
//! literal route paths here: the route-level test reads this file.
//!
//! A device answer never carries the password (`has_secret`); a refused request answers
//! `{"detail": code, "code": code, "error": code}` with a fixed code. Device input (create/update):
//! `name`, `address`, `port`, `username`, `auth` (`key`|`password`), `secret` (the password, also
//! read as `password`; kept when empty on update, ignored and dropped with `key`: Omnia then logs in
//! with its own key, `public_key` of the settings), `profile`, `legacy_algorithms`, `enabled`,
//! `asset_id` (null unlinks).

use super::collect::{self, Profile};
use super::{job, store};
use crate::auth_routes::detail;
use crate::context::AppContext;
use crate::host_inventory::ssh_hosts;
use crate::py_compat::internal_server_error;
use crate::util_time::now_iso;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde_json::{json, Map, Value};
use std::collections::HashMap;

pub fn routes() -> Router<AppContext> {
    Router::new()
        .route("/api/netconfig/settings", get(get_settings).put(put_settings))
        .route("/api/netconfig/devices", get(list_devices).post(create_device))
        .route("/api/netconfig/devices/:id", put(update_device).delete(delete_device))
        .route("/api/netconfig/devices/:id/hostkey/scan", post(scan_host_key))
        .route("/api/netconfig/devices/:id/hostkey/accept", post(accept_host_key))
        .route("/api/netconfig/devices/:id/backup-now", post(backup_now))
        .route("/api/netconfig/devices/:id/versions", get(list_versions))
        .route("/api/netconfig/versions/:vid", get(get_version))
        .route("/api/netconfig/versions/:vid/diff", get(diff_version))
        .route("/api/netconfig/versions/:vid/download", get(download_version))
}

fn refuse(status: StatusCode, code: &str) -> Response {
    (status, Json(json!({ "detail": code, "code": code, "error": code }))).into_response()
}

fn storage_error(what: &str, e: sqlx::Error) -> Response {
    tracing::error!("netconfig: {what}: {e}");
    internal_server_error()
}

fn body_map(body: &Bytes) -> Option<Map<String, Value>> {
    match serde_json::from_slice::<Value>(body) {
        Ok(Value::Object(map)) => Some(map),
        _ => None,
    }
}

/// A device body: `secret` is the password field the shared SSH parser reads as `password`.
fn device_body(body: &Bytes) -> Option<Map<String, Value>> {
    let mut map = body_map(body)?;
    if let Some(secret) = map.remove("secret") {
        if map.get("password").and_then(Value::as_str).is_none_or(str::is_empty) {
            map.insert("password".into(), secret);
        }
    }
    Some(map)
}

fn path_id(name: &'static str, raw: String) -> Result<i64, Response> {
    crate::util_parse::int_path(name, raw)
}

/// Scans and "Back up now" connect: refused while the backup is switched off.
fn switched_off() -> Option<Response> {
    (!super::env_enabled()).then(|| refuse(StatusCode::SERVICE_UNAVAILABLE, "netconfig_disabled"))
}

async fn settings_json(ctx: &AppContext) -> Value {
    // Omnia's own public key (the server inventory's, created on first use): what `auth: key` uses
    let public_key = match crate::host_inventory::ssh::own_key(&ctx.settings.project_root).await {
        Ok(key) => json!(key.public_line()),
        Err(e) => {
            tracing::warn!("netconfig: own SSH key not available: {}", e.code());
            Value::Null
        }
    };
    json!({
        "public_key": public_key,
        "hour": crate::digest_schedule::int_setting(ctx, job::HOUR_KEY, job::DEFAULT_HOUR, 0, job::MAX_HOUR).await,
        "enabled": job::schedule_enabled(&ctx.pool).await,
    })
}

/// `GET /api/netconfig/settings` -> `{"hour": 0-23, "enabled": bool, "public_key": "ssh-ed25519 ... omnia-inventory"}`
pub async fn get_settings(State(ctx): State<AppContext>) -> Response {
    Json(settings_json(&ctx).await).into_response()
}

/// `PUT /api/netconfig/settings` with `{"hour": n, "enabled": bool}`, each optional.
pub async fn put_settings(State(ctx): State<AppContext>, body: Bytes) -> Response {
    let Some(map) = body_map(&body) else { return detail(StatusCode::BAD_REQUEST, "body must be a JSON object") };
    let mut writes = Vec::new();
    if let Some(v) = map.get("hour") {
        let Some(hour) = v.as_u64().filter(|h| *h <= u64::from(job::MAX_HOUR)) else { return refuse(StatusCode::BAD_REQUEST, "invalid_hour") };
        writes.push((job::HOUR_KEY, hour.to_string()));
    }
    match map.get("enabled") {
        None => {}
        Some(Value::Bool(b)) => writes.push((job::ENABLED_KEY, b.to_string())),
        Some(_) => return refuse(StatusCode::BAD_REQUEST, "invalid_enabled"),
    }
    for (key, value) in &writes {
        if let Err(e) = crate::winrm::store_setting(&ctx.pool, key, value).await {
            return storage_error("setting not saved", e);
        }
    }
    if !writes.is_empty() {
        crate::audit_chain::record_here(&ctx.pool, "settings_changed:netconfig", &format!("{writes:?}")).await;
    }
    Json(settings_json(&ctx).await).into_response()
}

/// The fields beyond the shared SSH ones, validated. `None` keeps the stored value on update.
struct Extra {
    profile: Option<&'static str>,
    legacy_algorithms: Option<bool>,
    asset_id: Option<Option<i64>>,
}

async fn parse_extra(ctx: &AppContext, map: &Map<String, Value>) -> Result<Result<Extra, &'static str>, sqlx::Error> {
    let profile = match map.get("profile") {
        None | Some(Value::Null) => None,
        Some(v) => match v.as_str().and_then(Profile::parse) {
            Some(p) => Some(p.code()),
            None => return Ok(Err("invalid_profile")),
        },
    };
    let legacy_algorithms = match map.get("legacy_algorithms") {
        None | Some(Value::Null) => None,
        Some(Value::Bool(b)) => Some(*b),
        Some(v) if v.as_i64() == Some(0) || v.as_i64() == Some(1) => Some(v.as_i64() == Some(1)),
        Some(_) => return Ok(Err("invalid_legacy_algorithms")),
    };
    let asset_id = match map.get("asset_id") {
        None => None,
        Some(Value::Null) => Some(None),
        Some(v) => {
            let Some(id) = v.as_i64().filter(|id| *id > 0) else { return Ok(Err("invalid_asset_id")) };
            let found: Option<i64> = sqlx::query_scalar("SELECT ID FROM Asset_Hardware WHERE ID = ?").bind(id).fetch_optional(&ctx.pool).await?;
            if found.is_none() {
                return Ok(Err("asset_not_found"));
            }
            Some(Some(id))
        }
    };
    Ok(Ok(Extra { profile, legacy_algorithms, asset_id }))
}

fn unique_violation(e: &sqlx::Error) -> bool {
    matches!(e, sqlx::Error::Database(d) if d.is_unique_violation())
}

/// Every device answer adds whether a backup is waiting or running.
fn with_running(mut device: Value) -> Value {
    let id = device["id"].as_i64().unwrap_or_default();
    device["running"] = json!(job::is_queued(id));
    device
}

async fn device_answer(ctx: &AppContext, id: i64) -> Response {
    match store::device_json_by_id(&ctx.pool, id).await {
        Ok(Some(device)) => Json(with_running(device)).into_response(),
        Ok(None) => refuse(StatusCode::NOT_FOUND, "device_not_found"),
        Err(e) => storage_error("device not readable", e),
    }
}

/// `GET /api/netconfig/devices` -> `[device, ...]`
pub async fn list_devices(State(ctx): State<AppContext>) -> Response {
    let result = async {
        store::ensure_schema(&ctx.pool).await?;
        store::list_devices(&ctx.pool).await
    }
    .await;
    match result {
        Ok(devices) => Json(Value::Array(devices.into_iter().map(with_running).collect())).into_response(),
        Err(e) => storage_error("devices not readable", e),
    }
}

/// `POST /api/netconfig/devices` -> the device
pub async fn create_device(State(ctx): State<AppContext>, body: Bytes) -> Response {
    let Some(map) = device_body(&body) else { return detail(StatusCode::BAD_REQUEST, "body must be a JSON object") };
    let input = match ssh_hosts::parse_host(&map, None) {
        Ok(input) => input,
        Err(code) => return refuse(StatusCode::BAD_REQUEST, code),
    };
    let result = async {
        store::ensure_schema(&ctx.pool).await?;
        let extra = match parse_extra(&ctx, &map).await? {
            Ok(extra) => extra,
            Err(code) => return Ok(Err((StatusCode::BAD_REQUEST, code))),
        };
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM netconfig_devices").fetch_one(&ctx.pool).await?;
        if count >= store::max_devices(ctx.settings.lite) {
            return Ok(Err((StatusCode::CONFLICT, "too_many_devices")));
        }
        let now = now_iso();
        let id = sqlx::query(
            "INSERT INTO netconfig_devices (asset_id, name, address, port, username, auth, secret_sealed, profile, legacy_algorithms, enabled, created_at, updated_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(extra.asset_id.flatten())
        .bind(&input.name)
        .bind(&input.address)
        .bind(i64::from(input.port))
        .bind(&input.username)
        .bind(input.auth)
        .bind(input.password.as_deref().map(crate::secret_box::seal))
        .bind(extra.profile.unwrap_or(Profile::Generic.code()))
        .bind(extra.legacy_algorithms.unwrap_or(false))
        .bind(input.enabled)
        .bind(&now)
        .bind(&now)
        .execute(&ctx.pool)
        .await?
        .last_insert_rowid();
        Ok::<_, sqlx::Error>(Ok(id))
    }
    .await;
    match result {
        Ok(Ok(id)) => {
            crate::audit_chain::record_here(&ctx.pool, "netconfig_device_added", &format!("Network device {id} ({}) added for configuration backup", input.name)).await;
            device_answer(&ctx, id).await
        }
        Ok(Err((status, code))) => refuse(status, code),
        Err(e) if unique_violation(&e) => refuse(StatusCode::CONFLICT, "duplicate_device"),
        Err(e) => storage_error("device not added", e),
    }
}

enum Updated {
    Done { moved: bool },
    NotFound,
    Refused(&'static str),
}

/// `PUT /api/netconfig/devices/:id` -> the device. A new address or port is another machine: its
/// accepted host key is dropped (scan and accept again); the versions stay.
pub async fn update_device(State(ctx): State<AppContext>, Path(id): Path<String>, body: Bytes) -> Response {
    let id = match path_id("id", id) {
        Ok(id) => id,
        Err(r) => return r,
    };
    let Some(map) = device_body(&body) else { return detail(StatusCode::BAD_REQUEST, "body must be a JSON object") };
    let result = async {
        store::ensure_schema(&ctx.pool).await?;
        let extra = match parse_extra(&ctx, &map).await? {
            Ok(extra) => extra,
            Err(code) => return Ok(Updated::Refused(code)),
        };
        let mut tx = ctx.pool.begin().await?;
        let stored: Option<(String, i64, bool, String, String, String, bool)> = sqlx::query_as(
            "SELECT address, port, secret_sealed IS NOT NULL, name, username, auth, enabled FROM netconfig_devices WHERE id = ?",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((address, port, secret_stored, name, username, auth, enabled)) = stored else { return Ok(Updated::NotFound) };
        // only the fields sent change: the others keep their stored value
        let mut merged = map.clone();
        for (key, value) in [
            ("address", json!(address)),
            ("port", json!(port)),
            ("name", json!(name)),
            ("username", json!(username)),
            ("auth", json!(auth)),
            ("enabled", json!(enabled)),
        ] {
            merged.entry(key).or_insert(value);
        }
        let input = match ssh_hosts::parse_host(&merged, Some(secret_stored)) {
            Ok(input) => input,
            Err(code) => return Ok(Updated::Refused(code)),
        };
        let moved = input.address != address || i64::from(input.port) != port;
        sqlx::query(
            "UPDATE netconfig_devices SET name = ?, address = ?, port = ?, username = ?, auth = ?, enabled = ?, \
             secret_sealed = CASE WHEN ? = 'key' THEN NULL ELSE COALESCE(?, secret_sealed) END, \
             profile = COALESCE(?, profile), legacy_algorithms = COALESCE(?, legacy_algorithms), \
             asset_id = CASE WHEN ? THEN ? ELSE asset_id END, updated_at = ? WHERE id = ?",
        )
        .bind(&input.name)
        .bind(&input.address)
        .bind(i64::from(input.port))
        .bind(&input.username)
        .bind(input.auth)
        .bind(input.enabled)
        .bind(input.auth)
        .bind(input.password.as_deref().map(crate::secret_box::seal))
        .bind(extra.profile)
        .bind(extra.legacy_algorithms)
        .bind(extra.asset_id.is_some())
        .bind(extra.asset_id.flatten())
        .bind(now_iso())
        .bind(id)
        .execute(&mut *tx)
        .await?;
        if moved {
            sqlx::query("UPDATE netconfig_devices SET host_key = NULL, pending_host_key = NULL, last_error = NULL, failures_in_a_row = 0 WHERE id = ?")
                .bind(id)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok::<_, sqlx::Error>(Updated::Done { moved })
    }
    .await;
    match result {
        Ok(Updated::Done { moved }) => {
            if moved {
                if let Err(e) = store::write_known_hosts(&ctx.pool, &ctx.settings.project_root).await {
                    return storage_error("known_hosts not rewritten", e);
                }
            }
            crate::audit_chain::record_here(&ctx.pool, "netconfig_device_changed", &format!("Network device {id} changed (new address: {moved})")).await;
            device_answer(&ctx, id).await
        }
        Ok(Updated::NotFound) => refuse(StatusCode::NOT_FOUND, "device_not_found"),
        Ok(Updated::Refused(code)) => refuse(StatusCode::BAD_REQUEST, code),
        Err(e) if unique_violation(&e) => refuse(StatusCode::CONFLICT, "duplicate_device"),
        Err(e) => storage_error("device not changed", e),
    }
}

/// `DELETE /api/netconfig/devices/:id`: the device, all its versions and its known_hosts line.
pub async fn delete_device(State(ctx): State<AppContext>, Path(id): Path<String>) -> Response {
    let id = match path_id("id", id) {
        Ok(id) => id,
        Err(r) => return r,
    };
    let result = async {
        store::ensure_schema(&ctx.pool).await?;
        let removed = store::delete_device(&ctx.pool, id).await?;
        if removed {
            // a file that cannot be rewritten keeps a key nothing uses any more (logged)
            let _ = store::write_known_hosts(&ctx.pool, &ctx.settings.project_root).await?;
        }
        Ok::<_, sqlx::Error>(removed)
    }
    .await;
    match result {
        Ok(true) => {
            crate::audit_chain::record_here(&ctx.pool, "netconfig_device_removed", &format!("Network device {id} removed with its configuration versions")).await;
            Json(json!({ "status": "success", "id": id })).into_response()
        }
        Ok(false) => refuse(StatusCode::NOT_FOUND, "device_not_found"),
        Err(e) => storage_error("device not removed", e),
    }
}

/// `POST /api/netconfig/devices/:id/hostkey/scan` -> `{fingerprint_sha256, key_type, host_key_state}`:
/// reads the device's host key without logging in; it waits for an Admin unless it is the accepted one.
pub async fn scan_host_key(State(ctx): State<AppContext>, Path(id): Path<String>) -> Response {
    let id = match path_id("id", id) {
        Ok(id) => id,
        Err(r) => return r,
    };
    if let Some(off) = switched_off() {
        return off;
    }
    let result = async {
        store::ensure_schema(&ctx.pool).await?;
        let Some(device) = store::load(&ctx.pool, id).await? else { return Ok(Err((StatusCode::NOT_FOUND, "device_not_found"))) };
        let key = match collect::scan_host_key(&ctx.settings.project_root, &device).await {
            Ok(key) => key,
            Err(e) => return Ok(Err((StatusCode::BAD_GATEWAY, e.code()))),
        };
        let keys = device.keys.observe(std::slice::from_ref(&key));
        if keys != device.keys && !store::store_keys(&ctx.pool, &device, &keys).await? {
            return Ok(Err((StatusCode::CONFLICT, "fingerprint_mismatch")));
        }
        Ok::<_, sqlx::Error>(Ok(json!({ "fingerprint_sha256": key.sha256, "key_type": key.key_type, "host_key_state": keys.state().code() })))
    }
    .await;
    match result {
        Ok(Ok(answer)) => Json(answer).into_response(),
        Ok(Err((status, code))) => refuse(status, code),
        Err(e) => storage_error("host key not stored", e),
    }
}

/// `POST /api/netconfig/devices/:id/hostkey/accept` with `{"fingerprint_sha256": "SHA256:..."}`:
/// only the scanned key with that fingerprint is accepted -> the device.
pub async fn accept_host_key(State(ctx): State<AppContext>, Path(id): Path<String>, body: Bytes) -> Response {
    let id = match path_id("id", id) {
        Ok(id) => id,
        Err(r) => return r,
    };
    let Some(given) = body_map(&body).and_then(|m| m.get("fingerprint_sha256").and_then(Value::as_str).map(|s| s.trim().to_string())) else {
        return refuse(StatusCode::BAD_REQUEST, "fingerprint_required");
    };
    let result = async {
        store::ensure_schema(&ctx.pool).await?;
        let Some(device) = store::load(&ctx.pool, id).await? else { return Ok(Err((StatusCode::NOT_FOUND, "device_not_found"))) };
        let already = device.keys.pending.is_none() && device.keys.pinned.as_ref().is_some_and(|k| k.sha256 == given);
        if !already {
            let keys = match device.keys.accept(&given) {
                Ok(keys) => keys,
                Err(code) => return Ok(Err((StatusCode::CONFLICT, code))),
            };
            if !store::store_keys(&ctx.pool, &device, &keys).await? {
                return Ok(Err((StatusCode::CONFLICT, "fingerprint_mismatch")));
            }
        }
        sqlx::query("UPDATE netconfig_devices SET last_error = NULL WHERE id = ? AND last_error IN ('host_key_unknown', 'host_key_changed')").bind(id).execute(&ctx.pool).await?;
        if let Err(e) = store::write_known_hosts(&ctx.pool, &ctx.settings.project_root).await? {
            // stored as accepted; the next backup rewrites the file before connecting
            tracing::warn!("netconfig device {id}: known_hosts not written now: {}", e.code());
        }
        Ok::<_, sqlx::Error>(Ok(()))
    }
    .await;
    match result {
        Ok(Ok(())) => {
            crate::audit_chain::record_here(&ctx.pool, "netconfig_host_key_accepted", &format!("Network device {id}: host key {given} accepted")).await;
            device_answer(&ctx, id).await
        }
        Ok(Err((status, code))) => refuse(status, code),
        Err(e) => storage_error("host key not stored", e),
    }
}

/// `POST /api/netconfig/devices/:id/backup-now` -> 200 with the device once the backup is done
/// (`last_status`, `last_error`, `versions_count`); 409 `already_running` while one runs for it.
pub async fn backup_now(State(ctx): State<AppContext>, Path(id): Path<String>) -> Response {
    let id = match path_id("id", id) {
        Ok(id) => id,
        Err(r) => return r,
    };
    if let Some(off) = switched_off() {
        return off;
    }
    let device = async {
        store::ensure_schema(&ctx.pool).await?;
        store::load(&ctx.pool, id).await
    }
    .await;
    let device = match device {
        Ok(Some(device)) => device,
        Ok(None) => return refuse(StatusCode::NOT_FOUND, "device_not_found"),
        Err(e) => return storage_error("device not readable", e),
    };
    if device.keys.may_collect().is_err() {
        return refuse(StatusCode::CONFLICT, "host_key_not_accepted");
    }
    let running = match job::start(&ctx, id) {
        Ok(running) => running,
        Err(code) => return refuse(StatusCode::CONFLICT, code),
    };
    crate::audit_chain::record_here(&ctx.pool, "netconfig_backup_requested", &format!("Network device {id}: configuration backup started")).await;
    if running.await.is_err() {
        return internal_server_error();
    }
    device_answer(&ctx, id).await
}

/// `GET /api/netconfig/devices/:id/versions` -> `[{id, taken_at, sha256, size, lines_added, lines_removed}]`, newest first.
pub async fn list_versions(State(ctx): State<AppContext>, Path(id): Path<String>) -> Response {
    let id = match path_id("id", id) {
        Ok(id) => id,
        Err(r) => return r,
    };
    let result = async {
        store::ensure_schema(&ctx.pool).await?;
        let exists: Option<i64> = sqlx::query_scalar("SELECT id FROM netconfig_devices WHERE id = ?").bind(id).fetch_optional(&ctx.pool).await?;
        match exists {
            Some(_) => store::list_versions(&ctx.pool, id).await.map(Some),
            None => Ok(None),
        }
    }
    .await;
    match result {
        Ok(Some(versions)) => Json(Value::Array(versions)).into_response(),
        Ok(None) => refuse(StatusCode::NOT_FOUND, "device_not_found"),
        Err(e) => storage_error("versions not readable", e),
    }
}

async fn load_version(ctx: &AppContext, raw: String) -> Result<(i64, i64, String, String), Response> {
    let vid = path_id("vid", raw)?;
    let found = async {
        store::ensure_schema(&ctx.pool).await?;
        store::version(&ctx.pool, vid).await
    }
    .await;
    match found {
        Ok(Some((device_id, taken_at, content))) => Ok((vid, device_id, taken_at, content)),
        Ok(None) => Err(refuse(StatusCode::NOT_FOUND, "version_not_found")),
        Err(e) => Err(storage_error("version not readable", e)),
    }
}

/// `GET /api/netconfig/versions/:vid` -> `{id, device_id, taken_at, content}` (redacted text).
pub async fn get_version(State(ctx): State<AppContext>, Path(vid): Path<String>) -> Response {
    match load_version(&ctx, vid).await {
        Ok((id, device_id, taken_at, content)) => Json(json!({ "id": id, "device_id": device_id, "taken_at": taken_at, "content": content })).into_response(),
        Err(r) => r,
    }
}

/// `GET /api/netconfig/versions/:vid/diff?against=<vid|previous>` -> `{from, to, unified, added, removed}`:
/// from `against` (default: the device's version before `vid`; `from: null` for its first) to `vid`.
pub async fn diff_version(State(ctx): State<AppContext>, Path(vid): Path<String>, Query(query): Query<HashMap<String, String>>) -> Response {
    let (to, device_id, _, new) = match load_version(&ctx, vid).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let against = query.get("against").map(|s| s.trim()).filter(|s| !s.is_empty()).unwrap_or("previous");
    let from = if against == "previous" {
        match store::previous_version_id(&ctx.pool, device_id, to).await {
            Ok(from) => from,
            Err(e) => return storage_error("version not readable", e),
        }
    } else {
        match against.parse::<i64>() {
            Ok(id) if id > 0 => Some(id),
            _ => return refuse(StatusCode::BAD_REQUEST, "invalid_against"),
        }
    };
    let old = match from {
        None => String::new(),
        Some(from) => match load_version(&ctx, from.to_string()).await {
            Ok((_, other_device, _, content)) if other_device == device_id => content,
            Ok(_) => return refuse(StatusCode::BAD_REQUEST, "different_device"),
            Err(r) => return r,
        },
    };
    let old_label = from.map_or_else(|| "empty".to_string(), |id| format!("version {id}"));
    let diff = super::diff::unified(&old, &new, &old_label, &format!("version {to}"));
    Json(json!({ "from": from, "to": to, "unified": diff.unified, "added": diff.added, "removed": diff.removed })).into_response()
}

/// `GET /api/netconfig/versions/:vid/download`: the redacted text as a plain-text attachment.
pub async fn download_version(State(ctx): State<AppContext>, Path(vid): Path<String>) -> Response {
    match load_version(&ctx, vid).await {
        Ok((id, device_id, _, content)) => {
            // the file name is built from numbers only
            let disposition = format!("attachment; filename=\"netconfig-device{device_id}-version{id}.txt\"");
            ([(header::CONTENT_TYPE, "text/plain; charset=utf-8".to_string()), (header::CONTENT_DISPOSITION, disposition)], content).into_response()
        }
        Err(r) => r,
    }
}
