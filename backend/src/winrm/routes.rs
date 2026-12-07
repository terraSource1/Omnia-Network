// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! `/api/winrm/*`: the Windows PCs checked over WinRM, their Defender status and detections, and
//! the Admin's actions (add/edit/remove a PC, check now, start a Defender scan, settings).
//! Reads are open like the other security views; every write is Admin (access_control default).
//! Passwords are never returned (`"password_set": true`), never logged.
//! "Prepare a PC" (session 20a-ssh, Admin only, reads included): `/api/winrm/prepare` gives the
//! address the PC sees Omnia from, and the two PowerShell scripts are served from
//! `backend/deploy/windows_vm/`, built into the binary; each download is audited.

use super::client::{normalize_fingerprint, DEFAULT_PORT};
use super::defender::Command;
use super::{check_host, ensure_tables, max_hosts, start_scan};
use crate::auth_routes::detail;
use crate::context::AppContext;
use crate::db_json::row_to_object;
use crate::endpoint_agents::clean_text;
use crate::py_compat::internal_server_error;
use crate::security_routes::current_user;
use crate::util_time::now_secs;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Map, Value};
use std::net::SocketAddr;

const NAME_MAX: usize = 80;
const HOST_MAX: usize = 253;
const USER_MAX: usize = 104;
const PASSWORD_MAX: usize = 256;

async fn settings_json(ctx: &AppContext) -> Value {
    json!({
        "enabled": super::setting_enabled(&ctx.pool).await,
        "env_enabled": super::env_enabled(),
        "active": super::enabled(&ctx.pool).await,
        "interval_minutes": super::interval_minutes(&ctx.pool).await,
        "min_interval_minutes": super::MIN_INTERVAL_MINUTES,
        "max_interval_minutes": super::MAX_INTERVAL_MINUTES,
        "max_hosts": max_hosts(ctx.settings.lite),
        "signature_max_age_days": super::defender::SIGNATURE_MAX_AGE_DAYS,
    })
}

/// `GET /api/winrm/settings`
pub async fn get_settings(State(ctx): State<AppContext>) -> Response {
    Json(settings_json(&ctx).await).into_response()
}

/// `PUT /api/winrm/settings` (Admin): `{"enabled": bool, "interval_minutes": 15..1440}`, both optional.
pub async fn put_settings(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(&body) else {
        return detail(StatusCode::BAD_REQUEST, "body must be a JSON object");
    };
    let mut writes = Vec::new();
    match map.get("enabled") {
        None => {}
        Some(Value::Bool(b)) => writes.push((super::ENABLED_KEY, b.to_string())),
        Some(_) => return detail(StatusCode::BAD_REQUEST, "enabled must be true or false"),
    }
    match map.get("interval_minutes") {
        None => {}
        Some(v) => match v.as_i64().filter(|m| (super::MIN_INTERVAL_MINUTES..=super::MAX_INTERVAL_MINUTES).contains(m)) {
            Some(m) => writes.push((super::INTERVAL_KEY, m.to_string())),
            None => return detail(StatusCode::BAD_REQUEST, "interval_minutes must be an integer from 15 to 1440"),
        },
    }
    for (key, value) in &writes {
        if let Err(e) = super::store_setting(&ctx.pool, key, value).await {
            tracing::error!("{key} not saved: {e}");
            return internal_server_error();
        }
    }
    let user = current_user(&ctx, peer, &headers, "/api/winrm/settings").await;
    tracing::info!("winrm settings changed by {user}: {writes:?}");
    Json(settings_json(&ctx).await).into_response()
}

fn host_json(row: &sqlx::sqlite::SqliteRow) -> Value {
    let mut v = Value::Object(row_to_object(row));
    v["enabled"] = json!(v["enabled"].as_i64().unwrap_or(0) != 0);
    v["last_ok"] = match v["last_ok"].as_i64() {
        Some(n) => json!(n != 0),
        None => Value::Null,
    };
    v["status"] = v["status_json"].as_str().and_then(|s| serde_json::from_str(s).ok()).unwrap_or(Value::Null);
    v["findings"] = json!(v["findings"].as_str().unwrap_or("").split(',').filter(|c| !c.is_empty()).collect::<Vec<_>>());
    if let Some(obj) = v.as_object_mut() {
        obj.remove("status_json");
    }
    v["password_set"] = json!(true);
    v
}

const HOST_COLUMNS: &str = "id, name, host, port, username, cert_sha256, enabled, created_at, created_by, last_checked_at, last_ok, last_error, \
    presented_sha256, status_json, status_at, findings, scan_state, scan_type, scan_started_at, scan_finished_at, scan_error";

/// `GET /api/winrm/hosts`: every PC with its last status (or error) and its newest detections.
pub async fn list_hosts(State(ctx): State<AppContext>) -> Response {
    let result = async {
        ensure_tables(&ctx.pool).await?;
        let rows = sqlx::query(&format!("SELECT {HOST_COLUMNS} FROM winrm_hosts ORDER BY name COLLATE NOCASE, id")).fetch_all(&ctx.pool).await?;
        let mut hosts = Vec::with_capacity(rows.len());
        for row in &rows {
            let mut host = host_json(row);
            let id = host["id"].as_i64().unwrap_or_default();
            let detections = sqlx::query(
                "SELECT detection_id, threat_id, name, severity, detected_at, status, resources_json, first_seen FROM winrm_detections \
                 WHERE host_id = ? ORDER BY COALESCE(detected_at, first_seen) DESC LIMIT 20",
            )
            .bind(id)
            .fetch_all(&ctx.pool)
            .await?;
            host["detections"] = Value::Array(
                detections
                    .iter()
                    .map(|r| {
                        let mut d = Value::Object(row_to_object(r));
                        d["resources"] = d["resources_json"].as_str().and_then(|s| serde_json::from_str(s).ok()).unwrap_or(json!([]));
                        d["unresolved"] = json!(super::defender::detection_unresolved(d["status"].as_i64()));
                        if let Some(obj) = d.as_object_mut() {
                            obj.remove("resources_json");
                        }
                        d
                    })
                    .collect(),
            );
            hosts.push(host);
        }
        Ok::<_, sqlx::Error>(hosts)
    }
    .await;
    match result {
        Ok(hosts) => Json(json!({ "status": "success", "settings": settings_json(&ctx).await, "count": hosts.len(), "hosts": hosts })).into_response(),
        Err(e) => {
            tracing::error!("winrm hosts not readable: {e}");
            internal_server_error()
        }
    }
}

/// A host name or address: letters, digits, dots, dashes, colons (IPv6), no spaces or URLs.
fn valid_host(host: &str) -> bool {
    !host.is_empty() && host.len() <= HOST_MAX && host.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'_'))
}

#[derive(Debug, PartialEq)]
pub struct HostInput {
    pub name: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    /// None on an update means "keep the stored password".
    pub password: Option<String>,
    /// Some(None) removes the pin.
    pub cert_sha256: Option<Option<String>>,
    pub enabled: bool,
}

/// Validates a PC as an Admin typed it. `creating` requires the password.
pub fn parse_host(map: &Map<String, Value>, creating: bool) -> Result<HostInput, &'static str> {
    let text = |key: &str| map.get(key).and_then(Value::as_str).unwrap_or("").trim().to_string();
    let host = text("host");
    if !valid_host(&host) {
        return Err("invalid_host");
    }
    let name = clean_text(&text("name"), NAME_MAX);
    let name = if name.is_empty() { host.clone() } else { name };
    let port = match map.get("port") {
        None | Some(Value::Null) => DEFAULT_PORT,
        Some(v) => v.as_u64().and_then(|p| u16::try_from(p).ok()).filter(|p| *p > 0).ok_or("invalid_port")?,
    };
    let username = text("username");
    if username.is_empty() || username.chars().count() > USER_MAX || username.chars().any(|c| c.is_control()) {
        return Err("invalid_username");
    }
    // the password is kept exactly as typed (spaces included)
    let password = map.get("password").and_then(Value::as_str).filter(|p| !p.is_empty()).map(str::to_string);
    if creating && password.is_none() {
        return Err("password_required");
    }
    if password.as_ref().is_some_and(|p| p.chars().count() > PASSWORD_MAX || p.contains(['\r', '\n', '\0'])) {
        return Err("invalid_password");
    }
    let cert_sha256 = match map.get("cert_sha256") {
        None => None,
        Some(Value::Null) => Some(None),
        Some(Value::String(s)) if s.trim().is_empty() => Some(None),
        Some(Value::String(s)) => Some(Some(normalize_fingerprint(s).ok_or("invalid_fingerprint")?)),
        Some(_) => return Err("invalid_fingerprint"),
    };
    let enabled = match map.get("enabled") {
        None => true,
        Some(v) => v.as_bool().ok_or("invalid_enabled")?,
    };
    Ok(HostInput { name, host, port, username, password, cert_sha256, enabled })
}

fn body_map(body: &Bytes) -> Option<Map<String, Value>> {
    match serde_json::from_slice::<Value>(body) {
        Ok(Value::Object(map)) => Some(map),
        _ => None,
    }
}

/// `POST /api/winrm/hosts` (Admin)
pub async fn create_host(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    let Some(map) = body_map(&body) else { return detail(StatusCode::BAD_REQUEST, "body must be a JSON object") };
    let input = match parse_host(&map, true) {
        Ok(input) => input,
        Err(code) => return detail(StatusCode::BAD_REQUEST, code),
    };
    let user = current_user(&ctx, peer, &headers, "/api/winrm/hosts").await;
    let result = async {
        ensure_tables(&ctx.pool).await?;
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM winrm_hosts").fetch_one(&ctx.pool).await?;
        if count >= max_hosts(ctx.settings.lite) {
            return Ok(None);
        }
        let id = sqlx::query(
            "INSERT INTO winrm_hosts (name, host, port, username, password_sealed, cert_sha256, enabled, created_at, created_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&input.name)
        .bind(&input.host)
        .bind(i64::from(input.port))
        .bind(&input.username)
        .bind(crate::secret_box::seal(input.password.as_deref().unwrap_or_default()))
        .bind(input.cert_sha256.clone().flatten())
        .bind(input.enabled)
        .bind(now_secs())
        .bind(&user)
        .execute(&ctx.pool)
        .await?
        .last_insert_rowid();
        Ok::<_, sqlx::Error>(Some(id))
    }
    .await;
    match result {
        Ok(Some(id)) => {
            tracing::info!("winrm host {id} added by {user}");
            Json(json!({ "status": "success", "id": id })).into_response()
        }
        Ok(None) => detail(StatusCode::CONFLICT, "too_many_hosts"),
        Err(e) => {
            tracing::error!("winrm host not added: {e}");
            internal_server_error()
        }
    }
}

fn host_id(raw: String) -> Result<i64, Response> {
    crate::util_parse::int_path("host_id", raw)
}

/// `PUT /api/winrm/hosts/:id` (Admin): an empty password keeps the stored one.
pub async fn update_host(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(id): Path<String>, body: Bytes) -> Response {
    let id = match host_id(id) {
        Ok(id) => id,
        Err(r) => return r,
    };
    let Some(map) = body_map(&body) else { return detail(StatusCode::BAD_REQUEST, "body must be a JSON object") };
    let input = match parse_host(&map, false) {
        Ok(input) => input,
        Err(code) => return detail(StatusCode::BAD_REQUEST, code),
    };
    let user = current_user(&ctx, peer, &headers, "/api/winrm/hosts").await;
    let result = async {
        ensure_tables(&ctx.pool).await?;
        let done = sqlx::query(
            "UPDATE winrm_hosts SET name = ?, host = ?, port = ?, username = ?, enabled = ?, \
             password_sealed = COALESCE(?, password_sealed), \
             cert_sha256 = CASE WHEN ? THEN ? ELSE cert_sha256 END WHERE id = ?",
        )
        .bind(&input.name)
        .bind(&input.host)
        .bind(i64::from(input.port))
        .bind(&input.username)
        .bind(input.enabled)
        .bind(input.password.as_deref().map(crate::secret_box::seal))
        .bind(input.cert_sha256.is_some())
        .bind(input.cert_sha256.clone().flatten())
        .bind(id)
        .execute(&ctx.pool)
        .await?;
        Ok::<_, sqlx::Error>(done.rows_affected())
    }
    .await;
    match result {
        Ok(1) => {
            tracing::info!("winrm host {id} changed by {user}");
            Json(json!({ "status": "success", "id": id })).into_response()
        }
        Ok(_) => detail(StatusCode::NOT_FOUND, "host_not_found"),
        Err(e) => {
            tracing::error!("winrm host {id} not changed: {e}");
            internal_server_error()
        }
    }
}

/// `DELETE /api/winrm/hosts/:id` (Admin): the PC and its stored detections.
pub async fn delete_host(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let id = match host_id(id) {
        Ok(id) => id,
        Err(r) => return r,
    };
    let user = current_user(&ctx, peer, &headers, "/api/winrm/hosts").await;
    let result = async {
        ensure_tables(&ctx.pool).await?;
        sqlx::query("DELETE FROM winrm_detections WHERE host_id = ?").bind(id).execute(&ctx.pool).await?;
        Ok::<_, sqlx::Error>(sqlx::query("DELETE FROM winrm_hosts WHERE id = ?").bind(id).execute(&ctx.pool).await?.rows_affected())
    }
    .await;
    match result {
        Ok(1) => {
            tracing::info!("winrm host {id} removed by {user}");
            Json(json!({ "status": "success", "id": id })).into_response()
        }
        Ok(_) => detail(StatusCode::NOT_FOUND, "host_not_found"),
        Err(e) => {
            tracing::error!("winrm host {id} not removed: {e}");
            internal_server_error()
        }
    }
}

/// `POST /api/winrm/hosts/:id/check` (Admin): reads Defender now. A failed check answers 200 with
/// `ok: false` and the error code (the request itself worked).
pub async fn check_now(State(ctx): State<AppContext>, Path(id): Path<String>) -> Response {
    let id = match host_id(id) {
        Ok(id) => id,
        Err(r) => return r,
    };
    if !super::enabled(&ctx.pool).await {
        return detail(StatusCode::SERVICE_UNAVAILABLE, "winrm_disabled");
    }
    match check_host(&ctx, id, super::policy()).await {
        Ok(Some(result)) => Json(result).into_response(),
        Ok(None) => detail(StatusCode::NOT_FOUND, "host_not_found"),
        Err(e) => {
            tracing::error!("winrm host {id}: check not stored: {e}");
            internal_server_error()
        }
    }
}

/// `POST /api/winrm/hosts/:id/scan` (Admin): `{"type": "quick"|"full"}` starts a Defender scan.
pub async fn scan(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(id): Path<String>, body: Bytes) -> Response {
    let id = match host_id(id) {
        Ok(id) => id,
        Err(r) => return r,
    };
    let kind = body_map(&body).and_then(|m| m.get("type").and_then(Value::as_str).and_then(Command::parse_scan));
    let Some(kind) = kind else { return detail(StatusCode::BAD_REQUEST, "type must be quick or full") };
    if !super::enabled(&ctx.pool).await {
        return detail(StatusCode::SERVICE_UNAVAILABLE, "winrm_disabled");
    }
    let user = current_user(&ctx, peer, &headers, "/api/winrm/hosts").await;
    match start_scan(&ctx, id, kind, super::policy()).await {
        Ok(Ok(())) => {
            tracing::info!("winrm host {id}: Defender {kind:?} started by {user}");
            Json(json!({ "status": "success", "id": id, "scan_state": "running" })).into_response()
        }
        Ok(Err("host_not_found")) => detail(StatusCode::NOT_FOUND, "host_not_found"),
        Ok(Err(refusal)) => detail(StatusCode::CONFLICT, refusal),
        Err(e) => {
            tracing::error!("winrm host {id}: scan not started: {e}");
            internal_server_error()
        }
    }
}

/// The "Prepare a PC" scripts, built into the binary so an installed copy serves them without the repository.
const SETUP_SCRIPT: &[u8] = include_bytes!("../../deploy/windows_vm/setup_winrm_https.ps1");
const UNDO_SCRIPT: &[u8] = include_bytes!("../../deploy/windows_vm/undo_winrm_https.ps1");
/// The scripts the panel offers: the setup and the undo that puts the PC back as it was.
pub const PREPARE_SCRIPTS: [&str; 2] = ["setup_winrm_https.ps1", "undo_winrm_https.ps1"];

/// `GET /api/winrm/prepare` (Admin): the address the PC most likely sees Omnia from (this machine's
/// LAN address, editable in the panel for NAT, port forwards or VPNs; null when not detected) and
/// the scripts to download.
pub async fn prepare_info() -> Response {
    Json(json!({
        "omnia_address": crate::net_probe::local_ip_and_subnet().0,
        "scripts": PREPARE_SCRIPTS,
    }))
    .into_response()
}

/// `GET /api/winrm/prepare/setup_winrm_https.ps1` (Admin)
pub async fn setup_script(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap) -> Response {
    serve_script(&ctx, peer, &headers, PREPARE_SCRIPTS[0], SETUP_SCRIPT).await
}

/// `GET /api/winrm/prepare/undo_winrm_https.ps1` (Admin)
pub async fn undo_script(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap) -> Response {
    serve_script(&ctx, peer, &headers, PREPARE_SCRIPTS[1], UNDO_SCRIPT).await
}

/// The repository file as it is (no template, nothing filled in), with an audit line per download.
async fn serve_script(ctx: &AppContext, peer: SocketAddr, headers: &HeaderMap, name: &'static str, bytes: &'static [u8]) -> Response {
    let user = current_user(ctx, peer, headers, "/api/winrm/prepare").await;
    let ip = crate::firewall::client_ip(peer.ip(), headers);
    ctx.audit.record("WINRM_SCRIPT_DOWNLOADED", &format!("{name} downloaded to prepare a Windows PC (by '{user}')"), &ip);
    (
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8".to_string()), (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{name}\""))],
        bytes,
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    #[test]
    fn host_input_is_validated() {
        let ok = parse_host(&map(json!({ "host": "pc-01.lan", "username": "omnia", "password": "p w" })), true).unwrap();
        assert_eq!((ok.name.as_str(), ok.port, ok.password.as_deref()), ("pc-01.lan", 5986, Some("p w")));
        assert_eq!(parse_host(&map(json!({ "host": "https://pc/x", "username": "u", "password": "p" })), true), Err("invalid_host"));
        assert_eq!(parse_host(&map(json!({ "host": "pc", "username": "u" })), true), Err("password_required"));
        assert!(parse_host(&map(json!({ "host": "pc", "username": "u" })), false).unwrap().password.is_none());
        assert_eq!(parse_host(&map(json!({ "host": "pc", "username": "u", "password": "p", "port": 70000 })), true), Err("invalid_port"));
        assert_eq!(parse_host(&map(json!({ "host": "pc", "username": "u", "password": "p", "cert_sha256": "abc" })), true), Err("invalid_fingerprint"));
        let pinned = parse_host(&map(json!({ "host": "pc", "username": "u", "password": "p", "cert_sha256": "AB:".repeat(31) + "AB" })), true).unwrap();
        assert_eq!(pinned.cert_sha256, Some(Some("ab".repeat(32))));
        let unpinned = parse_host(&map(json!({ "host": "pc", "username": "u", "cert_sha256": "" })), false).unwrap();
        assert_eq!(unpinned.cert_sha256, Some(None));
    }
}
