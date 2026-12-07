// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! `/api/snmp/*`. Reads are open to the network area at Read level; every write is Admin (the
//! default of `access_control::required_level`). Secrets are write-only: the API answers
//! `{"set": true}` and never the value, and they are never logged.
//!
//! - `GET /api/snmp/devices`, `POST` (create); `PUT`/`DELETE /api/snmp/devices/:id`;
//!   `POST /api/snmp/devices/:id/poll` (read the device now)
//! - `GET /api/snmp/templates`: the built-in templates and the files refused by the manifest
//! - `GET`/`PUT /api/snmp/settings`: polling and trap switches, interval, trap allow-list,
//!   optional trap community
//! - `GET /api/snmp/traps?limit=`; `GET /api/snmp/mac-ports?device_id=`
//!
//! Refusals are `{"detail": <English text>, "code": <fixed code>}`; the UI shows
//! `snmp.error.<code>`.

use super::store::{self, DeviceFields};
use super::templates;
use super::usm::{AuthProto, MIN_PASSWORD_LEN};
use super::{poller, trap};
use crate::context::AppContext;
use crate::secret_box;
use crate::security_routes::current_user;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};

pub(super) const MAX_NAME_CHARS: usize = 64;
const MAX_COMMUNITY_CHARS: usize = 64;
const MAX_USER_CHARS: usize = 32;
const MAX_PASSWORD_CHARS: usize = 64;
const MAX_TRAPS: i64 = 500;
const DEFAULT_TRAPS: i64 = 100;
const MAX_MAC_ROWS: i64 = 1000;
/// A manual poll of one device at most this often.
const MANUAL_POLL_GAP_SECS: f64 = 10.0;

fn refused(status: StatusCode, text: &str, code: &str) -> Response {
    (status, Json(json!({ "detail": text, "code": code }))).into_response()
}

fn storage_error(e: sqlx::Error) -> Response {
    tracing::warn!("SNMP storage error: {e}");
    refused(StatusCode::INTERNAL_SERVER_ERROR, "Storage error", "storage")
}

fn parse_json(body: &Bytes) -> Result<serde_json::Map<String, Value>, Response> {
    match serde_json::from_slice::<Value>(body) {
        Ok(Value::Object(map)) => Ok(map),
        _ => Err(refused(StatusCode::BAD_REQUEST, "A JSON object is required", "bad_json")),
    }
}

fn parse_id(raw: &str) -> Result<i64, Response> {
    crate::util_parse::int_path("id", raw)
}

fn text_field(input: &serde_json::Map<String, Value>, name: &str) -> Option<String> {
    input.get(name).and_then(Value::as_str).map(|s| s.trim().to_string())
}

fn bool_field(input: &serde_json::Map<String, Value>, name: &str, default: bool) -> Result<bool, Response> {
    match input.get(name) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(b)) => Ok(*b),
        _ => Err(refused(StatusCode::BAD_REQUEST, "Expected true or false", "bad_bool")),
    }
}

/// An address Omnia may poll: not unspecified, multicast or the limited broadcast.
pub(super) fn pollable(ip: IpAddr) -> bool {
    !ip.is_unspecified() && !ip.is_multicast() && ip != IpAddr::from([255, 255, 255, 255])
}

fn secret(input: &serde_json::Map<String, Value>, name: &str, min: usize, max: usize, code: &str) -> Result<Option<String>, Response> {
    match input.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if s.is_empty() => Ok(None),
        Some(Value::String(s)) if s.chars().count() >= min && s.chars().count() <= max && !s.chars().any(char::is_control) => Ok(Some(s.clone())),
        _ => Err(refused(StatusCode::BAD_REQUEST, "Invalid secret length or characters", code)),
    }
}

/// Validated fields; `existing` is the stored row on update (its secrets may be kept).
fn device_fields(input: &serde_json::Map<String, Value>, existing: Option<&store::DeviceRow>, set: &templates::TemplateSet) -> Result<DeviceFields, Response> {
    let name: String = text_field(input, "name").unwrap_or_default().chars().filter(|c| !c.is_control()).take(MAX_NAME_CHARS + 1).collect();
    if name.is_empty() || name.chars().count() > MAX_NAME_CHARS {
        return Err(refused(StatusCode::BAD_REQUEST, "Name is required (at most 64 characters)", "bad_name"));
    }
    let ip = match text_field(input, "ip").and_then(|s| s.parse::<IpAddr>().ok()) {
        Some(ip) if pollable(ip) => ip,
        _ => return Err(refused(StatusCode::BAD_REQUEST, "A valid IP address is required", "bad_ip")),
    };
    let port = match input.get("port") {
        None | Some(Value::Null) => 161,
        Some(v) => match v.as_i64() {
            Some(p) if (1..=65535).contains(&p) => p,
            _ => return Err(refused(StatusCode::BAD_REQUEST, "Port must be 1-65535", "bad_port")),
        },
    };
    let version = text_field(input, "version").unwrap_or_else(|| "v2c".into());
    let template_override = match input.get("template_override") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if s.is_empty() || s == "auto" => None,
        Some(Value::String(s)) => match set.get(s) {
            Some(t) if !t.addon => Some(t.id.clone()),
            _ => return Err(refused(StatusCode::BAD_REQUEST, "Unknown template", "bad_template")),
        },
        _ => return Err(refused(StatusCode::BAD_REQUEST, "Unknown template", "bad_template")),
    };
    let mac_table = bool_field(input, "mac_table", true)?;
    let enabled = bool_field(input, "enabled", true)?;
    let has_community = existing.is_some_and(|d| !d.community_enc.is_empty());
    let has_auth = existing.is_some_and(|d| !d.v3_auth_enc.is_empty());
    let has_priv = existing.is_some_and(|d| !d.v3_priv_enc.is_empty());
    let sealed = |s: Option<String>| s.map(|s| secret_box::seal(&s));
    let mut fields = DeviceFields {
        name,
        ip: ip.to_string(),
        port,
        version: version.clone(),
        community_enc: None,
        v3_user: String::new(),
        v3_auth_proto: "sha".into(),
        v3_auth_enc: None,
        v3_priv_enc: None,
        template_override,
        mac_table,
        enabled,
    };
    match version.as_str() {
        "v2c" => {
            let community = secret(input, "community", 1, MAX_COMMUNITY_CHARS, "bad_community")?;
            if community.is_none() && !has_community {
                return Err(refused(StatusCode::BAD_REQUEST, "A community is required", "bad_community"));
            }
            fields.community_enc = sealed(community);
            // the other version's secrets are not kept
            fields.v3_auth_enc = Some(String::new());
            fields.v3_priv_enc = Some(String::new());
        }
        "v3" => {
            let user = text_field(input, "v3_user").unwrap_or_default();
            if user.is_empty() || user.chars().count() > MAX_USER_CHARS || !user.chars().all(|c| c.is_ascii_graphic()) {
                return Err(refused(StatusCode::BAD_REQUEST, "A v3 user name is required (at most 32 characters)", "bad_user"));
            }
            let auth = text_field(input, "v3_auth_proto").as_deref().and_then(AuthProto::parse).ok_or_else(|| refused(StatusCode::BAD_REQUEST, "Authentication must be sha or sha256", "bad_auth_proto"))?;
            if let Some(p) = text_field(input, "v3_priv_proto").filter(|p| !p.is_empty()) {
                if !p.eq_ignore_ascii_case("aes128") && !p.eq_ignore_ascii_case("aes") {
                    return Err(refused(StatusCode::BAD_REQUEST, "Privacy must be aes128", "bad_priv_proto"));
                }
            }
            let auth_pw = secret(input, "v3_auth_password", MIN_PASSWORD_LEN, MAX_PASSWORD_CHARS, "bad_auth_password")?;
            let priv_pw = secret(input, "v3_priv_password", MIN_PASSWORD_LEN, MAX_PASSWORD_CHARS, "bad_priv_password")?;
            let was_v3 = existing.is_some_and(|d| d.version == "v3");
            if auth_pw.is_none() && !(was_v3 && has_auth) {
                return Err(refused(StatusCode::BAD_REQUEST, "The authentication password is required (8-64 characters)", "bad_auth_password"));
            }
            if priv_pw.is_none() && !(was_v3 && has_priv) {
                return Err(refused(StatusCode::BAD_REQUEST, "The privacy password is required (8-64 characters)", "bad_priv_password"));
            }
            fields.v3_user = user;
            fields.v3_auth_proto = auth.name().into();
            fields.v3_auth_enc = sealed(auth_pw);
            fields.v3_priv_enc = sealed(priv_pw);
            fields.community_enc = Some(String::new());
        }
        _ => return Err(refused(StatusCode::BAD_REQUEST, "Version must be v2c or v3", "bad_version")),
    }
    Ok(fields)
}

fn audit(ctx: &AppContext, peer: SocketAddr, event: &str, details: String) {
    ctx.audit.record(event, &details, &peer.ip().to_string());
}

async fn duplicate(ctx: &AppContext, fields: &DeviceFields, except: Option<i64>) -> Result<bool, sqlx::Error> {
    let found: Option<i64> = sqlx::query_scalar("SELECT id FROM snmp_devices WHERE ip = ? AND port = ? AND id != ? LIMIT 1")
        .bind(&fields.ip)
        .bind(fields.port)
        .bind(except.unwrap_or(-1))
        .fetch_optional(&ctx.pool)
        .await?;
    Ok(found.is_some())
}

pub async fn list_devices(State(ctx): State<AppContext>) -> Response {
    match store::list_devices(&ctx.pool).await {
        Ok(rows) => Json(json!({ "devices": rows.iter().map(store::DeviceRow::public_json).collect::<Vec<_>>(), "max_devices": store::max_devices(ctx.settings.lite) })).into_response(),
        Err(e) => storage_error(e),
    }
}

pub async fn create_device(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    let input = match parse_json(&body) {
        Ok(i) => i,
        Err(r) => return r,
    };
    let set = templates::current(&ctx.settings.project_root);
    let fields = match device_fields(&input, None, &set) {
        Ok(f) => f,
        Err(r) => return r,
    };
    match store::device_count(&ctx.pool).await {
        Ok(n) if n >= store::max_devices(ctx.settings.lite) => return refused(StatusCode::BAD_REQUEST, "Device limit reached", "too_many_devices"),
        Ok(_) => {}
        Err(e) => return storage_error(e),
    }
    match duplicate(&ctx, &fields, None).await {
        Ok(true) => return refused(StatusCode::BAD_REQUEST, "This address and port are already registered", "duplicate"),
        Ok(false) => {}
        Err(e) => return storage_error(e),
    }
    let id = match store::insert_device(&ctx.pool, &fields).await {
        Ok(id) => id,
        Err(e) => return storage_error(e),
    };
    let user = current_user(&ctx, peer, &headers, "/api/snmp/devices").await;
    audit(&ctx, peer, "SNMP_DEVICE_ADDED", format!("SNMP device {id} ({} {}) added by {user}", fields.ip, fields.version));
    trap::WAKE.notify_waiters();
    match store::device(&ctx.pool, id).await {
        Ok(Some(row)) => (StatusCode::CREATED, Json(row.public_json())).into_response(),
        Ok(None) => refused(StatusCode::NOT_FOUND, "Device not found", "not_found"),
        Err(e) => storage_error(e),
    }
}

pub async fn update_device(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(raw): Path<String>, body: Bytes) -> Response {
    let id = match parse_id(&raw) {
        Ok(id) => id,
        Err(r) => return r,
    };
    let input = match parse_json(&body) {
        Ok(i) => i,
        Err(r) => return r,
    };
    let existing = match store::device(&ctx.pool, id).await {
        Ok(Some(row)) => row,
        Ok(None) => return refused(StatusCode::NOT_FOUND, "Device not found", "not_found"),
        Err(e) => return storage_error(e),
    };
    let set = templates::current(&ctx.settings.project_root);
    let fields = match device_fields(&input, Some(&existing), &set) {
        Ok(f) => f,
        Err(r) => return r,
    };
    match duplicate(&ctx, &fields, Some(id)).await {
        Ok(true) => return refused(StatusCode::BAD_REQUEST, "This address and port are already registered", "duplicate"),
        Ok(false) => {}
        Err(e) => return storage_error(e),
    }
    if let Err(e) = store::update_device(&ctx.pool, id, &fields).await {
        return storage_error(e);
    }
    poller::forget_device(id);
    let user = current_user(&ctx, peer, &headers, "/api/snmp/devices").await;
    audit(&ctx, peer, "SNMP_DEVICE_CHANGED", format!("SNMP device {id} ({} {}) changed by {user}", fields.ip, fields.version));
    trap::WAKE.notify_waiters();
    match store::device(&ctx.pool, id).await {
        Ok(Some(row)) => Json(row.public_json()).into_response(),
        Ok(None) => refused(StatusCode::NOT_FOUND, "Device not found", "not_found"),
        Err(e) => storage_error(e),
    }
}

pub async fn delete_device(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(raw): Path<String>) -> Response {
    let id = match parse_id(&raw) {
        Ok(id) => id,
        Err(r) => return r,
    };
    match store::delete_device(&ctx.pool, id).await {
        Ok(true) => {
            poller::forget_device(id);
            let user = current_user(&ctx, peer, &headers, "/api/snmp/devices").await;
            audit(&ctx, peer, "SNMP_DEVICE_REMOVED", format!("SNMP device {id} removed by {user}"));
            trap::WAKE.notify_waiters();
            Json(json!({ "deleted": id })).into_response()
        }
        Ok(false) => refused(StatusCode::NOT_FOUND, "Device not found", "not_found"),
        Err(e) => storage_error(e),
    }
}

pub async fn poll_now(State(ctx): State<AppContext>, Path(raw): Path<String>) -> Response {
    let id = match parse_id(&raw) {
        Ok(id) => id,
        Err(r) => return r,
    };
    let device = match store::device(&ctx.pool, id).await {
        Ok(Some(row)) => row,
        Ok(None) => return refused(StatusCode::NOT_FOUND, "Device not found", "not_found"),
        Err(e) => return storage_error(e),
    };
    if device.last_poll_at.is_some_and(|at| crate::util_time::now_secs() - at < MANUAL_POLL_GAP_SECS) {
        return refused(StatusCode::TOO_MANY_REQUESTS, "This device was read a few seconds ago", "too_soon");
    }
    let set = templates::current(&ctx.settings.project_root);
    let status = poller::poll_device(&ctx.pool, &set, ctx.settings.lite, &device).await;
    match store::device(&ctx.pool, id).await {
        Ok(Some(row)) => Json(json!({ "status": status, "device": row.public_json() })).into_response(),
        Ok(None) => refused(StatusCode::NOT_FOUND, "Device not found", "not_found"),
        Err(e) => storage_error(e),
    }
}

pub async fn list_templates(State(ctx): State<AppContext>) -> Response {
    let set = templates::current(&ctx.settings.project_root);
    let items: Vec<Value> = set
        .templates
        .iter()
        .map(|t| json!({ "id": t.id, "category": t.category, "addon": t.addon, "priority": t.priority, "mac_table": t.mac_table,
                         "metrics": t.metrics.iter().map(|m| m.key.clone()).collect::<Vec<_>>(), "sha256": t.sha256 }))
        .collect();
    let refused_files: Vec<Value> = set.refused.iter().map(|(file, reason)| json!({ "file": file, "reason": reason })).collect();
    Json(json!({ "templates": items, "refused": refused_files })).into_response()
}

pub async fn get_settings(State(ctx): State<AppContext>) -> Response {
    let pool = &ctx.pool;
    let community_set = store::get_setting(pool, store::TRAP_COMMUNITY_KEY).await.is_some_and(|v| !v.is_empty());
    Json(json!({
        "poll_enabled": store::flag(pool, store::POLL_ENABLED_KEY).await,
        "poll_interval": store::poll_interval(pool).await,
        "poll_interval_min": store::MIN_POLL_INTERVAL,
        "poll_interval_max": store::MAX_POLL_INTERVAL,
        "trap_enabled": store::flag(pool, store::TRAP_ENABLED_KEY).await,
        "trap_allow": store::trap_allow(pool).await,
        "trap_community": { "set": community_set },
        "trap_port": 10162,
        "trap_listening": trap::listening(),
        "trap_stats": trap::STATS.json(),
        "env": { "poller": poller::env_enabled(), "traps": trap::env_enabled() },
        "lite": ctx.settings.lite,
    }))
    .into_response()
}

pub async fn put_settings(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    let input = match parse_json(&body) {
        Ok(i) => i,
        Err(r) => return r,
    };
    let mut writes: Vec<(&str, String)> = Vec::new();
    for (field, key) in [("poll_enabled", store::POLL_ENABLED_KEY), ("trap_enabled", store::TRAP_ENABLED_KEY)] {
        if input.contains_key(field) {
            match bool_field(&input, field, false) {
                Ok(on) => writes.push((key, if on { "1" } else { "0" }.into())),
                Err(r) => return r,
            }
        }
    }
    if let Some(v) = input.get("poll_interval") {
        match v.as_i64() {
            Some(s) if (store::MIN_POLL_INTERVAL..=store::MAX_POLL_INTERVAL).contains(&s) => writes.push((store::POLL_INTERVAL_KEY, s.to_string())),
            _ => return refused(StatusCode::BAD_REQUEST, "Interval must be 60-3600 seconds", "bad_interval"),
        }
    }
    if let Some(v) = input.get("trap_allow") {
        let Some(items) = v.as_array() else { return refused(StatusCode::BAD_REQUEST, "trap_allow must be a list", "bad_allow_list") };
        let mut entries = Vec::new();
        for item in items {
            match item.as_str().map(str::trim) {
                Some("") => {}
                Some(s) => entries.push(s.to_string()),
                None => return refused(StatusCode::BAD_REQUEST, "trap_allow must hold IP addresses or CIDRs", "bad_allow_list"),
            }
        }
        match trap::parse_allow_list(&entries) {
            Ok(nets) => writes.push((store::TRAP_ALLOW_KEY, json!(nets.iter().map(|n| if n.prefix_len() == n.max_prefix_len() { n.addr().to_string() } else { n.to_string() }).collect::<Vec<_>>()).to_string())),
            Err(_) => return refused(StatusCode::BAD_REQUEST, "trap_allow must hold IP addresses or CIDRs", "bad_allow_list"),
        }
    }
    if input.contains_key("trap_community") {
        match input.get("trap_community") {
            Some(Value::Null) => {}
            Some(Value::String(s)) if s.is_empty() => writes.push((store::TRAP_COMMUNITY_KEY, String::new())),
            Some(Value::String(s)) if s.chars().count() <= MAX_COMMUNITY_CHARS && !s.chars().any(char::is_control) => writes.push((store::TRAP_COMMUNITY_KEY, secret_box::seal(s))),
            _ => return refused(StatusCode::BAD_REQUEST, "Invalid trap community", "bad_community"),
        }
    }
    if let Err(e) = store::ensure_tables(&ctx.pool).await {
        return storage_error(e);
    }
    for (key, value) in &writes {
        if let Err(e) = store::set_setting(&ctx.pool, key, value).await {
            return storage_error(e);
        }
    }
    let user = current_user(&ctx, peer, &headers, "/api/snmp/settings").await;
    let changed: Vec<&str> = writes.iter().map(|(k, _)| *k).collect();
    audit(&ctx, peer, "SNMP_SETTINGS_CHANGED", format!("SNMP settings {} changed by {user}", changed.join(", ")));
    poller::WAKE.notify_waiters();
    trap::WAKE.notify_waiters();
    get_settings(State(ctx)).await
}

pub async fn list_traps(State(ctx): State<AppContext>, Query(query): Query<HashMap<String, String>>) -> Response {
    let limit = query.get("limit").and_then(|l| l.parse::<i64>().ok()).unwrap_or(DEFAULT_TRAPS).clamp(1, MAX_TRAPS);
    match store::recent_traps(&ctx.pool, limit).await {
        Ok(traps) => Json(json!({ "traps": traps })).into_response(),
        Err(e) => storage_error(e),
    }
}

pub async fn list_mac_ports(State(ctx): State<AppContext>, Query(query): Query<HashMap<String, String>>) -> Response {
    let device_id = query.get("device_id").and_then(|d| d.parse::<i64>().ok());
    if let Err(e) = store::ensure_tables(&ctx.pool).await {
        return storage_error(e);
    }
    let rows: Result<Vec<(i64, String, i64, String, Option<i64>, f64)>, _> = sqlx::query_as(
        "SELECT switch_device_id, mac, port_index, port_name, vlan, seen_at FROM snmp_mac_ports WHERE (? IS NULL OR switch_device_id = ?) \
         ORDER BY switch_device_id, port_index, mac LIMIT ?",
    )
    .bind(device_id)
    .bind(device_id)
    .bind(MAX_MAC_ROWS)
    .fetch_all(&ctx.pool)
    .await;
    match rows {
        Ok(rows) => {
            let items: Vec<Value> = rows
                .into_iter()
                .map(|(sw, mac, port, name, vlan, seen)| json!({ "switch_device_id": sw, "mac": mac, "port_index": port, "port_name": name, "vlan": vlan, "seen_at": seen }))
                .collect();
            Json(json!({ "entries": items, "limit": MAX_MAC_ROWS })).into_response()
        }
        Err(e) => storage_error(e),
    }
}
