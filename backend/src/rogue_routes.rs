// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! `/api/rogue/*`: the unauthorized devices the neighbour-table watch found (rogue_watch.rs),
//! its settings, and the person's decisions. Reads are open to every role with the network
//! area; writes are Admin (access_control's default for writes).
//!
//! "Register" and "quarantine" are the Autopilot proposals the watch wrote: the frontend
//! confirms them through `/api/automations/log/:id/confirm`, so the existing handlers (with their
//! refusals) do the work. `propose` writes them again when they lapsed. "Ignore" marks the MAC:
//! it never alerts again.
//!
//! Hostname and vendor are attacker data: returned as stored (cleaned and cut), escaped by the
//! frontend.

use crate::auth_routes::detail;
use crate::context::AppContext;
use crate::db_json::row_to_object;
use crate::device_triage::normalize_mac;
use crate::py_compat::internal_server_error;
use crate::rogue_watch::{self, Neighbour};
use crate::security_routes::current_user;
use crate::util_time::now_secs;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::SocketAddr;

const DEFAULT_LIMIT: i64 = 200;
const MAX_LIMIT: i64 = 500;

async fn settings_json(ctx: &AppContext) -> Value {
    let cfg = rogue_watch::config(ctx).await;
    json!({
        "enabled": cfg.enabled,
        "interval_secs": cfg.interval_secs,
        "min_interval_secs": rogue_watch::MIN_INTERVAL_SECS,
        "max_interval_secs": rogue_watch::MAX_INTERVAL_SECS,
        "env_enabled": rogue_watch::env_enabled(),
        "lite": ctx.settings.lite,
        "caps": rogue_watch::caps(ctx.settings.lite),
        "baseline_at": rogue_watch::baseline_at(&ctx.pool).await,
        "last_cycle": rogue_watch::last_cycle(),
    })
}

/// `GET /api/rogue/settings`
pub async fn get_settings(State(ctx): State<AppContext>) -> Response {
    Json(settings_json(&ctx).await).into_response()
}

/// What a `PUT` may change, validated: `enabled` a boolean, `interval_secs` an integer 30-60.
pub fn parse_settings(body: &[u8]) -> Result<(Option<bool>, Option<u32>), &'static str> {
    let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(body) else {
        return Err("body must be a JSON object");
    };
    let enabled = match map.get("enabled") {
        None => None,
        Some(Value::Bool(b)) => Some(*b),
        Some(_) => return Err("enabled must be true or false"),
    };
    let interval = match map.get("interval_secs") {
        None => None,
        Some(v) => match v.as_u64().filter(|n| (rogue_watch::MIN_INTERVAL_SECS.into()..=rogue_watch::MAX_INTERVAL_SECS.into()).contains(n)) {
            Some(n) => Some(n as u32),
            None => return Err("interval_secs must be an integer from 30 to 60"),
        },
    };
    Ok((enabled, interval))
}

/// `PUT /api/rogue/settings` (Admin): `{"enabled": bool, "interval_secs": 30..60}`, both optional.
pub async fn put_settings(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    let (enabled, interval) = match parse_settings(&body) {
        Ok(parsed) => parsed,
        Err(message) => return detail(StatusCode::BAD_REQUEST, message),
    };
    let user = current_user(&ctx, peer, &headers, "/api/rogue/settings").await;
    let mut writes = Vec::new();
    if let Some(enabled) = enabled {
        writes.push((rogue_watch::ENABLED_KEY, enabled.to_string()));
    }
    if let Some(interval) = interval {
        writes.push((rogue_watch::INTERVAL_KEY, interval.to_string()));
    }
    for (key, value) in writes {
        if let Err(e) = rogue_watch::store_setting(&ctx.pool, key, &value).await {
            tracing::error!("{key} not saved: {e}");
            return internal_server_error();
        }
    }
    tracing::info!("rogue watch settings changed by {user}: enabled={enabled:?} interval={interval:?}");
    Json(settings_json(&ctx).await).into_response()
}

/// The status of an Autopilot entry, `None` when it is gone.
async fn entry_status(ctx: &AppContext, id: Option<i64>) -> Option<String> {
    sqlx::query_scalar("SELECT status FROM automation_log WHERE id = ?").bind(id?).fetch_optional(&ctx.pool).await.ok().flatten()
}

async fn device_rows(ctx: &AppContext, limit: i64) -> Result<Vec<Value>, sqlx::Error> {
    rogue_watch::ensure_table(&ctx.pool).await?;
    let quarantine = if table_exists(ctx, "Quarantined_Devices").await? {
        "EXISTS(SELECT 1 FROM Quarantined_Devices q WHERE UPPER(TRIM(q.mac_address)) = r.mac OR q.ip_address = r.ip)"
    } else {
        "0"
    };
    let sql = format!(
        "SELECT r.mac, r.ip, r.vendor, r.hostname, r.risk, r.randomised, r.first_seen, r.last_seen, r.alerted_at, r.alert_count, \
         r.status, r.muted, r.threat_id, r.switch_port, r.register_entry, r.quarantine_entry, r.ignored_by, r.ignored_at, \
         EXISTS(SELECT 1 FROM Asset_Hardware a WHERE UPPER(TRIM(a.MAC_Address)) = r.mac) AS registered, {quarantine} AS quarantined \
         FROM rogue_devices r ORDER BY r.last_seen DESC LIMIT ?"
    );
    let rows = sqlx::query(&sql).bind(limit).fetch_all(&ctx.pool).await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        let mut device = Value::Object(row_to_object(row));
        for key in ["randomised", "muted", "registered", "quarantined"] {
            device[key] = json!(device[key].as_i64().unwrap_or(0) != 0);
        }
        for (key, status) in [("register_entry", "register_status"), ("quarantine_entry", "quarantine_status")] {
            device[status] = json!(entry_status(ctx, device[key].as_i64()).await);
        }
        out.push(device);
    }
    Ok(out)
}

async fn table_exists(ctx: &AppContext, table: &str) -> Result<bool, sqlx::Error> {
    let found: Option<i64> = sqlx::query_scalar("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?").bind(table).fetch_optional(&ctx.pool).await?;
    Ok(found.is_some())
}

/// `GET /api/rogue/devices?limit=` (newest sighting first, at most 500).
pub async fn list_devices(State(ctx): State<AppContext>, Query(params): Query<HashMap<String, String>>) -> Response {
    let limit = params.get("limit").and_then(|l| l.trim().parse::<i64>().ok()).unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT);
    match device_rows(&ctx, limit).await {
        Ok(devices) => Json(json!({ "status": "success", "settings": settings_json(&ctx).await, "count": devices.len(), "devices": devices })).into_response(),
        Err(e) => {
            tracing::error!("rogue devices not readable: {e}");
            internal_server_error()
        }
    }
}

struct Row {
    ip: String,
    vendor: String,
    hostname: String,
    threat_id: Option<i64>,
}

async fn row_of(ctx: &AppContext, raw: &str) -> Result<(String, Row), Response> {
    let Some(mac) = normalize_mac(raw) else {
        return Err(detail(StatusCode::UNPROCESSABLE_ENTITY, "invalid MAC address"));
    };
    if let Err(e) = rogue_watch::ensure_table(&ctx.pool).await {
        tracing::error!("rogue devices not readable: {e}");
        return Err(internal_server_error());
    }
    let found: Result<Option<(String, String, String, Option<i64>)>, _> =
        sqlx::query_as("SELECT ip, vendor, hostname, threat_id FROM rogue_devices WHERE mac = ?").bind(&mac).fetch_optional(&ctx.pool).await;
    match found {
        Ok(Some((ip, vendor, hostname, threat_id))) => Ok((mac, Row { ip, vendor, hostname, threat_id })),
        Ok(None) => Err(detail(StatusCode::NOT_FOUND, "unknown device")),
        Err(e) => {
            tracing::error!("rogue device not readable: {e}");
            Err(internal_server_error())
        }
    }
}

/// `POST /api/rogue/devices/:mac/ignore` (Admin): the MAC never alerts again. The answer names
/// the open proposals, which the frontend rejects through the Autopilot log.
pub async fn ignore(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(raw): Path<String>) -> Response {
    let (mac, _) = match row_of(&ctx, &raw).await {
        Ok(found) => found,
        Err(response) => return response,
    };
    let user = current_user(&ctx, peer, &headers, "/api/rogue/devices/ignore").await;
    let saved = sqlx::query("UPDATE rogue_devices SET status = 'ignored', ignored_by = ?, ignored_at = ? WHERE mac = ?")
        .bind(&user)
        .bind(now_secs())
        .bind(&mac)
        .execute(&ctx.pool)
        .await;
    if let Err(e) = saved {
        tracing::error!("rogue device not ignored: {e}");
        return internal_server_error();
    }
    tracing::info!("rogue device {mac} ignored by {user}");
    let entries: Option<(Option<i64>, Option<i64>)> =
        sqlx::query_as("SELECT register_entry, quarantine_entry FROM rogue_devices WHERE mac = ?").bind(&mac).fetch_optional(&ctx.pool).await.ok().flatten();
    let (register, quarantine) = entries.unwrap_or((None, None));
    Json(json!({ "status": "success", "mac": mac, "register_entry": register, "quarantine_entry": quarantine })).into_response()
}

/// `POST /api/rogue/devices/:mac/propose` (Admin): writes the register and quarantine proposals
/// again when none is open (they lapse after 7 days). Quarantine needs the threat still active.
pub async fn propose(State(ctx): State<AppContext>, Path(raw): Path<String>) -> Response {
    let (mac, row) = match row_of(&ctx, &raw).await {
        Ok(found) => found,
        Err(response) => return response,
    };
    let Ok(ip) = row.ip.parse() else {
        return detail(StatusCode::CONFLICT, "no usable IP address");
    };
    let n = Neighbour { ip, mac: mac.clone() };
    match write_proposals(&ctx, &n, &row).await {
        Ok((register, quarantine)) => {
            let saved = sqlx::query(
                "UPDATE rogue_devices SET register_entry = COALESCE(?, register_entry), quarantine_entry = COALESCE(?, quarantine_entry) WHERE mac = ?",
            )
            .bind(register)
            .bind(quarantine)
            .bind(&mac)
            .execute(&ctx.pool)
            .await;
            if let Err(e) = saved {
                tracing::error!("rogue device proposals not linked: {e}");
                return internal_server_error();
            }
            Json(json!({ "status": "success", "mac": mac, "register_entry": register, "quarantine_entry": quarantine })).into_response()
        }
        Err(e) => {
            tracing::error!("rogue device proposals not written: {e}");
            internal_server_error()
        }
    }
}

async fn write_proposals(ctx: &AppContext, n: &Neighbour, row: &Row) -> Result<(Option<i64>, Option<i64>), sqlx::Error> {
    let device = json!({ "mac_address": n.mac, "ip_address": row.ip, "hostname": row.hostname, "open_services": {} });
    let register = match crate::device_triage::triage(ctx, &device, None, crate::automation::AutomationLevel::Confirm).await {
        Some((_, mut entry)) => {
            entry.details["source"] = json!(rogue_watch::SOURCE);
            Some(crate::automation_log::record(ctx, entry).await?)
        }
        None => None,
    };
    let active: Option<i64> = match row.threat_id {
        Some(id) => sqlx::query_scalar("SELECT id FROM Network_Threats WHERE id = ? AND status = 'active'").bind(id).fetch_optional(&ctx.pool).await?,
        None => None,
    };
    let quarantine = match active {
        Some(id) => rogue_watch::propose_quarantine(ctx, id, n, &row.vendor, &row.hostname).await?,
        None => None,
    };
    Ok((register, quarantine))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_body_is_validated() {
        assert_eq!(parse_settings(br#"{"enabled": true, "interval_secs": 45}"#), Ok((Some(true), Some(45))));
        assert_eq!(parse_settings(br#"{}"#), Ok((None, None)));
        for bad in [&br#"{"enabled": "yes"}"#[..], br#"{"interval_secs": 29}"#, br#"{"interval_secs": 61}"#, br#"{"interval_secs": 40.5}"#, b"[]", b"nope"] {
            assert!(parse_settings(bad).is_err(), "{}", String::from_utf8_lossy(bad));
        }
    }
}
