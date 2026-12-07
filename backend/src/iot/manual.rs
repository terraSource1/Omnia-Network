// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! A person's verdict on a device (session 19h B): its category and whether it counts as IoT.
//!
//! The classifier keeps writing its own verdict (`auto_category`, `auto_is_iot`); `category` and
//! `is_iot` of `iot_devices` are the verdict in force, the person's while one is set (the only
//! place that picks is the classifier's write in `classify::store` and the two functions below).
//! So every reader of `iot_devices` (alerts, advice, vulnerability matching, the MCP tools, the
//! answers below) uses the person's verdict without knowing about it. A device the classifier never
//! saw can be confirmed too: its row is created with the person's values.
//!
//! - `PUT /api/iot/devices/:mac/category` (Admin) `{category, is_iot, ip?}` ->
//!   `{status: "saved", category, is_iot, manual: true}`;
//! - `DELETE /api/iot/devices/:mac/category` (Admin) -> `{status: "reset"}`: back to the
//!   classifier's verdict (a row it never classified is removed).
//!
//! Refusals: 4xx `{detail, code, error}` with a fixed code (`ManualError::code`).

use super::{db, probe, CATEGORIES};
use crate::context::AppContext;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::put;
use axum::{Json, Router};
use serde_json::{json, Value};
use sqlx::{SqliteConnection, SqlitePool};
use std::net::{IpAddr, SocketAddr};

/// Categories never treated as IoT, whoever decides: isolating or restarting such a device stops
/// a line, a warehouse or a ward (see `super::is_iot_category`). They go to OT or Biomedical.
pub const NEVER_IOT: [&str; 3] = ["medical", "industrial", "logistics"];

pub fn routes() -> Router<AppContext> {
    Router::new().route("/api/iot/devices/:mac/category", put(set_category).delete(reset_category))
}

#[derive(Debug)]
pub enum ManualError {
    InvalidMac,
    InvalidJson,
    InvalidCategory,
    InvalidIsIot,
    /// `is_iot: true` for a category in `NEVER_IOT`.
    CategoryNotIot,
    InvalidIp,
    NotFound,
    Storage(sqlx::Error),
}

impl ManualError {
    /// The fixed refusal code.
    pub fn code(&self) -> &'static str {
        match self {
            ManualError::InvalidMac => "invalid_mac",
            ManualError::InvalidJson => "invalid_json",
            ManualError::InvalidCategory => "invalid_category",
            ManualError::InvalidIsIot => "invalid_is_iot",
            ManualError::CategoryNotIot => "category_not_iot",
            ManualError::InvalidIp => "invalid_ip",
            ManualError::NotFound => "not_found",
            ManualError::Storage(_) => "storage",
        }
    }

    fn status(&self) -> StatusCode {
        match self {
            ManualError::NotFound => StatusCode::NOT_FOUND,
            ManualError::Storage(_) => StatusCode::INTERNAL_SERVER_ERROR,
            _ => StatusCode::BAD_REQUEST,
        }
    }
}

impl From<sqlx::Error> for ManualError {
    fn from(e: sqlx::Error) -> Self {
        ManualError::Storage(e)
    }
}

impl IntoResponse for ManualError {
    fn into_response(self) -> Response {
        if let ManualError::Storage(e) = &self {
            tracing::warn!("IoT manual verdict storage error: {e}");
        }
        let code = self.code();
        (self.status(), Json(json!({ "detail": code, "code": code, "error": code }))).into_response()
    }
}

/// The verdict saved by `confirm`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Confirmed {
    /// The MAC as stored (upper case, colons).
    pub mac: String,
    pub category: String,
    pub is_iot: bool,
    /// The row did not exist (the classifier never saw the device).
    pub created: bool,
}

/// What `reset` did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reset {
    /// The classifier's verdict is in force again (also when there was no manual verdict).
    Restored,
    /// The row only held the person's verdict (never classified): removed.
    Removed,
}

/// The verdict in force for one device, with the classifier's beside it.
#[derive(Debug, Clone, PartialEq)]
pub struct Verdict {
    pub mac: String,
    pub ip: String,
    pub category: String,
    pub is_iot: bool,
    /// A person gave `category` and `is_iot`.
    pub manual: bool,
    pub auto_category: String,
    pub auto_is_iot: bool,
    pub vendor: String,
    pub model: String,
    /// The classifier's confidence, 0..100.
    pub confidence: i64,
    pub evidence_json: String,
}

/// Checks a verdict: a known category, and never IoT for the categories of `NEVER_IOT`.
pub fn check_verdict(category: &str, is_iot: bool) -> Result<(), ManualError> {
    if !CATEGORIES.contains(&category) {
        return Err(ManualError::InvalidCategory);
    }
    if is_iot && NEVER_IOT.contains(&category) {
        return Err(ManualError::CategoryNotIot);
    }
    Ok(())
}

/// An optional address: empty is none, anything else must be an IP address.
fn parse_ip(raw: Option<&str>) -> Result<Option<String>, ManualError> {
    match raw.map(str::trim) {
        None | Some("") => Ok(None),
        Some(text) => text.parse::<IpAddr>().map(|ip| Some(ip.to_string())).map_err(|_| ManualError::InvalidIp),
    }
}

/// Saves a person's verdict on `mac` (any common MAC form). `ip` is used only when the row is
/// created or has no address yet; without it the address of the latest LAN scan is taken.
pub async fn confirm(pool: &SqlitePool, mac: &str, ip: Option<&str>, category: &str, is_iot: bool, by: &str) -> Result<Confirmed, ManualError> {
    let mac = probe::normalize_mac(mac).ok_or(ManualError::InvalidMac)?;
    check_verdict(category, is_iot)?;
    let ip = match parse_ip(ip)? {
        Some(ip) => ip,
        None => super::routes::last_scan_hosts(pool).await.into_iter().find(|h| h.mac == mac).map(|h| h.ip).unwrap_or_default(),
    };
    db::ensure_manual_columns(pool).await?;
    let mut conn = pool.acquire().await?;
    confirm_in(&mut conn, &mac, &ip, category, is_iot, by).await
}

/// `confirm` on a connection or inside a transaction (`&mut *tx`), with the address given (may be
/// empty). Call `db::ensure_manual_columns(pool)` before the transaction starts.
pub async fn confirm_in(conn: &mut SqliteConnection, mac: &str, ip: &str, category: &str, is_iot: bool, by: &str) -> Result<Confirmed, ManualError> {
    let mac = probe::normalize_mac(mac).ok_or(ManualError::InvalidMac)?;
    check_verdict(category, is_iot)?;
    let ip = parse_ip(Some(ip))?.unwrap_or_default();
    let now = crate::util_time::now_iso();
    let stored: Option<String> = sqlx::query_scalar("SELECT mac FROM iot_devices WHERE UPPER(mac) = ? LIMIT 1").bind(&mac).fetch_optional(&mut *conn).await?;
    let (stored, created) = match stored {
        Some(stored) => (stored, false),
        None => {
            // the classifier never saw it: its own verdict is "unknown, not IoT" until it does
            let inserted = sqlx::query(
                "INSERT INTO iot_devices (mac, ip, category, is_iot, first_seen, auto_category, auto_is_iot) VALUES (?, ?, 'unknown', 0, ?, 'unknown', 0) \
                 ON CONFLICT (mac) DO NOTHING",
            )
            .bind(&mac)
            .bind(&ip)
            .bind(&now)
            .execute(&mut *conn)
            .await?;
            (mac.clone(), inserted.rows_affected() == 1)
        }
    };
    // SET reads the old row: the classifier's verdict is kept in auto_* before it is replaced
    sqlx::query(
        "UPDATE iot_devices SET auto_category = COALESCE(auto_category, category), auto_is_iot = COALESCE(auto_is_iot, is_iot), \
         category = ?, is_iot = ?, manual_category = ?, manual_is_iot = ?, manual_by = ?, manual_at = ?, \
         ip = CASE WHEN ip = '' THEN ? ELSE ip END WHERE mac = ?",
    )
    .bind(category)
    .bind(is_iot)
    .bind(category)
    .bind(is_iot)
    .bind(by)
    .bind(&now)
    .bind(&ip)
    .bind(&stored)
    .execute(&mut *conn)
    .await?;
    Ok(Confirmed { mac: stored, category: category.to_string(), is_iot, created })
}

/// Drops the person's verdict on `mac`: the classifier's is in force again. `NotFound` when
/// Omnia has no row for the device.
pub async fn reset(pool: &SqlitePool, mac: &str) -> Result<Reset, ManualError> {
    let mac = probe::normalize_mac(mac).ok_or(ManualError::InvalidMac)?;
    if !db::schema_present(pool).await? {
        return Err(ManualError::NotFound);
    }
    db::ensure_manual_columns(pool).await?;
    let mut conn = pool.acquire().await?;
    reset_in(&mut conn, &mac).await
}

/// `reset` on a connection or inside a transaction; call `db::ensure_manual_columns(pool)` first.
pub async fn reset_in(conn: &mut SqliteConnection, mac: &str) -> Result<Reset, ManualError> {
    let mac = probe::normalize_mac(mac).ok_or(ManualError::InvalidMac)?;
    let row: Option<(String, bool, bool)> =
        sqlx::query_as("SELECT mac, manual_category IS NOT NULL, last_classified IS NULL FROM iot_devices WHERE UPPER(mac) = ? LIMIT 1").bind(&mac).fetch_optional(&mut *conn).await?;
    let Some((stored, manual, never_classified)) = row else { return Err(ManualError::NotFound) };
    if manual && never_classified {
        sqlx::query("DELETE FROM iot_devices WHERE mac = ?").bind(&stored).execute(&mut *conn).await?;
        return Ok(Reset::Removed);
    }
    sqlx::query(
        "UPDATE iot_devices SET category = COALESCE(auto_category, category), is_iot = COALESCE(auto_is_iot, is_iot), \
         manual_category = NULL, manual_is_iot = NULL, manual_by = NULL, manual_at = NULL WHERE mac = ?",
    )
    .bind(&stored)
    .execute(&mut *conn)
    .await?;
    Ok(Reset::Restored)
}

/// The verdict in force for `mac`, `None` when Omnia has no row for it.
pub async fn verdict(pool: &SqlitePool, mac: &str) -> Result<Option<Verdict>, ManualError> {
    let mac = probe::normalize_mac(mac).ok_or(ManualError::InvalidMac)?;
    if !db::schema_present(pool).await? {
        return Ok(None);
    }
    db::ensure_manual_columns(pool).await?;
    type Row = (String, String, String, bool, bool, String, bool, String, String, i64, String);
    let row: Option<Row> = sqlx::query_as(
        "SELECT mac, ip, category, is_iot, manual_category IS NOT NULL, COALESCE(auto_category, category), COALESCE(auto_is_iot, is_iot), \
         vendor, model, confidence, evidence_json FROM iot_devices WHERE UPPER(mac) = ? LIMIT 1",
    )
    .bind(&mac)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|(mac, ip, category, is_iot, manual, auto_category, auto_is_iot, vendor, model, confidence, evidence_json)| Verdict {
        mac,
        ip,
        category,
        is_iot,
        manual,
        auto_category,
        auto_is_iot,
        vendor,
        model,
        confidence,
        evidence_json,
    }))
}

/// `(category, is_iot, ip)` of a PUT body.
fn parse_body(body: &[u8]) -> Result<(String, bool, Option<String>), ManualError> {
    let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(body) else { return Err(ManualError::InvalidJson) };
    let category = map.get("category").and_then(Value::as_str).ok_or(ManualError::InvalidCategory)?.to_string();
    let is_iot = map.get("is_iot").and_then(Value::as_bool).ok_or(ManualError::InvalidIsIot)?;
    let ip = match map.get("ip") {
        None | Some(Value::Null) => None,
        Some(Value::String(ip)) => Some(ip.clone()),
        Some(_) => return Err(ManualError::InvalidIp),
    };
    Ok((category, is_iot, ip))
}

/// `PUT /api/iot/devices/:mac/category` (Admin)
async fn set_category(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(raw): Path<String>, body: Bytes) -> Response {
    if probe::normalize_mac(&raw).is_none() {
        return ManualError::InvalidMac.into_response();
    }
    let (category, is_iot, ip) = match parse_body(&body) {
        Ok(parsed) => parsed,
        Err(e) => return e.into_response(),
    };
    let user = crate::security_routes::current_user(&ctx, peer, &headers, "/api/iot/devices").await;
    match confirm(&ctx.pool, &raw, ip.as_deref(), &category, is_iot, &user).await {
        Ok(saved) => {
            // the MAC is normalised and the category one of the fixed list: safe to log
            let text = format!("Device {}: category set by hand to {} (IoT: {}) by '{user}'", saved.mac, saved.category, saved.is_iot);
            ctx.audit.record("IOT_CATEGORY_SET", &text, &crate::firewall::client_ip(peer.ip(), &headers));
            Json(json!({ "status": "saved", "category": saved.category, "is_iot": saved.is_iot, "manual": true })).into_response()
        }
        Err(e) => e.into_response(),
    }
}

/// `DELETE /api/iot/devices/:mac/category` (Admin)
async fn reset_category(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(raw): Path<String>) -> Response {
    match reset(&ctx.pool, &raw).await {
        Ok(_) => {
            let user = crate::security_routes::current_user(&ctx, peer, &headers, "/api/iot/devices").await;
            let mac = probe::normalize_mac(&raw).unwrap_or_default();
            let text = format!("Device {mac}: category set by hand removed by '{user}'");
            ctx.audit.record("IOT_CATEGORY_RESET", &text, &crate::firewall::client_ip(peer.ip(), &headers));
            Json(json!({ "status": "reset" })).into_response()
        }
        Err(e) => e.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verdicts_are_checked() {
        assert!(check_verdict("camera", true).is_ok());
        assert!(check_verdict("computer", false).is_ok());
        assert!(check_verdict("unknown", true).is_ok());
        assert_eq!(check_verdict("toaster", true).unwrap_err().code(), "invalid_category");
        for category in NEVER_IOT {
            assert!(CATEGORIES.contains(&category));
            assert_eq!(check_verdict(category, true).unwrap_err().code(), "category_not_iot");
            assert!(check_verdict(category, false).is_ok());
        }
    }

    #[test]
    fn bodies_are_checked() {
        assert_eq!(parse_body(br#"{"category": "camera", "is_iot": true}"#).unwrap(), ("camera".into(), true, None));
        assert_eq!(parse_body(br#"{"category": "nas", "is_iot": false, "ip": "10.0.0.5"}"#).unwrap().2.as_deref(), Some("10.0.0.5"));
        for (body, code) in [
            (&b"x"[..], "invalid_json"),
            (b"[]", "invalid_json"),
            (br#"{"is_iot": true}"#, "invalid_category"),
            (br#"{"category": 3, "is_iot": true}"#, "invalid_category"),
            (br#"{"category": "camera"}"#, "invalid_is_iot"),
            (br#"{"category": "camera", "is_iot": "yes"}"#, "invalid_is_iot"),
            (br#"{"category": "camera", "is_iot": true, "ip": 5}"#, "invalid_ip"),
        ] {
            assert_eq!(parse_body(body).unwrap_err().code(), code, "{}", String::from_utf8_lossy(body));
        }
        assert_eq!(parse_ip(Some("nope")).unwrap_err().code(), "invalid_ip");
        assert_eq!(parse_ip(Some(" ")).unwrap(), None);
    }
}
