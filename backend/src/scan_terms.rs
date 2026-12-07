// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Lawful use of scans (session 20a): before the first network scan of an installation an Admin
//! confirms "Use Omnia only on networks and devices you are authorised to scan". The confirmation
//! is stored once per installation (`system_settings.scan_terms_accepted`: who, when, how) and
//! audited (`scan_terms_accepted`). Until then the scan routes in `GATED` answer
//! 409 `scan_terms_not_accepted` (the layer `gate`, inside the access check, so a session
//! without the right level still gets its 401/403 first).
//!
//! An installation that already has scan history (LAN scans, completed network scans of the
//! calendar, SNMP devices, SSH servers) counts as accepted: the server seeds the confirmation as
//! `existing_installation` once at startup (`seed_existing_installation`), so nothing that runs
//! today stops. Planned calendar items are not history (any Manager can add one), and reading the
//! status never writes it (s20t B17). Background jobs an Admin scheduled
//! (calendar, nightly scan) are not routes and are never refused here.
//!
//! Test runs (`threats::is_test_env`) count as accepted when nothing is stored, like the 2FA
//! policy; a test of the refusal stores `{"accepted": false}` explicitly.

use crate::context::AppContext;
use crate::util_time::now_iso;
use axum::extract::{Request, State};
use axum::http::{Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use sqlx::SqlitePool;

/// `system_settings` key of the confirmation.
pub const KEY: &str = "scan_terms_accepted";
/// Audit chain event of the confirmation (also of the seed on an existing installation).
pub const AUDIT_EVENT: &str = "scan_terms_accepted";
/// The refusal code of a gated route.
pub const REFUSAL: &str = "scan_terms_not_accepted";
/// How a confirmation was given: by an Admin in the dialog, or seeded from scan history.
pub const HOW_DIALOG: &str = "dialog";
pub const HOW_EXISTING: &str = "existing_installation";
/// Actor of the seeded confirmation.
const SEED_ACTOR: &str = "system";

/// The routes that start a scan (method, path with `:param` segments): LAN scanner, the subnet
/// sweeps (Admin list and the web crawler's), a scheduled scan run now, Omnia Scan, SNMP (adding and polling a device) and the SSH
/// server inventory (adding, testing and collecting a server).
pub const GATED: [(&str, &str); 11] = [
    ("POST", "/api/it-assets/scan-network"),
    ("POST", "/api/it-assets/scan-subnets/run"),
    ("POST", "/api/crawler/spider-subnet"),
    ("POST", "/api/calendar/items/:item_id/run-now"),
    ("POST", "/api/security/scan-directory"),
    ("POST", "/api/security/scan-url"),
    ("POST", "/api/snmp/devices"),
    ("POST", "/api/snmp/devices/:id/poll"),
    ("POST", "/api/host-inventory/ssh-hosts"),
    ("POST", "/api/host-inventory/ssh-hosts/:id/test"),
    ("POST", "/api/host-inventory/ssh-hosts/:id/collect"),
];

/// Queries that find a row when the installation has scanned before: scans that ran (a planned
/// calendar item, a refused or failed run and a malware scan of a local folder are not network
/// scans), and devices that only a scan route adds.
const HISTORY: [&str; 4] = [
    "SELECT 1 FROM lan_scan_history LIMIT 1",
    "SELECT 1 FROM scheduled_scan_results WHERE status = 'Completata' AND COALESCE(scan_type, '') != 'malware' LIMIT 1",
    "SELECT 1 FROM snmp_devices LIMIT 1",
    "SELECT 1 FROM ssh_hosts LIMIT 1",
];

fn matches(pattern: &str, path: &str) -> bool {
    let (mut want, mut have) = (pattern.split('/'), path.trim_end_matches('/').split('/'));
    loop {
        match (want.next(), have.next()) {
            (None, None) => return true,
            (Some(w), Some(h)) if w.starts_with(':') && !h.is_empty() => continue,
            (Some(w), Some(h)) if w == h => continue,
            _ => return false,
        }
    }
}

/// Whether `method path` starts a scan.
pub fn is_gated(method: &Method, path: &str) -> bool {
    GATED.iter().any(|(m, pattern)| method.as_str() == *m && matches(pattern, path))
}

/// The stored confirmation, `None` when there is none (or it is not readable as one).
async fn stored(pool: &SqlitePool) -> Result<Option<Value>, sqlx::Error> {
    let raw: Option<String> = sqlx::query_scalar("SELECT value FROM system_settings WHERE key = ?").bind(KEY).fetch_optional(pool).await?;
    Ok(raw.map(|r| serde_json::from_str::<Value>(&r).unwrap_or(Value::Null)))
}

async fn has_scan_history(pool: &SqlitePool) -> bool {
    for sql in HISTORY {
        // a table that does not exist yet (lazy schema) is no history
        let found: Result<Option<i64>, _> = sqlx::query_scalar(sql).fetch_optional(pool).await;
        if matches!(found, Ok(Some(_))) {
            return true;
        }
    }
    false
}

async fn store(pool: &SqlitePool, actor: &str, how: &str) -> Result<Value, sqlx::Error> {
    let record = json!({ "accepted": true, "by": actor, "at": now_iso(), "how": how });
    sqlx::query("INSERT INTO system_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
        .bind(KEY)
        .bind(record.to_string())
        .execute(pool)
        .await?;
    Ok(record)
}

/// Run once at startup: an installation with scan history and no stored answer gets the
/// confirmation `existing_installation` (audited). Never run from a request.
pub async fn seed_existing_installation(pool: &SqlitePool) {
    match stored(pool).await {
        Ok(None) => {}
        Ok(Some(_)) => return,
        Err(e) => {
            tracing::warn!("scan terms: stored answer not read: {e}");
            return;
        }
    }
    if !has_scan_history(pool).await {
        return;
    }
    match store(pool, SEED_ACTOR, HOW_EXISTING).await {
        Ok(_) => crate::audit_chain::record(pool, SEED_ACTOR, "", AUDIT_EVENT, "how=existing_installation (scan history found)").await,
        Err(e) => tracing::warn!("scan terms: existing installation not recorded: {e}"),
    }
}

/// The confirmation in force (`{accepted, by, at, how}`); read only. Not accepted:
/// `{accepted: false}`.
pub async fn status(pool: &SqlitePool) -> Result<Value, sqlx::Error> {
    match stored(pool).await? {
        Some(record) if record["accepted"] == json!(true) => return Ok(record),
        // stored but not a confirmation (tests of the refusal, a damaged value): fail closed
        Some(_) => return Ok(json!({ "accepted": false })),
        None => {}
    }
    if crate::threats::is_test_env() {
        return Ok(json!({ "accepted": true, "how": "test_run" }));
    }
    Ok(json!({ "accepted": false }))
}

pub async fn is_accepted(pool: &SqlitePool) -> bool {
    status(pool).await.map(|s| s["accepted"] == json!(true)).unwrap_or(false)
}

/// The layer in front of the routes: a gated scan route is refused until the terms are accepted.
pub async fn gate(State(ctx): State<AppContext>, req: Request, next: Next) -> Response {
    if is_gated(req.method(), req.uri().path()) && !is_accepted(&ctx.pool).await {
        return (StatusCode::CONFLICT, Json(json!({ "detail": REFUSAL }))).into_response();
    }
    next.run(req).await
}

/// `GET /api/system/scan-terms`: `{accepted, by, at, how}`.
pub async fn get_status(State(ctx): State<AppContext>) -> Response {
    match status(&ctx.pool).await {
        Ok(record) => Json(record).into_response(),
        Err(_) => crate::py_compat::internal_server_error(),
    }
}

/// `POST /api/system/scan-terms/accept` (Admin): records who confirmed and when, once.
pub async fn accept(State(ctx): State<AppContext>) -> Response {
    let current = match stored(&ctx.pool).await {
        Ok(current) => current,
        Err(_) => return crate::py_compat::internal_server_error(),
    };
    if let Some(record) = current.filter(|r| r["accepted"] == json!(true)) {
        return Json(record).into_response();
    }
    let actor = crate::audit_chain::current_actor();
    match store(&ctx.pool, &actor, HOW_DIALOG).await {
        Ok(record) => {
            crate::audit_chain::record_here(&ctx.pool, AUDIT_EVENT, "how=dialog").await;
            Json(record).into_response()
        }
        Err(_) => crate::py_compat::internal_server_error(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_scan_routes_are_gated_and_nothing_else() {
        for (method, path) in [
            (Method::POST, "/api/it-assets/scan-network"),
            (Method::POST, "/api/calendar/items/12/run-now"),
            (Method::POST, "/api/snmp/devices"),
            (Method::POST, "/api/snmp/devices/3/poll"),
            (Method::POST, "/api/host-inventory/ssh-hosts/9/collect"),
            (Method::POST, "/api/security/scan-url"),
        ] {
            assert!(is_gated(&method, path), "{method} {path}");
        }
        for (method, path) in [
            (Method::GET, "/api/it-assets/scan-network"),
            (Method::GET, "/api/snmp/devices"),
            (Method::PUT, "/api/snmp/devices/3"),
            (Method::DELETE, "/api/host-inventory/ssh-hosts/9"),
            (Method::POST, "/api/calendar/items/12"),
            (Method::POST, "/api/calendar/items//run-now"),
            (Method::POST, "/api/snmp/devices/3/poll/x"),
            (Method::POST, "/api/system/scan-terms/accept"),
        ] {
            assert!(!is_gated(&method, path), "{method} {path}");
        }
    }
}
