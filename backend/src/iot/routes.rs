// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Omnia IoT routes (area `inventario-hardware`; writes and the settings are Admin only, see
//! `access_control`):
//! - `GET /api/iot/devices`: every recognised device with its exposure and vulnerability counts;
//! - `GET /api/iot/devices/:mac`: one device with its evidence, findings, advice and threats;
//! - `POST /api/iot/probe` (Admin): probe now, in the background (202, or 409 while a run goes on);
//! - `POST /api/iot/devices/:mac/ot-inventory` (Admin): adds a device proposed for the OT inventory
//!   (session 19e: `industrial` inside an industrial network) to `ot_assets`;
//! - `GET|PUT /api/iot/settings` (Admin): `{iot_probes, iot_subnets}`;
//! - `PUT|DELETE /api/iot/devices/:mac/category` (Admin): in `super::manual` (session 19h B).
//!
//! Device texts (vendor, model, evidence values) are attacker data: stored cleaned and capped,
//! escaped by the UI. Refusals are `{"detail": "<code>"}`.

use super::{classify, db, kinds, policy, probe};
use crate::context::AppContext;
use crate::server_msg::Msg;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};
use sqlx::SqlitePool;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};

/// Devices listed at most.
const MAX_LISTED: i64 = 2000;
/// Threats shown per device at most.
const MAX_THREATS: i64 = 50;
const MAX_SCAN_JSON_BYTES: usize = 2 << 20;

pub fn routes() -> Router<AppContext> {
    Router::new()
        .route("/api/iot/devices", get(list_devices))
        .route("/api/iot/devices/:mac", get(device_detail))
        .route("/api/iot/devices/:mac/ot-inventory", post(add_to_ot_inventory))
        .route("/api/iot/probe", post(probe_now))
        .route("/api/iot/settings", get(get_settings).put(put_settings))
}

fn fail(status: StatusCode, code: &str) -> Response {
    (status, Json(json!({ "detail": code }))).into_response()
}

fn storage_error(e: sqlx::Error) -> Response {
    tracing::warn!("IoT storage error: {e}");
    fail(StatusCode::INTERNAL_SERVER_ERROR, "storage_error")
}

#[derive(Default, Clone, Copy)]
struct Vulns {
    total: i64,
    kev: i64,
    critical: i64,
    high: i64,
    max_rank: i64,
}

fn severity_of_rank(rank: i64) -> Value {
    match rank {
        4 => json!("CRITICAL"),
        3 => json!("HIGH"),
        2 => json!("MEDIUM"),
        1 => json!("LOW"),
        _ => Value::Null,
    }
}

/// Finding counts per IoT asset id (empty while the vulnerability tables do not exist).
async fn vuln_counts(pool: &SqlitePool) -> HashMap<i64, Vulns> {
    let rows: Result<Vec<(i64, i64, i64, i64, i64, i64)>, _> = sqlx::query_as(
        "SELECT asset_id, COUNT(*), COALESCE(SUM(kev), 0), COALESCE(SUM(severity = 'CRITICAL'), 0), COALESCE(SUM(severity = 'HIGH'), 0), \
         COALESCE(MAX(CASE severity WHEN 'CRITICAL' THEN 4 WHEN 'HIGH' THEN 3 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 1 ELSE 0 END), 0) \
         FROM vuln_findings WHERE asset_kind = ? GROUP BY asset_id",
    )
    .bind(super::VULN_ASSET_KIND)
    .fetch_all(pool)
    .await;
    rows.unwrap_or_default().into_iter().map(|(id, total, kev, critical, high, max_rank)| (id, Vulns { total, kev, critical, high, max_rank })).collect()
}

type DeviceRow = (i64, String, String, String, String, String, String, i64, bool, String, Option<String>, Option<i64>, String, String);
/// `category` and `is_iot` are the verdict in force (a person's when given); the last column holds
/// the manual verdict's details and the classifier's own verdict (session 19h B, `super::manual`).
const DEVICE_COLUMNS: &str = "rowid, mac, ip, category, vendor, model, firmware, confidence, is_iot, first_seen, last_classified, asset_id, evidence_json, \
     json_object('manual', manual_category IS NOT NULL, 'manual_by', manual_by, 'manual_at', manual_at, \
     'auto_category', COALESCE(auto_category, category), 'auto_is_iot', COALESCE(auto_is_iot, is_iot))";

/// What the OT inventory needs to say about the devices of a listing.
struct OtContext {
    networks: kinds::IndustrialNetworks,
    listed: std::collections::HashSet<String>,
}

async fn ot_context(pool: &SqlitePool) -> OtContext {
    OtContext { networks: kinds::industrial_networks(pool).await, listed: kinds::ot_listed(pool).await }
}

fn device_json(row: &DeviceRow, ports: &[u16], v: Vulns, ot: &OtContext) -> Value {
    let (rowid, mac, ip, category, vendor, model, firmware, confidence, is_iot, first_seen, last_classified, asset_id, _, _) = row;
    let kind = kinds::kind(category, vendor, model, &row.12);
    let manual: Value = serde_json::from_str(&row.13).unwrap_or_default();
    json!({
        "id": rowid, "mac": mac, "ip": ip, "category": category, "vendor": vendor, "model": model, "firmware": firmware,
        "confidence": confidence, "is_iot": is_iot, "first_seen": first_seen, "last_classified": last_classified, "asset_id": asset_id,
        "exposure": policy::exposure(ports), "open_ports": ports,
        // patient monitor, infusion pump... for a medical device, when its names tell (else null)
        "medical_kind": classify::medical_kind(category, vendor, model, &row.12),
        // session 19e: the device type key of a sector catalogue and that catalogue (a suggestion
        // for the person who registers the device, never applied by itself), and whether the device
        // is proposed for (or already in) the OT inventory
        "kind": kind, "sector": kinds::sector(category, kind),
        "ot_inventory": kinds::ot_inventory(category, ip, &ot.networks, &ot.listed),
        // session 19h B: whether a person gave the verdict, who and when, and what the classifier says
        "manual": manual["manual"].as_i64() == Some(1), "manual_by": manual["manual_by"], "manual_at": manual["manual_at"],
        "auto_category": manual["auto_category"], "auto_is_iot": manual["auto_is_iot"].as_i64() == Some(1),
        "vulns": { "total": v.total, "kev": v.kev, "critical": v.critical, "high": v.high, "max_severity": severity_of_rank(v.max_rank) },
    })
}

/// Open ports per device MAC.
async fn open_ports(pool: &SqlitePool, mac: Option<&str>) -> Result<HashMap<String, Vec<u16>>, sqlx::Error> {
    let rows: Vec<(String, String)> = sqlx::query_as("SELECT mac, key FROM iot_observations WHERE source = 'ports' AND value = 'open' AND (? IS NULL OR mac = ?)")
        .bind(mac)
        .bind(mac)
        .fetch_all(pool)
        .await?;
    let mut out: HashMap<String, Vec<u16>> = HashMap::new();
    for (mac, key) in rows {
        if let Some(port) = key.strip_prefix("port.").and_then(|p| p.parse().ok()) {
            out.entry(mac).or_default().push(port);
        }
    }
    for ports in out.values_mut() {
        ports.sort_unstable();
    }
    Ok(out)
}

/// `GET /api/iot/devices`
async fn list_devices(State(ctx): State<AppContext>) -> Response {
    let pool = &ctx.pool;
    let probes_enabled = policy::probes_enabled(pool).await;
    let present = match db::schema_present(pool).await {
        Ok(p) => p,
        Err(e) => return storage_error(e),
    };
    if !present {
        return Json(json!({ "devices": [], "probes_enabled": probes_enabled, "last_probe_at": null })).into_response();
    }
    if let Err(e) = db::ensure_manual_columns(pool).await {
        return storage_error(e);
    }
    let rows: Vec<DeviceRow> =
        match sqlx::query_as(&format!("SELECT {DEVICE_COLUMNS} FROM iot_devices ORDER BY is_iot DESC, category, ip LIMIT ?")).bind(MAX_LISTED).fetch_all(pool).await {
            Ok(rows) => rows,
            Err(e) => return storage_error(e),
        };
    let ports = match open_ports(pool, None).await {
        Ok(p) => p,
        Err(e) => return storage_error(e),
    };
    let vulns = vuln_counts(pool).await;
    let ot = ot_context(pool).await;
    let devices: Vec<Value> = rows.iter().map(|r| device_json(r, ports.get(&r.1).map_or(&[][..], Vec::as_slice), vulns.get(&r.0).copied().unwrap_or_default(), &ot)).collect();
    let last_probe_at: Option<String> = sqlx::query_scalar("SELECT MAX(observed_at) FROM iot_observations").fetch_one(pool).await.unwrap_or(None);
    Json(json!({ "devices": devices, "probes_enabled": probes_enabled, "last_probe_at": last_probe_at })).into_response()
}

/// `GET /api/iot/devices/:mac`
async fn device_detail(State(ctx): State<AppContext>, Path(raw): Path<String>) -> Response {
    let Some(mac) = crate::device_triage::normalize_mac(&raw) else { return fail(StatusCode::BAD_REQUEST, "invalid_mac") };
    let pool = &ctx.pool;
    match db::schema_present(pool).await {
        Ok(true) => {}
        Ok(false) => return fail(StatusCode::NOT_FOUND, "not_found"),
        Err(e) => return storage_error(e),
    }
    if let Err(e) = db::ensure_manual_columns(pool).await {
        return storage_error(e);
    }
    let row: Option<DeviceRow> = match sqlx::query_as(&format!("SELECT {DEVICE_COLUMNS} FROM iot_devices WHERE UPPER(mac) = ? LIMIT 1")).bind(&mac).fetch_optional(pool).await {
        Ok(row) => row,
        Err(e) => return storage_error(e),
    };
    let Some(row) = row else { return fail(StatusCode::NOT_FOUND, "not_found") };
    let stored_mac = row.1.clone();
    let ports = match open_ports(pool, Some(&stored_mac)).await {
        Ok(p) => p.get(&stored_mac).cloned().unwrap_or_default(),
        Err(e) => return storage_error(e),
    };
    let vulns = vuln_counts(pool).await;
    let mut device = device_json(&row, &ports, vulns.get(&row.0).copied().unwrap_or_default(), &ot_context(pool).await);
    device["classification_evidence"] = serde_json::from_str(&row.12).unwrap_or_else(|_| json!([]));

    let evidence: Vec<(String, String, String, String)> =
        match sqlx::query_as("SELECT source, key, value, observed_at FROM iot_observations WHERE mac = ? ORDER BY source, key").bind(&stored_mac).fetch_all(pool).await {
            Ok(rows) => rows,
            Err(e) => return storage_error(e),
        };
    let evidence: Vec<Value> = evidence.into_iter().map(|(source, key, value, observed_at)| json!({ "source": source, "key": key, "value": value, "observed_at": observed_at })).collect();

    type FindingRow = (String, String, bool, String, String, Option<String>);
    let findings: Vec<FindingRow> = sqlx::query_as(
        "SELECT f.cve_id, f.severity, f.kev, f.version, f.fixed, c.summary FROM vuln_findings f LEFT JOIN vuln_cves c ON c.id = f.cve_id \
         WHERE f.asset_kind = ? AND f.asset_id = ? ORDER BY f.kev DESC, \
         CASE f.severity WHEN 'CRITICAL' THEN 4 WHEN 'HIGH' THEN 3 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 1 ELSE 0 END DESC, f.cvss DESC, f.cve_id",
    )
    .bind(super::VULN_ASSET_KIND)
    .bind(row.0)
    .fetch_all(pool)
    .await
    .unwrap_or_default();
    let findings: Vec<Value> = findings
        .into_iter()
        .map(|(cve_id, severity, kev, version, fixed, summary)| {
            // a version was matched: confirmed; the product only (hardware, no firmware read): probable
            let level = if version.is_empty() { "probable" } else { "confirmed" };
            json!({ "cve_id": cve_id, "severity": severity, "kev": kev, "level": level, "fixed_version": fixed, "version": version, "summary": summary.unwrap_or_default() })
        })
        .collect();

    let advice: Vec<(String, String, String, String)> =
        sqlx::query_as("SELECT cve_id, level, first_sent_at, last_result FROM vuln_advisories WHERE asset_kind = ? AND asset_id = ? ORDER BY first_sent_at DESC, cve_id")
            .bind(super::VULN_ASSET_KIND)
            .bind(row.0)
            .fetch_all(pool)
            .await
            .unwrap_or_default();
    let advice: Vec<Value> =
        advice.into_iter().map(|(cve_id, level, first_sent_at, last_result)| json!({ "cve_id": cve_id, "level": level, "first_sent_at": first_sent_at, "last_result": last_result })).collect();

    let threats: Vec<(i64, String, Option<String>, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT id, threat_type, severity, created_at, status FROM Network_Threats \
         WHERE UPPER(source_mac) = ? OR (COALESCE(source_mac, '') = '' AND source_ip = ?) ORDER BY id DESC LIMIT ?",
    )
    .bind(&mac)
    .bind(&row.2)
    .bind(MAX_THREATS)
    .fetch_all(pool)
    .await
    .unwrap_or_default();
    let threats: Vec<Value> = threats.into_iter().map(|(id, kind, severity, created_at, status)| json!({ "id": id, "type": kind, "severity": severity, "created_at": created_at, "status": status })).collect();

    Json(json!({ "device": device, "evidence": evidence, "findings": findings, "advice": advice, "threats": threats })).into_response()
}

/// `POST /api/iot/devices/:mac/ot-inventory` (Admin): adds the device to the OT inventory, only
/// while it is proposed (`industrial` inside an industrial network, address not listed yet).
/// Answers `{id}` (201), or 409 `not_proposed` / `already_listed`.
async fn add_to_ot_inventory(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(raw): Path<String>) -> Response {
    let Some(mac) = crate::device_triage::normalize_mac(&raw) else { return fail(StatusCode::BAD_REQUEST, "invalid_mac") };
    let pool = &ctx.pool;
    match db::schema_present(pool).await {
        Ok(true) => {}
        Ok(false) => return fail(StatusCode::NOT_FOUND, "not_found"),
        Err(e) => return storage_error(e),
    }
    let row: Option<(String, String, String, String, String, String)> =
        match sqlx::query_as("SELECT mac, ip, category, vendor, model, firmware FROM iot_devices WHERE UPPER(mac) = ? LIMIT 1").bind(&mac).fetch_optional(pool).await {
            Ok(row) => row,
            Err(e) => return storage_error(e),
        };
    let Some((stored_mac, ip, category, vendor, model, firmware)) = row else { return fail(StatusCode::NOT_FOUND, "not_found") };
    let ot = ot_context(pool).await;
    match kinds::ot_inventory(&category, &ip, &ot.networks, &ot.listed) {
        Some("proposed") => {}
        Some(_) => return fail(StatusCode::CONFLICT, "already_listed"),
        None => return fail(StatusCode::CONFLICT, "not_proposed"),
    }
    let device = crate::ot_assets::DiscoveredDevice { ip: &ip, mac: &stored_mac, vendor: &vendor, model: &model, firmware: &firmware, ..Default::default() };
    match crate::ot_assets::add_discovered(pool, &device, crate::ot_assets::SOURCE_IOT).await {
        Ok(crate::ot_assets::OtAdded::Created(id)) => {
            let text = format!("Device {stored_mac} ({ip}) added to the OT inventory");
            crate::vuln::routes::audit(&ctx, peer, &headers, "/api/iot/devices/ot-inventory", "IOT_OT_INVENTORY_ADDED", &text).await;
            (StatusCode::CREATED, Json(json!({ "id": id }))).into_response()
        }
        Ok(crate::ot_assets::OtAdded::Existing(_)) => fail(StatusCode::CONFLICT, "already_listed"),
        Err(crate::ot_assets::OtAddError::Storage(e)) => storage_error(e),
        // a stored address or MAC that is not one (a device confirmed by hand without an address)
        Err(e) => fail(StatusCode::CONFLICT, e.code()),
    }
}

/// Set while a probe run started here goes on.
static PROBING: AtomicBool = AtomicBool::new(false);

pub fn probe_running() -> bool {
    PROBING.load(Ordering::SeqCst)
}

/// The alive hosts of the latest LAN scan (address and MAC).
pub(super) async fn last_scan_hosts(pool: &SqlitePool) -> Vec<probe::Host> {
    let json: Option<String> = sqlx::query_scalar("SELECT devices_json FROM lan_scan_history ORDER BY id DESC LIMIT 1").fetch_optional(pool).await.ok().flatten();
    let Some(json) = json.filter(|j| j.len() <= MAX_SCAN_JSON_BYTES) else { return Vec::new() };
    let devices: Vec<Value> = serde_json::from_str(&json).unwrap_or_default();
    devices
        .iter()
        .filter_map(|d| {
            let ip: std::net::IpAddr = d["ip_address"].as_str()?.trim().parse().ok()?;
            let mac = crate::device_triage::normalize_mac(d["mac_address"].as_str()?)?;
            Some(probe::Host { ip: ip.to_string(), mac })
        })
        .collect()
}

/// `POST /api/iot/probe` (Admin): probes the hosts of the last LAN scan (or, without one, the
/// devices already known), then classifies and checks the policy rules. In the background.
async fn probe_now(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap) -> Response {
    if !policy::probes_enabled(&ctx.pool).await {
        return fail(StatusCode::CONFLICT, "probes_disabled");
    }
    if PROBING.swap(true, Ordering::SeqCst) {
        return fail(StatusCode::CONFLICT, "probe_running");
    }
    crate::vuln::routes::audit(&ctx, peer, &headers, "/api/iot/probe", "IOT_PROBE_STARTED", "Smart device probe started").await;
    tokio::spawn(async move {
        // clears the flag however the run ends
        struct Running;
        impl Drop for Running {
            fn drop(&mut self) {
                PROBING.store(false, Ordering::SeqCst);
            }
        }
        let _running = Running;
        let hosts = last_scan_hosts(&ctx.pool).await;
        let probed = if hosts.is_empty() { probe::probe_known_devices(&ctx).await } else { probe::run_after_scan(&ctx, hosts).await };
        let changed = classify::run(&ctx).await;
        tracing::info!("IoT probe: {probed} host(s) probed, {changed} device(s) changed");
    });
    (StatusCode::ACCEPTED, Json(json!({ "started": true }))).into_response()
}

async fn settings_body(pool: &SqlitePool) -> Value {
    let subnets: Vec<String> = policy::subnets(pool).await.iter().map(ToString::to_string).collect();
    json!({
        "iot_probes": policy::probes_setting(pool).await,
        "iot_subnets": subnets,
        "probes_env_enabled": crate::util_parse::switch_is_on(std::env::var(policy::PROBES_ENV).ok().as_deref()),
    })
}

/// `GET /api/iot/settings` (Admin)
async fn get_settings(State(ctx): State<AppContext>) -> Response {
    Json(settings_body(&ctx.pool).await).into_response()
}

/// What a PUT may change: `(iot_probes, iot_subnets)`, or the refusal.
pub fn parse_settings(body: &[u8]) -> Result<(Option<bool>, Option<Vec<String>>), Response> {
    let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(body) else { return Err(fail(StatusCode::BAD_REQUEST, "invalid_json")) };
    let probes = match map.get("iot_probes") {
        None | Some(Value::Null) => None,
        Some(Value::Bool(b)) => Some(*b),
        Some(_) => return Err(fail(StatusCode::BAD_REQUEST, "invalid_iot_probes")),
    };
    let subnets = match map.get("iot_subnets") {
        None | Some(Value::Null) => None,
        Some(Value::Array(list)) => match policy::parse_subnets(list) {
            Ok(list) => Some(list),
            Err(value) => {
                let msg = Msg::new("iot.settings.invalid_subnet").with("value", value.as_str());
                return Err((StatusCode::BAD_REQUEST, Json(json!({ "detail": "invalid_subnet", "value": value, "msg": msg }))).into_response());
            }
        },
        Some(_) => return Err(fail(StatusCode::BAD_REQUEST, "invalid_subnet")),
    };
    Ok((probes, subnets))
}

/// `PUT /api/iot/settings` (Admin)
async fn put_settings(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    let (probes, subnets) = match parse_settings(&body) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let store = |key: &'static str, value: String| {
        let pool = ctx.pool.clone();
        async move { crate::snmp::store::set_setting(&pool, key, &value).await }
    };
    if let Some(on) = probes {
        if let Err(e) = store(policy::PROBES_KEY, on.to_string()).await {
            return storage_error(e);
        }
    }
    if let Some(list) = &subnets {
        if let Err(e) = store(policy::SUBNETS_KEY, json!(list).to_string()).await {
            return storage_error(e);
        }
    }
    let text = format!("Smart device settings set: probes {probes:?}, IoT subnets {subnets:?}");
    crate::vuln::routes::audit(&ctx, peer, &headers, "/api/iot/settings", "IOT_SETTINGS_CHANGED", &text).await;
    Json(settings_body(&ctx.pool).await).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_are_validated() {
        assert_eq!(parse_settings(br#"{"iot_probes": false}"#).ok().unwrap(), (Some(false), None));
        let (_, subnets) = parse_settings(br#"{"iot_subnets": ["192.168.50.9/24"]}"#).ok().unwrap();
        assert_eq!(subnets.unwrap(), vec!["192.168.50.0/24"]);
        for bad in [&br#"{"iot_probes": "yes"}"#[..], br#"{"iot_subnets": ["nope"]}"#, br#"{"iot_subnets": "10.0.0.0/8"}"#, b"[]", b"x"] {
            assert_eq!(parse_settings(bad).err().unwrap().status(), StatusCode::BAD_REQUEST);
        }
    }

    #[test]
    fn severity_names_follow_the_rank() {
        assert_eq!(severity_of_rank(4), json!("CRITICAL"));
        assert_eq!(severity_of_rank(0), Value::Null);
    }
}
