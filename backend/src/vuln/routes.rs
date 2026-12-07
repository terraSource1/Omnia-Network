// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! `/api/vuln/*` and the agent ingest `POST /api/endpoint/software`.
//!
//! - `GET /api/vuln/status`: switches, sources with licence and last update, totals, caps;
//!   `cve_lists_downloaded` (an NVD or OSV list is stored: with the KEV catalogue alone nothing is
//!   checked) and `cve_list_error` (the latest failed attempt on one, else null)
//! - `GET`/`PUT /api/vuln/settings` (PUT Admin): `{enabled, osv_enabled, cisa_ics_enabled}`
//! - `POST /api/vuln/refresh` (Admin): download what is due now, in the background (also started
//!   when `PUT /api/vuln/settings` switches the downloads on)
//! - `GET /api/vuln/assets`: one row per PC/device; `GET /api/vuln/assets/:kind/:id`: its findings
//!   (KEV first, each with the CISA advisories naming its CVE) and the items not identified with
//!   their reason. Kinds: `agent`, `snmp`, `iot` (a recognised smart device, named by vendor +
//!   model, else its address), `biomed`, `ot` (an OT asset, session 19e) and `ssh` (a server read
//!   over SSH, session 19f). Session 19f: each asset has `security_updates` (the server's own
//!   package manager, not CVEs) and each finding `distro_may_have_patched` (a Debian / Ubuntu
//!   package matched with its upstream version: a possible false positive)
//! - `POST /api/endpoint/software` (agent token, not a session): the installed software list
//! - session 19g: the lists imported by hand (`import_routes`); the status gains `manual_import`
//!   (what can be imported, with the official addresses) and each source `manual_import_at`
//!
//! Refusals are `{"detail": <English text>, "code": <fixed code>}`.

use super::{feeds, matcher, store, Caps};
use crate::context::AppContext;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Map, Value};
use std::net::SocketAddr;

/// Body cap of the software list (also the route's body limit).
pub const SOFTWARE_BODY_LIMIT: usize = 1 << 20;
/// Software lists one agent may send per minute (`endpoint_agents::rate_allows`).
const SOFTWARE_PER_MINUTE: u32 = 1;
const MAX_NAME_CHARS: usize = 200;
const MAX_VERSION_CHARS: usize = 64;
const MAX_PUBLISHER_CHARS: usize = 128;
/// `user`: a Windows program installed for one user (HKEY_USERS), matched like `app`; `store`: a
/// Windows Store (MSIX) package (session 19b), matched like `app`.
const KINDS: [&str; 6] = ["app", "user", "store", "rpm", "apk", "dpkg"];

fn refused(status: StatusCode, text: &str, code: &str) -> Response {
    (status, Json(json!({ "detail": text, "code": code }))).into_response()
}

fn storage_error(e: sqlx::Error) -> Response {
    tracing::warn!("vulnerability storage error: {e}");
    refused(StatusCode::INTERNAL_SERVER_ERROR, "Storage error", "storage")
}

/// Security audit entry of an Admin action, with the current user and client address.
pub(crate) async fn audit(ctx: &AppContext, peer: SocketAddr, headers: &HeaderMap, path: &str, action: &str, text: &str) {
    let user = crate::security_routes::current_user(ctx, peer, headers, path).await;
    let ip = crate::firewall::client_ip(peer.ip(), headers);
    ctx.audit.record(action, &format!("{text} (by '{user}')"), &ip);
}

async fn ready(ctx: &AppContext) -> Result<(), Response> {
    store::ensure_tables(&ctx.pool).await.map_err(storage_error)
}

fn source_meta(id: &str) -> (String, &'static str) {
    if id == feeds::KEV_ID {
        return ("CISA Known Exploited Vulnerabilities".into(), feeds::KEV_LICENCE);
    }
    if id == feeds::CISA_ICS_ID {
        return ("CISA ICS advisories".into(), feeds::CISA_ICS_LICENCE);
    }
    if let Some(e) = feeds::OSV_ECOSYSTEMS.iter().find(|e| e.id == id) {
        return (format!("OSV {}", e.ecosystem), e.licence);
    }
    if id == feeds::NVD_MODIFIED_ID {
        return ("NVD (modified)".into(), feeds::NVD_LICENCE);
    }
    (format!("NVD {}", id.trim_start_matches("nvd_")), feeds::NVD_LICENCE)
}

/// `GET /api/vuln/status`
pub async fn status(State(ctx): State<AppContext>) -> Response {
    if let Err(r) = ready(&ctx).await {
        return r;
    }
    let pool = &ctx.pool;
    let caps = Caps::new(ctx.settings.lite);
    let year = chrono::Datelike::year(&chrono::Utc::now());
    let osv = super::osv_enabled(pool).await;
    let cisa_ics = super::cisa_ics_enabled(pool).await;
    let rows = store::sources(pool).await;
    let sources: Vec<Value> = feeds::sources(&caps, year, osv, cisa_ics)
        .iter()
        .map(|s| {
            let row = rows.iter().find(|r| r.id == s.id);
            let (name, licence) = source_meta(&s.id);
            json!({
                "id": s.id, "name": name, "url": s.url, "licence": licence,
                "updated_at": row.and_then(|r| r.updated_at),
                "entries": row.map_or(0, |r| r.entries),
                "error": row.and_then(|r| r.last_error.clone()),
                "truncated": row.is_some_and(|r| r.truncated),
                "manual_import_at": row.and_then(|r| r.manual_import_at),
            })
        })
        .collect();
    let count = |sql: &'static str| async move { sqlx::query_scalar::<_, i64>(sql).fetch_one(pool).await.unwrap_or(0) };
    // the latest failed attempt on a CVE list of the profile: the page says why none arrived
    let cve_list_error = rows
        .iter()
        .filter(|r| store::is_cve_list(&r.id) && r.last_error.is_some() && sources.iter().any(|s| s["id"] == r.id.as_str()))
        .max_by(|a, b| a.last_attempt.unwrap_or(0.0).total_cmp(&b.last_attempt.unwrap_or(0.0)))
        .and_then(|r| r.last_error.clone());
    Json(json!({
        "enabled": super::admin_enabled(pool).await,
        "cve_lists_downloaded": rows.iter().any(|r| store::is_cve_list(&r.id) && r.updated_at.is_some()),
        "cve_list_error": cve_list_error,
        "osv_enabled": osv,
        "cisa_ics_enabled": cisa_ics,
        "env_enabled": super::env_enabled(),
        "lite": caps.lite,
        "running": super::is_running(),
        "sources": sources,
        "totals": {
            "vulnerabilities": count("SELECT COUNT(*) FROM vuln_cves").await,
            "affected_rows": count("SELECT COUNT(*) FROM vuln_affected").await,
            "kev": count("SELECT COUNT(*) FROM vuln_kev").await,
            "cisa_advisories": count("SELECT COUNT(*) FROM vuln_cisa_advisories").await,
        },
        "caps": { "affected_rows": caps.affected_rows, "findings_per_asset": caps.findings_per_asset, "software_per_agent": caps.software_per_agent },
        "nvd_notice": "This product uses data from the NVD API but is not endorsed or certified by the NVD.",
        "manual_import": manual_import(&caps, year),
        "warnings": warnings(&ctx).await,
    }))
    .into_response()
}

/// Session 20f: whether the e-mail warnings about new findings can go out (an SMTP server and a
/// report recipient, as the advice job needs) and the advice mode, for the setup notices.
async fn warnings(ctx: &AppContext) -> Value {
    use crate::iot::advice_job::{AdviceDeliver, AdviceSettings, LiveChannels};
    json!({
        "email_ready": LiveChannels { pool: &ctx.pool }.email_ready().await,
        "advice_mode": AdviceSettings::load(&ctx.pool).await.mode.as_str(),
    })
}

/// The lists an Admin can import by hand (session 19g): feed, official download address, the NVD
/// `.meta` address (`{year}` stands for the year), the size cap, and the years of `nvd_year`.
fn manual_import(caps: &Caps, year: i32) -> Value {
    let years: Vec<i32> = feeds::sources(caps, year, false, false).iter().filter_map(|s| if let feeds::Kind::NvdYear(y) = s.kind { Some(y) } else { None }).collect();
    let feeds: Vec<Value> = feeds::IMPORT_FEEDS
        .iter()
        .map(|f| {
            let probe = (f.feed == "nvd_year").then_some(year);
            let max_bytes = feeds::import_source(caps, year, f.feed, probe).map(|s| s.max_bytes);
            let mut row = json!({ "feed": f.feed, "url": f.url, "meta_url": f.meta_url, "max_bytes": max_bytes });
            if f.feed == "nvd_year" {
                row["years"] = json!(years);
            }
            row
        })
        .collect();
    json!(feeds)
}

async fn settings_body(ctx: &AppContext) -> Value {
    json!({ "enabled": super::admin_enabled(&ctx.pool).await, "osv_enabled": super::osv_enabled(&ctx.pool).await,
            "cisa_ics_enabled": super::cisa_ics_enabled(&ctx.pool).await, "env_enabled": super::env_enabled() })
}

/// `GET /api/vuln/settings`
pub async fn get_settings(State(ctx): State<AppContext>) -> Response {
    Json(settings_body(&ctx).await).into_response()
}

/// The switches of `PUT /api/vuln/settings`; `None`: left as it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SettingsChange {
    pub enabled: Option<bool>,
    pub osv: Option<bool>,
    pub cisa_ics: Option<bool>,
}

/// Parses `{enabled?, osv_enabled?, cisa_ics_enabled?}` (booleans only).
pub fn parse_settings(body: &[u8]) -> Result<SettingsChange, &'static str> {
    let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(body) else { return Err("bad_json") };
    let flag = |name: &str| match map.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        _ => Err("bad_bool"),
    };
    Ok(SettingsChange { enabled: flag("enabled")?, osv: flag("osv_enabled")?, cisa_ics: flag("cisa_ics_enabled")? })
}

/// `PUT /api/vuln/settings` (Admin)
pub async fn put_settings(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    let SettingsChange { enabled, osv, cisa_ics } = match parse_settings(&body) {
        Ok(v) => v,
        Err(code) => return refused(StatusCode::BAD_REQUEST, "Expected {enabled, osv_enabled, cisa_ics_enabled} as true or false", code),
    };
    let was_enabled = super::admin_enabled(&ctx.pool).await;
    for (key, value) in [(super::ENABLED_KEY, enabled), (super::OSV_KEY, osv), (super::CISA_ICS_KEY, cisa_ics)] {
        if let Some(v) = value {
            if let Err(e) = store::set_setting(&ctx.pool, key, if v { "1" } else { "0" }).await {
                return storage_error(e);
            }
        }
    }
    let text = format!("Vulnerability lists set: downloads {enabled:?}, Linux lists {osv:?}, CISA ICS advisories {cisa_ics:?}");
    audit(&ctx, peer, &headers, "/api/vuln/settings", "VULN_SETTINGS_CHANGED", &text).await;
    // switched on: the lists are fetched now, not at the job's next tick (up to 30 minutes later)
    if enabled == Some(true) && !was_enabled && super::env_enabled() && super::start_refresh(&ctx) {
        audit(&ctx, peer, &headers, "/api/vuln/settings", "VULN_REFRESH_STARTED", "Vulnerability list update started").await;
    }
    Json(settings_body(&ctx).await).into_response()
}

/// `POST /api/vuln/refresh` (Admin): starts the due downloads now. A test run reaches no network
/// (`feeds::fetch_https` serves the test's files).
pub async fn refresh_now(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap) -> Response {
    if !super::env_enabled() {
        return refused(StatusCode::CONFLICT, "Vulnerability downloads are switched off on this server", "env_off");
    }
    if !super::admin_enabled(&ctx.pool).await {
        return refused(StatusCode::CONFLICT, "Vulnerability downloads are not enabled", "disabled");
    }
    if !super::start_refresh(&ctx) {
        return refused(StatusCode::CONFLICT, "An update is already running", "running");
    }
    audit(&ctx, peer, &headers, "/api/vuln/refresh", "VULN_REFRESH_STARTED", "Vulnerability list update started").await;
    (StatusCode::ACCEPTED, Json(json!({ "status": "started" }))).into_response()
}

/// `GET /api/vuln/assets`
pub async fn list_assets(State(ctx): State<AppContext>) -> Response {
    if let Err(r) = ready(&ctx).await {
        return r;
    }
    type AssetRow = (String, i64, String, i64, i64, i64, i64, i64, i64, bool, f64, i64);
    // V2-5 (session 4h): the results of a revoked or deleted agent stay in the tables, but the
    // list shows one row per live machine
    let live_agents = match crate::privacy::table_exists(&ctx.pool, "endpoint_agents").await {
        Ok(true) => "AND (asset_kind != 'agent' OR asset_id IN (SELECT id FROM endpoint_agents WHERE revoked = 0))",
        Ok(false) => "",
        Err(e) => return storage_error(e),
    };
    let sql = format!(
        "SELECT asset_kind, asset_id, name, items, identified, not_identified, findings, kev, critical, truncated, checked_at, security_updates FROM vuln_assets \
         WHERE 1 = 1 {live_agents} ORDER BY kev DESC, critical DESC, findings DESC, name LIMIT 2000"
    );
    let rows: Result<Vec<AssetRow>, _> = sqlx::query_as(&sql).fetch_all(&ctx.pool).await;
    let rows = match rows {
        Ok(rows) => rows,
        Err(e) => return storage_error(e),
    };
    let assets: Vec<Value> = rows
        .into_iter()
        .map(|(kind, id, name, items, identified, not_identified, findings, kev, critical, truncated, checked_at, security_updates)| {
            json!({ "kind": kind, "id": id, "name": name, "items": items, "identified": identified, "not_identified": not_identified,
                    "findings": findings, "kev": kev, "critical": critical, "truncated": truncated, "checked_at": checked_at,
                    "security_updates": security_updates })
        })
        .collect();
    // a CVE list (NVD / OSV): with the KEV catalogue alone no asset is checked
    let sources_ready = store::cve_lists_downloaded(&ctx.pool).await;
    Json(json!({ "assets": assets, "lists_downloaded": sources_ready })).into_response()
}

/// `GET /api/vuln/assets/:kind/:id`
pub async fn asset_detail(State(ctx): State<AppContext>, Path((kind, raw_id)): Path<(String, String)>) -> Response {
    if ![matcher::AGENT, matcher::SNMP, crate::iot::VULN_ASSET_KIND, crate::biomed::vulns::KIND, crate::ot_vulns::KIND, matcher::SSH].contains(&kind.as_str()) {
        return refused(StatusCode::BAD_REQUEST, "Unknown asset kind", "bad_kind");
    }
    let id = match crate::util_parse::int_path("id", raw_id) {
        Ok(id) => id,
        Err(r) => return r,
    };
    if let Err(r) = ready(&ctx).await {
        return r;
    }
    type FindingRow = (String, String, String, String, Option<f64>, bool, String, String, String, Option<String>, bool);
    let findings: Result<Vec<FindingRow>, _> = sqlx::query_as(
        "SELECT f.cve_id, f.product, f.version, f.severity, f.cvss, f.kev, f.fixed, f.source, f.aliases, c.summary, f.distro_may_have_patched FROM vuln_findings f \
         LEFT JOIN vuln_cves c ON c.id = f.cve_id \
         WHERE f.asset_kind = ? AND f.asset_id = ? ORDER BY f.kev DESC, \
         CASE f.severity WHEN 'CRITICAL' THEN 4 WHEN 'HIGH' THEN 3 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 1 ELSE 0 END DESC, f.cvss DESC, f.cve_id",
    )
    .bind(&kind)
    .bind(id)
    .fetch_all(&ctx.pool)
    .await;
    let findings = match findings {
        Ok(rows) => rows,
        Err(e) => return storage_error(e),
    };
    // session 15: a PC's CPU / BIOS findings and items are marked `hardware`
    let hardware = if kind == matcher::AGENT { matcher::hardware_products(&ctx.pool, id).await.unwrap_or_default() } else { Default::default() };
    let mut out: Vec<Value> = findings
        .into_iter()
        .map(|(cve_id, product, version, severity, cvss, kev, fixed, source, aliases, summary, distro_may_have_patched)| {
            let is_hardware = hardware.contains(&product);
            json!({ "cve_id": cve_id, "product": product, "version": version, "severity": severity, "cvss": cvss, "kev": kev,
                    "fixed": fixed, "source": source, "aliases": aliases, "summary": summary.unwrap_or_default(), "hardware": is_hardware,
                    "distro_may_have_patched": distro_may_have_patched })
        })
        .collect();
    // session 19e: the CISA ICS advisories naming each CVE
    if let Err(e) = super::cisa::attach(&ctx.pool, &mut out).await {
        return storage_error(e);
    }
    let unidentified: Vec<(String, String, String)> = sqlx::query_as("SELECT item, version, reason FROM vuln_unidentified WHERE asset_kind = ? AND asset_id = ? ORDER BY item")
        .bind(&kind)
        .bind(id)
        .fetch_all(&ctx.pool)
        .await
        .unwrap_or_default();
    let unidentified: Vec<Value> = unidentified
        .into_iter()
        .map(|(item, version, reason)| {
            let is_hardware = kind == matcher::AGENT && matcher::is_hardware_label(&item);
            json!({ "item": item, "version": version, "reason": reason, "hardware": is_hardware })
        })
        .collect();
    Json(json!({ "kind": kind, "id": id, "findings": out, "not_identified": unidentified })).into_response()
}

#[derive(Debug, Clone, PartialEq)]
pub struct SoftwareItem {
    pub name: String,
    pub version: String,
    pub publisher: String,
    pub kind: &'static str,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SoftwareList {
    pub os_id: String,
    pub os_version: String,
    pub items: Vec<SoftwareItem>,
    /// More items were sent than `max_items`: only the first ones were kept.
    pub truncated: bool,
}

/// A text field: trimmed and cut to `max` characters; None when it holds control characters.
fn text(map: &Map<String, Value>, key: &str, max: usize) -> Option<String> {
    let t = map.get(key).and_then(Value::as_str).unwrap_or("").trim();
    if t.chars().any(char::is_control) {
        return None;
    }
    Some(t.chars().take(max).collect::<String>().trim_end().to_string())
}

/// Validates the agent's list: `{"os": {"id", "version_id"}, "software": [{name, version,
/// publisher, kind}]}` (`packages` is accepted for `software`). Long fields are cut, items with
/// an empty name are dropped, past `max_items` the rest is left out (`truncated`); only a bad
/// shape refuses the list (the route's body limit caps its size).
pub fn parse_software(body: &[u8], max_items: usize) -> Result<SoftwareList, &'static str> {
    let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(body) else { return Err("bad_json") };
    let list = map.get("software").or_else(|| map.get("packages")).and_then(Value::as_array).ok_or("bad_list")?;
    let truncated = list.len() > max_items;
    let list = &list[..list.len().min(max_items)];
    let os = map.get("os").and_then(Value::as_object).cloned().unwrap_or_default();
    let os_id = text(&os, "id", 32).unwrap_or_default().to_ascii_lowercase();
    let os_version = text(&os, "version_id", 32).unwrap_or_default();
    let mut items = Vec::with_capacity(list.len());
    for entry in list {
        let Some(e) = entry.as_object() else { return Err("bad_list") };
        let Some(name) = text(e, "name", MAX_NAME_CHARS).filter(|n| !n.is_empty()) else { continue };
        let version = text(e, "version", MAX_VERSION_CHARS).unwrap_or_default();
        let publisher = text(e, "publisher", MAX_PUBLISHER_CHARS).unwrap_or_default();
        let kind = e.get("kind").and_then(Value::as_str).and_then(|k| KINDS.iter().find(|x| **x == k)).copied().unwrap_or("app");
        items.push(SoftwareItem { name, version, publisher, kind });
    }
    Ok(SoftwareList { os_id, os_version, items, truncated })
}

/// `POST /api/endpoint/software`: authenticated by the agent token (`endpoint_agents`).
pub async fn ingest_software(State(ctx): State<AppContext>, headers: HeaderMap, body: Bytes) -> Response {
    let agent = match crate::endpoint_agents::authenticate(&ctx.pool, &headers).await {
        Ok(agent) => agent,
        Err(response) => return response,
    };
    let caps = Caps::new(ctx.settings.lite);
    let list = match parse_software(&body, caps.software_per_agent) {
        Ok(list) => list,
        Err(code) => return refused(StatusCode::BAD_REQUEST, "Invalid software list", code),
    };
    if !crate::endpoint_agents::rate_allows(agent.agent_id, "software", SOFTWARE_PER_MINUTE, ctx.settings.lite) {
        return refused(StatusCode::TOO_MANY_REQUESTS, "Software list sent too often", "rate_limited");
    }
    if let Err(r) = ready(&ctx).await {
        return r;
    }
    if let Err(e) = store_software(&ctx, &agent, &list).await {
        return storage_error(e);
    }
    // the matching runs after the answer: the agent never waits for it
    let checked = ctx.clone();
    let agent_id = agent.agent_id;
    tokio::spawn(async move {
        match matcher::check_agent(&checked.pool, &caps, agent_id).await {
            // session 20f: a new finding on this PC is a Threat centre notice at once
            Ok(()) => super::notices::raise_logged(&checked).await,
            Err(e) => tracing::warn!("vulnerability check of agent {agent_id} failed: {e}"),
        }
    });
    (StatusCode::ACCEPTED, Json(json!({ "status": "accepted", "items": list.items.len(), "truncated": list.truncated }))).into_response()
}

async fn store_software(ctx: &AppContext, agent: &crate::endpoint_agents::AgentIdentity, list: &SoftwareList) -> Result<(), sqlx::Error> {
    let hostname: String = agent.hostname.chars().filter(|c| !c.is_control()).take(128).collect();
    let mut tx = ctx.pool.begin().await?;
    sqlx::query("DELETE FROM endpoint_software WHERE agent_id = ?").bind(agent.agent_id).execute(&mut *tx).await?;
    for item in &list.items {
        sqlx::query("INSERT INTO endpoint_software (agent_id, name, version, publisher, kind) VALUES (?, ?, ?, ?, ?)")
            .bind(agent.agent_id)
            .bind(&item.name)
            .bind(&item.version)
            .bind(&item.publisher)
            .bind(item.kind)
            .execute(&mut *tx)
            .await?;
    }
    sqlx::query(
        "INSERT OR REPLACE INTO endpoint_software_hosts (agent_id, hostname, os_family, os_id, os_version, items, truncated, received_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(agent.agent_id)
    .bind(&hostname)
    .bind(agent.os)
    .bind(&list.os_id)
    .bind(&list.os_version)
    .bind(list.items.len() as i64)
    .bind(list.truncated)
    .bind(crate::util_time::now_secs())
    .execute(&mut *tx)
    .await?;
    tx.commit().await
}
