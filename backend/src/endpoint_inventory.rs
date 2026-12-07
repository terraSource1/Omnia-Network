// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Endpoint agents' inventory, status and security posture (session 13b, part C).
//!
//! Agent-token routes (auth as every ingest route: [`AgentIdentity`], 503 while the agents are
//! off), body at most 256 KB:
//! - `POST /api/endpoint/inventory` (every 24 h and at start): OS, hardware, agent build. One row
//!   per agent, replaced.
//! - `POST /api/endpoint/status` (every 5 min): CPU, RAM, disks, uptime, watched services. Samples
//!   kept 7 days and at most 2016 per agent (Lite: 2 days, 576), pruned on insert.
//! - `POST /api/endpoint/posture` (every hour): fixed checks (antivirus, firewall, disk encryption,
//!   updates, ...) with a state. One row per agent and check, ids missing from a report keep their
//!   last row. Antivirus off (any OS) or firewall off (Windows only) turning `critical` raises one
//!   alert through the threat engine (severity HIGH: no quarantine proposal, no block, no action);
//!   it is raised again only after the check has left `critical`.
//!
//! Everything an agent sends is attacker data: fixed ids and states only, strings cleaned and cut
//! to 200 characters, numbers clamped, lists capped (over the cap the message is refused), stored
//! as cleaned JSON and escaped by the frontend. Nothing here decides anything from that data
//! except the posture alert, keyed by the numeric agent id and a fixed check id.
//!
//! Read routes (Read level, narrowed to the restricted user's devices by the agent's last address,
//! as Omnia Shield does): `GET /api/endpoint/agents/:id/inventory`, `.../:id/status?hours=24`,
//! `.../:id/posture`.

use crate::auth_routes::detail;
use crate::context::AppContext;
use crate::endpoint_agents::{clean_text, rate_allows, AgentIdentity};
use crate::py_compat::internal_server_error;
use crate::scope::Scope;
use crate::server_msg::Msg;
use crate::threats::NewThreat;
use crate::util_time::now_secs;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Map, Value};
use sqlx::{Row, SqlitePool};
use std::collections::HashMap;

pub const INVENTORY_PATH: &str = "/api/endpoint/inventory";
pub const STATUS_PATH: &str = "/api/endpoint/status";
pub const POSTURE_PATH: &str = "/api/endpoint/posture";

/// Request bodies at most (also the route's `DefaultBodyLimit`).
pub const BODY_LIMIT: usize = 256 * 1024;
pub const STR_MAX: usize = 200;
pub const MAX_DISKS: usize = 64;
pub const MAX_SERVICES: usize = 50;
pub const MAX_MACS: usize = 32;
pub const MAX_CHECKS: usize = 20;

/// The posture checks the server keeps; any other id is dropped.
pub const POSTURE_IDS: [&str; 10] = [
    "av_present",
    "av_enabled",
    "av_realtime",
    "av_signature_age_days",
    "firewall_enabled",
    "disk_encryption",
    "updates_pending",
    "auto_updates",
    "failed_logins_24h",
    "screen_lock",
];
/// Check states, best first (the worst of an agent is the highest index).
pub const STATES: [&str; 4] = ["ok", "unknown", "warning", "critical"];
/// Missing disk encryption is a warning, never critical (owner's decision).
const WARNING_ONLY: [&str; 1] = ["disk_encryption"];
pub const OS_FAMILIES: [&str; 3] = ["windows", "macos", "linux"];
pub const SERVICE_STATES: [&str; 4] = ["running", "stopped", "failed", "unknown"];

/// Status samples: retention and count per agent (Lite keeps 2 days).
pub const SAMPLE_RETENTION_SECS: f64 = 7.0 * 86_400.0;
pub const SAMPLE_RETENTION_SECS_LITE: f64 = 2.0 * 86_400.0;
pub const MAX_SAMPLES: i64 = 2016;
pub const MAX_SAMPLES_LITE: i64 = 576;
/// A `collected_at` this far in the future is taken as "now".
const CLOCK_SKEW_SECS: f64 = 300.0;

/// Connection state from `last_seen`: contact within 15 minutes, within 24 hours, older or never.
pub const ONLINE_SECS: f64 = 15.0 * 60.0;
pub const STALE_SECS: f64 = 24.0 * 3600.0;

const INVENTORY_PER_MINUTE: u32 = 6;
/// A laptop back in the office sends its queued samples in a burst (a week: 2016).
const STATUS_PER_MINUTE: u32 = 60;
const POSTURE_PER_MINUTE: u32 = 30;

/// Threat type of a posture alert.
pub const THREAT_TYPE: &str = "ENDPOINT_POSTURE";

const TABLES: &str = "
    CREATE TABLE IF NOT EXISTS endpoint_inventory (
        agent_id INTEGER PRIMARY KEY,
        data_json TEXT NOT NULL,
        updated_at REAL NOT NULL);
    CREATE TABLE IF NOT EXISTS endpoint_status_samples (
        agent_id INTEGER NOT NULL,
        ts REAL NOT NULL,
        cpu REAL,
        ram_used_mb REAL,
        ram_total_mb REAL,
        disks_json TEXT NOT NULL,
        uptime REAL,
        services_json TEXT NOT NULL,
        PRIMARY KEY (agent_id, ts));
    CREATE INDEX IF NOT EXISTS idx_endpoint_status_samples_ts ON endpoint_status_samples (ts);
    CREATE TABLE IF NOT EXISTS endpoint_posture (
        agent_id INTEGER NOT NULL,
        check_id TEXT NOT NULL,
        state TEXT NOT NULL,
        value TEXT,
        updated_at REAL NOT NULL,
        alerted_at REAL,
        PRIMARY KEY (agent_id, check_id));
";

/// Creates the tables if they are missing (idempotent, cheap).
pub async fn ensure_tables(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::raw_sql(TABLES).execute(pool).await.map(|_| ())
}

/// Whether `method path` is one of the read routes (`/api/endpoint/agents/<id>/inventory|
/// status|posture|details`): Read level, although the registry under the same prefix is Admin only.
pub fn is_detail_read(method: &Method, path: &str) -> bool {
    if method != Method::GET && method != Method::HEAD {
        return false;
    }
    let Some(rest) = path.strip_prefix("/api/endpoint/agents/") else { return false };
    let mut parts = rest.trim_end_matches('/').split('/');
    let (Some(id), Some(kind), None) = (parts.next(), parts.next(), parts.next()) else { return false };
    !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()) && matches!(kind, "inventory" | "status" | "posture" | "details")
}

/// `online` | `stale` | `offline` for an agent last seen at `last_seen`.
pub fn connection(last_seen: Option<f64>, now: f64) -> &'static str {
    match last_seen.filter(|t| t.is_finite()) {
        Some(t) if now - t <= ONLINE_SECS => "online",
        Some(t) if now - t <= STALE_SECS => "stale",
        _ => "offline",
    }
}

fn state_rank(state: &str) -> usize {
    STATES.iter().position(|s| *s == state).unwrap_or(1)
}

/// The worst of `states` (None when there is none).
pub fn worst<'a>(states: impl IntoIterator<Item = &'a str>) -> Option<&'static str> {
    states.into_iter().map(state_rank).max().map(|i| STATES[i])
}

// ---------------------------------------------------------------- parsing (pure)

fn text(v: Option<&Value>) -> String {
    clean_text(v.and_then(Value::as_str).unwrap_or(""), STR_MAX)
}

/// A BIOS / board value: one line without control, bidi or zero-width characters (it is matched
/// against the vulnerability lists and may go out in an advice message).
fn firmware_text(v: Option<&Value>) -> String {
    clean_text(&crate::iot::evidence::clean(v.and_then(Value::as_str).unwrap_or("")), STR_MAX)
}

/// A finite number in `0..=max` rounded to one decimal, else null.
fn num(v: Option<&Value>, max: f64) -> Value {
    match v.and_then(Value::as_f64).filter(|n| n.is_finite() && *n >= 0.0) {
        Some(n) => json!((n.min(max) * 10.0).round() / 10.0),
        None => Value::Null,
    }
}

fn int(v: Option<&Value>, max: i64) -> Value {
    match v.and_then(Value::as_f64).filter(|n| n.is_finite() && *n >= 0.0) {
        Some(n) => json!((n as i64).min(max)),
        None => Value::Null,
    }
}

/// A list field: missing or null is empty, anything but a list or a list over `cap` is refused.
fn list<'a>(v: Option<&'a Value>, cap: usize, name: &'static str) -> Result<&'a [Value], &'static str> {
    match v {
        None | Some(Value::Null) => Ok(&[]),
        Some(Value::Array(items)) if items.len() <= cap => Ok(items),
        Some(_) => Err(name),
    }
}

fn object(v: Option<&Value>) -> &Map<String, Value> {
    static EMPTY: std::sync::OnceLock<Map<String, Value>> = std::sync::OnceLock::new();
    v.and_then(Value::as_object).unwrap_or_else(|| EMPTY.get_or_init(Map::new))
}

/// A MAC address as `aa:bb:cc:dd:ee:ff` (dashes accepted), else None.
pub fn clean_mac(raw: &str) -> Option<String> {
    let hex: String = raw.trim().split([':', '-']).collect();
    let pieces = raw.trim().split([':', '-']).count();
    (hex.len() == 12 && pieces == 6 && hex.bytes().all(|b| b.is_ascii_hexdigit())).then(|| {
        hex.to_ascii_lowercase().as_bytes().chunks(2).map(|c| String::from_utf8_lossy(c).into_owned()).collect::<Vec<_>>().join(":")
    })
}

/// `collected_at` from the agent: a finite positive time, "now" when missing or in the future.
fn collected_at(v: Option<&Value>, now: f64) -> f64 {
    match v.and_then(Value::as_f64).filter(|t| t.is_finite() && *t > 0.0) {
        Some(t) if t <= now + CLOCK_SKEW_SECS => t.min(now),
        _ => now,
    }
}

/// The inventory reduced to the contract's fields (the stored and returned shape). Refused when
/// the body is not an object, the OS family is not one of [`OS_FAMILIES`] or a list is over its cap.
pub fn parse_inventory(input: &Value, now: f64) -> Result<Value, &'static str> {
    let Some(root) = input.as_object() else { return Err("body must be a JSON object") };
    let os = object(root.get("os"));
    let family = os.get("family").and_then(Value::as_str).map(|f| f.trim().to_ascii_lowercase());
    let Some(family) = family.and_then(|f| OS_FAMILIES.iter().find(|x| **x == f).copied()) else {
        return Err("os.family must be windows, macos or linux");
    };
    let hw = object(root.get("hardware"));
    let disks = list(hw.get("disks"), MAX_DISKS, "too many disks")?
        .iter()
        .filter_map(Value::as_object)
        .map(|d| json!({ "mount": text(d.get("mount")), "fs": text(d.get("fs")), "total_gb": num(d.get("total_gb"), 1e9) }))
        .collect::<Vec<_>>();
    let macs = list(hw.get("macs"), MAX_MACS, "too many macs")?
        .iter()
        .filter_map(|m| m.as_str().and_then(clean_mac))
        .fold(Vec::<String>::new(), |mut acc, m| {
            if !acc.contains(&m) {
                acc.push(m);
            }
            acc
        });
    let agent = object(root.get("agent"));
    Ok(json!({
        "os": { "family": family, "name": text(os.get("name")), "version": text(os.get("version")),
                "arch": text(os.get("arch")), "kernel": text(os.get("kernel")) },
        "hardware": { "manufacturer": text(hw.get("manufacturer")), "model": text(hw.get("model")),
                      "serial": text(hw.get("serial")), "cpu_model": text(hw.get("cpu_model")),
                      "cpu_cores": int(hw.get("cpu_cores"), 4096), "ram_mb": num(hw.get("ram_mb"), 1e9),
                      "disks": disks, "macs": macs,
                      // session 15: BIOS and board (empty from older agents and on macOS)
                      "bios_vendor": firmware_text(hw.get("bios_vendor")), "bios_version": firmware_text(hw.get("bios_version")),
                      "bios_date": firmware_text(hw.get("bios_date")), "board_vendor": firmware_text(hw.get("board_vendor")),
                      "board_model": firmware_text(hw.get("board_model")) },
        "agent": { "version": clean_text(agent.get("version").and_then(Value::as_str).unwrap_or(""), 32),
                   "target": text(agent.get("target")) },
        "collected_at": collected_at(root.get("collected_at"), now),
    }))
}

/// One status sample, cleaned.
#[derive(Debug, Clone, PartialEq)]
pub struct StatusSample {
    pub ts: f64,
    pub cpu: Value,
    pub ram_used_mb: Value,
    pub ram_total_mb: Value,
    pub disks: Vec<Value>,
    pub uptime: Value,
    pub services: Vec<Value>,
}

pub fn parse_status(input: &Value, now: f64) -> Result<StatusSample, &'static str> {
    let Some(root) = input.as_object() else { return Err("body must be a JSON object") };
    let disks = list(root.get("disks"), MAX_DISKS, "too many disks")?
        .iter()
        .filter_map(Value::as_object)
        .map(|d| {
            // session 20b-srv: file system and used % (from bytes) of newer agents
            json!({ "mount": text(d.get("mount")), "used_gb": num(d.get("used_gb"), 1e9), "total_gb": num(d.get("total_gb"), 1e9),
                    "fs": text(d.get("fs")), "used_percent": num(d.get("used_percent"), 100.0) })
        })
        .collect();
    let services = list(root.get("services"), MAX_SERVICES, "too many services")?
        .iter()
        .filter_map(Value::as_object)
        .filter_map(|s| {
            let name = text(s.get("name"));
            let state = s.get("state").and_then(Value::as_str).unwrap_or("");
            let state = SERVICE_STATES.iter().find(|x| **x == state).copied().unwrap_or("unknown");
            (!name.is_empty()).then(|| json!({ "name": name, "state": state }))
        })
        .collect();
    Ok(StatusSample {
        ts: collected_at(root.get("collected_at"), now),
        cpu: num(root.get("cpu_percent"), 100.0),
        ram_used_mb: num(root.get("ram_used_mb"), 1e9),
        ram_total_mb: num(root.get("ram_total_mb"), 1e9),
        disks,
        uptime: num(root.get("uptime_secs"), 1e10),
        services,
    })
}

/// One posture check, cleaned: a fixed id, a fixed state, a scalar value.
#[derive(Debug, Clone, PartialEq)]
pub struct Check {
    pub id: &'static str,
    pub state: &'static str,
    pub value: Value,
}

fn scalar(v: Option<&Value>) -> Value {
    match v {
        Some(Value::String(s)) => json!(clean_text(s, STR_MAX)),
        Some(Value::Number(n)) if n.as_f64().is_some_and(f64::is_finite) => Value::Number(n.clone()),
        Some(Value::Bool(b)) => json!(b),
        _ => Value::Null,
    }
}

/// The checks of a posture report: unknown ids dropped, an unknown state read as `unknown`, a
/// critical disk encryption lowered to `warning`, the last of a repeated id kept.
pub fn parse_posture(input: &Value) -> Result<Vec<Check>, &'static str> {
    let Some(root) = input.as_object() else { return Err("body must be a JSON object") };
    let items = list(root.get("checks"), MAX_CHECKS, "too many checks")?;
    let mut checks: Vec<Check> = Vec::new();
    for item in items.iter().filter_map(Value::as_object) {
        let raw_id = item.get("id").and_then(Value::as_str).unwrap_or("");
        let Some(id) = POSTURE_IDS.iter().find(|x| **x == raw_id).copied() else { continue };
        let raw_state = item.get("state").and_then(Value::as_str).unwrap_or("");
        let mut state = STATES.iter().find(|x| **x == raw_state).copied().unwrap_or("unknown");
        if state == "critical" && WARNING_ONLY.contains(&id) {
            state = "warning";
        }
        checks.retain(|c| c.id != id);
        checks.push(Check { id, state, value: scalar(item.get("value")) });
    }
    Ok(checks)
}

// ---------------------------------------------------------------- ingest

fn refuse(status: StatusCode, key: &'static str) -> Response {
    detail(status, key)
}

/// Rate limit, size and JSON: the common gate of the three ingest routes.
fn gate(ctx: &AppContext, agent: &AgentIdentity, route: &'static str, per_minute: u32, body: &Bytes) -> Result<Value, Response> {
    if !rate_allows(agent.agent_id, route, per_minute, ctx.settings.lite) {
        return Err(refuse(StatusCode::TOO_MANY_REQUESTS, "rate_limited"));
    }
    if body.len() > BODY_LIMIT {
        return Err(refuse(StatusCode::PAYLOAD_TOO_LARGE, "body_too_large"));
    }
    serde_json::from_slice::<Value>(body).map_err(|_| detail(StatusCode::UNPROCESSABLE_ENTITY, "body must be a JSON object"))
}

fn stored_or_500(agent_id: i64, what: &str, result: Result<Response, sqlx::Error>) -> Response {
    result.unwrap_or_else(|e| {
        tracing::error!("endpoint agent {agent_id}: {what} not stored: {e}");
        internal_server_error()
    })
}

/// `POST /api/endpoint/inventory` (agent token).
pub async fn post_inventory(State(ctx): State<AppContext>, agent: AgentIdentity, body: Bytes) -> Response {
    let input = match gate(&ctx, &agent, "inventory", INVENTORY_PER_MINUTE, &body) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let inventory = match parse_inventory(&input, now_secs()) {
        Ok(v) => v,
        Err(why) => return detail(StatusCode::UNPROCESSABLE_ENTITY, why),
    };
    let result = async {
        ensure_tables(&ctx.pool).await?;
        let mut tx = ctx.pool.begin().await?;
        sqlx::query("INSERT INTO endpoint_inventory (agent_id, data_json, updated_at) VALUES (?, ?, ?) ON CONFLICT(agent_id) DO UPDATE SET data_json = excluded.data_json, updated_at = excluded.updated_at")
            .bind(agent.agent_id)
            .bind(inventory.to_string())
            .bind(now_secs())
            .execute(&mut *tx)
            .await?;
        let version = inventory["agent"]["version"].as_str().filter(|v| !v.is_empty());
        if let Some(version) = version {
            sqlx::query("UPDATE endpoint_agents SET agent_version = ? WHERE id = ?").bind(version).bind(agent.agent_id).execute(&mut *tx).await?;
        }
        tx.commit().await?;
        // the host inventory snapshot of a Windows or macOS agent takes its OS from here (4f item 4)
        if let Err(e) = crate::host_inventory::agent::refresh_os_from_inventory(&ctx.pool, agent.agent_id).await {
            tracing::warn!("endpoint agent {}: snapshot OS not refreshed: {e}", agent.agent_id);
        }
        Ok(Json(json!({ "status": "success", "agent_id": agent.agent_id })).into_response())
    }
    .await;
    stored_or_500(agent.agent_id, "inventory", result)
}

fn retention(lite: bool) -> (f64, i64) {
    if lite {
        (SAMPLE_RETENTION_SECS_LITE, MAX_SAMPLES_LITE)
    } else {
        (SAMPLE_RETENTION_SECS, MAX_SAMPLES)
    }
}

/// `POST /api/endpoint/status` (agent token). A sample older than the retention (a long-queued
/// one) is accepted and not stored; the same `collected_at` twice is stored once.
pub async fn post_status(State(ctx): State<AppContext>, agent: AgentIdentity, body: Bytes) -> Response {
    let input = match gate(&ctx, &agent, "status", STATUS_PER_MINUTE, &body) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let now = now_secs();
    let sample = match parse_status(&input, now) {
        Ok(v) => v,
        Err(why) => return detail(StatusCode::UNPROCESSABLE_ENTITY, why),
    };
    // session 20b-srv: load, disk and network throughput
    let extras = match input.as_object().map(crate::endpoint_server_details::parse_extras) {
        Some(Ok(v)) => v,
        Some(Err(why)) => return detail(StatusCode::UNPROCESSABLE_ENTITY, why),
        None => return detail(StatusCode::UNPROCESSABLE_ENTITY, "body must be a JSON object"),
    };
    let (keep_secs, keep_count) = retention(ctx.settings.lite);
    let cutoff = now - keep_secs;
    let result = async {
        ensure_tables(&ctx.pool).await?;
        let stored = sample.ts >= cutoff
            && sqlx::query(
                "INSERT OR IGNORE INTO endpoint_status_samples (agent_id, ts, cpu, ram_used_mb, ram_total_mb, disks_json, uptime, services_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(agent.agent_id)
            .bind(sample.ts)
            .bind(sample.cpu.as_f64())
            .bind(sample.ram_used_mb.as_f64())
            .bind(sample.ram_total_mb.as_f64())
            .bind(Value::Array(sample.disks.clone()).to_string())
            .bind(sample.uptime.as_f64())
            .bind(Value::Array(sample.services.clone()).to_string())
            .execute(&ctx.pool)
            .await?
            .rows_affected()
                == 1;
        // every agent's old samples (an agent that stopped sending too), then this agent's count
        sqlx::query("DELETE FROM endpoint_status_samples WHERE ts < ?").bind(cutoff).execute(&ctx.pool).await?;
        sqlx::query(
            "DELETE FROM endpoint_status_samples WHERE agent_id = ? AND ts NOT IN \
             (SELECT ts FROM endpoint_status_samples WHERE agent_id = ? ORDER BY ts DESC LIMIT ?)",
        )
        .bind(agent.agent_id)
        .bind(agent.agent_id)
        .bind(keep_count)
        .execute(&ctx.pool)
        .await?;
        if stored {
            crate::endpoint_server_details::ingest(&ctx, agent.agent_id, &sample, &extras, now).await;
        }
        Ok(Json(json!({ "status": "success", "agent_id": agent.agent_id, "stored": stored })).into_response())
    }
    .await;
    stored_or_500(agent.agent_id, "status sample", result)
}

/// `POST /api/endpoint/posture` (agent token): upserts the reported checks (the others keep their
/// last value and time) and raises the alerts of checks that just turned critical ([`alerts_on`]).
pub async fn post_posture(State(ctx): State<AppContext>, agent: AgentIdentity, body: Bytes) -> Response {
    let input = match gate(&ctx, &agent, "posture", POSTURE_PER_MINUTE, &body) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let checks = match parse_posture(&input) {
        Ok(v) => v,
        Err(why) => return detail(StatusCode::UNPROCESSABLE_ENTITY, why),
    };
    let result = async {
        ensure_tables(&ctx.pool).await?;
        let family: Option<String> = sqlx::query_scalar("SELECT json_extract(data_json, '$.os.family') FROM endpoint_inventory WHERE agent_id = ?")
            .bind(agent.agent_id)
            .fetch_optional(&ctx.pool)
            .await?
            .flatten();
        let family = family.unwrap_or_else(|| agent.os.to_string());
        store_posture(&ctx.pool, agent.agent_id, &checks, |id| alerts_on(id, &family)).await
    }
    .await;
    match result {
        Ok(newly_critical) => {
            for check in &newly_critical {
                raise_alert(&ctx, &agent, check).await;
            }
            Json(json!({ "status": "success", "agent_id": agent.agent_id, "received": checks.len() })).into_response()
        }
        Err(e) => stored_or_500(agent.agent_id, "posture", Err(e)),
    }
}

/// Whether a critical `check` raises an alert on an agent of `os_family`: antivirus off or without
/// real-time protection on every OS; the firewall off only on Windows (it is off by default on most
/// Macs and Linux machines, a Raspberry Pi included: stored and shown, not alerted). Other checks
/// are only shown.
pub fn alerts_on(check: &str, os_family: &str) -> bool {
    match check {
        "av_enabled" | "av_realtime" => true,
        "firewall_enabled" => os_family == "windows",
        _ => false,
    }
}

/// Upserts `checks` (ids missing from the report keep their last row); returns the ids of the
/// checks that are critical, raise alerts (`alerts`) and were not alerted yet. `alerted_at` stays
/// set while the check stays critical and is cleared when it leaves critical.
pub async fn store_posture(pool: &SqlitePool, agent_id: i64, checks: &[Check], alerts: impl Fn(&str) -> bool) -> Result<Vec<&'static str>, sqlx::Error> {
    ensure_tables(pool).await?;
    let now = now_secs();
    let mut tx = pool.begin().await?;
    let alerted: HashMap<String, Option<f64>> = sqlx::query("SELECT check_id, alerted_at FROM endpoint_posture WHERE agent_id = ?")
        .bind(agent_id)
        .fetch_all(&mut *tx)
        .await?
        .iter()
        .map(|r| (r.get::<String, _>("check_id"), r.get::<Option<f64>, _>("alerted_at")))
        .collect();
    let mut newly = Vec::new();
    for check in checks {
        let previous = alerted.get(check.id).copied().flatten();
        let alerted_at = if check.state == "critical" && alerts(check.id) {
            if previous.is_none() {
                newly.push(check.id);
            }
            Some(previous.unwrap_or(now))
        } else {
            None
        };
        sqlx::query(
            "INSERT INTO endpoint_posture (agent_id, check_id, state, value, updated_at, alerted_at) VALUES (?, ?, ?, ?, ?, ?) \
             ON CONFLICT(agent_id, check_id) DO UPDATE SET state = excluded.state, value = excluded.value, \
             updated_at = excluded.updated_at, alerted_at = excluded.alerted_at",
        )
        .bind(agent_id)
        .bind(check.id)
        .bind(check.state)
        .bind(check.value.to_string())
        .bind(now)
        .bind(alerted_at)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(newly)
}

/// One alert through the threat engine: severity HIGH (CRITICAL would start a quarantine proposal),
/// the PC's last address as the source, the CTI lists never raising it.
async fn raise_alert(ctx: &AppContext, agent: &AgentIdentity, check: &'static str) {
    let last_ip: String = sqlx::query_scalar("SELECT last_ip FROM endpoint_agents WHERE id = ?")
        .bind(agent.agent_id)
        .fetch_optional(&ctx.pool)
        .await
        .ok()
        .flatten()
        .unwrap_or_default();
    tracing::warn!("endpoint agent {}: posture check {check} is critical", agent.agent_id);
    ctx.threats
        .record_quietly(NewThreat {
            threat_type: THREAT_TYPE.into(),
            source_ip: last_ip,
            hostname: Some(agent.hostname.clone()),
            details: format!("Agente Omnia sul PC {}: controllo di sicurezza {check} critico.", agent.hostname),
            details_msg: Some(Msg::new("endpoint.threat.posture_critical").with("host", agent.hostname.as_str()).with("check", check)),
            severity: "HIGH".into(),
            // the PC is where the finding is, not an attacker: the safe-list does not hide it and
            // it merges only with an earlier posture alert of the same PC
            scan_finding: true,
            no_cti_escalation: true,
            ..Default::default()
        })
        .await;
}

// ---------------------------------------------------------------- reads

/// Per agent: the OS family from its inventory and the worst posture state.
pub async fn agent_extras(pool: &SqlitePool) -> Result<HashMap<i64, (Option<String>, Option<&'static str>)>, sqlx::Error> {
    ensure_tables(pool).await?;
    let mut out: HashMap<i64, (Option<String>, Option<&'static str>)> = HashMap::new();
    let families = sqlx::query("SELECT agent_id, json_extract(data_json, '$.os.family') AS family FROM endpoint_inventory").fetch_all(pool).await?;
    for row in families {
        out.entry(row.get("agent_id")).or_default().0 = row.get::<Option<String>, _>("family");
    }
    let states = sqlx::query("SELECT agent_id, state FROM endpoint_posture").fetch_all(pool).await?;
    for row in states {
        let state: String = row.get("state");
        let entry = out.entry(row.get("agent_id")).or_default();
        entry.1 = worst(entry.1.into_iter().chain([state.as_str()]));
    }
    Ok(out)
}

/// Removes an agent's inventory, samples and posture (the agent row itself is being deleted).
pub async fn delete_history(pool: &SqlitePool, agent_id: i64) -> Result<(), sqlx::Error> {
    ensure_tables(pool).await?;
    for table in ["endpoint_inventory", "endpoint_status_samples", "endpoint_posture"] {
        sqlx::query(&format!("DELETE FROM {table} WHERE agent_id = ?")).bind(agent_id).execute(pool).await?;
    }
    crate::server_history::delete_server(pool, crate::server_history::ServerSource::Agent, &agent_id.to_string()).await?;
    crate::endpoint_server_details::delete(pool, agent_id).await
}

/// The agent `raw_id` when it exists and the scope reaches it (by its last address), else the 404.
pub(crate) async fn reached_agent(ctx: &AppContext, scope: &Scope, raw_id: String) -> Result<i64, Response> {
    let id = crate::util_parse::int_path("agent_id", raw_id)?;
    let filter = scope.by_ip("a.last_ip");
    let sql = format!("SELECT COUNT(*) FROM endpoint_agents a WHERE a.id = ?{}", filter.sql);
    let found = async {
        crate::endpoint_agents::ensure_tables(&ctx.pool).await?;
        ensure_tables(&ctx.pool).await?;
        filter.bind(sqlx::query(&sql).bind(id)).fetch_one(&ctx.pool).await.map(|r| r.get::<i64, _>(0))
    }
    .await;
    match found {
        Ok(n) if n > 0 => Ok(id),
        Ok(_) => Err(detail(StatusCode::NOT_FOUND, "agent_not_found")),
        Err(e) => {
            tracing::error!("endpoint agent {id} not readable: {e}");
            Err(internal_server_error())
        }
    }
}

pub(crate) fn read_or_500(id: i64, result: Result<Value, sqlx::Error>) -> Response {
    match result {
        Ok(v) => Json(v).into_response(),
        Err(e) => {
            tracing::error!("endpoint agent {id}: details not readable: {e}");
            internal_server_error()
        }
    }
}

/// `GET /api/endpoint/agents/:id/inventory`
pub async fn get_inventory(State(ctx): State<AppContext>, scope: Scope, Path(id): Path<String>) -> Response {
    let id = match reached_agent(&ctx, &scope, id).await {
        Ok(id) => id,
        Err(r) => return r,
    };
    let result = async {
        let row = sqlx::query("SELECT data_json, updated_at FROM endpoint_inventory WHERE agent_id = ?").bind(id).fetch_optional(&ctx.pool).await?;
        let (inventory, updated_at) = match row {
            Some(r) => (serde_json::from_str::<Value>(&r.get::<String, _>("data_json")).unwrap_or(Value::Null), json!(r.get::<f64, _>("updated_at"))),
            None => (Value::Null, Value::Null),
        };
        Ok(json!({ "status": "success", "agent_id": id, "inventory": inventory, "updated_at": updated_at }))
    }
    .await;
    read_or_500(id, result)
}

/// `GET /api/endpoint/agents/:id/status?hours=24`: the samples of the last `hours` (1 to the
/// retention), oldest first.
pub async fn get_status(State(ctx): State<AppContext>, scope: Scope, Path(id): Path<String>, Query(params): Query<HashMap<String, String>>) -> Response {
    let (keep_secs, keep_count) = retention(ctx.settings.lite);
    let max_hours = (keep_secs / 3600.0) as i64;
    let hours = match params.get("hours").map(|h| h.trim().parse::<i64>()) {
        None => 24,
        Some(Ok(h)) => h.clamp(1, max_hours),
        Some(Err(_)) => return detail(StatusCode::UNPROCESSABLE_ENTITY, "hours must be a whole number"),
    };
    let id = match reached_agent(&ctx, &scope, id).await {
        Ok(id) => id,
        Err(r) => return r,
    };
    let result = async {
        let rows = sqlx::query(
            "SELECT ts, cpu, ram_used_mb, ram_total_mb, disks_json, uptime, services_json FROM endpoint_status_samples \
             WHERE agent_id = ? AND ts >= ? ORDER BY ts LIMIT ?",
        )
        .bind(id)
        .bind(now_secs() - hours as f64 * 3600.0)
        .bind(keep_count)
        .fetch_all(&ctx.pool)
        .await?;
        let parsed = |raw: String| serde_json::from_str::<Value>(&raw).unwrap_or_else(|_| json!([]));
        let samples: Vec<Value> = rows
            .into_iter()
            .map(|r| {
                json!({
                    "ts": r.get::<f64, _>("ts"),
                    "cpu_percent": r.get::<Option<f64>, _>("cpu"),
                    "ram_used_mb": r.get::<Option<f64>, _>("ram_used_mb"),
                    "ram_total_mb": r.get::<Option<f64>, _>("ram_total_mb"),
                    "disks": parsed(r.get("disks_json")),
                    "uptime_secs": r.get::<Option<f64>, _>("uptime"),
                    "services": parsed(r.get("services_json")),
                })
            })
            .collect();
        Ok(json!({ "status": "success", "agent_id": id, "hours": hours, "count": samples.len(), "samples": samples }))
    }
    .await;
    read_or_500(id, result)
}

/// `GET /api/endpoint/agents/:id/posture`: the checks in the fixed order and the worst state.
pub async fn get_posture(State(ctx): State<AppContext>, scope: Scope, Path(id): Path<String>) -> Response {
    let id = match reached_agent(&ctx, &scope, id).await {
        Ok(id) => id,
        Err(r) => return r,
    };
    let result = async {
        let rows = sqlx::query("SELECT check_id, state, value, updated_at FROM endpoint_posture WHERE agent_id = ?").bind(id).fetch_all(&ctx.pool).await?;
        let mut checks: Vec<(usize, Value)> = rows
            .into_iter()
            .filter_map(|r| {
                let check_id: String = r.get("check_id");
                let order = POSTURE_IDS.iter().position(|x| *x == check_id)?;
                let value = r.get::<Option<String>, _>("value").and_then(|v| serde_json::from_str::<Value>(&v).ok()).unwrap_or(Value::Null);
                Some((order, json!({ "id": check_id, "state": r.get::<String, _>("state"), "value": value, "updated_at": r.get::<f64, _>("updated_at") })))
            })
            .collect();
        checks.sort_by_key(|(order, _)| *order);
        let worst = worst(checks.iter().filter_map(|(_, c)| c["state"].as_str()));
        let checks: Vec<Value> = checks.into_iter().map(|(_, c)| c).collect();
        Ok(json!({ "status": "success", "agent_id": id, "worst": worst, "checks": checks }))
    }
    .await;
    read_or_500(id, result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detail_reads_are_exact() {
        assert!(is_detail_read(&Method::GET, "/api/endpoint/agents/7/inventory"));
        assert!(is_detail_read(&Method::HEAD, "/api/endpoint/agents/7/status"));
        assert!(is_detail_read(&Method::GET, "/api/endpoint/agents/12/posture/"));
        assert!(!is_detail_read(&Method::POST, "/api/endpoint/agents/7/posture"));
        assert!(!is_detail_read(&Method::GET, "/api/endpoint/agents/7"));
        assert!(!is_detail_read(&Method::GET, "/api/endpoint/agents/7/revoke"));
        assert!(!is_detail_read(&Method::GET, "/api/endpoint/agents/x/inventory"));
        assert!(!is_detail_read(&Method::GET, "/api/endpoint/agents/7/inventory/extra"));
        assert!(!is_detail_read(&Method::GET, "/api/endpoint/agents//inventory"));
        assert!(is_detail_read(&Method::GET, "/api/endpoint/agents/7/details"));
    }

    #[test]
    fn connection_follows_last_contact() {
        let now = 1_000_000.0;
        assert_eq!(connection(Some(now - 60.0), now), "online");
        assert_eq!(connection(Some(now - ONLINE_SECS - 1.0), now), "stale");
        assert_eq!(connection(Some(now - STALE_SECS - 1.0), now), "offline");
        assert_eq!(connection(None, now), "offline");
        assert_eq!(connection(Some(f64::NAN), now), "offline");
    }

    #[test]
    fn worst_state_orders_critical_over_warning_over_unknown() {
        assert_eq!(worst(["ok", "warning", "unknown"]), Some("warning"));
        assert_eq!(worst(["ok", "unknown"]), Some("unknown"));
        assert_eq!(worst(["critical", "ok"]), Some("critical"));
        assert_eq!(worst(Vec::<&str>::new()), None);
    }

    #[test]
    fn inventory_is_reduced_to_the_contract() {
        let now = 1_731_000_000.0;
        let input = json!({
            "os": { "family": " MacOS ", "name": "<b>macOS</b>\u{1b}", "version": "14.5", "arch": "aarch64", "kernel": "x".repeat(500), "extra": 1 },
            "hardware": { "manufacturer": "Apple", "model": "Mac14,2", "serial": "", "cpu_model": "M2", "cpu_cores": 8, "ram_mb": -1,
                          "disks": [{ "mount": "/", "fs": "apfs", "total_gb": 494.38 }, "junk"],
                          "macs": ["AA-BB-CC-DD-EE-FF", "aa:bb:cc:dd:ee:ff", "nope", "aa:bb:cc:dd:ee"] },
            "agent": { "version": "0.2.0", "target": "aarch64-apple-darwin" },
            "collected_at": now + 10_000.0,
            "evil": "x",
        });
        let inv = parse_inventory(&input, now).unwrap();
        assert_eq!(inv["os"]["family"], json!("macos"));
        assert_eq!(inv["os"]["name"], json!("<b>macOS</b>"), "kept as text, escaped by the UI");
        assert_eq!(inv["os"]["kernel"].as_str().unwrap().len(), STR_MAX);
        assert!(inv["os"].get("extra").is_none() && inv.get("evil").is_none());
        assert_eq!(inv["hardware"]["ram_mb"], Value::Null);
        assert_eq!(inv["hardware"]["disks"], json!([{ "mount": "/", "fs": "apfs", "total_gb": 494.4 }]));
        assert_eq!(inv["hardware"]["macs"], json!(["aa:bb:cc:dd:ee:ff"]));
        assert_eq!(inv["collected_at"], json!(now), "a future time is now");
        assert_eq!(inv["hardware"]["bios_version"], json!(""), "an older agent sends no BIOS fields");
        let new = json!({ "os": { "family": "windows" }, "hardware": { "bios_vendor": "Dell Inc.", "bios_version": "1.21.0\u{202E}",
                          "bios_date": "05/12/2023", "board_vendor": "Dell Inc.", "board_model": "0VJ1KM", "bios_extra": "x" } });
        let inv = parse_inventory(&new, now).unwrap();
        assert_eq!(inv["hardware"]["bios_version"], json!("1.21.0"), "bidi characters are stripped");
        assert_eq!((inv["hardware"]["board_model"].as_str(), inv["hardware"]["bios_date"].as_str()), (Some("0VJ1KM"), Some("05/12/2023")));
        assert!(inv["hardware"].get("bios_extra").is_none());
        assert!(parse_inventory(&json!({ "os": { "family": "plan9" } }), now).is_err());
        assert!(parse_inventory(&json!([]), now).is_err());
        let many = json!({ "os": { "family": "linux" }, "hardware": { "macs": vec!["aa:bb:cc:dd:ee:ff"; MAX_MACS + 1] } });
        assert!(parse_inventory(&many, now).is_err());
        let wrong = json!({ "os": { "family": "linux" }, "hardware": { "disks": "C:" } });
        assert!(parse_inventory(&wrong, now).is_err());
    }

    #[test]
    fn status_values_are_clamped_and_services_fixed() {
        let now = 1_731_000_000.0;
        let input = json!({ "cpu_percent": 250.0, "ram_used_mb": 6100, "ram_total_mb": "lots", "uptime_secs": 86400,
            "disks": [{ "mount": "C:\\", "used_gb": 200.14, "total_gb": 476.9 }],
            "services": [{ "name": "WinDefend", "state": "running" }, { "name": "x", "state": "rm -rf" }, { "state": "running" }],
            "collected_at": now - 600.0 });
        let s = parse_status(&input, now).unwrap();
        assert_eq!(s.cpu, json!(100.0));
        assert_eq!(s.ram_total_mb, Value::Null);
        assert_eq!(s.ts, now - 600.0);
        assert_eq!(s.disks, vec![json!({ "mount": "C:\\", "used_gb": 200.1, "total_gb": 476.9, "fs": "", "used_percent": null })]);
        let newer = json!({ "disks": [{ "mount": "/", "used_gb": 1.0, "total_gb": 2.0, "fs": "ext4", "used_percent": 150.0 }] });
        assert_eq!(parse_status(&newer, now).unwrap().disks, vec![json!({ "mount": "/", "used_gb": 1.0, "total_gb": 2.0, "fs": "ext4", "used_percent": 100.0 })]);
        assert_eq!(s.services, vec![json!({ "name": "WinDefend", "state": "running" }), json!({ "name": "x", "state": "unknown" })]);
        let many = json!({ "services": vec![json!({ "name": "s", "state": "running" }); MAX_SERVICES + 1] });
        assert!(parse_status(&many, now).is_err());
        assert!(parse_status(&json!("x"), now).is_err());
    }

    #[test]
    fn posture_keeps_fixed_ids_and_never_makes_encryption_critical() {
        let input = json!({ "checks": [
            { "id": "firewall_enabled", "state": "critical", "value": false },
            { "id": "disk_encryption", "state": "critical", "value": "off" },
            { "id": "rm_rf", "state": "critical", "value": 1 },
            { "id": "av_present", "state": "great", "value": { "a": 1 } },
            { "id": "updates_pending", "state": "warning", "value": 3 },
            { "id": "updates_pending", "state": "ok", "value": 0 },
        ], "collected_at": 1.0 });
        let checks = parse_posture(&input).unwrap();
        let ids: Vec<_> = checks.iter().map(|c| (c.id, c.state)).collect();
        assert_eq!(ids, vec![("firewall_enabled", "critical"), ("disk_encryption", "warning"), ("av_present", "unknown"), ("updates_pending", "ok")]);
        assert_eq!(checks[2].value, Value::Null);
        let many = json!({ "checks": vec![json!({ "id": "av_present", "state": "ok" }); MAX_CHECKS + 1] });
        assert!(parse_posture(&many).is_err());
    }

    #[test]
    fn posture_accepts_the_session_13c_windows_values() {
        let input = json!({ "checks": [
            { "id": "av_present", "state": "warning", "value": "multiple: Avast Antivirus, Norton Security Ultra" },
            { "id": "disk_encryption", "state": "ok", "value": "device_encryption_on" },
            { "id": "screen_lock", "state": "ok", "value": 900 },
        ] });
        let checks = parse_posture(&input).unwrap();
        let got: Vec<_> = checks.iter().map(|c| (c.id, c.state, c.value.clone())).collect();
        assert_eq!(got, vec![
            ("av_present", "warning", json!("multiple: Avast Antivirus, Norton Security Ultra")),
            ("disk_encryption", "ok", json!("device_encryption_on")),
            ("screen_lock", "ok", json!(900)),
        ]);
        let more = json!({ "checks": [
            { "id": "disk_encryption", "state": "unknown", "value": "home_edition" },
            { "id": "screen_lock", "state": "warning", "value": false },
        ] });
        let checks = parse_posture(&more).unwrap();
        assert_eq!((checks[0].state, &checks[0].value), ("unknown", &json!("home_edition")));
        assert_eq!((checks[1].state, &checks[1].value), ("warning", &json!(false)));
    }

    #[test]
    fn only_antivirus_and_windows_firewall_alert() {
        assert!(alerts_on("av_enabled", "linux") && alerts_on("av_realtime", "macos"));
        assert!(alerts_on("firewall_enabled", "windows"));
        assert!(!alerts_on("firewall_enabled", "macos") && !alerts_on("firewall_enabled", "linux"));
        assert!(!alerts_on("disk_encryption", "windows") && !alerts_on("updates_pending", "windows"));
    }

    #[test]
    fn macs_are_normalised() {
        assert_eq!(clean_mac("AA-bb-CC-dd-EE-ff").as_deref(), Some("aa:bb:cc:dd:ee:ff"));
        assert_eq!(clean_mac("aabbccddeeff"), None);
        assert_eq!(clean_mac("gg:bb:cc:dd:ee:ff"), None);
    }
}
