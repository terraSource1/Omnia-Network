// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Agent active response (0.3.4): an agent's local `agent.json` may let omnia-agent block a
//! source address in its own firewall for a while. This module is the server side:
//!
//! - a brute-force count from an agent's log lines (`log_collector/rules.rs`, the only trigger)
//!   files a proposal `block_ip_on_agent` in the Autopilot log, only when every guard holds: the
//!   agent's last state report says response is on, the address is not protected, no successful
//!   login from it on that agent in 24 h, no open proposal or active block for the same agent and
//!   address, no rejection in 7 days, and the activity is at `confirm`;
//! - a person confirms it (the handler writes the block and bumps the agent's configuration serial),
//!   or an Admin blocks an address by hand (`POST .../response/blocks`, audited);
//! - an Admin lifts a block (`DELETE .../response/blocks/:id`, audited) or the undo of a proposal;
//! - the signed agent document carries `response.blocks` (unexpired blocks only, see
//!   [`document_response`]); the agent reports what it applied with `POST /api/endpoint/response-state`.
//!
//! Protected addresses are refused here and again on the agent. Tables `endpoint_response_blocks`
//! and `endpoint_response_state` are created lazily; nothing runs in the background.

use crate::anomaly_incident::clean_text;
use crate::audit_chain::{current_actor, record_here};
use crate::automation::{self, AutomationLevel};
use crate::automation_log::{self, HandlerOutcome, NewEntry};
use crate::context::AppContext;
use crate::endpoint_agent_config::bump_serial;
use crate::endpoint_agents::{self, rate_allows, AgentIdentity};
use crate::host_firewall::addr::{self, AddrRefusal};
use crate::log_collector::rules;
use crate::py_compat::internal_server_error;
use crate::util_parse::int_path;
use crate::util_time::now_secs;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Map, Value};
use sqlx::SqlitePool;
use std::net::IpAddr;

/// The agent reports what it applied here (agent token, after every apply and at least hourly).
pub const STATE_PATH: &str = "/api/endpoint/response-state";
/// The Autopilot activity and action of a proposal.
pub const ACTIVITY: &str = "endpoint_response";
pub const ACTION: &str = "block_ip_on_agent";
/// Active blocks per agent at most.
pub const MAX_BLOCKS: usize = 256;
pub const MIN_MINUTES: i64 = 5;
pub const MAX_MINUTES: i64 = 43_200;
pub const DEFAULT_MINUTES: i64 = 1_440;
/// The state report body at most (the lists are capped at [`LIST_MAX`] entries).
pub const STATE_BODY_MAX: usize = 64 * 1024;
const LIST_MAX: usize = 300;
const STATE_PER_MINUTE: u32 = 30;
const SUCCESS_WINDOW_SECS: f64 = 86_400.0;
const REJECT_COOLDOWN_DAYS: i64 = 7;
const REASON_MAX_CHARS: usize = 120;
/// `automation_log.actor` of the proposals.
const ACTOR: &str = "omnia_autopilot";
/// Words the agent may send (anything else is refused, so a newer agent is noticed at once).
pub const METHODS: [&str; 4] = ["nftables", "crowdsec", "windows_firewall", "none"];
pub const DETECTED: [&str; 7] = ["ufw", "firewalld", "fail2ban", "crowdsec", "docker", "iptables_legacy", "windows_firewall_off"];
pub const REFUSED_REASONS: [&str; 10] =
    ["protected_lan", "protected_server", "own_address", "gateway", "dns", "admin_session", "local_never_block", "limit", "invalid", "expired"];
pub const ERRORS: [&str; 4] = ["no_permission", "nft_missing", "firewall_off", "apply_failed"];

const TABLES: &str = "
    CREATE TABLE IF NOT EXISTS endpoint_response_blocks (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        agent_id INTEGER NOT NULL,
        ip TEXT NOT NULL,
        until REAL NOT NULL,
        reason TEXT NOT NULL DEFAULT '',
        created_by TEXT NOT NULL DEFAULT '',
        created_at REAL NOT NULL,
        automation_id INTEGER,
        removed_at REAL,
        removed_by TEXT);
    CREATE INDEX IF NOT EXISTS endpoint_response_blocks_agent ON endpoint_response_blocks (agent_id, ip);
    CREATE TABLE IF NOT EXISTS endpoint_response_state (
        agent_id INTEGER PRIMARY KEY,
        state_json TEXT NOT NULL,
        received_at REAL NOT NULL);
";

/// Serialises the check-then-insert of a block, so two requests cannot both pass the duplicate check.
static BLOCK_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub async fn ensure_tables(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::raw_sql(TABLES).execute(pool).await.map(|_| ())
}

/// Protected addresses, refused with a fixed reason: the classes Omnia never blocks (loopback,
/// unspecified, multicast, broadcast), the LAN ranges (RFC 1918, 100.64/10, fc00::/7, link-local),
/// and this server's own addresses. `raw` is the text to block; the parsed address comes back.
pub fn blockable(raw: &str, own: &[IpAddr]) -> Result<IpAddr, &'static str> {
    let ip = addr::parse_target(raw, own).map_err(|refusal| match refusal {
        AddrRefusal::NotAnAddress => "invalid",
        AddrRefusal::OwnAddress => "own_address",
        AddrRefusal::LinkLocal => "protected_lan",
        _ => "protected_server",
    })?;
    if is_lan(ip) {
        return Err("protected_lan");
    }
    Ok(ip)
}

/// RFC 1918, 100.64.0.0/10 (carrier-grade NAT), fc00::/7 (unique local).
fn is_lan(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 0x40),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00,
    }
}

pub fn duration_ok(minutes: i64) -> bool {
    (MIN_MINUTES..=MAX_MINUTES).contains(&minutes)
}

/// `value` as a list of at most [`LIST_MAX`] items, each one turned into a checked value by `item`.
fn entries(value: Option<&Value>, item: impl Fn(&Value) -> Option<Value>) -> Result<Vec<Value>, &'static str> {
    let Some(value) = value else { return Ok(Vec::new()) };
    let items = value.as_array().ok_or("invalid")?;
    if items.len() > LIST_MAX {
        return Err("too_many_entries");
    }
    items.iter().map(|i| item(i).ok_or("invalid")).collect()
}

/// `{"ip", "until"}` of one applied block, the address parsed and the time a whole number.
fn applied_item(item: &Value) -> Option<Value> {
    let ip = item.get("ip")?.as_str()?.parse::<IpAddr>().ok()?;
    let until = item.get("until")?.as_i64().filter(|u| *u >= 0)?;
    Some(json!({ "ip": ip.to_string(), "until": until }))
}

/// `{"ip", "reason"}` of one refused address.
fn refused_item(item: &Value) -> Option<Value> {
    let ip = item.get("ip")?.as_str()?.parse::<IpAddr>().ok()?;
    let reason = item.get("reason")?.as_str().filter(|r| REFUSED_REASONS.contains(r))?;
    Some(json!({ "ip": ip.to_string(), "reason": reason }))
}

/// The agent's state report, checked. Every word must be one of the fixed ids, every address must
/// parse, every list has at most [`LIST_MAX`] items; unknown extra keys are dropped. Returns the
/// stored form (with `received_at`) or the refusal code.
pub fn checked_state(input: &Value, now: f64) -> Result<Value, &'static str> {
    let map = input.as_object().ok_or("invalid")?;
    let enabled = map.get("enabled").and_then(Value::as_bool).ok_or("invalid")?;
    let method = map.get("method").and_then(Value::as_str).filter(|m| METHODS.contains(m)).ok_or("invalid")?;
    let detected = entries(map.get("detected"), |d| d.as_str().filter(|d| DETECTED.contains(d)).map(|d| json!(d)))?;
    let applied = entries(map.get("applied"), applied_item)?;
    let refused = entries(map.get("refused"), refused_item)?;
    let error = match map.get("error") {
        None => "",
        Some(value) => value.as_str().filter(|e| e.is_empty() || ERRORS.contains(e)).ok_or("invalid")?,
    };
    let checked_at = map.get("checked_at").and_then(Value::as_i64).filter(|t| *t >= 0).ok_or("invalid")?;
    Ok(json!({
        "enabled": enabled,
        "method": method,
        "detected": detected,
        "applied": applied,
        "refused": refused,
        "error": error,
        "checked_at": checked_at,
        "received_at": now.floor() as i64,
    }))
}

/// Refusal code → HTTP status (the codes of this module).
fn status_of(code: &str) -> StatusCode {
    match code {
        "agent_not_found" | "block_not_found" => StatusCode::NOT_FOUND,
        "already_blocked" | "too_many_blocks" | "agent_revoked" => StatusCode::CONFLICT,
        "bad_duration" | "invalid_body" => StatusCode::BAD_REQUEST,
        _ => StatusCode::UNPROCESSABLE_ENTITY,
    }
}

fn refuse(status: StatusCode, code: &str) -> Response {
    (status, Json(json!({ "detail": code, "code": code, "error": code }))).into_response()
}

fn storage_error(what: &str, e: sqlx::Error) -> Response {
    tracing::error!("{what}: {e}");
    internal_server_error()
}

/// Whether the agent is known and not revoked (`None`: no such agent).
async fn agent_revoked(pool: &SqlitePool, agent_id: i64) -> Result<Option<bool>, sqlx::Error> {
    endpoint_agents::ensure_tables(pool).await?;
    let revoked: Option<i64> = sqlx::query_scalar("SELECT revoked FROM endpoint_agents WHERE id = ?").bind(agent_id).fetch_optional(pool).await?;
    Ok(revoked.map(|r| r != 0))
}

async fn active_count(pool: &SqlitePool, agent_id: i64, now: f64) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT COUNT(*) FROM endpoint_response_blocks WHERE agent_id = ? AND removed_at IS NULL AND until > ?")
        .bind(agent_id)
        .bind(now)
        .fetch_one(pool)
        .await
}

async fn is_blocked(pool: &SqlitePool, agent_id: i64, ip: &str, now: f64) -> Result<bool, sqlx::Error> {
    let found: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM endpoint_response_blocks WHERE agent_id = ? AND ip = ? AND removed_at IS NULL AND until > ? LIMIT 1",
    )
    .bind(agent_id)
    .bind(ip)
    .bind(now)
    .fetch_optional(pool)
    .await?;
    Ok(found.is_some())
}

/// Whether the agent's last state report says its response is on.
async fn reports_enabled(pool: &SqlitePool, agent_id: i64) -> Result<bool, sqlx::Error> {
    let raw: Option<String> = sqlx::query_scalar("SELECT state_json FROM endpoint_response_state WHERE agent_id = ?").bind(agent_id).fetch_optional(pool).await?;
    Ok(raw.and_then(|r| serde_json::from_str::<Value>(&r).ok()).and_then(|v| v["enabled"].as_bool()) == Some(true))
}

/// Whether `ip` logged in successfully on this agent within the last 24 hours.
async fn logged_in_here(pool: &SqlitePool, agent_id: i64, ip: &str, now: f64) -> Result<bool, sqlx::Error> {
    let [first, second] = rules::SUCCESS_RULE_IDS;
    let found: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM log_events WHERE agent_id = ? AND src_ip = ? AND rule_id IN (?, ?) AND received_at >= ? LIMIT 1",
    )
    .bind(agent_id)
    .bind(ip)
    .bind(first)
    .bind(second)
    .bind(now - SUCCESS_WINDOW_SECS)
    .fetch_optional(pool)
    .await?;
    Ok(found.is_some())
}

/// One brute-force hit from an agent's log lines (the only trigger of a proposal).
pub struct Hit<'a> {
    pub agent_id: i64,
    pub ip: IpAddr,
    pub hostname: &'a str,
    pub count: usize,
    pub minutes: i64,
    pub rule_id: &'a str,
}

/// Files the proposal for a hit when every guard holds; the entry id, or `None`. A database error
/// is returned to the caller, which logs it: nothing is filed when the state is unknown.
pub async fn propose(ctx: &AppContext, hit: Hit<'_>) -> Result<Option<i64>, sqlx::Error> {
    let level = automation::level(ctx, ACTIVITY).await;
    if level != AutomationLevel::Confirm {
        return Ok(None);
    }
    let pool = &ctx.pool;
    ensure_tables(pool).await?;
    let now = now_secs();
    let Ok(ip) = blockable(&hit.ip.to_string(), &addr::own_addresses()) else { return Ok(None) };
    let ip = ip.to_string();
    let target = format!("{}:{ip}", hit.agent_id);
    let may_block = agent_revoked(pool, hit.agent_id).await? == Some(false)
        && reports_enabled(pool, hit.agent_id).await?
        && active_count(pool, hit.agent_id, now).await? < MAX_BLOCKS as i64
        && !is_blocked(pool, hit.agent_id, &ip, now).await?
        && !logged_in_here(pool, hit.agent_id, &ip, now).await?;
    if !may_block
        || automation_log::has_open(ctx, ACTIVITY, ACTION, &target).await
        || automation_log::recently_rejected(ctx, ACTIVITY, ACTION, &target, REJECT_COOLDOWN_DAYS).await
    {
        return Ok(None);
    }
    let details = json!({
        "agent_id": hit.agent_id,
        "hostname": clean_text(hit.hostname),
        "ip": ip,
        "count": hit.count,
        "minutes": hit.minutes,
        "rule_id": hit.rule_id,
        "duration_minutes": DEFAULT_MINUTES,
    });
    let entry = NewEntry {
        activity: ACTIVITY.into(),
        action: ACTION.into(),
        target,
        level: level.as_str().into(),
        status: "awaiting_confirmation".into(),
        reason: "brute_force".into(),
        actor: ACTOR.into(),
        details,
        undo: None,
    };
    automation_log::record(ctx, entry).await.map(Some)
}

/// A new block to write (manual or confirmed proposal).
pub struct NewBlock<'a> {
    pub agent_id: i64,
    pub ip: &'a str,
    pub minutes: i64,
    pub reason: &'a str,
    pub created_by: &'a str,
}

/// Writes an active block and bumps the agent's configuration serial. `Ok(Err(code))` for a
/// refusal (protected, unknown or revoked agent, duplicate, limit, duration).
pub async fn add_block(ctx: &AppContext, new: NewBlock<'_>) -> Result<Result<i64, &'static str>, sqlx::Error> {
    if !duration_ok(new.minutes) {
        return Ok(Err("bad_duration"));
    }
    let pool = &ctx.pool;
    ensure_tables(pool).await?;
    let ip = match blockable(new.ip, &addr::own_addresses()) {
        Ok(ip) => ip.to_string(),
        Err(code) => return Ok(Err(code)),
    };
    let _guard = BLOCK_LOCK.lock().await;
    let now = now_secs();
    match agent_revoked(pool, new.agent_id).await? {
        None => return Ok(Err("agent_not_found")),
        Some(true) => return Ok(Err("agent_revoked")),
        Some(false) => {}
    }
    if is_blocked(pool, new.agent_id, &ip, now).await? {
        return Ok(Err("already_blocked"));
    }
    if active_count(pool, new.agent_id, now).await? >= MAX_BLOCKS as i64 {
        return Ok(Err("too_many_blocks"));
    }
    let reason: String = clean_text(new.reason).chars().take(REASON_MAX_CHARS).collect();
    let until = now.floor() + new.minutes as f64 * 60.0;
    let id = sqlx::query("INSERT INTO endpoint_response_blocks (agent_id, ip, until, reason, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?)")
        .bind(new.agent_id)
        .bind(&ip)
        .bind(until)
        .bind(reason)
        .bind(new.created_by)
        .bind(now)
        .execute(pool)
        .await?
        .last_insert_rowid();
    bump_serial(pool).await?;
    Ok(Ok(id))
}

/// Lifts a block that is still active and bumps the serial. `Ok(Err("block_not_found"))` otherwise.
pub async fn remove_block(ctx: &AppContext, agent_id: i64, block_id: i64, by: &str) -> Result<Result<(), &'static str>, sqlx::Error> {
    ensure_tables(&ctx.pool).await?;
    let now = now_secs();
    let lifted = sqlx::query("UPDATE endpoint_response_blocks SET removed_at = ?, removed_by = ? WHERE id = ? AND agent_id = ? AND removed_at IS NULL AND until > ?")
        .bind(now)
        .bind(by)
        .bind(block_id)
        .bind(agent_id)
        .bind(now)
        .execute(&ctx.pool)
        .await?
        .rows_affected();
    if lifted == 0 {
        return Ok(Err("block_not_found"));
    }
    bump_serial(&ctx.pool).await?;
    Ok(Ok(()))
}

/// `block_ip_on_agent` confirmed (payload `{agent_id, ip, duration_minutes}`, set by [`propose`]):
/// the block is written, and the undo payload names it.
pub async fn block_on_confirm(ctx: &AppContext, payload: &Value) -> HandlerOutcome {
    let (Some(agent_id), Some(ip), Some(minutes)) = (payload["agent_id"].as_i64(), payload["ip"].as_str(), payload["duration_minutes"].as_i64()) else {
        return HandlerOutcome::Failed("invalid payload".into());
    };
    // the proposal may be days old: an address that has logged in here since is not blocked
    if let Ok(parsed) = blockable(ip, &addr::own_addresses()) {
        match logged_in_here(&ctx.pool, agent_id, &parsed.to_string(), now_secs()).await {
            Ok(true) => return HandlerOutcome::Failed("logged_in_since".into()),
            Ok(false) => {}
            Err(e) => {
                tracing::warn!("endpoint response login check failed: {e}");
                return HandlerOutcome::Failed("database error".into());
            }
        }
    }
    match add_block(ctx, NewBlock { agent_id, ip, minutes, reason: "brute_force", created_by: ACTOR }).await {
        Ok(Ok(block_id)) => HandlerOutcome::DoneWithUndo(json!({ "agent_id": agent_id, "block_id": block_id })),
        Ok(Err(code)) => HandlerOutcome::Failed(code.into()),
        Err(e) => {
            tracing::warn!("endpoint response block not written: {e}");
            HandlerOutcome::Failed("database error".into())
        }
    }
}

/// `undo:block_ip_on_agent` (payload `{agent_id, block_id}`): lifts the block the confirmation wrote.
pub async fn undo_block(ctx: &AppContext, payload: &Value) -> HandlerOutcome {
    let (Some(agent_id), Some(block_id)) = (payload["agent_id"].as_i64(), payload["block_id"].as_i64()) else {
        return HandlerOutcome::Failed("invalid payload".into());
    };
    match remove_block(ctx, agent_id, block_id, "undo").await {
        Ok(Ok(())) => HandlerOutcome::Done,
        Ok(Err(_)) => HandlerOutcome::Failed("changed since".into()),
        Err(e) => {
            tracing::warn!("endpoint response undo not written: {e}");
            HandlerOutcome::Failed("database error".into())
        }
    }
}

/// The `response` section of the signed agent document: the unexpired blocks, oldest expiry
/// first, at most [`MAX_BLOCKS`]. Blocks that lapsed are marked `expired` here, so they are never
/// counted again. An empty list means "remove all of Omnia's blocks".
pub async fn document_response(pool: &SqlitePool, agent_id: i64, now: f64) -> Result<Value, sqlx::Error> {
    ensure_tables(pool).await?;
    sqlx::query("UPDATE endpoint_response_blocks SET removed_at = ?, removed_by = 'expired' WHERE agent_id = ? AND removed_at IS NULL AND until <= ?")
        .bind(now)
        .bind(agent_id)
        .bind(now)
        .execute(pool)
        .await?;
    let rows: Vec<(String, f64)> = sqlx::query_as(
        "SELECT ip, until FROM endpoint_response_blocks WHERE agent_id = ? AND removed_at IS NULL AND until > ? ORDER BY until, id LIMIT ?",
    )
    .bind(agent_id)
    .bind(now)
    .bind(MAX_BLOCKS as i64)
    .fetch_all(pool)
    .await?;
    let blocks: Vec<Value> = rows.into_iter().map(|(ip, until)| json!({ "ip": ip, "until": until.floor() as i64 })).collect();
    Ok(json!({ "blocks": blocks }))
}

/// `POST /api/endpoint/response-state` (agent token): the checked state, kept as the agent's last.
pub async fn post_state(State(ctx): State<AppContext>, agent: AgentIdentity, body: Bytes) -> Response {
    if !rate_allows(agent.agent_id, STATE_PATH, STATE_PER_MINUTE, ctx.settings.lite) {
        return refuse(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    }
    if body.len() > STATE_BODY_MAX {
        return refuse(StatusCode::PAYLOAD_TOO_LARGE, "body_too_large");
    }
    let state = match serde_json::from_slice::<Value>(&body).map_err(|_| "invalid").and_then(|v| checked_state(&v, now_secs())) {
        Ok(state) => state,
        Err(code) => return refuse(StatusCode::UNPROCESSABLE_ENTITY, code),
    };
    let stored = async {
        ensure_tables(&ctx.pool).await?;
        sqlx::query(
            "INSERT INTO endpoint_response_state (agent_id, state_json, received_at) VALUES (?, ?, ?) \
             ON CONFLICT(agent_id) DO UPDATE SET state_json = excluded.state_json, received_at = excluded.received_at",
        )
        .bind(agent.agent_id)
        .bind(state.to_string())
        .bind(now_secs())
        .execute(&ctx.pool)
        .await
        .map(|_| ())
    }
    .await;
    match stored {
        Ok(()) => Json(json!({ "status": "success", "agent_id": agent.agent_id, "enabled": state["enabled"] })).into_response(),
        Err(e) => storage_error("endpoint response state not stored", e),
    }
}

/// One active block as the API shows it.
async fn block_view(pool: &SqlitePool, block_id: i64) -> Result<Option<Value>, sqlx::Error> {
    let row: Option<(i64, String, f64, String, String, f64)> = sqlx::query_as(
        "SELECT id, ip, until, reason, created_by, created_at FROM endpoint_response_blocks WHERE id = ?",
    )
    .bind(block_id)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|(id, ip, until, reason, created_by, created_at)| {
        json!({ "id": id, "ip": ip, "until": until.floor() as i64, "reason": reason, "created_by": created_by, "created_at": created_at.floor() as i64 })
    }))
}

fn limits() -> Value {
    json!({ "max_blocks": MAX_BLOCKS, "min_minutes": MIN_MINUTES, "max_minutes": MAX_MINUTES, "default_minutes": DEFAULT_MINUTES })
}

/// `GET /api/endpoint/agents/:id/response` (Admin): the last state report, the active blocks, limits.
pub async fn get_response(State(ctx): State<AppContext>, Path(id): Path<String>) -> Response {
    let agent_id = match int_path("id", id) {
        Ok(id) => id,
        Err(response) => return response,
    };
    let result = async {
        ensure_tables(&ctx.pool).await?;
        let hostname: Option<(String, i64)> = sqlx::query_as("SELECT hostname, revoked FROM endpoint_agents WHERE id = ?").bind(agent_id).fetch_optional(&ctx.pool).await?;
        let Some((hostname, revoked)) = hostname else { return Ok::<_, sqlx::Error>(None) };
        let raw: Option<String> = sqlx::query_scalar("SELECT state_json FROM endpoint_response_state WHERE agent_id = ?").bind(agent_id).fetch_optional(&ctx.pool).await?;
        let blocks: Vec<i64> = sqlx::query_scalar(
            "SELECT id FROM endpoint_response_blocks WHERE agent_id = ? AND removed_at IS NULL AND until > ? ORDER BY until, id LIMIT ?",
        )
        .bind(agent_id)
        .bind(now_secs())
        .bind(MAX_BLOCKS as i64)
        .fetch_all(&ctx.pool)
        .await?;
        let mut views = Vec::with_capacity(blocks.len());
        for block in blocks {
            views.extend(block_view(&ctx.pool, block).await?);
        }
        let state = raw.and_then(|r| serde_json::from_str::<Value>(&r).ok()).unwrap_or(Value::Null);
        Ok(Some(json!({
            "status": "success",
            "agent_id": agent_id,
            "hostname": hostname,
            "revoked": revoked != 0,
            "state": state,
            "blocks": views,
            "limits": limits(),
        })))
    }
    .await;
    match result {
        Ok(Some(answer)) => Json(answer).into_response(),
        Ok(None) => refuse(StatusCode::NOT_FOUND, "agent_not_found"),
        Err(e) => storage_error("endpoint response not readable", e),
    }
}

/// `{"ip": text, "duration_minutes": integer, "reason": text?}` of a manual block.
fn manual_input(body: &Bytes) -> Result<(String, i64, String), &'static str> {
    let value: Value = serde_json::from_slice(body).map_err(|_| "invalid_body")?;
    let map: Map<String, Value> = value.as_object().cloned().ok_or("invalid_body")?;
    let ip = map.get("ip").and_then(Value::as_str).ok_or("invalid")?.to_string();
    let minutes = map.get("duration_minutes").and_then(Value::as_i64).ok_or("bad_duration")?;
    let reason = match map.get("reason") {
        None | Some(Value::Null) => "manual".to_string(),
        Some(value) => value.as_str().ok_or("invalid")?.to_string(),
    };
    Ok((ip, minutes, reason))
}

/// `POST /api/endpoint/agents/:id/response/blocks` (Admin): `{ip, duration_minutes, reason?}`.
/// Audited: the Admin decided this block.
pub async fn add_manual_block(State(ctx): State<AppContext>, Path(id): Path<String>, body: Bytes) -> Response {
    let agent_id = match int_path("id", id) {
        Ok(id) => id,
        Err(response) => return response,
    };
    let (ip, minutes, reason) = match manual_input(&body) {
        Ok(input) => input,
        Err(code) => return refuse(status_of(code), code),
    };
    let actor = current_actor();
    let written = add_block(&ctx, NewBlock { agent_id, ip: &ip, minutes, reason: &reason, created_by: &actor }).await;
    match written {
        Ok(Ok(block_id)) => {
            let Ok(Some(block)) = block_view(&ctx.pool, block_id).await else { return internal_server_error() };
            let details = format!("endpoint agent {agent_id}: {} blocked for {minutes} minutes ({reason})", block["ip"].as_str().unwrap_or_default());
            record_here(&ctx.pool, "endpoint_response_block", &details).await;
            Json(json!({ "status": "success", "agent_id": agent_id, "block": block })).into_response()
        }
        Ok(Err(code)) => refuse(status_of(code), code),
        Err(e) => storage_error("endpoint response block not written", e),
    }
}

/// `DELETE /api/endpoint/agents/:id/response/blocks/:block_id` (Admin). Audited.
pub async fn delete_manual_block(State(ctx): State<AppContext>, Path((id, block)): Path<(String, String)>) -> Response {
    let (agent_id, block_id) = match (int_path("id", id), int_path("block_id", block)) {
        (Ok(agent), Ok(block)) => (agent, block),
        (Err(response), _) | (_, Err(response)) => return response,
    };
    let actor = current_actor();
    match remove_block(&ctx, agent_id, block_id, &actor).await {
        Ok(Ok(())) => {
            record_here(&ctx.pool, "endpoint_response_unblock", &format!("endpoint agent {agent_id}: block {block_id} lifted")).await;
            Json(json!({ "status": "success", "agent_id": agent_id, "block_id": block_id })).into_response()
        }
        Ok(Err(code)) => refuse(status_of(code), code),
        Err(e) => storage_error("endpoint response block not lifted", e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::sqlite::SqlitePoolOptions;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn protected_addresses_are_refused_with_their_reason() {
        let own = [ip("198.51.100.200")];
        for (raw, reason) in [
            ("10.1.2.3", "protected_lan"),
            ("172.16.0.9", "protected_lan"),
            ("192.168.1.5", "protected_lan"),
            ("100.64.0.1", "protected_lan"),
            ("fd00::5", "protected_lan"),
            ("fe80::1", "protected_lan"),
            ("169.254.1.1", "protected_lan"),
            ("::ffff:192.168.1.9", "protected_lan"),
            ("127.0.0.1", "protected_server"),
            ("::1", "protected_server"),
            ("0.0.0.0", "protected_server"),
            ("224.0.0.9", "protected_server"),
            ("255.255.255.255", "protected_server"),
            ("198.51.100.200", "own_address"),
            ("not-an-ip", "invalid"),
            ("198.51.100.0/24", "invalid"),
        ] {
            assert_eq!(blockable(raw, &own), Err(reason), "{raw}");
        }
        // the public addresses (and the public side of 100.64/10 and 172.32/12) may be blocked
        for raw in ["203.0.113.9", "2001:db8::1", "100.128.0.1", "172.32.0.1", " 198.51.100.7 "] {
            assert!(blockable(raw, &own).is_ok(), "{raw}");
        }
        assert_eq!(blockable("::ffff:203.0.113.9", &own), Ok(ip("203.0.113.9")), "mapped addresses are canonical");
    }

    #[test]
    fn durations_are_five_minutes_to_thirty_days() {
        assert!(duration_ok(5) && duration_ok(1440) && duration_ok(43_200));
        assert!(!duration_ok(4) && !duration_ok(43_201) && !duration_ok(-1));
    }

    fn report() -> Value {
        json!({
            "enabled": true, "method": "nftables", "detected": ["ufw", "fail2ban"],
            "applied": [{ "ip": "203.0.113.9", "until": 1797000000 }],
            "refused": [{ "ip": "192.168.1.5", "reason": "protected_lan" }],
            "error": "", "checked_at": 1796990000
        })
    }

    #[test]
    fn the_state_report_is_checked_and_stored_in_a_fixed_form() {
        let stored = checked_state(&report(), 1_796_990_100.7).unwrap();
        assert_eq!(stored["enabled"], json!(true));
        assert_eq!(stored["applied"], json!([{ "ip": "203.0.113.9", "until": 1797000000 }]));
        assert_eq!(stored["refused"], json!([{ "ip": "192.168.1.5", "reason": "protected_lan" }]));
        assert_eq!((stored["checked_at"].clone(), stored["received_at"].clone()), (json!(1796990000), json!(1796990100)));
        // the optional lists and error may be left out; unknown keys are dropped
        let minimal = json!({ "enabled": false, "method": "none", "checked_at": 5, "extra": { "x": 1 } });
        let stored = checked_state(&minimal, 6.0).unwrap();
        assert_eq!((stored["detected"].clone(), stored["error"].clone()), (json!([]), json!("")));
        assert!(stored.get("extra").is_none());
        // every refusal is a fixed word or a parsed address
        let mut bad = report();
        bad["method"] = json!("ufw");
        assert_eq!(checked_state(&bad, 0.0), Err("invalid"));
        let mut bad = report();
        bad["detected"] = json!(["ufw", "mystery"]);
        assert_eq!(checked_state(&bad, 0.0), Err("invalid"));
        let mut bad = report();
        bad["refused"] = json!([{ "ip": "192.168.1.5", "reason": "because" }]);
        assert_eq!(checked_state(&bad, 0.0), Err("invalid"));
        let mut bad = report();
        bad["applied"] = json!([{ "ip": "203.0.113.999", "until": 1 }]);
        assert_eq!(checked_state(&bad, 0.0), Err("invalid"));
        let mut bad = report();
        bad["applied"] = json!([{ "ip": "203.0.113.9", "until": -4 }]);
        assert_eq!(checked_state(&bad, 0.0), Err("invalid"));
        let mut bad = report();
        bad["error"] = json!("segfault");
        assert_eq!(checked_state(&bad, 0.0), Err("invalid"));
        let mut bad = report();
        bad["enabled"] = json!("true");
        assert_eq!(checked_state(&bad, 0.0), Err("invalid"));
        let mut bad = report();
        bad.as_object_mut().unwrap().remove("checked_at");
        assert_eq!(checked_state(&bad, 0.0), Err("invalid"));
        assert_eq!(checked_state(&json!([1]), 0.0), Err("invalid"));
        let mut long = report();
        long["applied"] = json!((0..=LIST_MAX).map(|n| json!({ "ip": format!("203.0.113.{}", n % 200), "until": 1 })).collect::<Vec<_>>());
        assert_eq!(checked_state(&long, 0.0), Err("too_many_entries"));
    }

    #[test]
    fn the_manual_block_input_is_checked() {
        let (addr, minutes, reason) = manual_input(&Bytes::from(r#"{"ip":"203.0.113.4","duration_minutes":60}"#)).unwrap();
        assert_eq!((addr.as_str(), minutes, reason.as_str()), ("203.0.113.4", 60, "manual"));
        assert_eq!(manual_input(&Bytes::from(r#"{"ip":"203.0.113.4","duration_minutes":"1h"}"#)), Err("bad_duration"));
        assert_eq!(manual_input(&Bytes::from(r#"{"ip":"203.0.113.4"}"#)), Err("bad_duration"));
        assert_eq!(manual_input(&Bytes::from(r#"{"duration_minutes":60}"#)), Err("invalid"));
        assert_eq!(manual_input(&Bytes::from(r#"{"ip":"203.0.113.4","duration_minutes":60,"reason":3}"#)), Err("invalid"));
        assert_eq!(manual_input(&Bytes::from("[]")), Err("invalid_body"));
    }

    #[test]
    fn refusal_codes_have_their_statuses() {
        assert_eq!(status_of("already_blocked"), StatusCode::CONFLICT);
        assert_eq!(status_of("block_not_found"), StatusCode::NOT_FOUND);
        assert_eq!(status_of("bad_duration"), StatusCode::BAD_REQUEST);
        assert_eq!(status_of("protected_lan"), StatusCode::UNPROCESSABLE_ENTITY);
    }

    async fn pool() -> SqlitePool {
        let pool = SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
        ensure_tables(&pool).await.unwrap();
        pool
    }

    #[tokio::test]
    async fn the_document_lists_only_unexpired_blocks_and_always_has_response() {
        let pool = pool().await;
        let empty = document_response(&pool, 1, 1000.0).await.unwrap();
        assert_eq!(empty, json!({ "blocks": [] }), "an empty list is still there");
        for (agent, address, until) in [(1, "203.0.113.1", 2000.0), (1, "203.0.113.2", 900.0), (2, "203.0.113.3", 3000.0)] {
            sqlx::query("INSERT INTO endpoint_response_blocks (agent_id, ip, until, created_by, created_at) VALUES (?, ?, ?, 'x', 0)")
                .bind(agent)
                .bind(address)
                .bind(until)
                .execute(&pool)
                .await
                .unwrap();
        }
        let doc = document_response(&pool, 1, 1000.0).await.unwrap();
        assert_eq!(doc, json!({ "blocks": [{ "ip": "203.0.113.1", "until": 2000 }] }), "the lapsed one is left out, the other agent's is not here");
        let marked: Option<String> = sqlx::query_scalar("SELECT removed_by FROM endpoint_response_blocks WHERE ip = '203.0.113.2'").fetch_optional(&pool).await.unwrap();
        assert_eq!(marked.as_deref(), Some("expired"));
    }

    #[tokio::test]
    async fn a_state_report_is_kept_as_the_last_one_per_agent() {
        let pool = pool().await;
        assert!(!reports_enabled(&pool, 3).await.unwrap(), "no report: not on");
        let stored = checked_state(&report(), 1.0).unwrap();
        sqlx::query("INSERT INTO endpoint_response_state (agent_id, state_json, received_at) VALUES (3, ?, 1)").bind(stored.to_string()).execute(&pool).await.unwrap();
        assert!(reports_enabled(&pool, 3).await.unwrap());
        let off = checked_state(&json!({ "enabled": false, "method": "none", "checked_at": 2 }), 2.0).unwrap();
        sqlx::query("UPDATE endpoint_response_state SET state_json = ? WHERE agent_id = 3").bind(off.to_string()).execute(&pool).await.unwrap();
        assert!(!reports_enabled(&pool, 3).await.unwrap(), "the last report says off");
    }
}
