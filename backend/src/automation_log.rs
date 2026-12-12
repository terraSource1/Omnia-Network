// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Omnia Autopilot action log (`/api/automations/log*`): every analysis, proposal and action an
//! automation takes, with the confirm / reject / undo flow. Rust-only table, created lazily.
//!
//! Actions are run only through `run_handler`, keyed by the entry's fixed `action` id; nothing an
//! AI model wrote is ever parsed into an action.

use crate::auth_routes::detail;
use crate::automation::{self, AutomationLevel};
use crate::context::AppContext;
use crate::db_json::row_to_object;
use crate::py_compat::internal_server_error;
use crate::security_routes::current_user;
use crate::validation::{optional, parse_params, Field};
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use crate::util_time::now_iso;
use chrono::{Duration, Utc};
use serde_json::{json, Map, Value};
use sqlx::SqlitePool;
use std::collections::HashMap;
use std::net::SocketAddr;

pub const STATUSES: [&str; 8] = ["proposed", "awaiting_confirmation", "confirmed", "rejected", "done", "failed", "undone", "expired"];
pub const LEVELS: [&str; 4] = ["off", "suggest", "confirm", "auto"];
const MAX_ACTIVITY_CHARS: usize = 64;
/// `target` and `reason` are cut to this many characters when written (they may hold scan data).
const MAX_TEXT_CHARS: usize = 512;
const RETENTION_DAYS: i64 = 180;
const MAX_ROWS: i64 = 20_000;
/// A proposal still waiting for a person (`proposed` or `awaiting_confirmation`) expires after this many days.
const CONFIRM_WITHIN_DAYS: i64 = 7;
/// `details` larger than this is stored as `{"truncated": true}`; a larger `undo` is refused.
const MAX_DETAILS_BYTES: usize = 16 * 1024;
const ENTRY_COLUMNS: &str = "id, created_at, activity, action, target, level, status, reason, actor, details_json, \
                             undo_json IS NOT NULL AND status = 'done' AS undo_available, decided_at, decided_by, undone_at, undone_by";

const LIST_FIELDS: [Field; 4] = [
    Field::int("limit").or("50").ge(1).le(200),
    Field::int("before_id").or("null").nullable(),
    optional("activity").max(MAX_ACTIVITY_CHARS),
    optional("status"),
];

/// One entry to write. `undo` is the payload of the `undo:<action>` handler, or `None` when the
/// action cannot be undone.
pub struct NewEntry {
    pub activity: String,
    pub action: String,
    pub target: String,
    pub level: String,
    pub status: String,
    pub reason: String,
    pub actor: String,
    pub details: Value,
    pub undo: Option<Value>,
}

/// The oldest `created_at` of a proposal still open for a person (older ones expire).
pub fn open_since() -> String {
    iso_days_ago(CONFIRM_WITHIN_DAYS)
}

fn iso_days_ago(days: i64) -> String {
    (Utc::now() - Duration::days(days)).format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

async fn ensure_table(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS automation_log (id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL, \
         activity TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL DEFAULT '', level TEXT NOT NULL, status TEXT NOT NULL, \
         reason TEXT NOT NULL DEFAULT '', actor TEXT NOT NULL, details_json TEXT NOT NULL DEFAULT '{}', undo_json TEXT, \
         decided_at TEXT, decided_by TEXT, undone_at TEXT, undone_by TEXT);",
    )
    .execute(pool)
    .await?;
    sqlx::query("CREATE INDEX IF NOT EXISTS idx_automation_log_created_at ON automation_log (created_at);").execute(pool).await?;
    sqlx::query("CREATE INDEX IF NOT EXISTS idx_automation_log_status_activity ON automation_log (status, activity);").execute(pool).await?;
    Ok(())
}

fn check_entry(entry: &NewEntry) -> Result<(), String> {
    if entry.undo.as_ref().is_some_and(|u| u.to_string().len() > MAX_DETAILS_BYTES) {
        return Err(format!("undo payload larger than {MAX_DETAILS_BYTES} bytes"));
    }
    if entry.activity.is_empty() || entry.activity.chars().count() > MAX_ACTIVITY_CHARS {
        return Err(format!("activity must be 1-{MAX_ACTIVITY_CHARS} characters"));
    }
    if entry.action.is_empty() {
        return Err("action must not be empty".into());
    }
    if !LEVELS.contains(&entry.level.as_str()) {
        return Err(format!("unknown level {:?}", entry.level));
    }
    if !STATUSES.contains(&entry.status.as_str()) {
        return Err(format!("unknown status {:?}", entry.status));
    }
    Ok(())
}

/// Writes `entry` and applies the retention (180 days, at most 20,000 rows). Returns the new id.
/// `target` and `reason` are cut to 512 characters and `details` over 16 KB is stored as
/// `{"truncated": true}`; an undo payload over 16 KB is refused, as a partial one cannot undo.
pub async fn record(ctx: &AppContext, entry: NewEntry) -> Result<i64, sqlx::Error> {
    record_in(&ctx.pool, entry).await
}

async fn record_in(pool: &SqlitePool, entry: NewEntry) -> Result<i64, sqlx::Error> {
    check_entry(&entry).map_err(|e| sqlx::Error::Protocol(format!("automation_log: {e}")))?;
    let target: String = entry.target.chars().take(MAX_TEXT_CHARS).collect();
    let reason: String = entry.reason.chars().take(MAX_TEXT_CHARS).collect();
    let mut details = entry.details.to_string();
    if details.len() > MAX_DETAILS_BYTES {
        details = json!({ "truncated": true }).to_string();
    }
    ensure_table(pool).await?;
    let mut tx = pool.begin().await?;
    let id = sqlx::query(
        "INSERT INTO automation_log (created_at, activity, action, target, level, status, reason, actor, details_json, undo_json) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);",
    )
    .bind(now_iso())
    .bind(&entry.activity)
    .bind(&entry.action)
    .bind(&target)
    .bind(&entry.level)
    .bind(&entry.status)
    .bind(&reason)
    .bind(&entry.actor)
    .bind(details)
    .bind(entry.undo.map(|u| u.to_string()))
    .execute(&mut *tx)
    .await?
    .last_insert_rowid();
    sqlx::query("DELETE FROM automation_log WHERE created_at < ?;").bind(iso_days_ago(RETENTION_DAYS)).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM automation_log WHERE id <= (SELECT id FROM automation_log ORDER BY id DESC LIMIT 1 OFFSET ?);")
        .bind(MAX_ROWS)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(id)
}

/// Whether an entry for `(activity, action, target)` is still `proposed` or
/// `awaiting_confirmation`: activities write a second one only once the first is decided.
/// A database error counts as open, so a broken log never multiplies entries.
pub async fn has_open(ctx: &AppContext, activity: &str, action: &str, target: &str) -> bool {
    match has_open_in(&ctx.pool, activity, action, target).await {
        Ok(open) => open,
        Err(e) => {
            tracing::warn!("automation log not readable: {e}");
            true
        }
    }
}

async fn has_open_in(pool: &SqlitePool, activity: &str, action: &str, target: &str) -> Result<bool, sqlx::Error> {
    ensure_table(pool).await?;
    expire_stale(pool).await?;
    let target: String = target.chars().take(MAX_TEXT_CHARS).collect();
    let open: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM automation_log WHERE activity = ? AND action = ? AND target = ? \
         AND status IN ('proposed', 'awaiting_confirmation') LIMIT 1;",
    )
    .bind(activity)
    .bind(action)
    .bind(target)
    .fetch_optional(pool)
    .await?;
    Ok(open.is_some())
}

/// Closes the undecided entries of `(activity, action, target)` a person made pointless by doing
/// the work by hand (a proposed registration of a device sorted since): `expired`, with the fixed
/// `reason`, so they no longer wait in the log as proposals. The number of entries closed.
pub async fn close_open(ctx: &AppContext, activity: &str, action: &str, target: &str, reason: &str, user: &str) -> Result<u64, sqlx::Error> {
    ensure_table(&ctx.pool).await?;
    let target: String = target.chars().take(MAX_TEXT_CHARS).collect();
    let closed = sqlx::query(
        "UPDATE automation_log SET status = 'expired', reason = ?, decided_at = ?, decided_by = ? \
         WHERE activity = ? AND action = ? AND target = ? AND status IN ('proposed', 'awaiting_confirmation');",
    )
    .bind(reason)
    .bind(now_iso())
    .bind(user)
    .bind(activity)
    .bind(action)
    .bind(target)
    .execute(&ctx.pool)
    .await?;
    Ok(closed.rows_affected())
}

/// Closes the undecided entries of `(activity, action)` that concern one device: those whose
/// details hold its `mac`, and those whose `target` is its `ip` (quarantine proposals target the
/// IP). Empty `mac` or `ip` matches nothing on that side. Only entries whose details hold
/// `threat_type` (a proposal for another threat of the same device stays). `expired`, with the
/// fixed `reason`. The number of entries closed.
#[allow(clippy::too_many_arguments)]
pub async fn close_open_for_device(ctx: &AppContext, activity: &str, action: &str, threat_type: &str, mac: &str, ip: &str, reason: &str, user: &str) -> Result<u64, sqlx::Error> {
    ensure_table(&ctx.pool).await?;
    let closed = sqlx::query(
        "UPDATE automation_log SET status = 'expired', reason = ?, decided_at = ?, decided_by = ? \
         WHERE activity = ? AND action = ? AND status IN ('proposed', 'awaiting_confirmation') \
         AND json_valid(details_json) AND json_extract(details_json, '$.threat_type') = ? \
         AND ((? <> '' AND target = ?) OR (? <> '' AND json_valid(details_json) AND UPPER(TRIM(json_extract(details_json, '$.mac'))) = ?));",
    )
    .bind(reason)
    .bind(now_iso())
    .bind(user)
    .bind(activity)
    .bind(action)
    .bind(threat_type)
    .bind(ip)
    .bind(ip)
    .bind(mac)
    .bind(mac)
    .execute(&ctx.pool)
    .await?;
    Ok(closed.rows_affected())
}

/// Whether an entry for `(activity, action, target)` was `rejected` within the last `days` days
/// (by its decision time): activities do not propose again what a person just turned down.
/// A database error counts as rejected, so a broken log never brings proposals back.
pub async fn recently_rejected(ctx: &AppContext, activity: &str, action: &str, target: &str, days: i64) -> bool {
    match recently_rejected_in(&ctx.pool, activity, action, target, days).await {
        Ok(rejected) => rejected,
        Err(e) => {
            tracing::warn!("automation log not readable: {e}");
            true
        }
    }
}

async fn recently_rejected_in(pool: &SqlitePool, activity: &str, action: &str, target: &str, days: i64) -> Result<bool, sqlx::Error> {
    ensure_table(pool).await?;
    let target: String = target.chars().take(MAX_TEXT_CHARS).collect();
    let rejected: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM automation_log WHERE activity = ? AND action = ? AND target = ? AND status = 'rejected' \
         AND COALESCE(decided_at, created_at) >= ? LIMIT 1;",
    )
    .bind(activity)
    .bind(action)
    .bind(target)
    .bind(iso_days_ago(days))
    .fetch_optional(pool)
    .await?;
    Ok(rejected.is_some())
}

/// The `auto` path: runs the handler `kind` with `payload` now and records `entry` as `done`
/// (undoable when the handler returned an undo payload) or `failed` with the handler's fixed
/// reason. The `status`, `undo` and (on failure) `reason` set in `entry` are replaced.
pub async fn act(ctx: &AppContext, entry: NewEntry, kind: &str, payload: &Value) -> Result<i64, sqlx::Error> {
    let entry = match run_handler(ctx, kind, payload).await {
        HandlerOutcome::Done => NewEntry { status: "done".into(), undo: None, ..entry },
        HandlerOutcome::DoneWithUndo(undo) => NewEntry { status: "done".into(), undo: Some(undo), ..entry },
        HandlerOutcome::Failed(reason) => {
            tracing::warn!("automation {}: action {kind} failed: {reason}", entry.activity);
            NewEntry { status: "failed".into(), reason, undo: None, ..entry }
        }
        HandlerOutcome::NoHandler => NewEntry { status: "failed".into(), reason: "no handler".into(), undo: None, ..entry },
    };
    record(ctx, entry).await
}

/// Creates the table when missing and marks lapsed entries `expired`: for readers outside this
/// module that query the log themselves (the MCP requests).
pub(crate) async fn refresh(ctx: &AppContext) -> Result<(), sqlx::Error> {
    ensure_table(&ctx.pool).await?;
    expire_stale(&ctx.pool).await
}

/// A `proposed` or `awaiting_confirmation` entry older than `CONFIRM_WITHIN_DAYS` days expires: it
/// can no longer be confirmed and a suggestion does not wait in the log forever.
async fn expire_stale(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE automation_log SET status = 'expired' WHERE status IN ('proposed', 'awaiting_confirmation') AND created_at < ?;")
        .bind(iso_days_ago(CONFIRM_WITHIN_DAYS))
        .execute(pool)
        .await?;
    expire_unauthorized_of_registered(pool).await
}

/// Open "unauthorized device" quarantine proposals for a device that is in the inventory by now
/// (registered before registration closed them): it is authorised. Other threats of the device
/// stay. Matched by MAC, since its address may have changed since the proposal.
async fn expire_unauthorized_of_registered(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    let inventory: Option<i64> = sqlx::query_scalar("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'Asset_Hardware';").fetch_optional(pool).await?;
    if inventory.is_none() {
        return Ok(());
    }
    sqlx::query(
        "UPDATE automation_log SET status = 'expired', reason = 'already registered', decided_at = ? \
         WHERE activity = ? AND action = ? AND status IN ('proposed', 'awaiting_confirmation') \
         AND json_valid(details_json) AND json_extract(details_json, '$.threat_type') = ? \
         AND TRIM(COALESCE(json_extract(details_json, '$.mac'), '')) <> '' \
         AND UPPER(TRIM(json_extract(details_json, '$.mac'))) IN (SELECT UPPER(TRIM(MAC_Address)) FROM Asset_Hardware WHERE TRIM(COALESCE(MAC_Address, '')) <> '');",
    )
    .bind(now_iso())
    .bind(crate::quarantine_proposal::ACTIVITY)
    .bind(crate::quarantine_proposal::ACTION)
    .bind(crate::rogue_watch::THREAT_TYPE)
    .execute(pool)
    .await
    .map(|_| ())
}

#[derive(Debug, PartialEq)]
pub enum HandlerOutcome {
    /// No handler for this kind: only the decision is recorded.
    NoHandler,
    Done,
    /// The action was done and can be undone with this payload (stored as `undo_json`, handed to
    /// `undo:<action>`).
    DoneWithUndo(Value),
    Failed(String),
}

/// The handler registry. `kind` is an entry's `action` (on confirm, with `details` as payload) or
/// `undo:<action>` (on undo, with the stored undo payload). Sessions 2-4 add their actions here.
///
/// `details` may carry scan data (hostnames, banners, certificates) that an attacker controls, and
/// text an AI model wrote. A handler takes its parameters only from fields Omnia set and validated
/// itself (ids, IPs, MACs it checked), never from free text in the payload.
async fn run_handler(ctx: &AppContext, kind: &str, payload: &Value) -> HandlerOutcome {
    match kind {
        #[cfg(test)]
        "test_dummy" | "undo:test_dummy" => tests::dummy_handler(kind, payload),
        "send_digest_email" => send_digest_email(ctx, payload).await,
        "register_device" => crate::device_triage::register_device(ctx, payload).await,
        "undo:register_device" => crate::device_triage::undo_register_device(ctx, payload).await,
        "open_incident" => crate::anomaly_incident::open_incident(ctx, payload).await,
        "undo:open_incident" => crate::anomaly_incident::undo_open_incident(ctx, payload).await,
        "assign_department" => crate::device_assignment::assign_department(ctx, payload).await,
        "undo:assign_department" => crate::device_assignment::undo_assign_department(ctx, payload).await,
        "quarantine_device" => crate::quarantine_proposal::quarantine_device(ctx, payload).await,
        "undo:quarantine_device" => crate::quarantine_proposal::undo_quarantine_device(ctx, payload).await,
        "run_nightly_scan" => crate::nightly_scan::run_nightly_scan(ctx, payload).await,
        "wake_device" => crate::wol_proposal::wake_device(ctx, payload).await,
        "block_ip_on_agent" => crate::endpoint_response::block_on_confirm(ctx, payload).await,
        "undo:block_ip_on_agent" => crate::endpoint_response::undo_block(ctx, payload).await,
        "shield_block_port" => crate::shield::autopilot::block_port(ctx, payload).await,
        "undo:shield_block_port" => crate::shield::autopilot::undo_block_port(ctx, payload).await,
        // requests of external AI agents (MCP, session 19c) that had no handler of their own
        "mcp_quarantine_device" => crate::mcp::action_tools::handlers::quarantine_device(ctx, payload).await,
        "undo:mcp_quarantine_device" => crate::mcp::action_tools::handlers::undo_quarantine_device(ctx, payload).await,
        "mcp_release_device" => crate::mcp::action_tools::handlers::release_device(ctx, payload).await,
        "mcp_lan_scan" => crate::mcp::action_tools::handlers::lan_scan(ctx, payload).await,
        "mcp_threat_status" => crate::mcp::action_tools::handlers::threat_status(ctx, payload).await,
        _ => HandlerOutcome::NoHandler,
    }
}

/// `send_digest_email` (payload `{"digest_id": n}`, written by the digest jobs): e-mails a
/// stored digest. The SMTP error is only logged; the entry gets a fixed reason.
async fn send_digest_email(ctx: &AppContext, payload: &Value) -> HandlerOutcome {
    let Some(id) = payload["digest_id"].as_i64() else {
        return HandlerOutcome::Failed("digest_id missing".into());
    };
    match crate::digests::send_email(ctx, id).await {
        Ok(()) => HandlerOutcome::Done,
        Err(e) => {
            tracing::warn!("digest {id} not e-mailed: {e}");
            HandlerOutcome::Failed("e-mail not sent".into())
        }
    }
}

/// The API shape of a row: `details` parsed and capped, `undo_json` never sent.
fn entry_json(mut row: Map<String, Value>) -> Value {
    let raw = row.remove("details_json").and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default();
    let details = if raw.len() > MAX_DETAILS_BYTES {
        json!({ "truncated": true })
    } else {
        serde_json::from_str::<Value>(&raw).ok().filter(Value::is_object).unwrap_or_else(|| json!({}))
    };
    row.insert("details".into(), details);
    let undo = row.get("undo_available").and_then(Value::as_i64) == Some(1);
    row.insert("undo_available".into(), json!(undo));
    Value::Object(row)
}

async fn fetch_entry(pool: &SqlitePool, id: i64) -> Result<Option<Value>, sqlx::Error> {
    let row = sqlx::query(&format!("SELECT {ENTRY_COLUMNS} FROM automation_log WHERE id = ?;")).bind(id).fetch_optional(pool).await?;
    Ok(row.map(|r| entry_json(row_to_object(&r))))
}

/// Entries newest first, `limit` + 1 fetched to know whether another page follows.
async fn list_entries(pool: &SqlitePool, limit: i64, before_id: Option<i64>, activity: Option<&str>, status: Option<&str>) -> Result<Value, sqlx::Error> {
    ensure_table(pool).await?;
    expire_stale(pool).await?;
    let sql = format!(
        "SELECT {ENTRY_COLUMNS} FROM automation_log WHERE (?1 IS NULL OR id < ?1) AND (?2 IS NULL OR activity = ?2) \
         AND (?3 IS NULL OR status = ?3) ORDER BY id DESC LIMIT ?4;"
    );
    let rows = sqlx::query(&sql).bind(before_id).bind(activity).bind(status).bind(limit + 1).fetch_all(pool).await?;
    let more = rows.len() as i64 > limit;
    let entries: Vec<Value> = rows.iter().take(limit as usize).map(|r| entry_json(row_to_object(r))).collect();
    let next = if more { entries.last().and_then(|e| e["id"].as_i64()) } else { None };
    Ok(json!({ "entries": entries, "next_before_id": next }))
}

#[derive(Debug, PartialEq)]
enum Change {
    Done(Value),
    NotFound,
    Conflict,
    HandlerFailed(String),
}

/// Moves an `awaiting_confirmation` entry to `confirmed` / `rejected`. A `proposed` entry (suggest
/// level) can only be rejected: that is the "Ignore" of the log, so no suggestion stays forever.
/// The status check is in the UPDATE itself, so two admins cannot decide the same entry twice.
async fn decide(ctx: &AppContext, id: i64, confirm: bool, user: &str) -> Result<Change, sqlx::Error> {
    let pool = &ctx.pool;
    ensure_table(pool).await?;
    expire_stale(pool).await?;
    let (status, from) = if confirm {
        ("confirmed", "status = 'awaiting_confirmation'")
    } else {
        ("rejected", "status IN ('awaiting_confirmation', 'proposed')")
    };
    let claimed = sqlx::query(&format!("UPDATE automation_log SET status = ?, decided_at = ?, decided_by = ? WHERE id = ? AND {from};"))
    .bind(status)
    .bind(now_iso())
    .bind(user)
    .bind(id)
    .execute(pool)
    .await?
    .rows_affected();
    if claimed == 0 {
        return Ok(if fetch_entry(pool, id).await?.is_some() { Change::Conflict } else { Change::NotFound });
    }
    if confirm {
        let (action, details): (String, String) =
            sqlx::query_as("SELECT action, details_json FROM automation_log WHERE id = ?;").bind(id).fetch_one(pool).await?;
        let payload = serde_json::from_str(&details).unwrap_or_else(|_| json!({}));
        match run_handler(ctx, &action, &payload).await {
            HandlerOutcome::Failed(error) => {
                tracing::warn!("automation entry {id}: action {action} failed: {error}");
                sqlx::query("UPDATE automation_log SET status = 'failed' WHERE id = ?;").bind(id).execute(pool).await?;
            }
            HandlerOutcome::DoneWithUndo(undo) => {
                // `done` + `undo_json` is what makes an entry undoable
                sqlx::query("UPDATE automation_log SET status = 'done', undo_json = ? WHERE id = ?;")
                    .bind(undo.to_string())
                    .bind(id)
                    .execute(pool)
                    .await?;
            }
            HandlerOutcome::Done | HandlerOutcome::NoHandler => {}
        }
    }
    Ok(fetch_entry(pool, id).await?.map_or(Change::NotFound, Change::Done))
}

/// Undoes a `done` entry that stored an undo payload. Claimed first (atomic), put back if the
/// undo handler fails.
async fn undo(ctx: &AppContext, id: i64, user: &str) -> Result<Change, sqlx::Error> {
    let pool = &ctx.pool;
    ensure_table(pool).await?;
    let claimed = sqlx::query(
        "UPDATE automation_log SET status = 'undone', undone_at = ?, undone_by = ? WHERE id = ? AND status = 'done' AND undo_json IS NOT NULL;",
    )
    .bind(now_iso())
    .bind(user)
    .bind(id)
    .execute(pool)
    .await?
    .rows_affected();
    if claimed == 0 {
        return Ok(if fetch_entry(pool, id).await?.is_some() { Change::Conflict } else { Change::NotFound });
    }
    let (action, payload): (String, String) =
        sqlx::query_as("SELECT action, undo_json FROM automation_log WHERE id = ?;").bind(id).fetch_one(pool).await?;
    let payload = serde_json::from_str(&payload).unwrap_or_else(|_| json!({}));
    if let HandlerOutcome::Failed(error) = run_handler(ctx, &format!("undo:{action}"), &payload).await {
        tracing::warn!("automation entry {id}: undo of {action} failed: {error}");
        sqlx::query("UPDATE automation_log SET status = 'done', undone_at = NULL, undone_by = NULL WHERE id = ?;").bind(id).execute(pool).await?;
        return Ok(Change::HandlerFailed(error));
    }
    Ok(fetch_entry(pool, id).await?.map_or(Change::NotFound, Change::Done))
}

fn unprocessable(loc: Value, msg: &str, input: &str) -> Response {
    let error = json!([{ "type": "value_error", "loc": loc, "msg": msg, "input": input }]);
    (StatusCode::UNPROCESSABLE_ENTITY, Json(json!({ "detail": error }))).into_response()
}

fn entry_id(raw: &str) -> Result<i64, Response> {
    raw.parse().map_err(|_| unprocessable(json!(["path", "id"]), "Input should be a valid integer", raw))
}

pub async fn list(State(ctx): State<AppContext>, Query(params): Query<HashMap<String, String>>) -> Response {
    let query = match parse_params(&params, &LIST_FIELDS, "query") {
        Ok(q) => q,
        Err(response) => return response,
    };
    let status = query["status"].as_str();
    if let Some(s) = status.filter(|s| !STATUSES.contains(s)) {
        return unprocessable(json!(["query", "status"]), "Unknown status", s);
    }
    let activity = query["activity"].as_str().filter(|a| !a.is_empty());
    match list_entries(&ctx.pool, query["limit"].as_i64().unwrap_or(50), query["before_id"].as_i64(), activity, status).await {
        Ok(page) => Json(page).into_response(),
        Err(e) => {
            tracing::warn!("automation log not readable: {e}");
            internal_server_error()
        }
    }
}

fn change_response(change: Result<Change, sqlx::Error>, conflict: &str) -> Response {
    match change {
        Ok(Change::Done(entry)) => Json(entry).into_response(),
        Ok(Change::NotFound) => detail(StatusCode::NOT_FOUND, "Entry not found"),
        Ok(Change::Conflict) => detail(StatusCode::CONFLICT, conflict),
        // the handler's error may hold internals (command output, paths): it is only logged
        Ok(Change::HandlerFailed(_)) => detail(StatusCode::INTERNAL_SERVER_ERROR, "Undo failed"),
        Err(e) => {
            tracing::warn!("automation log not writable: {e}");
            internal_server_error()
        }
    }
}

async fn decide_route(ctx: AppContext, peer: SocketAddr, headers: HeaderMap, raw: String, confirm: bool) -> Response {
    let id = match entry_id(&raw) {
        Ok(id) => id,
        Err(response) => return response,
    };
    let verb = if confirm { "confirm" } else { "reject" };
    let user = current_user(&ctx, peer, &headers, &format!("/api/automations/log/{id}/{verb}")).await;
    if confirm {
        match expire_if_no_longer_allowed(&ctx, id).await {
            Ok(false) => {}
            Ok(true) => return detail(StatusCode::CONFLICT, "Activity no longer allows this action"),
            Err(e) => {
                tracing::warn!("automation log not writable: {e}");
                return internal_server_error();
            }
        }
    }
    change_response(decide(&ctx, id, confirm, &user).await, "Entry is not awaiting confirmation")
}

/// An entry can be confirmed only while its activity is still at `confirm` or above: if an
/// administrator lowered the level since, confirming would run an action they turned off.
/// A request of an external AI agent has no level: it can be confirmed only while the agent's
/// token is neither revoked nor expired. Such an entry becomes `expired` (true).
async fn expire_if_no_longer_allowed(ctx: &AppContext, id: i64) -> Result<bool, sqlx::Error> {
    ensure_table(&ctx.pool).await?;
    let activity: Option<String> = sqlx::query_scalar("SELECT activity FROM automation_log WHERE id = ? AND status = 'awaiting_confirmation';")
        .bind(id)
        .fetch_optional(&ctx.pool)
        .await?;
    let Some(activity) = activity else {
        return Ok(false);
    };
    let allowed = if activity == crate::mcp::action_tools::ACTIVITY {
        crate::mcp::action_tools::requester_still_allowed(ctx, id).await?
    } else {
        automation::level(ctx, &activity).await >= AutomationLevel::Confirm
    };
    if allowed {
        return Ok(false);
    }
    let expired = sqlx::query("UPDATE automation_log SET status = 'expired' WHERE id = ? AND status = 'awaiting_confirmation';")
        .bind(id)
        .execute(&ctx.pool)
        .await?
        .rows_affected();
    Ok(expired > 0)
}

pub async fn confirm(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(raw): Path<String>) -> Response {
    decide_route(ctx, peer, headers, raw, true).await
}

pub async fn reject(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(raw): Path<String>) -> Response {
    decide_route(ctx, peer, headers, raw, false).await
}

pub async fn undo_entry(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(raw): Path<String>) -> Response {
    let id = match entry_id(&raw) {
        Ok(id) => id,
        Err(response) => return response,
    };
    let user = current_user(&ctx, peer, &headers, &format!("/api/automations/log/{id}/undo")).await;
    change_response(undo(&ctx, id, &user).await, "Entry cannot be undone")
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::sqlite::SqlitePoolOptions;
    use std::sync::Mutex;

    static DUMMY_CALLS: Mutex<Vec<(String, Value)>> = Mutex::new(Vec::new());

    pub(super) fn dummy_handler(kind: &str, payload: &Value) -> HandlerOutcome {
        DUMMY_CALLS.lock().unwrap().push((kind.to_string(), payload.clone()));
        if payload["fail"] == json!(true) {
            HandlerOutcome::Failed("dummy failure".into())
        } else if let Some(undo) = payload.get("undo_with") {
            HandlerOutcome::DoneWithUndo(undo.clone())
        } else {
            HandlerOutcome::Done
        }
    }

    fn calls_for(marker: &str) -> Vec<String> {
        DUMMY_CALLS.lock().unwrap().iter().filter(|(_, p)| p["marker"] == json!(marker)).map(|(k, _)| k.clone()).collect()
    }

    /// A context on a fresh database file (handlers take the whole context).
    async fn ctx() -> AppContext {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("omnia-autolog-unit-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let settings = crate::config::Settings {
            project_root: root.clone(),
            db_path: root.join("test.db"),
            agent_token: String::new(),
            cors_origins: Vec::new(),
            web_dir: root.join("frontend"),
            lite: false,
            wol_broadcast: "127.0.0.1:9".into(),
        };
        crate::app::context(settings).await.unwrap()
    }

    async fn pool() -> SqlitePool {
        SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap()
    }

    fn entry(action: &str, status: &str, details: Value, undo: Option<Value>) -> NewEntry {
        NewEntry {
            activity: "nightly_scan".into(),
            action: action.into(),
            target: "10.0.0.5".into(),
            level: "confirm".into(),
            status: status.into(),
            reason: "test".into(),
            actor: "omnia".into(),
            details,
            undo,
        }
    }

    #[tokio::test]
    async fn invalid_entries_are_refused() {
        let pool = pool().await;
        for bad in [
            NewEntry { activity: String::new(), ..entry("a", "done", json!({}), None) },
            NewEntry { activity: "x".repeat(65), ..entry("a", "done", json!({}), None) },
            NewEntry { level: "always".into(), ..entry("a", "done", json!({}), None) },
            entry("a", "finished", json!({}), None),
            entry("", "done", json!({}), None),
        ] {
            assert!(record_in(&pool, bad).await.is_err());
        }
        assert!(record_in(&pool, NewEntry { activity: "x".repeat(64), ..entry("a", "done", json!({}), None) }).await.is_ok());
    }

    #[tokio::test]
    async fn oversized_fields_are_capped_when_written() {
        let pool = pool().await;
        let big = "é".repeat(MAX_DETAILS_BYTES);
        let id = record_in(&pool, NewEntry { target: big.clone(), reason: big.clone(), ..entry("a", "done", json!({ "x": big.clone() }), None) }).await.unwrap();
        let (target, reason, details): (String, String, String) =
            sqlx::query_as("SELECT target, reason, details_json FROM automation_log WHERE id = ?;").bind(id).fetch_one(&pool).await.unwrap();
        assert_eq!((target.chars().count(), reason.chars().count()), (MAX_TEXT_CHARS, MAX_TEXT_CHARS));
        assert_eq!(details, r#"{"truncated":true}"#);
        assert!(record_in(&pool, entry("a", "done", json!({}), Some(json!({ "x": big })))).await.is_err());
    }

    #[tokio::test]
    async fn confirm_calls_the_handler_with_the_details() {
        let ctx = ctx().await;
        let pool = ctx.pool.clone();
        let id = record_in(&pool, entry("test_dummy", "awaiting_confirmation", json!({ "marker": "c1" }), None)).await.unwrap();
        let Change::Done(e) = decide(&ctx, id, true, "boss").await.unwrap() else { panic!() };
        assert_eq!(e["status"], "confirmed");
        assert_eq!(e["decided_by"], "boss");
        assert_eq!(calls_for("c1"), ["test_dummy"]);
        assert_eq!(decide(&ctx, id, true, "boss").await.unwrap(), Change::Conflict);
        assert_eq!(calls_for("c1").len(), 1, "a second confirm never runs the action again");
    }

    #[tokio::test]
    async fn failed_action_marks_the_entry_failed() {
        let ctx = ctx().await;
        let pool = ctx.pool.clone();
        let id = record_in(&pool, entry("test_dummy", "awaiting_confirmation", json!({ "marker": "c2", "fail": true }), None)).await.unwrap();
        let Change::Done(e) = decide(&ctx, id, true, "boss").await.unwrap() else { panic!() };
        assert_eq!(e["status"], "failed");
    }

    #[tokio::test]
    async fn reject_never_calls_the_handler() {
        let ctx = ctx().await;
        let pool = ctx.pool.clone();
        let id = record_in(&pool, entry("test_dummy", "awaiting_confirmation", json!({ "marker": "r1" }), None)).await.unwrap();
        let Change::Done(e) = decide(&ctx, id, false, "boss").await.unwrap() else { panic!() };
        assert_eq!(e["status"], "rejected");
        assert!(calls_for("r1").is_empty());
    }

    #[tokio::test]
    async fn undo_calls_the_undo_handler_and_restores_on_failure() {
        let ctx = ctx().await;
        let pool = ctx.pool.clone();
        let id = record_in(&pool, entry("test_dummy", "done", json!({}), Some(json!({ "marker": "u1" })))).await.unwrap();
        let Change::Done(e) = undo(&ctx, id, "boss").await.unwrap() else { panic!() };
        assert_eq!((e["status"].as_str(), e["undone_by"].as_str(), e["undo_available"].as_bool()), (Some("undone"), Some("boss"), Some(false)));
        assert_eq!(calls_for("u1"), ["undo:test_dummy"]);
        assert_eq!(undo(&ctx, id, "boss").await.unwrap(), Change::Conflict);

        let id = record_in(&pool, entry("test_dummy", "done", json!({}), Some(json!({ "marker": "u2", "fail": true })))).await.unwrap();
        assert!(matches!(undo(&ctx, id, "boss").await.unwrap(), Change::HandlerFailed(_)));
        let e = fetch_entry(&pool, id).await.unwrap().unwrap();
        assert_eq!((e["status"].as_str(), e["undone_at"].is_null(), e["undo_available"].as_bool()), (Some("done"), true, Some(true)));
    }

    #[tokio::test]
    async fn confirm_with_an_undo_payload_makes_the_entry_undoable() {
        let ctx = ctx().await;
        let details = json!({ "marker": "c3", "undo_with": { "marker": "c3u", "id": 7 } });
        let id = record_in(&ctx.pool, entry("test_dummy", "awaiting_confirmation", details, None)).await.unwrap();
        let Change::Done(e) = decide(&ctx, id, true, "boss").await.unwrap() else { panic!() };
        assert_eq!((e["status"].as_str(), e["undo_available"].as_bool(), e["decided_by"].as_str()), (Some("done"), Some(true), Some("boss")));
        let Change::Done(e) = undo(&ctx, id, "boss").await.unwrap() else { panic!() };
        assert_eq!(e["status"], "undone");
        assert_eq!(calls_for("c3u"), ["undo:test_dummy"]);
        assert_eq!(DUMMY_CALLS.lock().unwrap().iter().find(|(_, p)| p["marker"] == json!("c3u")).unwrap().1["id"], 7);
    }

    #[tokio::test]
    async fn act_records_done_with_undo_or_failed_with_the_handler_reason() {
        let ctx = ctx().await;
        let payload = json!({ "marker": "a1", "undo_with": { "marker": "a1u" } });
        let undoable = act(&ctx, entry("test_dummy", "proposed", json!({ "shown": 1 }), None), "test_dummy", &payload).await.unwrap();
        let e = fetch_entry(&ctx.pool, undoable).await.unwrap().unwrap();
        assert_eq!((e["status"].as_str(), e["undo_available"].as_bool()), (Some("done"), Some(true)));
        assert_eq!(e["details"], json!({ "shown": 1 }));
        assert_eq!(calls_for("a1"), ["test_dummy"]);

        let plain = act(&ctx, entry("test_dummy", "proposed", json!({}), Some(json!({ "x": 1 }))), "test_dummy", &json!({ "marker": "a2" })).await.unwrap();
        let e = fetch_entry(&ctx.pool, plain).await.unwrap().unwrap();
        assert_eq!((e["status"].as_str(), e["undo_available"].as_bool()), (Some("done"), Some(false)));

        let failed = act(&ctx, entry("test_dummy", "proposed", json!({}), None), "test_dummy", &json!({ "marker": "a3", "fail": true })).await.unwrap();
        let e = fetch_entry(&ctx.pool, failed).await.unwrap().unwrap();
        assert_eq!((e["status"].as_str(), e["reason"].as_str(), e["undo_available"].as_bool()), (Some("failed"), Some("dummy failure"), Some(false)));

        let unknown = act(&ctx, entry("nothing", "proposed", json!({}), None), "nothing", &json!({})).await.unwrap();
        assert_eq!(fetch_entry(&ctx.pool, unknown).await.unwrap().unwrap()["status"], "failed");
    }

    #[tokio::test]
    async fn close_open_expires_only_undecided_entries_of_the_key() {
        let ctx = ctx().await;
        let open = record_in(&ctx.pool, entry("a", "proposed", json!({}), None)).await.unwrap();
        let waiting = record_in(&ctx.pool, entry("a", "awaiting_confirmation", json!({}), None)).await.unwrap();
        let decided = record_in(&ctx.pool, entry("a", "rejected", json!({}), None)).await.unwrap();
        let other = record_in(&ctx.pool, entry("b", "proposed", json!({}), None)).await.unwrap();
        assert_eq!(close_open(&ctx, "nightly_scan", "a", "10.0.0.5", "already registered", "boss").await.unwrap(), 2);
        for id in [open, waiting] {
            let e = fetch_entry(&ctx.pool, id).await.unwrap().unwrap();
            assert_eq!((e["status"].as_str(), e["reason"].as_str(), e["decided_by"].as_str()), (Some("expired"), Some("already registered"), Some("boss")));
        }
        assert_eq!(fetch_entry(&ctx.pool, decided).await.unwrap().unwrap()["status"], "rejected");
        assert_eq!(fetch_entry(&ctx.pool, other).await.unwrap().unwrap()["status"], "proposed");
        assert!(!has_open(&ctx, "nightly_scan", "a", "10.0.0.5").await);
    }

    fn device_entry(activity: &str, action: &str, target: &str, details: Value, status: &str) -> NewEntry {
        NewEntry {
            activity: activity.into(),
            action: action.into(),
            target: target.into(),
            level: "confirm".into(),
            status: status.into(),
            reason: "test".into(),
            actor: "omnia".into(),
            details,
            undo: None,
        }
    }

    #[tokio::test]
    async fn registering_a_device_expires_its_open_quarantine_proposals() {
        let ctx = ctx().await;
        let pool = ctx.pool.clone();
        let (mac, ip) = ("DA:A1:19:00:00:0A", "192.168.50.170");
        let register = record_in(&pool, device_entry("new_device_triage", "register_device", mac, json!({ "mac": mac, "ip": ip }), "awaiting_confirmation")).await.unwrap();
        let by_ip = record_in(&pool, device_entry("device_quarantine", "quarantine_device", ip, json!({ "threat_type": "UNAUTHORIZED_DEVICE", "ip": ip, "mac": "" }), "awaiting_confirmation")).await.unwrap();
        let by_mac = record_in(&pool, device_entry("device_quarantine", "quarantine_device", "192.168.50.171", json!({ "threat_type": "UNAUTHORIZED_DEVICE", "ip": "192.168.50.171", "mac": mac }), "proposed")).await.unwrap();
        let other = record_in(&pool, device_entry("device_quarantine", "quarantine_device", "192.168.50.99", json!({ "threat_type": "UNAUTHORIZED_DEVICE", "ip": "192.168.50.99", "mac": "AA:BB:CC:DD:EE:01" }), "awaiting_confirmation")).await.unwrap();
        let rejected = record_in(&pool, device_entry("device_quarantine", "quarantine_device", ip, json!({ "threat_type": "UNAUTHORIZED_DEVICE", "ip": ip, "mac": mac }), "rejected")).await.unwrap();
        // a real threat on the same device (malware, attack) is not answered by registering it
        let real_threat = record_in(&pool, device_entry("device_quarantine", "quarantine_device", ip, json!({ "threat_type": "BRUTE_FORCE_ATTACK", "ip": ip, "mac": mac }), "awaiting_confirmation")).await.unwrap();

        assert_eq!(crate::device_triage::close_for_registered(&ctx, mac, ip, "boss").await.unwrap(), (1, 2));

        for id in [register, by_ip, by_mac] {
            let e = fetch_entry(&pool, id).await.unwrap().unwrap();
            assert_eq!((e["status"].as_str(), e["reason"].as_str(), e["decided_by"].as_str()), (Some("expired"), Some("already registered"), Some("boss")));
        }
        assert_eq!(fetch_entry(&pool, other).await.unwrap().unwrap()["status"], "awaiting_confirmation");
        assert_eq!(fetch_entry(&pool, rejected).await.unwrap().unwrap()["status"], "rejected");
        assert_eq!(fetch_entry(&pool, real_threat).await.unwrap().unwrap()["status"], "awaiting_confirmation");
        assert_eq!(decide(&ctx, by_ip, true, "boss").await.unwrap(), Change::Conflict, "an expired quarantine can never be confirmed");
    }

    #[tokio::test]
    async fn an_unauthorized_device_quarantine_expires_once_the_device_is_in_the_inventory() {
        // a live install: the devices were registered before registration closed the proposals
        let ctx = ctx().await;
        let pool = ctx.pool.clone();
        sqlx::query("CREATE TABLE IF NOT EXISTS Asset_Hardware (ID INTEGER PRIMARY KEY, MAC_Address TEXT, IP_Address TEXT);").execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO Asset_Hardware (MAC_Address, IP_Address) VALUES ('da:a1:19:00:00:0a', '192.168.50.170'), ('', '192.168.50.50');").execute(&pool).await.unwrap();
        let entry = |ip: &str, mac: &str, kind: &str| device_entry("device_quarantine", "quarantine_device", ip, json!({ "threat_type": kind, "ip": ip, "mac": mac }), "awaiting_confirmation");
        let registered = record_in(&pool, entry("192.168.50.170", "DA:A1:19:00:00:0A", "UNAUTHORIZED_DEVICE")).await.unwrap();
        let real_threat = record_in(&pool, entry("192.168.50.170", "DA:A1:19:00:00:0A", "BRUTE_FORCE_ATTACK")).await.unwrap();
        let rogue = record_in(&pool, entry("192.168.50.68", "DA:A1:19:00:00:0B", "UNAUTHORIZED_DEVICE")).await.unwrap();
        let no_mac = record_in(&pool, entry("192.168.50.50", "", "UNAUTHORIZED_DEVICE")).await.unwrap();

        refresh(&ctx).await.unwrap();

        let e = fetch_entry(&pool, registered).await.unwrap().unwrap();
        assert_eq!((e["status"].as_str(), e["reason"].as_str()), (Some("expired"), Some("already registered")));
        for (id, why) in [(real_threat, "a real threat stays"), (rogue, "a device not in the inventory stays"), (no_mac, "an empty MAC never matches")] {
            assert_eq!(fetch_entry(&pool, id).await.unwrap().unwrap()["status"], "awaiting_confirmation", "{why}");
        }
        assert_eq!(decide(&ctx, registered, true, "boss").await.unwrap(), Change::Conflict);
    }

    #[tokio::test]
    async fn proposals_waiting_for_a_person_expire_after_the_window() {
        let ctx = ctx().await;
        let pool = ctx.pool.clone();
        let stale_proposed = record_in(&pool, device_entry("nightly_scan", "test_dummy", "10.0.0.5", json!({ "marker": "stale_p" }), "proposed")).await.unwrap();
        let stale_waiting = record_in(&pool, device_entry("nightly_scan", "test_dummy", "10.0.0.6", json!({ "marker": "stale_w" }), "awaiting_confirmation")).await.unwrap();
        let fresh = record_in(&pool, device_entry("nightly_scan", "test_dummy", "10.0.0.7", json!({}), "proposed")).await.unwrap();
        let old = iso_days_ago(CONFIRM_WITHIN_DAYS + 1);
        for id in [stale_proposed, stale_waiting] {
            sqlx::query("UPDATE automation_log SET created_at = ? WHERE id = ?;").bind(&old).bind(id).execute(&pool).await.unwrap();
        }

        refresh(&ctx).await.unwrap();

        for id in [stale_proposed, stale_waiting] {
            assert_eq!(fetch_entry(&pool, id).await.unwrap().unwrap()["status"], "expired");
        }
        assert_eq!(fetch_entry(&pool, fresh).await.unwrap().unwrap()["status"], "proposed");
        assert_eq!(decide(&ctx, stale_waiting, true, "boss").await.unwrap(), Change::Conflict);
        assert!(calls_for("stale_w").is_empty(), "an expired proposal never runs its action");
    }

    #[tokio::test]
    async fn has_open_sees_only_undecided_entries_for_the_same_key() {
        let ctx = ctx().await;
        let key = ("nightly_scan", "a", "10.0.0.5");
        assert!(!has_open(&ctx, key.0, key.1, key.2).await, "no table yet");
        let id = record_in(&ctx.pool, entry("a", "proposed", json!({}), None)).await.unwrap();
        assert!(has_open(&ctx, key.0, key.1, key.2).await);
        assert!(!has_open(&ctx, key.0, key.1, "10.0.0.6").await);
        assert!(!has_open(&ctx, key.0, "b", key.2).await);
        assert!(!has_open(&ctx, "weekly_report", key.1, key.2).await);
        sqlx::query("UPDATE automation_log SET status = 'rejected' WHERE id = ?;").bind(id).execute(&ctx.pool).await.unwrap();
        assert!(!has_open(&ctx, key.0, key.1, key.2).await);
        let id = record_in(&ctx.pool, entry("a", "awaiting_confirmation", json!({}), None)).await.unwrap();
        assert!(has_open(&ctx, key.0, key.1, key.2).await);
        let old = iso_days_ago(CONFIRM_WITHIN_DAYS + 1);
        sqlx::query("UPDATE automation_log SET created_at = ? WHERE id = ?;").bind(old).bind(id).execute(&ctx.pool).await.unwrap();
        assert!(!has_open(&ctx, key.0, key.1, key.2).await, "an expired entry is no longer open");
        for status in ["done", "failed", "undone", "confirmed"] {
            record_in(&ctx.pool, entry("a", status, json!({}), None)).await.unwrap();
        }
        assert!(!has_open(&ctx, key.0, key.1, key.2).await);
    }

    #[tokio::test]
    async fn recently_rejected_sees_only_rejections_within_the_window() {
        let ctx = ctx().await;
        let key = ("nightly_scan", "a", "10.0.0.5");
        assert!(!recently_rejected(&ctx, key.0, key.1, key.2, 30).await, "no table yet");
        for status in ["proposed", "awaiting_confirmation", "done", "failed", "expired"] {
            record_in(&ctx.pool, entry("a", status, json!({}), None)).await.unwrap();
        }
        assert!(!recently_rejected(&ctx, key.0, key.1, key.2, 30).await);
        let id = record_in(&ctx.pool, entry("a", "awaiting_confirmation", json!({}), None)).await.unwrap();
        decide(&ctx, id, false, "boss").await.unwrap();
        assert!(recently_rejected(&ctx, key.0, key.1, key.2, 30).await);
        assert!(!recently_rejected(&ctx, key.0, key.1, "10.0.0.6", 30).await);
        assert!(!recently_rejected(&ctx, key.0, "b", key.2, 30).await);
        assert!(!recently_rejected(&ctx, "weekly_report", key.1, key.2, 30).await);
        let old = iso_days_ago(31);
        sqlx::query("UPDATE automation_log SET decided_at = ?, created_at = ? WHERE id = ?;").bind(&old).bind(&old).bind(id).execute(&ctx.pool).await.unwrap();
        assert!(!recently_rejected(&ctx, key.0, key.1, key.2, 30).await, "a rejection older than the window no longer counts");
        assert!(recently_rejected(&ctx, key.0, key.1, key.2, 40).await);
    }

    #[tokio::test]
    async fn unknown_actions_only_record_the_decision() {
        assert_eq!(run_handler(&ctx().await, "isolate_everything", &json!({})).await, HandlerOutcome::NoHandler);
    }

    #[test]
    fn large_or_broken_details_are_capped() {
        let row = |details: String| {
            let mut m = Map::new();
            m.insert("details_json".into(), json!(details));
            m.insert("undo_available".into(), json!(0));
            entry_json(m)
        };
        assert_eq!(row(format!(r#"{{"x":"{}"}}"#, "a".repeat(MAX_DETAILS_BYTES)))["details"], json!({ "truncated": true }));
        assert_eq!(row("not json".into())["details"], json!({}));
        assert_eq!(row("[1]".into())["details"], json!({}));
        assert_eq!(row(r#"{"a":1}"#.into())["details"], json!({ "a": 1 }));
    }
}
