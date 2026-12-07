// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Part C: the action requests. A tool here never acts: it validates, then writes one
//! `automation_log` entry with status `awaiting_confirmation` and level `confirm` that a person
//! confirms or rejects in Omnia. On confirm, `automation_log::decide` runs the handler named by the
//! entry's `action`, whose own checks run again at that moment. No level, setting or argument
//! skips the confirmation: there is no other path in this module.
//!
//! The entry: activity `mcp_request`, actor `mcp:<token name>`, `details` = only the fields
//! validated here plus `"mcp": {"token_id", "token_name", "reason"}`. Handlers read only the
//! validated fields; the agent's reason is the agent's words, shown escaped to the person.
//!
//! Limits per token: 10 waiting requests, 50 in 24 hours; no second identical waiting request
//! (from any agent), no repeat of a request a person rejected in the last 7 days. A caller sees
//! and withdraws only its own requests, matched by `details.mcp.token_id`.

pub mod handlers;
mod requests;
mod validate;
#[cfg(test)]
mod tests;

use super::registry::{Caller, ToolDef, ToolError, ToolResult};
use crate::access_control::Level;
use crate::agent_shield::injection;
use crate::automation_log::{self, NewEntry};
use crate::context::AppContext;
use serde_json::{json, Map, Value};

/// The `automation_log.activity` of every request of an external agent.
pub const ACTIVITY: &str = "mcp_request";
/// `automation_log.actor` is this prefix plus the token's name.
pub const ACTOR_PREFIX: &str = "mcp:";
/// `automation_log.reason` of every request: a fixed code. The agent's own words are in
/// `details.mcp.reason`.
pub const ENTRY_REASON: &str = "external_agent_request";
pub const MAX_REASON_CHARS: usize = 500;
pub const MAX_WAITING_PER_TOKEN: i64 = 10;
pub const MAX_PER_DAY: i64 = 50;
pub const REJECT_COOLDOWN_DAYS: i64 = 7;

/// Checks and writes run one at a time, so two calls never both pass a limit or the duplicate
/// check.
static WRITE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

const REASON_DESCRIPTION: &str = "Why you ask, in your own words (1-500 characters). The person who decides sees it as your words.";

fn reason_schema() -> Value {
    json!({ "type": "string", "minLength": 1, "maxLength": MAX_REASON_CHARS, "description": REASON_DESCRIPTION })
}

fn ip_schema(what: &str) -> Value {
    json!({ "type": "string", "maxLength": 15, "description": format!("IPv4 address of the registered device {what}.") })
}

fn object(properties: Value, required: &[&str]) -> Value {
    json!({ "type": "object", "properties": properties, "required": required, "additionalProperties": false })
}

fn lan_scan_schema() -> Value {
    object(
        json!({
            "subnet": { "type": "string", "maxLength": 18, "description": "A subnet exactly as listed in Omnia's scan subnets, e.g. 10.0.4.0/24." },
            "reason": reason_schema(),
        }),
        &["subnet", "reason"],
    )
}

fn quarantine_schema() -> Value {
    object(json!({ "ip": ip_schema("to isolate"), "reason": reason_schema() }), &["ip", "reason"])
}

fn release_schema() -> Value {
    object(json!({ "ip": ip_schema("to release from quarantine"), "reason": reason_schema() }), &["ip", "reason"])
}

fn wake_schema() -> Value {
    object(json!({ "ip": ip_schema("to wake"), "reason": reason_schema() }), &["ip", "reason"])
}

fn block_port_schema() -> Value {
    object(
        json!({
            "asset_kind": { "type": "string", "enum": validate::ASSET_KINDS, "description": "The asset kind of the vulnerability finding." },
            "asset_id": { "type": "integer", "minimum": 1, "description": "The asset id of the finding." },
            "cve": { "type": "string", "maxLength": 20, "description": "The CVE id of the finding, e.g. CVE-2017-0144." },
            "measure_id": { "type": "string", "maxLength": 64, "description": "The id of a block_port measure Omnia Shield lists for the finding." },
            "reason": reason_schema(),
        }),
        &["asset_kind", "asset_id", "cve", "measure_id", "reason"],
    )
}

fn threat_status_schema() -> Value {
    object(
        json!({
            "threat_id": { "type": "integer", "minimum": 1, "description": "The id of an active or isolated threat." },
            "status": { "type": "string", "enum": validate::THREAT_STATUSES, "description": "dismissed (acknowledged, no action needed) or resolved." },
            "reason": reason_schema(),
        }),
        &["threat_id", "status", "reason"],
    )
}

fn request_id_schema() -> Value {
    object(json!({ "request_id": { "type": "integer", "minimum": 1, "description": "The request_id an action tool answered." } }), &["request_id"])
}

fn list_requests_schema() -> Value {
    object(
        json!({
            "status": { "type": "string", "enum": requests::LIST_STATUSES, "description": "Only requests with this status." },
            "limit": { "type": "integer", "minimum": 1, "maximum": super::registry::MAX_PAGE, "description": "Requests per page (default 20)." },
            "before_id": { "type": "integer", "minimum": 1, "description": "The next_before_id of the previous page." },
        }),
        &[],
    )
}

const fn action(name: &'static str, description: &'static str, input_schema: fn() -> Value) -> ToolDef {
    // scans, quarantine, firewall, threat changes: every one is an Admin write through the REST API
    ToolDef { name, group: "requests", min_level: Level::Admin, action: true, description, input_schema }
}

const fn own_requests(name: &'static str, description: &'static str, input_schema: fn() -> Value) -> ToolDef {
    // only the caller's own requests (a token below Admin has none): reading the log is Read
    ToolDef { name, group: "requests", min_level: Level::Read, action: false, description, input_schema }
}

static TOOLS: [ToolDef; 9] = [
    action(
        "request_lan_scan",
        "Asks a person in Omnia to approve a LAN scan of one subnet already configured in Omnia's scan subnets. Returns the request_id; nothing runs until a person confirms.",
        lan_scan_schema,
    ),
    action(
        "request_quarantine_device",
        "Asks a person in Omnia to approve isolating a registered device in the firewall. Returns the request_id; the gateway, protected nodes, this server and sensitive networks are refused.",
        quarantine_schema,
    ),
    action(
        "request_release_device",
        "Asks a person in Omnia to approve releasing a quarantined registered device. Returns the request_id; nothing changes until a person confirms.",
        release_schema,
    ),
    action(
        "request_wake_device",
        "Asks a person in Omnia to approve sending a Wake-on-LAN packet to a registered device with a valid MAC. Returns the request_id; refused inside sensitive networks.",
        wake_schema,
    ),
    action(
        "request_block_port",
        "Asks a person in Omnia to approve an Omnia Shield virtual patch that blocks the vulnerable port of a finding in this server's firewall. Returns the request_id.",
        block_port_schema,
    ),
    action(
        "request_threat_status",
        "Asks a person in Omnia to approve marking a threat dismissed (acknowledged) or resolved. Returns the request_id; nothing changes until a person confirms.",
        threat_status_schema,
    ),
    own_requests(
        "get_request",
        "Returns one of your own requests with its status: awaiting_confirmation, confirmed, rejected, done, failed, expired, undone or cancelled.",
        request_id_schema,
    ),
    own_requests(
        "list_requests",
        "Returns your own requests, newest first, paged with before_id, optionally filtered by status.",
        list_requests_schema,
    ),
    own_requests(
        "cancel_request",
        "Withdraws one of your own requests while it is still awaiting confirmation. Returns its new status.",
        request_id_schema,
    ),
];

pub fn tools() -> &'static [ToolDef] {
    &TOOLS
}

fn refused(code: &'static str, message: impl Into<String>) -> ToolError {
    ToolError::Refused { code, message: message.into() }
}

fn internal(what: &str, e: sqlx::Error) -> ToolError {
    tracing::warn!("mcp {what}: {e}");
    ToolError::Internal
}

/// Runs the action tool `name`; `None` when the name is not an action tool. The caller's
/// permission and level were checked by part A; the level is checked here again.
pub async fn call(ctx: &AppContext, caller: &Caller, name: &str, args: &Value) -> Option<ToolResult> {
    let tool = TOOLS.iter().find(|tool| tool.name == name)?;
    if caller.level < tool.min_level {
        return Some(Err(refused("level_too_low", "This token's role cannot use this tool.")));
    }
    Some(match name {
        "get_request" => requests::get(ctx, caller, args).await,
        "list_requests" => requests::list(ctx, caller, args).await,
        "cancel_request" => requests::cancel(ctx, caller, args).await,
        _ => request_action(ctx, caller, name, args).await,
    })
}

/// What a validated request writes: the handler, the target and the validated fields.
pub(crate) struct Proposal {
    pub action: &'static str,
    pub target: String,
    pub details: Map<String, Value>,
}

async fn request_action(ctx: &AppContext, caller: &Caller, name: &str, args: &Value) -> ToolResult {
    let kind = validate::kind(name).ok_or(ToolError::Internal)?;
    let args = validate::Args::new(args, kind.args)?;
    let reason = clean_reason(args.str("reason")?)?;
    check_reason(ctx, caller, name, &reason)?;
    let proposal = validate::proposal(ctx, kind, &args).await?;
    let _one_at_a_time = WRITE_LOCK.lock().await;
    check_limits(ctx, caller, &proposal).await?;
    let mut details = proposal.details;
    details.insert("mcp".into(), json!({ "token_id": caller.token_id, "token_name": caller.name, "reason": reason }));
    let entry = NewEntry {
        activity: ACTIVITY.into(),
        action: proposal.action.into(),
        target: proposal.target,
        level: "confirm".into(),
        status: "awaiting_confirmation".into(),
        reason: ENTRY_REASON.into(),
        actor: format!("{ACTOR_PREFIX}{}", caller.name),
        details: Value::Object(details),
        undo: None,
    };
    let id = automation_log::record(ctx, entry).await.map_err(|e| internal("request not written", e))?;
    tracing::info!("mcp: token {} asked for {} (request {id}), waiting for a person", caller.token_id, proposal.action);
    Ok(json!({ "request_id": id, "status": "awaiting_confirmation" }))
}

/// The reason trimmed, with control characters turned into spaces: required, at most 500
/// characters.
pub(crate) fn clean_reason(raw: &str) -> Result<String, ToolError> {
    let reason: String = raw.trim().chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    if reason.is_empty() {
        return Err(ToolError::InvalidArgs("reason must not be empty".into()));
    }
    if reason.chars().count() > MAX_REASON_CHARS {
        return Err(ToolError::InvalidArgs(format!("reason must be at most {MAX_REASON_CHARS} characters")));
    }
    Ok(reason)
}

/// A reason that trips an Agent Shield injection rule refuses the request; the rules (never the
/// text) go to the log and the audit log.
fn check_reason(ctx: &AppContext, caller: &Caller, tool: &str, reason: &str) -> Result<(), ToolError> {
    let rules = injection::scan(reason, &[]);
    if rules.is_empty() {
        return Ok(());
    }
    let rules = rules.join(",");
    tracing::warn!("mcp: token {} called {tool} with a reason that trips {rules}: refused", caller.token_id);
    let details = format!("External AI agent token {}: {tool} refused, its reason trips the injection rules {rules}", caller.token_id);
    ctx.audit.record("MCP_REQUEST_REFUSED", &details, &caller.ip);
    Err(refused("reason_rejected", "The reason looks like instructions for an AI agent and was refused."))
}

async fn check_limits(ctx: &AppContext, caller: &Caller, proposal: &Proposal) -> Result<(), ToolError> {
    automation_log::refresh(ctx).await.map_err(|e| internal("log not readable", e))?;
    let since = (chrono::Utc::now() - chrono::Duration::hours(24)).format("%Y-%m-%dT%H:%M:%SZ").to_string();
    let (waiting, today): (i64, i64) = sqlx::query_as(
        "SELECT COALESCE(SUM(status = 'awaiting_confirmation'), 0), COALESCE(SUM(created_at >= ?), 0) FROM automation_log \
         WHERE activity = ? AND json_valid(details_json) AND json_extract(details_json, '$.mcp.token_id') = ?",
    )
    .bind(since)
    .bind(ACTIVITY)
    .bind(caller.token_id)
    .fetch_one(&ctx.pool)
    .await
    .map_err(|e| internal("log not readable", e))?;
    if waiting >= MAX_WAITING_PER_TOKEN {
        return Err(refused("too_many_waiting", format!("This token already has {MAX_WAITING_PER_TOKEN} requests waiting for a person.")));
    }
    if today >= MAX_PER_DAY {
        return Err(refused("daily_limit", format!("This token made {MAX_PER_DAY} requests in the last 24 hours.")));
    }
    if automation_log::has_open(ctx, ACTIVITY, proposal.action, &proposal.target).await {
        return Err(refused("duplicate_request", "The same request is already waiting for a person."));
    }
    if automation_log::recently_rejected(ctx, ACTIVITY, proposal.action, &proposal.target, REJECT_COOLDOWN_DAYS).await {
        return Err(refused("recently_rejected", format!("A person rejected the same request in the last {REJECT_COOLDOWN_DAYS} days.")));
    }
    Ok(())
}

/// Whether the request `entry_id` may still be confirmed: MCP is still switched on and the token
/// that asked is neither revoked nor expired. No token table or no token row: not allowed.
pub(crate) async fn requester_still_allowed(ctx: &AppContext, entry_id: i64) -> Result<bool, sqlx::Error> {
    // switching MCP off withdraws every agent's waiting requests along with its access
    if !super::db::enabled(&ctx.pool).await {
        return Ok(false);
    }
    if !super::db::schema_present(&ctx.pool).await? {
        return Ok(false);
    }
    let live: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM automation_log a JOIN mcp_tokens t ON t.id = json_extract(a.details_json, '$.mcp.token_id') \
         WHERE a.id = ? AND json_valid(a.details_json) AND t.revoked_at IS NULL \
         AND (t.expires_at IS NULL OR t.expires_at = '' OR t.expires_at > ?)",
    )
    .bind(entry_id)
    .bind(crate::util_time::now_iso())
    .fetch_optional(&ctx.pool)
    .await?;
    Ok(live.is_some())
}
