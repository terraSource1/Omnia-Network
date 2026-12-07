// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Part C: the tool-call guard (per-agent rules with the Autopilot levels) and the fixed
//! injection rules. Contract: spec §Guard.
//!
//! An agent asks `POST /_omnia/guard/check` before it runs a tool. The answer comes from the
//! agent's rules (`shield_tool_rules`: exact pattern, then the longest `prefix*`, then `*`;
//! `confirm` when none matches):
//! - `off` → deny; `suggest` → deny, stored as `suggested` so the Admin sees the wish;
//! - `confirm` → pending until an Admin answers, denied after 15 minutes;
//! - `auto` → allow, unless an injection rule matched: then `confirm`.
//!
//! The guard only sees the tools an agent asks about; the sandbox and the proxy are what limit
//! an agent that does not ask.

use super::proxy::{agent_name, egress_entries, raise_threat, upstream_targets};
use super::tokens::RunToken;
use super::{audit_chain, injection};
use crate::context::AppContext;
use axum::http::StatusCode;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::SqlitePool;
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

pub const LEVELS: [&str; 4] = ["off", "suggest", "confirm", "auto"];
/// Level when no rule matches.
pub const DEFAULT_LEVEL: &str = "confirm";
pub const PENDING_MINUTES: i64 = 15;
pub const MAX_CHECKS_PER_MINUTE: u32 = 60;
pub const MAX_TOOL_LEN: usize = 128;
pub const MAX_ACTION_CHARS: usize = 128;
pub const MAX_TARGET_CHARS: usize = 512;
pub const MAX_ARGS_BYTES: usize = 16 * 1024;
pub const MAX_TEXT_BYTES: usize = 64 * 1024;
/// Requests listed per page of `GET guard/requests`.
pub const LIST_LIMIT: i64 = 200;
pub const THREAT_INJECTION: &str = "AGENT_INJECTION_SUSPECTED";
/// `AGENT_INJECTION_SUSPECTED`: at most one per agent in this time (the flags are on every request).
const INJECTION_THREAT_EVERY: Duration = Duration::from_secs(900);
const RATE_WINDOW: Duration = Duration::from_secs(60);

/// `[A-Za-z0-9._:/-]{1,128}`.
pub fn valid_tool(tool: &str) -> bool {
    !tool.is_empty() && tool.len() <= MAX_TOOL_LEN && tool.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'-'))
}

/// A rule pattern: `*`, a tool name, or a tool-name prefix followed by `*`.
pub fn valid_tool_pattern(pattern: &str) -> bool {
    pattern == "*" || valid_tool(pattern.strip_suffix('*').unwrap_or(pattern))
}

/// The rule for `tool`: the exact pattern first, then the longest `prefix*` (`*` is the empty
/// prefix). `rules` are (pattern, level).
pub fn match_rule<'a>(rules: &'a [(String, String)], tool: &str) -> Option<&'a (String, String)> {
    if let Some(exact) = rules.iter().find(|(pattern, _)| pattern == tool) {
        return Some(exact);
    }
    rules
        .iter()
        .filter_map(|rule| rule.0.strip_suffix('*').filter(|prefix| tool.starts_with(prefix)).map(|prefix| (prefix.len(), rule)))
        .max_by_key(|(len, _)| *len)
        .map(|(_, rule)| rule)
}

/// The answer an agent sees for a stored decision.
pub fn agent_decision(stored: &str) -> &'static str {
    match stored {
        "allow" | "approved" => "allow",
        "pending" => "pending",
        _ => "deny",
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Answer {
    /// `None` only for a rate-limited check (nothing is stored).
    pub id: Option<i64>,
    pub decision: &'static str,
    pub reason: String,
}

impl Answer {
    pub fn to_json(&self) -> Value {
        json!({ "id": self.id, "decision": self.decision, "reason": self.reason })
    }
}

#[derive(Debug, Deserialize)]
struct CheckRequest {
    tool: String,
    action: Option<String>,
    target: Option<String>,
    args: Option<Value>,
    text: Option<String>,
}

fn now_text() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

// ---------- rate limit ----------

static RATE: LazyLock<Mutex<HashMap<i64, (Instant, u32)>>> = LazyLock::new(|| Mutex::new(HashMap::new()));
static INJECTION_THREAT_AT: LazyLock<Mutex<HashMap<i64, Instant>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// Counts one check of `run_id` in its one-minute window: `Some(first_refusal)` when over the
/// limit (`first_refusal` is true for the first refused check of the window), `None` when allowed.
fn over_rate(windows: &mut HashMap<i64, (Instant, u32)>, run_id: i64, now: Instant) -> Option<bool> {
    if windows.len() > 1024 {
        windows.retain(|_, (start, _)| now.duration_since(*start) < RATE_WINDOW);
    }
    let window = windows.entry(run_id).or_insert((now, 0));
    if now.duration_since(window.0) >= RATE_WINDOW {
        *window = (now, 0);
    }
    window.1 += 1;
    (window.1 > MAX_CHECKS_PER_MINUTE).then_some(window.1 == MAX_CHECKS_PER_MINUTE + 1)
}

// ---------- the check ----------

fn validate(body: &[u8]) -> Result<CheckRequest, (StatusCode, &'static str)> {
    let request: CheckRequest = serde_json::from_slice(body).map_err(|_| (StatusCode::BAD_REQUEST, "invalid_json"))?;
    if !valid_tool(&request.tool) {
        return Err((StatusCode::UNPROCESSABLE_ENTITY, "invalid_tool"));
    }
    if request.action.as_ref().is_some_and(|a| a.chars().count() > MAX_ACTION_CHARS) {
        return Err((StatusCode::UNPROCESSABLE_ENTITY, "action_too_long"));
    }
    if request.target.as_ref().is_some_and(|t| t.chars().count() > MAX_TARGET_CHARS) {
        return Err((StatusCode::UNPROCESSABLE_ENTITY, "target_too_long"));
    }
    if request.args.as_ref().is_some_and(|a| a.to_string().len() > MAX_ARGS_BYTES) {
        return Err((StatusCode::UNPROCESSABLE_ENTITY, "args_too_large"));
    }
    if request.text.as_ref().is_some_and(|t| t.len() > MAX_TEXT_BYTES) {
        return Err((StatusCode::UNPROCESSABLE_ENTITY, "text_too_large"));
    }
    Ok(request)
}

/// Hosts the agent may legitimately send data to: its egress entries and upstream hosts.
async fn allowed_hosts(ctx: &AppContext, agent_id: i64) -> Vec<String> {
    let mut hosts: Vec<String> = egress_entries(ctx, agent_id).await.into_iter().map(|e| e.host).collect();
    hosts.extend(upstream_targets(ctx, agent_id).await.into_iter().map(|(h, _)| h.key()));
    hosts
}

async fn rules_of(pool: &SqlitePool, agent_id: i64) -> Result<Vec<(String, String)>, sqlx::Error> {
    sqlx::query_as("SELECT tool_pattern, level FROM shield_tool_rules WHERE agent_id = ?").bind(agent_id).fetch_all(pool).await
}

/// (stored decision, reason) for a level and the injection flags.
fn decide(level: &str, matched: bool, flagged: bool) -> (&'static str, &'static str) {
    match level {
        "off" => ("deny", "level_off"),
        "suggest" => ("suggested", "level_suggest"),
        "auto" if flagged => ("pending", "injection_suspected"),
        "auto" => ("allow", "level_auto"),
        _ if flagged => ("pending", "injection_suspected"),
        _ if matched => ("pending", "level_confirm"),
        _ => ("pending", "no_rule"),
    }
}

/// `POST /_omnia/guard/check` of an authenticated run.
pub async fn check(ctx: &AppContext, run: RunToken, body: &[u8]) -> Result<Answer, (StatusCode, &'static str)> {
    let internal = |_| (StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
    let limited = over_rate(&mut super::proxy::lock(&RATE), run.run_id, Instant::now());
    if let Some(first) = limited {
        if first {
            let detail = json!({ "run_id": run.run_id, "decision": "deny", "reason": "rate_limited" });
            let _ = audit_chain::record(&ctx.pool, Some(run.agent_id), "guard_decision", &format!("agent:{}", run.agent_id), &detail).await;
        }
        return Ok(Answer { id: None, decision: "deny", reason: "rate_limited".into() });
    }
    let request = validate(body)?;
    super::db::ensure_schema(&ctx.pool).await.map_err(internal)?;
    let rules = rules_of(&ctx.pool, run.agent_id).await.map_err(internal)?;
    let rule = match_rule(&rules, &request.tool);
    let level = rule.map_or(DEFAULT_LEVEL, |(_, level)| level.as_str());
    let hosts = allowed_hosts(ctx, run.agent_id).await;
    let flags = injection::scan_request(request.text.as_deref(), request.args.as_ref(), request.target.as_deref(), &hosts);
    let (stored, reason) = decide(level, rule.is_some(), !flags.is_empty());
    let now = chrono::Utc::now();
    let expires_at = (stored == "pending").then(|| (now + chrono::Duration::minutes(PENDING_MINUTES)).to_rfc3339_opts(chrono::SecondsFormat::Millis, true));
    let args_json = request.args.as_ref().map_or_else(|| "{}".to_string(), Value::to_string);
    let id = sqlx::query(
        "INSERT INTO shield_guard_requests (agent_id, run_id, tool, action, target, args_json, flags, decision, reason, created_at, expires_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(run.agent_id)
    .bind(run.run_id)
    .bind(&request.tool)
    .bind(request.action.as_deref().unwrap_or(""))
    .bind(request.target.as_deref().unwrap_or(""))
    .bind(&args_json)
    .bind(flags.join(","))
    .bind(stored)
    .bind(reason)
    .bind(now.to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
    .bind(&expires_at)
    .execute(&ctx.pool)
    .await
    .map_err(internal)?
    .last_insert_rowid();

    // names only: never the args, the text or the target
    let detail = json!({
        "request_id": id,
        "run_id": run.run_id,
        "tool": request.tool,
        "level": level,
        "decision": stored,
        "reason": reason,
        "flags": flags,
    });
    if let Err(e) = audit_chain::record(&ctx.pool, Some(run.agent_id), "guard_decision", &format!("agent:{}", run.agent_id), &detail).await {
        tracing::warn!("agent shield: guard_decision row not written: {e}");
    }
    if !flags.is_empty() {
        let due = {
            let mut at = super::proxy::lock(&INJECTION_THREAT_AT);
            let due = at.get(&run.agent_id).is_none_or(|last| last.elapsed() >= INJECTION_THREAT_EVERY);
            if due {
                at.insert(run.agent_id, Instant::now());
            }
            due
        };
        if due {
            let name = agent_name(ctx, run.agent_id).await;
            let details = format!("Agent Shield: the content the agent \"{name}\" wanted to act on with the tool {} matched the injection rules: {}.", request.tool, flags.join(", "));
            raise_threat(ctx, THREAT_INJECTION, "MEDIUM", &name, details).await;
        }
    }
    Ok(Answer { id: Some(id), decision: agent_decision(stored), reason: reason.into() })
}

/// Pending requests past their deadline become `expired` (denied).
pub async fn expire_pending(pool: &SqlitePool) -> Result<u64, sqlx::Error> {
    super::db::ensure_schema(pool).await?;
    let now = now_text();
    let done = sqlx::query("UPDATE shield_guard_requests SET decision = 'expired', reason = 'expired', decided_at = ? WHERE decision = 'pending' AND expires_at IS NOT NULL AND expires_at <= ?")
        .bind(&now)
        .bind(&now)
        .execute(pool)
        .await?;
    Ok(done.rows_affected())
}

/// `GET /_omnia/guard/decision/<id>`: only the run that asked sees its request.
pub async fn decision_for_run(ctx: &AppContext, run: RunToken, id: i64) -> Option<Answer> {
    expire_pending(&ctx.pool).await.ok()?;
    let row: Option<(String, String)> = sqlx::query_as("SELECT decision, reason FROM shield_guard_requests WHERE id = ? AND agent_id = ? AND run_id = ?")
        .bind(id)
        .bind(run.agent_id)
        .bind(run.run_id)
        .fetch_optional(&ctx.pool)
        .await
        .ok()?;
    row.map(|(decision, reason)| Answer { id: Some(id), decision: agent_decision(&decision), reason })
}

// ---------- Admin side ----------

/// Newest first, at most `LIST_LIMIT`: only pending ones unless `all`.
pub async fn list_requests(pool: &SqlitePool, all: bool, agent_id: Option<i64>) -> Result<Vec<Value>, sqlx::Error> {
    expire_pending(pool).await?;
    type Row = (i64, i64, Option<String>, i64, String, String, String, String, String, String, String, String, Option<String>, Option<String>, Option<String>);
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT r.id, r.agent_id, a.name, r.run_id, r.tool, r.action, r.target, r.args_json, r.flags, r.decision, r.reason, r.created_at, \
         r.expires_at, r.decided_at, r.decided_by \
         FROM shield_guard_requests r LEFT JOIN shield_agents a ON a.id = r.agent_id \
         WHERE (? OR r.decision = 'pending') AND (? IS NULL OR r.agent_id = ?) ORDER BY r.id DESC LIMIT ?",
    )
    .bind(all)
    .bind(agent_id)
    .bind(agent_id)
    .bind(LIST_LIMIT)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, agent_id, name, run_id, tool, action, target, args_json, flags, decision, reason, created_at, expires_at, decided_at, decided_by)| {
            json!({
                "id": id,
                "agent_id": agent_id,
                "agent_name": name,
                "run_id": run_id,
                "tool": tool,
                "action": action,
                "target": target,
                "args_json": args_json,
                "flags": flags.split(',').filter(|f| !f.is_empty()).collect::<Vec<_>>(),
                "decision": decision,
                "reason": reason,
                "created_at": created_at,
                "expires_at": expires_at,
                "decided_at": decided_at,
                "decided_by": decided_by,
            })
        })
        .collect())
}

/// An Admin approves or rejects a pending request.
pub async fn answer(pool: &SqlitePool, id: i64, approve: bool, admin: &str) -> Result<Value, (StatusCode, &'static str)> {
    let internal = |_| (StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
    expire_pending(pool).await.map_err(internal)?;
    let (decision, kind) = if approve { ("approved", "guard_approved") } else { ("rejected", "guard_rejected") };
    let done = sqlx::query("UPDATE shield_guard_requests SET decision = ?, reason = ?, decided_at = ?, decided_by = ? WHERE id = ? AND decision = 'pending'")
        .bind(decision)
        .bind(decision)
        .bind(now_text())
        .bind(admin)
        .bind(id)
        .execute(pool)
        .await
        .map_err(internal)?;
    let row: Option<(i64, i64, String, String)> = sqlx::query_as("SELECT agent_id, run_id, tool, decision FROM shield_guard_requests WHERE id = ?")
        .bind(id)
        .fetch_optional(pool)
        .await
        .map_err(internal)?;
    let Some((agent_id, run_id, tool, current)) = row else {
        return Err((StatusCode::NOT_FOUND, "request_not_found"));
    };
    if done.rows_affected() == 0 {
        return Err((StatusCode::CONFLICT, if current == "expired" { "request_expired" } else { "request_not_pending" }));
    }
    let detail = json!({ "request_id": id, "run_id": run_id, "tool": tool });
    if let Err(e) = audit_chain::record(pool, Some(agent_id), kind, admin, &detail).await {
        tracing::warn!("agent shield: {kind} row not written: {e}");
    }
    Ok(json!({ "id": id, "decision": decision }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter().map(|(p, l)| (p.to_string(), l.to_string())).collect()
    }

    #[test]
    fn tool_names_and_patterns() {
        assert!(valid_tool("crm.read"));
        assert!(valid_tool("mcp:github/create_issue"));
        assert!(!valid_tool(""));
        assert!(!valid_tool("rm -rf"));
        assert!(!valid_tool(&"a".repeat(129)));
        assert!(!valid_tool("tool<script>"));
        assert!(valid_tool_pattern("*"));
        assert!(valid_tool_pattern("crm.*"));
        assert!(valid_tool_pattern("crm.read"));
        assert!(!valid_tool_pattern("**"));
        assert!(!valid_tool_pattern("crm.*.x"));
    }

    #[test]
    fn exact_rule_then_longest_prefix_then_star() {
        let list = rules(&[("*", "off"), ("crm.*", "confirm"), ("crm.read*", "auto"), ("crm.readall", "suggest")]);
        assert_eq!(match_rule(&list, "crm.readall").unwrap().1, "suggest");
        assert_eq!(match_rule(&list, "crm.read_one").unwrap().1, "auto");
        assert_eq!(match_rule(&list, "crm.write").unwrap().1, "confirm");
        assert_eq!(match_rule(&list, "mail.send").unwrap().1, "off");
        assert_eq!(match_rule(&rules(&[("crm.*", "auto")]), "mail.send"), None);
    }

    #[test]
    fn levels_and_injection() {
        assert_eq!(decide("off", true, false), ("deny", "level_off"));
        assert_eq!(decide("off", true, true), ("deny", "level_off"));
        assert_eq!(decide("suggest", true, false), ("suggested", "level_suggest"));
        assert_eq!(decide("confirm", true, false), ("pending", "level_confirm"));
        assert_eq!(decide("confirm", false, false), ("pending", "no_rule"));
        assert_eq!(decide("auto", true, false), ("allow", "level_auto"));
        // a match never lets a call through automatically
        assert_eq!(decide("auto", true, true), ("pending", "injection_suspected"));
        assert_eq!(agent_decision("suggested"), "deny");
        assert_eq!(agent_decision("expired"), "deny");
        assert_eq!(agent_decision("approved"), "allow");
    }

    #[test]
    fn sixty_checks_a_minute_per_run() {
        let mut windows = HashMap::new();
        let start = Instant::now();
        for _ in 0..MAX_CHECKS_PER_MINUTE {
            assert_eq!(over_rate(&mut windows, 7, start), None);
        }
        assert_eq!(over_rate(&mut windows, 7, start), Some(true));
        assert_eq!(over_rate(&mut windows, 7, start), Some(false));
        // another run has its own window, and the window starts again after a minute
        assert_eq!(over_rate(&mut windows, 8, start), None);
        assert_eq!(over_rate(&mut windows, 7, start + RATE_WINDOW), None);
    }

    #[test]
    fn requests_are_validated() {
        assert_eq!(validate(b"not json").unwrap_err().1, "invalid_json");
        assert_eq!(validate(br#"{"tool": "a b"}"#).unwrap_err().1, "invalid_tool");
        let long_target = format!(r#"{{"tool": "x", "target": "{}"}}"#, "t".repeat(513));
        assert_eq!(validate(long_target.as_bytes()).unwrap_err().1, "target_too_long");
        let big_args = format!(r#"{{"tool": "x", "args": {{"a": "{}"}}}}"#, "a".repeat(MAX_ARGS_BYTES));
        assert_eq!(validate(big_args.as_bytes()).unwrap_err().1, "args_too_large");
        let big_text = format!(r#"{{"tool": "x", "text": "{}"}}"#, "a".repeat(MAX_TEXT_BYTES + 1));
        assert_eq!(validate(big_text.as_bytes()).unwrap_err().1, "text_too_large");
        assert!(validate(br#"{"tool": "crm.read", "action": "list", "args": {"page": 1}}"#).is_ok());
    }
}
