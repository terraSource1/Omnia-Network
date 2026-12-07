// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! `get_request`, `list_requests`, `cancel_request`: a caller sees and withdraws only its own
//! requests, matched by `details.mcp.token_id` (never by the token's name, which an Admin may
//! give to a new token). A withdrawn request becomes `expired` with the agent as `decided_by` and
//! is shown to the agent as `cancelled`.

use super::validate::{tool_of_action, Args};
use super::{internal, refused, ACTIVITY, ACTOR_PREFIX};
use crate::automation_log;
use crate::context::AppContext;
use crate::mcp::registry::{Caller, ToolError, ToolResult, MAX_PAGE};
use serde_json::{json, Map, Value};
use sqlx::sqlite::SqliteRow;
use sqlx::Row;

/// The statuses `list_requests` filters on.
pub(super) const LIST_STATUSES: [&str; 7] = ["awaiting_confirmation", "confirmed", "rejected", "done", "failed", "expired", "undone"];
const DEFAULT_PAGE: i64 = 20;
const COLUMNS: &str = "id, created_at, action, target, status, decided_at, decided_by, details_json";
const OWN: &str = "activity = ? AND json_valid(details_json) AND json_extract(details_json, '$.mcp.token_id') = ?";

/// A request as the agent sees it: the tool, the validated fields, its own reason, the status and
/// when it was decided; never who decided.
fn request_json(row: &SqliteRow) -> Value {
    let action: String = row.get("action");
    let status: String = row.get("status");
    let decided_by: Option<String> = row.get("decided_by");
    let status = if status == "expired" && decided_by.as_deref().is_some_and(|by| by.starts_with(ACTOR_PREFIX)) { "cancelled".to_string() } else { status };
    let details: Value = serde_json::from_str(row.get::<&str, _>("details_json")).unwrap_or_else(|_| json!({}));
    let mut arguments: Map<String, Value> = details.as_object().cloned().unwrap_or_default();
    let reason = arguments.remove("mcp").map(|mcp| mcp["reason"].clone()).unwrap_or(Value::Null);
    json!({
        "request_id": row.get::<i64, _>("id"),
        "tool": tool_of_action(&action),
        "target": row.get::<String, _>("target"),
        "arguments": arguments,
        "reason": reason,
        "status": status,
        "created_at": row.get::<String, _>("created_at"),
        "decided_at": row.get::<Option<String>, _>("decided_at"),
    })
}

async fn fetch_own(ctx: &AppContext, caller: &Caller, id: i64) -> Result<Option<SqliteRow>, sqlx::Error> {
    sqlx::query(&format!("SELECT {COLUMNS} FROM automation_log WHERE id = ? AND {OWN}"))
        .bind(id)
        .bind(ACTIVITY)
        .bind(caller.token_id)
        .fetch_optional(&ctx.pool)
        .await
}

pub(super) async fn get(ctx: &AppContext, caller: &Caller, args: &Value) -> ToolResult {
    let id = Args::new(args, &["request_id"])?.id("request_id")?;
    automation_log::refresh(ctx).await.map_err(|e| internal("log not readable", e))?;
    let row = fetch_own(ctx, caller, id).await.map_err(|e| internal("log not readable", e))?;
    row.map(|row| request_json(&row)).ok_or(ToolError::NotFound)
}

pub(super) async fn list(ctx: &AppContext, caller: &Caller, args: &Value) -> ToolResult {
    let args = Args::new(args, &["status", "limit", "before_id"])?;
    let status = args.opt_str("status")?;
    if status.is_some_and(|s| !LIST_STATUSES.contains(&s)) {
        return Err(ToolError::InvalidArgs("status is not one of the listed statuses".into()));
    }
    let limit = args.opt_int("limit")?.unwrap_or(DEFAULT_PAGE);
    if !(1..=MAX_PAGE).contains(&limit) {
        return Err(ToolError::InvalidArgs(format!("limit must be 1-{MAX_PAGE}")));
    }
    let before_id = args.opt_int("before_id")?;
    automation_log::refresh(ctx).await.map_err(|e| internal("log not readable", e))?;
    let sql = format!("SELECT {COLUMNS} FROM automation_log WHERE {OWN} AND (?3 IS NULL OR id < ?3) AND (?4 IS NULL OR status = ?4) ORDER BY id DESC LIMIT ?5");
    let rows = sqlx::query(&sql)
        .bind(ACTIVITY)
        .bind(caller.token_id)
        .bind(before_id)
        .bind(status)
        .bind(limit + 1)
        .fetch_all(&ctx.pool)
        .await
        .map_err(|e| internal("log not readable", e))?;
    let more = rows.len() as i64 > limit;
    let requests: Vec<Value> = rows.iter().take(limit as usize).map(request_json).collect();
    let next = if more { requests.last().and_then(|r| r["request_id"].as_i64()) } else { None };
    Ok(json!({ "requests": requests, "next_before_id": next }))
}

pub(super) async fn cancel(ctx: &AppContext, caller: &Caller, args: &Value) -> ToolResult {
    let id = Args::new(args, &["request_id"])?.id("request_id")?;
    automation_log::refresh(ctx).await.map_err(|e| internal("log not writable", e))?;
    let withdrawn = sqlx::query(&format!(
        "UPDATE automation_log SET status = 'expired', decided_at = ?, decided_by = ? WHERE id = ? AND status = 'awaiting_confirmation' AND {OWN}"
    ))
    .bind(crate::util_time::now_iso())
    .bind(format!("{ACTOR_PREFIX}{}", caller.name))
    .bind(id)
    .bind(ACTIVITY)
    .bind(caller.token_id)
    .execute(&ctx.pool)
    .await
    .map_err(|e| internal("log not writable", e))?
    .rows_affected();
    if withdrawn == 1 {
        tracing::info!("mcp: token {} withdrew request {id}", caller.token_id);
        return Ok(json!({ "request_id": id, "status": "cancelled" }));
    }
    match fetch_own(ctx, caller, id).await.map_err(|e| internal("log not readable", e))? {
        Some(_) => Err(refused("not_waiting", "Only a request still awaiting confirmation can be withdrawn.")),
        None => Err(ToolError::NotFound),
    }
}
