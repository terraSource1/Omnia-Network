// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! `list_fim_changes` and `list_endpoint_events`: what Omnia stores for the endpoint agents in
//! `log_events`, the table behind Omnia > Logs. A file-integrity change is a row of origin `fim`
//! with a change rule (its path is the message); the agents' own log lines have origin `agent`.
//! Other origins (syslog, Wazuh) and the FIM notices (baseline, truncation) are not read here.

use super::super::registry::{ToolError, ToolResult};
use super::args::Args;
use super::db::{self, Table};
use crate::log_collector::fim::Change;
use serde_json::{json, Map, Value};
use sqlx::SqlitePool;

const COLUMNS: &str = "e.id, e.received_at, e.event_ts, e.agent_id, e.host, e.app, e.severity, e.rule_id, e.event_id, e.src_ip, \
                       e.user_name, e.message";

/// One page of the `log_events` rows matching `condition` (SQL over alias `e`, with `binds`),
/// newest first; `agent_id` narrows it to one agent.
async fn rows_page(pool: &SqlitePool, args: &Args<'_>, condition: &str, mut binds: Vec<Value>) -> Result<(Vec<Map<String, Value>>, i64, i64), ToolError> {
    let (limit, offset) = (args.limit(), args.offset()?);
    if !Table::load(pool, "log_events", "e").await?.exists() {
        return Ok((Vec::new(), limit, offset));
    }
    let mut filter = condition.to_string();
    if let Some(agent) = args.int("agent_id") {
        filter.push_str(" AND e.agent_id = ?");
        binds.push(json!(agent));
    }
    binds.push(json!(limit + 1));
    binds.push(json!(offset));
    let sql = format!("SELECT {COLUMNS} FROM log_events e WHERE {filter} ORDER BY e.id DESC LIMIT ? OFFSET ?");
    Ok((db::rows(pool, &sql, &binds).await?, limit, offset))
}

/// A FIM row as the agent reads it: the change (added, changed or removed) and the path.
fn as_change(mut row: Map<String, Value>) -> Value {
    let rule = row.get("rule_id").and_then(Value::as_str).unwrap_or_default().to_string();
    row.insert("change".into(), json!(rule.strip_prefix("fim.").unwrap_or_default()));
    if let Some(path) = row.remove("message") {
        row.insert("path".into(), path);
    }
    Value::Object(row)
}

pub async fn list_fim_changes(pool: &SqlitePool, args: &Args<'_>) -> ToolResult {
    let changes = [Change::Added, Change::Changed, Change::Removed].map(Change::rule_id);
    let marks = vec!["?"; changes.len()].join(", ");
    let condition = format!("e.origin = 'fim' AND e.rule_id IN ({marks})");
    let binds = changes.iter().map(|rule| json!(rule)).collect();
    let (rows, limit, offset) = rows_page(pool, args, &condition, binds).await?;
    Ok(db::page("changes", rows.into_iter().map(as_change).collect(), limit, offset))
}

pub async fn list_endpoint_events(pool: &SqlitePool, args: &Args<'_>) -> ToolResult {
    let (rows, limit, offset) = rows_page(pool, args, "e.origin = 'agent'", Vec::new()).await?;
    Ok(db::page("events", rows.into_iter().map(Value::Object).collect(), limit, offset))
}
