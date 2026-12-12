// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! `list_endpoint_agents` and `get_endpoint_agent`: the endpoint agents (`endpoint_agents`) and
//! what they sent (`endpoint_status_samples`, `endpoint_posture`, `endpoint_inventory`,
//! `endpoint_software`, `fim_watch`, `fim_baseline`). Never read: the token hash, the enrolment
//! codes, the agent's address and who enrolled or revoked it. Nothing is created: a missing table
//! reads as empty and a missing column as null.

use super::super::registry::{ToolError, ToolResult};
use super::args::Args;
use super::db::{self, Table};
use crate::endpoint_inventory::{connection, MAX_SAMPLES};
use crate::log_collector::fim;
use crate::util_time::now_secs;
use serde_json::{json, Map, Value};
use sqlx::SqlitePool;

/// The window of `samples_last_24h` and of the gaps listed for it.
const DAY_SECS: f64 = 24.0 * 3600.0;
/// Gaps (seconds between samples) an answer lists at most: the most recent ones.
const MAX_GAPS_LISTED: usize = 50;
/// Reboot times an answer lists at most: the most recent ones.
const MAX_REBOOTS_LISTED: usize = 20;
/// The hardware fields of the inventory the summary shows (no serial, no MAC address).
const HARDWARE_SUMMARY: [&str; 5] = ["manufacturer", "model", "cpu_model", "cpu_cores", "ram_mb"];

/// The columns of an agent row (no token, no address).
fn agent_select(agents: &Table) -> String {
    agents.select(&[
        ("id", "id"),
        ("hostname", "hostname"),
        ("os", "os"),
        ("agent_version", "agent_version"),
        ("enrolled_at", "enrolled_at"),
        ("last_seen", "last_seen"),
        ("revoked", "revoked"),
    ])
}

/// Adds `connection` (online, stale or offline), `online`, and reads `revoked` as a boolean.
fn shape_agent(row: &mut Map<String, Value>, now: f64) {
    let state = connection(row.get("last_seen").and_then(Value::as_f64), now);
    row.insert("connection".into(), json!(state));
    row.insert("online".into(), json!(state == "online"));
    let revoked = row.get("revoked").and_then(Value::as_i64).unwrap_or(0) != 0;
    row.insert("revoked".into(), json!(revoked));
}

/// The count of warning and critical posture checks, as SQL columns (null without the table).
async fn posture_counts_sql(pool: &SqlitePool) -> Result<&'static str, ToolError> {
    if !Table::load(pool, "endpoint_posture", "p").await?.exists() {
        return Ok("NULL AS posture_warnings, NULL AS posture_critical");
    }
    Ok("(SELECT COUNT(*) FROM endpoint_posture p WHERE p.agent_id = a.id AND p.state = 'warning') AS posture_warnings, \
        (SELECT COUNT(*) FROM endpoint_posture p WHERE p.agent_id = a.id AND p.state = 'critical') AS posture_critical")
}

// ---------- the list ----------

pub async fn list_endpoint_agents(pool: &SqlitePool, args: &Args<'_>) -> ToolResult {
    let (limit, offset) = (args.limit(), args.offset()?);
    let agents = Table::load(pool, "endpoint_agents", "a").await?;
    if !agents.exists() {
        return Ok(db::page("agents", Vec::new(), limit, offset));
    }
    let counts = posture_counts_sql(pool).await?;
    let sql = format!("SELECT {}, {counts} FROM endpoint_agents a ORDER BY a.hostname COLLATE NOCASE, a.id LIMIT ? OFFSET ?", agent_select(&agents));
    let now = now_secs();
    let mut rows = db::rows(pool, &sql, &[json!(limit + 1), json!(offset)]).await?;
    rows.iter_mut().for_each(|row| shape_agent(row, now));
    Ok(db::page("agents", rows.into_iter().map(Value::Object).collect(), limit, offset))
}

// ---------- one agent ----------

pub async fn get_endpoint_agent(pool: &SqlitePool, args: &Args<'_>) -> ToolResult {
    let id = args.int("id").ok_or(ToolError::NotFound)?;
    let agents = Table::load(pool, "endpoint_agents", "a").await?;
    if !agents.exists() {
        return Err(ToolError::NotFound);
    }
    let sql = format!("SELECT {} FROM endpoint_agents a WHERE a.id = ?", agent_select(&agents));
    let mut agent = db::rows(pool, &sql, &[json!(id)]).await?.into_iter().next().ok_or(ToolError::NotFound)?;
    let now = now_secs();
    shape_agent(&mut agent, now);
    let os = agent.get("os").and_then(Value::as_str).unwrap_or("").to_string();

    let posture = posture(pool, id).await?;
    let state_count = |state: &str| posture.iter().filter(|c| c.get("state").and_then(Value::as_str) == Some(state)).count();
    agent.insert("posture_warnings".into(), json!(state_count("warning")));
    agent.insert("posture_critical".into(), json!(state_count("critical")));

    let samples = samples(pool, id).await?;
    Ok(json!({
        "agent": agent,
        "latest_status": latest_status(&samples),
        "status_history": status_history(&samples, now),
        "posture": posture,
        "inventory": inventory(pool, id).await?,
        "fim": fim_summary(pool, id, &os).await?,
    }))
}

/// The stored status samples of an agent, oldest first (at most the retention).
async fn samples(pool: &SqlitePool, id: i64) -> Result<Vec<Map<String, Value>>, ToolError> {
    if !Table::load(pool, "endpoint_status_samples", "s").await?.exists() {
        return Ok(Vec::new());
    }
    let sql = "SELECT s.ts, s.cpu, s.ram_used_mb, s.ram_total_mb, s.disks_json, s.uptime, s.services_json \
               FROM endpoint_status_samples s WHERE s.agent_id = ? ORDER BY s.ts DESC LIMIT ?";
    let mut rows = db::rows(pool, sql, &[json!(id), json!(MAX_SAMPLES)]).await?;
    rows.reverse();
    Ok(rows)
}

fn field(row: &Map<String, Value>, key: &str) -> Value {
    row.get(key).cloned().unwrap_or(Value::Null)
}

/// A JSON column stored as text (`disks_json`, `data_json`...); null when it does not parse.
fn stored_json(value: Option<&Value>) -> Value {
    value.and_then(Value::as_str).and_then(|text| serde_json::from_str(text).ok()).unwrap_or(Value::Null)
}

fn latest_status(samples: &[Map<String, Value>]) -> Value {
    let Some(last) = samples.last() else { return Value::Null };
    json!({
        "ts": field(last, "ts"),
        "cpu_percent": field(last, "cpu"),
        "ram_used_mb": field(last, "ram_used_mb"),
        "ram_total_mb": field(last, "ram_total_mb"),
        "uptime_secs": field(last, "uptime"),
        "disks": stored_json(last.get("disks_json")),
        "services": stored_json(last.get("services_json")),
    })
}

/// The moments a sample's uptime went down (the PC restarted between two samples).
fn reboot_times(samples: &[Map<String, Value>]) -> Vec<f64> {
    samples
        .windows(2)
        .filter_map(|pair| {
            let before = pair[0].get("uptime")?.as_f64()?;
            let after = pair[1].get("uptime")?.as_f64()?;
            if after < before {
                pair[1].get("ts")?.as_f64()
            } else {
                None
            }
        })
        .collect()
}

/// The last `n` values, oldest first.
fn last_n(values: &[f64], n: usize) -> Vec<f64> {
    values[values.len().saturating_sub(n)..].to_vec()
}

fn status_history(samples: &[Map<String, Value>], now: f64) -> Value {
    let times: Vec<f64> = samples.iter().filter_map(|s| s.get("ts").and_then(Value::as_f64)).collect();
    let day: Vec<f64> = times.iter().copied().filter(|t| *t >= now - DAY_SECS).collect();
    let gaps: Vec<f64> = day.windows(2).map(|pair| pair[1] - pair[0]).collect();
    let reboots = reboot_times(samples);
    json!({
        "samples_considered": times.len(),
        "samples_last_24h": day.len(),
        "gaps_seconds": last_n(&gaps, MAX_GAPS_LISTED),
        "max_gap_seconds": gaps.iter().copied().reduce(f64::max),
        "reboots_seen": reboots.len(),
        "reboots_at": last_n(&reboots, MAX_REBOOTS_LISTED),
    })
}

/// The posture checks of an agent, by check id.
async fn posture(pool: &SqlitePool, id: i64) -> Result<Vec<Value>, ToolError> {
    if !Table::load(pool, "endpoint_posture", "p").await?.exists() {
        return Ok(Vec::new());
    }
    let sql = "SELECT p.check_id AS id, p.state, p.value, p.updated_at FROM endpoint_posture p WHERE p.agent_id = ? ORDER BY p.check_id";
    Ok(db::rows(pool, sql, &[json!(id)]).await?.into_iter().map(Value::Object).collect())
}

/// The OS, the hardware summary and the number of packages (the software list of the agent).
async fn inventory(pool: &SqlitePool, id: i64) -> Result<Value, ToolError> {
    let stored = if Table::load(pool, "endpoint_inventory", "i").await?.exists() {
        db::rows(pool, "SELECT i.data_json, i.updated_at FROM endpoint_inventory i WHERE i.agent_id = ?", &[json!(id)]).await?.into_iter().next()
    } else {
        None
    };
    let (data, updated_at) = match stored {
        Some(row) => (stored_json(row.get("data_json")), field(&row, "updated_at")),
        None => (Value::Null, Value::Null),
    };
    Ok(json!({
        "updated_at": updated_at,
        "os": data.get("os").cloned().unwrap_or(Value::Null),
        "hardware": pick(data.get("hardware"), &HARDWARE_SUMMARY),
        "packages": packages(pool, id).await?,
    }))
}

/// The keys of `value` among `keys` (null when `value` is not an object).
fn pick(value: Option<&Value>, keys: &[&str]) -> Value {
    let Some(map) = value.and_then(Value::as_object) else { return Value::Null };
    Value::Object(keys.iter().filter_map(|key| map.get(*key).map(|v| ((*key).to_string(), v.clone()))).collect())
}

async fn packages(pool: &SqlitePool, id: i64) -> Result<Value, ToolError> {
    if !Table::load(pool, "endpoint_software", "s").await?.exists() {
        return Ok(Value::Null);
    }
    Ok(json!(db::count(pool, "SELECT COUNT(*) FROM endpoint_software WHERE agent_id = ?", &[json!(id)]).await?))
}

/// The file-integrity watch list (the Admin's choice, else the defaults of the agent's OS) and
/// the number of baseline files.
async fn fim_summary(pool: &SqlitePool, id: i64, os: &str) -> Result<Value, ToolError> {
    let stored = if Table::load(pool, "fim_watch", "w").await?.exists() {
        db::rows(pool, "SELECT w.paths_json FROM fim_watch w WHERE w.agent_id = ?", &[json!(id)]).await?.into_iter().next()
    } else {
        None
    };
    let chosen = stored.as_ref().and_then(|row| row.get("paths_json")).and_then(Value::as_str).and_then(|raw| serde_json::from_str::<Vec<String>>(raw).ok());
    let (paths, custom): (Vec<String>, bool) = match chosen {
        Some(list) => (list.into_iter().take(fim::MAX_PATHS).collect(), true),
        None => (fim::defaults(os), false),
    };
    let baseline = if Table::load(pool, "fim_baseline", "b").await?.exists() {
        json!(db::count(pool, "SELECT COUNT(*) FROM fim_baseline WHERE agent_id = ?", &[json!(id)]).await?)
    } else {
        Value::Null
    };
    Ok(json!({ "custom": custom, "paths": paths, "baseline_files": baseline }))
}
