// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Server details of an Omnia agent (session 20b-srv, part C).
//!
//! The agent's status message (`POST /api/endpoint/status`, every 5 min) also carries the load
//! average, the disk and network throughput (total and per interface) and, per partition, the file
//! system and used %. This module cleans those extra fields (attacker data: numbers clamped,
//! strings cut, lists capped, over the cap the message is refused), keeps the newest of them per
//! agent (one row, `endpoint_server_latest`) and turns each fresh status into one reading of the
//! server history (`server_history::record`, source `Agent`, id = agent id).
//!
//! `GET /api/endpoint/agents/:id/details` (Read, narrowed by scope like the other detail reads):
//! the newest extras, the partitions and services of the newest status and the disk-full forecast
//! of every partition (`disk_forecast`).

use crate::context::AppContext;
use crate::endpoint_inventory::{ensure_tables as ensure_inventory_tables, StatusSample};
use crate::scope::Scope;
use crate::server_history::{self, ServerSource};
use crate::util_time::now_secs;
use axum::extract::{Path, State};
use axum::response::Response;
use serde_json::{json, Map, Value};
use sqlx::{Row, SqlitePool};

/// Network interfaces per status at most (the agent sends at most this many).
pub const MAX_INTERFACES: usize = 32;
/// Partitions put in the server history per reading at most.
pub const MAX_RECORDED_MOUNTS: usize = 16;
/// The history records "now": a status older than this (queued while the PC was offline) is
/// stored as a sample but not recorded as a reading.
pub const HISTORY_FRESH_SECS: f64 = 15.0 * 60.0;
/// metrics_store key limit (`metrics_store::MAX_KEY_CHARS`).
const MAX_METRIC_CHARS: usize = crate::metrics_store::MAX_KEY_CHARS;
const MAX_BPS: f64 = 1e12;
const MAX_LOAD: f64 = 1e5;

const TABLE: &str = "CREATE TABLE IF NOT EXISTS endpoint_server_latest (
    agent_id INTEGER PRIMARY KEY,
    ts REAL NOT NULL,
    data_json TEXT NOT NULL)";

pub async fn ensure_table(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query(TABLE).execute(pool).await.map(|_| ())
}

// ---------------------------------------------------------------- parsing (pure)

/// A finite number in `0..=max` rounded to `decimals`, else `None`.
fn number(v: Option<&Value>, max: f64, scale: f64) -> Option<f64> {
    v.and_then(Value::as_f64).filter(|n| n.is_finite() && *n >= 0.0).map(|n| (n.min(max) * scale).round() / scale)
}

fn rates(v: Option<&Value>, a: &str, b: &str) -> Option<(f64, f64)> {
    let o = v?.as_object()?;
    Some((number(o.get(a), MAX_BPS, 10.0)?, number(o.get(b), MAX_BPS, 10.0)?))
}

/// The extra fields of a status message, cleaned: `{load, disk_io, net}`, each null when missing
/// or malformed. Refused when `net.interfaces` is not a list or holds more than [`MAX_INTERFACES`].
pub fn parse_extras(root: &Map<String, Value>) -> Result<Value, &'static str> {
    let load = root.get("load").and_then(Value::as_object).and_then(|l| {
        let get = |k: &str| number(l.get(k), MAX_LOAD, 100.0);
        Some(json!({ "one": get("one")?, "five": get("five")?, "fifteen": get("fifteen")? }))
    });
    let disk_io = rates(root.get("disk_io"), "read_bps", "write_bps").map(|(r, w)| json!({ "read_bps": r, "write_bps": w }));
    let net = match root.get("net").and_then(Value::as_object) {
        None => None,
        Some(net) => {
            let items = match net.get("interfaces") {
                None | Some(Value::Null) => &[][..],
                Some(Value::Array(items)) if items.len() <= MAX_INTERFACES => items.as_slice(),
                Some(_) => return Err("too many interfaces"),
            };
            let interfaces: Vec<Value> = items
                .iter()
                .filter_map(|i| {
                    let name = crate::endpoint_agents::clean_text(i.get("name").and_then(Value::as_str).unwrap_or(""), crate::endpoint_inventory::STR_MAX);
                    let (rx, tx) = rates(Some(i), "rx_bps", "tx_bps")?;
                    (!name.is_empty()).then(|| json!({ "name": name, "rx_bps": rx, "tx_bps": tx }))
                })
                .collect();
            rates(root.get("net"), "rx_bps", "tx_bps").map(|(rx, tx)| json!({ "rx_bps": rx, "tx_bps": tx, "interfaces": interfaces }))
        }
    };
    Ok(json!({ "load": load, "disk_io": disk_io, "net": net }))
}

/// The used % of a cleaned disk: the agent's own (bytes) or, from an older agent, the GB values.
pub fn disk_percent(disk: &Value) -> Option<f64> {
    if let Some(p) = disk["used_percent"].as_f64() {
        return Some(p);
    }
    let (used, total) = (disk["used_gb"].as_f64()?, disk["total_gb"].as_f64()?);
    (total > 0.0).then(|| ((used / total * 1000.0).round() / 10.0).clamp(0.0, 100.0))
}

fn add(out: &mut Vec<(String, f64)>, name: &str, v: Option<f64>) {
    if let Some(v) = v.filter(|v| v.is_finite()) {
        out.push((name.to_string(), v));
    }
}

/// One reading for the server history (metric names of `server_history`), only what was measured:
/// the fullest partition as `disk.percent`, the first [`MAX_RECORDED_MOUNTS`] partitions on their own.
pub fn history_samples(sample: &StatusSample, extras: &Value) -> Vec<(String, f64)> {
    let mut out: Vec<(String, f64)> = Vec::new();
    add(&mut out, "cpu.percent", sample.cpu.as_f64());
    let mem = match (sample.ram_used_mb.as_f64(), sample.ram_total_mb.as_f64()) {
        (Some(used), Some(total)) if total > 0.0 => Some(((used / total * 1000.0).round() / 10.0).clamp(0.0, 100.0)),
        _ => None,
    };
    add(&mut out, "mem.percent", mem);
    let percents: Vec<(&str, f64)> = sample.disks.iter().filter_map(|d| Some((d["mount"].as_str()?, disk_percent(d)?))).collect();
    add(&mut out, "disk.percent", percents.iter().map(|(_, p)| *p).reduce(f64::max));
    let mut mounts: Vec<String> = Vec::new();
    for (mount, p) in percents.iter().filter(|(m, _)| !m.is_empty()) {
        let name = format!("disk.{mount}.percent");
        if mounts.len() < MAX_RECORDED_MOUNTS && name.chars().count() <= MAX_METRIC_CHARS && !mounts.contains(&name) {
            mounts.push(name.clone());
            out.push((name, *p));
        }
    }
    add(&mut out, "load.1", extras["load"]["one"].as_f64());
    add(&mut out, "load.5", extras["load"]["five"].as_f64());
    add(&mut out, "load.15", extras["load"]["fifteen"].as_f64());
    add(&mut out, "net.rx_bps", extras["net"]["rx_bps"].as_f64());
    add(&mut out, "net.tx_bps", extras["net"]["tx_bps"].as_f64());
    add(&mut out, "disk.read_bps", extras["disk_io"]["read_bps"].as_f64());
    add(&mut out, "disk.write_bps", extras["disk_io"]["write_bps"].as_f64());
    add(&mut out, "uptime.seconds", sample.uptime.as_f64());
    out
}

// ---------------------------------------------------------------- ingest

/// After a status was accepted: keeps its extras when it is the agent's newest and, when it is
/// fresh, records it in the server history. Errors are logged, the status itself stays stored.
pub async fn ingest(ctx: &AppContext, agent_id: i64, sample: &StatusSample, extras: &Value, now: f64) {
    let stored = async {
        ensure_table(&ctx.pool).await?;
        sqlx::query(
            "INSERT INTO endpoint_server_latest (agent_id, ts, data_json) VALUES (?, ?, ?) \
             ON CONFLICT(agent_id) DO UPDATE SET ts = excluded.ts, data_json = excluded.data_json WHERE excluded.ts >= endpoint_server_latest.ts",
        )
        .bind(agent_id)
        .bind(sample.ts)
        .bind(extras.to_string())
        .execute(&ctx.pool)
        .await
    }
    .await;
    if let Err(e) = stored {
        tracing::error!("endpoint agent {agent_id}: server details not stored: {e}");
    }
    if sample.ts >= now - HISTORY_FRESH_SECS {
        let owned = history_samples(sample, extras);
        let samples: Vec<(&str, f64)> = owned.iter().map(|(n, v)| (n.as_str(), *v)).collect();
        server_history::record(ctx, ServerSource::Agent, &agent_id.to_string(), &samples).await;
    }
}

/// Removes an agent's latest extras (the agent is being deleted).
pub async fn delete(pool: &SqlitePool, agent_id: i64) -> Result<(), sqlx::Error> {
    ensure_table(pool).await?;
    sqlx::query("DELETE FROM endpoint_server_latest WHERE agent_id = ?").bind(agent_id).execute(pool).await.map(|_| ())
}

// ---------------------------------------------------------------- read

/// `GET /api/endpoint/agents/:id/details`
pub async fn get_details(State(ctx): State<AppContext>, scope: Scope, Path(id): Path<String>) -> Response {
    let id = match crate::endpoint_inventory::reached_agent(&ctx, &scope, id).await {
        Ok(id) => id,
        Err(r) => return r,
    };
    let result = async {
        ensure_inventory_tables(&ctx.pool).await?;
        ensure_table(&ctx.pool).await?;
        let latest = sqlx::query("SELECT ts, data_json FROM endpoint_server_latest WHERE agent_id = ?").bind(id).fetch_optional(&ctx.pool).await?;
        let (extras_ts, extras) = match latest {
            Some(r) => (json!(r.get::<f64, _>("ts")), serde_json::from_str::<Value>(&r.get::<String, _>("data_json")).unwrap_or(Value::Null)),
            None => (Value::Null, Value::Null),
        };
        let sample = sqlx::query("SELECT ts, disks_json, services_json, uptime FROM endpoint_status_samples WHERE agent_id = ? ORDER BY ts DESC LIMIT 1")
            .bind(id)
            .fetch_optional(&ctx.pool)
            .await?;
        let parsed = |raw: String| serde_json::from_str::<Value>(&raw).unwrap_or_else(|_| json!([]));
        let (sample_ts, disks, services, uptime) = match sample {
            Some(r) => (json!(r.get::<f64, _>("ts")), parsed(r.get("disks_json")), parsed(r.get("services_json")), json!(r.get::<Option<f64>, _>("uptime"))),
            None => (Value::Null, json!([]), json!([]), Value::Null),
        };
        let disks: Vec<Value> = disks
            .as_array()
            .map(|list| {
                list.iter()
                    .map(|d| {
                        let mut d = d.clone();
                        d["used_percent"] = disk_percent(&d).map_or(Value::Null, |p| json!(p));
                        d
                    })
                    .collect()
            })
            .unwrap_or_default();
        let forecast = crate::disk_forecast::for_server(&ctx.pool, ServerSource::Agent, &id.to_string(), now_secs()).await;
        Ok(json!({
            "status": "success", "agent_id": id, "sample_ts": sample_ts, "extras_ts": extras_ts,
            "load": extras["load"], "disk_io": extras["disk_io"], "net": extras["net"],
            "uptime_secs": uptime, "disks": disks, "services": services, "forecast": forecast,
        }))
    }
    .await;
    crate::endpoint_inventory::read_or_500(id, result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(disks: Vec<Value>) -> StatusSample {
        StatusSample {
            ts: 1.0,
            cpu: json!(12.5),
            ram_used_mb: json!(2048.0),
            ram_total_mb: json!(8192.0),
            disks,
            uptime: json!(3600.0),
            services: vec![],
        }
    }

    #[test]
    fn extras_are_cleaned_and_capped() {
        let input = json!({
            "load": { "one": 0.456, "five": -1, "fifteen": 2 },
            "disk_io": { "read_bps": 1e15, "write_bps": 12.34 },
            "net": { "rx_bps": 1000.0, "tx_bps": 500.0, "interfaces": [
                { "name": "eth0<script>", "rx_bps": 1000.0, "tx_bps": 500.0 },
                { "name": "", "rx_bps": 1.0, "tx_bps": 1.0 },
                { "name": "wlan0", "rx_bps": "fast", "tx_bps": 1.0 },
                "junk"
            ] },
        });
        let e = parse_extras(input.as_object().unwrap()).unwrap();
        assert_eq!(e["load"], Value::Null, "a negative value drops the load");
        assert_eq!(e["disk_io"], json!({ "read_bps": MAX_BPS, "write_bps": 12.3 }));
        assert_eq!(e["net"]["interfaces"], json!([{ "name": "eth0<script>", "rx_bps": 1000.0, "tx_bps": 500.0 }]), "text kept, escaped by the UI");
        assert_eq!((e["net"]["rx_bps"].as_f64(), e["net"]["tx_bps"].as_f64()), (Some(1000.0), Some(500.0)));
        let good = json!({ "load": { "one": 0.456, "five": 1, "fifteen": 2 } });
        assert_eq!(parse_extras(good.as_object().unwrap()).unwrap()["load"], json!({ "one": 0.46, "five": 1.0, "fifteen": 2.0 }));
        // an older agent sends none of them
        assert_eq!(parse_extras(&Map::new()).unwrap(), json!({ "load": null, "disk_io": null, "net": null }));
        let many = json!({ "net": { "rx_bps": 1, "tx_bps": 1, "interfaces": vec![json!({ "name": "e", "rx_bps": 1, "tx_bps": 1 }); MAX_INTERFACES + 1] } });
        assert!(parse_extras(many.as_object().unwrap()).is_err());
        let wrong = json!({ "net": { "rx_bps": 1, "tx_bps": 1, "interfaces": "eth0" } });
        assert!(parse_extras(wrong.as_object().unwrap()).is_err());
    }

    #[test]
    fn a_reading_holds_only_measured_metrics() {
        let disks = vec![
            json!({ "mount": "/", "used_gb": 20.0, "total_gb": 100.0, "used_percent": 21.4 }),
            json!({ "mount": "/boot", "used_gb": 0.3, "total_gb": 1.0, "used_percent": null }),
            json!({ "mount": "/data", "used_gb": 1.0, "total_gb": null }),
        ];
        let extras = json!({ "load": { "one": 0.5, "five": 0.4, "fifteen": 0.3 }, "disk_io": null, "net": { "rx_bps": 10.0, "tx_bps": 20.0, "interfaces": [] } });
        let got = history_samples(&sample(disks), &extras);
        let names: Vec<&str> = got.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(
            names,
            vec!["cpu.percent", "mem.percent", "disk.percent", "disk./.percent", "disk./boot.percent", "load.1", "load.5", "load.15", "net.rx_bps", "net.tx_bps", "uptime.seconds"]
        );
        let value = |n: &str| got.iter().find(|(x, _)| x == n).map(|(_, v)| *v);
        assert_eq!(value("mem.percent"), Some(25.0));
        assert_eq!(value("disk.percent"), Some(30.0), "the fullest partition");
        assert_eq!(value("disk./boot.percent"), Some(30.0), "from the GB values of an older agent");
        // nothing measured: nothing recorded
        let empty = StatusSample { ts: 1.0, cpu: Value::Null, ram_used_mb: Value::Null, ram_total_mb: json!(0.0), disks: vec![], uptime: Value::Null, services: vec![] };
        assert!(history_samples(&empty, &json!({})).is_empty());
    }

    #[test]
    fn partitions_in_a_reading_are_capped_and_keys_stay_short() {
        let mut disks: Vec<Value> = (0..40).map(|i| json!({ "mount": format!("/srv/{i}"), "used_percent": 1.0 })).collect();
        disks.push(json!({ "mount": format!("/{}", "x".repeat(150)), "used_percent": 99.0 }));
        let got = history_samples(&sample(disks), &json!({}));
        let mounts = got.iter().filter(|(n, _)| n.starts_with("disk.") && n.ends_with(".percent") && n != "disk.percent").count();
        assert_eq!(mounts, MAX_RECORDED_MOUNTS);
        assert!(got.iter().all(|(n, _)| n.chars().count() <= MAX_METRIC_CHARS));
        assert_eq!(got.iter().find(|(n, _)| n == "disk.percent").map(|(_, v)| *v), Some(99.0), "the fullest still counts");
    }
}
