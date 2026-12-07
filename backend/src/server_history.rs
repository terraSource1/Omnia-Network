// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Server history (session 20b-srv): the one entry point every server source calls with its
//! samples, so the history, the threshold alerts, the online/offline state and the uptime of every
//! server live in one place whatever reports them.
//!
//! Sources and ids:
//! - `Node`: a server of the Python server agent (`telemetry_push`), id = its `server_id` key;
//! - `Agent`: a server or PC running the Omnia agent (`/api/endpoint/...`), id = endpoint agent id;
//! - `Ssh`: a host of the SSH inventory read without an agent, id = host inventory id.
//!
//! Metric names (percent is 0-100): `cpu.percent`, `mem.percent`, `disk.percent` (fullest
//! partition), `disk.<mount>.percent`, `load.1`, `load.5`, `load.15`, `net.rx_bps`, `net.tx_bps`,
//! `disk.read_bps`, `disk.write_bps`, `uptime.seconds`. A source sends only what it really
//! measured: never a made-up value.
//!
//! What `record` does with one reading:
//! - the samples go to `metrics_store` under `srv:<source>:<id>` (minute rows, compacted to hours
//!   and days by the existing job, with its caps and the lite profile). A name outside the list, a
//!   negative or non-finite value and a percent above 100 are dropped; `disk.percent` is the
//!   fullest `disk.<mount>.percent` when the source sent only those;
//! - the server is seen now (`store`): last-seen time, usual interval between readings, and the
//!   online/offline intervals the uptime is computed from (`uptime`), all in the database;
//! - the CPU, RAM and disk thresholds (`thresholds`, per server or the default) are evaluated with
//!   the values of this reading (`alerts`).
//!
//! The background job (`job`) marks a server offline after 3 usual intervals without a reading
//! (at least 3 minutes) and raises the offline alert; the next reading brings it back online. It
//! also watches the contact of the servers' Omnia agents (`silent`, 3 heartbeats).
//! A revoked endpoint agent is never marked offline and its alerts are closed (`agent_retired`);
//! deleting it forgets its history (`delete_server`, and `forget_deleted_agents` for leftovers).

mod alerts;
mod job;
pub mod routes;
pub mod silent;
mod store;
mod thresholds;
pub mod uptime;

use crate::context::AppContext;
use crate::metrics_store::{self, Sample};
use serde_json::{Map, Value};

pub use alerts::{open_alerts, SILENT_THREAT};
pub use job::{check_offline, spawn};
pub use store::{delete_server, forget_deleted_agents, status, statuses, ServerStatus};
pub use thresholds::{Rule, Thresholds};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ServerSource {
    Node,
    Agent,
    Ssh,
}

impl ServerSource {
    pub const ALL: [Self; 3] = [Self::Node, Self::Agent, Self::Ssh];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Node => "node",
            Self::Agent => "agent",
            Self::Ssh => "ssh",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.as_str() == raw)
    }
}

/// The `metrics_store` target of one server: `srv:<source>:<id>`.
pub fn target(source: ServerSource, id: &str) -> String {
    format!("srv:{}:{}", source.as_str(), id)
}

/// Longest server id kept (the target must stay under `metrics_store::MAX_KEY_CHARS`).
pub const MAX_ID_CHARS: usize = 100;
const MAX_MOUNT_CHARS: usize = 64;
const FIXED_METRICS: [&str; 11] =
    ["cpu.percent", "mem.percent", "disk.percent", "load.1", "load.5", "load.15", "net.rx_bps", "net.tx_bps", "disk.read_bps", "disk.write_bps", "uptime.seconds"];

pub fn valid_id(id: &str) -> bool {
    !id.trim().is_empty() && id.chars().count() <= MAX_ID_CHARS && !id.chars().any(char::is_control)
}

/// One of the documented names, or `disk.<mount>.percent` with a sensible mount.
pub fn valid_metric(name: &str) -> bool {
    if FIXED_METRICS.contains(&name) {
        return true;
    }
    name.strip_prefix("disk.")
        .and_then(|rest| rest.strip_suffix(".percent"))
        .is_some_and(|mount| !mount.is_empty() && mount.chars().count() <= MAX_MOUNT_CHARS && !mount.chars().any(char::is_control))
}

fn plausible(name: &str, value: f64) -> bool {
    value.is_finite() && value >= 0.0 && (!name.ends_with(".percent") || value <= 100.0)
}

/// The samples worth keeping: valid names and values, the last one of a repeated name, and
/// `disk.percent` from the partitions when it is missing.
pub fn clean_samples<'a>(samples: &[(&'a str, f64)]) -> Vec<(&'a str, f64)> {
    let mut kept: Vec<(&str, f64)> = Vec::with_capacity(samples.len() + 1);
    for &(name, value) in samples {
        if !valid_metric(name) || !plausible(name, value) {
            continue;
        }
        match kept.iter_mut().find(|(n, _)| *n == name) {
            Some(slot) => slot.1 = value,
            None => kept.push((name, value)),
        }
    }
    if !kept.iter().any(|(n, _)| *n == "disk.percent") {
        let fullest = kept.iter().filter(|(n, _)| n.starts_with("disk.") && n.ends_with(".percent")).map(|(_, v)| *v).reduce(f64::max);
        if let Some(value) = fullest {
            kept.push(("disk.percent", value));
        }
    }
    kept
}

/// What a push of the Python server agent really measured: CPU, RAM and root disk percent and
/// the uptime from the fields it always sends, plus any documented name in its optional
/// `metrics` object (`{"load.1": 0.4, "disk./var.percent": 71.0, ...}`).
pub fn node_samples(payload: &Map<String, Value>) -> Vec<(String, f64)> {
    let number = |v: Option<&Value>| v.and_then(Value::as_f64).filter(|x| x.is_finite());
    let hardware = payload.get("hardware");
    let fixed = [
        ("cpu.percent", number(hardware.and_then(|h| h.get("cpu_overall_pct")))),
        ("mem.percent", number(hardware.and_then(|h| h.get("memory")).and_then(|m| m.get("percent")))),
        ("disk.percent", number(hardware.and_then(|h| h.get("disk")).and_then(|d| d.get("percent")))),
        ("uptime.seconds", number(payload.get("server_info").and_then(|s| s.get("uptime_seconds")))),
    ];
    let mut out: Vec<(String, f64)> = fixed.into_iter().filter_map(|(name, value)| value.map(|v| (name.to_string(), v))).collect();
    if let Some(Value::Object(metrics)) = payload.get("metrics") {
        for (name, value) in metrics.iter().take(64) {
            if let Some(v) = number(Some(value)).filter(|_| valid_metric(name)) {
                out.push((name.clone(), v));
            }
        }
    }
    out
}

/// `record` for one push of the Python server agent (`telemetry_push`).
pub async fn record_node_push(ctx: &AppContext, id: &str, payload: &Map<String, Value>) {
    let samples = node_samples(payload);
    let pairs: Vec<(&str, f64)> = samples.iter().map(|(n, v)| (n.as_str(), *v)).collect();
    record(ctx, ServerSource::Node, id, &pairs).await;
}

/// Records one reading of a server: stores the samples, marks the server seen (online again if
/// it was offline) and evaluates its thresholds. Never fails the caller: errors are logged.
pub async fn record(ctx: &AppContext, source: ServerSource, id: &str, samples: &[(&str, f64)]) {
    record_at(ctx, source, id, samples, crate::util_time::now_secs()).await;
}

/// `record` at a given time (the tests drive the clock).
pub async fn record_at(ctx: &AppContext, source: ServerSource, id: &str, samples: &[(&str, f64)], now: f64) {
    if !valid_id(id) {
        tracing::debug!("server history: reading of {} with an invalid id ignored", source.as_str());
        return;
    }
    let kept = clean_samples(samples);
    let key = target(source, id);
    let rows: Vec<Sample> =
        kept.iter().map(|(name, value)| Sample { source: "server", device_id: None, target: key.clone(), metric: (*name).to_string(), value: *value, ts: now }).collect();
    if let Err(e) = metrics_store::record_samples(&ctx.pool, &rows).await {
        tracing::warn!("server history: samples of {key} not written: {e}");
    }
    match store::seen(&ctx.pool, source, id, now, job::watch_start()).await {
        Ok(true) => alerts::offline_resolved(ctx, source, id, now).await,
        Ok(false) => {}
        Err(e) => tracing::warn!("server history: {key} not marked seen: {e}"),
    }
    if let Err(e) = alerts::evaluate(ctx, source, id, &kept, now).await {
        tracing::warn!("server history: thresholds of {key} not evaluated: {e}");
    }
}

/// An endpoint agent was revoked (by an Admin, replaced by a re-enrolment, or after its
/// uninstall): it is silent on purpose, so its open alerts (offline included) are closed and
/// forgotten. Its history stays until the agent is deleted. Never fails the caller.
pub async fn agent_retired(pool: &sqlx::SqlitePool, agent_id: i64) {
    if let Err(e) = alerts::forget(pool, ServerSource::Agent, &agent_id.to_string()).await {
        tracing::warn!("server history: alerts of retired agent {agent_id} not closed: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn targets_name_the_source_and_the_id() {
        assert_eq!(target(ServerSource::Node, "web-1"), "srv:node:web-1");
        assert_eq!(target(ServerSource::Agent, "7"), "srv:agent:7");
        assert_eq!(target(ServerSource::Ssh, "3"), "srv:ssh:3");
        for source in ServerSource::ALL {
            assert_eq!(ServerSource::parse(source.as_str()), Some(source));
        }
        assert_eq!(ServerSource::parse("Node"), None);
    }

    #[test]
    fn only_documented_metrics_and_real_values_are_kept() {
        assert!(valid_metric("cpu.percent") && valid_metric("disk./var/lib.percent") && valid_metric("disk.C:.percent"));
        assert!(!valid_metric("cpu.temperature") && !valid_metric("disk..percent") && !valid_metric("disk./x\n.percent"));
        let kept = clean_samples(&[
            ("cpu.percent", 40.0),
            ("cpu.percent", 50.0),
            ("mem.percent", 101.0),
            ("load.1", -1.0),
            ("net.rx_bps", f64::NAN),
            ("fan.rpm", 1200.0),
            ("disk./.percent", 30.0),
            ("disk./data.percent", 80.0),
            ("load.5", 2.5),
        ]);
        assert_eq!(kept, vec![("cpu.percent", 50.0), ("disk./.percent", 30.0), ("disk./data.percent", 80.0), ("load.5", 2.5), ("disk.percent", 80.0)]);
        // a source that sends disk.percent keeps its own value
        assert_eq!(clean_samples(&[("disk.percent", 12.0), ("disk./.percent", 90.0)]), vec![("disk.percent", 12.0), ("disk./.percent", 90.0)]);
    }

    #[test]
    fn ids_are_bounded_and_printable() {
        assert!(valid_id("web-1") && valid_id("server sede 2"));
        assert!(!valid_id("") && !valid_id("  ") && !valid_id("a\nb") && !valid_id(&"x".repeat(MAX_ID_CHARS + 1)));
        assert!(target(ServerSource::Agent, &"x".repeat(MAX_ID_CHARS)).chars().count() <= metrics_store::MAX_KEY_CHARS);
    }

    #[test]
    fn a_python_agent_push_gives_what_it_measured() {
        let payload = json!({
            "server_id": "web-1",
            "server_info": {"uptime_seconds": 3600},
            "hardware": {"cpu_overall_pct": 12.5, "memory": {"percent": 40.0}, "disk": {"percent": 55.0, "transfer_mb_s": null}},
            "metrics": {"load.1": 0.5, "made.up": 1.0, "net.rx_bps": "fast"}
        });
        let samples = node_samples(payload.as_object().unwrap());
        assert_eq!(
            samples,
            vec![("cpu.percent".into(), 12.5), ("mem.percent".into(), 40.0), ("disk.percent".into(), 55.0), ("uptime.seconds".into(), 3600.0), ("load.1".into(), 0.5)]
        );
        // the parity payload without hardware gives nothing
        assert!(node_samples(json!({"server_id": "x"}).as_object().unwrap()).is_empty());
    }
}
