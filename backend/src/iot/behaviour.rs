// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! `IOT_BOTNET_BEHAVIOUR` (HIGH): an IoT device that acts like a botnet member, from Omnia's own
//! observations, never from what the device says about itself:
//! - the flow collector's hourly pairs (`flow_pairs_hour`, only when the collector is on): more than
//!   50 distinct public addresses, or more than 10 distinct internal hosts, in one hour;
//! - the port-scan detector: a scan of more than 10 ports from the device in the last hour.
//!
//! Each finding is a threat (once per device in 7 days, as the policy threats) plus a
//! `device_quarantine` proposal through the Autopilot action log, at the activity's level and never
//! above `confirm`: Omnia proposes, a person isolates.

use super::policy::{self, Device};
use crate::automation::{self, AutomationLevel};
use crate::automation_log::{self, NewEntry};
use crate::context::AppContext;
use crate::server_msg::Msg;
use serde_json::{json, Value};
use sqlx::SqlitePool;
use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;
use std::time::Duration;

pub const THREAT_TYPE: &str = "IOT_BOTNET_BEHAVIOUR";
/// More distinct public peers than this in one hour is botnet-like.
pub const MAX_EXTERNAL_PEERS: usize = 50;
/// More distinct internal hosts (flows) or ports (port-scan detector) than this in one hour is a scan.
pub const MAX_INTERNAL_TARGETS: usize = 10;
/// Port-scan threats of the detector that count.
const SCAN_THREATS: [&str; 2] = ["AGGRESSIVE_PORT_SCAN", "REGISTERED_DEVICE_SCAN"];
/// Hourly pair rows read per device at most.
const MAX_PAIR_ROWS: i64 = 20_000;
const REASON: &str = "iot_botnet_behaviour";
const SOURCE: &str = "iot_behaviour";
const ACTOR: &str = "omnia";
const REJECT_COOLDOWN_DAYS: i64 = 30;
/// How often the background job looks (policy rules and behaviour).
pub const TICK: Duration = Duration::from_secs(10 * 60);

/// What Omnia counted for one device over the last hour.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Signals {
    pub external_peers: usize,
    pub internal_hosts: usize,
    pub scanned_ports: usize,
}

/// The detail of a finding as a message (`server_msg.iot.behaviour.<id>`), or `None`.
pub fn assess(s: &Signals) -> Option<Msg> {
    if s.external_peers > MAX_EXTERNAL_PEERS {
        return Some(Msg::new("iot.behaviour.external_peers").with("count", s.external_peers).with("limit", MAX_EXTERNAL_PEERS));
    }
    if s.internal_hosts > MAX_INTERNAL_TARGETS {
        return Some(Msg::new("iot.behaviour.internal_hosts").with("count", s.internal_hosts).with("limit", MAX_INTERNAL_TARGETS));
    }
    if s.scanned_ports > MAX_INTERNAL_TARGETS {
        return Some(Msg::new("iot.behaviour.port_scan").with("count", s.scanned_ports).with("limit", MAX_INTERNAL_TARGETS));
    }
    None
}

/// The English detail kept in the threat's text column.
fn detail_text(s: &Signals) -> String {
    format!("{} public peers, {} internal hosts, {} ports scanned in one hour", s.external_peers, s.internal_hosts, s.scanned_ports)
}

fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !(v4.is_private() || v4.is_loopback() || v4.is_link_local() || v4.is_unspecified() || v4.is_broadcast() || v4.is_multicast() || v4.octets()[0] == 100 && (v4.octets()[1] & 0xC0) == 64),
        IpAddr::V6(v6) => !(v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() || (v6.segments()[0] & 0xfe00) == 0xfc00 || (v6.segments()[0] & 0xffc0) == 0xfe80),
    }
}

fn is_internal_host(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => (v4.is_private() || v4.is_link_local()) && !v4.is_broadcast() && v4.octets()[3] != 255 && v4.octets()[3] != 0,
        IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00 || (v6.segments()[0] & 0xffc0) == 0xfe80,
    }
}

/// (most public peers, most internal hosts) in one hourly bucket, from `(hour_ts, dst)` rows of
/// the device. The device itself, multicast and broadcast addresses never count.
pub fn peers_per_hour(rows: &[(i64, String)], own_ip: &str) -> (usize, usize) {
    let mut external: BTreeMap<i64, HashSet<IpAddr>> = BTreeMap::new();
    let mut internal: BTreeMap<i64, HashSet<IpAddr>> = BTreeMap::new();
    for (hour, dst) in rows {
        let Ok(ip) = dst.parse::<IpAddr>() else { continue };
        if dst == own_ip {
            continue;
        }
        if is_public(ip) {
            external.entry(*hour).or_default().insert(ip);
        } else if is_internal_host(ip) {
            internal.entry(*hour).or_default().insert(ip);
        }
    }
    let most = |m: &BTreeMap<i64, HashSet<IpAddr>>| m.values().map(HashSet::len).max().unwrap_or(0);
    (most(&external), most(&internal))
}

/// The number of distinct ports in a port-scan threat's `details_msg` (`ports` is the list, or
/// `port_scan.ports_more` with the first ports and how many more).
pub fn scanned_ports(details_msg: &str) -> usize {
    let Ok(msg) = serde_json::from_str::<Value>(details_msg) else { return 0 };
    let ports = &msg["params"]["ports"];
    let count_list = |v: &Value| v.as_str().map_or(0, |s| s.split(',').filter(|p| p.trim().parse::<u16>().is_ok()).count());
    match ports {
        Value::String(_) => count_list(ports),
        Value::Object(_) => count_list(&ports["params"]["ports"]) + ports["params"]["more"].as_u64().unwrap_or(0) as usize,
        _ => 0,
    }
}

async fn table_exists(pool: &SqlitePool, name: &str) -> Result<bool, sqlx::Error> {
    let found: Option<i64> = sqlx::query_scalar("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?").bind(name).fetch_optional(pool).await?;
    Ok(found.is_some())
}

/// What Omnia saw of the device at `ip` in the hour before `now` (unix seconds).
pub async fn signals(ctx: &AppContext, ip: &str, now: i64) -> Result<Signals, sqlx::Error> {
    let pool = &ctx.pool;
    let mut s = Signals::default();
    if table_exists(pool, "flow_pairs_hour").await? {
        // the bucket of the current hour and of the one before it
        let since = now - now.rem_euclid(3600) - 3600;
        let rows: Vec<(i64, String)> = sqlx::query_as("SELECT hour_ts, dst FROM flow_pairs_hour WHERE src = ? AND hour_ts >= ? LIMIT ?")
            .bind(ip)
            .bind(since)
            .bind(MAX_PAIR_ROWS)
            .fetch_all(pool)
            .await?;
        (s.external_peers, s.internal_hosts) = peers_per_hour(&rows, ip);
    }
    ctx.threats.ensure_msg_column().await?;
    let scans: Vec<Option<String>> = sqlx::query_scalar(
        "SELECT details_msg FROM Network_Threats WHERE source_ip = ? AND threat_type IN (?, ?) \
         AND COALESCE(updated_at, created_at) >= datetime(?, 'unixepoch')",
    )
    .bind(ip)
    .bind(SCAN_THREATS[0])
    .bind(SCAN_THREATS[1])
    .bind(now - 3600)
    .fetch_all(pool)
    .await?;
    s.scanned_ports = scans.iter().flatten().map(|m| scanned_ports(m)).max().unwrap_or(0);
    Ok(s)
}

/// A `quarantine_device` proposal for the threat, at the `device_quarantine` level and never above
/// `confirm` (`off` writes nothing). `None` when nothing was written: level off, refusal (protected
/// node, gateway, this host, safe-list, already quarantined), an open entry, or one rejected in the
/// last 30 days. The handler checks everything again when a person confirms.
pub async fn propose_quarantine(ctx: &AppContext, threat_id: i64, d: &Device) -> Result<Option<i64>, sqlx::Error> {
    use crate::quarantine_proposal::{refusal, valid_ip, ACTIVITY, ACTION};
    let level = automation::level(ctx, ACTIVITY).await;
    let status = match level {
        AutomationLevel::Suggest => "proposed",
        AutomationLevel::Confirm => "awaiting_confirmation",
        AutomationLevel::Off | AutomationLevel::Auto => return Ok(None),
    };
    let Some(ip) = valid_ip(&d.ip).map(|ip| ip.to_string()) else { return Ok(None) };
    if refusal(ctx, &ip).await?.is_some()
        || automation_log::has_open(ctx, ACTIVITY, ACTION, &ip).await
        || automation_log::recently_rejected(ctx, ACTIVITY, ACTION, &ip, REJECT_COOLDOWN_DAYS).await
    {
        return Ok(None);
    }
    let entry = NewEntry {
        activity: ACTIVITY.into(),
        action: ACTION.into(),
        target: ip.clone(),
        level: level.as_str().into(),
        status: status.into(),
        reason: REASON.into(),
        actor: ACTOR.into(),
        details: json!({
            "threat_id": threat_id, "threat_type": THREAT_TYPE, "severity": "HIGH", "ip": ip,
            "mac": crate::anomaly_incident::valid_mac(&d.mac), "hostname": d.label(), "category": d.category, "source": SOURCE,
        }),
        undo: None,
    };
    automation_log::record(ctx, entry).await.map(Some)
}

/// Looks at every IoT device once; returns how many threats were recorded.
pub async fn check_all(ctx: &AppContext, now: i64) -> Result<usize, sqlx::Error> {
    let devices = policy::load_devices(&ctx.pool, true).await?;
    let mut raised = 0;
    for d in &devices {
        if d.ip.parse::<IpAddr>().is_err() {
            continue;
        }
        let s = signals(ctx, &d.ip, now).await?;
        let Some(detail) = assess(&s) else { continue };
        let device = d.label();
        let details = format!("Smart device {device} ({}) behaves like a botnet member: {}.", d.ip, detail_text(&s));
        let msg = Msg::new("iot.threat.botnet_behaviour").with("device", device.as_str()).with("detail", detail).with("ip", d.ip.as_str());
        let Some(threat) = policy::raise(ctx, d, THREAT_TYPE, "HIGH", details, msg).await? else { continue };
        raised += 1;
        if let Some(id) = threat.id.filter(|_| threat.status == "active") {
            propose_quarantine(ctx, id, d).await?;
        }
    }
    Ok(raised)
}

/// One pass of the background job: the policy rules, then the behaviour.
pub async fn tick(ctx: &AppContext) {
    match super::db::schema_present(&ctx.pool).await {
        Ok(true) => {}
        Ok(false) => return,
        Err(e) => {
            tracing::warn!("IoT checks skipped: {e}");
            return;
        }
    }
    if let Err(e) = policy::check_all(ctx).await {
        tracing::warn!("IoT policy check failed: {e}");
    }
    if let Err(e) = check_all(ctx, crate::util_time::now_secs() as i64).await {
        tracing::warn!("IoT behaviour check failed: {e}");
    }
}

/// Starts the background job (not in test runs). Costs one SQLite read per tick while Omnia IoT
/// has seen no device.
pub fn spawn(ctx: AppContext) {
    if crate::threats::is_test_env() {
        return;
    }
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(TICK).await;
            tick(&ctx).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thresholds_are_strictly_above_the_limits() {
        assert!(assess(&Signals { external_peers: 50, internal_hosts: 10, scanned_ports: 10 }).is_none());
        assert_eq!(assess(&Signals { external_peers: 51, ..Default::default() }).unwrap().code, "iot.behaviour.external_peers");
        assert_eq!(assess(&Signals { internal_hosts: 11, ..Default::default() }).unwrap().code, "iot.behaviour.internal_hosts");
        assert_eq!(assess(&Signals { scanned_ports: 11, ..Default::default() }).unwrap().code, "iot.behaviour.port_scan");
    }

    #[test]
    fn peers_are_counted_per_hour_and_by_kind() {
        let mut rows: Vec<(i64, String)> = (1..=40).map(|i| (3600, format!("203.0.113.{i}"))).collect();
        rows.extend((1..=40).map(|i| (7200, format!("198.51.100.{i}"))));
        rows.extend((2..=12).map(|i| (7200, format!("192.168.1.{i}"))));
        rows.extend([(7200, "192.168.1.255".to_string()), (7200, "239.255.255.250".to_string()), (7200, "192.168.1.50".to_string()), (7200, "junk".to_string())]);
        assert_eq!(peers_per_hour(&rows, "192.168.1.50"), (40, 11));
    }

    #[test]
    fn scanned_ports_reads_both_message_shapes() {
        assert_eq!(scanned_ports(r#"{"code":"port_scan.unknown_device","params":{"ports":"21, 22, 23"}}"#), 3);
        let more = r#"{"code":"port_scan.unknown_device","params":{"ports":{"code":"port_scan.ports_more","params":{"ports":"1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12","more":7}}}}"#;
        assert_eq!(scanned_ports(more), 19);
        assert_eq!(scanned_ports("not json"), 0);
    }
}
