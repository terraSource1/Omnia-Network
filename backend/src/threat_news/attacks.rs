// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! "Attacchi in corso": what Omnia's own detectors saw in the last 24 hours and 7 days, read from
//! `Network_Threats` (port scans and canary traps, brute force, threat-feed hits in flows and
//! CTI matches, malware findings). Nothing is downloaded here and nothing is changed: the panel
//! only counts what was already recorded.
//!
//! Bounded: one indexed query over the 7-day window with a row cap (`MAX_ROWS`); the answer says
//! when the cap cut the window (`truncated`). Every text taken from a row (feed names, threat
//! labels) is cut to a fixed length; the browser escapes it like any other server text.

use crate::scope::Scope;
use regex::Regex;
use serde::Serialize;
use serde_json::Value;
use sqlx::SqlitePool;
use std::collections::{BTreeSet, HashMap};
use std::sync::LazyLock;

/// Rows read for the 7-day window at most (newest first).
pub const MAX_ROWS: i64 = 5_000;
/// Entries per list in the answer.
const TOP: usize = 10;
/// Ports taken from one row at most.
const PORTS_PER_ROW: usize = 64;
const MAX_LABEL_CHARS: usize = 80;
const DAY_SECS: i64 = 86_400;

/// Detections of malicious files (agents, server scan, remote scan, Windows Defender over WinRM).
pub const MALWARE_TYPES: [&str; 4] = ["ENDPOINT_MALWARE", "MALWARE_FILE_DETECTED", "REMOTE_MALWARE_ARTIFACT", "DEFENDER_DETECTION"];
const SMB_LATERAL: &str = "LATERAL_MOVEMENT_SMB";

/// One stored detection, as read from `Network_Threats`.
#[derive(Debug, Clone, Default)]
pub struct Detection {
    pub threat_type: String,
    pub source_ip: String,
    pub details: String,
    pub details_msg: Option<String>,
    /// `updated_at` (UTC, `YYYY-MM-DD HH:MM:SS`): the last time the detector saw it.
    pub seen: String,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Count {
    pub key: String,
    pub count: usize,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct PortCount {
    pub port: u16,
    /// Detections (one per source) that touched the port.
    pub sources: usize,
}

/// A known malicious address (threat feed or CTI list) seen talking with the network.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct MalwareServer {
    pub ip: String,
    pub feed: String,
    pub threat: String,
    /// Distinct local devices (or the address itself, for a CTI match of an attacker) involved.
    pub devices: usize,
    pub last_seen: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Default)]
pub struct Window {
    pub detections: usize,
    pub by_type: Vec<Count>,
    pub top_ports: Vec<PortCount>,
    pub malware_servers: Vec<MalwareServer>,
    pub malware_hits: usize,
}

static PORT_LIST: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"Ports: \[([0-9, ]+)").expect("port list pattern"));
static ONE_PORT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?:auf Port|porta|port) (\d{1,5})\b").expect("port pattern"));
static FEED_HIT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"threat-feed address (\S+) \(([^:()]+): ([^()]+)\)").expect("feed pattern"));

fn label(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).take(MAX_LABEL_CHARS).collect()
}

fn ports_in(text: &str, out: &mut BTreeSet<u16>) {
    for part in text.split(',') {
        if let Ok(port) = part.trim().parse::<u16>() {
            if port > 0 && out.len() < PORTS_PER_ROW {
                out.insert(port);
            }
        }
    }
}

/// The messages nested in a stored `details_msg` (a CTI match wraps the detector's own message).
fn messages<'a>(value: &'a Value, out: &mut Vec<&'a Value>) {
    if out.len() > 8 {
        return;
    }
    if let Some(obj) = value.as_object() {
        if obj.get("code").is_some_and(Value::is_string) {
            out.push(value);
        }
        if let Some(params) = obj.get("params").and_then(Value::as_object) {
            for v in params.values() {
                messages(v, out);
            }
        }
    }
}

fn code_of(msg: &Value) -> &str {
    msg.get("code").and_then(Value::as_str).unwrap_or("")
}

fn param<'a>(msg: &'a Value, name: &str) -> Option<&'a Value> {
    msg.get("params").and_then(|p| p.get(name))
}

fn param_text(msg: &Value, name: &str) -> String {
    match param(msg, name) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

/// The ports a detection names: from its message (port scan detector) or, for old rows, its text.
pub fn ports_of(d: &Detection, parsed: &[&Value]) -> BTreeSet<u16> {
    let mut out = BTreeSet::new();
    if d.threat_type == SMB_LATERAL {
        out.insert(445);
    }
    // port scans, and the exploitation attempts of Omnia Shield (`shield_watch`)
    for msg in parsed.iter().filter(|m| code_of(m).starts_with("port_scan.") || code_of(m).starts_with("shield.attempt")) {
        if let Some(port) = param(msg, "port").and_then(Value::as_u64).and_then(|p| u16::try_from(p).ok()) {
            out.insert(port);
        }
        if let Some(Value::String(list)) = param(msg, "ports") {
            ports_in(list, &mut out);
        }
    }
    if out.is_empty() && d.details_msg.is_none() {
        if let Some(c) = PORT_LIST.captures(&d.details) {
            ports_in(&c[1], &mut out);
        } else if let Some(c) = ONE_PORT.captures(&d.details) {
            ports_in(&c[1], &mut out);
        }
    }
    out
}

/// (server address, feed, threat, local device) when the detection names a known malicious address.
pub fn server_of(d: &Detection, parsed: &[&Value]) -> Option<(String, String, String, String)> {
    if let Some(msg) = parsed.iter().find(|m| code_of(m) == "flows.threat_feed_hit") {
        let remote = param_text(msg, "remote");
        if !remote.is_empty() {
            return Some((remote, param_text(msg, "feed"), param_text(msg, "threat"), d.source_ip.clone()));
        }
    }
    if let Some(msg) = parsed.iter().find(|m| code_of(m) == "threat.cti_match") {
        if !d.source_ip.is_empty() {
            return Some((d.source_ip.clone(), param_text(msg, "feed"), param_text(msg, "threat"), d.source_ip.clone()));
        }
    }
    if d.details_msg.is_none() {
        if let Some(c) = FEED_HIT.captures(&d.details) {
            return Some((c[1].to_string(), c[2].to_string(), c[3].to_string(), d.source_ip.clone()));
        }
    }
    None
}

fn top_counts(map: HashMap<String, usize>) -> Vec<Count> {
    let mut v: Vec<Count> = map.into_iter().map(|(key, count)| Count { key, count }).collect();
    v.sort_by(|a, b| b.count.cmp(&a.count).then(a.key.cmp(&b.key)));
    v
}

/// Aggregates the detections (any order) seen at or after `since`.
pub fn aggregate(rows: &[Detection], since: &str) -> Window {
    let mut by_type: HashMap<String, usize> = HashMap::new();
    let mut ports: HashMap<u16, usize> = HashMap::new();
    let mut servers: HashMap<String, (String, String, BTreeSet<String>, String)> = HashMap::new();
    let mut window = Window::default();
    for d in rows.iter().filter(|d| d.seen.as_str() >= since) {
        window.detections += 1;
        *by_type.entry(label(&d.threat_type)).or_default() += 1;
        if MALWARE_TYPES.contains(&d.threat_type.as_str()) {
            window.malware_hits += 1;
        }
        let stored = d.details_msg.as_deref().and_then(|t| serde_json::from_str::<Value>(t).ok()).unwrap_or(Value::Null);
        let mut parsed = Vec::new();
        messages(&stored, &mut parsed);
        for port in ports_of(d, &parsed) {
            *ports.entry(port).or_default() += 1;
        }
        if let Some((ip, feed, threat, local)) = server_of(d, &parsed) {
            let entry = servers.entry(label(&ip)).or_insert_with(|| (label(&feed), label(&threat), BTreeSet::new(), String::new()));
            entry.2.insert(local);
            if d.seen > entry.3 {
                entry.3 = d.seen.clone();
            }
        }
    }
    window.by_type = top_counts(by_type);
    let mut top_ports: Vec<PortCount> = ports.into_iter().map(|(port, sources)| PortCount { port, sources }).collect();
    top_ports.sort_by(|a, b| b.sources.cmp(&a.sources).then(a.port.cmp(&b.port)));
    top_ports.truncate(TOP);
    window.top_ports = top_ports;
    let mut list: Vec<MalwareServer> = servers
        .into_iter()
        .map(|(ip, (feed, threat, devices, last_seen))| MalwareServer { ip, feed, threat, devices: devices.len(), last_seen })
        .collect();
    list.sort_by(|a, b| b.last_seen.cmp(&a.last_seen).then(a.ip.cmp(&b.ip)));
    list.truncate(TOP);
    window.malware_servers = list;
    window
}

/// `YYYY-MM-DD HH:MM:SS` (UTC) of `secs_ago` seconds before now, as SQLite's CURRENT_TIMESTAMP.
fn utc_ago(secs_ago: i64) -> String {
    (chrono::Utc::now() - chrono::Duration::seconds(secs_ago)).format("%Y-%m-%d %H:%M:%S").to_string()
}

/// The index the window query uses (created on first use; the table itself is the core schema's).
async fn ensure_index(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query("CREATE INDEX IF NOT EXISTS idx_threats_updated ON Network_Threats(updated_at)").execute(pool).await?;
    Ok(())
}

/// The detections of the last 7 days the scope reaches (newest first, at most `MAX_ROWS`), and
/// whether the cap cut the window.
pub async fn recent(pool: &SqlitePool, scope: &Scope, since: &str) -> Result<(Vec<Detection>, bool), sqlx::Error> {
    ensure_index(pool).await?;
    // a restricted scope counts the detections that name one of its devices, as /api/security/threats
    let in_scope = scope.by_mac_or_ip("source_mac", "source_ip");
    let sql = format!(
        "SELECT COALESCE(threat_type, ''), COALESCE(source_ip, ''), COALESCE(details, ''), details_msg, COALESCE(updated_at, '') \
         FROM Network_Threats WHERE updated_at >= ?{} ORDER BY updated_at DESC LIMIT ?",
        in_scope.sql
    );
    let mut query = sqlx::query_as::<_, (String, String, String, Option<String>, String)>(&sql).bind(since);
    for value in &in_scope.binds {
        query = query.bind(value);
    }
    let rows = query.bind(MAX_ROWS + 1).fetch_all(pool).await?;
    let truncated = rows.len() as i64 > MAX_ROWS;
    let rows = rows
        .into_iter()
        .take(MAX_ROWS as usize)
        .map(|(threat_type, source_ip, details, details_msg, seen)| Detection { threat_type, source_ip, details, details_msg, seen })
        .collect();
    Ok((rows, truncated))
}

/// The panel: the last 24 hours and the last 7 days. The caller makes sure the `details_msg`
/// column exists (`ThreatEngine::ensure_msg_column`).
pub async fn summary(pool: &SqlitePool, scope: &Scope) -> Result<Value, sqlx::Error> {
    let week = utc_ago(7 * DAY_SECS);
    let day = utc_ago(DAY_SECS);
    let (rows, truncated) = recent(pool, scope, &week).await?;
    Ok(serde_json::json!({
        "last_24h": aggregate(&rows, &day),
        "last_7d": aggregate(&rows, &week),
        "truncated": truncated,
        "max_rows": MAX_ROWS,
        "generated_at": utc_ago(0),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server_msg::Msg;

    fn det(kind: &str, ip: &str, msg: Option<Msg>, details: &str, seen: &str) -> Detection {
        Detection { threat_type: kind.into(), source_ip: ip.into(), details: details.into(), details_msg: msg.map(|m| m.to_json()), seen: seen.into() }
    }

    #[test]
    fn ports_come_from_scan_messages_old_texts_and_smb() {
        let scan = Msg::new("port_scan.unknown_device").with("ports", "22, 3389").with("reason", Msg::new("port_scan.reason_flood").with("port", 3389));
        let more = Msg::new("port_scan.unknown_device").with("ports", Msg::new("port_scan.ports_more").with("ports", "1433, 5900").with("more", 3));
        // a CTI match wraps the detector's message
        let wrapped = Msg::new("threat.cti_match").with("details", more).with("feed", "Feodo").with("threat", "C2");
        let rows = vec![
            det("AGGRESSIVE_PORT_SCAN", "203.0.113.5", Some(scan), "", "2026-11-06 10:00:00"),
            det("AGGRESSIVE_PORT_SCAN", "203.0.113.6", Some(wrapped), "", "2026-11-06 10:00:00"),
            det("AGGRESSIVE_PORT_SCAN", "203.0.113.7", None, "x Gescannte Ports: [22, 80]. y", "2026-11-06 10:00:00"),
            det("LATERAL_MOVEMENT_SMB", "10.0.0.4", None, "", "2026-11-06 10:00:00"),
        ];
        let w = aggregate(&rows, "2026-11-05 00:00:00");
        assert_eq!(w.detections, 4);
        assert_eq!(w.top_ports[0], PortCount { port: 22, sources: 2 });
        let ports: Vec<u16> = w.top_ports.iter().map(|p| p.port).collect();
        for p in [80, 445, 1433, 3389, 5900] {
            assert!(ports.contains(&p), "{p} in {ports:?}");
        }
        assert_eq!(w.malware_servers.len(), 1, "the CTI-matched scanner is a known malicious address");
        assert_eq!(w.malware_servers[0].ip, "203.0.113.6");
    }

    #[test]
    fn feed_hits_are_grouped_by_server_and_windows_cut_by_time() {
        let hit = || Msg::new("flows.threat_feed_hit").with("remote", "198.51.100.9").with("feed", "Feodo Tracker").with("threat", "botnet C2").with("bytes", 10).with("flows", 1);
        let rows = vec![
            det("FLOW_THREAT_FEED", "10.0.0.2", Some(hit()), "", "2026-11-06 09:00:00"),
            det("FLOW_THREAT_FEED", "10.0.0.3", Some(hit()), "", "2026-11-01 09:00:00"),
            det("FLOW_THREAT_FEED", "10.0.0.8", None, "Traffic with threat-feed address 192.0.2.1 (Spamhaus DROP: hijacked), 5 bytes in 1 flows", "2026-11-06 08:00:00"),
            det("ENDPOINT_MALWARE", "10.0.0.2", None, "", "2026-11-06 07:00:00"),
        ];
        let day = aggregate(&rows, "2026-11-05 12:00:00");
        let week = aggregate(&rows, "2026-10-30 12:00:00");
        assert_eq!(day.detections, 3);
        assert_eq!(week.detections, 4);
        assert_eq!(day.malware_hits, 1);
        let server = week.malware_servers.iter().find(|s| s.ip == "198.51.100.9").unwrap();
        assert_eq!((server.devices, server.feed.as_str(), server.last_seen.as_str()), (2, "Feodo Tracker", "2026-11-06 09:00:00"));
        assert_eq!(day.malware_servers.iter().find(|s| s.ip == "198.51.100.9").unwrap().devices, 1);
        assert!(week.malware_servers.iter().any(|s| s.ip == "192.0.2.1" && s.threat == "hijacked"), "old rows without a message are read from the text");
        assert_eq!(week.by_type[0], Count { key: "FLOW_THREAT_FEED".into(), count: 3 });
    }

    #[test]
    fn long_labels_are_cut() {
        let long = "A".repeat(500);
        let msg = Msg::new("flows.threat_feed_hit").with("remote", "198.51.100.9").with("feed", long.as_str()).with("threat", "x\u{7}y");
        let w = aggregate(&[det("FLOW_THREAT_FEED", "10.0.0.2", Some(msg), "", "2026-11-06 09:00:00")], "");
        assert_eq!(w.malware_servers[0].feed.chars().count(), MAX_LABEL_CHARS);
        assert_eq!(w.malware_servers[0].threat, "xy");
    }
}
