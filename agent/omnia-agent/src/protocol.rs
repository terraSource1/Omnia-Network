// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! What the agent sends. Every message is JSON with the agent token in `X-Omnia-Agent-Token`;
//! no file content is ever part of a message (paths, hashes, sizes, rule ids, event fields).
//!
//! The shapes of `/logs`, `/fim` and `/software` follow the session-8 contract
//! (session8-spec.md) and are owned by the server routes of parts A and B: keep them in step.

use serde::{Deserialize, Serialize};

pub const TOKEN_HEADER: &str = "X-Omnia-Agent-Token";
pub const ROUTE_ENROL: &str = "/api/endpoint/enrol";
pub const ROUTE_HEARTBEAT: &str = "/api/endpoint/heartbeat";
pub const ROUTE_RULES: &str = "/api/endpoint/rules";
pub const ROUTE_SCAN_RESULTS: &str = "/api/endpoint/scan-results";
pub const ROUTE_LOGS: &str = "/api/endpoint/logs";
pub const ROUTE_FIM: &str = "/api/endpoint/fim";
/// The list of paths the server wants watched (`{"paths", "metadata_only", "max_entries"}`).
pub const ROUTE_FIM_PATHS: &str = "/api/endpoint/fim-paths";
pub const ROUTE_SOFTWARE: &str = "/api/endpoint/software";
/// Active response state (contract 034): what the firewall holds, after each change and hourly.
pub const ROUTE_RESPONSE_STATE: &str = "/api/endpoint/response-state";
/// Items per message at most (the server caps them too).
pub const BATCH_MAX: usize = 200;

/// One scan hit: where, which rule, the file's hash. Never the file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanHit {
    pub path: String,
    /// `yara:<namespace>.<rule>` or `sha256` for a hash-list match.
    pub rule_id: String,
    pub sha256: String,
    pub size: u64,
    pub detected_at: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanResults {
    pub bundle_version: String,
    pub scanned_files: u64,
    pub skipped_files: u64,
    pub hits: Vec<ScanHit>,
}

/// One Windows event the server's rules know.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LogEvent {
    pub source: String,
    pub event_id: u32,
    pub time: f64,
    pub message: String,
    #[serde(default)]
    pub fields: serde_json::Map<String, serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FimEntry {
    pub path: String,
    pub sha256: Option<String>,
    pub size: u64,
    pub mtime: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Software {
    pub name: String,
    pub version: String,
    pub publisher: String,
    /// Windows: `app` (machine-wide, HKLM), `user` (one user's hive, HKEY_USERS) or `store` (a
    /// Store / MSIX package).
    #[serde(default)]
    pub kind: String,
}

/// The agent's own health, sent with every heartbeat so problems are visible from the server.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Health {
    pub bundle_version: String,
    /// `valid`, `missing`, `signature_invalid`, `outdated`.
    pub bundle_status: String,
    pub ram_mb: Option<f64>,
    pub cpu_percent: Option<f64>,
    pub queue_len: u64,
    pub queue_dropped: u64,
    /// A fixed code (`runner::LastError`).
    pub last_error: String,
    pub uptime_secs: u64,
}

/// Session 13b: inventory (every 24 h and at start), status (every 5 min), posture (every 1 h).
pub const ROUTE_INVENTORY: &str = "/api/endpoint/inventory";
pub const ROUTE_STATUS: &str = "/api/endpoint/status";
pub const ROUTE_POSTURE: &str = "/api/endpoint/posture";

/// Contract caps (the server enforces them too and drops anything beyond).
pub const MAX_TEXT: usize = 200;
pub const MAX_DISKS: usize = 64;
pub const MAX_SERVICES: usize = 50;
pub const MAX_MACS: usize = 32;
pub const MAX_CHECKS: usize = 20;

/// The only posture ids the server accepts.
pub const POSTURE_IDS: [&str; 10] = [
    "av_present",
    "av_enabled",
    "av_realtime",
    "av_signature_age_days",
    "firewall_enabled",
    "disk_encryption",
    "updates_pending",
    "auto_updates",
    "failed_logins_24h",
    "screen_lock",
];

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct OsInfo {
    /// `windows`, `macos` or `linux`.
    pub family: String,
    pub name: String,
    pub version: String,
    /// `x86_64`, `aarch64` or `armv7`.
    pub arch: String,
    pub kernel: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiskInfo {
    pub mount: String,
    pub fs: String,
    pub total_gb: f64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Hardware {
    pub manufacturer: String,
    pub model: String,
    pub serial: String,
    pub cpu_model: String,
    pub cpu_cores: u32,
    pub ram_mb: u64,
    pub disks: Vec<DiskInfo>,
    pub macs: Vec<String>,
    /// Session 15: firmware and board, empty when unknown (macOS) or sent by an older agent.
    #[serde(default)]
    pub bios_vendor: String,
    #[serde(default)]
    pub bios_version: String,
    #[serde(default)]
    pub bios_date: String,
    #[serde(default)]
    pub board_vendor: String,
    #[serde(default)]
    pub board_model: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AgentInfo {
    pub version: String,
    pub target: String,
}

/// `POST /api/endpoint/inventory`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Inventory {
    pub os: OsInfo,
    pub hardware: Hardware,
    pub agent: AgentInfo,
    pub collected_at: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiskUsage {
    pub mount: String,
    pub used_gb: f64,
    pub total_gb: f64,
    /// Session 20b-srv: the file system and the used share measured in bytes (0-100, one decimal).
    #[serde(default)]
    pub fs: String,
    #[serde(default)]
    pub used_percent: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceState {
    pub name: String,
    /// `running`, `stopped`, `failed` or `unknown`.
    pub state: String,
}

/// `POST /api/endpoint/status`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Status {
    pub cpu_percent: f64,
    pub ram_used_mb: u64,
    pub ram_total_mb: u64,
    pub disks: Vec<DiskUsage>,
    pub uptime_secs: u64,
    pub services: Vec<ServiceState>,
    pub collected_at: f64,
    /// Session 20b-srv: load average (Unix), disk and network throughput. `None` when not
    /// measured: the rates need two readings, so the first status after start has none.
    #[serde(default)]
    pub load: Option<LoadAvg>,
    #[serde(default)]
    pub disk_io: Option<IoRate>,
    #[serde(default)]
    pub net: Option<NetUsage>,
}

/// Session 20b-srv: network interfaces in a status message at most.
pub const MAX_INTERFACES: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct LoadAvg {
    pub one: f64,
    pub five: f64,
    pub fifteen: f64,
}

/// Bytes per second read from and written to the mounted disks since the previous status.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct IoRate {
    pub read_bps: f64,
    pub write_bps: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InterfaceRate {
    pub name: String,
    pub rx_bps: f64,
    pub tx_bps: f64,
}

/// Bytes per second received and sent since the previous status: total and per interface
/// (loopback and container bridges left out).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NetUsage {
    pub rx_bps: f64,
    pub tx_bps: f64,
    pub interfaces: Vec<InterfaceRate>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PostureCheck {
    /// One of `POSTURE_IDS`.
    pub id: String,
    /// `ok`, `warning`, `critical` or `unknown`.
    pub state: String,
    /// A string, number, bool or null.
    pub value: serde_json::Value,
}

/// `POST /api/endpoint/posture`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Posture {
    pub checks: Vec<PostureCheck>,
    pub collected_at: f64,
}

/// Session 19f: listening ports, established connections and (Linux) the packages with a security
/// update waiting, every hour and at start. The item shapes are the server's
/// `host_inventory::parse` types; the server replaces the agent's snapshot with each message.
pub const ROUTE_NETWORK: &str = "/api/endpoint/network";
/// Caps per message (the server's per-host caps; it halves them in lite mode).
pub const MAX_PORTS: usize = 500;
pub const MAX_CONNECTIONS: usize = 2000;
pub const MAX_SECURITY_UPDATES: usize = 1000;

/// One listening socket. `proto`: `tcp`, `tcp6`, `udp`, `udp6`. `process`/`pid` are `None` when
/// the agent could not see the owner (never invented).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListeningPort {
    pub proto: String,
    pub addr: String,
    pub port: u16,
    pub process: Option<String>,
    pub pid: Option<u32>,
}

/// One established TCP connection, same rules as `ListeningPort`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Connection {
    pub proto: String,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    pub state: String,
    pub process: Option<String>,
    pub pid: Option<u32>,
}

/// A package the machine's own package manager says has a security update waiting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityUpdate {
    pub package: String,
    pub installed: String,
    pub available: String,
    /// The security pocket (`Ubuntu:24.04/noble-security`) or the advisory id (`RHSA-2024:1234`).
    pub origin: String,
}

/// `/etc/os-release` (Linux only).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsRelease {
    pub id: String,
    pub version_id: String,
    pub name: String,
}

/// `POST /api/endpoint/network`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Network {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os: Option<OsRelease>,
    pub ports: Vec<ListeningPort>,
    pub ports_truncated: bool,
    pub connections: Vec<Connection>,
    pub connections_truncated: bool,
    /// `None` until the daily update query has run (the server then keeps its stored list).
    pub security_updates: Option<Vec<SecurityUpdate>>,
    pub security_updates_truncated: bool,
    pub collected_at: f64,
    /// Session 20a-net: the facts of the public-server checks (Linux only, left out elsewhere).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_checks: Option<ServerChecks>,
}

/// Session 20a-net: what the agent reads for the read-only checks of a public server. The shape is
/// the server's `host_inventory::server_checks::ServerFacts` (the SSH inventory fills the same
/// struct from its fixed commands): same field names, same fixed words, `None`/`null` when a value
/// could not be read, never a guess. Only facts: the server decides what is to fix, its severity
/// and the command that fixes it (a fix command never comes from an agent). The listening ports
/// are the message's `ports`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerChecks {
    /// Package manager family for the fix commands: `deb`, `rpm`, `apk` or empty.
    pub family: String,
    /// Firewall front-end installed: `ufw`, `firewalld` or empty.
    pub firewall: String,
    pub sshd: SshdFacts,
    /// `fail2ban.service` / `crowdsec.service` active; `None` without systemd.
    pub fail2ban_active: Option<bool>,
    pub crowdsec_active: Option<bool>,
    /// unattended-upgrades / dnf-automatic installing updates by itself; `None` unknown.
    pub auto_updates: Option<bool>,
}

/// The sshd settings of `ServerChecks`. `source` empty: not read, every value `None`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshdFacts {
    /// `sshd_t` (`sshd -T`), `files` (the configuration files, OpenSSH defaults filled in) or empty.
    pub source: String,
    pub password_authentication: Option<bool>,
    /// `yes`, `no`, `prohibit-password` (also for `without-password`) or `forced-commands-only`.
    pub permit_root_login: Option<String>,
    pub pubkey_authentication: Option<bool>,
    /// The `Port` values (default 22).
    pub ports: Vec<u16>,
}

/// Cuts a string to the contract's `MAX_TEXT` characters (on a char boundary).
pub fn cap_text(s: &str) -> String {
    s.trim().chars().take(MAX_TEXT).collect()
}

/// Splits a list into messages of at most `BATCH_MAX` items.
/// What `GET /api/endpoint/fim-paths` answers (unknown fields ignored). Entries starting with `@`
/// (e.g. `@services`) are server keywords this agent does not handle yet.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
pub struct FimPaths {
    #[serde(default)]
    pub paths: Vec<String>,
    /// Files tracked by size and mtime only (never hashed: SAM, SECURITY...).
    #[serde(default)]
    pub metadata_only: Vec<String>,
    #[serde(default)]
    pub max_entries: Option<usize>,
    /// Counts the server's baseline resets ("Nuovo riferimento"): the agent sends its full list
    /// again when it changes. An older server does not send it (0).
    #[serde(default)]
    pub baseline_generation: u64,
}

/// FIM entries per message at most (the server caps the body at 512 KB).
pub const FIM_MESSAGE_MAX: usize = 2000;

/// The FIM report as messages: `{"entries": [...], "complete": true}` when the whole snapshot fits
/// in one message (the server may then infer removed files); otherwise several messages with
/// `"complete": false` (changes and additions only, never a false removal).
pub fn fim_messages(entries: &[FimEntry], server_max: Option<usize>) -> Vec<serde_json::Value> {
    let per_message = server_max.unwrap_or(FIM_MESSAGE_MAX).clamp(1, FIM_MESSAGE_MAX);
    if entries.len() <= per_message {
        return vec![serde_json::json!({ "entries": entries, "complete": true })];
    }
    entries.chunks(per_message).map(|chunk| serde_json::json!({ "entries": chunk, "complete": false })).collect()
}

pub fn batches<T: Clone>(items: &[T]) -> Vec<Vec<T>> {
    items.chunks(BATCH_MAX).map(<[T]>::to_vec).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fim_report_is_complete_only_when_it_fits_in_one_message() {
        let entry = |i: usize| FimEntry { path: format!("C:\\f{i}"), sha256: None, size: 1, mtime: 2.0 };
        let small: Vec<FimEntry> = (0..3).map(entry).collect();
        let one = fim_messages(&small, Some(5000));
        assert_eq!(one.len(), 1);
        assert_eq!(one[0]["complete"], true);
        assert_eq!(one[0]["entries"][0], serde_json::json!({ "path": "C:\\f0", "sha256": null, "size": 1, "mtime": 2.0 }));
        let big: Vec<FimEntry> = (0..5).map(entry).collect();
        let many = fim_messages(&big, Some(2));
        assert_eq!(many.len(), 3);
        assert!(many.iter().all(|m| m["complete"] == false));
        let parsed: FimPaths = serde_json::from_str(r#"{"paths":["C:/Windows/System32/drivers/etc/hosts","@services"],"custom":false,"metadata_only":[],"report_minutes":60,"max_entries":5000}"#).unwrap();
        assert_eq!(parsed.paths.len(), 2);
        assert_eq!(parsed.max_entries, Some(5000));
        assert_eq!(parsed.baseline_generation, 0, "an older server does not send it");
        let reset: FimPaths = serde_json::from_str(r#"{"paths":["/etc/hosts"],"baseline_generation":3}"#).unwrap();
        assert_eq!((reset.paths.len(), reset.baseline_generation), (1, 3));
    }

    #[test]
    fn batches_are_capped() {
        let items: Vec<u32> = (0..450).collect();
        let b = batches(&items);
        assert_eq!(b.iter().map(Vec::len).collect::<Vec<_>>(), vec![200, 200, 50]);
        assert!(batches::<u32>(&[]).is_empty());
    }
}
