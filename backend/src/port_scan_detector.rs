// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Port-scan detection that Python started from `lifespan` in src/main.py
//! (`ThreatDetector.start_canary_listeners`, `start_ufw_log_monitor` and
//! `record_connection_attempt` in src/core/threat_detector.py):
//! - decoy TCP ports (1080, 1433, 3389, 8443, ...) that accept and close every connection,
//!   so a scanner touching one is noticed at once;
//! - a tail of `/var/log/ufw.log` that reads the `[UFW BLOCK]` lines the kernel firewall
//!   writes for probes it dropped (on Windows the `DROP` lines of the Windows Firewall log
//!   `%SystemRoot%\System32\LogFiles\Firewall\pfirewall.log`; macOS has no text log to follow:
//!   pflog is a binary capture, so there only the decoy ports watch);
//! - the same decision as Python on what counts as a scan (thresholds, safe-list,
//!   registered devices, SMB lateral movement) and the same threat texts.

use crate::context::AppContext;
use crate::server_msg::Msg;
use crate::threats::NewThreat;
use regex::Regex;
use sqlx::Row;
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncSeekExt, BufReader};

/// `default_canary_ports`; 6379 is added when Redis is disabled.
pub const CANARY_PORTS: [u16; 14] = [1080, 1433, 1521, 2049, 2121, 3389, 5432, 5900, 8081, 8443, 8888, 9000, 9200, 11211];
const REDIS_PORT: u16 = 6379;
/// Tests only: comma-separated decoy ports instead of the defaults.
pub const CANARY_PORTS_ENV: &str = "OMNIA_CANARY_PORTS";
pub const UFW_LOG: &str = "/var/log/ufw.log";
/// Tests only: the firewall log to follow instead of /var/log/ufw.log.
pub const UFW_LOG_ENV: &str = "OMNIA_UFW_LOG";
const CANARY_BACKLOG: u32 = 16;
/// Idle poll of the firewall log (was 200 ms: release 0.3.0 keeps the CPU quiet).
const UFW_POLL: Duration = Duration::from_secs(2);
/// Idle polls between checks that the log was not rotated (6 s).
const UFW_ROTATION_CHECK_POLLS: u32 = 3;

/// `ThreatDetector.SENSITIVE_PROBE_PORTS`
const SENSITIVE_PROBE_PORTS: [u16; 29] = [
    21, 22, 23, 25, 80, 110, 135, 139, 443, 445, 1080, 1433, 1521, 2049, 2121, 3306, 3389, 5432, 5900, 5985, 5986, 6379, 8080,
    8081, 8443, 8888, 9000, 9200, 11211,
];
/// Ports of Omnia's web front (HTTPS proxy and its redirect): a blocked hit on one of them alone is
/// a client trying to open Omnia.
const OMNIA_WEB_PORTS: [u16; 2] = [80, 443];
/// LAN discovery chatter (UPnP, mDNS, NetBIOS, DHCP, ...), never a scan.
const NOISE_PORTS: [u16; 21] =
    [1900, 5353, 5355, 3702, 137, 138, 139, 67, 68, 123, 17500, 50001, 57621, 59893, 8008, 8009, 631, 5357, 5358, 2869, 10243];
const SCAN_THRESHOLD: usize = 5;
const SCAN_WINDOW_SECS: f64 = 60.0;
const SMB_PORT: u16 = 445;
const SMB_WINDOW_SECS: f64 = 45.0;
const SMB_THRESHOLD: usize = 6;
const FLOOD_THRESHOLD: usize = 20;
const SHOWN_PORTS: usize = 12;

use crate::util_time::now_secs;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Source {
    Canary,
    UfwBlock,
}

/// Probes seen per address in the last minute, and SMB attempts in the last 45 s.
#[derive(Default)]
pub struct PortScanDetector {
    connections: Mutex<HashMap<String, Vec<(f64, u16)>>>,
    smb: Mutex<HashMap<String, Vec<f64>>>,
}

/// The inventory row of the probing device, if it is registered.
#[derive(Debug, Clone, Default)]
pub struct Asset {
    pub name: Option<String>,
    pub department: Option<String>,
    pub kind: Option<String>,
    pub mac: Option<String>,
    pub status: Option<String>,
}

/// Python's f-string of a possibly NULL column.
fn py(value: &Option<String>) -> String {
    value.clone().unwrap_or_else(|| "None".to_string())
}

/// Why this probe is a scan, or `None` (the branch chain of `record_connection_attempt`).
pub fn scan_reason(source: Source, port: u16, registered: bool, attempts: usize, unique_ports: usize) -> Option<String> {
    scan_reason_with_msg(source, port, registered, attempts, unique_ports).map(|(text, _)| text)
}

/// `scan_reason` with the same reason as a translatable message.
pub fn scan_reason_with_msg(source: Source, port: u16, registered: bool, attempts: usize, unique_ports: usize) -> Option<(String, Msg)> {
    // A LAN PC knocking on Omnia's own web front while the firewall still blocks it is a client,
    // not a probe (2026-11-09: the Windows test PC became a "port scan" on 443). Scans that hit
    // several ports or flood one stay caught by the rules below.
    let sensitive = SENSITIVE_PROBE_PORTS.contains(&port) && !OMNIA_WEB_PORTS.contains(&port);
    match source {
        Source::Canary if registered => (unique_ports >= 2 || attempts >= 3).then(|| {
            (
                format!("Köder-Port {port} angesprochen von registriertem Gerät (IDS Decoy Honeypot)"),
                Msg::new("port_scan.reason_decoy_registered").with("port", port),
            )
        }),
        Source::Canary => Some((format!("Köder-Port {port} angesprochen (IDS Decoy Honeypot)"), Msg::new("port_scan.reason_decoy").with("port", port))),
        Source::UfwBlock if sensitive && !registered && attempts >= 3 => Some((
            format!("Blockierte Sondierung auf sensiblem Port {port} [UFW Firewall-Filter]"),
            Msg::new("port_scan.reason_sensitive").with("port", port),
        )),
        Source::UfwBlock if unique_ports >= SCAN_THRESHOLD => Some((
            format!("Multi-Port-Scan ({unique_ports} verschiedene Ports blockiert) [UFW Firewall-Filter]"),
            Msg::new("port_scan.reason_multi").with("ports", unique_ports),
        )),
        Source::UfwBlock if attempts >= FLOOD_THRESHOLD => Some((
            format!("Wiederholte Sondierung auf Port {port} ({attempts} Pakete) [UFW Firewall-Filter]"),
            Msg::new("port_scan.reason_flood").with("port", port).with("attempts", attempts),
        )),
        Source::UfwBlock => None,
    }
}

/// The details of `scan_threat` as a translatable message.
#[allow(clippy::too_many_arguments)]
pub fn scan_threat_msg(src_ip: &str, asset: Option<&Asset>, actual_mac: &str, vendor: &str, ports: &BTreeSet<u16>, attempts: usize, when: &str, reason: Msg) -> Msg {
    let first: String = ports.iter().take(SHOWN_PORTS).map(u16::to_string).collect::<Vec<_>>().join(", ");
    let shown = if ports.len() > SHOWN_PORTS {
        Msg::new("port_scan.ports_more").with("ports", first).with("more", ports.len() - SHOWN_PORTS).to_value()
    } else {
        first.into()
    };
    let common = |msg: Msg| msg.with("ip", src_ip).with("ports", shown.clone()).with("attempts", attempts).with("when", when).with("reason", reason.clone());
    match asset {
        Some(asset) => common(Msg::new("port_scan.registered_device"))
            .with("name", py(&asset.name))
            .with("dept", py(&asset.department))
            .with("kind", py(&asset.kind))
            .with("mac", if actual_mac.is_empty() { "N/A" } else { actual_mac }),
        None => common(Msg::new("port_scan.unknown_device"))
            .with("mac", if actual_mac.is_empty() { Msg::new("threat.unknown").to_value() } else { actual_mac.into() })
            .with("vendor", vendor),
    }
}

/// Threat type, severity, hostname and details of a confirmed scan.
pub fn scan_threat(
    src_ip: &str,
    asset: Option<&Asset>,
    actual_mac: &str,
    vendor: &str,
    ports: &BTreeSet<u16>,
    attempts: usize,
    when: &str,
    reason: &str,
) -> (String, String, String, String) {
    let mut shown: String = ports.iter().take(SHOWN_PORTS).map(u16::to_string).collect::<Vec<_>>().join(", ");
    if ports.len() > SHOWN_PORTS {
        shown.push_str(&format!(" (+{} weitere)", ports.len() - SHOWN_PORTS));
    }
    match asset {
        Some(asset) => {
            let (name, dept, kind) = (py(&asset.name), py(&asset.department), py(&asset.kind));
            let mac = if actual_mac.is_empty() { "N/A" } else { actual_mac };
            let details = format!(
                "🔍 Port-Scan / Netzwerksondierung von registriertem Gerät: '{name}' (Abteilung: {dept} | Gerätetyp: {kind}). \
                 IP-Adresse: {src_ip} | MAC-Adresse: {mac}. Gescannte Ports: [{shown}]. Erkannte Versuche (Probes): {attempts}. \
                 Datum & Uhrzeit: {when}. Erkennungsursache: {reason}. Status: Autorisierter IT-Asset / Mögliche Nmap-Diagnose."
            );
            ("REGISTERED_DEVICE_SCAN".into(), "MEDIUM".into(), format!("{name} ({dept})"), details)
        }
        None => {
            let mac = if actual_mac.is_empty() { "Unbekannt" } else { actual_mac };
            let details = format!(
                "⚡ Unautorisierter Port-Scan von nicht registriertem Gerät: IP-Adresse: {src_ip} | MAC-Adresse: {mac} ({vendor}). \
                 Gescannte Ports: [{shown}]. Erkannte Versuche (Probes): {attempts}. Datum & Uhrzeit: {when}. \
                 Erkennungsursache: {reason}. Status: Nicht registriertes Fremdgerät / Potenzieller Angriffsversuch."
            );
            ("AGGRESSIVE_PORT_SCAN".into(), "HIGH".into(), format!("Unbekanntes Gerät ({src_ip})"), details)
        }
    }
}

async fn find_asset(ctx: &AppContext, src_ip: &str, src_mac: Option<&str>) -> Option<Asset> {
    const COLUMNS: &str = "SELECT Nome, Reparto, Tipo_Dispositivo, MAC_Address, Stato_Connessione FROM Asset_Hardware";
    let by_mac = match src_mac {
        Some(mac) => sqlx::query(&format!("{COLUMNS} WHERE MAC_Address = ?;")).bind(mac.to_uppercase()).fetch_optional(&ctx.pool).await,
        None => Ok(None),
    };
    let row = match by_mac {
        Ok(Some(row)) => Some(row),
        _ => sqlx::query(&format!("{COLUMNS} WHERE IP_Address = ?;")).bind(src_ip).fetch_optional(&ctx.pool).await.ok().flatten(),
    }?;
    Some(Asset {
        name: row.try_get(0).ok().flatten(),
        department: row.try_get(1).ok().flatten(),
        kind: row.try_get(2).ok().flatten(),
        mac: row.try_get(3).ok().flatten(),
        status: row.try_get(4).ok().flatten(),
    })
}

impl PortScanDetector {
    /// Appends the probe and returns (attempts, distinct ports) in the window.
    fn track(&self, src_ip: &str, port: u16, now: f64) -> (usize, BTreeSet<u16>) {
        let mut all = self.connections.lock().unwrap_or_else(|e| e.into_inner());
        // Python keeps an entry per address forever; forgetting idle ones changes no decision
        all.retain(|_, history| history.last().is_some_and(|(t, _)| now - t <= SCAN_WINDOW_SECS));
        let history = all.entry(src_ip.to_string()).or_default();
        history.retain(|(t, _)| now - t <= SCAN_WINDOW_SECS);
        history.push((now, port));
        (history.len(), history.iter().map(|(_, p)| *p).collect())
    }

    /// True when this SMB attempt completes a storm (and starts a new count).
    fn smb_storm(&self, src_ip: &str, now: f64) -> bool {
        let mut all = self.smb.lock().unwrap_or_else(|e| e.into_inner());
        all.retain(|_, attempts| attempts.last().is_some_and(|t| now - t < SMB_WINDOW_SECS));
        let attempts = all.entry(src_ip.to_string()).or_default();
        attempts.retain(|t| now - t < SMB_WINDOW_SECS);
        attempts.push(now);
        if attempts.len() >= SMB_THRESHOLD {
            attempts.clear();
            return true;
        }
        false
    }

    /// `ThreatDetector.record_connection_attempt`: records a threat when the probe completes a scan.
    pub async fn record_connection_attempt(&self, ctx: &AppContext, src_ip: &str, port: u16, src_mac: Option<&str>, source: Source) {
        let src_ip = src_ip.trim();
        if src_ip.is_empty() || src_ip.starts_with("127.") || NOISE_PORTS.contains(&port) {
            return;
        }
        if ctx.threats.is_safe_target(Some(src_ip), src_mac).await.0 {
            return;
        }
        crate::shield_watch::observe_local_probe(ctx, src_ip, port).await;
        let now = now_secs();
        let (attempts, ports) = self.track(src_ip, port, now);
        let asset = find_asset(ctx, src_ip, src_mac).await;
        let status = asset.as_ref().and_then(|a| a.status.clone()).unwrap_or_else(|| "Connesso".into()).to_lowercase();
        if asset.is_some() && ["disconnesso", "offline", "spento"].contains(&status.as_str()) {
            tracing::info!("Port probe from {src_ip} ignored: the registered device is switched off or disconnected");
            return;
        }
        let actual_mac = asset
            .as_ref()
            .and_then(|a| a.mac.clone())
            .filter(|m| !m.is_empty())
            .or_else(|| src_mac.map(str::to_string))
            .unwrap_or_default();
        if port == SMB_PORT && self.smb_storm(src_ip, now) {
            let label = match &asset {
                Some(a) if a.name.as_deref().is_some_and(|n| !n.is_empty()) => format!("{} ({})", py(&a.name), py(&a.department)),
                _ => format!("Dispositivo {src_ip}"),
            };
            ctx.threats
                .record_quietly(NewThreat {
                    threat_type: "LATERAL_MOVEMENT_SMB".into(),
                    source_ip: src_ip.into(),
                    source_mac: Some(actual_mac),
                    hostname: Some(label),
                    details: format!("🚨 Rilevata attività anomala di scansione cartelle SMB (porta 445) dall'IP {src_ip}: potenziale movimento laterale ransomware."),
                    details_msg: Some(Msg::new("port_scan.smb_lateral").with("ip", src_ip)),
                    severity: "CRITICAL".into(),
                    ..Default::default()
                })
                .await;
            return;
        }
        let Some((reason, reason_msg)) = scan_reason_with_msg(source, port, asset.is_some(), attempts, ports.len()) else { return };
        let vendor = if actual_mac.is_empty() { "Unbekannt".to_string() } else { ctx.threats.resolve_vendor(&actual_mac).await };
        let when = chrono::Local::now().format("%d.%m.%Y %H:%M:%S").to_string();
        let (threat_type, severity, hostname, details) =
            scan_threat(src_ip, asset.as_ref(), &actual_mac, &vendor, &ports, attempts, &when, &reason);
        let details_msg = scan_threat_msg(src_ip, asset.as_ref(), &actual_mac, &vendor, &ports, attempts, &when, reason_msg);
        ctx.threats
            .record_quietly(NewThreat {
                threat_type,
                source_ip: src_ip.into(),
                source_mac: Some(actual_mac),
                hostname: Some(hostname),
                details,
                details_msg: Some(details_msg),
                severity,
                ..Default::default()
            })
            .await;
    }
}

/// pydantic's reading of a boolean setting.
fn setting_is_true(value: Option<&str>, default: bool) -> bool {
    match value.map(|v| v.trim().to_lowercase()) {
        Some(v) if ["1", "true", "t", "yes", "y", "on"].contains(&v.as_str()) => true,
        Some(v) if ["0", "false", "f", "no", "n", "off"].contains(&v.as_str()) => false,
        _ => default,
    }
}

/// The decoy ports to open: `OMNIA_CANARY_PORTS` for tests, otherwise Python's list.
pub fn canary_ports(ctx: &AppContext) -> Vec<u16> {
    if let Ok(list) = std::env::var(CANARY_PORTS_ENV) {
        return list.split(',').filter_map(|p| p.trim().parse().ok()).collect();
    }
    let dotenv: HashMap<String, String> = dotenvy::from_path_iter(ctx.settings.project_root.join(".env"))
        .map(|entries| entries.filter_map(Result::ok).collect())
        .unwrap_or_default();
    let redis = std::env::var("REDIS_ENABLED").ok().or_else(|| dotenv.get("REDIS_ENABLED").cloned());
    let mut ports = CANARY_PORTS.to_vec();
    if !setting_is_true(redis.as_deref(), true) {
        ports.push(REDIS_PORT);
    }
    ports
}

fn bind_decoy(addr: std::net::IpAddr, port: u16) -> std::io::Result<tokio::net::TcpListener> {
    let socket = if addr.is_ipv6() { tokio::net::TcpSocket::new_v6()? } else { tokio::net::TcpSocket::new_v4()? };
    socket.set_reuseaddr(true)?;
    socket.bind(std::net::SocketAddr::new(addr, port))?;
    socket.listen(CANARY_BACKLOG)
}

/// Opens the decoy ports that are free and watches them until their task is aborted (the traps'
/// switch, `self_defense_traps.rs`) or the process ends. Aborting a task drops its listener, which
/// closes the port.
pub fn start_canary_listeners(ctx: AppContext, detector: Arc<PortScanDetector>, ports: &[u16], addrs: &[std::net::IpAddr]) -> Vec<tokio::task::JoinHandle<()>> {
    let mut tasks = Vec::new();
    for (&port, &addr) in ports.iter().flat_map(|p| addrs.iter().map(move |a| (p, a))) {
        let listener = match bind_decoy(addr, port) {
            Ok(listener) => listener,
            Err(e) => {
                tracing::debug!("Canary port {addr}:{port} could not be bound: {e}");
                continue;
            }
        };
        let (ctx, detector) = (ctx.clone(), detector.clone());
        tasks.push(tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, peer)) => {
                        drop(stream);
                        let ip = peer.ip().to_canonical().to_string();
                        detector.record_connection_attempt(&ctx, &ip, port, None, Source::Canary).await;
                    }
                    Err(e) => {
                        tracing::debug!("Canary port {port}: accept failed: {e}");
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                }
            }
        }));
    }
    if !tasks.is_empty() {
        tracing::info!("Canary port-scan detector active on {} decoy ports", tasks.len());
    }
    tasks
}

static ISO_TIME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[+-]\d{2}:\d{2}|Z)?)").unwrap());
static SYSLOG_TIME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^([A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})").unwrap());
static SRC: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"SRC=([0-9.]+)").unwrap());
static DST: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"DST=([0-9.]+)").unwrap());
static DPT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"DPT=([0-9]+)").unwrap());
static SPT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"SPT=([0-9]+)").unwrap());
static MAC: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"MAC=([0-9a-fA-F:]+)").unwrap());
static PROTO: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"PROTO=([a-zA-Z0-9]+)").unwrap());

fn local_timestamp(naive: chrono::NaiveDateTime) -> Option<f64> {
    use chrono::TimeZone;
    chrono::Local.from_local_datetime(&naive).earliest().map(|t| t.timestamp_micros() as f64 / 1e6)
}

/// `_parse_ufw_timestamp`: ISO 8601 (naive means local time) or syslog's "Oct 17 18:07:39".
pub fn line_timestamp(line: &str) -> Option<f64> {
    if let Some(m) = ISO_TIME.captures(line) {
        let text = &m[1];
        if let Ok(t) = chrono::DateTime::parse_from_rfc3339(&text.replace('Z', "+00:00")) {
            return Some(t.timestamp_micros() as f64 / 1e6);
        }
        if let Ok(naive) = chrono::NaiveDateTime::parse_from_str(text, "%Y-%m-%dT%H:%M:%S%.f") {
            return local_timestamp(naive);
        }
    }
    if let Some(m) = SYSLOG_TIME.captures(line) {
        let text: Vec<&str> = m[1].split_whitespace().collect();
        let year = chrono::Local::now().format("%Y").to_string();
        let joined = format!("{year} {} {} {}", text[0], text[1], text[2]);
        if let Ok(naive) = chrono::NaiveDateTime::parse_from_str(&joined, "%Y %b %d %H:%M:%S") {
            return local_timestamp(naive);
        }
    }
    None
}

/// A blocked probe worth looking at: (source IP, destination port, source MAC).
#[derive(Debug, PartialEq)]
pub struct BlockedProbe {
    pub src_ip: String,
    pub port: u16,
    pub src_mac: Option<String>,
}

/// The `[UFW BLOCK]` filter of `_ufw_tail_loop`, without the age check.
pub fn parse_block(line: &str) -> Option<BlockedProbe> {
    if !(line.contains("[UFW BLOCK]") && line.contains("SRC=") && line.contains("DPT=")) {
        return None;
    }
    let src_ip = SRC.captures(line)?[1].to_string();
    let port: u16 = DPT.captures(line)?[1].parse().ok()?;
    let spt: u16 = SPT.captures(line).and_then(|m| m[1].parse().ok()).unwrap_or(0);
    let proto = PROTO.captures(line).map(|m| m[1].to_uppercase()).unwrap_or_default();
    let dst = DST.captures(line).map(|m| m[1].to_string()).unwrap_or_default();
    if NOISE_PORTS.contains(&port) || NOISE_PORTS.contains(&spt) {
        return None;
    }
    if !dst.is_empty() && (dst.starts_with("224.") || dst.starts_with("239.") || dst == "255.255.255.255" || dst.ends_with(".255")) {
        return None;
    }
    if ["2", "IGMP", "ICMP"].contains(&proto.as_str()) {
        return None;
    }
    let src_mac = MAC.captures(line).and_then(|m| {
        let parts: Vec<&str> = m[1].split(':').collect();
        (parts.len() >= 12).then(|| parts[6..12].join(":").to_uppercase())
    });
    Some(BlockedProbe { src_ip, port, src_mac })
}

/// The text firewall log of each system: Linux ufw, the Windows Firewall log, none on macOS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogFormat {
    Ufw,
    WindowsFirewall,
}

/// The log this build follows (None: macOS, whose pflog is a binary capture).
pub const LOG_FORMAT: Option<LogFormat> = if cfg!(windows) {
    Some(LogFormat::WindowsFirewall)
} else if cfg!(target_os = "macos") {
    None
} else {
    Some(LogFormat::Ufw)
};

/// `%SystemRoot%\System32\LogFiles\Firewall\pfirewall.log` (`C:\Windows` when the variable is unset).
pub fn windows_firewall_log(system_root: Option<&str>) -> String {
    let root = system_root.map(|r| r.trim_end_matches(['\\', '/'])).filter(|r| !r.is_empty()).unwrap_or(r"C:\Windows");
    format!(r"{root}\System32\LogFiles\Firewall\pfirewall.log")
}

/// The local time at the start of a Windows Firewall log line (`2026-11-08 10:15:02 ...`).
pub fn windows_line_timestamp(line: &str) -> Option<f64> {
    let naive = chrono::NaiveDateTime::parse_from_str(line.get(..19)?, "%Y-%m-%d %H:%M:%S").ok()?;
    local_timestamp(naive)
}

/// A `DROP` line of the Windows Firewall log, filtered like the ufw lines. The fields are those of
/// the `#Fields:` header Windows writes since Vista: `date time action protocol src-ip dst-ip
/// src-port dst-port size tcpflags tcpsyn tcpack tcpwin icmptype icmpcode info path [pid]`; only
/// inbound (`RECEIVE`) IPv4 drops count. The log carries no MAC address.
pub fn parse_windows_drop(line: &str) -> Option<BlockedProbe> {
    let fields: Vec<&str> = line.split_whitespace().collect();
    if fields.len() < 8 || fields[2] != "DROP" || line.starts_with('#') {
        return None;
    }
    if fields.get(16).is_some_and(|path| *path != "RECEIVE") {
        return None;
    }
    let proto = fields[3].to_uppercase();
    if !["TCP", "UDP"].contains(&proto.as_str()) {
        return None;
    }
    let src: std::net::Ipv4Addr = fields[4].parse().ok()?;
    let dst = fields[5];
    let spt: u16 = fields[6].parse().unwrap_or(0);
    let port: u16 = fields[7].parse().ok()?;
    if NOISE_PORTS.contains(&port) || NOISE_PORTS.contains(&spt) {
        return None;
    }
    if dst.starts_with("224.") || dst.starts_with("239.") || dst == "255.255.255.255" || dst.ends_with(".255") {
        return None;
    }
    Some(BlockedProbe { src_ip: src.to_string(), port, src_mac: None })
}

fn parse_line(format: LogFormat, line: &str) -> Option<BlockedProbe> {
    match format {
        LogFormat::Ufw => parse_block(line),
        LogFormat::WindowsFirewall => parse_windows_drop(line),
    }
}

/// Old lines are never treated as live: older than a minute, or from before the monitor started.
fn is_stale(format: LogFormat, line: &str, started: f64) -> bool {
    let ts = match format {
        LogFormat::Ufw => line_timestamp(line),
        LogFormat::WindowsFirewall => windows_line_timestamp(line),
    };
    ts.is_some_and(|ts| now_secs() - ts > 60.0 || ts < started - 15.0)
}

#[cfg(unix)]
fn inode(path: &Path) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path).ok().map(|m| m.ino())
}

/// No inode outside Unix: a rotated log is then noticed by its size alone (Windows renames a
/// full pfirewall.log to pfirewall.log.old and starts an empty one).
#[cfg(not(unix))]
fn inode(_path: &Path) -> Option<u64> {
    None
}

/// The firewall log to follow (`OMNIA_UFW_LOG` for tests): /var/log/ufw.log, on Windows the
/// Windows Firewall log.
pub fn ufw_log_path() -> PathBuf {
    let default = match LOG_FORMAT {
        Some(LogFormat::WindowsFirewall) => PathBuf::from(windows_firewall_log(std::env::var("SystemRoot").ok().as_deref())),
        _ => PathBuf::from(UFW_LOG),
    };
    std::env::var(UFW_LOG_ENV).map(PathBuf::from).unwrap_or(default)
}

/// Follows the firewall log from its end; false when it is missing or unreadable, or on macOS.
pub fn start_ufw_log_monitor(ctx: AppContext, detector: Arc<PortScanDetector>, path: PathBuf) -> bool {
    let Some(format) = LOG_FORMAT else {
        tracing::info!("firewall log not supported on macOS (pflog is a binary capture): only the decoy ports detect scans");
        return false;
    };
    if std::fs::File::open(&path).is_err() {
        tracing::info!("firewall log {} missing or unreadable: no firewall-log monitoring", path.display());
        return false;
    }
    let started = now_secs();
    tokio::spawn(async move {
        // Python keeps reading the old file after logrotate moves it; here a new file
        // (another inode, or a shorter one) is reopened from its start
        let mut from_start = false;
        loop {
            let Ok(file) = tokio::fs::File::open(&path).await else {
                tokio::time::sleep(Duration::from_secs(5)).await;
                continue;
            };
            let opened_inode = inode(&path);
            let mut reader = BufReader::new(file);
            let mut position = if from_start { 0 } else { reader.seek(std::io::SeekFrom::End(0)).await.unwrap_or(0) };
            tracing::info!("{format:?} firewall log monitor active on {}", path.display());
            let mut pending = String::new();
            let mut idle = 0u32;
            loop {
                let mut chunk = String::new();
                match reader.read_line(&mut chunk).await {
                    Ok(0) | Err(_) => {
                        idle += 1;
                        if idle.is_multiple_of(UFW_ROTATION_CHECK_POLLS) {
                            let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
                            if inode(&path) != opened_inode || size < position {
                                break;
                            }
                        }
                        tokio::time::sleep(UFW_POLL).await;
                        continue;
                    }
                    Ok(read) => {
                        idle = 0;
                        position += read as u64;
                        pending.push_str(&chunk);
                        if !pending.ends_with('\n') {
                            continue;
                        }
                    }
                }
                let line = std::mem::take(&mut pending);
                if is_stale(format, &line, started) {
                    continue;
                }
                if let Some(probe) = parse_line(format, &line) {
                    detector
                        .record_connection_attempt(&ctx, &probe.src_ip, probe.port, probe.src_mac.as_deref(), Source::UfwBlock)
                        .await;
                }
            }
            from_start = true;
        }
    });
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canary_and_ufw_thresholds_match_python() {
        // canary: an unknown device trips it at the first touch, a registered one needs two ports or three tries
        assert!(scan_reason(Source::Canary, 3389, false, 1, 1).is_some());
        assert!(scan_reason(Source::Canary, 3389, true, 1, 1).is_none());
        assert!(scan_reason(Source::Canary, 3389, true, 2, 2).is_some());
        assert!(scan_reason(Source::Canary, 3389, true, 3, 1).is_some());
        // UFW: sensitive port three times (unknown device), five ports, or twenty packets
        assert_eq!(
            scan_reason(Source::UfwBlock, 22, false, 3, 1).as_deref(),
            Some("Blockierte Sondierung auf sensiblem Port 22 [UFW Firewall-Filter]")
        );
        assert!(scan_reason(Source::UfwBlock, 22, true, 3, 1).is_none());
        // a blocked client of Omnia's web front is not a probe; a flood on it still is
        assert!(scan_reason(Source::UfwBlock, 443, false, 10, 1).is_none());
        assert!(scan_reason(Source::UfwBlock, 80, false, 3, 1).is_none());
        assert!(scan_reason(Source::UfwBlock, 443, false, 20, 1).is_some());
        assert!(scan_reason(Source::UfwBlock, 443, false, 5, 5).is_some());
        assert!(scan_reason(Source::UfwBlock, 47783, false, 4, 4).is_none());
        assert_eq!(
            scan_reason(Source::UfwBlock, 47787, false, 5, 5).as_deref(),
            Some("Multi-Port-Scan (5 verschiedene Ports blockiert) [UFW Firewall-Filter]")
        );
        assert_eq!(
            scan_reason(Source::UfwBlock, 47783, true, 20, 1).as_deref(),
            Some("Wiederholte Sondierung auf Port 47783 (20 Pakete) [UFW Firewall-Filter]")
        );
    }

    #[test]
    fn threat_texts_match_python() {
        let ports: BTreeSet<u16> = (1..=14).collect();
        let (kind, severity, host, details) =
            scan_threat("198.51.100.7", None, "", "Unbekannt", &ports, 14, "29.10.2026 16:00:00", "Grund");
        assert_eq!((kind.as_str(), severity.as_str(), host.as_str()), ("AGGRESSIVE_PORT_SCAN", "HIGH", "Unbekanntes Gerät (198.51.100.7)"));
        assert_eq!(
            details,
            "⚡ Unautorisierter Port-Scan von nicht registriertem Gerät: IP-Adresse: 198.51.100.7 | MAC-Adresse: Unbekannt (Unbekannt). \
             Gescannte Ports: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 (+2 weitere)]. Erkannte Versuche (Probes): 14. \
             Datum & Uhrzeit: 29.10.2026 16:00:00. Erkennungsursache: Grund. Status: Nicht registriertes Fremdgerät / Potenzieller Angriffsversuch."
        );
        let asset = Asset { name: Some("PC 1".into()), department: None, kind: Some("PC".into()), ..Default::default() };
        let (kind, severity, host, details) =
            scan_threat("198.51.100.7", Some(&asset), "", "x", &BTreeSet::from([22]), 3, "t", "r");
        assert_eq!((kind.as_str(), severity.as_str(), host.as_str()), ("REGISTERED_DEVICE_SCAN", "MEDIUM", "PC 1 (None)"));
        assert!(details.contains("'PC 1' (Abteilung: None | Gerätetyp: PC). IP-Adresse: 198.51.100.7 | MAC-Adresse: N/A."));
    }

    #[test]
    fn threat_messages_carry_the_same_data() {
        let (_, reason) = scan_reason_with_msg(Source::UfwBlock, 22, false, 3, 1).unwrap();
        assert_eq!(reason.to_value(), serde_json::json!({ "code": "port_scan.reason_sensitive", "params": { "port": 22 } }));
        let ports: BTreeSet<u16> = (1..=14).collect();
        let msg = scan_threat_msg("198.51.100.7", None, "", "Unbekannt", &ports, 14, "29.10.2026 16:00:00", reason);
        assert_eq!(msg.code, "port_scan.unknown_device");
        assert_eq!(msg.params["ports"], serde_json::json!({ "code": "port_scan.ports_more", "params": { "ports": "1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12", "more": 2 } }));
        assert_eq!(msg.params["mac"]["code"], "threat.unknown");
        assert_eq!(msg.params["reason"]["code"], "port_scan.reason_sensitive");
        let asset = Asset { name: Some("PC 1".into()), department: None, kind: Some("PC".into()), ..Default::default() };
        let msg = scan_threat_msg("198.51.100.7", Some(&asset), "", "x", &BTreeSet::from([22]), 3, "t", Msg::new("port_scan.reason_decoy").with("port", 22));
        assert_eq!((msg.code, &msg.params["name"], &msg.params["ports"], &msg.params["mac"]), ("port_scan.registered_device", &serde_json::json!("PC 1"), &serde_json::json!("22"), &serde_json::json!("N/A")));
    }

    #[test]
    fn ufw_lines_are_filtered_like_python() {
        // the four cases of tests/test_security_threats.py::test_ufw_log_noise_filter_logic
        assert!(parse_block("kernel: [UFW BLOCK] IN=eth0 SRC=192.0.2.60 DST=192.0.2.10 PROTO=UDP SPT=1900 DPT=56012").is_none());
        assert!(parse_block("kernel: [UFW BLOCK] IN=eth0 SRC=0.0.0.0 DST=224.0.0.1 PROTO=2").is_none());
        assert!(parse_block("kernel: [UFW BLOCK] IN=eth0 SRC=192.0.2.50 DST=192.0.2.255 PROTO=UDP SPT=5000 DPT=5000").is_none());
        assert_eq!(
            parse_block("kernel: [UFW BLOCK] IN=eth0 SRC=198.51.100.99 DST=192.0.2.10 PROTO=TCP SPT=41234 DPT=22"),
            Some(BlockedProbe { src_ip: "198.51.100.99".into(), port: 22, src_mac: None })
        );
        let with_mac = "[UFW BLOCK] IN=eth0 MAC=aa:bb:cc:dd:ee:ff:11:22:33:44:55:66:08:00 SRC=10.0.0.9 DST=10.0.0.1 PROTO=ICMP DPT=7";
        assert!(parse_block(with_mac).is_none());
        let tcp = with_mac.replace("ICMP", "TCP");
        assert_eq!(parse_block(&tcp).unwrap().src_mac.as_deref(), Some("11:22:33:44:55:66"));
        assert!(parse_block("[UFW ALLOW] SRC=10.0.0.9 DPT=22").is_none());
    }

    #[test]
    fn line_times_are_read_in_both_formats() {
        let iso = line_timestamp("2026-10-17T18:07:39.301324+02:00 host kernel: [UFW BLOCK]").unwrap();
        assert_eq!(iso, 1792253259.301324);
        assert!(line_timestamp("2026-10-17T18:07:39Z x").is_some());
        assert!(line_timestamp("2026-10-17T18:07:39 x").is_some());
        assert!(line_timestamp("Oct  7 18:07:39 host kernel").is_some());
        assert!(line_timestamp("kernel: [UFW BLOCK]").is_none());
    }

    #[test]
    fn windows_firewall_drops_are_read_and_filtered_like_ufw() {
        let drop = "2026-11-08 10:15:02 DROP TCP 198.51.100.99 192.0.2.10 41234 22 52 S 3360135130 0 64240 - - - RECEIVE 4\r\n";
        assert_eq!(parse_windows_drop(drop), Some(BlockedProbe { src_ip: "198.51.100.99".into(), port: 22, src_mac: None }));
        // older logs without the pid column
        assert!(parse_windows_drop("2026-11-08 10:15:02 DROP UDP 10.0.0.9 10.0.0.1 5000 161 60 - - - - - - - RECEIVE").is_some());
        // headers, allowed and outbound traffic, IPv6, ICMP, noise ports, broadcast and multicast
        assert!(parse_windows_drop("#Fields: date time action protocol src-ip dst-ip src-port dst-port size").is_none());
        assert!(parse_windows_drop(&drop.replace("DROP", "ALLOW")).is_none());
        assert!(parse_windows_drop(&drop.replace("RECEIVE", "SEND")).is_none());
        assert!(parse_windows_drop("2026-11-08 10:15:02 DROP TCP fe80::1 fe80::2 41234 22 52 S 1 0 64240 - - - RECEIVE 4").is_none());
        assert!(parse_windows_drop("2026-11-08 10:15:02 DROP ICMP 10.0.0.9 10.0.0.1 - - 60 - - - - 8 0 - RECEIVE 4").is_none());
        assert!(parse_windows_drop("2026-11-08 10:15:02 DROP UDP 10.0.0.9 239.255.255.250 50000 1900 60 - - - - - - - RECEIVE 4").is_none());
        assert!(parse_windows_drop("2026-11-08 10:15:02 DROP UDP 10.0.0.9 10.0.0.255 5000 5000 60 - - - - - - - RECEIVE 4").is_none());
        assert!(parse_windows_drop("2026-11-08 10:15:02 DROP TCP 10.0.0.9 10.0.0.1 41234 notaport 52").is_none());
        assert!(parse_windows_drop("").is_none());
    }

    #[test]
    fn windows_log_path_and_time() {
        assert_eq!(windows_firewall_log(Some(r"D:\Win\")), r"D:\Win\System32\LogFiles\Firewall\pfirewall.log");
        assert_eq!(windows_firewall_log(None), r"C:\Windows\System32\LogFiles\Firewall\pfirewall.log");
        assert!(windows_line_timestamp("2026-11-08 10:15:02 DROP TCP").is_some());
        assert!(windows_line_timestamp("#Version: 1.5").is_none());
        let expected = if cfg!(windows) {
            Some(LogFormat::WindowsFirewall)
        } else if cfg!(target_os = "macos") {
            None
        } else {
            Some(LogFormat::Ufw)
        };
        assert_eq!(LOG_FORMAT, expected);
    }

    #[test]
    fn redis_setting_reads_like_pydantic() {
        assert!(setting_is_true(None, true));
        assert!(!setting_is_true(Some("False"), true));
        assert!(setting_is_true(Some(" yes "), false));
    }
}
