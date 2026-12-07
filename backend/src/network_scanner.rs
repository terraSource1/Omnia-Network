// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! LAN discovery (`scan_local_network` in src/core/network_scanner.py): a /24 is swept
//! with the system `ping` (or, in passive mode, only the kernel's ARP table is read),
//! responding hosts get a reverse-DNS name and a TCP check of ports 9100 and 80, and
//! each is classified against the inventory, the exceptions and this machine.
//!
//! The only LAN scanner of the gateway: the network monitor (manual and automatic scans)
//! and the calendar's scheduled scans both run it, under one process-wide lock.
//!
//! Bounds: one /24 (254 addresses) per sweep, 60 pings, 32 name lookups and 20 port
//! checks at a time, every probe with a timeout, and one scan at a time per process.
//! Inside a sensitive network (`sensitive_networks`: medical or industrial) only ICMP and the ARP
//! table: one ping at a time, 200 ms apart, no reverse DNS lookup, no port check, no IoT probe.
//! A list of subnets (`scan_subnets`) runs one sweep per /24 chunk, one after another,
//! under the same lock.

use crate::context::AppContext;
use crate::db_json::row_to_object;
use crate::sensitive_networks::{self, SensitiveNets};
use crate::net_probe::{self, ArpTable};
use crate::py_compat::round;
use crate::scan_subnets::Chunk;
use crate::vendors::{VendorLookup, UNKNOWN};
use regex::Regex;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::io::Write;
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, MutexGuard, Semaphore};

const SWEEP_CONCURRENCY: usize = 60;
const LOOKUP_CONCURRENCY: usize = 32;
const PROBE_CONCURRENCY: usize = 20;
const LOOKUP_TIMEOUT: Duration = Duration::from_millis(600);
const PROBE_TIMEOUT: Duration = Duration::from_millis(250);
const DISCOVERY_LOG: &str = "hardware_scoperti.log";
const PENDING_MAC: &str = "N/D (Pending ARP)";
const HOST_REASON: &str = "Host Server Omnia (Local Interface)";
const GATEWAY_REASON: &str = "Default Gateway / Router";

/// One scan at a time in the whole process, whoever starts it: a second sweep would
/// double the traffic on the LAN and record two snapshots of the same moment.
static SCAN_LOCK: Mutex<()> = Mutex::const_new(());

static SUBNET_PREFIX: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(\d+\.\d+\.\d+)\.").unwrap());

/// Vendor categories of src/core/oui_lookup.py (`INDUSTRIAL_DEVICE_RULES`), first match wins. The
/// category is a stable code in the stored vendor text ("Cisco Systems (access point)"), not a
/// sentence in one language; the UI translates it.
static DEVICE_RULES: LazyLock<Vec<(Regex, &'static str)>> = LazyLock::new(|| {
    [
        (r"zebra|sato|tsc auto|citizen systems|brother ind|intermec|epson|seiko|datamax|bixolon", "printer"),
        (r"honeywell|datalogic|symbol tech|hand held prod|casio computer|unitech|cipherlab|opticon", "handheld scanner"),
        (r"siemens|rockwell|allen-bradley|schneider electric|omron|beckhoff|phoenix contact|wago|mitsubishi electric|abb|advantech|moxa", "automation"),
        (r"cisco|aruba|hewlett packard enterprise|ubiquiti|mikrotik|tp-link|netgear|d-link|fortinet|juniper|huawei|zyxel|linksys", "access point"),
        (r"dell|hp inc|lenovo|asustek|acer|fujitsu|intel|supermicro|gigabyte|msi|clevo", "computer"),
        (r"apple|samsung|xiaomi|motorola|google|oneplus|oppo|vivo|lg electronics|sony", "smartphone"),
    ]
    .into_iter()
    .map(|(pattern, label)| (Regex::new(&format!("(?i){pattern}")).unwrap(), label))
    .collect()
});

/// The vendor text of a MAC the scanner could not identify: empty, never a placeholder sentence.
pub const UNKNOWN_SCANNER_VENDOR: &str = "";

/// The placeholders older scans stored for an unidentified vendor (rows already in the database).
pub const LEGACY_UNKNOWN_VENDOR_PREFIX: &str = "Netzwerkgerät";

/// Whether a stored scanner vendor text names no vendor (empty, or an old placeholder).
pub fn is_unknown_vendor(vendor: &str) -> bool {
    let vendor = vendor.trim();
    vendor == UNKNOWN_SCANNER_VENDOR || vendor.starts_with(LEGACY_UNKNOWN_VENDOR_PREFIX)
}

/// The scanner's vendor label (`resolve_vendor`): curated prefixes, then the IEEE
/// registry with the device category code in brackets; empty when unknown.
pub async fn scanner_vendor(vendors: &VendorLookup, mac: &str) -> String {
    if mac.is_empty() {
        return UNKNOWN_SCANNER_VENDOR.into();
    }
    let normalized = mac.to_uppercase().replace('-', ":");
    let parts: Vec<&str> = normalized.split(':').collect();
    if parts.len() >= 3 {
        let prefix = parts[..3].join(":");
        if let Some((_, name)) = crate::generated_tables::KNOWN_VENDORS.iter().find(|(p, _)| *p == prefix) {
            return name.to_string();
        }
    }
    let org = vendors.registry_lookup(mac).await;
    if org == UNKNOWN {
        return UNKNOWN_SCANNER_VENDOR.into();
    }
    match DEVICE_RULES.iter().find(|(re, _)| re.is_match(&org)) {
        Some((_, category)) => format!("{org} ({category})"),
        None => org,
    }
}

fn first_word(vendor: &str) -> &str {
    vendor.split_whitespace().next().unwrap_or("")
}

/// `suggest_device_type_and_name`: (type, name) from the open ports, the vendor and the hostname.
pub fn suggest_device_type_and_name(ip: &str, hostname: Option<&str>, vendor: &str, port_9100: bool) -> (String, String) {
    let last = if ip.contains('.') { ip.rsplit('.').next().unwrap_or("") } else { "X" };
    let host = hostname.unwrap_or("").to_lowercase();
    let v = vendor.to_lowercase();
    let any = |text: &str, words: &[&str]| words.iter().any(|w| text.contains(w));

    let printer_vendor = any(&v, &["zebra", "sato", "tsc", "citizen", "brother", "intermec", "laserjet", "epson", "stampante"]);
    if port_9100 || printer_vendor || any(&host, &["print", "stamp", "zebra"]) {
        let brand = if v.contains("zebra") { "Zebra" } else if v.contains("dispositivo") { "Stampante" } else { first_word(vendor) };
        let name = if brand.is_empty() { format!("Stampante LAN .{last}") } else { format!("Stampante {brand} LAN .{last}") };
        // a label printer only from its maker; the printer port, a hostname or an office printer
        // maker give the generic printer (the IoT classifier may still refine it, `iot::classify`)
        let label_maker = any(&v, &["zebra", "sato", "tsc", "citizen", "intermec", "datamax"]);
        let kind = if label_maker { "Stampante Etichette" } else { crate::hardware_triage::catalogue::GENERIC_PRINTER };
        return (kind.into(), name);
    }

    let ap_vendor = any(&v, &["cisco", "ubiquiti", "unifi", "aruba", "mikrotik", "tp-link", "fortinet", "ruckus", "qualcomm", "atheros", "access point"]);
    let edge_octet = last == "1" || last == "254";
    if ap_vendor || v.contains("gateway") || any(&host, &["gateway", "router", "ap"]) || edge_octet {
        if v.contains("gateway") || edge_octet {
            return ("Access Point".into(), format!("Router Gateway LAN .{last}"));
        }
        let brand = if host.contains("router") {
            "Gateway"
        } else if v.contains("ubiquiti") {
            "UniFi"
        } else if v.contains("cisco") {
            "Cisco"
        } else {
            first_word(vendor)
        };
        return ("Access Point".into(), format!("Access Point {brand} .{last}"));
    }

    let terminal_vendor = any(&v, &["datalogic", "honeywell", "symbol", "motorola", "rugged", "advantech", "siemens"]);
    if terminal_vendor || any(&host, &["forklift", "muletto", "terminal"]) {
        // no forklift in the suggested name (session 20c)
        return ("Terminale Rugged".into(), format!("Terminale Rugged LAN .{last}"));
    }

    let mobile_vendor = any(&v, &["samsung", "xiaomi", "huawei", "oneplus", "oppo", "vivo", "pixel", "realme"]);
    let apple_mobile = (v.contains("apple") && !any(&host, &["macbook", "imac", "mac-mini", "macos"])) || any(&host, &["iphone", "ipad", "ios"]);
    if mobile_vendor || apple_mobile || any(&host, &["android", "galaxy", "phone", "smartphone", "tablet"]) {
        let brand = if v.contains("samsung") || host.contains("galaxy") {
            "Samsung Galaxy"
        } else if host.contains("ipad") {
            "Apple iPad"
        } else if host.contains("iphone") || apple_mobile {
            "Apple iPhone"
        } else if v.contains("xiaomi") {
            "Xiaomi"
        } else if host.contains("pixel") {
            "Google Pixel"
        } else {
            "Smartphone"
        };
        return ("Smartphone".into(), format!("{brand} LAN .{last}"));
    }

    if any(&v, &["raspberry", "espressif", "iot"]) {
        return ("Terminale Fisso".into(), format!("Terminale IoT LAN .{last}"));
    }

    let pc_vendor = any(&v, &["dell", "hp", "lenovo", "thinkpad", "intel", "vmware"]) || any(&host, &["macbook", "imac"]);
    if pc_vendor || any(&host, &["pc", "desktop", "thinkpad", "workstation"]) {
        return ("PC Industriale".into(), format!("PC Postazione LAN .{last}"));
    }
    ("Terminale Fisso".into(), format!("Hardware LAN .{last}"))
}

/// `gentle_service_probe`: plain TCP handshakes on 9100 (raw printing) and 80 (web management).
async fn gentle_service_probe(ip: &str) -> (bool, bool) {
    tokio::join!(net_probe::tcp_port_open(ip, 9100, PROBE_TIMEOUT), net_probe::tcp_port_open(ip, 80, PROBE_TIMEOUT))
}

/// Python's `a or b` for the JSON flags it builds with and/or (they can come out as null).
fn or(a: Value, b: Value) -> Value {
    if crate::py_compat::truthy(&a) { a } else { b }
}

fn ip_sort_key(ip: &str) -> Vec<i64> {
    ip.split('.').map(|p| if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) { p.parse().unwrap_or(0) } else { 0 }).collect()
}

pub(crate) fn already_in_progress(mode: &str) -> Value {
    json!({
        "status": "already_in_progress",
        "message": "Network scan already in progress. Concurrent scan skipped to conserve bandwidth.",
        "discovered_devices": [],
        "devices": [],
        "total_found": 0,
        "elapsed_seconds": 0.0,
        "scan_mode": mode,
    })
}

struct Registry {
    assets_by_mac: HashMap<String, Map<String, Value>>,
    assets_by_ip: HashMap<String, Map<String, Value>>,
    exceptions_by_mac: HashMap<String, Value>,
    exceptions_by_ip: HashMap<String, Value>,
    /// MAC -> area of the devices sorted into IoT, OT or SNMP (session 19h, `hardware_triage`)
    sorted: HashMap<String, String>,
}

async fn load_registry(ctx: &AppContext) -> Result<Registry, sqlx::Error> {
    let mut registry = Registry {
        assets_by_mac: HashMap::new(),
        assets_by_ip: HashMap::new(),
        exceptions_by_mac: HashMap::new(),
        exceptions_by_ip: HashMap::new(),
        sorted: crate::hardware_triage::handled_elsewhere(&ctx.pool).await,
    };
    let rows = sqlx::query(
        "SELECT ID, Nome, Tipo_Dispositivo, Reparto, MAC_Address, IP_Address, Stato_Manutenzione, Stato_Connessione, Ultimo_MAC_AP, Note FROM Asset_Hardware",
    )
    .fetch_all(&ctx.pool)
    .await?;
    for row in rows {
        let asset = row_to_object(&row);
        if let Some(mac) = asset.get("MAC_Address").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            registry.assets_by_mac.insert(mac.trim().to_uppercase(), asset.clone());
        }
        if let Some(ip) = asset.get("IP_Address").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            registry.assets_by_ip.insert(ip.trim().to_string(), asset.clone());
        }
    }
    let rows: Vec<(Option<String>, Option<String>, Option<String>)> =
        sqlx::query_as("SELECT MAC_Address, IP_Address, Motivo FROM Network_Exceptions").fetch_all(&ctx.pool).await?;
    for (mac, ip, reason) in rows {
        let reason = reason.map(Value::from).unwrap_or(Value::Null);
        if let Some(mac) = mac.filter(|s| !s.is_empty()) {
            registry.exceptions_by_mac.insert(mac.trim().to_uppercase(), reason.clone());
        }
        if let Some(ip) = ip.filter(|s| !s.is_empty()) {
            registry.exceptions_by_ip.insert(ip.trim().to_string(), reason);
        }
    }
    Ok(registry)
}

/// Responding addresses: the ARP table in passive mode, a ping sweep otherwise. Addresses of a
/// sensitive network are pinged one at a time, `HOST_GAP` apart, beside the ordinary sweep.
async fn alive_hosts(mode: &str, chunk: &Chunk, local_ip: &str, local_mac: &Option<String>, arp: &mut ArpTable, sensitive: &SensitiveNets) -> Vec<String> {
    let mut alive: Vec<String> = if mode == "passive" || mode == "silent" {
        arp.iter().map(|(ip, _)| ip).filter(|ip| chunk.contains(ip)).map(String::from).collect()
    } else {
        let (plain, gentle) = sensitive.split((chunk.first..=chunk.last).map(|i| format!("{}{i}", chunk.prefix)));
        let gate = Arc::new(Semaphore::new(SWEEP_CONCURRENCY));
        let sweeps = plain.into_iter().map(|ip| {
            let gate = gate.clone();
            async move {
                let _permit = gate.acquire().await.ok()?;
                net_probe::sweep_ping(&ip).await.then_some(ip)
            }
        });
        let one_by_one = sensitive_networks::one_at_a_time(&gentle, sensitive_networks::HOST_GAP, |ip| async move { net_probe::sweep_ping(&ip).await.then_some(ip) });
        let (fast, slow) = tokio::join!(net_probe::join_all_ordered(sweeps), one_by_one);
        let mut found: Vec<String> = fast.into_iter().chain(slow).flatten().collect();
        found.sort_by_key(|ip| ip_sort_key(ip));
        found
    };
    if !local_ip.is_empty() && !alive.iter().any(|ip| ip == local_ip) && chunk.contains(local_ip) {
        alive.push(local_ip.to_string());
    }
    if mode != "passive" && mode != "silent" {
        *arp = net_probe::scanner_arp_table().await;
        if let Some(mac) = local_mac.as_ref().filter(|_| !local_ip.is_empty()) {
            arp.insert(local_ip.to_string(), mac.clone());
        }
    }
    alive
}

/// Reverse DNS names of the alive hosts; a host of a sensitive network gets no lookup (the
/// resolver may ask the host itself, by mDNS, LLMNR or NetBIOS).
async fn hostnames(alive: &[String], sensitive: &SensitiveNets) -> HashMap<String, Option<String>> {
    let gate = Arc::new(Semaphore::new(LOOKUP_CONCURRENCY));
    let lookups = alive.iter().filter(|ip| !sensitive.contains(ip)).cloned().map(|ip| {
        let gate = gate.clone();
        async move {
            let _permit = gate.acquire().await;
            let name = net_probe::reverse_lookup(&ip, LOOKUP_TIMEOUT).await;
            (ip, name)
        }
    });
    net_probe::join_all_ordered(lookups).await.into_iter().collect()
}

/// The port checks of the alive hosts; a host of a sensitive network gets none (both closed).
async fn probes(alive: &[String], sensitive: &SensitiveNets) -> HashMap<String, (bool, bool)> {
    let gate = Arc::new(Semaphore::new(PROBE_CONCURRENCY));
    let checks = alive.iter().filter(|ip| !sensitive.contains(ip)).cloned().map(|ip| {
        let gate = gate.clone();
        async move {
            let _permit = gate.acquire().await;
            let open = gentle_service_probe(&ip).await;
            (ip, open)
        }
    });
    net_probe::join_all_ordered(checks).await.into_iter().collect()
}

/// Hostnames come from reverse DNS, which anyone on the LAN controls: control
/// characters are dropped so a name cannot forge extra log lines.
fn log_text(value: &Value) -> String {
    crate::py_compat::py_str(value).chars().filter(|c| !c.is_control()).collect()
}

fn write_discovery_log(devices: Vec<Value>) {
    let dir = crate::fleet_log_routes::log_dir();
    let written = std::fs::create_dir_all(&dir).and_then(|_| {
        let mut file = std::fs::OpenOptions::new().create(true).append(true).open(dir.join(DISCOVERY_LOG))?;
        let now = chrono::Local::now().format("%Y-%m-%d %H:%M:%S");
        for d in devices {
            let field = |k: &str| log_text(&d[k]);
            writeln!(
                file,
                "[{now}] NEW HARDWARE DETECTED ON NETWORK: IP={} | MAC={} | Vendor='{}' | Hostname='{}' | Suggested: '{}' ({})",
                field("ip_address"), field("mac_address"), field("vendor"), field("hostname"), field("suggested_name"), field("suggested_type")
            )?;
        }
        Ok(())
    });
    if let Err(e) = written {
        tracing::error!("Error writing hardware discovery log: {e}");
    }
}

/// `scan_local_network(subnet_cidr, mode, trigger_type, triggered_by)`, for the network
/// monitor: while another scan runs it answers `already_in_progress` and sends nothing.
pub async fn scan_local_network(ctx: &AppContext, subnet: Option<&str>, mode: &str, trigger_type: &str, triggered_by: &str) -> Value {
    let Ok(_one_scan) = SCAN_LOCK.try_lock() else {
        tracing::info!("LAN scan already in progress; skipping concurrent scan.");
        return already_in_progress(mode);
    };
    sweep(ctx, subnet, mode, trigger_type, triggered_by).await
}

/// The same scan for the calendar: it starts once the scan in progress (if any) has
/// finished, so a scheduled scan that was claimed always runs.
pub async fn scan_when_free(ctx: &AppContext, subnet: Option<&str>, mode: &str, trigger_type: &str, triggered_by: &str) -> Value {
    let _one_scan = SCAN_LOCK.lock().await;
    sweep(ctx, subnet, mode, trigger_type, triggered_by).await
}

/// The process-wide scan lock, for a caller that runs several sweeps in a row
/// (`sweep_chunk`): `wait` false answers None while another scan runs.
pub async fn lock_scans(wait: bool) -> Option<MutexGuard<'static, ()>> {
    if wait {
        Some(SCAN_LOCK.lock().await)
    } else {
        SCAN_LOCK.try_lock().ok()
    }
}

/// One sweep of `chunk`; the caller holds `lock_scans`.
pub async fn sweep_chunk(ctx: &AppContext, chunk: &Chunk, mode: &str, trigger_type: &str, triggered_by: &str) -> Value {
    let (local_ip, _) = tokio::task::spawn_blocking(net_probe::local_ip_and_subnet).await.unwrap_or_default();
    sweep_range(ctx, chunk, local_ip.as_deref().unwrap_or(""), mode, trigger_type, triggered_by).await
}

async fn sweep(ctx: &AppContext, subnet: Option<&str>, mode: &str, trigger_type: &str, triggered_by: &str) -> Value {
    let (local_ip, detected_subnet) = tokio::task::spawn_blocking(net_probe::local_ip_and_subnet).await.unwrap_or_default();
    let Some(chunk) = target_chunk(subnet, detected_subnet) else {
        tracing::warn!("LAN scan skipped: no subnet given and none detected");
        return network_not_detected(mode);
    };
    sweep_range(ctx, &chunk, local_ip.as_deref().unwrap_or(""), mode, trigger_type, triggered_by).await
}

/// The /24 to sweep: the given subnet, else the detected one; `None` when neither names a
/// network (no address is ever assumed).
fn target_chunk(subnet: Option<&str>, detected: Option<String>) -> Option<Chunk> {
    let target_subnet = subnet.filter(|s| !s.is_empty()).map(str::to_string).or(detected)?;
    let prefix = SUBNET_PREFIX.captures(&target_subnet).map(|c| format!("{}.", &c[1]))?;
    Some(Chunk { label: target_subnet, prefix, first: 1, last: 254 })
}

/// The answer when there is nothing to sweep: the network was not detected.
pub(crate) fn network_not_detected(mode: &str) -> Value {
    json!({
        "status": "error",
        "code": "network_not_detected",
        "message": "Network not detected: no local address or subnet was found. Enter the subnet to scan.",
        "discovered_devices": [],
        "devices": [],
        "total_found": 0,
        "total_discovered": 0,
        "new_count": 0,
        "elapsed_seconds": 0.0,
        "subnet": null,
        "local_ip": null,
        "scan_mode": mode,
    })
}

async fn sweep_range(ctx: &AppContext, chunk: &Chunk, local_ip: &str, mode: &str, trigger_type: &str, triggered_by: &str) -> Value {
    let started = Instant::now();
    let (local_ip, target_subnet) = (local_ip.to_string(), &chunk.label);

    let mut arp = net_probe::scanner_arp_table().await;
    let local_mac = net_probe::local_mac().await;
    if let Some(mac) = local_mac.as_ref().filter(|_| !local_ip.is_empty()) {
        arp.insert(local_ip.clone(), mac.clone());
    }
    let sensitive = sensitive_networks::load(&ctx.pool).await;
    let alive = alive_hosts(mode, chunk, &local_ip, &local_mac, &mut arp, &sensitive).await;
    let (names, open_ports) = tokio::join!(hostnames(&alive, &sensitive), probes(&alive, &sensitive));

    let registry = match load_registry(ctx).await {
        Ok(r) => r,
        Err(e) => {
            tracing::error!("Error querying Asset_Hardware/Network_Exceptions during network scan: {e}");
            Registry { assets_by_mac: HashMap::new(), assets_by_ip: HashMap::new(), exceptions_by_mac: HashMap::new(), exceptions_by_ip: HashMap::new(), sorted: HashMap::new() }
        }
    };
    let host = ctx.threats.host_identity().await;
    let gateway_mac = host.gateway_mac.as_deref().map(|m| m.trim().to_uppercase()).filter(|m| !m.is_empty());
    // manual exceptions first, then this machine and the gateway, as Python merges them
    let mut exceptions_by_ip = registry.exceptions_by_ip.clone();
    let mut exceptions_by_mac = registry.exceptions_by_mac.clone();
    for ip in host.local_ips.iter().filter(|ip| !ip.trim().is_empty()) {
        exceptions_by_ip.insert(ip.trim().to_string(), json!(HOST_REASON));
    }
    for mac in host.local_macs.iter().filter(|mac| !mac.trim().is_empty()) {
        exceptions_by_mac.insert(mac.trim().to_uppercase(), json!(HOST_REASON));
    }
    if !host.gateway_ip.trim().is_empty() {
        exceptions_by_ip.insert(host.gateway_ip.trim().to_string(), json!(GATEWAY_REASON));
    }
    if let Some(mac) = &gateway_mac {
        exceptions_by_mac.insert(mac.clone(), json!(GATEWAY_REASON));
    }
    let mut local_ips = host.local_ips.clone();
    if !local_ip.is_empty() {
        local_ips.insert(local_ip.clone());
    }

    let mut devices = Vec::with_capacity(alive.len());
    for ip in &alive {
        let mac = arp.get(ip).map(|m| m.trim().to_uppercase()).unwrap_or_default();
        let hostname = names.get(ip).cloned().flatten();
        let vendor = scanner_vendor(ctx.threats.vendors(), &mac).await;
        let asset = registry.assets_by_mac.get(&mac).or_else(|| registry.assets_by_ip.get(ip));
        let is_host_server = local_ips.contains(ip) || (!mac.is_empty() && host.local_macs.contains(&mac));
        let is_default_gateway = or(
            json!(*ip == host.gateway_ip.trim()),
            gateway_mac.as_ref().map(|gw| json!(mac == *gw)).unwrap_or(Value::Null),
        );
        let is_protected = or(json!(is_host_server), is_default_gateway.clone());
        let is_manual_exception = registry.exceptions_by_mac.contains_key(&mac) || registry.exceptions_by_ip.contains_key(ip);
        let exception = exceptions_by_mac.get(&mac).or_else(|| exceptions_by_ip.get(ip));
        let is_exception = or(json!(exception.is_some()), is_protected.clone());
        let gateway = crate::py_compat::truthy(&is_default_gateway);
        let reason = if is_host_server {
            json!(HOST_REASON)
        } else if gateway {
            json!(GATEWAY_REASON)
        } else {
            exception.cloned().unwrap_or(Value::Null)
        };
        let (port_9100, port_80) = open_ports.get(ip).copied().unwrap_or((false, false));
        let (mut kind, mut name) = suggest_device_type_and_name(ip, hostname.as_deref(), &vendor, port_9100);
        // without a hostname the name is a generic "Device LAN .x", never a brand or a person's machine (session 20c)
        let shown_name = hostname
            .as_deref()
            .filter(|n| !n.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("Device LAN .{}", ip.rsplit('.').next().unwrap_or("")));
        if gateway {
            kind = "Router / Gateway".into();
            name = format!("{shown_name} (Default Gateway)");
        } else if is_host_server {
            kind = "PC Industriale / Server Omnia".into();
            name = format!("{shown_name} (Host Server Omnia)");
        }
        let shown_mac = if mac.is_empty() { PENDING_MAC.to_string() } else { mac.clone() };
        let field = |k: &str| asset.and_then(|a| a.get(k)).cloned().unwrap_or(Value::Null);
        devices.push(json!({
            "ip_address": ip,
            "mac_address": shown_mac,
            "ip": ip,
            "mac": shown_mac,
            "hostname": hostname.clone().unwrap_or_default(),
            "vendor": vendor,
            "is_registered": asset.is_some(),
            // the area a person sorted the device into, when it is IoT, OT or SNMP (no inventory row)
            "sorted_area": registry.sorted.get(&mac),
            "is_host_server": is_host_server,
            "is_default_gateway": is_default_gateway,
            "is_system_protected": is_protected,
            "is_manual_exception": is_manual_exception,
            "is_exception": is_exception,
            "exception_reason": reason,
            "registered_id": field("ID"),
            "registered_name": field("Nome"),
            "registered_dept": field("Reparto"),
            "registered_type": field("Tipo_Dispositivo"),
            "suggested_type": kind,
            "suggested_name": name,
            "is_local_host": is_host_server,
            "open_services": { "raw_printer_port_9100": port_9100, "web_management_port_80": port_80 },
            "status": "Online",
        }));
    }
    let truthy = |d: &Value, k: &str| crate::py_compat::truthy(&d[k]);
    // new: in no inventory, no exception and not sorted into IoT, OT or SNMP
    let is_new = |d: &Value| !truthy(d, "is_registered") && !truthy(d, "is_exception") && d["sorted_area"].is_null();
    devices.sort_by_key(|d| {
        let priority = if is_new(d) { 0 } else if truthy(d, "is_exception") { 2 } else { 1 };
        (priority, ip_sort_key(d["ip_address"].as_str().unwrap_or("")))
    });

    let elapsed = round(started.elapsed().as_secs_f64(), 2);
    let new_devices: Vec<&Value> = devices.iter().filter(|d| is_new(d)).collect();
    let count = |k: &str| devices.iter().filter(|d| truthy(d, k)).count();
    let (new_count, exception_count, registered_count, protected_count) =
        (new_devices.len(), count("is_exception"), count("is_registered"), count("is_system_protected"));
    let timestamp = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();

    let scan_id = match record_scan(ctx, &timestamp, trigger_type, triggered_by, target_subnet, mode, &devices, new_count, registered_count, protected_count, elapsed).await {
        Ok(id) => Some(id),
        Err(e) => {
            tracing::error!("Could not record scan history: {e}");
            None
        }
    };

    if new_count > 0 {
        let log_devices: Vec<Value> = new_devices.iter().map(|d| (*d).clone()).collect();
        let _ = tokio::task::spawn_blocking(move || write_discovery_log(log_devices)).await;
        // the banner shows what the sorting proposes (session 19h): category, confidence, area, type
        let mut shown: Vec<Value> = new_devices.iter().map(|d| (*d).clone()).collect();
        crate::hardware_triage::listing::annotate(&ctx.pool, &mut shown).await;
        ctx.hub.publish(&json!({
            "event": "new_hardware_detected",
            "data": {
                "count": new_count,
                "devices": shown,
                "scan_id": scan_id,
                "timestamp": timestamp,
                "title": format!("🔍 Rilevati {new_count} nuovi apparati da censire"),
                "message": format!("Scansione subnet {target_subnet}: rilevati dispositivi non ancora censiti."),
                "is_threat": false,
                "severity": "INFO",
            },
        }).to_string());
    }
    ctx.hub.publish(&json!({
        "event": "custom_scan_completed",
        "type": "custom_scan_completed",
        "data": {
            "status": "success",
            "scan_id": scan_id,
            "new_count": new_count,
            "total_discovered": devices.len(),
            "threats_found": false,
            "timestamp": timestamp,
            "trigger_type": trigger_type,
        },
    }).to_string());
    // Autopilot: triage of unregistered hardware and department rules, spawned
    crate::device_triage::after_scan(ctx, devices.clone(), scan_id);
    // session 15 A: IoT probes of the alive hosts, spawned (never delays or fails the scan);
    // never of a sensitive network (sessions 19b, 19e)
    let probed: Vec<Value> = devices.iter().filter(|d| !sensitive.contains(d["ip_address"].as_str().unwrap_or(""))).cloned().collect();
    crate::iot::probe::spawn_after_scan(ctx, mode, &probed);
    // the devices of a sensitive network are still labelled, from the scan's own evidence
    if probed.len() < devices.len() {
        crate::iot::probe::spawn_classify_only(ctx);
    }

    let docker = net_probe::running_in_docker();
    json!({
        "status": "success",
        "scan_id": scan_id,
        "timestamp": timestamp,
        "platform": if cfg!(windows) { "Windows" } else if docker { "Docker Container" } else { "Linux" },
        "is_docker": docker,
        "subnet": target_subnet,
        "scanned_count": chunk.host_count(),
        "total_discovered": devices.len(),
        "new_count": new_count,
        "registered_count": registered_count,
        "exception_count": exception_count,
        "protected_count": protected_count,
        "elapsed_seconds": elapsed,
        "local_ip": (!local_ip.is_empty()).then_some(&local_ip),
        "scan_mode": mode,
        "devices": devices,
    })
}

#[allow(clippy::too_many_arguments)]
async fn record_scan(
    ctx: &AppContext,
    timestamp: &str,
    trigger_type: &str,
    triggered_by: &str,
    subnet: &str,
    mode: &str,
    devices: &[Value],
    new_count: usize,
    registered_count: usize,
    protected_count: usize,
    elapsed: f64,
) -> Result<i64, sqlx::Error> {
    let mut tx = ctx.pool.begin().await?;
    sqlx::query("INSERT INTO system_settings (key, value) VALUES ('scan_last_run', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value")
        .bind(timestamp)
        .execute(&mut *tx)
        .await?;
    let id = sqlx::query(
        "INSERT INTO lan_scan_history (timestamp, trigger_type, triggered_by, subnet, scan_mode, total_hosts, new_hosts, \
         registered_hosts, protected_hosts, duration_seconds, devices_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(timestamp)
    .bind(trigger_type)
    .bind(triggered_by)
    .bind(subnet)
    .bind(mode)
    .bind(devices.len() as i64)
    .bind(new_count as i64)
    .bind(registered_count as i64)
    .bind(protected_count as i64)
    .bind(elapsed)
    .bind(crate::py_json::dumps(&devices))
    .execute(&mut *tx)
    .await?
    .last_insert_rowid();
    tx.commit().await?;
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sensitive_networks::Kind;

    fn suggest(ip: &str, host: Option<&str>, vendor: &str, port: bool) -> (String, String) {
        suggest_device_type_and_name(ip, host, vendor, port)
    }

    #[test]
    fn classification_follows_python_order() {
        assert_eq!(suggest("10.0.0.7", None, "Zebra Technologies (Stampante)", false), ("Stampante Etichette".into(), "Stampante Zebra LAN .7".into()));
        assert_eq!(suggest("10.0.0.8", None, "Netzwerkgerät (Ethernet/WLAN)", true).1, "Stampante Netzwerkgerät LAN .8");
        assert_eq!(suggest("10.0.0.9", None, "", true).1, "Stampante LAN .9", "no double space without a vendor");
        assert_eq!(suggest("10.0.0.1", None, "Netzwerkgerät (Ethernet/WLAN)", false), ("Access Point".into(), "Router Gateway LAN .1".into()));
        assert_eq!(suggest("10.0.0.9", None, "Ubiquiti UniFi (Access Point)", false).1, "Access Point UniFi .9");
        assert_eq!(suggest("10.0.0.9", Some("core-router"), "Cisco Systems (Access Point)", false).1, "Access Point Gateway .9");
        assert_eq!(suggest("10.0.0.10", None, "Honeywell Mobile (Terminale)", false).1, "Terminale Rugged LAN .10");
        assert_eq!(suggest("10.0.0.11", Some("iPhone-di-Anna"), "Netzwerkgerät (Ethernet/WLAN)", false).1, "Apple iPhone LAN .11");
        assert_eq!(suggest("10.0.0.12", None, "Raspberry Pi Foundation", false).1, "Terminale IoT LAN .12");
        assert_eq!(suggest("10.0.0.13", None, "Dell Inc. (PC Industriale)", false).1, "PC Postazione LAN .13");
        assert_eq!(suggest("10.0.0.14", None, "Netzwerkgerät (Ethernet/WLAN)", false), ("Terminale Fisso".into(), "Hardware LAN .14".into()));
        assert_eq!(suggest("fe80::1", None, "Netzwerkgerät (Ethernet/WLAN)", false).1, "Hardware LAN .X");
    }

    #[test]
    fn only_a_label_printer_maker_makes_a_label_printer() {
        let kind = |vendor: &str, host: Option<&str>, port: bool| suggest("10.0.0.30", host, vendor, port).0;
        // a printer port, a printer hostname or an office printer maker: the generic printer
        assert_eq!(kind("", None, true), "Stampante");
        assert_eq!(kind("Netzwerkgerät (Ethernet/WLAN)", None, true), "Stampante");
        assert_eq!(kind("", Some("print-srv-02"), false), "Stampante");
        assert_eq!(kind("", Some("zebra-03"), false), "Stampante", "a hostname is not evidence of the maker");
        for vendor in ["Brother Industries (Stampante)", "Epson / Seiko (Stampante)", "HP Inc. / LaserJet (Stampante)", "HP Enterprise / LaserJet (Stampante)"] {
            assert_eq!(kind(vendor, None, false), "Stampante", "{vendor}");
            assert_eq!(kind(vendor, None, true), "Stampante", "{vendor}");
        }
        assert_eq!(kind("Honeywell Mobile (Terminale)", None, true), "Stampante", "a Honeywell model is not known from the vendor");
        // a label printer maker: a label printer
        for vendor in ["Zebra Technologies (Stampante)", "SATO Corporation (Stampante)", "TSC Auto ID (Stampante)", "Citizen Systems (Stampante)", "Intermec Technologies (Stampante)"] {
            assert_eq!(kind(vendor, None, false), "Stampante Etichette", "{vendor}");
        }
        assert_eq!(kind("Datamax-O'Neil (printer)", None, true), "Stampante Etichette");
        assert_eq!(suggest("10.0.0.9", None, "", true).1, "Stampante LAN .9", "the name stays neutral");
    }

    #[test]
    fn no_subnet_given_or_detected_is_not_swept() {
        assert_eq!(target_chunk(None, None), None);
        assert_eq!(target_chunk(Some(""), None), None);
        assert_eq!(target_chunk(Some("garbage"), None), None);
        assert_eq!(target_chunk(None, Some("198.51.100.0/24".into())).map(|c| c.prefix), Some("198.51.100.".into()));
        assert_eq!(target_chunk(Some("203.0.113.0/24"), Some("198.51.100.0/24".into())).map(|c| c.label), Some("203.0.113.0/24".into()));
        let answer = network_not_detected("standard");
        assert_eq!((answer["status"].as_str(), answer["code"].as_str(), answer["total_discovered"].as_i64()), (Some("error"), Some("network_not_detected"), Some(0)));
    }

    #[tokio::test]
    async fn vendor_labels_like_python() {
        let lookup = VendorLookup::new(std::path::Path::new("/nonexistent"));
        assert_eq!(scanner_vendor(&lookup, "").await, "");
        assert_eq!(scanner_vendor(&lookup, "00-07-4d-11-22-33").await, "Zebra Technologies (Stampante)");
        assert_eq!(scanner_vendor(&lookup, "12:34:56:78:9A:BC").await, "");
        // new and old placeholders both read as "no vendor"
        for unknown in ["", "  ", "Netzwerkgerät", "Netzwerkgerät (Ethernet/WLAN)"] {
            assert!(is_unknown_vendor(unknown), "{unknown:?}");
        }
        assert!(!is_unknown_vendor("Zebra Technologies (Stampante)"));
    }

    #[test]
    fn device_rules_categorise_registry_names() {
        let category = |org: &str| DEVICE_RULES.iter().find(|(re, _)| re.is_match(org)).map(|(_, c)| *c);
        assert_eq!(category("Cisco Systems, Inc"), Some("access point"));
        assert_eq!(category("SAMSUNG ELECTRO-MECHANICS"), Some("smartphone"));
        // the access-point code still reads as one for the type suggestion
        assert_eq!(suggest("10.0.0.9", None, "NETGEAR (access point)", false).0, "Access Point");
        assert_eq!(category("Nobody Ltd"), None);
    }

    #[test]
    fn python_or_keeps_the_falsy_operand() {
        assert_eq!(or(json!(false), Value::Null), Value::Null);
        assert_eq!(or(json!(true), Value::Null), json!(true));
        assert_eq!(ip_sort_key("10.0.x.2"), vec![10, 0, 0, 2]);
    }

    #[tokio::test]
    async fn no_port_check_and_no_name_lookup_inside_a_sensitive_network() {
        for kind in [Kind::Medical, Kind::Industrial] {
            let sensitive = SensitiveNets::of(kind, &["192.0.2.0/24"]);
            let hosts = ["192.0.2.10".to_string(), "192.0.2.11".to_string()];
            let open = probes(&hosts, &sensitive).await;
            assert!(open.is_empty(), "{kind:?} hosts get no TCP check: {open:?}");
            let names = hostnames(&hosts, &sensitive).await;
            assert!(names.is_empty(), "{kind:?} hosts get no reverse DNS lookup: {names:?}");
            let (plain, gentle) = sensitive.split(hosts.iter().cloned().chain(["198.51.100.7".to_string()]));
            assert_eq!((plain.len(), gentle.len()), (1, 2), "{kind:?} hosts are pinged one at a time");
            let open = probes(&["198.51.100.7".to_string()], &sensitive).await;
            assert_eq!(open.len(), 1, "an ordinary host is still checked");
        }
    }
}
