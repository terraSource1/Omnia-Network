// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Part A: light, read-only, LAN-only probes (SSDP/UPnP, mDNS, HTTP/TLS, ports). Each answer is
//! stored with `iot::db::record_observation` (cleaned, capped); B's `classify::run` (classification + policy) runs after each run.
//!
//! When: after every active LAN scan for its alive hosts (`spawn_after_scan`, never for a passive
//! or silent scan), and once a day for the devices already in `iot_devices` (`spawn`).
//! Bounds: private addresses only (RFC 1918 / ULA), 60 s per /24, at most 8 hosts at once (4 in the
//! lite profile), one run at a time, every answer size- and time-capped (see the submodules).
//! Switches: the Admin setting `iot_probes` (default on) and `OMNIA_IOT_PROBES=off`.

pub mod http;
pub mod mdns;
pub mod ports;
pub mod ssdp;

use crate::context::AppContext;
use crate::iot::evidence;
use regex::Regex;
use serde_json::Value;
use sqlx::SqlitePool;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use tokio::sync::{Mutex, Semaphore};

/// The Admin switch in `system_settings` (`0`/`off` turns the probes off).
pub const SETTING_KEY: &str = "iot_probes";
pub const ENABLE_ENV: &str = "OMNIA_IOT_PROBES";
/// Time box of a run per /24 (or /64) among its hosts.
pub const TIME_BOX_PER_SUBNET: Duration = Duration::from_secs(60);
/// Longest run, whatever the number of subnets.
const MAX_TIME_BOX: Duration = Duration::from_secs(15 * 60);
const CONCURRENCY: usize = 8;
const LITE_CONCURRENCY: usize = 4;
const MAX_HOSTS: usize = 1024;
const LITE_MAX_HOSTS: usize = 256;
const MAX_DISCOVERY_PACKETS: usize = 512;
const LITE_MAX_DISCOVERY_PACKETS: usize = 128;
/// The daily re-probe: first run some minutes after start, then once a day; devices observed
/// recently (by a scan) are skipped.
const FIRST_DAILY_DELAY: Duration = Duration::from_secs(20 * 60);
const DAILY: Duration = Duration::from_secs(24 * 3600);
const RECENT_HOURS: i64 = 20;
/// Web ports read with `GET /` (port, TLS) when the port check found them open.
pub const WEB_PORTS: [(u16, bool); 3] = [(80, false), (8080, false), (443, true)];

/// A serial number written into free text (HP printers put it in their SSDP `SERVER`), with its label.
static SERIAL_IN_TEXT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b((?:serial[ _-]?(?:number|no|num)\.?\s*[:=#]?|(?:serial|s/?n)\s*[:=#])\s*)[A-Za-z0-9][A-Za-z0-9-]{3,}").expect("serial pattern")
});

/// One probe run at a time (a multi-subnet scan hands over one batch per /24).
static RUN_LOCK: Mutex<()> = Mutex::const_new(());

/// One host found alive by a LAN scan.
#[derive(Debug, Clone, PartialEq)]
pub struct Host {
    pub ip: String,
    pub mac: String,
}

/// One value a probe saw, before `record_observation` cleans and caps it.
#[derive(Debug, Clone, PartialEq)]
pub struct Observation {
    pub source: &'static str,
    pub key: String,
    pub value: String,
}

impl Observation {
    pub fn new(source: &'static str, key: String, value: &str) -> Self {
        Self { source, key, value: value.to_string() }
    }
}

/// The addresses a probe may contact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// Private addresses only (RFC 1918, IPv6 ULA): every production run.
    Lan,
    /// The same plus loopback: only for tests against local servers.
    LanAndLoopback,
}

impl Scope {
    pub fn allows(self, ip: IpAddr) -> bool {
        is_lan_ip(ip) || (self == Scope::LanAndLoopback && ip.is_loopback())
    }
}

/// RFC 1918 (10/8, 172.16/12, 192.168/16) or IPv6 unique local (fc00::/7).
pub fn is_lan_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00 || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_private()),
    }
}

/// Free text with any labelled serial number replaced by `[hidden]`: serials are stored only as a hash.
pub fn hide_serials(text: &str) -> String {
    SERIAL_IN_TEXT.replace_all(text, "${1}[hidden]").into_owned()
}

/// A MAC as `AA:BB:CC:DD:EE:FF`; None for anything else (empty, pending, all-zero, broadcast).
pub fn normalize_mac(raw: &str) -> Option<String> {
    let mac = raw.trim().to_ascii_uppercase().replace('-', ":");
    let parts: Vec<&str> = mac.split(':').collect();
    let valid = parts.len() == 6 && parts.iter().all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_hexdigit()));
    (valid && mac != "00:00:00:00:00:00" && mac != "FF:FF:FF:FF:FF:FF").then_some(mac)
}

/// The hosts a run may probe: a valid MAC, an address within `scope`, each address once, at most `max`.
pub fn lan_targets(hosts: &[Host], scope: Scope, max: usize) -> Vec<(IpAddr, String)> {
    let mut seen = HashSet::new();
    let mut targets = Vec::new();
    for host in hosts {
        let (Ok(ip), Some(mac)) = (host.ip.trim().parse::<IpAddr>(), normalize_mac(&host.mac)) else { continue };
        if !scope.allows(ip) {
            tracing::debug!("IoT probe refused for {ip}: not a private LAN address");
            continue;
        }
        if seen.insert(ip) {
            targets.push((ip, mac));
            if targets.len() >= max {
                break;
            }
        }
    }
    targets
}

/// The time box of a run: `TIME_BOX_PER_SUBNET` per distinct /24 (IPv4) or /64 (IPv6), capped.
pub fn time_box(targets: &[(IpAddr, String)]) -> Duration {
    let subnets: HashSet<Vec<u16>> = targets
        .iter()
        .map(|(ip, _)| match ip {
            IpAddr::V4(v4) => v4.octets()[..3].iter().map(|&o| o as u16).collect(),
            IpAddr::V6(v6) => v6.segments()[..4].to_vec(),
        })
        .collect();
    (TIME_BOX_PER_SUBNET * subnets.len().max(1) as u32).min(MAX_TIME_BOX)
}

/// What a run does: production uses `Plan::lan`; tests narrow it to loopback servers.
#[derive(Debug, Clone)]
pub struct Plan {
    pub scope: Scope,
    /// SSDP search and mDNS query: multicast from the scanning interface, and directly to each host.
    pub discovery: bool,
    /// The ports the direct queries go to (1900 and 5353; tests use local servers).
    pub ssdp_port: u16,
    pub mdns_port: u16,
    pub ports: Vec<u16>,
    pub web_ports: Vec<(u16, bool)>,
    pub concurrency: usize,
    pub max_hosts: usize,
    pub max_discovery_packets: usize,
}

impl Plan {
    pub fn lan(lite: bool) -> Self {
        Self {
            scope: Scope::Lan,
            discovery: true,
            ssdp_port: 1900,
            mdns_port: 5353,
            ports: evidence::PROBE_PORTS.to_vec(),
            web_ports: WEB_PORTS.to_vec(),
            concurrency: if lite { LITE_CONCURRENCY } else { CONCURRENCY },
            max_hosts: if lite { LITE_MAX_HOSTS } else { MAX_HOSTS },
            max_discovery_packets: if lite { LITE_MAX_DISCOVERY_PACKETS } else { MAX_DISCOVERY_PACKETS },
        }
    }
}

/// Whether the environment allows the probes (`OMNIA_IOT_PROBES=off` forbids them).
pub fn env_enabled() -> bool {
    crate::util_parse::switch_is_on(std::env::var(ENABLE_ENV).ok().as_deref())
}

/// The environment switch and the Admin setting `iot_probes` (missing = on).
pub async fn enabled(pool: &SqlitePool) -> bool {
    env_enabled() && crate::util_parse::switch_is_on(crate::snmp::store::get_setting(pool, SETTING_KEY).await.as_deref())
}

#[derive(Default)]
struct Discovery {
    ssdp: HashMap<IpAddr, ssdp::Answer>,
    mdns: HashMap<IpAddr, mdns::Found>,
}

async fn discover(plan: &Plan, local_ip: Option<Ipv4Addr>) -> Discovery {
    let Some(local_ip) = local_ip.filter(|ip| plan.discovery && plan.scope.allows(IpAddr::V4(*ip))) else {
        return Discovery::default();
    };
    let (ssdp, mdns) = tokio::join!(
        ssdp::search(local_ip, plan.scope, plan.max_discovery_packets),
        mdns::query(local_ip, plan.scope, plan.max_discovery_packets)
    );
    Discovery { ssdp, mdns }
}

/// Ports stored as open for `mac` by an earlier run.
async fn previously_open(pool: &SqlitePool, mac: &str) -> Vec<u16> {
    let rows: Vec<(String, String)> = sqlx::query_as("SELECT key, value FROM iot_observations WHERE mac = ? AND source = ?")
        .bind(mac)
        .bind(evidence::PORTS)
        .fetch_all(pool)
        .await
        .unwrap_or_default();
    ports::parse_open(rows.iter().map(|(k, v)| (k.as_str(), v.as_str())))
}

/// The direct SSDP / mDNS answers of one host, asked only when the multicast round heard nothing
/// from it (a host firewall may have dropped those answers). Both wait at most `UNICAST_WAIT`, together.
async fn ask_directly(discovery: &Discovery, plan: &Plan, ip: IpAddr) -> (Option<ssdp::Answer>, Option<mdns::Found>) {
    if !plan.discovery {
        return (None, None);
    }
    let ssdp = async {
        match discovery.ssdp.contains_key(&ip) {
            true => None,
            false => ssdp::search_unicast((ip, plan.ssdp_port).into(), plan.scope, ssdp::UNICAST_WAIT).await,
        }
    };
    let mdns = async {
        match discovery.mdns.contains_key(&ip) {
            true => None,
            false => mdns::query_unicast((ip, plan.mdns_port).into(), plan.scope, ssdp::UNICAST_WAIT).await,
        }
    };
    tokio::join!(ssdp, mdns)
}

/// Everything one host says, in the order it is stored.
async fn probe_one(client: Option<&reqwest::Client>, discovery: &Discovery, plan: &Plan, ip: IpAddr, previously: &[u16]) -> Vec<Observation> {
    let (open, (direct_ssdp, direct_mdns)) = tokio::join!(ports::open_ports(ip, &plan.ports, plan.scope), ask_directly(discovery, plan, ip));
    let mut out = ports::observations(&open, previously);
    if let Some(answer) = discovery.ssdp.get(&ip).cloned().or(direct_ssdp) {
        let description = match client {
            Some(client) => ssdp::describe(client, &answer, ip, plan.scope).await,
            None => None,
        };
        out.extend(ssdp::observations(&answer, description.as_ref()));
    }
    if let Some(found) = discovery.mdns.get(&ip).cloned().or(direct_mdns) {
        out.extend(mdns::observations(&found));
    }
    if let Some(client) = client {
        let mut pages = Vec::new();
        for &(port, tls) in plan.web_ports.iter().filter(|(port, _)| open.contains(port)) {
            if let Some(page) = http::get_root(client, ip, port, tls, plan.scope).await {
                pages.push(page);
            }
        }
        out.extend(http::observations(&pages));
    }
    out
}

/// Placeholders devices send instead of a value (`Server: null`); stored as nothing at all.
const PLACEHOLDERS: [&str; 8] = ["null", "(null)", "nil", "none", "undefined", "n/a", "na", "-"];

/// False for a value that says nothing: empty after cleaning, or a placeholder such as `null`.
pub fn has_value(raw: &str) -> bool {
    let cleaned = evidence::clean(raw);
    !cleaned.is_empty() && !PLACEHOLDERS.iter().any(|p| cleaned.eq_ignore_ascii_case(p))
}

async fn store(pool: &SqlitePool, mac: &str, ip: IpAddr, observations: &[Observation]) {
    let ip = ip.to_string();
    for o in observations.iter().filter(|o| has_value(&o.value)) {
        let value = if o.key == "serial_hash" { o.value.clone() } else { hide_serials(&o.value) };
        if let Err(e) = crate::iot::db::record_observation(pool, mac, &ip, o.source, &o.key, &value).await {
            tracing::warn!("IoT observation of {mac} not stored: {e}");
            return;
        }
    }
}

/// Probes `hosts` with `plan` and stores what they say; returns how many hosts were probed in the
/// time box. `local_ip` is the scanning interface (multicast discovery); None skips discovery.
pub async fn probe_hosts(pool: &SqlitePool, hosts: Vec<Host>, plan: &Plan, local_ip: Option<Ipv4Addr>) -> usize {
    let mut targets = lan_targets(&hosts, plan.scope, plan.max_hosts);
    if targets.is_empty() {
        return 0;
    }
    let budget = time_box(&targets);
    let probed = Arc::new(AtomicUsize::new(0));
    let run = {
        let probed = probed.clone();
        async move {
            let discovery = Arc::new(discover(plan, local_ip).await);
            // hosts that answered the discovery first: they say the most
            targets.sort_by_key(|(ip, _)| !(discovery.ssdp.contains_key(ip) || discovery.mdns.contains_key(ip)));
            let client = http::client().map(Arc::new);
            let plan = Arc::new(plan.clone());
            let slots = Arc::new(Semaphore::new(plan.concurrency.max(1)));
            let mut tasks = tokio::task::JoinSet::new();
            for (ip, mac) in targets {
                let (pool, plan, discovery, client, slots, probed) =
                    (pool.clone(), plan.clone(), discovery.clone(), client.clone(), slots.clone(), probed.clone());
                tasks.spawn(async move {
                    let Ok(_slot) = slots.acquire_owned().await else { return };
                    let previously = previously_open(&pool, &mac).await;
                    let observations = probe_one(client.as_deref(), &discovery, &plan, ip, &previously).await;
                    store(&pool, &mac, ip, &observations).await;
                    probed.fetch_add(1, Ordering::Relaxed);
                });
            }
            while tasks.join_next().await.is_some() {}
        }
    };
    if tokio::time::timeout(budget, run).await.is_err() {
        tracing::info!("IoT probes stopped by the time box ({} s)", budget.as_secs());
    }
    probed.load(Ordering::Relaxed)
}

async fn local_ipv4() -> Option<Ipv4Addr> {
    let (local_ip, _) = tokio::task::spawn_blocking(crate::net_probe::local_ip_and_subnet).await.ok()?;
    local_ip?.parse().ok()
}

/// One production run: switches, the run lock, the probes, then the classification.
async fn run(ctx: &AppContext, hosts: Vec<Host>, why: &str) -> usize {
    if hosts.is_empty() || crate::threats::is_test_env() || !enabled(&ctx.pool).await {
        return 0;
    }
    let _one_run = RUN_LOCK.lock().await;
    let plan = Plan::lan(ctx.settings.lite);
    let probed = probe_hosts(&ctx.pool, hosts, &plan, local_ipv4().await).await;
    tracing::info!("IoT probes ({why}): {probed} hosts probed");
    if probed > 0 {
        // classification plus the policy threats right away (B's `run` logs its own errors)
        crate::iot::classify::run(ctx).await;
    }
    probed
}

/// Probes the alive hosts of a finished LAN scan (called once from `network_scanner`); returns how
/// many hosts were probed. Never fails the scan: errors are logged.
pub async fn run_after_scan(ctx: &AppContext, hosts: Vec<Host>) -> usize {
    run(ctx, hosts, "after a LAN scan").await
}

/// Classification without probes, for the devices of a scan that are never probed (sensitive
/// networks, sessions 19b and 19e): the OUI vendor and the hostname of the scan are their only evidence.
pub fn spawn_classify_only(ctx: &AppContext) {
    if crate::threats::is_test_env() {
        return;
    }
    let ctx = ctx.clone();
    tokio::spawn(async move {
        if !enabled(&ctx.pool).await {
            return;
        }
        let _one_run = RUN_LOCK.lock().await;
        crate::iot::classify::run(&ctx).await;
    });
}

/// The hosts of a scan result worth probing: every device but this server, with a real MAC.
pub fn hosts_of_scan(devices: &[Value]) -> Vec<Host> {
    devices
        .iter()
        .filter(|d| !d["is_host_server"].as_bool().unwrap_or(false))
        .filter_map(|d| Some(Host { ip: d["ip_address"].as_str()?.to_string(), mac: d["mac_address"].as_str()?.to_string() }))
        .filter(|h| normalize_mac(&h.mac).is_some())
        .collect()
}

/// The scanner's hook: probes the scan's hosts in the background (the scan neither waits nor
/// fails). A passive or silent scan sends nothing, so it starts no probes either.
pub fn spawn_after_scan(ctx: &AppContext, mode: &str, devices: &[Value]) {
    if mode == "passive" || mode == "silent" {
        return;
    }
    let hosts = hosts_of_scan(devices);
    if hosts.is_empty() {
        return;
    }
    let ctx = ctx.clone();
    tokio::spawn(async move {
        run_after_scan(&ctx, hosts).await;
    });
}

/// The known devices due for the daily re-probe: in `iot_devices`, not observed in the last
/// `RECENT_HOURS`, and not answering for another MAC in the neighbour table (a reused address).
async fn known_hosts(pool: &SqlitePool) -> Vec<Host> {
    if !crate::iot::db::schema_present(pool).await.unwrap_or(false) {
        return Vec::new();
    }
    let recent = (chrono::Utc::now() - chrono::Duration::hours(RECENT_HOURS)).format("%Y-%m-%dT%H:%M:%SZ").to_string();
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT mac, ip FROM iot_devices WHERE ip != '' AND mac NOT IN \
         (SELECT mac FROM iot_observations WHERE observed_at >= ?) ORDER BY mac LIMIT ?",
    )
    .bind(&recent)
    .bind(MAX_HOSTS as i64)
    .fetch_all(pool)
    .await
    .unwrap_or_else(|e| {
        tracing::warn!("known IoT devices unreadable: {e}");
        Vec::new()
    });
    let arp = crate::net_probe::read_arp_table().await;
    rows.into_iter()
        .filter(|(mac, ip)| arp.get(ip).and_then(normalize_mac).map_or(true, |seen| Some(seen) == normalize_mac(mac)))
        .map(|(mac, ip)| Host { ip, mac })
        .collect()
}

/// The daily re-probe of the devices already in `iot_devices`; returns how many hosts were probed.
pub async fn probe_known_devices(ctx: &AppContext) -> usize {
    if crate::threats::is_test_env() || !enabled(&ctx.pool).await {
        return 0;
    }
    // never a host of a sensitive (medical or industrial) network (sessions 19b, 19e)
    let sensitive = crate::sensitive_networks::load(&ctx.pool).await;
    let hosts = known_hosts(&ctx.pool).await.into_iter().filter(|h| !sensitive.contains(&h.ip)).collect();
    run(ctx, hosts, "daily re-probe").await
}

/// Starts the daily re-probe (not in test runs, not with `OMNIA_IOT_PROBES=off`).
pub fn spawn(ctx: AppContext) {
    if crate::threats::is_test_env() || !env_enabled() {
        tracing::info!("IoT probes are off");
        return;
    }
    tokio::spawn(async move {
        tokio::time::sleep(FIRST_DAILY_DELAY).await;
        loop {
            probe_known_devices(&ctx).await;
            tokio::time::sleep(DAILY).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    #[test]
    fn only_private_lan_addresses_are_allowed() {
        for ip in ["10.1.2.3", "172.16.0.9", "172.31.255.1", "192.168.1.20", "fd12:3456::1"] {
            assert!(is_lan_ip(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["8.8.8.8", "172.32.0.1", "100.64.0.1", "169.254.1.1", "127.0.0.1", "224.0.0.251", "2001:db8::1", "fe80::1", "::1"] {
            assert!(!is_lan_ip(ip.parse().unwrap()), "{ip}");
        }
        assert!(Scope::LanAndLoopback.allows(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(!Scope::Lan.allows("127.0.0.1".parse().unwrap()));
    }

    #[test]
    fn macs_are_normalized_and_placeholders_dropped() {
        assert_eq!(normalize_mac("aa-bb-cc-dd-ee-0f").as_deref(), Some("AA:BB:CC:DD:EE:0F"));
        for bad in ["", "N/D (Pending ARP)", "00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "aa:bb:cc:dd:ee", "aa:bb:cc:dd:ee:gg"] {
            assert_eq!(normalize_mac(bad), None, "{bad}");
        }
    }

    #[test]
    fn targets_keep_lan_hosts_once_and_respect_the_cap() {
        let host = |ip: &str, mac: &str| Host { ip: ip.into(), mac: mac.into() };
        let hosts = [
            host("192.168.1.10", "aa:bb:cc:dd:ee:01"),
            host("8.8.8.8", "aa:bb:cc:dd:ee:02"),
            host("192.168.1.10", "aa:bb:cc:dd:ee:03"),
            host("192.168.1.11", "N/D (Pending ARP)"),
            host("10.0.0.5", "aa:bb:cc:dd:ee:05"),
        ];
        let targets = lan_targets(&hosts, Scope::Lan, 10);
        assert_eq!(targets, vec![("192.168.1.10".parse().unwrap(), "AA:BB:CC:DD:EE:01".into()), ("10.0.0.5".parse().unwrap(), "AA:BB:CC:DD:EE:05".into())]);
        assert_eq!(lan_targets(&hosts, Scope::Lan, 1).len(), 1);
    }

    #[test]
    fn the_time_box_grows_per_subnet_and_is_capped() {
        let t = |ips: &[&str]| time_box(&ips.iter().map(|ip| (ip.parse().unwrap(), String::new())).collect::<Vec<_>>());
        assert_eq!(t(&["192.168.1.2", "192.168.1.3"]), TIME_BOX_PER_SUBNET);
        assert_eq!(t(&["192.168.1.2", "192.168.2.3"]), TIME_BOX_PER_SUBNET * 2);
        let many: Vec<String> = (0..100).map(|n| format!("10.0.{n}.1")).collect();
        assert_eq!(t(&many.iter().map(String::as_str).collect::<Vec<_>>()), MAX_TIME_BOX);
    }

    #[test]
    fn serial_numbers_in_free_text_are_hidden() {
        let hp = "HP HTTP Server; HP OfficeJet Pro 9010 series - 1KR53A; Serial Number: TH9AB12345; Built:Thu Mar 18, 2021";
        assert_eq!(hide_serials(hp), "HP HTTP Server; HP OfficeJet Pro 9010 series - 1KR53A; Serial Number: [hidden]; Built:Thu Mar 18, 2021");
        assert_eq!(hide_serials("Cam S/N=DS2CD1234X model"), "Cam S/N=[hidden] model");
        assert_eq!(hide_serials("serialNo: 00ab12cd"), "serialNo: [hidden]");
        assert_eq!(hide_serials("Linux/3.8 UPnP/1.0 serial port"), "Linux/3.8 UPnP/1.0 serial port");
    }

    #[test]
    fn empty_and_placeholder_values_say_nothing() {
        for nothing in ["", "   ", "null", "NULL", " (null) ", "None", "undefined", "n/a", "-", "\u{202E}\n"] {
            assert!(!has_value(nothing), "{nothing:?}");
        }
        for value in ["nginx", "Null Modem Box", "0", "open", "closed"] {
            assert!(has_value(value), "{value}");
        }
    }

    #[test]
    fn lite_plan_is_smaller() {
        let (full, lite) = (Plan::lan(false), Plan::lan(true));
        assert_eq!(full.concurrency, 8);
        assert!(lite.concurrency < full.concurrency && lite.max_hosts < full.max_hosts);
        assert_eq!(full.scope, Scope::Lan);
    }

    #[test]
    fn scan_results_give_hosts_but_not_this_server_or_pending_macs() {
        let devices = vec![
            serde_json::json!({"ip_address": "192.168.1.5", "mac_address": "AA:BB:CC:DD:EE:01", "is_host_server": false}),
            serde_json::json!({"ip_address": "192.168.1.6", "mac_address": "AA:BB:CC:DD:EE:02", "is_host_server": true}),
            serde_json::json!({"ip_address": "192.168.1.7", "mac_address": "N/D (Pending ARP)", "is_host_server": false}),
        ];
        assert_eq!(hosts_of_scan(&devices), vec![Host { ip: "192.168.1.5".into(), mac: "AA:BB:CC:DD:EE:01".into() }]);
    }
}
