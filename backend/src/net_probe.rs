// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! System-level probes shared by the pinger and the LAN scanner, done the way
//! src/core/network_monitor.py and src/core/network_scanner.py do them: the system
//! `ping` program (no raw sockets, so no root), plain TCP connects that send no data,
//! and the kernel's ARP / neighbour tables.
//!
//! A target reaches `ping` only as its own argument, after `--`, and only when it reads
//! as an IPv4 address or a hostname, so stored or typed text can never become an option.
//!
//! The OS-specific facts come from `crate::platform`. Linux keeps its richer readers here
//! (`/proc/net/arp` without the completeness filter, `ip neigh` states, `arp -a`); on Windows
//! and macOS the platform neighbour table stands in for all of them.

use crate::platform;
use regex::Regex;
use std::collections::HashMap;
use std::net::{Ipv4Addr, UdpSocket};
use std::process::Stdio;
use std::sync::LazyLock;
use std::time::{Duration, Instant};
use tokio::process::Command;

/// Tests and diagnostics: read the neighbour table from this file (the format of
/// /proc/net/arp) instead of asking the kernel. `ip neigh` and `arp -a` are skipped then.
pub const ARP_TABLE_FILE_ENV: &str = "OMNIA_ARP_TABLE_FILE";
const PROC_ARP: &str = "/proc/net/arp";
const ZERO_MAC: &str = "00:00:00:00:00:00";

static HOSTNAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$").unwrap()
});
static ARP_A_LINE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\s+([0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-][0-9a-fA-F]{2})").unwrap()
});

/// IP -> MAC in first-seen order, like the Python dicts these tables were.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ArpTable {
    entries: Vec<(String, String)>,
    index: HashMap<String, usize>,
}

impl ArpTable {
    pub fn insert(&mut self, ip: String, mac: String) {
        match self.index.get(&ip) {
            Some(&at) => self.entries[at].1 = mac,
            None => {
                self.index.insert(ip.clone(), self.entries.len());
                self.entries.push((ip, mac));
            }
        }
    }

    pub fn get(&self, ip: &str) -> Option<&str> {
        self.index.get(ip).map(|&at| self.entries[at].1.as_str())
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.entries.iter().map(|(ip, mac)| (ip.as_str(), mac.as_str()))
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// One entry of `ip neigh show`, as `get_kernel_neighbor_states` reads it.
#[derive(Debug, Clone, PartialEq)]
pub struct Neighbour {
    pub active: bool,
    pub mac: Option<String>,
    pub state: String,
}

fn stub_file() -> Option<std::ffi::OsString> {
    std::env::var_os(ARP_TABLE_FILE_ENV)
}

fn proc_arp_text() -> Option<String> {
    std::fs::read_to_string(stub_file().unwrap_or_else(|| PROC_ARP.into())).ok()
}

/// Runs a program with a deadline; stdout as text, or None if it fails or takes too long.
async fn command_output(program: &str, args: &[&str], deadline: Duration) -> Option<String> {
    let child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .ok()?;
    match tokio::time::timeout(deadline, child.wait_with_output()).await {
        Ok(Ok(out)) => Some(String::from_utf8_lossy(&out.stdout).into_owned()),
        _ => None,
    }
}

/// `/proc/net/arp` rows with a MAC; `colon_only` also drops MACs without ':' (the scanner's rule).
fn parse_proc_arp(text: &str, colon_only: bool) -> ArpTable {
    let mut table = ArpTable::default();
    for line in text.lines().skip(1) {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 4 {
            let mac = parts[3].to_uppercase();
            if mac != ZERO_MAC && (!colon_only || mac.contains(':')) {
                table.insert(parts[0].to_string(), mac);
            }
        }
    }
    table
}

/// The kernel table: `/proc/net/arp` on Linux (or the stub file anywhere), else the platform's.
fn base_table(colon_only: bool) -> ArpTable {
    if cfg!(target_os = "linux") || stub_file().is_some() {
        return proc_arp_text().map(|t| parse_proc_arp(&t, colon_only)).unwrap_or_default();
    }
    let mut table = ArpTable::default();
    for entry in platform::arp_table() {
        table.insert(entry.ip.to_string(), entry.mac.to_uppercase());
    }
    table
}

/// The pinger's passive read (`NetworkMonitor.read_arp_table`): no packet is sent.
pub async fn read_arp_table() -> ArpTable {
    tokio::task::spawn_blocking(|| base_table(false)).await.unwrap_or_default()
}

fn parse_ip_neigh_for_scanner(output: &str, table: &mut ArpTable) {
    for line in output.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 5 && parts[1] == "dev" && parts[3] == "lladdr" {
            let mac = parts[4].to_uppercase();
            if mac != ZERO_MAC && mac.contains(':') {
                table.insert(parts[0].to_string(), mac);
            }
        }
    }
}

fn parse_arp_a(output: &str, table: &mut ArpTable) {
    for m in ARP_A_LINE.captures_iter(output) {
        let mac = m[2].replace('-', ":").to_uppercase();
        if mac != ZERO_MAC && !mac.starts_with("FF:FF:FF") {
            table.insert(m[1].to_string(), mac);
        }
    }
}

/// The scanner's table (`get_arp_table`): /proc/net/arp, then `ip neigh show`, then `arp -a`
/// (Linux; elsewhere the platform table alone).
pub async fn scanner_arp_table() -> ArpTable {
    let mut table = tokio::task::spawn_blocking(|| base_table(true)).await.unwrap_or_default();
    if stub_file().is_some() || !cfg!(target_os = "linux") {
        return table;
    }
    if let Some(out) = command_output("ip", &["neigh", "show"], Duration::from_secs(2)).await {
        parse_ip_neigh_for_scanner(&out, &mut table);
    }
    if let Some(out) = command_output("arp", &["-a"], Duration::from_secs(2)).await {
        parse_arp_a(&out, &mut table);
    }
    table
}

fn parse_neighbour_states(output: &str) -> HashMap<String, Neighbour> {
    let mut states = HashMap::new();
    for line in output.lines() {
        let line = line.trim();
        let parts: Vec<&str> = line.split_whitespace().collect();
        let Some(ip) = parts.first() else { continue };
        if ip.contains(':') {
            continue;
        }
        if line.contains("FAILED") || line.contains("INCOMPLETE") {
            states.insert(ip.to_string(), Neighbour { active: false, mac: None, state: "FAILED".into() });
        } else if let Some(at) = parts.iter().position(|p| *p == "lladdr") {
            if at + 1 < parts.len() {
                let state = if parts.len() > at + 2 { parts[parts.len() - 1].to_uppercase() } else { "REACHABLE".into() };
                let active = ["REACHABLE", "STALE", "DELAY", "PROBE", "PERMANENT"].contains(&state.as_str());
                states.insert(ip.to_string(), Neighbour { active, mac: Some(parts[at + 1].to_uppercase()), state });
            }
        }
    }
    states
}

/// A stub table has no neighbour states: complete entries (flag 0x2) count as REACHABLE.
fn stub_neighbour_states(text: &str) -> HashMap<String, Neighbour> {
    let mut states = HashMap::new();
    for line in text.lines().skip(1) {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 4 {
            continue;
        }
        let flags = u32::from_str_radix(parts[2].trim_start_matches("0x"), 16).unwrap_or(0);
        let mac = parts[3].to_uppercase();
        let neighbour = if flags & 0x2 != 0 && mac != ZERO_MAC {
            Neighbour { active: true, mac: Some(mac), state: "REACHABLE".into() }
        } else {
            Neighbour { active: false, mac: None, state: "FAILED".into() }
        };
        states.insert(parts[0].to_string(), neighbour);
    }
    states
}

/// Layer-2 reachability from the kernel (`ip neigh show`), for phones asleep on Wi-Fi.
pub async fn kernel_neighbours() -> HashMap<String, Neighbour> {
    if let Some(path) = stub_file() {
        return std::fs::read_to_string(path).map(|t| stub_neighbour_states(&t)).unwrap_or_default();
    }
    if !cfg!(target_os = "linux") {
        // the platform table holds complete entries only: each one answered recently
        let entries = tokio::task::spawn_blocking(platform::arp_table).await.unwrap_or_default();
        return entries
            .into_iter()
            .map(|e| (e.ip.to_string(), Neighbour { active: true, mac: Some(e.mac.to_uppercase()), state: "REACHABLE".into() }))
            .collect();
    }
    command_output("ip", &["neigh", "show"], Duration::from_secs(1))
        .await
        .map(|out| parse_neighbour_states(&out))
        .unwrap_or_default()
}

/// An IPv4 address or a DNS hostname: never empty, never starting with '-'.
pub fn is_ping_target(target: &str) -> bool {
    target.parse::<Ipv4Addr>().is_ok() || (target.len() <= 253 && HOSTNAME.is_match(target))
}

/// One echo request; the round trip in ms (on Linux the `ping` process included, as Python
/// measures it). An address goes to `platform::ping`, a host name to `ping_name`.
async fn ping_once(target: &str, deadline: Duration) -> Option<f64> {
    if !is_ping_target(target) {
        return None;
    }
    let rtt = match target.parse::<Ipv4Addr>() {
        Ok(ip) => platform::ping(ip, deadline).await,
        Err(_) => ping_name(target, deadline).await,
    };
    rtt.map(|rtt| crate::py_compat::round(rtt.as_secs_f64() * 1000.0, 1))
}

/// Linux: `ping -c 1 -W 1 -- <name>` (ping resolves the name), killed after `deadline`.
#[cfg(target_os = "linux")]
async fn ping_name(name: &str, deadline: Duration) -> Option<Duration> {
    let started = Instant::now();
    let mut child = Command::new("ping")
        .args(["-c", "1", "-W", "1", "--", name])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .ok()?;
    match tokio::time::timeout(deadline, child.wait()).await {
        Ok(Ok(status)) if status.success() => Some(started.elapsed()),
        _ => None,
    }
}

/// Elsewhere: the name's first IPv4 address, then `platform::ping`, all within `deadline`.
#[cfg(not(target_os = "linux"))]
async fn ping_name(name: &str, deadline: Duration) -> Option<Duration> {
    let started = Instant::now();
    let lookup = tokio::net::lookup_host((name, 0));
    let address = tokio::time::timeout(deadline, lookup).await.ok()?.ok()?.find_map(|a| match a.ip() {
        std::net::IpAddr::V4(ip) => Some(ip),
        std::net::IpAddr::V6(_) => None,
    })?;
    let left = deadline.checked_sub(started.elapsed())?;
    platform::ping(address, left).await.map(|_| started.elapsed())
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PingOutcome {
    pub online: bool,
    pub rtt_ms: f64,
}

const PING_DEADLINE: Duration = Duration::from_millis(800);
const PING_RETRY_PAUSE: Duration = Duration::from_millis(100);

/// The pinger's check (`NetworkMonitor.ping_host`): two tries of 0.8 s, 100 ms apart.
/// Empty, 0.0.0.0 and 127.0.0.1 are offline without sending anything, as in Python.
pub async fn ping_host(ip: &str) -> PingOutcome {
    let offline = PingOutcome { online: false, rtt_ms: 0.0 };
    if ["", "0.0.0.0", "127.0.0.1"].contains(&ip.trim()) {
        return offline;
    }
    if let Some(rtt_ms) = ping_once(ip, PING_DEADLINE).await {
        return PingOutcome { online: true, rtt_ms };
    }
    tokio::time::sleep(PING_RETRY_PAUSE).await;
    match ping_once(ip, PING_DEADLINE).await {
        Some(rtt_ms) => PingOutcome { online: true, rtt_ms },
        None => offline,
    }
}

/// The scanner's sweep ping (`ping_ip`): one try, 1.2 s.
pub async fn sweep_ping(ip: &str) -> bool {
    ping_once(ip, Duration::from_millis(1200)).await.is_some()
}

/// A TCP handshake, closed at once without sending data.
pub async fn tcp_port_open(ip: &str, port: u16, deadline: Duration) -> bool {
    matches!(tokio::time::timeout(deadline, tokio::net::TcpStream::connect((ip, port))).await, Ok(Ok(_)))
}

/// The pinger's read-only service check (`check_service_port`): (status, detail). The status is
/// the stored code ("Aktiv" / "Inaktiv" / "N/A", compared elsewhere); the detail is language-neutral
/// ("Port 9100/tcp open"), translated by the UI from the port. The type words only pick the port.
pub async fn check_service_port(ip: &str, device_type: &str) -> (String, String) {
    let kind = device_type.to_lowercase();
    let has = |words: &[&str]| words.iter().any(|w| kind.contains(w));
    let port = if has(&["stampante", "drucker", "printer", "zebra"]) {
        9100
    } else if has(&["terminale", "rugged", "muletto", "pc"]) {
        3389
    } else if has(&["access point", "switch", "router"]) {
        80
    } else {
        return ("N/A".into(), "ICMP Ping".into());
    };
    if ["", "0.0.0.0"].contains(&ip.trim()) {
        return ("N/A".into(), "ICMP Ping".into());
    }
    service_result(port, tcp_port_open(ip, port, Duration::from_millis(350)).await)
}

/// The stored (status, detail) of one port check.
fn service_result(port: u16, open: bool) -> (String, String) {
    if open {
        ("Aktiv".into(), format!("Port {port}/tcp open"))
    } else {
        ("Inaktiv".into(), format!("Port {port}/tcp closed"))
    }
}

/// Reverse DNS of an IPv4 address (`socket.gethostbyaddr`), given up after `deadline`.
pub async fn reverse_lookup(ip: &str, deadline: Duration) -> Option<String> {
    let address: Ipv4Addr = ip.parse().ok()?;
    let lookup = tokio::task::spawn_blocking(move || platform::reverse_dns(address));
    tokio::time::timeout(deadline, lookup).await.ok()?.ok()?
}

/// This machine's address on the LAN and its /24 (`get_local_ip_and_subnet`), each `None` when
/// it is not detected: no address is ever assumed. `LAN_SUBNET` / `HOST_SUBNET` override the
/// subnet (for containers on a bridge network).
pub fn local_ip_and_subnet() -> (Option<String>, Option<String>) {
    let local_ip = UdpSocket::bind("0.0.0.0:0")
        .and_then(|s| s.connect("8.8.8.8:80").map(|_| s))
        .and_then(|s| s.local_addr())
        .map(|a| a.ip().to_string())
        .ok()
        .or_else(hostname_address);
    // `os.environ.get("LAN_SUBNET") or os.environ.get("HOST_SUBNET")`: an empty LAN_SUBNET falls through
    let env_subnet = ["LAN_SUBNET", "HOST_SUBNET"].iter().find_map(|name| std::env::var(name).ok().filter(|v| !v.is_empty()));
    ip_and_subnet(local_ip, env_subnet)
}

/// The /24 of the configured subnet, else of the local IPv4 address, else `None`.
fn ip_and_subnet(local_ip: Option<String>, env_subnet: Option<String>) -> (Option<String>, Option<String>) {
    let slash_24 = |address: &str| {
        let parts: Vec<&str> = address.split('/').next().unwrap_or("").split('.').collect();
        let octets_ok = parts.iter().take(3).all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()));
        (parts.len() >= 3 && octets_ok).then(|| format!("{}.{}.{}.0/24", parts[0], parts[1], parts[2]))
    };
    let from_ip = local_ip.as_deref().filter(|ip| ip.parse::<Ipv4Addr>().is_ok()).and_then(slash_24);
    let subnet = env_subnet.as_deref().and_then(slash_24).or(from_ip);
    (local_ip, subnet)
}

fn hostname_address() -> Option<String> {
    use std::net::ToSocketAddrs;
    (platform::hostname().as_str(), 0).to_socket_addrs().ok()?.find(|a| a.is_ipv4()).map(|a| a.ip().to_string())
}

/// This machine's MAC elsewhere: the first interface MAC the platform lists.
#[cfg(not(target_os = "linux"))]
pub async fn local_mac() -> Option<String> {
    let macs = tokio::task::spawn_blocking(platform::interface_macs).await.unwrap_or_default();
    macs.into_iter().next().map(|(_, mac)| mac.to_uppercase())
}

/// This machine's MAC as Python's `uuid.getnode()` finds it on Linux: the first
/// interface with an IPv4 address and a non-zero hardware address.
#[cfg(target_os = "linux")]
pub async fn local_mac() -> Option<String> {
    let out = command_output("ip", &["-o", "-4", "addr", "show"], Duration::from_secs(2)).await?;
    let mut seen = Vec::new();
    for line in out.lines() {
        let Some(name) = line.split_whitespace().nth(1) else { continue };
        if seen.contains(&name) || name.contains('/') || name.contains("..") {
            continue;
        }
        seen.push(name);
        if let Ok(mac) = std::fs::read_to_string(format!("/sys/class/net/{name}/address")) {
            let mac = mac.trim().to_uppercase();
            if mac.len() == 17 && mac != ZERO_MAC {
                return Some(mac);
            }
        }
    }
    None
}

/// `is_running_in_docker`
pub fn running_in_docker() -> bool {
    if std::path::Path::new("/.dockerenv").exists() || std::env::var("DOCKER_CONTAINER").as_deref() == Ok("1") {
        return true;
    }
    std::fs::read_to_string("/proc/1/cgroup")
        .map(|c| c.contains("docker") || c.contains("containerd") || c.contains("kubepods"))
        .unwrap_or(false)
}

/// Runs futures concurrently (each as a task) and returns their outputs in order.
pub async fn join_all_ordered<F>(futures: impl Iterator<Item = F>) -> Vec<F::Output>
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    let handles: Vec<_> = futures.map(tokio::spawn).collect();
    let mut out = Vec::with_capacity(handles.len());
    for handle in handles {
        match handle.await {
            Ok(value) => out.push(value),
            // only a panicking probe ends here: let it surface as it would have inline
            Err(e) => std::panic::resume_unwind(e.into_panic()),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROC: &str = "IP address       HW type     Flags       HW address            Mask     Device\n\
        192.168.50.10     0x1         0x2         aa:bb:cc:dd:ee:01     *        eth0\n\
        192.168.50.11     0x1         0x0         00:00:00:00:00:00     *        eth0\n\
        192.168.50.12     0x1         0x2         aa-bb-cc-dd-ee-02     *        eth0\n";

    #[test]
    fn proc_arp_like_python() {
        let pinger = parse_proc_arp(PROC, false);
        assert_eq!(pinger.get("192.168.50.10"), Some("AA:BB:CC:DD:EE:01"));
        assert_eq!(pinger.get("192.168.50.11"), None);
        assert_eq!(pinger.get("192.168.50.12"), Some("AA-BB-CC-DD-EE-02"));
        assert_eq!(parse_proc_arp(PROC, true).get("192.168.50.12"), None);
    }

    #[test]
    fn neighbour_states_like_python() {
        let out = "192.168.50.1 dev eth0 lladdr aa:bb:cc:dd:ee:ff REACHABLE\n\
                   192.168.50.2 dev eth0 lladdr aa:bb:cc:dd:ee:01 router STALE\n\
                   192.168.50.3 dev eth0 INCOMPLETE\n\
                   192.168.50.4 dev eth0 lladdr aa:bb:cc:dd:ee:04 NOARP\n\
                   fe80::1 dev eth0 lladdr aa:bb:cc:dd:ee:05 REACHABLE\n";
        let states = parse_neighbour_states(out);
        assert!(states["192.168.50.1"].active);
        assert_eq!(states["192.168.50.2"].state, "STALE");
        assert!(!states["192.168.50.3"].active);
        assert!(!states["192.168.50.4"].active);
        assert!(!states.contains_key("fe80::1"));
        let stub = stub_neighbour_states(PROC);
        assert!(stub["192.168.50.10"].active && !stub["192.168.50.11"].active);
    }

    #[test]
    fn scanner_tables_merge_in_first_seen_order() {
        let mut table = parse_proc_arp(PROC, true);
        parse_ip_neigh_for_scanner("192.168.50.20 dev eth0 lladdr 11:22:33:44:55:66 STALE\n192.168.50.10 dev eth0 lladdr 11:22:33:44:55:77 REACHABLE\n", &mut table);
        parse_arp_a("? (192.168.50.30) at 22-33-44-55-66-77 [ether] on eth0\n192.168.50.31  ff-ff-ff-ff-ff-ff\n192.168.50.32 22:33:44:55:66:78", &mut table);
        let ips: Vec<&str> = table.iter().map(|(ip, _)| ip).collect();
        assert_eq!(ips, vec!["192.168.50.10", "192.168.50.20", "192.168.50.32"]);
        assert_eq!(table.get("192.168.50.10"), Some("11:22:33:44:55:77"));
    }

    #[test]
    fn only_addresses_and_hostnames_reach_ping() {
        for ok in ["192.168.50.1", "printer-3.local", "host"] {
            assert!(is_ping_target(ok), "{ok}");
        }
        for bad in ["", "-f", "-c 100 1.2.3.4", "1.2.3.4; reboot", "a b", "host-", "$(id)", "x/y"] {
            assert!(!is_ping_target(bad), "{bad}");
        }
    }

    #[tokio::test]
    #[cfg_attr(target_os = "macos", ignore = "macOS answers on 127.0.0.1 only, not on the rest of 127/8")]
    async fn loopback_answers_and_reserved_targets_are_offline() {
        assert!(!ping_host("127.0.0.1").await.online);
        assert!(!ping_host("").await.online);
        assert!(!ping_host("-f").await.online);
        let outcome = ping_host("127.0.0.2").await;
        assert!(outcome.online && outcome.rtt_ms > 0.0);
        assert!(sweep_ping("127.0.0.3").await);
    }

    #[tokio::test]
    async fn service_check_needs_a_listener() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        assert!(tcp_port_open("127.0.0.1", port, Duration::from_millis(350)).await);
        drop(listener);
        assert!(!tcp_port_open("127.0.0.1", port, Duration::from_millis(350)).await);
        assert_eq!(check_service_port("127.0.0.1", "Sensore").await, ("N/A".into(), "ICMP Ping".into()));
        assert_eq!(check_service_port("0.0.0.0", "Stampante").await, ("N/A".into(), "ICMP Ping".into()));
        // the detail names the port only (no sentence in one language); the UI translates it
        assert_eq!(service_result(9100, true), ("Aktiv".into(), "Port 9100/tcp open".into()));
        assert_eq!(service_result(80, false), ("Inaktiv".into(), "Port 80/tcp closed".into()));
    }

    #[test]
    fn a_missing_address_is_not_detected_rather_than_a_home_network() {
        assert_eq!(ip_and_subnet(None, None), (None, None));
        assert_eq!(ip_and_subnet(Some("198.51.100.7".into()), None), (Some("198.51.100.7".into()), Some("198.51.100.0/24".into())));
        // the configured subnet wins, even when no address is detected
        assert_eq!(ip_and_subnet(None, Some("203.0.113.0/24".into())), (None, Some("203.0.113.0/24".into())));
        assert_eq!(ip_and_subnet(Some("fe80::1".into()), Some("not a net".into())), (Some("fe80::1".into()), None));
    }
}
