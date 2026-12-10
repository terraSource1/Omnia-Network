// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Linux: the readers Omnia always used, moved here unchanged in behaviour.
//! `/proc/sys/kernel/hostname`, `/proc/net/arp`, `ip route show default` (then
//! `/proc/net/route`), `ip -o link` and the `ping` program (no raw socket, so no root).

use super::{normalize_mac, ArpEntry};
use regex::Regex;
use std::net::Ipv4Addr;
use std::process::{Command, Stdio};
use std::sync::LazyLock;
use std::time::{Duration, Instant};

pub const OS: &str = "linux";

const PROC_ARP: &str = "/proc/net/arp";
const PROC_ROUTE: &str = "/proc/net/route";
/// `/proc/net/arp` flag of a complete entry (ATF_COM).
const ATF_COM: u32 = 0x2;

static DEFAULT_ROUTE_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"default\s+via\s+(\d+\.\d+\.\d+\.\d+)(?:.*?\sdev\s+(\S+))?").unwrap());
static ETHER_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"link/ether\s+([0-9a-fA-F:]{17})").unwrap());

fn run(program: &str, args: &[&str]) -> String {
    Command::new(program).args(args).output().map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default()
}

pub fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default()
}

pub fn arp_table() -> Vec<ArpEntry> {
    std::fs::read_to_string(PROC_ARP).map(|t| parse_proc_arp(&t)).unwrap_or_default()
}

/// Complete rows (flag 0x2) of `/proc/net/arp` with a valid, non-zero MAC.
pub(super) fn parse_proc_arp(text: &str) -> Vec<ArpEntry> {
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let parts: Vec<&str> = line.split_whitespace().collect();
            let flags = u32::from_str_radix(parts.get(2)?.trim_start_matches("0x"), 16).ok()?;
            if flags & ATF_COM == 0 {
                return None;
            }
            Some(ArpEntry { ip: parts[0].parse().ok()?, mac: normalize_mac(parts.get(3)?)?, iface: parts.get(5).unwrap_or(&"").to_string() })
        })
        .collect()
}

pub fn default_gateway() -> Option<(Ipv4Addr, String)> {
    parse_default_route(&run("ip", &["route", "show", "default"]))
        .or_else(|| std::fs::read_to_string(PROC_ROUTE).ok().and_then(|t| parse_proc_route(&t)))
}

/// `default via 192.0.2.1 dev enp3s0 ...` (the first default route).
pub(super) fn parse_default_route(output: &str) -> Option<(Ipv4Addr, String)> {
    let c = DEFAULT_ROUTE_RE.captures(output)?;
    Some((c[1].parse().ok()?, c.get(2).map_or("", |m| m.as_str()).to_string()))
}

/// `/proc/net/route`: the default route has destination 00000000; the gateway is little-endian hex.
pub(super) fn parse_proc_route(table: &str) -> Option<(Ipv4Addr, String)> {
    table.lines().skip(1).find_map(|line| {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 3 || parts[1] != "00000000" || parts[2].len() != 8 {
            return None;
        }
        let bytes = u32::from_str_radix(parts[2], 16).ok()?.to_le_bytes();
        Some((Ipv4Addr::from(bytes), parts[0].to_string()))
    })
}

pub fn interface_macs() -> Vec<(String, String)> {
    parse_ip_link(&run("ip", &["-o", "link"]))
}

/// `ip -o link`: `2: enp3s0: <...> ... link/ether 3c:7c:3f:aa:bb:cc brd ...`, one line per interface.
pub(super) fn parse_ip_link(output: &str) -> Vec<(String, String)> {
    output
        .lines()
        .filter_map(|line| {
            let mac = normalize_mac(&ETHER_RE.captures(line)?[1])?;
            let name = line.split_whitespace().nth(1)?.trim_end_matches(':');
            let name = name.split('@').next().unwrap_or(name);
            Some((name.to_string(), mac))
        })
        .collect()
}

/// `ping -c 1 -W <s> -- <ip>`, killed after `timeout`; the round trip includes the process start.
pub async fn ping(ip: Ipv4Addr, timeout: Duration) -> Option<Duration> {
    let wait = timeout.as_secs().max(1).to_string();
    let started = Instant::now();
    let mut child = tokio::process::Command::new("ping")
        .args(["-c", "1", "-W", &wait, "--", &ip.to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .ok()?;
    match tokio::time::timeout(timeout, child.wait()).await {
        Ok(Ok(status)) if status.success() => Some(started.elapsed()),
        _ => None,
    }
}

pub fn reverse_dns(ip: Ipv4Addr) -> Option<String> {
    super::unix_reverse_dns(ip)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_complete_proc_arp_rows() {
        let text = "IP address       HW type     Flags       HW address            Mask     Device\n\
            192.168.50.10     0x1         0x2         AA:BB:CC:DD:EE:01     *        eth0\n\
            192.168.50.11     0x1         0x0         00:00:00:00:00:00     *        eth0\n\
            192.168.50.13     0x1         0x0         aa:bb:cc:dd:ee:03     *        eth0\n\
            192.168.50.12     0x1         0x6         aa:bb:cc:dd:ee:02     *        wlan0\n";
        let rows = parse_proc_arp(text);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0], ArpEntry { ip: "192.168.50.10".parse().unwrap(), mac: "aa:bb:cc:dd:ee:01".into(), iface: "eth0".into() });
        assert_eq!(rows[1].iface, "wlan0");
    }

    #[test]
    fn reads_the_default_route() {
        let gw = |s: &str| s.parse::<Ipv4Addr>().unwrap();
        assert_eq!(parse_default_route("default via 192.168.50.1 dev enp3s0 proto dhcp metric 100\n"), Some((gw("192.168.50.1"), "enp3s0".into())));
        assert_eq!(parse_default_route("default via 10.0.0.1 proto static\n"), Some((gw("10.0.0.1"), String::new())));
        assert_eq!(parse_default_route(""), None);
        let route = "Iface\tDestination\tGateway\nenp3s0\t00000000\t0132A8C0\t0003\n";
        assert_eq!(parse_proc_route(route), Some((gw("192.168.50.1"), "enp3s0".into())));
    }

    #[test]
    fn reads_interface_macs() {
        let out = "1: lo: <LOOPBACK,UP> mtu 65536 qdisc noqueue state UNKNOWN link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n\
                   2: enp3s0: <BROADCAST> mtu 1500 link/ether 3C:7C:3F:AA:BB:CC brd ff:ff:ff:ff:ff:ff\n\
                   5: veth1@if4: <BROADCAST> mtu 1500 link/ether 02:42:ac:11:00:02 brd ff:ff:ff:ff:ff:ff link-netnsid 0\n";
        assert_eq!(parse_ip_link(out), vec![("enp3s0".to_string(), "3c:7c:3f:aa:bb:cc".to_string()), ("veth1".to_string(), "02:42:ac:11:00:02".to_string())]);
    }
}
