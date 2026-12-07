// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! macOS: the system programs every Mac has, read through pure parsers (tested on recorded
//! output on every system): `arp -an`, `route -n get default`, `ifconfig` and `ping`.
//! Programs are called by absolute path with argument lists; `-n` everywhere, so no DNS.
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use super::{is_unicast, normalize_mac, ArpEntry};
use regex::Regex;
use std::net::Ipv4Addr;
use std::sync::LazyLock;
use std::time::Duration;

pub const OS: &str = "macos";

static ARP_LINE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\((\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\)\s+at\s+(\S+)\s+on\s+(\S+)").unwrap());
static PING_TIME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"time[=<]\s*([0-9]+(?:\.[0-9]+)?)\s*ms").unwrap());

/// `arp -an`: `? (192.168.1.1) at 0:11:22:33:44:55 on en0 ifscope [ethernet]`; incomplete,
/// broadcast and multicast entries are left out.
pub(super) fn parse_arp_an(output: &str) -> Vec<ArpEntry> {
    ARP_LINE
        .captures_iter(output)
        .filter_map(|c| {
            let mac = normalize_mac(&c[2]).filter(|m| is_unicast(m))?;
            Some(ArpEntry { ip: c[1].parse().ok()?, mac, iface: c[3].to_string() })
        })
        .collect()
}

/// `route -n get default`: the `gateway:` and `interface:` lines.
pub(super) fn parse_route_get(output: &str) -> Option<(Ipv4Addr, String)> {
    let field = |name: &str| {
        output.lines().find_map(|line| line.trim().strip_prefix(name).and_then(|rest| rest.strip_prefix(':')).map(|v| v.trim().to_string()))
    };
    let gateway: Ipv4Addr = field("gateway")?.parse().ok()?;
    Some((gateway, field("interface").unwrap_or_default()))
}

/// `ifconfig`: an interface block starts with `en0: flags=...`; its MAC is the `ether` line.
pub(super) fn parse_ifconfig(output: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut current: Option<String> = None;
    for line in output.lines() {
        if !line.starts_with(char::is_whitespace) {
            current = line.split_once(": ").map(|(name, _)| name.to_string()).filter(|n| !n.is_empty());
            continue;
        }
        let mut words = line.split_whitespace();
        if words.next() == Some("ether") {
            if let (Some(name), Some(mac)) = (&current, words.next().and_then(normalize_mac)) {
                if !out.iter().any(|(n, _)| n == name) {
                    out.push((name.clone(), mac));
                }
            }
        }
    }
    out
}

/// The round trip `ping` printed (`time=1.234 ms`).
pub(super) fn parse_ping_time(output: &str) -> Option<Duration> {
    let ms: f64 = PING_TIME.captures(output)?[1].parse().ok()?;
    (ms.is_finite() && (0.0..3_600_000.0).contains(&ms)).then(|| Duration::from_micros((ms * 1000.0).round() as u64))
}

#[cfg(target_os = "macos")]
fn run(program: &str, args: &[&str]) -> String {
    std::process::Command::new(program)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default()
}

#[cfg(target_os = "macos")]
pub fn hostname() -> String {
    let mut buf = [0 as libc::c_char; 256];
    // SAFETY: the buffer is valid for its length; the last byte stays NUL whatever is written.
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr(), buf.len() - 1) };
    if rc != 0 {
        return String::new();
    }
    // SAFETY: buf is NUL-terminated (last byte never written)
    unsafe { std::ffi::CStr::from_ptr(buf.as_ptr()) }.to_string_lossy().into_owned()
}

#[cfg(target_os = "macos")]
pub fn arp_table() -> Vec<ArpEntry> {
    parse_arp_an(&run("/usr/sbin/arp", &["-an"]))
}

#[cfg(target_os = "macos")]
pub fn default_gateway() -> Option<(Ipv4Addr, String)> {
    parse_route_get(&run("/sbin/route", &["-n", "get", "default"]))
}

#[cfg(target_os = "macos")]
pub fn interface_macs() -> Vec<(String, String)> {
    parse_ifconfig(&run("/sbin/ifconfig", &[]))
}

/// `ping -c 1 -n -W <ms> -- <ip>` (macOS `-W` is in milliseconds), killed after `timeout`.
#[cfg(target_os = "macos")]
pub async fn ping(ip: Ipv4Addr, timeout: Duration) -> Option<Duration> {
    let wait_ms = timeout.as_millis().max(1).to_string();
    let started = std::time::Instant::now();
    let child = tokio::process::Command::new("/sbin/ping")
        .args(["-c", "1", "-n", "-W", &wait_ms, "--", &ip.to_string()])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .ok()?;
    match tokio::time::timeout(timeout, child.wait_with_output()).await {
        Ok(Ok(out)) if out.status.success() => Some(parse_ping_time(&String::from_utf8_lossy(&out.stdout)).unwrap_or_else(|| started.elapsed())),
        _ => None,
    }
}

#[cfg(target_os = "macos")]
pub fn reverse_dns(ip: Ipv4Addr) -> Option<String> {
    super::unix_reverse_dns(ip)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ARP_AN: &str = "? (192.168.1.1) at 0:11:22:33:44:55 on en0 ifscope [ethernet]\n\
        ? (192.168.1.23) at a4:83:e7:1:2:3 on en0 ifscope [ethernet]\n\
        ? (192.168.1.40) at (incomplete) on en0 ifscope [ethernet]\n\
        ? (192.168.1.255) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]\n\
        ? (224.0.0.251) at 1:0:5e:0:0:fb on en0 ifscope permanent [ethernet]\n\
        ? (169.254.12.7) at 3c:22:fb:aa:bb:cc on en1 [ethernet]\n";

    const ROUTE_GET: &str = "   route to: default\n\
        destination: default\n\
               mask: default\n\
            gateway: 192.168.1.1\n\
          interface: en0\n\
              flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>\n \
        recvpipe  sendpipe  ssthresh  rtt,msec    rttvar  hopcount      mtu     expire\n\
               0         0         0         0         0         0      1500         0\n";

    const IFCONFIG: &str = "lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384\n\
        \toptions=1203<RXCSUM,TXCSUM,TXSTATUS,SW_TIMESTAMP>\n\
        \tinet 127.0.0.1 netmask 0xff000000\n\
        en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\
        \toptions=6463<RXCSUM,TXCSUM,TSO4,TSO6,CHANNEL_IO,PARTIAL_CSUM,ZEROINVERT_CSUM>\n\
        \tether 3c:22:fb:a1:b2:c3\n\
        \tinet 192.168.1.20 netmask 0xffffff00 broadcast 192.168.1.255\n\
        \tstatus: active\n\
        utun0: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1380\n\
        \tinet6 fe80::1%utun0 prefixlen 64 scopeid 0x10\n\
        bridge0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\
        \tether 36:1:2:3:4:5\n";

    #[test]
    fn reads_arp_an() {
        let rows = parse_arp_an(ARP_AN);
        let ips: Vec<String> = rows.iter().map(|r| r.ip.to_string()).collect();
        assert_eq!(ips, vec!["192.168.1.1", "192.168.1.23", "169.254.12.7"]);
        assert_eq!(rows[0].mac, "00:11:22:33:44:55");
        assert_eq!(rows[1].mac, "a4:83:e7:01:02:03");
        assert_eq!(rows[2].iface, "en1");
        assert!(parse_arp_an("").is_empty());
    }

    #[test]
    fn reads_route_get_default() {
        assert_eq!(parse_route_get(ROUTE_GET), Some(("192.168.1.1".parse().unwrap(), "en0".to_string())));
        assert_eq!(parse_route_get("route: writing to routing socket: not in table\n"), None);
        // a link-local "gateway" (link#4) is not an address
        assert_eq!(parse_route_get("    gateway: link#4\n  interface: en0\n"), None);
    }

    #[test]
    fn reads_ifconfig() {
        assert_eq!(
            parse_ifconfig(IFCONFIG),
            vec![("en0".to_string(), "3c:22:fb:a1:b2:c3".to_string()), ("bridge0".to_string(), "36:01:02:03:04:05".to_string())]
        );
    }

    #[test]
    fn reads_the_ping_round_trip() {
        let out = "PING 192.168.1.1 (192.168.1.1): 56 data bytes\n64 bytes from 192.168.1.1: icmp_seq=0 ttl=64 time=3.512 ms\n\n\
                   --- 192.168.1.1 ping statistics ---\n1 packets transmitted, 1 packets received, 0.0% packet loss\n";
        assert_eq!(parse_ping_time(out), Some(Duration::from_micros(3512)));
        assert_eq!(parse_ping_time("Request timeout for icmp_seq 0\n"), None);
    }
}
