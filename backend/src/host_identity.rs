// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Addresses of this machine and of the default gateway, detected the way
//! `get_local_machine_ips_and_macs` (src/core/threat_detector.py) and
//! `get_default_gateway_info` (src/core/correlation_engine.py) do.

use crate::platform;
use regex::Regex;
use std::collections::HashSet;
use std::net::{ToSocketAddrs, UdpSocket};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

/// Never treated as attackers, whatever the interfaces say.
pub const SAFE_IPS: [&str; 3] = ["127.0.0.1", "0.0.0.0", "localhost"];
/// Interfaces change rarely; Python re-reads them on every check.
const CACHE_TTL: Duration = Duration::from_secs(10);

static INET_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\sinet\s+([0-9.]+)/\d+").unwrap());

#[derive(Debug, Clone, Default, PartialEq)]
pub struct HostIdentity {
    pub local_ips: HashSet<String>,
    pub local_macs: HashSet<String>,
    /// Empty when no default route was found ("not detected"): no address is assumed then.
    pub gateway_ip: String,
    pub gateway_mac: Option<String>,
}

#[derive(Default)]
pub struct HostIdentityCache {
    cached: Mutex<Option<(Instant, HostIdentity)>>,
}

impl HostIdentityCache {
    pub async fn get(&self) -> HostIdentity {
        if let Some((at, identity)) = self.cached.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            if at.elapsed() < CACHE_TTL {
                return identity.clone();
            }
        }
        let identity = tokio::task::spawn_blocking(detect).await.unwrap_or_default();
        *self.cached.lock().unwrap_or_else(|e| e.into_inner()) = Some((Instant::now(), identity.clone()));
        identity
    }
}

fn detect() -> HostIdentity {
    let mut local_ips: HashSet<String> = SAFE_IPS.iter().map(|s| s.to_string()).collect();
    if let Ok(addrs) = (platform::hostname().as_str(), 0).to_socket_addrs() {
        local_ips.extend(addrs.filter(|a| a.is_ipv4()).map(|a| a.ip().to_string()));
    }
    local_ips.extend(interface_addresses());
    if let Some(ip) = UdpSocket::bind("0.0.0.0:0")
        .and_then(|s| s.connect("8.8.8.8:80").map(|_| s))
        .and_then(|s| s.local_addr())
        .ok()
    {
        local_ips.insert(ip.ip().to_string());
    }
    let local_macs = platform::interface_macs().into_iter().map(|(_, mac)| mac.to_uppercase()).collect();

    let gateway = platform::default_gateway().map(|(ip, _)| ip.to_string());
    let gateway_mac = gateway.as_ref().and_then(|gw| platform::arp_table().into_iter().find(|e| e.ip.to_string() == *gw).map(|e| e.mac.to_uppercase()));
    HostIdentity { local_ips, local_macs, gateway_ip: gateway_or_not_detected(gateway), gateway_mac }
}

/// The detected gateway, or the empty "not detected" value: never an assumed address.
fn gateway_or_not_detected(detected: Option<String>) -> String {
    detected.unwrap_or_default()
}

/// IPv4 addresses of the local interfaces: `ip -o -4 addr show` on Linux, elsewhere what the
/// host name and the routing socket give (read above).
#[cfg(target_os = "linux")]
fn interface_addresses() -> Vec<String> {
    let out = std::process::Command::new("ip").args(["-o", "-4", "addr", "show"]).output().map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default();
    parse_inet_addresses(&out)
}

#[cfg(not(target_os = "linux"))]
fn interface_addresses() -> Vec<String> {
    Vec::new()
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_inet_addresses(output: &str) -> Vec<String> {
    INET_RE.captures_iter(output).map(|c| c[1].trim().to_string()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ip_command_output() {
        let addr = "2: enp3s0    inet 192.0.2.25/24 brd 192.0.2.255 scope global\n3: virbr0    inet 198.51.100.1/24 brd";
        assert_eq!(parse_inet_addresses(addr), vec!["192.0.2.25", "198.51.100.1"]);
    }

    #[test]
    fn a_missing_default_route_is_not_detected_rather_than_a_home_router() {
        assert_eq!(gateway_or_not_detected(None), "");
        assert_eq!(gateway_or_not_detected(Some("203.0.113.1".into())), "203.0.113.1");
    }
}
