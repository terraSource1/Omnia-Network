// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The port check: a TCP handshake (closed at once, nothing sent) to the fixed port list, 1 s each.
//! Open ports are stored as `port.<n>` = `open`; a port seen open before and closed now is stored as
//! `closed`, so an old answer does not keep an exposure alive.

use super::{Observation, Scope};
use crate::iot::evidence;
use std::net::IpAddr;
use std::time::Duration;

pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(1);
pub const OPEN: &str = "open";
pub const CLOSED: &str = "closed";

/// The ports of `ports` that accept a connection (sorted). Nothing is tried outside `scope`.
pub async fn open_ports(ip: IpAddr, ports: &[u16], scope: Scope) -> Vec<u16> {
    if !scope.allows(ip) {
        return Vec::new();
    }
    let host = ip.to_string();
    let checks = ports.iter().map(|&port| {
        let host = host.clone();
        async move { crate::net_probe::tcp_port_open(&host, port, CONNECT_TIMEOUT).await.then_some(port) }
    });
    let mut open: Vec<u16> = crate::net_probe::join_all_ordered(checks).await.into_iter().flatten().collect();
    open.sort_unstable();
    open.dedup();
    open
}

/// `port.<n>` = `open` for each open port of the probe list, and `closed` for the ports in
/// `previously_open` that are no longer open. Ports outside `evidence::PROBE_PORTS` are left out.
pub fn observations(open: &[u16], previously_open: &[u16]) -> Vec<Observation> {
    let known = |p: &u16| evidence::PROBE_PORTS.contains(p);
    let mut out: Vec<Observation> = Vec::new();
    let mut seen: Vec<u16> = Vec::new();
    for &port in open.iter().filter(|p| known(p)) {
        if !seen.contains(&port) {
            seen.push(port);
            out.push(Observation::new(evidence::PORTS, format!("port.{port}"), OPEN));
        }
    }
    for &port in previously_open.iter().filter(|p| known(p)) {
        if !seen.contains(&port) {
            seen.push(port);
            out.push(Observation::new(evidence::PORTS, format!("port.{port}"), CLOSED));
        }
    }
    out
}

/// The open ports in stored `ports` observations (`port.<n>` = `open`), sorted; anything else is ignored.
pub fn parse_open<'a>(rows: impl IntoIterator<Item = (&'a str, &'a str)>) -> Vec<u16> {
    let mut ports: Vec<u16> = rows
        .into_iter()
        .filter(|(_, value)| value.trim() == OPEN)
        .filter_map(|(key, _)| key.strip_prefix("port.")?.parse::<u16>().ok())
        .filter(|p| evidence::PROBE_PORTS.contains(p))
        .collect();
    ports.sort_unstable();
    ports.dedup();
    ports
}
