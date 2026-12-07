// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! mDNS / DNS-SD. One legacy (one-shot) query goes from an ephemeral port to 224.0.0.251:5353 asking
//! for `_services._dns-sd._udp.local` and a fixed list of service types; responders answer by unicast
//! to that port (RFC 6762 §6.7), so no listener is left open on 5353. The answers are read for 3 s.
//! Each probed host is also asked directly at `<ip>:5353` (`query_unicast`), because a stateful host
//! firewall drops answers to the multicast query but lets through answers to a request sent to them.
//! PTR/SRV records give the services and the instance name, TXT records a few model keys.

use super::{Observation, Scope};
use crate::iot::evidence;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};

pub const MULTICAST: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(224, 0, 0, 251), 5353);
/// Longest datagram read; anything after is cut (and a cut record is not read).
pub const MAX_PACKET_BYTES: usize = 9000;
pub const META_QUERY: &str = "_services._dns-sd._udp.local";
/// The service types asked for (all over TCP), `.local` added in the query.
pub const SERVICE_TYPES: [&str; 21] = [
    "_googlecast._tcp",
    "_airplay._tcp",
    "_raop._tcp",
    "_hap._tcp",
    "_homekit._tcp",
    "_matter._tcp",
    "_ipp._tcp",
    "_printer._tcp",
    "_pdl-datastream._tcp",
    "_hue._tcp",
    "_amzn-wplay._tcp",
    "_spotify-connect._tcp",
    "_rtsp._tcp",
    "_ewelink._tcp",
    "_shelly._tcp",
    "_esphomelib._tcp",
    "_sonos._tcp",
    "_http._tcp",
    "_smb._tcp",
    "_afpovertcp._tcp",
    "_ssh._tcp",
];
/// The TXT keys kept (compared without case, stored in lower case).
pub const TXT_KEYS: [&str; 7] = ["md", "model", "fn", "manufacturer", "ty", "fv", "rpvr"];
const MAX_SERVICES: usize = 16;
const MAX_RECORDS: usize = 256;
const MAX_NAME_JUMPS: usize = 32;
const MAX_NAME_BYTES: usize = 255;
const TYPE_PTR: u16 = 12;
const TYPE_TXT: u16 = 16;
const TYPE_SRV: u16 = 33;

/// What one device said in its mDNS answers (raw, cleaned when stored).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Found {
    /// Service types such as `_googlecast._tcp`.
    pub services: Vec<String>,
    /// The first instance name (the label before the service type).
    pub instance: String,
    /// Kept TXT keys (lower case) and their values; the first value of each key wins.
    pub txt: Vec<(String, String)>,
}

impl Found {
    pub fn merge(&mut self, other: Found) {
        for service in other.services {
            self.add_service(service);
        }
        if self.instance.is_empty() {
            self.instance = other.instance;
        }
        for (key, value) in other.txt {
            self.add_txt(key, value);
        }
    }

    fn add_service(&mut self, service: String) {
        if self.services.len() < MAX_SERVICES && !self.services.contains(&service) {
            self.services.push(service);
        }
    }

    fn add_txt(&mut self, key: String, value: String) {
        if !self.txt.iter().any(|(k, _)| *k == key) {
            self.txt.push((key, value));
        }
    }

    pub fn is_empty(&self) -> bool {
        self.services.is_empty() && self.instance.is_empty() && self.txt.is_empty()
    }
}

fn push_name(packet: &mut Vec<u8>, name: &str) {
    for label in name.split('.').filter(|l| !l.is_empty()) {
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0);
}

/// The one-shot query: a PTR question for the meta query and for every service type.
pub fn query_packet() -> Vec<u8> {
    let questions = 1 + SERVICE_TYPES.len() as u16;
    let mut packet = Vec::with_capacity(700);
    // id 0, standard query, no recursion
    packet.extend_from_slice(&[0, 0, 0, 0]);
    packet.extend_from_slice(&questions.to_be_bytes());
    packet.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    for name in std::iter::once(META_QUERY.to_string()).chain(SERVICE_TYPES.iter().map(|t| format!("{t}.local"))) {
        push_name(&mut packet, &name);
        packet.extend_from_slice(&TYPE_PTR.to_be_bytes());
        packet.extend_from_slice(&1u16.to_be_bytes());
    }
    packet
}

fn u16_at(packet: &[u8], pos: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*packet.get(pos)?, *packet.get(pos + 1)?]))
}

/// The name at `pos` (labels, compression followed with a jump limit) and the position after it.
fn read_name(packet: &[u8], mut pos: usize) -> Option<(Vec<String>, usize)> {
    let mut labels = Vec::new();
    let mut after: Option<usize> = None;
    let (mut jumps, mut bytes) = (0usize, 0usize);
    loop {
        let len = *packet.get(pos)? as usize;
        match len {
            0 => {
                return Some((labels, after.unwrap_or(pos + 1)));
            }
            l if l & 0xC0 == 0xC0 => {
                let target = (u16_at(packet, pos)? & 0x3FFF) as usize;
                jumps += 1;
                if jumps > MAX_NAME_JUMPS || target >= packet.len() {
                    return None;
                }
                after.get_or_insert(pos + 2);
                pos = target;
            }
            l if l & 0xC0 != 0 => return None,
            l => {
                bytes += l + 1;
                if bytes > MAX_NAME_BYTES {
                    return None;
                }
                let label = packet.get(pos + 1..pos + 1 + l)?;
                labels.push(String::from_utf8_lossy(label).into_owned());
                pos += 1 + l;
            }
        }
    }
}

/// `_name._tcp` when `labels` (from `start`) are a service type under `.local`.
fn service_type(labels: &[String], start: usize) -> Option<String> {
    let rest = labels.get(start..)?;
    if rest.len() != 3 || !rest[2].eq_ignore_ascii_case("local") {
        return None;
    }
    let (name, proto) = (&rest[0], rest[1].to_ascii_lowercase());
    let valid = name.len() > 1
        && name.len() <= 64
        && name.starts_with('_')
        && name[1..].chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
    (valid && (proto == "_tcp" || proto == "_udp")).then(|| format!("{}.{proto}", name.to_ascii_lowercase()))
}

fn is_meta(labels: &[String]) -> bool {
    labels.join(".").eq_ignore_ascii_case(META_QUERY)
}

fn read_txt(found: &mut Found, rdata: &[u8]) {
    let mut pos = 0;
    while pos < rdata.len() {
        let len = rdata[pos] as usize;
        let Some(item) = rdata.get(pos + 1..pos + 1 + len) else { break };
        pos += 1 + len;
        let item = String::from_utf8_lossy(item);
        let Some((key, value)) = item.split_once('=') else { continue };
        let key = key.trim().to_ascii_lowercase();
        if TXT_KEYS.contains(&key.as_str()) && super::has_value(value) {
            found.add_txt(key, value.to_string());
        }
    }
}

/// The services, instance and TXT keys of one mDNS response. None for a query or a broken header.
pub fn parse_response(packet: &[u8]) -> Option<Found> {
    let packet = &packet[..packet.len().min(MAX_PACKET_BYTES)];
    let flags = u16_at(packet, 2)?;
    if flags & 0x8000 == 0 {
        return None;
    }
    let questions = u16_at(packet, 4)? as usize;
    let records = (u16_at(packet, 6)? as usize + u16_at(packet, 8)? as usize + u16_at(packet, 10)? as usize).min(MAX_RECORDS);
    let mut pos = 12;
    for _ in 0..questions.min(MAX_RECORDS) {
        let (_, next) = read_name(packet, pos)?;
        pos = next + 4;
    }
    let mut found = Found::default();
    for _ in 0..records {
        let Some((owner, next)) = read_name(packet, pos) else { break };
        let (Some(kind), Some(rdlen)) = (u16_at(packet, next), u16_at(packet, next + 8)) else { break };
        let start = next + 10;
        let end = start + rdlen as usize;
        if end > packet.len() {
            break;
        }
        match kind {
            TYPE_PTR => {
                if let Some((target, _)) = read_name(packet, start) {
                    if is_meta(&owner) {
                        if let Some(service) = service_type(&target, 0) {
                            found.add_service(service);
                        }
                    } else if let Some(service) = service_type(&owner, 0) {
                        found.add_service(service);
                        if found.instance.is_empty() && service_type(&target, 1).is_some() {
                            found.instance = target[0].clone();
                        }
                    }
                }
            }
            TYPE_SRV => {
                if let Some(service) = service_type(&owner, 1) {
                    found.add_service(service);
                    if found.instance.is_empty() {
                        found.instance = owner[0].clone();
                    }
                }
            }
            TYPE_TXT => read_txt(&mut found, &packet[start..end]),
            _ => {}
        }
        pos = end;
    }
    Some(found)
}

/// Sends the query from `local_ip` and collects the answers for 3 s, keyed by the answering address.
/// Answers from addresses outside `scope` are dropped; at most `max_packets` are read.
pub async fn query(local_ip: Ipv4Addr, scope: Scope, max_packets: usize) -> HashMap<IpAddr, Found> {
    let mut found: HashMap<IpAddr, Found> = HashMap::new();
    let socket = match super::ssdp::multicast_socket(local_ip) {
        Ok(socket) => socket,
        Err(e) => {
            tracing::debug!("mDNS socket unavailable: {e}");
            return found;
        }
    };
    if let Err(e) = socket.send_to(&query_packet(), SocketAddr::V4(MULTICAST)).await {
        tracing::debug!("mDNS query not sent: {e}");
        return found;
    }
    super::ssdp::collect(&socket, max_packets, |from, packet| {
        if scope.allows(from) {
            if let Some(answer) = parse_response(packet).filter(|f| !f.is_empty()) {
                found.entry(from).or_default().merge(answer);
            }
        }
    })
    .await;
    found
}

/// Asks one host directly (`target` is its address and mDNS port) with the same questions and reads
/// its answers for `wait`. Only datagrams from `target` are read; nothing is sent outside `scope`.
pub async fn query_unicast(target: SocketAddr, scope: Scope, wait: std::time::Duration) -> Option<Found> {
    if !scope.allows(target.ip()) {
        return None;
    }
    let socket = super::ssdp::connected_socket(target).await.ok()?;
    socket.send(&query_packet()).await.ok()?;
    let mut found = Found::default();
    super::ssdp::collect_connected(&socket, wait, super::ssdp::UNICAST_MAX_PACKETS, |packet| {
        if let Some(answer) = parse_response(packet) {
            found.merge(answer);
        }
    })
    .await;
    (!found.is_empty()).then_some(found)
}

/// The observations of one device's mDNS answers.
pub fn observations(found: &Found) -> Vec<Observation> {
    let mut out = Vec::new();
    if !found.services.is_empty() {
        out.push(Observation::new(evidence::MDNS, "service".into(), &found.services.join(",")));
    }
    if !found.instance.trim().is_empty() {
        out.push(Observation::new(evidence::MDNS, "instance".into(), &found.instance));
    }
    for (key, value) in &found.txt {
        out.push(Observation::new(evidence::MDNS, key.clone(), value));
    }
    out
}
