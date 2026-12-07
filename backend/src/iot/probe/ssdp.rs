// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! SSDP and the UPnP device description. One `M-SEARCH ssdp:all` goes to 239.255.255.250:1900 from
//! the scanning interface (multicast TTL 1, so it never leaves the link) and the unicast answers are
//! collected for 3 s. Each probed host is also asked directly (`search_unicast`, port 1900): a
//! stateful host firewall drops answers to a multicast query, but lets through the answer to a
//! request sent to that very address. The description named by `LOCATION` is fetched only when its host is the very
//! private address that answered, over plain HTTP, without redirects and cut at 64 KB; XML with a DTD
//! is refused. The serial number is stored only as a hash.

use super::{Observation, Scope};
use crate::iot::evidence;
use quick_xml::events::Event;
use quick_xml::Reader;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

pub const MULTICAST: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(239, 255, 255, 250), 1900);
/// How long answers are collected after the search.
pub const LISTEN: Duration = Duration::from_secs(3);
/// Longest answer read; anything after is cut.
pub const MAX_ANSWER_BYTES: usize = 2048;
/// Longest description read; anything after is cut.
pub const DESCRIPTION_MAX_BYTES: usize = 64 * 1024;
pub const DESCRIPTION_TIMEOUT: Duration = Duration::from_secs(3);
/// Search targets kept per device.
const MAX_ST: usize = 8;
/// How long a direct query to one host waits for its answers.
pub const UNICAST_WAIT: Duration = Duration::from_millis(1500);
/// Most datagrams read from one host after a direct query.
pub(crate) const UNICAST_MAX_PACKETS: usize = 32;
/// The search targets of the direct query: everything, and DIAL (casting devices that skip `ssdp:all`).
pub const UNICAST_TARGETS: [&str; 2] = ["ssdp:all", "urn:dial-multiscreen-org:service:dial:1"];
const MAX_DEPTH: usize = 32;
const SERIAL_SALT: &str = "omnia-iot-serial:";

/// The search request (`ssdp:all`, devices answer within 2 s).
pub const SEARCH_REQUEST: &[u8] =
    b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n";

/// What one device said in its SSDP answers (raw, cleaned when stored).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Answer {
    pub server: String,
    pub st: Vec<String>,
    pub usn: String,
    pub location: String,
}

impl Answer {
    /// Adds a later answer of the same device: the first SERVER/USN stay, search targets are
    /// collected, and the root device's LOCATION is preferred.
    pub fn merge(&mut self, other: Answer) {
        if self.server.is_empty() {
            self.server = other.server;
        }
        if self.usn.is_empty() {
            self.usn = other.usn;
        }
        let other_is_root = other.st.iter().any(|st| st.eq_ignore_ascii_case("upnp:rootdevice"));
        if !other.location.is_empty() && (self.location.is_empty() || other_is_root) {
            self.location = other.location;
        }
        for st in other.st {
            if self.st.len() < MAX_ST && !self.st.contains(&st) {
                self.st.push(st);
            }
        }
    }
}

/// One SSDP answer (`HTTP/1.1 200 OK` and headers). None for anything else.
pub fn parse_answer(packet: &[u8]) -> Option<Answer> {
    let text = String::from_utf8_lossy(&packet[..packet.len().min(MAX_ANSWER_BYTES)]);
    let mut lines = text.split("\r\n").flat_map(|l| l.split('\n'));
    let status = lines.next()?.trim();
    let mut parts = status.split_whitespace();
    if !parts.next()?.to_ascii_uppercase().starts_with("HTTP/1.") || parts.next()? != "200" {
        return None;
    }
    let mut answer = Answer::default();
    for line in lines {
        let Some((name, value)) = line.split_once(':') else { continue };
        let value = value.trim().to_string();
        if !super::has_value(&value) {
            continue;
        }
        match name.trim().to_ascii_uppercase().as_str() {
            "SERVER" if answer.server.is_empty() => answer.server = value,
            "ST" => answer.st = vec![value],
            "USN" if answer.usn.is_empty() => answer.usn = value,
            "LOCATION" if answer.location.is_empty() => answer.location = value,
            _ => {}
        }
    }
    Some(answer)
}

/// Sends one search from `local_ip` and collects the answers for `LISTEN`, keyed by the answering
/// address. Answers from addresses outside `scope` are dropped; at most `max_answers` are read.
pub async fn search(local_ip: Ipv4Addr, scope: Scope, max_answers: usize) -> HashMap<IpAddr, Answer> {
    let mut found: HashMap<IpAddr, Answer> = HashMap::new();
    let socket = match multicast_socket(local_ip) {
        Ok(socket) => socket,
        Err(e) => {
            tracing::debug!("SSDP socket unavailable: {e}");
            return found;
        }
    };
    if let Err(e) = socket.send_to(SEARCH_REQUEST, SocketAddr::V4(MULTICAST)).await {
        tracing::debug!("SSDP search not sent: {e}");
        return found;
    }
    collect(&socket, max_answers, |from, packet| {
        if scope.allows(from) {
            if let Some(answer) = parse_answer(packet) {
                found.entry(from).or_default().merge(answer);
            }
        }
    })
    .await;
    found
}

/// A direct search request to `target` (UPnP 1.1 unicast M-SEARCH) for search target `st`.
pub fn unicast_search_request(target: SocketAddr, st: &str) -> Vec<u8> {
    format!("M-SEARCH * HTTP/1.1\r\nHOST: {target}\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: {st}\r\n\r\n").into_bytes()
}

/// Asks one host directly (`target` is its address and SSDP port) and reads its answers for `wait`.
/// Only datagrams from `target` are read; nothing is sent outside `scope`.
pub async fn search_unicast(target: SocketAddr, scope: Scope, wait: Duration) -> Option<Answer> {
    if !scope.allows(target.ip()) {
        return None;
    }
    let socket = connected_socket(target).await.ok()?;
    for st in UNICAST_TARGETS {
        socket.send(&unicast_search_request(target, st)).await.ok()?;
    }
    let mut found: Option<Answer> = None;
    collect_connected(&socket, wait, UNICAST_MAX_PACKETS, |packet| {
        if let Some(answer) = parse_answer(packet) {
            match found.as_mut() {
                Some(f) => f.merge(answer),
                None => found = Some(answer),
            }
        }
    })
    .await;
    found
}

/// An ephemeral UDP socket connected to `target`: the kernel hands over only datagrams from
/// `target` (what a stateful firewall lets through too), and an ICMP refusal ends the wait early.
pub(crate) async fn connected_socket(target: SocketAddr) -> std::io::Result<tokio::net::UdpSocket> {
    let bind: SocketAddr = if target.is_ipv4() { (Ipv4Addr::UNSPECIFIED, 0).into() } else { (std::net::Ipv6Addr::UNSPECIFIED, 0).into() };
    let socket = tokio::net::UdpSocket::bind(bind).await?;
    socket.connect(target).await?;
    Ok(socket)
}

/// Reads the datagrams of a connected socket for `wait` (at most `max_packets`), each cut at the
/// buffer size; a refusal (nothing listening) stops at once.
pub(crate) async fn collect_connected(socket: &tokio::net::UdpSocket, wait: Duration, max_packets: usize, mut on_packet: impl FnMut(&[u8])) {
    let deadline = tokio::time::Instant::now() + wait;
    let mut buf = vec![0u8; super::mdns::MAX_PACKET_BYTES.max(MAX_ANSWER_BYTES)];
    for _ in 0..max_packets {
        match tokio::time::timeout_at(deadline, socket.recv(&mut buf)).await {
            Ok(Ok(len)) => on_packet(&buf[..len]),
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionRefused => break,
            Ok(Err(_)) => continue,
            Err(_) => break,
        }
    }
}

/// A UDP socket bound to `local_ip` that sends multicast through that interface with TTL 1.
pub(crate) fn multicast_socket(local_ip: Ipv4Addr) -> std::io::Result<tokio::net::UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_multicast_if_v4(&local_ip)?;
    socket.set_multicast_ttl_v4(1)?;
    socket.set_multicast_loop_v4(false)?;
    socket.bind(&SocketAddr::V4(SocketAddrV4::new(local_ip, 0)).into())?;
    socket.set_nonblocking(true)?;
    tokio::net::UdpSocket::from_std(socket.into())
}

/// Reads datagrams for `LISTEN` (at most `max_packets`), each cut at `MAX_ANSWER_BYTES`.
pub(crate) async fn collect(socket: &tokio::net::UdpSocket, max_packets: usize, mut on_packet: impl FnMut(IpAddr, &[u8])) {
    let deadline = tokio::time::Instant::now() + LISTEN;
    let mut buf = vec![0u8; super::mdns::MAX_PACKET_BYTES.max(MAX_ANSWER_BYTES)];
    for _ in 0..max_packets {
        match tokio::time::timeout_at(deadline, socket.recv_from(&mut buf)).await {
            Ok(Ok((len, from))) => on_packet(from.ip(), &buf[..len]),
            Ok(Err(_)) => continue,
            Err(_) => break,
        }
    }
}

/// The description URL of an answer, only when `LOCATION` is plain HTTP to the very address that
/// answered (literal IP, no user info) and that address is within `scope`.
pub fn description_url(location: &str, answered_from: IpAddr, scope: Scope) -> Option<reqwest::Url> {
    if !scope.allows(answered_from) {
        return None;
    }
    let url = reqwest::Url::parse(location.trim()).ok()?;
    if url.scheme() != "http" || !url.username().is_empty() || url.password().is_some() {
        return None;
    }
    let host: IpAddr = match url.host()? {
        url::Host::Ipv4(v4) => IpAddr::V4(v4),
        url::Host::Ipv6(v6) => IpAddr::V6(v6),
        url::Host::Domain(_) => return None,
    };
    (host == answered_from).then_some(url)
}

/// The fields of the root device of a UPnP description (raw, cleaned when stored).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Description {
    pub manufacturer: String,
    pub model_name: String,
    pub model_number: String,
    pub model_description: String,
    pub device_type: String,
    pub friendly_name: String,
    pub serial_number: String,
    pub firmware: String,
}

impl Description {
    fn slot(&mut self, element: &str) -> Option<&mut String> {
        Some(match element {
            "manufacturer" => &mut self.manufacturer,
            "modelname" => &mut self.model_name,
            "modelnumber" => &mut self.model_number,
            "modeldescription" => &mut self.model_description,
            "devicetype" => &mut self.device_type,
            "friendlyname" => &mut self.friendly_name,
            "serialnumber" => &mut self.serial_number,
            "softwareversion" | "firmwareversion" => &mut self.firmware,
            _ => return None,
        })
    }
}

/// Reads the root `<device>` of a UPnP description. A DTD refuses the whole document; a document
/// cut short (or otherwise broken) keeps the fields read before the break.
pub fn parse_description(xml: &[u8]) -> Result<Description, &'static str> {
    let text = String::from_utf8_lossy(&xml[..xml.len().min(DESCRIPTION_MAX_BYTES)]);
    let mut reader = Reader::from_str(&text);
    reader.config_mut().trim_text(true);
    let mut desc = Description::default();
    let mut depth = 0usize;
    let mut device_depth: Option<usize> = None;
    let mut field: Option<(usize, String)> = None;
    loop {
        let event = match reader.read_event() {
            Ok(event) => event,
            Err(_) => break,
        };
        match event {
            Event::DocType(_) => return Err("XML with a DTD refused"),
            Event::Start(e) => {
                let name = String::from_utf8_lossy(e.local_name().as_ref()).to_ascii_lowercase();
                depth += 1;
                if depth > MAX_DEPTH {
                    break;
                }
                match device_depth {
                    None if name == "device" => device_depth = Some(depth),
                    Some(d) if depth == d + 1 && field.is_none() => field = Some((depth, name)),
                    _ => {}
                }
            }
            Event::Text(t) => {
                if let Some((_, name)) = &field {
                    let raw = t.unescape().map(|c| c.into_owned()).unwrap_or_else(|_| String::from_utf8_lossy(&t.into_inner()).into_owned());
                    append(&mut desc, name, &raw);
                }
            }
            Event::CData(c) => {
                if let Some((_, name)) = &field {
                    append(&mut desc, name, &String::from_utf8_lossy(&c.into_inner()));
                }
            }
            Event::End(_) => {
                if field.as_ref().is_some_and(|(d, _)| *d == depth) {
                    field = None;
                }
                if device_depth == Some(depth) {
                    break;
                }
                depth = depth.saturating_sub(1);
            }
            Event::Eof => break,
            _ => {}
        }
    }
    Ok(desc)
}

fn append(desc: &mut Description, element: &str, text: &str) {
    if let Some(slot) = desc.slot(element) {
        if slot.chars().count() < evidence::MAX_VALUE_CHARS {
            slot.push_str(text);
        }
    }
}

/// Fetches the description at `url` (already checked by `description_url`): no redirects, at most
/// `DESCRIPTION_MAX_BYTES`, `DESCRIPTION_TIMEOUT` in all.
pub async fn fetch_description(client: &reqwest::Client, url: reqwest::Url) -> Option<Vec<u8>> {
    let request = async {
        let response = client.get(url).send().await.ok()?;
        if !response.status().is_success() {
            return None;
        }
        Some(super::http::read_capped(response, DESCRIPTION_MAX_BYTES).await)
    };
    tokio::time::timeout(DESCRIPTION_TIMEOUT, request).await.ok().flatten()
}

/// The description of the device that sent `answer` from `answered_from`, when its LOCATION may be fetched.
pub async fn describe(client: &reqwest::Client, answer: &Answer, answered_from: IpAddr, scope: Scope) -> Option<Description> {
    let url = description_url(&answer.location, answered_from, scope)?;
    let body = fetch_description(client, url).await?;
    match parse_description(&body) {
        Ok(desc) => Some(desc),
        Err(e) => {
            tracing::debug!("UPnP description of {answered_from} refused: {e}");
            None
        }
    }
}

/// The serial number as stored: a SHA-256 of the trimmed value, never the number itself.
pub fn serial_hash(serial: &str) -> String {
    hex::encode(Sha256::digest(format!("{SERIAL_SALT}{}", serial.trim()).as_bytes()))
}

/// The observations of one device's SSDP answer and (when fetched) its description.
pub fn observations(answer: &Answer, description: Option<&Description>) -> Vec<Observation> {
    let mut out = Vec::new();
    let mut push = |source: &'static str, key: &str, value: &str| {
        if super::has_value(value) {
            out.push(Observation::new(source, key.to_string(), value));
        }
    };
    push(evidence::SSDP, "server", &answer.server);
    push(evidence::SSDP, "st", &answer.st.join(" "));
    push(evidence::SSDP, "usn", &answer.usn);
    push(evidence::SSDP, "location", &answer.location);
    if let Some(d) = description {
        push(evidence::UPNP, "manufacturer", &d.manufacturer);
        push(evidence::UPNP, "model_name", &d.model_name);
        push(evidence::UPNP, "model_number", &d.model_number);
        push(evidence::UPNP, "model_description", &d.model_description);
        push(evidence::UPNP, "device_type", &d.device_type);
        push(evidence::UPNP, "friendly_name", &d.friendly_name);
        push(evidence::UPNP, "firmware", &d.firmware);
        if !d.serial_number.trim().is_empty() {
            push(evidence::UPNP, "serial_hash", &serial_hash(&d.serial_number));
        }
    }
    out
}
