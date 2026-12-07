// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! In-memory aggregation of the decoded flows, one minute at a time, with hard caps.
//!
//! Each map of the running minute has a cap; a flow whose key would not fit is still counted in
//! the totals and in `overflow`, never stored. When the minute ends it becomes a small
//! `MinuteSummary` (top talkers, pairs and ports) and the maps start empty again: that is the
//! eviction rule. The summaries of the last `summaries` minutes are kept, older ones dropped.

use super::reader::FlowRecord;
use serde::Serialize;
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;

/// Entries in each top list of a summary.
pub const TOP_N: usize = 20;
/// Hosts seen answering from a DICOM port, per minute (for the gentle identification).
const DICOM_SERVERS_CAP: usize = 256;

/// Industrial protocols recognised by their well-known port (TCP or UDP, as registered).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum OtProtocol {
    ModbusTcp,
    S7comm,
    OpcUa,
    EthernetIp,
}

impl OtProtocol {
    pub const ALL: [OtProtocol; 4] = [OtProtocol::ModbusTcp, OtProtocol::S7comm, OtProtocol::OpcUa, OtProtocol::EthernetIp];

    /// Modbus/TCP 502, Siemens S7 (ISO-TSAP) 102, OPC UA 4840, EtherNet/IP 44818 (explicit) and
    /// 2222/udp (implicit I/O).
    pub fn of_port(proto: u8, port: u16) -> Option<Self> {
        match (proto, port) {
            (6, 502) => Some(Self::ModbusTcp),
            (6, 102) => Some(Self::S7comm),
            (6, 4840) => Some(Self::OpcUa),
            (6 | 17, 44818) | (17, 2222) => Some(Self::EthernetIp),
            _ => None,
        }
    }

    pub fn id(self) -> &'static str {
        match self {
            Self::ModbusTcp => "modbus_tcp",
            Self::S7comm => "s7comm",
            Self::OpcUa => "opc_ua",
            Self::EthernetIp => "ethernet_ip",
        }
    }

    pub fn from_id(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.id() == id)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Counters {
    pub bytes: u64,
    pub packets: u64,
    pub flows: u64,
}

impl Counters {
    fn add(&mut self, f: &FlowRecord) {
        self.bytes = self.bytes.saturating_add(f.bytes);
        self.packets = self.packets.saturating_add(f.packets);
        self.flows = self.flows.saturating_add(1);
    }

    fn merge(&mut self, other: &Counters) {
        self.bytes = self.bytes.saturating_add(other.bytes);
        self.packets = self.packets.saturating_add(other.packets);
        self.flows = self.flows.saturating_add(other.flows);
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct TalkerCounters {
    pub sent: u64,
    pub received: u64,
    pub flows: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Talker {
    pub ip: IpAddr,
    #[serde(flatten)]
    pub counters: TalkerCounters,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Pair {
    pub src: IpAddr,
    pub dst: IpAddr,
    #[serde(flatten)]
    pub counters: Counters,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Port {
    pub proto: u8,
    pub port: u16,
    #[serde(flatten)]
    pub counters: Counters,
}

/// An endpoint seen talking an industrial protocol: `server` when it answered on the
/// protocol's port (a PLC, a drive, an OPC UA server), else the client (HMI, SCADA, laptop).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OtSighting {
    pub ip: IpAddr,
    pub protocol: OtProtocol,
    pub server: bool,
    pub bytes: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct Caps {
    pub pairs: usize,
    pub talkers: usize,
    pub ports: usize,
    pub ot: usize,
    pub summaries: usize,
}

impl Caps {
    /// The normal caps, halved under `OMNIA_PROFILE=lite`.
    pub fn for_profile(lite: bool) -> Self {
        let caps = Self { pairs: 10_000, talkers: 4_096, ports: 2_048, ot: 512, summaries: 60 };
        if lite {
            Self { pairs: caps.pairs / 2, talkers: caps.talkers / 2, ports: caps.ports / 2, ot: caps.ot / 2, summaries: caps.summaries / 2 }
        } else {
            caps
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct MinuteSummary {
    /// Start of the minute (Unix seconds, multiple of 60).
    pub ts: i64,
    pub total: Counters,
    /// Flows counted in `total` whose pair did not fit the cap.
    pub overflow: Counters,
    pub talkers: Vec<Talker>,
    pub pairs: Vec<Pair>,
    pub ports: Vec<Port>,
    #[serde(skip)]
    pub ot: Vec<OtSighting>,
    /// Every pair of the minute, for the hourly table and the threat-feed check (not serialised).
    #[serde(skip)]
    pub all_pairs: Vec<Pair>,
    /// Hosts that answered from a DICOM port (TCP 104 or 11112): `sensitive_networks::gentle`.
    #[serde(skip)]
    pub dicom_servers: Vec<(IpAddr, u16)>,
}

/// The well-known side of a flow: the lower non-zero port (a client's port is the ephemeral one).
pub fn service_port(f: &FlowRecord) -> u16 {
    match (f.src_port, f.dst_port) {
        (0, d) => d,
        (s, 0) => s,
        (s, d) => s.min(d),
    }
}

pub struct Minute {
    pub start: i64,
    pairs: HashMap<(IpAddr, IpAddr), Counters>,
    talkers: HashMap<IpAddr, TalkerCounters>,
    ports: HashMap<(u8, u16), Counters>,
    ot: HashMap<(IpAddr, OtProtocol, bool), u64>,
    dicom_servers: Vec<(IpAddr, u16)>,
    total: Counters,
    overflow: Counters,
}

impl Minute {
    pub fn new(start: i64) -> Self {
        Self { start, pairs: HashMap::new(), talkers: HashMap::new(), ports: HashMap::new(), ot: HashMap::new(), dicom_servers: Vec::new(), total: Counters::default(), overflow: Counters::default() }
    }

    pub fn add(&mut self, f: &FlowRecord, caps: &Caps) {
        self.total.add(f);
        let pair_key = (f.src, f.dst);
        if self.pairs.len() < caps.pairs || self.pairs.contains_key(&pair_key) {
            self.pairs.entry(pair_key).or_default().add(f);
        } else {
            self.overflow.add(f);
        }
        for (ip, sent) in [(f.src, true), (f.dst, false)] {
            if self.talkers.len() < caps.talkers || self.talkers.contains_key(&ip) {
                let t = self.talkers.entry(ip).or_default();
                if sent {
                    t.sent = t.sent.saturating_add(f.bytes);
                    t.flows = t.flows.saturating_add(1);
                } else {
                    t.received = t.received.saturating_add(f.bytes);
                }
            }
        }
        self.note_dicom_server(f);
        let port_key = (f.proto, service_port(f));
        if self.ports.len() < caps.ports || self.ports.contains_key(&port_key) {
            self.ports.entry(port_key).or_default().add(f);
        }
        // the side on the protocol's port is the server, the other one the client
        for (server, client, port) in [(f.dst, f.src, f.dst_port), (f.src, f.dst, f.src_port)] {
            if let Some(protocol) = OtProtocol::of_port(f.proto, port) {
                for key in [(server, protocol, true), (client, protocol, false)] {
                    if self.ot.len() < caps.ot || self.ot.contains_key(&key) {
                        let bytes = self.ot.entry(key).or_default();
                        *bytes = bytes.saturating_add(f.bytes);
                    }
                }
            }
        }
    }

    /// A host that sent from a DICOM port has it open (the client side uses an ephemeral port).
    fn note_dicom_server(&mut self, f: &FlowRecord) {
        let key = (f.src, f.src_port);
        let dicom = f.proto == 6 && crate::sensitive_networks::gentle::DICOM_PORTS.contains(&f.src_port);
        if dicom && self.dicom_servers.len() < DICOM_SERVERS_CAP && !self.dicom_servers.contains(&key) {
            self.dicom_servers.push(key);
        }
    }

    pub fn summary(self) -> MinuteSummary {
        let mut talkers: Vec<Talker> = self.talkers.into_iter().map(|(ip, counters)| Talker { ip, counters }).collect();
        talkers.sort_by(|a, b| (b.counters.sent + b.counters.received).cmp(&(a.counters.sent + a.counters.received)).then(a.ip.cmp(&b.ip)));
        talkers.truncate(TOP_N);
        let mut all_pairs: Vec<Pair> = self.pairs.into_iter().map(|((src, dst), counters)| Pair { src, dst, counters }).collect();
        all_pairs.sort_by(|a, b| b.counters.bytes.cmp(&a.counters.bytes).then((a.src, a.dst).cmp(&(b.src, b.dst))));
        let pairs = all_pairs.iter().take(TOP_N).cloned().collect();
        let mut ports: Vec<Port> = self.ports.into_iter().map(|((proto, port), counters)| Port { proto, port, counters }).collect();
        ports.sort_by(|a, b| b.counters.bytes.cmp(&a.counters.bytes).then((a.proto, a.port).cmp(&(b.proto, b.port))));
        ports.truncate(TOP_N);
        let mut ot: Vec<OtSighting> = self.ot.into_iter().map(|((ip, protocol, server), bytes)| OtSighting { ip, protocol, server, bytes }).collect();
        ot.sort_by(|a, b| (a.ip, a.protocol, a.server).cmp(&(b.ip, b.protocol, b.server)));
        MinuteSummary { ts: self.start, total: self.total, overflow: self.overflow, talkers, pairs, ports, ot, all_pairs, dicom_servers: self.dicom_servers }
    }

    pub fn is_empty(&self) -> bool {
        self.total.flows == 0
    }
}

/// The last minutes merged into one view (what the traffic page shows).
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Overview {
    pub minutes: usize,
    pub from_ts: Option<i64>,
    pub total: Counters,
    pub overflow: Counters,
    pub talkers: Vec<Talker>,
    pub pairs: Vec<Pair>,
    pub ports: Vec<Port>,
}

/// Merges the top lists of `summaries` (already capped at `TOP_N` each, so bounded).
pub fn merge(summaries: &VecDeque<MinuteSummary>, minutes: usize) -> Overview {
    let picked: Vec<&MinuteSummary> = summaries.iter().rev().take(minutes).collect();
    let mut out = Overview { minutes: picked.len(), from_ts: picked.last().map(|s| s.ts), ..Overview::default() };
    let mut talkers: HashMap<IpAddr, TalkerCounters> = HashMap::new();
    let mut pairs: HashMap<(IpAddr, IpAddr), Counters> = HashMap::new();
    let mut ports: HashMap<(u8, u16), Counters> = HashMap::new();
    for s in picked {
        out.total.merge(&s.total);
        out.overflow.merge(&s.overflow);
        for t in &s.talkers {
            let e = talkers.entry(t.ip).or_default();
            e.sent = e.sent.saturating_add(t.counters.sent);
            e.received = e.received.saturating_add(t.counters.received);
            e.flows = e.flows.saturating_add(t.counters.flows);
        }
        for p in &s.pairs {
            pairs.entry((p.src, p.dst)).or_default().merge(&p.counters);
        }
        for p in &s.ports {
            ports.entry((p.proto, p.port)).or_default().merge(&p.counters);
        }
    }
    out.talkers = talkers.into_iter().map(|(ip, counters)| Talker { ip, counters }).collect();
    out.talkers.sort_by(|a, b| (b.counters.sent + b.counters.received).cmp(&(a.counters.sent + a.counters.received)).then(a.ip.cmp(&b.ip)));
    out.talkers.truncate(TOP_N);
    out.pairs = pairs.into_iter().map(|((src, dst), counters)| Pair { src, dst, counters }).collect();
    out.pairs.sort_by(|a, b| b.counters.bytes.cmp(&a.counters.bytes).then((a.src, a.dst).cmp(&(b.src, b.dst))));
    out.pairs.truncate(TOP_N);
    out.ports = ports.into_iter().map(|((proto, port), counters)| Port { proto, port, counters }).collect();
    out.ports.sort_by(|a, b| b.counters.bytes.cmp(&a.counters.bytes).then((a.proto, a.port).cmp(&(b.proto, b.port))));
    out.ports.truncate(TOP_N);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flow(src: &str, dst: &str, sport: u16, dport: u16, bytes: u64) -> FlowRecord {
        FlowRecord { src: src.parse().unwrap(), dst: dst.parse().unwrap(), src_port: sport, dst_port: dport, proto: 6, bytes, packets: 1 }
    }

    #[test]
    fn hosts_answering_from_a_dicom_port_are_noted_once() {
        let caps = Caps::for_profile(false);
        let mut minute = Minute::new(0);
        minute.add(&flow("10.20.0.5", "10.0.0.9", 104, 50123, 10), &caps);
        minute.add(&flow("10.20.0.5", "10.0.0.9", 104, 50124, 10), &caps);
        minute.add(&flow("10.0.0.9", "10.20.0.6", 50125, 11112, 10), &caps); // a request only: not proof
        minute.add(&flow("10.20.0.7", "10.0.0.9", 11112, 50126, 10), &caps);
        let mut udp = flow("10.20.0.8", "10.0.0.9", 104, 50127, 10);
        udp.proto = 17;
        minute.add(&udp, &caps);
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(minute.summary().dicom_servers, [(ip("10.20.0.5"), 104), (ip("10.20.0.7"), 11112)]);
    }

    #[test]
    fn caps_count_overflow_instead_of_growing() {
        let caps = Caps { pairs: 2, talkers: 3, ports: 1, ot: 2, summaries: 2 };
        let mut minute = Minute::new(60);
        for i in 1..=5u8 {
            minute.add(&flow(&format!("10.0.0.{i}"), "10.0.1.1", 40000 + u16::from(i), 443, 100), &caps);
        }
        assert_eq!((minute.pairs.len(), minute.talkers.len(), minute.ports.len()), (2, 3, 1));
        let summary = minute.summary();
        assert_eq!(summary.total.flows, 5);
        assert_eq!(summary.overflow.flows, 3);
        assert_eq!(summary.ports[0].port, 443);
    }

    #[test]
    fn recognises_ot_servers_and_clients_in_both_directions() {
        let caps = Caps::for_profile(false);
        let mut minute = Minute::new(0);
        minute.add(&flow("10.0.0.50", "10.0.0.10", 50000, 502, 10), &caps);
        minute.add(&flow("10.0.0.11", "10.0.0.50", 102, 50001, 10), &caps);
        let ot = minute.summary().ot;
        let has = |ip: &str, p: OtProtocol, server: bool| ot.iter().any(|s| s.ip == ip.parse::<IpAddr>().unwrap() && s.protocol == p && s.server == server);
        assert!(has("10.0.0.10", OtProtocol::ModbusTcp, true));
        assert!(has("10.0.0.50", OtProtocol::ModbusTcp, false));
        assert!(has("10.0.0.11", OtProtocol::S7comm, true));
        assert_eq!(OtProtocol::of_port(17, 2222), Some(OtProtocol::EthernetIp));
        assert_eq!(OtProtocol::of_port(6, 2222), None);
        assert_eq!(OtProtocol::from_id("opc_ua"), Some(OtProtocol::OpcUa));
    }

    #[test]
    fn merges_the_last_minutes() {
        let caps = Caps::for_profile(true);
        let mut history = VecDeque::new();
        for ts in [0, 60, 120] {
            let mut m = Minute::new(ts);
            m.add(&flow("10.0.0.1", "10.0.0.2", 40000, 80, 100), &caps);
            history.push_back(m.summary());
        }
        let view = merge(&history, 2);
        assert_eq!((view.minutes, view.from_ts, view.total.bytes), (2, Some(60), 200));
        assert_eq!(view.pairs[0].counters.flows, 2);
        assert_eq!(view.talkers[0].counters.sent + view.talkers[1].counters.sent, 200);
    }
}
