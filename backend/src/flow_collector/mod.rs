// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Flow collector: NetFlow v5/v9, IPFIX and sFlow v5 received from switches, routers and
//! firewalls, decoded by our own decoders and aggregated in memory, capped.
//!
//! Receive only: Omnia never sends anything to an exporter and never changes its
//! configuration. Off by default: an Admin enables the NetFlow/IPFIX listener (2055/udp) and the
//! sFlow listener (6343/udp) in the traffic view and lists the exporters allowed to send; any
//! other source is counted and dropped. `OMNIA_FLOWS=off` keeps every listener closed whatever
//! the setting (tests, smoke server). `OMNIA_FLOWS_NETFLOW_ADDR` / `OMNIA_FLOWS_SFLOW_ADDR`
//! override the bind addresses ("ip:port").
//!
//! Every field of a flow is attacker data: only addresses, ports and numbers are kept, never
//! payloads, and nothing in a flow decides an action. Flows towards an address of the threat
//! feeds become a threat entry for a person to look at (no block).
//!
//! Memory: every map has a cap (`aggregate::Caps`, halved under `OMNIA_PROFILE=lite`), the
//! template cache too; one 64 KiB receive buffer per open listener.

pub mod aggregate;
pub mod ipfix;
pub mod listener;
pub mod netflow_v5;
pub mod netflow_v9;
pub mod reader;
pub mod routes;
pub mod settings;
pub mod sflow;
pub mod store;
pub mod templates;

use aggregate::{Caps, Minute, MinuteSummary};
use reader::FlowRecord;
use serde::Serialize;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use templates::TemplateCache;

pub const ENV: &str = "OMNIA_FLOWS";
pub const NETFLOW_ADDR_ENV: &str = "OMNIA_FLOWS_NETFLOW_ADDR";
pub const SFLOW_ADDR_ENV: &str = "OMNIA_FLOWS_SFLOW_ADDR";
pub const DEFAULT_NETFLOW_ADDR: &str = "0.0.0.0:2055";
pub const DEFAULT_SFLOW_ADDR: &str = "0.0.0.0:6343";
/// Exporters an Admin may list.
pub const MAX_EXPORTERS: usize = 64;
/// Threat-feed hits kept for the traffic view.
const MAX_THREAT_HITS: usize = 200;
/// (local, remote) pairs already reported, so a long transfer is one entry, not one per minute.
const MAX_REPORTED: usize = 1024;
const REPORT_AGAIN_AFTER_SECS: i64 = 24 * 3600;
/// sFlow interface counters kept to turn them into rates.
const MAX_INTERFACES: usize = 1024;
/// Samples waiting for the next minute's write.
const MAX_PENDING_SAMPLES: usize = 2048;

/// Whether the environment allows listeners at all (`OMNIA_FLOWS`, on unless "off").
pub fn env_allows() -> bool {
    crate::util_parse::switch_is_on(std::env::var(ENV).ok().as_deref())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// NetFlow v5, v9 and IPFIX share one port.
    Netflow,
    Sflow,
}

#[derive(Default)]
pub struct ListenerStats {
    pub datagrams: AtomicU64,
    pub flows: AtomicU64,
    pub decode_errors: AtomicU64,
    pub unlisted: AtomicU64,
    pub rate_limited: AtomicU64,
    pub missing_templates: AtomicU64,
}

impl ListenerStats {
    pub fn json(&self) -> serde_json::Value {
        let get = |c: &AtomicU64| c.load(Ordering::Relaxed);
        serde_json::json!({
            "datagrams": get(&self.datagrams), "flows": get(&self.flows), "decode_errors": get(&self.decode_errors),
            "unlisted": get(&self.unlisted), "rate_limited": get(&self.rate_limited), "missing_templates": get(&self.missing_templates),
        })
    }
}

/// A flow with an address of the threat feeds (the feed's name and threat label are Omnia's
/// own fixed texts, never packet data).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ThreatHit {
    pub ts: i64,
    pub local: IpAddr,
    pub remote: IpAddr,
    pub feed: String,
    pub threat: String,
    pub bytes: u64,
    pub flows: u64,
}

/// A metric sample waiting for `metrics_store` (see store.rs).
#[derive(Debug, Clone, PartialEq)]
pub struct PendingSample {
    pub target: String,
    pub metric: String,
    pub value: f64,
    pub ts: f64,
}

struct State {
    current: Minute,
    history: VecDeque<MinuteSummary>,
    templates: TemplateCache,
    /// (agent, ifIndex) -> (ts, in_octets, out_octets) of the last counter sample.
    interfaces: HashMap<(IpAddr, u32), (i64, u64, u64)>,
    samples: Vec<PendingSample>,
    threat_hits: VecDeque<ThreatHit>,
    reported: HashMap<(IpAddr, IpAddr), i64>,
}

pub struct FlowCollector {
    pub caps: Caps,
    state: Mutex<State>,
    exporters: RwLock<HashSet<IpAddr>>,
    pub netflow: ListenerStats,
    pub sflow: ListenerStats,
}

fn minute_of(ts: i64) -> i64 {
    ts - ts.rem_euclid(60)
}

/// An IPv4-mapped IPv6 source (dual-stack socket) is the IPv4 address it carries.
pub fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

impl FlowCollector {
    pub fn new(lite: bool) -> Self {
        let caps = Caps::for_profile(lite);
        let templates = if lite { TemplateCache::new(256, 32) } else { TemplateCache::new(512, 64) };
        Self {
            caps,
            state: Mutex::new(State {
                current: Minute::new(0),
                history: VecDeque::new(),
                templates,
                interfaces: HashMap::new(),
                samples: Vec::new(),
                threat_hits: VecDeque::new(),
                reported: HashMap::new(),
            }),
            exporters: RwLock::new(HashSet::new()),
            netflow: ListenerStats::default(),
            sflow: ListenerStats::default(),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn stats(&self, kind: Kind) -> &ListenerStats {
        match kind {
            Kind::Netflow => &self.netflow,
            Kind::Sflow => &self.sflow,
        }
    }

    pub fn set_exporters(&self, exporters: &[IpAddr]) {
        *self.exporters.write().unwrap_or_else(|e| e.into_inner()) = exporters.iter().copied().map(canonical).collect();
    }

    pub fn is_exporter(&self, ip: IpAddr) -> bool {
        self.exporters.read().unwrap_or_else(|e| e.into_inner()).contains(&canonical(ip))
    }

    pub fn template_count(&self) -> usize {
        self.lock().templates.len()
    }

    /// Decodes one datagram from an allowed exporter and adds its flows. Returns the summary of
    /// the minute that ended, if this datagram is the first of a new minute.
    pub fn ingest(&self, kind: Kind, exporter: IpAddr, datagram: &[u8], now: i64) -> Option<MinuteSummary> {
        let stats = self.stats(kind);
        stats.datagrams.fetch_add(1, Ordering::Relaxed);
        let mut state = self.lock();
        let decoded = match kind {
            Kind::Netflow => decode_netflow(exporter, datagram, &mut state.templates).map(|(flows, missing)| {
                stats.missing_templates.fetch_add(u64::from(missing), Ordering::Relaxed);
                flows
            }),
            Kind::Sflow => sflow::decode(datagram).map(|d| {
                self.add_counters(&mut state, exporter, &d.counters, now);
                d.flows
            }),
        };
        let flows = match decoded {
            Ok(flows) => flows,
            Err(_) => {
                stats.decode_errors.fetch_add(1, Ordering::Relaxed);
                return None;
            }
        };
        stats.flows.fetch_add(flows.len() as u64, Ordering::Relaxed);
        let ended = self.roll_locked(&mut state, now);
        for flow in &flows {
            state.current.add(flow, &self.caps);
        }
        crate::shield_watch::observe_flows(&flows, now);
        ended
    }

    /// Adds already decoded flows (tests, and the decoders' callers above).
    pub fn add_flows(&self, flows: &[FlowRecord], now: i64) -> Option<MinuteSummary> {
        let mut state = self.lock();
        let ended = self.roll_locked(&mut state, now);
        for flow in flows {
            state.current.add(flow, &self.caps);
        }
        crate::shield_watch::observe_flows(flows, now);
        ended
    }

    /// Ends the running minute when `now` is past it (the ticker calls this when traffic stops).
    pub fn roll(&self, now: i64) -> Option<MinuteSummary> {
        let mut state = self.lock();
        self.roll_locked(&mut state, now)
    }

    fn roll_locked(&self, state: &mut State, now: i64) -> Option<MinuteSummary> {
        let minute = minute_of(now);
        if minute <= state.current.start {
            return None;
        }
        let ended = std::mem::replace(&mut state.current, Minute::new(minute));
        if ended.is_empty() {
            return None;
        }
        let summary = ended.summary();
        // the history keeps only the top lists
        let mut kept = summary.clone();
        kept.all_pairs = Vec::new();
        kept.ot = Vec::new();
        state.history.push_back(kept);
        while state.history.len() > self.caps.summaries {
            state.history.pop_front();
        }
        Some(summary)
    }

    fn add_counters(&self, state: &mut State, agent: IpAddr, counters: &[sflow::InterfaceCounters], now: i64) {
        for c in counters {
            let key = (agent, c.if_index);
            if !state.interfaces.contains_key(&key) && state.interfaces.len() >= MAX_INTERFACES {
                continue;
            }
            let previous = state.interfaces.insert(key, (now, c.in_octets, c.out_octets));
            let Some((ts, prev_in, prev_out)) = previous else { continue };
            let secs = now - ts;
            // a counter that went back (reboot, wrap) gives no rate this time
            if secs <= 0 || c.in_octets < prev_in || c.out_octets < prev_out {
                continue;
            }
            let rate = |delta: u64| delta as f64 * 8.0 / secs as f64;
            let target = format!("ip:{agent}");
            let values = [
                ("in_bps", rate(c.in_octets - prev_in)),
                ("out_bps", rate(c.out_octets - prev_out)),
                ("in_errors", f64::from(c.in_errors)),
                ("out_errors", f64::from(c.out_errors)),
                ("in_discards", f64::from(c.in_discards)),
                ("out_discards", f64::from(c.out_discards)),
            ];
            for (name, value) in values {
                if state.samples.len() >= MAX_PENDING_SAMPLES {
                    return;
                }
                state.samples.push(PendingSample { target: target.clone(), metric: format!("if.{}.{name}", c.if_index), value, ts: now as f64 });
            }
        }
    }

    pub fn take_samples(&self) -> Vec<PendingSample> {
        std::mem::take(&mut self.lock().samples)
    }

    pub fn overview(&self, minutes: usize) -> aggregate::Overview {
        aggregate::merge(&self.lock().history, minutes)
    }

    pub fn threat_hits(&self) -> Vec<ThreatHit> {
        self.lock().threat_hits.iter().rev().cloned().collect()
    }

    /// Keeps a hit for the view; true when this (local, remote) pair was not reported in the
    /// last day, so a threat entry should be written.
    pub fn note_threat_hit(&self, hit: ThreatHit) -> bool {
        let mut state = self.lock();
        let key = (hit.local, hit.remote);
        let fresh = state.reported.get(&key).is_none_or(|at| hit.ts - at >= REPORT_AGAIN_AFTER_SECS);
        if fresh {
            if state.reported.len() >= MAX_REPORTED {
                if let Some(oldest) = state.reported.iter().min_by_key(|(_, at)| **at).map(|(k, _)| *k) {
                    state.reported.remove(&oldest);
                }
            }
            state.reported.insert(key, hit.ts);
        }
        state.threat_hits.push_back(hit);
        while state.threat_hits.len() > MAX_THREAT_HITS {
            state.threat_hits.pop_front();
        }
        fresh
    }
}

fn decode_netflow(exporter: IpAddr, datagram: &[u8], templates: &mut TemplateCache) -> Result<(Vec<FlowRecord>, u32), reader::DecodeError> {
    let version = datagram.get(..2).map(|v| u16::from_be_bytes([v[0], v[1]]));
    match version {
        Some(netflow_v5::VERSION) => netflow_v5::decode(datagram).map(|f| (f, 0)),
        Some(netflow_v9::VERSION) => netflow_v9::decode(exporter, datagram, templates).map(|d| (d.flows, d.missing_templates)),
        Some(ipfix::VERSION) => ipfix::decode(exporter, datagram, templates).map(|d| (d.flows, d.missing_templates)),
        Some(_) => Err(reader::DecodeError::BadVersion),
        None => Err(reader::DecodeError::Truncated),
    }
}

static COLLECTOR: OnceLock<Arc<FlowCollector>> = OnceLock::new();

/// The process-wide collector (created on first use with the profile's caps).
pub fn collector(lite: bool) -> Arc<FlowCollector> {
    COLLECTOR.get_or_init(|| Arc::new(FlowCollector::new(lite))).clone()
}

#[cfg(test)]
mod tests;
