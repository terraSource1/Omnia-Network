// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Omnia Shield VP4: watch for exploitation attempts against vulnerable devices.
//!
//! Watched services ("targets") are the vulnerable ports of the devices that have an active
//! protection (`shield_protections`, its allowed sources) or an open finding of an exploited
//! vulnerability (KEV) without one (`crate::shield::candidates`, the ports of its measures).
//! Only Omnia's own data is read, nothing is sent anywhere:
//! - flows (NetFlow/IPFIX/sFlow): `observe_flows`, called by the flow collector for every
//!   decoded flow, keeps the (source, target, port) seen on a watched service;
//! - probes of this host (decoy ports and `[UFW BLOCK]` lines): `observe_local_probe`, called by
//!   the port-scan detector, when this host is a watched device;
//! - firewall logs received by the log collector: netfilter lines (`SRC= DST= PROTO= DPT=`)
//!   in `log_events` (`logs.rs`).
//!
//! A source outside the protection's allowed list (for a KEV finding without a protection: a
//! source that is no registered device) reaching the port becomes an entry in `shield_attempts`
//! and a threat of the fixed type `SHIELD_EXPLOIT_ATTEMPT` (severity HIGH, never escalated, so
//! no quarantine proposal starts by itself). Alert only: nothing is blocked, no configuration is
//! changed. Deduplicated per (source, target, protocol, port): one alert, again after
//! `REALERT_AFTER_SECS`; at most `MAX_ALERTS_PER_HOUR` alerts in all, the rest only counted.
//!
//! Memory: watched keys and pending sightings are capped (`MAX_TARGETS`, `MAX_PENDING`); the
//! table has a row cap and a retention, halved under `OMNIA_PROFILE=lite`. Every query is
//! bounded. `OMNIA_SHIELD_WATCH=off` keeps the loop from starting (tests, smoke server).

pub mod logs;
pub mod routes;
pub mod store;
pub mod targets;

#[cfg(test)]
mod tests;

use crate::context::AppContext;
use crate::flow_collector::reader::FlowRecord;
use serde::Serialize;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex, RwLock};
use std::time::Duration;

pub const ENV: &str = "OMNIA_SHIELD_WATCH";
pub const THREAT_TYPE: &str = "SHIELD_EXPLOIT_ATTEMPT";
pub const TCP: u8 = 6;
pub const UDP: u8 = 17;
const TICK: Duration = Duration::from_secs(60);
/// Targets are read again this often (candidates and protections change slowly).
const TARGETS_REFRESH_SECS: i64 = 300;
/// Watched (device, protocol, port) keys at most.
pub const MAX_TARGETS: usize = 2_048;
/// Distinct sightings kept between two ticks; more are counted as dropped.
pub const MAX_PENDING: usize = 1_024;
/// The same (source, target, protocol, port) alerts again only after this long.
pub const REALERT_AFTER_SECS: f64 = 6.0 * 3600.0;
/// New threats written per hour at most (sightings beyond it are stored and counted only).
pub const MAX_ALERTS_PER_HOUR: usize = 30;

/// Where a sighting comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Via {
    Flow,
    Probe,
    Log,
}

impl Via {
    pub fn id(self) -> &'static str {
        match self {
            Via::Flow => "flow",
            Via::Probe => "probe",
            Via::Log => "log",
        }
    }
}

/// Traffic from `src` to the service `proto`/`port` of `dst`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Sighting {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub proto: u8,
    pub port: u16,
    pub via: Via,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Seen {
    pub count: u64,
    pub first: i64,
    pub last: i64,
}

pub fn proto_name(proto: u8) -> &'static str {
    if proto == UDP {
        "udp"
    } else {
        "tcp"
    }
}

/// What the detectors share with the loop: the watched keys and the sightings since the last tick.
#[derive(Default)]
pub struct Watch {
    armed: AtomicBool,
    keys: RwLock<HashSet<(IpAddr, u8, u16)>>,
    pending: Mutex<HashMap<Sighting, Seen>>,
    pub dropped: AtomicU64,
}

impl Watch {
    /// Replaces the watched keys (capped); an empty set disarms every hook.
    pub fn set_keys(&self, keys: HashSet<(IpAddr, u8, u16)>) {
        let keys: HashSet<_> = keys.into_iter().map(|(ip, p, port)| (crate::flow_collector::canonical(ip), p, port)).take(MAX_TARGETS).collect();
        self.armed.store(!keys.is_empty(), Ordering::Relaxed);
        *self.keys.write().unwrap_or_else(|e| e.into_inner()) = keys;
    }

    pub fn is_armed(&self) -> bool {
        self.armed.load(Ordering::Relaxed)
    }

    pub fn watches(&self, ip: IpAddr, proto: u8, port: u16) -> bool {
        self.keys.read().unwrap_or_else(|e| e.into_inner()).contains(&(crate::flow_collector::canonical(ip), proto, port))
    }

    pub fn key_count(&self) -> usize {
        self.keys.read().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// Keeps a sighting (a new one only while under `MAX_PENDING`).
    pub fn note(&self, s: Sighting, now: i64) {
        let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(seen) = pending.get_mut(&s) {
            seen.count = seen.count.saturating_add(1);
            seen.last = seen.last.max(now);
            return;
        }
        if pending.len() >= MAX_PENDING {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        pending.insert(s, Seen { count: 1, first: now, last: now });
    }

    pub fn take(&self) -> Vec<(Sighting, Seen)> {
        std::mem::take(&mut *self.pending.lock().unwrap_or_else(|e| e.into_inner())).into_iter().collect()
    }

    /// Flows on a watched service, in either direction (a sampled answer names the client as
    /// its destination). Cheap when nothing is watched: one atomic read.
    pub fn observe_flows(&self, flows: &[FlowRecord], now: i64) {
        if !self.is_armed() {
            return;
        }
        let hits: Vec<Sighting> = {
            let keys = self.keys.read().unwrap_or_else(|e| e.into_inner());
            flows
                .iter()
                .filter(|f| f.proto == TCP || f.proto == UDP)
                .filter_map(|f| {
                    let (src, dst) = (crate::flow_collector::canonical(f.src), crate::flow_collector::canonical(f.dst));
                    if src == dst {
                        None
                    } else if keys.contains(&(dst, f.proto, f.dst_port)) {
                        Some(Sighting { src, dst, proto: f.proto, port: f.dst_port, via: Via::Flow })
                    } else if keys.contains(&(src, f.proto, f.src_port)) {
                        Some(Sighting { src: dst, dst: src, proto: f.proto, port: f.src_port, via: Via::Flow })
                    } else {
                        None
                    }
                })
                .collect()
        };
        for s in hits {
            self.note(s, now);
        }
    }
}

static WATCH: LazyLock<Watch> = LazyLock::new(Watch::default);

/// The process-wide watch the detectors feed.
pub fn watch() -> &'static Watch {
    &WATCH
}

/// Hook of the flow collector (see `flow_collector::FlowCollector::ingest`).
pub fn observe_flows(flows: &[FlowRecord], now: i64) {
    WATCH.observe_flows(flows, now);
}

/// Hook of the port-scan detector: a probe of `port` on this host (decoy listener or a
/// `[UFW BLOCK]` line, whose protocol is not passed on: TCP is tried first, then UDP).
pub async fn observe_local_probe(ctx: &AppContext, src_ip: &str, port: u16) {
    if !WATCH.is_armed() {
        return;
    }
    let Ok(src) = src_ip.trim().parse::<IpAddr>() else { return };
    let host = ctx.threats.host_identity().await;
    let now = crate::util_time::now_secs() as i64;
    for local in host.local_ips.iter().filter_map(|ip| ip.parse::<IpAddr>().ok()) {
        if let Some(proto) = [TCP, UDP].into_iter().find(|p| WATCH.watches(local, *p, port)) {
            if local != src {
                WATCH.note(Sighting { src, dst: local, proto, port, via: Via::Probe }, now);
            }
            return;
        }
    }
}

/// Alerts written in the last hour (the rate limit).
#[derive(Default)]
pub struct RateLimit {
    sent: VecDeque<f64>,
}

impl RateLimit {
    pub fn allow(&mut self, now: f64) -> bool {
        while self.sent.front().is_some_and(|t| now - t >= 3600.0) {
            self.sent.pop_front();
        }
        if self.sent.len() >= MAX_ALERTS_PER_HOUR {
            return false;
        }
        self.sent.push_back(now);
        true
    }
}

/// The loop's own state between ticks.
#[derive(Default)]
pub struct State {
    pub targets: targets::Targets,
    pub refreshed_at: i64,
    pub rate: RateLimit,
    pub log_cursor: Option<i64>,
    pub pruned_at: i64,
}

/// One pass: refresh the targets when due, collect the sightings, store and alert.
pub async fn run_once(ctx: &AppContext, state: &mut State, now: i64) {
    if state.refreshed_at == 0 || now - state.refreshed_at >= TARGETS_REFRESH_SECS {
        match targets::load(&ctx.pool, ctx.settings.lite).await {
            Ok(loaded) => {
                WATCH.set_keys(loaded.keys());
                state.targets = loaded;
            }
            Err(e) => tracing::warn!("shield watch: targets not loaded: {e}"),
        }
        state.refreshed_at = now;
    }
    if WATCH.is_armed() {
        if let Err(e) = logs::scan(&ctx.pool, &WATCH, &mut state.log_cursor, now).await {
            tracing::debug!("shield watch: log scan skipped: {e}");
        }
    }
    let sightings = WATCH.take();
    if !sightings.is_empty() {
        if let Err(e) = store::process(ctx, &state.targets, &mut state.rate, &sightings, now as f64).await {
            tracing::warn!("shield watch: sightings not stored: {e}");
        }
    }
    if now - state.pruned_at >= 3600 {
        if let Err(e) = store::prune(&ctx.pool, ctx.settings.lite, now as f64).await {
            tracing::warn!("shield watch: prune failed: {e}");
        }
        state.pruned_at = now;
    }
}

/// Starts the loop unless `OMNIA_SHIELD_WATCH=off`.
pub fn spawn(ctx: AppContext) {
    if !crate::util_parse::switch_is_on(std::env::var(ENV).ok().as_deref()) {
        tracing::info!("shield watch off ({ENV})");
        return;
    }
    tokio::spawn(async move {
        let mut state = State::default();
        let mut ticker = tokio::time::interval(TICK);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            run_once(&ctx, &mut state, crate::util_time::now_secs() as i64).await;
        }
    });
}
