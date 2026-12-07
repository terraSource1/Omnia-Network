// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Inventory, status and security posture (session 13b). Read-only: fixed OS commands with
//! argument lists and timeouts (`cmd`), files under `/sys` `/proc` `/etc`, and `sysinfo`.
//! Parsers are pure functions tested on recorded output of all three OSes.
//!
//! Schedule: inventory at start and every 24 h, status every 5 min, posture every 1 h (first one a
//! minute after start), the slow update query once a day (first one ten minutes after start, in a
//! round of its own; its result is cached and goes out with the following posture messages).
//! Session 19f: listening ports and connections (`network`) at start and every hour, with the
//! cached list of packages that have a security update waiting (Linux).
//! Session 20a-net: the network message also carries the facts of the public-server checks
//! (`server_checks`, Linux).

pub mod cmd;
pub mod inventory;
pub mod network;
pub mod posture;
pub mod posture_linux;
pub mod posture_macos;
pub mod posture_windows;
pub mod server_checks;
pub mod status;
pub mod status_io;
pub mod store_apps;
pub mod updates_linux;

use crate::protocol::{ROUTE_INVENTORY, ROUTE_NETWORK, ROUTE_POSTURE, ROUTE_STATUS};

pub const INVENTORY_EVERY: f64 = 24.0 * 3600.0;
pub const STATUS_EVERY: f64 = 5.0 * 60.0;
pub const POSTURE_EVERY: f64 = 3600.0;
pub const UPDATES_EVERY: f64 = 24.0 * 3600.0;
pub const NETWORK_EVERY: f64 = 3600.0;
/// Delays after start so the heavy parts do not all run in the first round.
pub const POSTURE_FIRST_AFTER: f64 = 60.0;
pub const UPDATES_FIRST_AFTER: f64 = 600.0;

/// Last run times (UNIX seconds) and cached slow results.
pub struct CollectState {
    started: Option<f64>,
    last_inventory: Option<f64>,
    last_status: Option<f64>,
    last_posture: Option<f64>,
    last_updates: Option<f64>,
    last_network: Option<f64>,
    /// `updates_pending` (and related) checks of the last daily query.
    updates: Vec<crate::protocol::PostureCheck>,
    /// The security updates of the last daily query (Linux), sent with the network messages.
    security_updates: Option<posture_linux::SecurityList>,
    /// Kept between status rounds so CPU % is the average since the previous sample.
    cpu: Option<status::CpuSampler>,
    /// Why a posture or update round gave no usable result, for `agent.log` (`take_notes`).
    notes: Vec<String>,
}

impl Default for CollectState {
    fn default() -> Self {
        Self::new()
    }
}

impl CollectState {
    pub fn new() -> Self {
        CollectState {
            started: None,
            last_inventory: None,
            last_status: None,
            last_posture: None,
            last_updates: None,
            last_network: None,
            updates: Vec::new(),
            security_updates: None,
            cpu: None,
            notes: Vec::new(),
        }
    }

    /// The failure notes of the last rounds, emptied: at most one per posture or update round.
    pub fn take_notes(&mut self) -> Vec<String> {
        std::mem::take(&mut self.notes)
    }
}

/// Due when never run, when `every` has passed, or when the clock went backwards.
fn due(last: Option<f64>, now: f64, every: f64) -> bool {
    match last {
        None => true,
        Some(t) => now - t >= every || now < t,
    }
}

/// What is due now, as plain flags (pure: the schedule is tested without running anything).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Due {
    pub inventory: bool,
    pub status: bool,
    pub posture: bool,
    pub updates: bool,
    pub network: bool,
}

pub fn schedule(state: &CollectState, now: f64) -> Due {
    let started = state.started.unwrap_or(now);
    let since_start = if now >= started { now - started } else { f64::MAX };
    let updates = since_start >= UPDATES_FIRST_AFTER && due(state.last_updates, now, UPDATES_EVERY);
    let posture = !updates && since_start >= POSTURE_FIRST_AFTER && due(state.last_posture, now, POSTURE_EVERY);
    Due {
        inventory: due(state.last_inventory, now, INVENTORY_EVERY),
        status: due(state.last_status, now, STATUS_EVERY),
        posture,
        updates,
        network: due(state.last_network, now, NETWORK_EVERY),
    }
}

/// Messages due now: (route, JSON body). Never blocks longer than the per-command timeouts.
pub fn due_messages(state: &mut CollectState, now: f64, cfg: &crate::config::Config) -> Vec<(&'static str, serde_json::Value)> {
    if state.started.is_none_or(|s| now < s) {
        state.started = Some(now);
    }
    let mut plan = schedule(state, now);
    // modules switched off by the central configuration (session 20b-conn B); status always goes
    let modules = cfg.modules;
    plan.inventory &= modules.inventory;
    plan.posture &= modules.posture;
    plan.updates &= modules.posture || modules.network;
    plan.network &= modules.network;
    let mut out = Vec::new();
    if plan.inventory {
        state.last_inventory = Some(now);
        out.push((ROUTE_INVENTORY, json(&inventory::collect(now))));
    }
    if plan.status {
        state.last_status = Some(now);
        let sampler = state.cpu.get_or_insert_with(status::CpuSampler::new);
        out.push((ROUTE_STATUS, json(&status::collect(sampler, now))));
    }
    if plan.updates {
        state.last_updates = Some(now);
        let (checks, security, note) = posture::updates();
        state.updates = checks;
        state.notes.extend(note);
        // a failed query keeps the last list
        if security.is_some() {
            state.security_updates = security;
        }
    }
    if plan.posture {
        state.last_posture = Some(now);
        let (report, note) = posture::collect(&state.updates, now);
        state.notes.extend(note);
        out.push((ROUTE_POSTURE, json(&report)));
    }
    if plan.network {
        state.last_network = Some(now);
        let mut report = network::collect(state.security_updates.clone(), now);
        if modules.server_checks {
            report.server_checks = server_checks::collect();
        }
        out.push((ROUTE_NETWORK, json(&report)));
    }
    out
}

fn json<T: serde::Serialize>(value: &T) -> serde_json::Value {
    serde_json::to_value(value).unwrap_or(serde_json::Value::Null)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(state: &mut CollectState, now: f64) -> Due {
        if state.started.is_none() {
            state.started = Some(now);
        }
        let d = schedule(state, now);
        if d.inventory {
            state.last_inventory = Some(now);
        }
        if d.status {
            state.last_status = Some(now);
        }
        if d.posture {
            state.last_posture = Some(now);
        }
        if d.updates {
            state.last_updates = Some(now);
        }
        if d.network {
            state.last_network = Some(now);
        }
        d
    }

    #[test]
    fn the_schedule_spreads_the_work() {
        let mut s = CollectState::new();
        let t0 = 1_000_000.0;
        assert_eq!(at(&mut s, t0), Due { inventory: true, status: true, posture: false, updates: false, network: true });
        assert_eq!(at(&mut s, t0 + 30.0), Due::default());
        assert_eq!(at(&mut s, t0 + 61.0), Due { posture: true, ..Due::default() });
        assert_eq!(at(&mut s, t0 + 301.0), Due { status: true, ..Due::default() });
        // the update query has a round of its own
        assert_eq!(at(&mut s, t0 + 601.0), Due { status: true, updates: true, ..Due::default() });
        assert_eq!(at(&mut s, t0 + 3661.0), Due { status: true, posture: true, network: true, ..Due::default() });
        assert_eq!(at(&mut s, t0 + 86_401.0), Due { inventory: true, status: true, posture: true, updates: false, network: true });
        assert_eq!(at(&mut s, t0 + 86_402.0), Due::default());
        assert_eq!(at(&mut s, t0 + 87_001.0), Due { status: true, updates: true, ..Due::default() });
    }

    /// Manual measurement: `cargo test --release --lib collect::tests::measure -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn measure_a_full_collection() {
        #[cfg(target_os = "linux")]
        fn rss_kb() -> u64 {
            std::fs::read_to_string("/proc/self/status")
                .ok()
                .and_then(|s| s.lines().find(|l| l.starts_with("VmRSS:")).and_then(|l| l.split_whitespace().nth(1)?.parse().ok()))
                .unwrap_or(0)
        }
        #[cfg(not(target_os = "linux"))]
        fn rss_kb() -> u64 {
            0
        }
        let before = rss_kb();
        let t = std::time::Instant::now();
        let mut sampler = status::CpuSampler::new();
        let inv = inventory::collect(1.0);
        let t_inv = t.elapsed();
        let st = status::collect(&mut sampler, 1.0);
        let t_status = t.elapsed() - t_inv;
        let (p, _) = posture::collect(&[], 1.0);
        let t_posture = t.elapsed() - t_inv - t_status;
        let u = posture::updates();
        let t_net = std::time::Instant::now();
        let n = network::collect(u.1.clone(), 1.0);
        let t_net = t_net.elapsed();
        let t_updates = t.elapsed() - t_inv - t_status - t_posture;
        let second = status::collect(&mut sampler, 2.0);
        let after = rss_kb();
        println!("inventory {t_inv:?}, status {t_status:?} (first, with 200 ms CPU prime), posture {t_posture:?}, updates {t_updates:?}");
        println!("RSS before {before} kB, after {after} kB, peak-ish delta {} kB", after.saturating_sub(before));
        println!("{}", serde_json::to_string(&inv).unwrap());
        println!("{}", serde_json::to_string(&second).unwrap());
        println!("{}", serde_json::to_string(&p).unwrap());
        println!("{}", serde_json::to_string(&u.0).unwrap());
        println!("network {t_net:?}: {} ports, {} connections, {:?} security updates", n.ports.len(), n.connections.len(), n.security_updates.as_ref().map(Vec::len));
        let _ = st;
    }

    #[test]
    fn a_clock_that_goes_back_makes_everything_due_again() {
        let mut s = CollectState::new();
        at(&mut s, 5000.0);
        at(&mut s, 5700.0);
        let d = at(&mut s, 100.0);
        assert!(d.inventory && d.status);
    }
}
