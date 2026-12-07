// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The network monitor, ported from `NetworkMonitor` in src/core/network_monitor.py:
//! the pinger cycle (ping, read-only service check, kernel neighbour cache, DHCP and
//! NIC roaming, disconnection log and real-time events), the telemetry receiver, the
//! retention prune, and the background loop that runs them every 3 seconds.
//!
//! Exactly one monitor writes disconnections:
//! - cycles in this process run one at a time (`cycle` mutex);
//! - a connection change is written only if the row still holds the state the cycle
//!   read (compare-and-set), so a concurrent writer cannot make it log the same drop twice;
//! - the background loop runs only while it holds the `network_monitor_lease` row in
//!   `system_settings`, which Python's loop also claims (`NETWORK_MONITOR_ENABLED`
//!   switches Python's off; `OMNIA_NETWORK_MONITOR=off` switches this one off).
//!
//! Files: `asset` (the inventory row and Python text helpers), `cycle` (probing and roaming),
//! `transitions` (state writes, history, log and events), `telemetry` (the telemetry receiver),
//! `scheduler` (lease, background loop, prune, scheduled LAN scan).

mod asset;
mod cycle;
mod scheduler;
mod telemetry;
mod transitions;

pub use asset::{format_duration, hostname_matches_asset};
pub use cycle::run_pinger_cycle;
pub use scheduler::{claim_lease, loop_enabled, spawn_background_loop, RETENTION_DAYS};
pub use telemetry::process_telemetry;

use crate::correlation::FlapHistory;
use crate::net_probe;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

pub const ENABLE_ENV: &str = "OMNIA_NETWORK_MONITOR";
const LOOKUP_CONCURRENCY: usize = 32;
const HOSTNAME_TTL: Duration = Duration::from_secs(60);
const HOSTNAME_TIMEOUT: Duration = Duration::from_millis(800);
pub const LEASE_KEY: &str = "network_monitor_lease";
pub const LEASE_OWNER: &str = "rust";

pub struct NetworkMonitor {
    /// One pinger cycle at a time; the flap history belongs to the cycle.
    cycle: tokio::sync::Mutex<FlapHistory>,
    hostnames: Mutex<HashMap<String, (Option<String>, Instant)>>,
}

impl Default for NetworkMonitor {
    fn default() -> Self {
        Self { cycle: tokio::sync::Mutex::new(FlapHistory::default()), hostnames: Mutex::new(HashMap::new()) }
    }
}

pub(super) use crate::util_time::now_secs;
impl NetworkMonitor {
    /// `resolve_hostname`: reverse DNS with a 60 s cache (failures are cached too).
    pub(super) async fn resolve_hostname(&self, ip: &str) -> Option<String> {
        if let Some((name, at)) = self.hostnames.lock().unwrap_or_else(|e| e.into_inner()).get(ip) {
            if at.elapsed() < HOSTNAME_TTL {
                return name.clone();
            }
        }
        let name = net_probe::reverse_lookup(ip, HOSTNAME_TIMEOUT).await;
        self.hostnames.lock().unwrap_or_else(|e| e.into_inner()).insert(ip.to_string(), (name.clone(), Instant::now()));
        name
    }

    /// Resolves many addresses at once into the cache (Python looks them up one by one).
    pub(super) async fn prefetch_hostnames(self: &Arc<Self>, ips: Vec<String>) {
        let ips: Vec<String> = {
            let cache = self.hostnames.lock().unwrap_or_else(|e| e.into_inner());
            ips.into_iter().filter(|ip| !cache.get(ip).is_some_and(|(_, at)| at.elapsed() < HOSTNAME_TTL)).collect()
        };
        if ips.is_empty() {
            return;
        }
        let gate = Arc::new(Semaphore::new(LOOKUP_CONCURRENCY));
        let lookups = ips.into_iter().map(|ip| {
            let (gate, monitor) = (gate.clone(), self.clone());
            async move {
                let _permit = gate.acquire().await;
                monitor.resolve_hostname(&ip).await;
            }
        });
        net_probe::join_all_ordered(lookups).await;
    }
}
