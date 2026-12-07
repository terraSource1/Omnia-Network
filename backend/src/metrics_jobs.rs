// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Background jobs of the metric history: compaction (`metrics_compaction`), trigger evaluation
//! (`triggers`) and service checks (`service_checks`), plus the ping latency the network monitor
//! hands over. `OMNIA_METRICS=off` switches all of it off (the tests and the smoke server do);
//! each loop costs nothing until its table exists.

use crate::context::AppContext;
use crate::metrics_store::{self, Sample};
use crate::util_parse::switch_is_on;
use std::sync::atomic::{AtomicU64, Ordering};

pub const ENABLE_ENV: &str = "OMNIA_METRICS";
/// Ping samples are written at most once per this many seconds (the monitor cycles every 3 s): 500
/// devices then cost about 290,000 minute rows a day, inside the minute table's cap.
const PING_EVERY_SECS: u64 = 300;
static LAST_PING_WRITE: AtomicU64 = AtomicU64::new(0);

pub fn enabled() -> bool {
    switch_is_on(std::env::var(ENABLE_ENV).ok().as_deref())
}

/// Starts the three loops (called once from main when `enabled()`).
pub fn spawn(ctx: AppContext) {
    tokio::spawn(crate::metrics_compaction::run(ctx.pool.clone(), ctx.settings.lite));
    tokio::spawn(crate::service_checks::run(ctx.pool.clone()));
    tokio::spawn(crate::triggers::run(ctx));
}

/// Whether a ping batch taken at `now` is due, given the last write; claims the slot when it is.
fn claim_ping_slot(last: &AtomicU64, now: u64) -> bool {
    let previous = last.load(Ordering::Relaxed);
    now.saturating_sub(previous) >= PING_EVERY_SECS && last.compare_exchange(previous, now, Ordering::Relaxed, Ordering::Relaxed).is_ok()
}

/// One device of a ping cycle: `(asset id, ip, answered ping, round-trip ms)`.
pub type PingResult = (Option<i64>, String, bool, f64);

/// The samples of one ping cycle: `ping.up` for every device, `ping.rtt_ms` for those that answered.
pub fn ping_samples(results: &[PingResult], ts: f64) -> Vec<Sample> {
    let mut out = Vec::with_capacity(results.len() * 2);
    for (device_id, ip, online, rtt) in results {
        if ip.parse::<std::net::IpAddr>().is_err() {
            continue;
        }
        let target = format!("ip:{ip}");
        out.push(Sample { source: "ping", device_id: *device_id, target: target.clone(), metric: "ping.up".into(), value: if *online { 1.0 } else { 0.0 }, ts });
        if *online && rtt.is_finite() && *rtt >= 0.0 {
            out.push(Sample { source: "ping", device_id: *device_id, target, metric: "ping.rtt_ms".into(), value: *rtt, ts });
        }
    }
    out
}

/// Called by the network monitor after each cycle; writes at most once every 5 minutes, in the background.
pub fn record_ping_cycle(ctx: &AppContext, results: Vec<PingResult>) {
    if results.is_empty() || !enabled() {
        return;
    }
    let now = crate::util_time::now_secs();
    if !claim_ping_slot(&LAST_PING_WRITE, now as u64) {
        return;
    }
    let pool = ctx.pool.clone();
    tokio::spawn(async move {
        if let Err(e) = metrics_store::record_samples(&pool, &ping_samples(&results, now)).await {
            tracing::warn!("ping samples not written: {e}");
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ping_samples_skip_bad_addresses_and_missing_latency() {
        let results = vec![(Some(1), "10.0.0.5".to_string(), true, 1.5), (None, "10.0.0.6".to_string(), false, 0.0), (Some(3), "not-an-ip".to_string(), true, 1.0)];
        let samples = ping_samples(&results, 100.0);
        let keys: Vec<(String, String, f64)> = samples.iter().map(|s| (s.target.clone(), s.metric.clone(), s.value)).collect();
        assert_eq!(
            keys,
            vec![
                ("ip:10.0.0.5".into(), "ping.up".into(), 1.0),
                ("ip:10.0.0.5".into(), "ping.rtt_ms".into(), 1.5),
                ("ip:10.0.0.6".into(), "ping.up".into(), 0.0)
            ]
        );
        assert_eq!(samples[0].device_id, Some(1));
    }

    #[test]
    fn ping_writes_are_throttled() {
        let last = AtomicU64::new(0);
        assert!(claim_ping_slot(&last, 1000));
        assert!(!claim_ping_slot(&last, 1000 + PING_EVERY_SECS - 1));
        assert!(claim_ping_slot(&last, 1000 + PING_EVERY_SECS));
    }
}
