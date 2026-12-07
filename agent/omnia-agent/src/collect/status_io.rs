// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 20b-srv: load average, disk and network throughput for the status message.
//!
//! The OS gives cumulative byte counters (`/proc/diskstats` and `/sys/class/net` on Linux, the
//! volume and interface counters on Windows, both through `sysinfo`). A rate is the difference of
//! two readings over the time between them: the first status after start has no rate, a counter
//! that went backwards (reboot, interface reset) gives none, never a guessed one.

use crate::protocol::{cap_text, InterfaceRate, IoRate, LoadAvg, NetUsage, MAX_INTERFACES};
use std::time::Instant;

/// Readings closer than this give no rate (a status sent twice in a row).
pub const MIN_RATE_SECS: f64 = 1.0;

/// One reading of the cumulative counters: disks (read, written) and interfaces (name, rx, tx).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Counters {
    pub disk: Option<(u64, u64)>,
    pub net: Vec<(String, u64, u64)>,
}

/// Keeps the previous reading between status rounds.
#[derive(Default)]
pub struct IoSampler {
    last: Option<(Instant, Counters)>,
}

impl IoSampler {
    /// Rates since the previous call (none on the first call).
    pub fn rates(&mut self, now: Counters) -> (Option<IoRate>, Option<NetUsage>) {
        let at = Instant::now();
        let out = match &self.last {
            Some((before_at, before)) => {
                let secs = at.duration_since(*before_at).as_secs_f64();
                let disk = match (before.disk, now.disk) {
                    (Some(b), Some(a)) => io_rate(b, a, secs),
                    _ => None,
                };
                (disk, net_usage(&before.net, &now.net, secs))
            }
            None => (None, None),
        };
        self.last = Some((at, now));
        out
    }
}

fn round1(x: f64) -> f64 {
    (x * 10.0).round() / 10.0
}

/// Bytes per second between two readings of a counter; `None` when the time is too short or the
/// counter went backwards.
pub fn rate(before: u64, after: u64, secs: f64) -> Option<f64> {
    (secs.is_finite() && secs >= MIN_RATE_SECS && after >= before).then(|| round1((after - before) as f64 / secs))
}

pub fn io_rate(before: (u64, u64), after: (u64, u64), secs: f64) -> Option<IoRate> {
    Some(IoRate { read_bps: rate(before.0, after.0, secs)?, write_bps: rate(before.1, after.1, secs)? })
}

/// Loopback, container and VM bridges: their traffic is counted again on the real interface.
pub fn skip_interface(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n == "lo" || n.starts_with("loopback") || ["veth", "docker", "br-", "virbr", "cni", "flannel", "cali", "lxcbr"].iter().any(|p| n.starts_with(p))
}

/// Per-interface and total rates of the interfaces seen in both readings, sorted by name, at most
/// [`MAX_INTERFACES`] listed (the total counts all of them). `None` when no interface has a rate.
pub fn net_usage(before: &[(String, u64, u64)], after: &[(String, u64, u64)], secs: f64) -> Option<NetUsage> {
    let mut interfaces: Vec<InterfaceRate> = after
        .iter()
        .filter(|(name, _, _)| !skip_interface(name))
        .filter_map(|(name, rx, tx)| {
            let (_, brx, btx) = before.iter().find(|(b, _, _)| b == name)?;
            Some(InterfaceRate { name: cap_text(name), rx_bps: rate(*brx, *rx, secs)?, tx_bps: rate(*btx, *tx, secs)? })
        })
        .collect();
    if interfaces.is_empty() {
        return None;
    }
    interfaces.sort_by(|a, b| a.name.cmp(&b.name));
    interfaces.dedup_by(|a, b| a.name == b.name);
    let rx_bps = round1(interfaces.iter().map(|i| i.rx_bps).sum());
    let tx_bps = round1(interfaces.iter().map(|i| i.tx_bps).sum());
    interfaces.truncate(MAX_INTERFACES);
    Some(NetUsage { rx_bps, tx_bps, interfaces })
}

/// Read and written bytes of the mounted disks, each device counted once (several mounts of one
/// device, e.g. btrfs sub-volumes, share its counters).
pub fn disk_totals(devices: &[(String, u64, u64)]) -> (u64, u64) {
    let mut seen: Vec<&str> = Vec::new();
    let mut total = (0u64, 0u64);
    for (name, read, written) in devices {
        if seen.contains(&name.as_str()) {
            continue;
        }
        seen.push(name);
        total = (total.0.saturating_add(*read), total.1.saturating_add(*written));
    }
    total
}

/// A load average only when every value is a finite non-negative number (two decimals).
pub fn load(one: f64, five: f64, fifteen: f64) -> Option<LoadAvg> {
    let ok = |x: f64| x.is_finite() && x >= 0.0;
    let r2 = |x: f64| (x * 100.0).round() / 100.0;
    (ok(one) && ok(five) && ok(fifteen)).then(|| LoadAvg { one: r2(one), five: r2(five), fifteen: r2(fifteen) })
}

/// The load average of the machine: Unix only (Windows has none; `sysinfo` emulates it there with
/// a background thread, which this agent does not want).
#[cfg(unix)]
pub fn load_average() -> Option<LoadAvg> {
    let l = sysinfo::System::load_average().ok()?;
    load(l.one, l.five, l.fifteen)
}

#[cfg(not(unix))]
pub fn load_average() -> Option<LoadAvg> {
    None
}

/// The interfaces' cumulative counters now (empty when they cannot be read).
pub fn net_counters() -> Vec<(String, u64, u64)> {
    let Ok(networks) = sysinfo::Networks::new_with_refreshed_list() else { return Vec::new() };
    networks.iter().map(|(name, data)| (name.to_string_lossy().into_owned(), data.total_received(), data.total_transmitted())).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn iface(name: &str, rx: u64, tx: u64) -> (String, u64, u64) {
        (name.to_string(), rx, tx)
    }

    #[test]
    fn a_rate_needs_two_sane_readings() {
        assert_eq!(rate(1_000, 61_000, 60.0), Some(1000.0));
        assert_eq!(rate(0, 100, 300.0), Some(0.3));
        assert_eq!(rate(5_000, 4_000, 60.0), None, "a counter reset gives no rate");
        assert_eq!(rate(0, 100, 0.2), None, "too close together");
        assert_eq!(rate(0, 100, f64::NAN), None);
        assert_eq!(io_rate((0, 0), (3_000, 6_000), 300.0), Some(IoRate { read_bps: 10.0, write_bps: 20.0 }));
        assert_eq!(io_rate((10, 0), (5, 6_000), 300.0), None);
    }

    #[test]
    fn network_rates_leave_out_loopback_and_bridges() {
        let before = vec![iface("lo", 0, 0), iface("eth0", 1_000, 2_000), iface("docker0", 0, 0), iface("wlan0", 0, 0)];
        let after = vec![
            iface("wlan0", 600, 300),
            iface("lo", 999_999, 999_999),
            iface("eth0", 61_000, 32_000),
            iface("docker0", 50_000, 50_000),
            iface("veth12ab", 1, 1),
            iface("tun0", 5, 5),
        ];
        let n = net_usage(&before, &after, 60.0).unwrap();
        let names: Vec<&str> = n.interfaces.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, vec!["eth0", "wlan0"], "sorted; tun0 has no earlier reading");
        assert_eq!((n.interfaces[0].rx_bps, n.interfaces[0].tx_bps), (1000.0, 500.0));
        assert_eq!((n.rx_bps, n.tx_bps), (1010.0, 505.0));
        assert_eq!(net_usage(&[], &after, 60.0), None, "first reading: no rate");
        assert_eq!(net_usage(&before, &[iface("eth0", 0, 0)], 60.0), None, "counter reset");
        assert!(skip_interface("Loopback Pseudo-Interface 1") && skip_interface("br-3f2a") && !skip_interface("Ethernet"));
    }

    #[test]
    fn the_interface_list_is_capped_but_the_total_counts_all() {
        let before: Vec<_> = (0..MAX_INTERFACES + 8).map(|i| iface(&format!("eth{i:02}"), 0, 0)).collect();
        let after: Vec<_> = (0..MAX_INTERFACES + 8).map(|i| iface(&format!("eth{i:02}"), 100, 10)).collect();
        let n = net_usage(&before, &after, 10.0).unwrap();
        assert_eq!(n.interfaces.len(), MAX_INTERFACES);
        assert_eq!(n.rx_bps, (MAX_INTERFACES + 8) as f64 * 10.0);
    }

    #[test]
    fn disk_totals_count_each_device_once() {
        let devices = vec![iface("/dev/sda2", 100, 10), iface("/dev/sda2", 100, 10), iface("/dev/nvme0n1p1", 5, 1)];
        assert_eq!(disk_totals(&devices), (105, 11));
        assert_eq!(disk_totals(&[]), (0, 0));
    }

    #[test]
    fn load_needs_real_numbers() {
        assert_eq!(load(0.123, 1.0, 2.456), Some(LoadAvg { one: 0.12, five: 1.0, fifteen: 2.46 }));
        assert_eq!(load(f64::NAN, 1.0, 1.0), None);
        assert_eq!(load(-1.0, 1.0, 1.0), None);
    }

    #[test]
    fn the_sampler_has_no_rate_on_its_first_reading() {
        let mut s = IoSampler::default();
        let c = Counters { disk: Some((0, 0)), net: vec![iface("eth0", 0, 0)] };
        assert_eq!(s.rates(c.clone()), (None, None));
        // the second call comes a few microseconds later: under MIN_RATE_SECS, still no rate
        assert_eq!(s.rates(c), (None, None));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn this_machine_has_a_load_and_counters() {
        assert!(load_average().is_some());
        assert!(!net_counters().is_empty());
    }
}
