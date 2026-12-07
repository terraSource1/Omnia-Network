// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Server performance read over SSH without an agent (session 20b-srv, part D): the parser of
//! `ssh::Command::Performance` and the rates between two readings.
//!
//! The command prints fixed files of `/proc` (`loadavg`, `uptime`, `meminfo`, `net/dev`,
//! `diskstats`, the first line of `stat`), each after a `#omnia-file <name>` mark, then `df -P -k`
//! after `#omnia-df`. Instant values (load, memory, disk use, uptime) come from one reading; CPU,
//! network and disk I/O are counters, turned into a percentage or bytes per second only from two
//! readings of the same boot (the server's own uptime is the clock). Nothing is ever guessed: a
//! part that cannot be read, a counter that went back (reboot, wrap) or a first reading gives no
//! value for that metric. Metric names are the ones of `crate::server_history`.
//!
//! Everything printed by the server is untrusted: numbers must parse and be finite, mount points
//! are cleaned and capped, at most `MAX_MOUNTS` partitions are kept.

use super::parse::clean;

/// Partitions kept per reading (the fullest first are not chosen: the order of `df`).
pub const MAX_MOUNTS: usize = 32;
/// Longer mount points are skipped (the metric name stays within `metrics_store::MAX_KEY_CHARS`).
pub const MAX_MOUNT_CHARS: usize = 96;
/// Rates over a longer gap than this are not computed (an average over hours says little).
pub const MAX_RATE_GAP_SECS: f64 = 2.0 * 3600.0;
const SECTOR_BYTES: u64 = 512;

/// Filesystems that are not storage (memory, kernel, container layers).
const PSEUDO_FS: [&str; 16] =
    ["tmpfs", "devtmpfs", "udev", "none", "overlay", "shm", "proc", "sysfs", "cgroup", "cgroup2", "devpts", "mqueue", "efivarfs", "ramfs", "squashfs", "run"];
/// Mount points under these folders are kernel or runtime views, not disks.
const PSEUDO_MOUNTS: [&str; 5] = ["/proc", "/sys", "/dev", "/run", "/snap/"];
/// Virtual interfaces whose traffic is already counted on a physical one.
const VIRTUAL_IFACES: [&str; 10] = ["lo", "veth", "docker", "br-", "virbr", "vnet", "cni", "flannel", "cali", "tap"];

/// CPU time counters of the `cpu` line of `/proc/stat` (clock ticks).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuTimes {
    pub busy: u64,
    pub total: u64,
}

/// A pair of byte counters (received/sent, read/written).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ByteCounters {
    pub a: u64,
    pub b: u64,
}

/// One partition: mount point and percentage used (as `df` computes it, used / (used + available)).
#[derive(Debug, Clone, PartialEq)]
pub struct Mount {
    pub mount: String,
    pub percent: f64,
}

/// What one run of the command printed, reduced to numbers.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Reading {
    pub load: Option<[f64; 3]>,
    pub uptime: Option<f64>,
    pub mem_percent: Option<f64>,
    pub cpu: Option<CpuTimes>,
    /// Bytes received / sent on the physical interfaces since boot.
    pub net: Option<ByteCounters>,
    /// Bytes read / written on the whole disks since boot.
    pub disk_io: Option<ByteCounters>,
    pub mounts: Vec<Mount>,
}

fn round1(x: f64) -> f64 {
    (x * 10.0).round() / 10.0
}

fn number(raw: &str) -> Option<f64> {
    raw.parse::<f64>().ok().filter(|v| v.is_finite() && *v >= 0.0)
}

fn counter(raw: &str) -> Option<u64> {
    raw.parse::<u64>().ok()
}

fn load(text: &str) -> Option<[f64; 3]> {
    let mut it = text.split_whitespace().map(number);
    Some([it.next()??, it.next()??, it.next()??])
}

fn uptime(text: &str) -> Option<f64> {
    text.split_whitespace().next().and_then(number).filter(|u| *u > 0.0)
}

/// Used memory: total minus available (`MemAvailable`, or free + buffers + cache on kernels before 3.14).
fn mem_percent(text: &str) -> Option<f64> {
    let field = |name: &str| {
        text.lines().find_map(|line| {
            let (key, rest) = line.split_once(':')?;
            (key.trim() == name).then(|| rest.split_whitespace().next().and_then(counter)).flatten()
        })
    };
    let total = field("MemTotal").filter(|t| *t > 0)?;
    let available = match field("MemAvailable") {
        Some(a) => a,
        None => field("MemFree")?.checked_add(field("Buffers").unwrap_or(0))?.checked_add(field("Cached").unwrap_or(0))?,
    };
    if available > total {
        return None;
    }
    Some(round1((total - available) as f64 * 100.0 / total as f64))
}

/// `cpu user nice system idle iowait irq softirq steal ...`: guest time is already in user.
fn cpu(text: &str) -> Option<CpuTimes> {
    let line = text.lines().find(|l| l.split_whitespace().next() == Some("cpu"))?;
    let values: Vec<u64> = line.split_whitespace().skip(1).take(8).map(counter).collect::<Option<_>>()?;
    if values.len() < 4 {
        return None;
    }
    let total = values.iter().try_fold(0u64, |acc, v| acc.checked_add(*v))?;
    let idle = values[3].checked_add(values.get(4).copied().unwrap_or(0))?;
    Some(CpuTimes { busy: total.checked_sub(idle)?, total })
}

fn virtual_iface(name: &str) -> bool {
    VIRTUAL_IFACES.iter().any(|v| if *v == "lo" { name == "lo" } else { name.starts_with(v) })
}

/// `/proc/net/dev`: received bytes (1st column) and sent bytes (9th) of the non-virtual interfaces.
fn net(text: &str) -> Option<ByteCounters> {
    let mut sum: Option<ByteCounters> = None;
    for line in text.lines() {
        let Some((name, rest)) = line.split_once(':') else { continue };
        let name = name.trim();
        if name.is_empty() || name.contains(' ') || name.contains('|') || virtual_iface(name) {
            continue;
        }
        let cols: Vec<&str> = rest.split_whitespace().collect();
        let (Some(rx), Some(tx)) = (cols.first().and_then(|c| counter(c)), cols.get(8).and_then(|c| counter(c))) else { continue };
        let s = sum.get_or_insert(ByteCounters { a: 0, b: 0 });
        s.a = s.a.checked_add(rx)?;
        s.b = s.b.checked_add(tx)?;
    }
    sum
}

/// A whole disk, not a partition or a stacked device (whose bytes the disks below already count).
fn whole_disk(name: &str) -> bool {
    let digits_after = |prefix: &str| name.strip_prefix(prefix).filter(|rest| !rest.is_empty());
    let letters = |rest: &str| rest.chars().all(|c| c.is_ascii_lowercase());
    for prefix in ["sd", "vd", "xvd", "hd"] {
        if let Some(rest) = digits_after(prefix) {
            return letters(rest);
        }
    }
    // nvme0n1 (not nvme0n1p1), mmcblk0 (not mmcblk0p1)
    if let Some(rest) = digits_after("nvme") {
        return rest.split_once('n').is_some_and(|(c, n)| !c.is_empty() && !n.is_empty() && c.chars().all(|x| x.is_ascii_digit()) && n.chars().all(|x| x.is_ascii_digit()));
    }
    if let Some(rest) = digits_after("mmcblk") {
        return rest.chars().all(|c| c.is_ascii_digit());
    }
    false
}

/// `/proc/diskstats`: sectors read (6th column) and written (10th) of the whole disks, in bytes.
fn disk_io(text: &str) -> Option<ByteCounters> {
    let mut sum: Option<ByteCounters> = None;
    for line in text.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 || !whole_disk(cols[2]) {
            continue;
        }
        let (Some(read), Some(written)) = (counter(cols[5]), counter(cols[9])) else { continue };
        let s = sum.get_or_insert(ByteCounters { a: 0, b: 0 });
        s.a = s.a.checked_add(read.checked_mul(SECTOR_BYTES)?)?;
        s.b = s.b.checked_add(written.checked_mul(SECTOR_BYTES)?)?;
    }
    sum
}

/// `df -P -k`: the real partitions with their use (a mount point with spaces is kept whole).
fn mounts(text: &str) -> Vec<Mount> {
    let mut out: Vec<Mount> = Vec::new();
    for line in text.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 6 {
            continue;
        }
        let (fs, blocks, used, avail) = (cols[0], counter(cols[1]), counter(cols[2]), counter(cols[3]));
        let (Some(blocks), Some(used), Some(avail)) = (blocks, used, avail) else { continue };
        let mount = clean(&cols[5..].join(" "), MAX_MOUNT_CHARS + 1);
        if blocks == 0 || PSEUDO_FS.contains(&fs) || fs.starts_with("/dev/loop") || !mount.starts_with('/') || mount.chars().count() > MAX_MOUNT_CHARS {
            continue;
        }
        if PSEUDO_MOUNTS.iter().any(|p| mount == p.trim_end_matches('/') || mount.starts_with(&format!("{}/", p.trim_end_matches('/')))) {
            continue;
        }
        let Some(size) = used.checked_add(avail).filter(|s| *s > 0) else { continue };
        if out.iter().any(|m| m.mount == mount) {
            continue;
        }
        out.push(Mount { mount, percent: round1(used as f64 * 100.0 / size as f64) });
        if out.len() >= MAX_MOUNTS {
            break;
        }
    }
    out
}

/// Splits the output at the marks; an unknown mark is ignored with its lines.
pub fn parse(text: &str) -> Reading {
    let mut sections: Vec<(&str, String)> = Vec::new();
    for line in text.lines() {
        if let Some(name) = line.strip_prefix("#omnia-file ") {
            sections.push((name.trim_end(), String::new()));
        } else if line.trim_end() == "#omnia-df" {
            sections.push(("df", String::new()));
        } else if let Some((_, body)) = sections.last_mut() {
            body.push_str(line);
            body.push('\n');
        }
    }
    let part = |name: &str| sections.iter().find(|(n, _)| *n == name).map_or("", |(_, b)| b.as_str());
    Reading {
        load: load(part("loadavg")),
        uptime: uptime(part("uptime")),
        mem_percent: mem_percent(part("meminfo")),
        cpu: cpu(part("stat")),
        net: net(part("net/dev")),
        disk_io: disk_io(part("diskstats")),
        mounts: mounts(part("df")),
    }
}

/// The seconds between two readings of the same boot, if rates may be computed over them.
fn gap(previous: &Reading, current: &Reading) -> Option<f64> {
    let dt = current.uptime? - previous.uptime?;
    (dt > 0.0 && dt <= MAX_RATE_GAP_SECS).then_some(dt)
}

fn rate(before: u64, after: u64, dt: f64) -> Option<f64> {
    after.checked_sub(before).map(|d| (d as f64 / dt).round())
}

/// The samples of `current` (metric names of `crate::server_history`), with the rates against
/// `previous` when both are of the same boot and close enough.
pub fn samples(previous: Option<&Reading>, current: &Reading) -> Vec<(String, f64)> {
    let mut out: Vec<(String, f64)> = Vec::new();
    if let Some([l1, l5, l15]) = current.load {
        out.extend([("load.1".to_string(), l1), ("load.5".to_string(), l5), ("load.15".to_string(), l15)]);
    }
    if let Some(m) = current.mem_percent {
        out.push(("mem.percent".into(), m));
    }
    if let Some(u) = current.uptime {
        out.push(("uptime.seconds".into(), u.floor()));
    }
    if let Some(max) = current.mounts.iter().map(|m| m.percent).reduce(f64::max) {
        out.push(("disk.percent".into(), max));
    }
    for m in &current.mounts {
        out.push((format!("disk.{}.percent", m.mount), m.percent));
    }
    let Some((prev, dt)) = previous.and_then(|p| gap(p, current).map(|dt| (p, dt))) else { return out };
    if let (Some(a), Some(b)) = (prev.cpu, current.cpu) {
        if let (Some(busy), Some(total)) = (b.busy.checked_sub(a.busy), b.total.checked_sub(a.total).filter(|t| *t > 0)) {
            if busy <= total {
                out.push(("cpu.percent".into(), round1(busy as f64 * 100.0 / total as f64)));
            }
        }
    }
    if let (Some(a), Some(b)) = (prev.net, current.net) {
        if let (Some(rx), Some(tx)) = (rate(a.a, b.a, dt), rate(a.b, b.b, dt)) {
            out.extend([("net.rx_bps".to_string(), rx), ("net.tx_bps".to_string(), tx)]);
        }
    }
    if let (Some(a), Some(b)) = (prev.disk_io, current.disk_io) {
        if let (Some(r), Some(w)) = (rate(a.a, b.a, dt), rate(a.b, b.b, dt)) {
            out.extend([("disk.read_bps".to_string(), r), ("disk.write_bps".to_string(), w)]);
        }
    }
    out
}

#[cfg(test)]
#[path = "perf_tests.rs"]
mod tests;
