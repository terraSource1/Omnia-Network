// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Host metrics read the way psutil 7 reads them on Linux (`/proc`, `/sys`, `statvfs`,
//! `getifaddrs`), so the server monitor reports the same numbers the Python backend did.
//! Rates and percentages need a previous sample: like psutil, the first call returns 0.

use super::{percent, round1, CpuUsage, DiskIo, DiskUsage, Interface, Memory, NetIo, Process};
use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::path::Path;
use std::sync::{LazyLock, Mutex};
use std::time::Instant;

fn read(path: impl AsRef<Path>) -> Option<String> {
    std::fs::read_to_string(path).ok()
}

/// One "cpu" line of /proc/stat (user nice system idle iowait irq softirq steal guest guest_nice).
#[derive(Clone, Copy, Default)]
struct CpuTimes([f64; 10]);

impl CpuTimes {
    fn parse(line: &str) -> CpuTimes {
        let mut t = [0.0; 10];
        for (slot, value) in t.iter_mut().zip(line.split_whitespace().skip(1)) {
            *slot = value.parse().unwrap_or(0.0);
        }
        CpuTimes(t)
    }

    /// `_cpu_tot_time`: guest time is already counted in user and nice.
    fn total(&self) -> f64 {
        self.0.iter().sum::<f64>() - self.0[8] - self.0[9]
    }

    fn delta(&self, before: &CpuTimes) -> CpuTimes {
        let mut d = [0.0; 10];
        for (i, slot) in d.iter_mut().enumerate() {
            *slot = (self.0[i] - before.0[i]).max(0.0);
        }
        CpuTimes(d)
    }
}

fn cpu_lines() -> (CpuTimes, Vec<CpuTimes>) {
    let stat = read("/proc/stat").unwrap_or_default();
    let mut overall = CpuTimes::default();
    let mut cores = Vec::new();
    for line in stat.lines() {
        if line.starts_with("cpu ") {
            overall = CpuTimes::parse(line);
        } else if line.starts_with("cpu") {
            cores.push(CpuTimes::parse(line));
        }
    }
    (overall, cores)
}

/// `cpu_percent`'s busy share of a delta.
fn busy_percent(d: &CpuTimes) -> f64 {
    let all = d.total();
    if all == 0.0 {
        return 0.0;
    }
    round1((all - d.0[3] - d.0[4]) / all * 100.0).clamp(0.0, 100.0)
}

struct CpuSamples {
    overall: Option<CpuTimes>,
    cores: Vec<CpuTimes>,
    times_percent: Option<CpuTimes>,
}

static CPU: Mutex<CpuSamples> = Mutex::new(CpuSamples { overall: None, cores: Vec::new(), times_percent: None });

/// `cpu_percent()`, `cpu_percent(percpu=True)` and `cpu_times_percent().system` since the last call.
pub fn cpu_usage() -> CpuUsage {
    let (now, cores_now) = cpu_lines();
    let mut last = CPU.lock().unwrap_or_else(|e| e.into_inner());
    let overall = last.overall.map_or(0.0, |before| busy_percent(&now.delta(&before)));
    let cores = cores_now
        .iter()
        .enumerate()
        .map(|(i, c)| last.cores.get(i).map_or(0.0, |before| busy_percent(&c.delta(before))))
        .collect();
    let kernel = last.times_percent.map_or(0.0, |before| {
        let d = now.delta(&before);
        let all = d.total();
        if all == 0.0 { 0.0 } else { round1(d.0[2] / all * 100.0).clamp(0.0, 100.0) }
    });
    last.overall = Some(now);
    last.cores = cores_now;
    last.times_percent = Some(now);
    CpuUsage { overall, cores, kernel }
}

/// `psutil.cpu_freq().current` in MHz, averaged over the CPUs.
pub fn cpu_frequency_mhz() -> Option<f64> {
    let mut policies: Vec<String> = glob_dirs("/sys/devices/system/cpu/cpufreq", "policy");
    if policies.is_empty() {
        policies = glob_dirs("/sys/devices/system/cpu", "cpu")
            .into_iter()
            .map(|p| format!("{p}/cpufreq"))
            .filter(|p| Path::new(p).exists())
            .collect();
    }
    let cpuinfo: Vec<f64> = read("/proc/cpuinfo")
        .unwrap_or_default()
        .lines()
        .filter(|l| l.to_lowercase().starts_with("cpu mhz"))
        .filter_map(|l| l.split(':').nth(1)?.trim().parse().ok())
        .collect();
    let values: Vec<f64> = if !policies.is_empty() && policies.len() == cpuinfo.len() {
        cpuinfo
    } else if !policies.is_empty() {
        policies.iter().filter_map(|p| read(format!("{p}/scaling_cur_freq"))?.trim().parse::<f64>().ok()).map(|khz| khz / 1000.0).collect()
    } else {
        cpuinfo
    };
    (!values.is_empty()).then(|| values.iter().sum::<f64>() / values.len() as f64)
}

/// Directories named `<prefix><digits>` under `dir`, in numeric order.
fn glob_dirs(dir: &str, prefix: &str) -> Vec<String> {
    let mut found: Vec<(u64, String)> = std::fs::read_dir(dir)
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .filter_map(|e| {
                    let name = e.file_name().into_string().ok()?;
                    let n: u64 = name.strip_prefix(prefix)?.parse().ok()?;
                    Some((n, format!("{dir}/{name}")))
                })
                .collect()
        })
        .unwrap_or_default();
    found.sort();
    found.into_iter().map(|(_, p)| p).collect()
}

/// `os.cpu_count()` and `psutil.cpu_count(logical=False)`.
pub fn cpu_counts() -> (u64, u64) {
    // SAFETY: sysconf only reads a system constant.
    let logical = unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) }.max(1) as u64;
    let mut cores = std::collections::HashSet::new();
    for cpu in glob_dirs("/sys/devices/system/cpu", "cpu") {
        let list = read(format!("{cpu}/topology/core_cpus_list")).or_else(|| read(format!("{cpu}/topology/thread_siblings_list")));
        if let Some(list) = list {
            cores.insert(list.trim().to_string());
        }
    }
    (logical, if cores.is_empty() { logical } else { cores.len() as u64 })
}

/// `_get_cpu_temperature`: the first positive CPU sensor, then any sensor, then thermal_zone0.
pub fn cpu_temperature() -> Option<f64> {
    let mut sensors: Vec<(String, Vec<f64>)> = Vec::new();
    for hwmon in glob_dirs("/sys/class/hwmon", "hwmon") {
        let name = read(format!("{hwmon}/name")).map(|n| n.trim().to_string()).unwrap_or_default();
        let mut inputs: Vec<String> = std::fs::read_dir(&hwmon)
            .map(|e| e.filter_map(Result::ok).filter_map(|e| e.file_name().into_string().ok()).collect())
            .unwrap_or_default();
        inputs.retain(|f| f.starts_with("temp") && f.ends_with("_input"));
        inputs.sort();
        let values: Vec<f64> = inputs.iter().filter_map(|f| read(format!("{hwmon}/{f}"))?.trim().parse::<f64>().ok()).map(|m| m / 1000.0).collect();
        match sensors.iter_mut().find(|(n, _)| *n == name) {
            Some((_, list)) => list.extend(values),
            None => sensors.push((name, values)),
        }
    }
    let positive = |list: &Vec<f64>| list.iter().copied().find(|t| *t > 0.0);
    for key in ["coretemp", "thinkpad", "k10temp", "cpu_thermal", "acpitz"] {
        if let Some(t) = sensors.iter().find(|(n, _)| n == key).and_then(|(_, l)| positive(l)) {
            return Some(round1(t));
        }
    }
    if let Some(t) = sensors.iter().find_map(|(_, l)| positive(l)) {
        return Some(round1(t));
    }
    let zone = read("/sys/class/thermal/thermal_zone0/temp")?.trim().parse::<f64>().ok()?;
    Some(round1(zone / 1000.0))
}

fn meminfo() -> HashMap<String, f64> {
    read("/proc/meminfo")
        .unwrap_or_default()
        .lines()
        .filter_map(|l| {
            let (key, rest) = l.split_once(':')?;
            let kb: f64 = rest.split_whitespace().next()?.parse().ok()?;
            Some((key.to_string(), kb * 1024.0))
        })
        .collect()
}

/// `virtual_memory()` and `swap_memory().percent` (bytes).
pub fn memory() -> Memory {
    let m = meminfo();
    let get = |k: &str| m.get(k).copied().unwrap_or(0.0);
    let total = get("MemTotal");
    let mut available = m.get("MemAvailable").copied().filter(|a| *a != 0.0).unwrap_or_else(|| get("MemFree") + get("Cached") + get("Buffers"));
    if available < 0.0 {
        available = 0.0;
    } else if available > total {
        available = get("MemFree");
    }
    let swap_total = get("SwapTotal");
    Memory {
        total,
        available,
        used: total - available,
        cached: get("Cached") + get("SReclaimable"),
        buffers: get("Buffers"),
        percent: percent(total - available, total),
        swap_percent: percent(swap_total - get("SwapFree"), swap_total),
    }
}

/// `disk_usage(path)`: "used" against what users can still write (root's reserve excluded).
pub fn disk_usage(path: &str) -> Option<DiskUsage> {
    let c_path = CString::new(path).ok()?;
    // SAFETY: `st` is a plain C struct filled by statvfs; the path is NUL-terminated.
    let st = unsafe {
        let mut st: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(c_path.as_ptr(), &mut st) != 0 {
            return None;
        }
        st
    };
    let frsize = st.f_frsize as f64;
    let total = st.f_blocks as f64 * frsize;
    let used = total - st.f_bfree as f64 * frsize;
    let free = st.f_bavail as f64 * frsize;
    Some(DiskUsage { total, used, free, percent: percent(used, used + free) })
}

/// `disk_io_counters()`: whole disks of /proc/diskstats (partitions are not in /sys/block).
pub fn disk_io() -> Option<DiskIo> {
    let stats = read("/proc/diskstats")?;
    let mut sum = DiskIo::default();
    for line in stats.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 10 || !Path::new("/sys/block").join(f[2].replace('/', "!")).exists() {
            continue;
        }
        let n = |i: usize| f[i].parse::<u64>().unwrap_or(0);
        sum.read_count += n(3);
        sum.read_bytes += n(5) * 512;
        sum.write_count += n(7);
        sum.write_bytes += n(9) * 512;
    }
    Some(sum)
}

/// `net_io_counters()`: every interface of /proc/net/dev.
pub fn net_io() -> Option<NetIo> {
    let dev = read("/proc/net/dev")?;
    let mut sum = NetIo::default();
    for line in dev.lines().skip(2) {
        let Some((_, rest)) = line.split_once(':') else { continue };
        let f: Vec<u64> = rest.split_whitespace().map(|v| v.parse().unwrap_or(0)).collect();
        if f.len() < 12 {
            continue;
        }
        sum.bytes_recv += f[0];
        sum.errin += f[2];
        sum.dropin += f[3];
        sum.bytes_sent += f[8];
        sum.errout += f[10];
        sum.dropout += f[11];
    }
    Some(sum)
}

/// `net_if_addrs()` + `net_if_stats()`: the last IPv4 address and the link-layer address of
/// each interface, "N/A" when absent. psutil lists IP addresses before link-layer ones, so
/// interfaces appear in the order of their first IP entry, then those with a MAC only.
pub fn interfaces() -> Vec<Interface> {
    let mut list: Vec<Interface> = Vec::new();
    let mut addrs: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs allocates a linked list that freeifaddrs releases below; every
    // pointer is checked for null and each sockaddr is read as the type its family names.
    unsafe {
        if libc::getifaddrs(&mut addrs) != 0 {
            return list;
        }
        for link_layer_pass in [false, true] {
            let mut cursor = addrs;
            while !cursor.is_null() {
                let entry = &*cursor;
                cursor = entry.ifa_next;
                if entry.ifa_name.is_null() || entry.ifa_addr.is_null() {
                    continue;
                }
                let family = i32::from((*entry.ifa_addr).sa_family);
                if (family == libc::AF_PACKET) != link_layer_pass {
                    continue;
                }
                let name = CStr::from_ptr(entry.ifa_name).to_string_lossy().into_owned();
                let index = match list.iter().position(|i| i.name == name) {
                    Some(i) => i,
                    None => {
                        list.push(Interface { name, ip: "N/A".into(), mac: "N/A".into(), isup: true, speed_mbps: 1000 });
                        list.len() - 1
                    }
                };
                match family {
                    libc::AF_INET => {
                        let sin = &*(entry.ifa_addr as *const libc::sockaddr_in);
                        list[index].ip = std::net::Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)).to_string();
                    }
                    libc::AF_PACKET => {
                        let sll = &*(entry.ifa_addr as *const libc::sockaddr_ll);
                        let len = (sll.sll_halen as usize).min(sll.sll_addr.len());
                        list[index].mac = sll.sll_addr[..len].iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":");
                    }
                    _ => {}
                }
            }
        }
        libc::freeifaddrs(addrs);
    }
    for iface in &mut list {
        let base = Path::new("/sys/class/net").join(&iface.name);
        if !base.exists() {
            continue;
        }
        // psutil's isup is IFF_RUNNING from SIOCGIFFLAGS, which the kernel derives from the
        // UP flag and the operational state; sysfs "flags" does not carry it
        const IFF_UP: u64 = 0x1;
        let flags = read(base.join("flags")).and_then(|f| u64::from_str_radix(f.trim().trim_start_matches("0x"), 16).ok()).unwrap_or(0);
        let operstate = read(base.join("operstate")).map(|s| s.trim().to_string()).unwrap_or_default();
        iface.isup = flags & IFF_UP != 0 && (operstate == "up" || operstate == "unknown");
        iface.speed_mbps = read(base.join("speed")).and_then(|s| s.trim().parse::<i64>().ok()).filter(|s| *s > 0).unwrap_or(0);
    }
    list
}

pub fn boot_time() -> f64 {
    read("/proc/stat")
        .unwrap_or_default()
        .lines()
        .find_map(|l| l.strip_prefix("btime ")?.trim().parse().ok())
        .unwrap_or(0.0)
}

/// (start time, cpu ticks, when) per pid, for `Process.cpu_percent()` between calls.
static PROCESS_CPU: LazyLock<Mutex<HashMap<u32, (u64, f64, Instant)>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

fn users() -> HashMap<u32, String> {
    read("/etc/passwd")
        .unwrap_or_default()
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            Some((f.get(2)?.parse().ok()?, f[0].to_string()))
        })
        .collect()
}

fn status_name(state: char) -> &'static str {
    match state {
        'R' => "running",
        'S' => "sleeping",
        'D' => "disk-sleep",
        'T' => "stopped",
        't' => "tracing-stop",
        'Z' => "zombie",
        'X' | 'x' => "dead",
        'K' => "wake-kill",
        'W' => "waking",
        'I' => "idle",
        'P' => "parked",
        _ => "running",
    }
}

fn cmdline(pid: u32) -> Vec<String> {
    read(format!("/proc/{pid}/cmdline"))
        .unwrap_or_default()
        .split('\0')
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// `Process.name()`: the kernel truncates names to 15 characters, so psutil takes the
/// executable's name from the command line when it extends the truncated one.
fn full_name(comm: &str, cmdline: &[String]) -> String {
    if comm.len() >= 15 {
        if let Some(first) = cmdline.first() {
            let extended = first.rsplit('/').next().unwrap_or(first);
            if extended.starts_with(comm) {
                return extended.to_string();
            }
        }
    }
    comm.to_string()
}

/// Name and command line of one process; `None` when it does not exist.
pub fn process_identity(pid: u32) -> Option<(String, String)> {
    let stat = read(format!("/proc/{pid}/stat"))?;
    let comm = &stat[stat.find('(')? + 1..stat.rfind(')')?];
    let parts = cmdline(pid);
    Some((full_name(comm, &parts), parts.join(" ")))
}

/// Every process of /proc, like `process_iter` with the attributes the monitor asks for.
/// A field the service user may not read (another user's fds) counts as 0.
pub fn processes(total_memory: f64) -> Vec<Process> {
    // SAFETY: sysconf only reads system constants.
    let (ticks, page) = unsafe { (libc::sysconf(libc::_SC_CLK_TCK) as f64, libc::sysconf(libc::_SC_PAGESIZE) as f64) };
    let users = users();
    let now = Instant::now();
    let mut previous = PROCESS_CPU.lock().unwrap_or_else(|e| e.into_inner());
    let mut seen = HashMap::new();
    let mut list = Vec::new();
    let Ok(entries) = std::fs::read_dir("/proc") else { return list };
    for entry in entries.filter_map(Result::ok) {
        let Some(pid) = entry.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else { continue };
        let base = format!("/proc/{pid}");
        let Some(stat) = read(format!("{base}/stat")) else { continue };
        let (Some(open), Some(close)) = (stat.find('('), stat.rfind(')')) else { continue };
        let comm = stat[open + 1..close].to_string();
        let rest: Vec<&str> = stat[close + 1..].split_whitespace().collect();
        if rest.len() < 20 {
            continue;
        }
        let state = rest[0].chars().next().unwrap_or('R');
        let cpu_ticks = rest[11].parse::<f64>().unwrap_or(0.0) + rest[12].parse::<f64>().unwrap_or(0.0);
        let threads = rest[17].parse().unwrap_or(0);
        let start: u64 = rest[19].parse().unwrap_or(0);
        let cmdline_parts = cmdline(pid);
        let name = full_name(&comm, &cmdline_parts);
        let cpu_percent = match previous.get(&pid) {
            Some((started, before, when)) if *started == start => {
                let wall = now.duration_since(*when).as_secs_f64();
                if wall > 0.0 { round1((cpu_ticks - before) / ticks / wall * 100.0) } else { 0.0 }
            }
            _ => 0.0,
        };
        seen.insert(pid, (start, cpu_ticks, now));
        let rss = read(format!("{base}/statm"))
            .and_then(|s| s.split_whitespace().nth(1)?.parse::<f64>().ok())
            .map_or(0.0, |pages| pages * page);
        let uid = read(format!("{base}/status")).and_then(|s| {
            s.lines().find_map(|l| l.strip_prefix("Uid:")?.split_whitespace().next()?.parse::<u32>().ok())
        });
        let fds = std::fs::read_dir(format!("{base}/fd")).map(|d| d.count() as u64).unwrap_or(0);
        list.push(Process {
            pid,
            name,
            cmdline: cmdline_parts.join(" "),
            cpu_percent,
            memory_percent: if total_memory > 0.0 { rss / total_memory * 100.0 } else { 0.0 },
            rss,
            threads,
            fds,
            status: status_name(state).to_string(),
            user: uid.map(|u| users.get(&u).cloned().unwrap_or_else(|| u.to_string())).unwrap_or_else(|| "root".into()),
        });
    }
    *previous = seen;
    list
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_this_host() {
        let memory = memory();
        assert!(memory.total > 0.0 && memory.used <= memory.total);
        assert!(disk_usage("/").is_some_and(|d| d.total > 0.0 && (0.0..=100.0).contains(&d.percent)));
        let (logical, physical) = cpu_counts();
        assert!(logical >= physical && physical >= 1);
        assert!(interfaces().iter().any(|i| i.name == "lo" && i.ip == "127.0.0.1"));
        assert!(processes(memory.total).iter().any(|p| p.pid == std::process::id()));
        assert!(boot_time() > 0.0);
    }

    #[test]
    fn cpu_busy_share_excludes_idle_and_iowait() {
        let before = CpuTimes([100.0, 0.0, 50.0, 800.0, 50.0, 0.0, 0.0, 0.0, 0.0, 0.0]);
        let after = CpuTimes([150.0, 0.0, 75.0, 850.0, 75.0, 0.0, 0.0, 0.0, 0.0, 0.0]);
        // busy 75 of 150 ticks
        assert_eq!(busy_percent(&after.delta(&before)), 50.0);
    }
}
