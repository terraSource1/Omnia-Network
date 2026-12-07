// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Host metrics through `sysinfo` (Windows, macOS). Each call refreshes only what it returns;
//! the CPU and process figures need a previous sample, so one `System` is kept between calls
//! and, like psutil, the first call returns 0. What `sysinfo` cannot tell on a system stays at
//! its neutral value: kernel CPU share, cache and buffers, disk operation counts, packet drops,
//! thread and handle counts (Linux only in `sysinfo`), interface speed when unknown.

use super::{percent, round1, CpuUsage, DiskIo, DiskUsage, Interface, Memory, NetIo, Process};
use std::path::PathBuf;
use std::sync::{LazyLock, Mutex, MutexGuard};
use sysinfo::{
    Components, CpuRefreshKind, DiskRefreshKind, Disks, InterfaceOperationalState, MemoryRefreshKind, Networks, Pid,
    ProcessRefreshKind, ProcessStatus, ProcessesToUpdate, System, UpdateKind, Users,
};

/// CPU times and the process list of the previous call (`None` when `sysinfo` cannot start here).
static SYSTEM: LazyLock<Mutex<Option<System>>> = LazyLock::new(|| Mutex::new(System::new().ok()));

fn system() -> MutexGuard<'static, Option<System>> {
    SYSTEM.lock().unwrap_or_else(|e| e.into_inner())
}

/// `cpu_percent()` and `cpu_percent(percpu=True)` since the last call; no kernel share in `sysinfo`.
pub fn cpu_usage() -> CpuUsage {
    let mut guard = system();
    let Some(sys) = guard.as_mut() else { return CpuUsage { overall: 0.0, cores: Vec::new(), kernel: 0.0 } };
    let first = sys.cpus().is_empty();
    sys.refresh_cpu_specifics(CpuRefreshKind::nothing().with_usage());
    let share = |v: f32| if first { 0.0 } else { round1(f64::from(v)).clamp(0.0, 100.0) };
    CpuUsage {
        overall: share(sys.global_cpu_usage()),
        cores: sys.cpus().iter().map(|c| share(c.usage())).collect(),
        kernel: 0.0,
    }
}

/// Average current frequency of the CPUs in MHz.
pub fn cpu_frequency_mhz() -> Option<f64> {
    let mut guard = system();
    let sys = guard.as_mut()?;
    sys.refresh_cpu_specifics(CpuRefreshKind::nothing().with_frequency());
    let values: Vec<f64> = sys.cpus().iter().map(|c| c.frequency() as f64).filter(|f| *f > 0.0).collect();
    (!values.is_empty()).then(|| values.iter().sum::<f64>() / values.len() as f64)
}

/// Logical and physical CPU count.
pub fn cpu_counts() -> (u64, u64) {
    let logical = std::thread::available_parallelism().map_or(1, |n| n.get() as u64);
    let physical = System::physical_core_count().map_or(logical, |n| n.max(1) as u64);
    (logical, physical)
}

/// Whether a sensor label names the CPU package or its cores.
fn is_cpu_sensor(label: &str) -> bool {
    let label = label.to_lowercase();
    ["cpu", "package", "core", "tctl", "tdie", "soc"].iter().any(|k| label.contains(k))
}

/// The first positive CPU sensor, then any positive sensor; `None` when the system exposes none
/// (Windows reads them through WMI, which often needs administrator rights).
pub fn cpu_temperature() -> Option<f64> {
    let components = Components::new_with_refreshed_list().ok()?;
    let readings: Vec<(&str, f32)> = components.iter().filter_map(|c| Some((c.label(), c.temperature()?))).filter(|(_, t)| *t > 0.0).collect();
    let pick = readings.iter().find(|(label, _)| is_cpu_sensor(label)).or_else(|| readings.first())?;
    Some(round1(f64::from(pick.1)))
}

/// RAM and swap (bytes); `sysinfo` has no cache or buffer figures.
pub fn memory() -> Memory {
    let Ok(mut sys) = System::new() else {
        return Memory { total: 0.0, available: 0.0, used: 0.0, cached: 0.0, buffers: 0.0, percent: 0.0, swap_percent: 0.0 };
    };
    sys.refresh_memory_specifics(MemoryRefreshKind::everything());
    let total = sys.total_memory() as f64;
    let available = (sys.available_memory() as f64).min(total);
    let swap_total = sys.total_swap() as f64;
    Memory {
        total,
        available,
        used: total - available,
        cached: 0.0,
        buffers: 0.0,
        percent: percent(total - available, total),
        swap_percent: percent(sys.used_swap() as f64, swap_total),
    }
}

/// `path` without Windows' verbatim prefix (`\\?\C:\` → `C:\`), so it compares with mount points.
pub(super) fn plain(path: PathBuf) -> PathBuf {
    match path.to_str().and_then(|p| p.strip_prefix(r"\\?\")) {
        Some(rest) if !rest.starts_with("UNC") => PathBuf::from(rest),
        _ => path,
    }
}

/// Usage of the volume holding `path` (the mount point that is its longest prefix). "used" is
/// everything not available to users, since `sysinfo` does not tell the root reserve apart.
pub fn disk_usage(path: &str) -> Option<DiskUsage> {
    let target = plain(std::fs::canonicalize(path).ok()?);
    let disks = Disks::new_with_refreshed_list_specifics(DiskRefreshKind::nothing().with_storage()).ok()?;
    let disk = disks
        .iter()
        .filter(|d| target.starts_with(d.mount_point()))
        .max_by_key(|d| d.mount_point().components().count())?;
    let total = disk.total_space() as f64;
    let free = (disk.available_space() as f64).min(total);
    let used = total - free;
    Some(DiskUsage { total, used, free, percent: percent(used, used + free) })
}

/// Bytes read and written since boot, summed over the volumes (no operation counts in `sysinfo`).
pub fn disk_io() -> Option<DiskIo> {
    let disks = Disks::new_with_refreshed_list_specifics(DiskRefreshKind::nothing().with_io_usage()).ok()?;
    let mut sum = DiskIo::default();
    for disk in disks.iter() {
        let usage = disk.usage();
        sum.read_bytes += usage.total_read_bytes;
        sum.write_bytes += usage.total_written_bytes;
    }
    Some(sum)
}

/// Bytes and errors of every interface since boot (no drop counters in `sysinfo`).
pub fn net_io() -> Option<NetIo> {
    let networks = Networks::new_with_refreshed_list().ok()?;
    let mut sum = NetIo::default();
    for data in networks.values() {
        sum.bytes_recv += data.total_received();
        sum.bytes_sent += data.total_transmitted();
        sum.errin += data.total_errors_on_received();
        sum.errout += data.total_errors_on_transmitted();
    }
    Some(sum)
}

/// Every interface by name: its last IPv4 address and MAC ("N/A" when absent), whether it can
/// pass packets, and its link speed in Mbit/s (0 when unknown).
pub fn interfaces() -> Vec<Interface> {
    let Ok(networks) = Networks::new_with_refreshed_list() else { return Vec::new() };
    let mut list: Vec<Interface> = networks
        .iter()
        .map(|(name, data)| {
            let ip = data.ip_networks().iter().filter(|n| n.addr.is_ipv4()).last().map_or_else(|| "N/A".to_string(), |n| n.addr.to_string());
            let mac = data.mac_address();
            let down = matches!(
                data.operational_state(),
                InterfaceOperationalState::Down | InterfaceOperationalState::NotPresent | InterfaceOperationalState::Dormant | InterfaceOperationalState::Testing
            );
            Interface {
                name: name.to_string_lossy().into_owned(),
                ip,
                mac: if mac.is_unspecified() { "N/A".to_string() } else { mac.to_string() },
                isup: !down,
                speed_mbps: data.receive_link_speed().map_or(0, |bits| i64::try_from(bits / 1_000_000).unwrap_or(0)),
            }
        })
        .collect();
    list.sort_by(|a, b| a.name.cmp(&b.name));
    list
}

/// Boot time as seconds since the epoch.
pub fn boot_time() -> f64 {
    System::boot_time().map_or(0.0, |t| t as f64)
}

/// psutil's status names.
fn status_name(status: ProcessStatus) -> &'static str {
    match status {
        ProcessStatus::Run => "running",
        ProcessStatus::Sleep => "sleeping",
        ProcessStatus::Idle => "idle",
        ProcessStatus::Stop | ProcessStatus::Suspended => "stopped",
        ProcessStatus::Zombie => "zombie",
        ProcessStatus::Tracing => "tracing-stop",
        ProcessStatus::Dead => "dead",
        ProcessStatus::Wakekill => "wake-kill",
        ProcessStatus::Waking => "waking",
        ProcessStatus::Parked => "parked",
        ProcessStatus::LockBlocked => "locked",
        ProcessStatus::UninterruptibleDiskSleep => "disk-sleep",
        _ => "running",
    }
}

fn joined(parts: &[std::ffi::OsString]) -> String {
    parts.iter().map(|p| p.to_string_lossy()).collect::<Vec<_>>().join(" ")
}

/// Name and command line of one process; `None` when it does not exist.
pub fn process_identity(pid: u32) -> Option<(String, String)> {
    let mut sys = System::new().ok()?;
    let pid = Pid::from_u32(pid);
    sys.refresh_processes_specifics(ProcessesToUpdate::Some(&[pid]), true, ProcessRefreshKind::nothing().with_cmd(UpdateKind::Always).without_tasks());
    let process = sys.process(pid)?;
    Some((process.name().to_string_lossy().into_owned(), joined(process.cmd())))
}

/// Every process with CPU share since the last call, resident memory and owner. Command lines
/// and owners are read once per process; a field the service user may not read stays empty.
pub fn processes(total_memory: f64) -> Vec<Process> {
    let mut guard = system();
    let Some(sys) = guard.as_mut() else { return Vec::new() };
    let refresh = ProcessRefreshKind::nothing().with_cpu().with_memory().with_cmd(UpdateKind::OnlyIfNotSet).with_user(UpdateKind::OnlyIfNotSet).without_tasks();
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, refresh);
    let users = Users::new_with_refreshed_list().ok();
    sys.processes()
        .values()
        .map(|p| {
            let rss = p.memory() as f64;
            let user = p.user_id().and_then(|uid| users.as_ref()?.get_user_by_id(uid)).map_or_else(String::new, |u| u.name().to_string());
            Process {
                pid: p.pid().as_u32(),
                name: p.name().to_string_lossy().into_owned(),
                cmdline: joined(p.cmd()),
                cpu_percent: round1(f64::from(p.cpu_usage()).max(0.0)),
                memory_percent: if total_memory > 0.0 { rss / total_memory * 100.0 } else { 0.0 },
                rss,
                threads: 0,
                fds: 0,
                status: status_name(p.status()).to_string(),
                user,
            }
        })
        .collect()
}
