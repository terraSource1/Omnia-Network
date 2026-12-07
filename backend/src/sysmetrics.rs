// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Host metrics of the server monitor. On Linux they are read the way psutil 7 reads them
//! (`linux.rs`: `/proc`, `/sys`, `statvfs`, `getifaddrs`), so the numbers stay those the Python
//! backend reported and the recorded parity answers keep matching. On Windows and macOS the
//! `sysinfo` crate provides them (`portable.rs`), with the same functions and types. The
//! portable backend is built on Linux too, so its tests run there; it is not used there.

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::*;

#[cfg_attr(target_os = "linux", allow(dead_code))]
mod portable;
#[cfg(not(target_os = "linux"))]
pub use portable::*;

fn round1(x: f64) -> f64 {
    crate::py_compat::round(x, 1)
}

/// psutil's `usage_percent(used, total, round_=1)`.
fn percent(used: f64, total: f64) -> f64 {
    if total == 0.0 { 0.0 } else { round1(used / total * 100.0) }
}

pub struct CpuUsage {
    pub overall: f64,
    pub cores: Vec<f64>,
    /// `cpu_times_percent().system` (0 where the system does not split it out)
    pub kernel: f64,
}

pub struct Memory {
    pub total: f64,
    pub available: f64,
    pub used: f64,
    pub cached: f64,
    pub buffers: f64,
    pub percent: f64,
    pub swap_percent: f64,
}

pub struct DiskUsage {
    pub total: f64,
    pub used: f64,
    pub free: f64,
    pub percent: f64,
}

#[derive(Clone, Copy, Default)]
pub struct DiskIo {
    pub read_count: u64,
    pub write_count: u64,
    pub read_bytes: u64,
    pub write_bytes: u64,
}

#[derive(Clone, Copy, Default)]
pub struct NetIo {
    pub bytes_sent: u64,
    pub bytes_recv: u64,
    pub errin: u64,
    pub errout: u64,
    pub dropin: u64,
    pub dropout: u64,
}

pub struct Interface {
    pub name: String,
    pub ip: String,
    pub mac: String,
    pub isup: bool,
    pub speed_mbps: i64,
}

pub struct Process {
    pub pid: u32,
    pub name: String,
    pub cmdline: String,
    pub cpu_percent: f64,
    pub memory_percent: f64,
    pub rss: f64,
    pub threads: u64,
    pub fds: u64,
    pub status: String,
    pub user: String,
}

/// `platform.system().lower()` and `os.name`, as the Python backend reported them.
pub fn os_label() -> &'static str {
    if cfg!(target_os = "windows") {
        "windows (nt)"
    } else if cfg!(target_os = "macos") {
        "darwin (posix)"
    } else {
        "linux (posix)"
    }
}

#[cfg(test)]
mod tests {
    use super::portable;

    /// The `sysinfo` backend of Windows and macOS, exercised on the host that runs the tests.
    #[test]
    fn portable_backend_reads_this_host() {
        let memory = portable::memory();
        assert!(memory.total > 0.0 && memory.used <= memory.total);
        assert!((0.0..=100.0).contains(&memory.percent));
        let root = if cfg!(windows) { "C:\\" } else { "/" };
        assert!(portable::disk_usage(root).is_some_and(|d| d.total > 0.0 && (0.0..=100.0).contains(&d.percent)));
        assert!(portable::disk_usage("/definitely/not/here/omnia").is_none());
        let (logical, physical) = portable::cpu_counts();
        assert!(logical >= physical && physical >= 1);
        assert!(portable::boot_time() > 0.0);
        assert!(portable::net_io().is_some());
        assert!(portable::disk_io().is_some());
        assert!(!portable::interfaces().is_empty());
        portable::cpu_usage();
        std::thread::sleep(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL);
        let cpu = portable::cpu_usage();
        assert!((0.0..=100.0).contains(&cpu.overall) && !cpu.cores.is_empty());
        let own = std::process::id();
        let list = portable::processes(memory.total);
        let me = list.iter().find(|p| p.pid == own).expect("this test process is listed");
        assert!(me.rss > 0.0 && !me.name.is_empty());
        let (name, cmdline) = portable::process_identity(own).expect("this process exists");
        assert_eq!(name, me.name);
        assert!(!cmdline.is_empty());
        assert!(portable::process_identity(u32::MAX - 1).is_none());
    }

    #[test]
    fn verbatim_windows_paths_compare_with_mount_points() {
        use std::path::PathBuf;
        assert_eq!(portable::plain(PathBuf::from(r"\\?\C:\data")), PathBuf::from(r"C:\data"));
        assert_eq!(portable::plain(PathBuf::from(r"\\?\UNC\srv\share")), PathBuf::from(r"\\?\UNC\srv\share"));
        assert_eq!(portable::plain(PathBuf::from("/srv/data")), PathBuf::from("/srv/data"));
    }

    #[test]
    fn os_label_names_this_system() {
        assert!(super::os_label().starts_with(std::env::consts::OS.replace("macos", "darwin").as_str()));
    }
}
