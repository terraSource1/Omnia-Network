// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Status every 5 minutes: CPU (average since the previous sample), RAM, disk use, uptime and a
//! short fixed list of services per OS (antivirus, firewall, updates, this agent). A service that
//! is not installed is left out; one that cannot be read is `unknown`.
//! Session 20b-srv: the file system and used % of every partition, the load average, disk and
//! network throughput (`status_io`) and the common server services (SSH, web, databases, Docker,
//! fail2ban, CrowdSec, cron) when systemd runs them.

use super::inventory::{gb, keep_disk};
use super::status_io::{self, Counters, IoSampler};
use crate::protocol::{cap_text, DiskUsage, ServiceState, Status, MAX_DISKS, MAX_SERVICES};
use sysinfo::{Disks, System};

/// Keeps one `sysinfo::System` (CPU and memory only) and the last I/O counters between samples.
pub struct CpuSampler {
    sys: Option<System>,
    primed: bool,
    io: IoSampler,
}

impl Default for CpuSampler {
    fn default() -> Self {
        Self::new()
    }
}

impl CpuSampler {
    pub fn new() -> Self {
        CpuSampler { sys: System::new().ok(), primed: false, io: IoSampler::default() }
    }

    /// CPU % of the whole machine since the previous call (the first call waits 200 ms).
    fn cpu_percent(&mut self) -> f64 {
        let Some(sys) = self.sys.as_mut() else { return 0.0 };
        sys.refresh_cpu_usage();
        if !self.primed {
            self.primed = true;
            std::thread::sleep(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL);
            sys.refresh_cpu_usage();
        }
        round1(f64::from(sys.global_cpu_usage()).clamp(0.0, 100.0))
    }

    fn memory_mb(&mut self) -> (u64, u64) {
        let Some(sys) = self.sys.as_mut() else { return (0, 0) };
        sys.refresh_memory();
        (sys.used_memory() / 1_048_576, sys.total_memory() / 1_048_576)
    }
}

pub fn round1(x: f64) -> f64 {
    (x * 10.0).round() / 10.0
}

pub fn collect(sampler: &mut CpuSampler, now: f64) -> Status {
    let cpu_percent = sampler.cpu_percent();
    let (ram_used_mb, ram_total_mb) = sampler.memory_mb();
    let disks = Disks::new_with_refreshed_list().ok();
    let counters = Counters { disk: disks.as_ref().map(disk_io_totals), net: status_io::net_counters() };
    let (disk_io, net) = sampler.io.rates(counters);
    Status {
        cpu_percent,
        ram_used_mb,
        ram_total_mb,
        disks: disks.as_ref().map(disk_usage).unwrap_or_default(),
        uptime_secs: uptime_secs(now),
        services: services(),
        collected_at: now,
        load: status_io::load_average(),
        disk_io,
        net,
    }
}

/// Cumulative read/written bytes of the devices behind the kept (real) disks.
fn disk_io_totals(disks: &Disks) -> (u64, u64) {
    let devices: Vec<(String, u64, u64)> = disks
        .iter()
        .filter(|d| keep_disk(&d.file_system().to_string_lossy(), &d.mount_point().to_string_lossy(), d.total_space()))
        .map(|d| {
            let u = d.usage();
            (d.name().to_string_lossy().into_owned(), u.total_read_bytes, u.total_written_bytes)
        })
        .collect();
    status_io::disk_totals(&devices)
}

/// Used share of a disk from its byte counts (one decimal), `None` for an empty size.
pub fn used_percent(total: u64, available: u64) -> Option<f64> {
    (total > 0).then(|| round1(total.saturating_sub(available) as f64 * 100.0 / total as f64).clamp(0.0, 100.0))
}

#[cfg(not(windows))]
fn uptime_secs(_now: f64) -> u64 {
    System::uptime().unwrap_or(0)
}

/// Windows: time since the last real boot. `System::uptime()` is `GetTickCount64`, which Fast
/// Startup (the default "shut down" of Windows 10/11 hibernates the kernel) does not reset: the
/// test PC showed 54 days. So the newest boot event of the System log wins when readable
/// (`last_boot_time`), else `GetTickCount64`.
#[cfg(windows)]
fn uptime_secs(now: f64) -> u64 {
    let ticks = System::uptime().unwrap_or(0);
    let events = crate::win::eventlog::boot_events().unwrap_or_default();
    uptime_since(now, last_boot_time(&events), ticks)
}

/// The newest real boot among boot events listed newest first: `Microsoft-Windows-Kernel-General`
/// 12 ("The operating system started"), or `Microsoft-Windows-Kernel-Boot` 27 with `BootType` 0
/// (cold boot) or 1 (Fast Startup boot); 27 with `BootType` 2 is a resume from hibernation, not a
/// boot. Kernel-Boot 27 is read too because a Fast Startup boot may not write event 12.
pub fn last_boot_time(events: &[crate::protocol::LogEvent]) -> Option<f64> {
    let provider = |e: &crate::protocol::LogEvent| e.fields.get("provider").and_then(serde_json::Value::as_str).unwrap_or("").to_string();
    events
        .iter()
        .find(|e| match (provider(e).as_str(), e.event_id) {
            ("Microsoft-Windows-Kernel-General", 12) => true,
            ("Microsoft-Windows-Kernel-Boot", 27) => {
                matches!(e.fields.get("BootType").and_then(serde_json::Value::as_str).map(str::trim), Some("0") | Some("1"))
            }
            _ => false,
        })
        .map(|e| e.time)
        .filter(|t| *t > 0.0)
}

/// Seconds since `last_boot` when it is a plausible time (not in the future, not before the tick
/// counter started), else the tick counter (`ticks`, seconds).
pub fn uptime_since(now: f64, last_boot: Option<f64>, ticks: u64) -> u64 {
    match last_boot {
        Some(boot) if boot > 0.0 && now >= boot => ((now - boot) as u64).min(ticks),
        _ => ticks,
    }
}

fn disk_usage(disks: &Disks) -> Vec<DiskUsage> {
    let mut out: Vec<DiskUsage> = Vec::new();
    for d in disks.iter() {
        let mount = d.mount_point().to_string_lossy();
        if !keep_disk(&d.file_system().to_string_lossy(), &mount, d.total_space()) || out.iter().any(|o| o.mount == mount) {
            continue;
        }
        let total = d.total_space();
        out.push(DiskUsage {
            mount: cap_text(&mount),
            used_gb: gb(total.saturating_sub(d.available_space())),
            total_gb: gb(total),
            fs: cap_text(&d.file_system().to_string_lossy()),
            used_percent: used_percent(total, d.available_space()),
        });
        if out.len() >= MAX_DISKS {
            break;
        }
    }
    out
}

/// One unit of `systemctl show -p Id,LoadState,ActiveState`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unit {
    pub id: String,
    pub load_state: String,
    pub active_state: String,
}

/// `systemctl show` prints one `Key=value` block per unit, blocks separated by an empty line.
pub fn parse_systemctl_show(text: &str) -> Vec<Unit> {
    let mut units = Vec::new();
    for block in text.split("\n\n") {
        let get = |key: &str| block.lines().find_map(|l| l.strip_prefix(key).and_then(|r| r.strip_prefix('='))).map(|v| v.trim().to_string());
        if let Some(id) = get("Id").filter(|id| !id.is_empty()) {
            units.push(Unit { id, load_state: get("LoadState").unwrap_or_default(), active_state: get("ActiveState").unwrap_or_default() });
        }
    }
    units
}

pub fn systemd_state(active_state: &str) -> &'static str {
    match active_state {
        "active" | "reloading" | "refreshing" => "running",
        "inactive" | "deactivating" => "stopped",
        "failed" => "failed",
        _ => "unknown",
    }
}

/// The exit code of OpenRC's `rc-service <name> status`: 0 started, 3 stopped, 32 crashed; the
/// others (starting, stopping, inactive, no such service) are left unknown.
pub fn openrc_state(code: Option<i32>) -> &'static str {
    match code {
        Some(0) => "running",
        Some(3) => "stopped",
        Some(32) => "failed",
        _ => "unknown",
    }
}

/// Installed units only (`LoadState=not-found` is left out), in the order asked. `systemctl show`
/// prints one block per unit asked, in order, with the unit's real name: an alias (`sshd.service`
/// is `ssh.service` on Debian) is matched by its position and named by its real name, once.
pub fn linux_services(units: &[Unit], wanted: &[&str]) -> Vec<ServiceState> {
    let by_position = units.len() == wanted.len();
    let mut out: Vec<ServiceState> = Vec::new();
    for (i, w) in wanted.iter().enumerate() {
        let unit = if by_position { units.get(i) } else { units.iter().find(|u| u.id == *w) };
        let Some(u) = unit.filter(|u| u.load_state != "not-found") else { continue };
        let name = u.id.trim_end_matches(".service").to_string();
        if !out.iter().any(|s| s.name == name) {
            out.push(ServiceState { name, state: systemd_state(&u.active_state).into() });
        }
    }
    out
}

/// `sc.exe query <name>`: `STATE : 4  RUNNING`. `None` when the service does not exist.
/// A stopped service with a Win32 exit code other than 0 / 1077 (never started) has failed.
pub fn parse_sc_query(text: &str) -> Option<&'static str> {
    let field = |key: &str| {
        text.lines().find_map(|l| {
            let (k, v) = l.split_once(':')?;
            (k.trim() == key).then(|| v.split_whitespace().next().and_then(|n| n.parse::<u32>().ok())).flatten()
        })
    };
    let state = field("STATE")?;
    Some(match state {
        4 | 2 | 5 | 7 | 6 => "running",
        1 => match field("WIN32_EXIT_CODE") {
            Some(0) | Some(1077) | None => "stopped",
            Some(_) => "failed",
        },
        3 => "stopped",
        _ => "unknown",
    })
}

/// `launchctl list` (as root: the system domain): `PID<TAB>Status<TAB>Label`. A listed job with no
/// PID is stopped, or failed when its last exit status is not 0.
pub fn parse_launchctl_list(text: &str, wanted: &[&str]) -> Vec<ServiceState> {
    let mut out = Vec::new();
    for w in wanted {
        let Some(cols) = text.lines().map(|l| l.split('\t').collect::<Vec<_>>()).find(|c| c.len() == 3 && c[2].trim() == *w) else { continue };
        let state = if cols[0].trim().parse::<u64>().is_ok() {
            "running"
        } else if cols[0].trim() == "-" {
            if cols[1].trim() == "0" {
                "stopped"
            } else {
                "failed"
            }
        } else {
            "unknown"
        };
        out.push(ServiceState { name: (*w).to_string(), state: state.into() });
    }
    out
}

pub const LINUX_SERVICES: [&str; 22] = [
    "omnia-agent.service",
    "ufw.service",
    "firewalld.service",
    "nftables.service",
    "clamav-daemon.service",
    "clamav-freshclam.service",
    "unattended-upgrades.service",
    "dnf-automatic.timer",
    // session 20b-srv: the common server services (Debian and Red Hat names)
    "ssh.service",
    "sshd.service",
    "nginx.service",
    "apache2.service",
    "httpd.service",
    "mysql.service",
    "mariadb.service",
    "postgresql.service",
    "docker.service",
    "fail2ban.service",
    "crowdsec.service",
    "cron.service",
    "crond.service",
    "caddy.service",
];
/// `OmniaAgent` is `win::service::SERVICE_NAME`; the last ones are the common server services
/// (OpenSSH server, IIS, SQL Server, Docker).
pub const WINDOWS_SERVICES: [&str; 9] = ["WinDefend", "mpssvc", "wuauserv", "SecurityHealthService", "OmniaAgent", "sshd", "W3SVC", "MSSQLSERVER", "docker"];
pub const MACOS_SERVICES: [&str; 4] = ["org.omnia-network.agent", "com.apple.alf", "com.apple.softwareupdated", "com.apple.XProtect.daemon.scan"];

/// `systemctl show -p Id,LoadState,ActiveState <units>` (Linux).
#[cfg(target_os = "linux")]
pub fn systemctl_show(units: &[&str]) -> Option<String> {
    let mut args = vec!["show", "-p", "Id,LoadState,ActiveState", "--"];
    args.extend_from_slice(units);
    let out = super::cmd::run(&super::cmd::unix_tool("systemctl")?, &args, super::cmd::TIMEOUT)?;
    (out.code == Some(0)).then_some(out.stdout)
}

fn services() -> Vec<ServiceState> {
    let mut list = services_os();
    list.truncate(MAX_SERVICES);
    list
}

#[cfg(target_os = "linux")]
fn services_os() -> Vec<ServiceState> {
    match systemctl_show(&LINUX_SERVICES) {
        Some(text) => linux_services(&parse_systemctl_show(&text), &LINUX_SERVICES),
        // no systemd: only the agent itself, its state from OpenRC (Alpine), else unknown (container, other init)
        None => {
            let openrc = super::cmd::unix_tool("rc-service").and_then(|rc| super::cmd::run(&rc, &["omnia-agent", "status"], super::cmd::TIMEOUT));
            let state = openrc.map_or("unknown", |out| openrc_state(out.code));
            vec![ServiceState { name: "omnia-agent".into(), state: state.into() }]
        }
    }
}

#[cfg(windows)]
fn services_os() -> Vec<ServiceState> {
    let sc = super::cmd::system32("sc.exe");
    WINDOWS_SERVICES
        .iter()
        .filter_map(|name| {
            let state = match super::cmd::run(&sc, &["query", name], super::cmd::TIMEOUT) {
                Some(out) => parse_sc_query(&out.stdout)?,
                None => "unknown",
            };
            Some(ServiceState { name: (*name).to_string(), state: state.into() })
        })
        .collect()
}

#[cfg(target_os = "macos")]
fn services_os() -> Vec<ServiceState> {
    match super::cmd::run(std::path::Path::new("/bin/launchctl"), &["list"], super::cmd::TIMEOUT) {
        Some(out) if out.code == Some(0) => parse_launchctl_list(&out.stdout, &MACOS_SERVICES),
        _ => vec![ServiceState { name: MACOS_SERVICES[0].into(), state: "unknown".into() }],
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn services_os() -> Vec<ServiceState> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    // format of `systemctl show -p Id,LoadState,ActiveState -- <units>` (systemd 252, Debian 12)
    const SYSTEMCTL: &str = "Id=omnia-agent.service\nLoadState=loaded\nActiveState=active\n\nId=ufw.service\nLoadState=loaded\nActiveState=active\n\nId=firewalld.service\nLoadState=not-found\nActiveState=inactive\n\nId=nftables.service\nLoadState=loaded\nActiveState=inactive\n\nId=clamav-daemon.service\nLoadState=loaded\nActiveState=failed\n\nId=clamav-freshclam.service\nLoadState=not-found\nActiveState=inactive\n\nId=unattended-upgrades.service\nLoadState=loaded\nActiveState=activating\n\nId=dnf-automatic.timer\nLoadState=not-found\nActiveState=inactive\n";

    #[test]
    fn openrc_status_codes_map_to_states() {
        assert_eq!(openrc_state(Some(0)), "running");
        assert_eq!(openrc_state(Some(3)), "stopped");
        assert_eq!(openrc_state(Some(32)), "failed");
        // starting / stopping / inactive, no such service, killed
        for code in [Some(8), Some(4), Some(16), Some(1), None] {
            assert_eq!(openrc_state(code), "unknown", "{code:?}");
        }
    }

    #[test]
    fn linux_services_from_systemctl_show() {
        let units = parse_systemctl_show(SYSTEMCTL);
        assert_eq!(units.len(), 8);
        let s = linux_services(&units, &LINUX_SERVICES);
        let got: Vec<(&str, &str)> = s.iter().map(|x| (x.name.as_str(), x.state.as_str())).collect();
        assert_eq!(
            got,
            vec![("omnia-agent", "running"), ("ufw", "running"), ("nftables", "stopped"), ("clamav-daemon", "failed"), ("unattended-upgrades", "unknown")]
        );
    }

    /// The blocks of `systemctl show` for every unit of `LINUX_SERVICES`, in order: `(Id, LoadState,
    /// ActiveState)`, as systemd 252 prints them on a Debian 12 web server (`sshd.service` is an
    /// alias of `ssh.service` there, so its block carries the real name).
    fn server_blocks() -> String {
        let real: [(&str, &str, &str); 22] = [
            ("omnia-agent.service", "loaded", "active"),
            ("ufw.service", "loaded", "active"),
            ("firewalld.service", "not-found", "inactive"),
            ("nftables.service", "loaded", "inactive"),
            ("clamav-daemon.service", "not-found", "inactive"),
            ("clamav-freshclam.service", "not-found", "inactive"),
            ("unattended-upgrades.service", "loaded", "active"),
            ("dnf-automatic.timer", "not-found", "inactive"),
            ("ssh.service", "loaded", "active"),
            ("ssh.service", "loaded", "active"),
            ("nginx.service", "loaded", "failed"),
            ("apache2.service", "not-found", "inactive"),
            ("httpd.service", "not-found", "inactive"),
            ("mysql.service", "not-found", "inactive"),
            ("mariadb.service", "loaded", "active"),
            ("postgresql.service", "not-found", "inactive"),
            ("docker.service", "loaded", "inactive"),
            ("fail2ban.service", "loaded", "active"),
            ("crowdsec.service", "not-found", "inactive"),
            ("cron.service", "loaded", "active"),
            ("crond.service", "not-found", "inactive"),
            ("caddy.service", "not-found", "inactive"),
        ];
        real.iter().map(|(id, load, active)| format!("Id={id}\nLoadState={load}\nActiveState={active}\n")).collect::<Vec<_>>().join("\n")
    }

    #[test]
    fn server_services_follow_aliases_once() {
        let units = parse_systemctl_show(&server_blocks());
        assert_eq!(units.len(), LINUX_SERVICES.len());
        let s = linux_services(&units, &LINUX_SERVICES);
        let got: Vec<(&str, &str)> = s.iter().map(|x| (x.name.as_str(), x.state.as_str())).collect();
        assert_eq!(
            got,
            vec![
                ("omnia-agent", "running"),
                ("ufw", "running"),
                ("nftables", "stopped"),
                ("unattended-upgrades", "running"),
                ("ssh", "running"),
                ("nginx", "failed"),
                ("mariadb", "running"),
                ("docker", "stopped"),
                ("fail2ban", "running"),
                ("cron", "running"),
            ]
        );
        assert!(LINUX_SERVICES.len() <= MAX_SERVICES && WINDOWS_SERVICES.len() <= MAX_SERVICES);
    }

    #[test]
    fn used_percent_comes_from_bytes() {
        assert_eq!(used_percent(1_000, 250), Some(75.0));
        assert_eq!(used_percent(3, 0), Some(100.0));
        assert_eq!(used_percent(1_000, 5_000), Some(0.0));
        assert_eq!(used_percent(0, 0), None);
    }

    // format of `sc.exe query <name>` (Windows 10/11)
    const SC_RUNNING: &str = "\r\nSERVICE_NAME: WinDefend \r\n        TYPE               : 10  WIN32_OWN_PROCESS  \r\n        STATE              : 4  RUNNING \r\n                                (STOPPABLE, NOT_PAUSABLE, ACCEPTS_SHUTDOWN)\r\n        WIN32_EXIT_CODE    : 0  (0x0)\r\n        SERVICE_EXIT_CODE  : 0  (0x0)\r\n        CHECKPOINT         : 0x0\r\n        WAIT_HINT          : 0x0\r\n";
    const SC_STOPPED: &str = "\r\nSERVICE_NAME: wuauserv \r\n        TYPE               : 20  WIN32_SHARE_PROCESS  \r\n        STATE              : 1  STOPPED \r\n        WIN32_EXIT_CODE    : 0  (0x0)\r\n        SERVICE_EXIT_CODE  : 0  (0x0)\r\n        CHECKPOINT         : 0x0\r\n        WAIT_HINT          : 0x0\r\n";
    const SC_FAILED: &str = "SERVICE_NAME: OmniaAgent\r\n        TYPE               : 10  WIN32_OWN_PROCESS\r\n        STATE              : 1  STOPPED\r\n        WIN32_EXIT_CODE    : 1067  (0x42b)\r\n";
    const SC_MISSING: &str = "[SC] EnumQueryServicesStatus:OpenService FAILED 1060:\r\n\r\nThe specified service does not exist as an installed service.\r\n\r\n";

    #[test]
    fn windows_services_from_sc_query() {
        assert_eq!(parse_sc_query(SC_RUNNING), Some("running"));
        assert_eq!(parse_sc_query(SC_STOPPED), Some("stopped"));
        assert_eq!(parse_sc_query(SC_FAILED), Some("failed"));
        assert_eq!(parse_sc_query(SC_MISSING), None);
    }

    // format of `sudo launchctl list` (macOS 14, excerpt)
    const LAUNCHCTL: &str = "PID\tStatus\tLabel\n-\t0\tcom.apple.SafariHistoryServiceAgent\n412\t0\tcom.apple.alf\n-\t0\tcom.apple.softwareupdated\n-\t78\torg.omnia-network.agent\n1201\t-9\tcom.apple.XProtect.daemon.scan\n";

    #[test]
    fn macos_services_from_launchctl_list() {
        let s = parse_launchctl_list(LAUNCHCTL, &MACOS_SERVICES);
        let got: Vec<(&str, &str)> = s.iter().map(|x| (x.name.as_str(), x.state.as_str())).collect();
        assert_eq!(
            got,
            vec![
                ("org.omnia-network.agent", "failed"),
                ("com.apple.alf", "running"),
                ("com.apple.softwareupdated", "stopped"),
                ("com.apple.XProtect.daemon.scan", "running")
            ]
        );
        assert!(parse_launchctl_list("", &MACOS_SERVICES).is_empty());
    }

    fn boot_event(provider: &str, id: u32, time: f64, boot_type: Option<&str>) -> crate::protocol::LogEvent {
        let mut fields = serde_json::Map::new();
        fields.insert("provider".into(), provider.into());
        if let Some(t) = boot_type {
            fields.insert("BootType".into(), t.into());
        }
        crate::protocol::LogEvent { source: "windows:System".into(), event_id: id, time, message: String::new(), fields }
    }

    #[test]
    fn uptime_since_the_last_real_boot() {
        const KG: &str = "Microsoft-Windows-Kernel-General";
        const KB: &str = "Microsoft-Windows-Kernel-Boot";
        // newest first: a resume from hibernation (not a boot), then a Fast Startup boot
        let events = vec![boot_event(KB, 27, 900.0, Some("2")), boot_event(KB, 27, 500.0, Some("1")), boot_event(KG, 12, 499.0, None)];
        assert_eq!(last_boot_time(&events), Some(500.0));
        assert_eq!(last_boot_time(&events[2..]), Some(499.0));
        assert_eq!(last_boot_time(&[boot_event(KB, 27, 10.0, None), boot_event("Other", 12, 5.0, None)]), None);
        assert_eq!(last_boot_time(&[]), None);
        // Fast Startup: 54 days of ticks, booted an hour ago
        let ticks = 54 * 86_400;
        assert_eq!(uptime_since(1_000_000.0 + 3600.0, Some(1_000_000.0), ticks), 3600);
        assert_eq!(uptime_since(100.0, None, 42), 42);
        assert_eq!(uptime_since(100.0, Some(200.0), 42), 42);
        assert_eq!(uptime_since(1e9, Some(1.0), 42), 42);
    }

    #[test]
    fn a_status_sample_has_sane_numbers() {
        let mut sampler = CpuSampler::new();
        let s = collect(&mut sampler, 5.0);
        assert!((0.0..=100.0).contains(&s.cpu_percent));
        assert!(s.ram_total_mb > 0 && s.ram_used_mb <= s.ram_total_mb);
        assert!(s.disks.len() <= MAX_DISKS && s.services.len() <= MAX_SERVICES);
        assert!(s.disks.iter().all(|d| d.used_percent.is_some_and(|p| (0.0..=100.0).contains(&p))));
        assert_eq!(s.collected_at, 5.0);
        // the first reading has no rate: nothing to compare it with
        assert_eq!((s.disk_io, s.net.clone()), (None, None));
    }
}
