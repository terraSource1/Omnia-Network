// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Inventory at start and every 24 h: OS, hardware (maker, model, serial, CPU, RAM, disks, MAC
//! addresses) and the agent itself. Maker/model/serial: Linux `/sys/class/dmi/id/*` (the serial
//! needs root, else empty) or the device tree (Raspberry Pi); macOS
//! `system_profiler SPHardwareDataType -json`; Windows `reg query` of
//! `HKLM\HARDWARE\DESCRIPTION\System\BIOS` and `Win32_BIOS.SerialNumber`.
//! BIOS and board (session 15): Linux `/sys/class/dmi/id/{bios_*,board_*}`, Windows the same
//! `reg query` (`BIOSVendor`, `BIOSVersion`, `BIOSReleaseDate`, `BaseBoard*`); macOS leaves them
//! empty. Read only: files and one registry key, no new command.

use crate::protocol::{cap_text, AgentInfo, DiskInfo, Hardware, Inventory, OsInfo, MAX_DISKS, MAX_MACS};
use sysinfo::{CpuRefreshKind, Disks, Networks, RefreshKind, System};

pub fn gb(bytes: u64) -> f64 {
    (bytes as f64 / 1_073_741_824.0 * 10.0).round() / 10.0
}

/// Real disks only: no pseudo/memory file systems, snaps, container layers or macOS system
/// sub-volumes (they repeat the size of `/`).
pub fn keep_disk(fs: &str, mount: &str, total_bytes: u64) -> bool {
    const SKIP_FS: [&str; 16] = [
        "tmpfs", "devtmpfs", "devfs", "overlay", "squashfs", "proc", "sysfs", "ramfs", "efivarfs", "autofs", "nsfs", "cgroup", "cgroup2",
        "debugfs", "tracefs", "fuse.portal",
    ];
    let fs = fs.to_ascii_lowercase();
    total_bytes > 0
        && !SKIP_FS.contains(&fs.as_str())
        && !mount.starts_with("/snap/")
        && !mount.starts_with("/run/")
        && !mount.starts_with("/proc")
        && !mount.starts_with("/sys/")
        && !mount.starts_with("/var/lib/docker/")
        && !mount.starts_with("/System/Volumes/")
        && !mount.starts_with("/Library/Developer/CoreSimulator/")
}

/// The indexes of `(device, mount)` to keep, already filtered by [`keep_disk`]: one entry per
/// mount and per Unix block device, `/` first. A bind mount (the agent's own systemd sandbox
/// folders, `/var/tmp`, a container volume) repeats its device and the size of `/`: it is not a
/// disk. Only `/dev/...` devices are compared (Windows names are labels, often all the same).
pub fn distinct_disks(items: &[(String, String)]) -> Vec<usize> {
    let mut order: Vec<usize> = (0..items.len()).collect();
    order.sort_by_key(|&i| items[i].1 != "/");
    let mut kept: Vec<usize> = Vec::new();
    for i in order {
        let (device, mount) = &items[i];
        let same_mount = kept.iter().any(|&k| items[k].1 == *mount);
        let same_device = device.starts_with("/dev/") && kept.iter().any(|&k| items[k].0 == *device);
        if !same_mount && !same_device {
            kept.push(i);
        }
    }
    kept.sort_unstable();
    kept
}

/// The real disks of `list`, in their order (see [`keep_disk`] and [`distinct_disks`]).
pub fn real_disks(list: &Disks) -> Vec<&sysinfo::Disk> {
    let candidates: Vec<&sysinfo::Disk> =
        list.iter().filter(|d| keep_disk(&d.file_system().to_string_lossy(), &d.mount_point().to_string_lossy(), d.total_space())).collect();
    let items: Vec<(String, String)> =
        candidates.iter().map(|d| (d.name().to_string_lossy().into_owned(), d.mount_point().to_string_lossy().into_owned())).collect();
    distinct_disks(&items).into_iter().map(|i| candidates[i]).collect()
}

/// The contract's arch names.
pub fn arch_name(arch: &str) -> String {
    match arch {
        "arm" => "armv7".into(),
        other => other.into(),
    }
}

/// The Rust target this agent was built for, e.g. `x86_64-pc-windows-msvc`.
pub fn target_triple(arch: &str, os: &str, env: &str) -> String {
    match os {
        "windows" => format!("{arch}-pc-windows-{}", if env.is_empty() { "msvc" } else { env }),
        "macos" => format!("{arch}-apple-darwin"),
        "linux" if arch == "arm" => format!("armv7-unknown-linux-{}eabihf", if env.is_empty() { "gnu" } else { env }),
        "linux" => format!("{arch}-unknown-linux-{}", if env.is_empty() { "gnu" } else { env }),
        other => format!("{arch}-unknown-{other}"),
    }
}

/// `/etc/os-release`: (`PRETTY_NAME`, `VERSION_ID`).
pub fn parse_os_release(text: &str) -> (Option<String>, Option<String>) {
    let get = |key: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(key).and_then(|r| r.strip_prefix('=')))
            .map(|v| v.trim().trim_matches('"').trim_matches('\'').to_string())
            .filter(|v| !v.is_empty())
    };
    (get("PRETTY_NAME"), get("VERSION_ID"))
}

/// Firmware placeholders mean "not set": they become empty.
pub fn clean_hw(raw: &str) -> String {
    let s = raw.trim_matches(|c: char| c == '\0' || c.is_whitespace());
    const PLACEHOLDERS: [&str; 16] = [
        "to be filled by o.e.m.", "default string", "system serial number", "system product name", "system manufacturer", "system version",
        "not specified", "not applicable", "not available", "none", "n/a", "na", "o.e.m.", "oem", "0123456789", "123456789",
    ];
    let lower = s.to_ascii_lowercase();
    if PLACEHOLDERS.contains(&lower.as_str()) || s.chars().all(|c| c == '0' || c == ' ' || c == '.') {
        return String::new();
    }
    cap_text(s)
}

/// Manufacturer, model and serial.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ids {
    pub manufacturer: String,
    pub model: String,
    pub serial: String,
}

/// Linux: DMI (`sys_vendor`, `product_name`, `product_serial`) or, without DMI, the device tree
/// (`model`, `serial-number`) of a Raspberry Pi or other board.
pub fn linux_ids(dmi: [Option<&str>; 3], dt_model: Option<&str>, dt_serial: Option<&str>) -> Ids {
    let [vendor, product, serial] = dmi.map(|v| v.map(clean_hw).unwrap_or_default());
    if !vendor.is_empty() || !product.is_empty() {
        return Ids { manufacturer: vendor, model: product, serial };
    }
    let model = dt_model.map(clean_hw).unwrap_or_default();
    let manufacturer = if model.starts_with("Raspberry Pi") { "Raspberry Pi Ltd".to_string() } else { String::new() };
    Ids { manufacturer, model, serial: dt_serial.map(clean_hw).unwrap_or(serial) }
}

/// macOS `system_profiler SPHardwareDataType -json`.
pub fn parse_system_profiler_hw(json: &str) -> Ids {
    let v: serde_json::Value = serde_json::from_str(json).unwrap_or_default();
    let hw = &v["SPHardwareDataType"][0];
    let text = |k: &str| hw[k].as_str().map(clean_hw).unwrap_or_default();
    let (name, ident) = (text("machine_name"), text("machine_model"));
    let model = match (name.is_empty(), ident.is_empty()) {
        (false, false) => cap_text(&format!("{name} ({ident})")),
        (false, true) => name,
        _ => ident,
    };
    Ids { manufacturer: if model.is_empty() { String::new() } else { "Apple".into() }, model, serial: text("serial_number") }
}

/// One `REG_SZ` value of `reg query <key>` output.
pub fn parse_reg_value(text: &str, name: &str) -> Option<String> {
    text.lines().find_map(|l| {
        let t = l.trim();
        let rest = t.strip_prefix(name)?.trim_start();
        let value = rest.strip_prefix("REG_SZ")?;
        Some(clean_hw(value))
    })
}

/// BIOS and board, each empty when unknown.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Firmware {
    pub bios_vendor: String,
    pub bios_version: String,
    pub bios_date: String,
    pub board_vendor: String,
    pub board_model: String,
}

/// Linux DMI: `bios_vendor`, `bios_version`, `bios_date`, `board_vendor`, `board_name`.
pub fn linux_firmware(dmi: [Option<&str>; 5]) -> Firmware {
    let [bios_vendor, bios_version, bios_date, board_vendor, board_model] = dmi.map(|v| v.map(clean_hw).unwrap_or_default());
    Firmware { bios_vendor, bios_version, bios_date, board_vendor, board_model }
}

/// Windows: the values of `reg query HKLM\HARDWARE\DESCRIPTION\System\BIOS`.
pub fn windows_firmware(reg: &str) -> Firmware {
    let value = |name: &str| parse_reg_value(reg, name).unwrap_or_default();
    Firmware {
        bios_vendor: value("BIOSVendor"),
        bios_version: value("BIOSVersion"),
        bios_date: value("BIOSReleaseDate"),
        board_vendor: value("BaseBoardManufacturer"),
        board_model: value("BaseBoardProduct"),
    }
}

/// MAC addresses of physical-looking interfaces: no loopback, bridges, containers or tunnels;
/// lower case, unique, sorted, at most `MAX_MACS`.
pub fn select_macs(interfaces: &[(String, String)]) -> Vec<String> {
    const VIRTUAL: [&str; 11] = ["lo", "veth", "docker", "br-", "virbr", "vnet", "tap", "tun", "wg", "utun", "awdl"];
    let mut macs: Vec<String> = interfaces
        .iter()
        .filter(|(name, _)| !VIRTUAL.iter().any(|p| name.starts_with(p)))
        .map(|(_, mac)| mac.to_ascii_lowercase())
        .filter(|mac| mac.len() == 17 && mac != "00:00:00:00:00:00")
        .collect();
    macs.sort();
    macs.dedup();
    macs.truncate(MAX_MACS);
    macs
}

/// `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion` values that tell a Windows Server release.
#[derive(Debug, Default)]
pub struct WindowsVersionKeys {
    pub product_name: String,
    pub edition_id: String,
    pub installation_type: String,
    pub display_version: String,
    pub release_id: String,
    pub build: String,
}

/// Windows Server: the release (`DisplayVersion`, or `ReleaseId` before it existed) and the build,
/// e.g. "24H2 (26100)": the "11 (26100)" (or "10 (20348)") of a desktop is wrong for a server.
/// `None` for a desktop edition or when nothing is known: the version stays as it is.
pub fn windows_server_version(keys: &WindowsVersionKeys) -> Option<String> {
    let server = keys.product_name.contains("Server") || keys.edition_id.contains("Server") || keys.installation_type.trim().starts_with("Server");
    if !server {
        return None;
    }
    let release = [&keys.display_version, &keys.release_id].into_iter().map(|v| v.trim()).find(|v| !v.is_empty());
    match (release, keys.build.trim()) {
        (Some(r), "") => Some(r.to_string()),
        (Some(r), b) => Some(format!("{r} ({b})")),
        (None, "") => None,
        (None, b) => Some(b.to_string()),
    }
}

#[cfg(windows)]
fn windows_version_keys() -> Option<WindowsVersionKeys> {
    use crate::win::registry::Key;
    use windows_sys::Win32::System::Registry::HKEY_LOCAL_MACHINE;
    let key = Key::open(HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion")?;
    let text = |name: &str| key.string("", name).unwrap_or_default();
    Some(WindowsVersionKeys {
        product_name: text("ProductName"),
        edition_id: text("EditionID"),
        installation_type: text("InstallationType"),
        display_version: text("DisplayVersion"),
        release_id: text("ReleaseId"),
        build: text("CurrentBuildNumber"),
    })
}

fn os_info() -> OsInfo {
    // `windows`, `macos` and `linux` are exactly the contract's family names
    let family = std::env::consts::OS;
    let mut name = System::long_os_version().or_else(|_| System::name()).unwrap_or_default();
    let mut version = System::os_version().unwrap_or_default();
    if family == "linux" {
        let (pretty, id) = parse_os_release(&std::fs::read_to_string("/etc/os-release").unwrap_or_default());
        name = pretty.unwrap_or(name);
        version = id.unwrap_or(version);
    }
    #[cfg(windows)]
    if let Some(server) = windows_version_keys().as_ref().and_then(windows_server_version) {
        version = server;
    }
    OsInfo {
        family: family.into(),
        name: cap_text(&name),
        version: cap_text(&version),
        arch: arch_name(std::env::consts::ARCH),
        kernel: cap_text(&System::kernel_version().unwrap_or_default()),
    }
}

fn disks() -> Vec<DiskInfo> {
    let Ok(list) = Disks::new_with_refreshed_list() else { return Vec::new() };
    let mut out: Vec<DiskInfo> = Vec::new();
    for d in real_disks(&list) {
        let (mount, fs) = (d.mount_point().to_string_lossy(), d.file_system().to_string_lossy());
        out.push(DiskInfo { mount: cap_text(&mount), fs: cap_text(&fs), total_gb: gb(d.total_space()) });
        if out.len() >= MAX_DISKS {
            break;
        }
    }
    out
}

fn macs() -> Vec<String> {
    let Ok(nets) = Networks::new_with_refreshed_list() else { return Vec::new() };
    let list: Vec<(String, String)> =
        nets.iter().filter(|(_, d)| !d.mac_address().is_unspecified()).map(|(n, d)| (n.to_string_lossy().into_owned(), d.mac_address().to_string())).collect();
    select_macs(&list)
}

#[cfg(target_os = "linux")]
fn ids() -> (Ids, Firmware) {
    let read = |p: &str| std::fs::read_to_string(p).ok();
    let dmi = [read("/sys/class/dmi/id/sys_vendor"), read("/sys/class/dmi/id/product_name"), read("/sys/class/dmi/id/product_serial")];
    let (m, s) = (read("/proc/device-tree/model"), read("/proc/device-tree/serial-number"));
    let ids = linux_ids([dmi[0].as_deref(), dmi[1].as_deref(), dmi[2].as_deref()], m.as_deref(), s.as_deref());
    let fw = ["bios_vendor", "bios_version", "bios_date", "board_vendor", "board_name"].map(|f| read(&format!("/sys/class/dmi/id/{f}")));
    (ids, linux_firmware([fw[0].as_deref(), fw[1].as_deref(), fw[2].as_deref(), fw[3].as_deref(), fw[4].as_deref()]))
}

#[cfg(target_os = "macos")]
fn ids() -> (Ids, Firmware) {
    use super::cmd;
    let ids = cmd::run(std::path::Path::new("/usr/sbin/system_profiler"), &["SPHardwareDataType", "-json"], cmd::TIMEOUT)
        .filter(|o| o.code == Some(0))
        .map(|o| parse_system_profiler_hw(&o.stdout))
        .unwrap_or_default();
    (ids, Firmware::default())
}

#[cfg(windows)]
fn ids() -> (Ids, Firmware) {
    use super::cmd;
    let bios = cmd::run(&cmd::system32("reg.exe"), &["query", r"HKLM\HARDWARE\DESCRIPTION\System\BIOS"], cmd::TIMEOUT)
        .map(|o| o.stdout)
        .unwrap_or_default();
    let serial = cmd::run(
        &cmd::system32(r"WindowsPowerShell\v1.0\powershell.exe"),
        &["-NoProfile", "-NonInteractive", "-Command", "(Get-CimInstance -ClassName Win32_BIOS).SerialNumber"],
        cmd::TIMEOUT,
    )
    .filter(|o| o.code == Some(0))
    .map(|o| clean_hw(&o.stdout))
    .unwrap_or_default();
    let ids = Ids {
        manufacturer: parse_reg_value(&bios, "SystemManufacturer").unwrap_or_default(),
        model: parse_reg_value(&bios, "SystemProductName").unwrap_or_default(),
        serial,
    };
    (ids, windows_firmware(&bios))
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn ids() -> (Ids, Firmware) {
    (Ids::default(), Firmware::default())
}

pub fn collect(now: f64) -> Inventory {
    let (ids, firmware) = ids();
    let (cpu_model, logical, ram_mb) = match System::new_with_specifics(RefreshKind::nothing().with_cpu(CpuRefreshKind::nothing())) {
        Ok(mut sys) => {
            sys.refresh_memory();
            let brand = sys.cpus().first().map(|c| c.brand().to_string()).unwrap_or_default();
            (brand, sys.cpus().len(), sys.total_memory() / 1_048_576)
        }
        Err(_) => (String::new(), 0, 0),
    };
    let cores = System::physical_core_count().ok().filter(|n| *n > 0).unwrap_or(logical);
    Inventory {
        os: os_info(),
        hardware: Hardware {
            manufacturer: ids.manufacturer,
            model: ids.model,
            serial: ids.serial,
            cpu_model: cap_text(&cpu_model),
            cpu_cores: u32::try_from(cores).unwrap_or(u32::MAX),
            ram_mb,
            disks: disks(),
            macs: macs(),
            bios_vendor: firmware.bios_vendor,
            bios_version: firmware.bios_version,
            bios_date: firmware.bios_date,
            board_vendor: firmware.board_vendor,
            board_model: firmware.board_model,
        },
        agent: AgentInfo {
            version: crate::AGENT_VERSION.into(),
            target: target_triple(std::env::consts::ARCH, std::env::consts::OS, if cfg!(target_env = "musl") { "musl" } else if cfg!(target_env = "gnu") { "gnu" } else { "" }),
        },
        collected_at: now,
    }
}

#[cfg(test)]
#[path = "inventory_tests.rs"]
mod tests;
