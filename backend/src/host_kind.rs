// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! What kind of machine Omnia runs on (session 4q): laptop, desktop, server, virtual machine or
//! unknown. A laptop or desktop is a PC: the Server page does not present it as a server. The
//! result is read once (a few tiny files under `/sys`) and cached. Where nothing can be read
//! (Windows, macOS, no SMBIOS) the answer is `Unknown`, and an unknown host still counts as a
//! server so nothing disappears on unknown hardware.

use std::sync::OnceLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostKind {
    Laptop,
    Desktop,
    Server,
    Virtual,
    Unknown,
}

impl HostKind {
    pub fn as_str(self) -> &'static str {
        match self {
            HostKind::Laptop => "laptop",
            HostKind::Desktop => "desktop",
            HostKind::Server => "server",
            HostKind::Virtual => "virtual",
            HostKind::Unknown => "unknown",
        }
    }

    /// A PC (laptop or desktop) is not a server; everything else, unknown included, is.
    pub fn counts_as_server(self) -> bool {
        !matches!(self, HostKind::Laptop | HostKind::Desktop)
    }
}

const VM_MARKERS: [&str; 12] = [
    "qemu", "kvm", "vmware", "virtualbox", "innotek", "xen", "microsoft corporation virtual", "hyper-v",
    "amazon ec2", "google compute", "bochs", "parallels",
];

/// Pure classification of the strings read from the machine: the SMBIOS chassis type, the DMI
/// vendor and product names and whether a battery exists.
pub fn classify(chassis_type: Option<&str>, vendor: &str, product: &str, has_battery: bool) -> HostKind {
    let ident = format!("{} {}", vendor, product).to_lowercase();
    if VM_MARKERS.iter().any(|m| ident.contains(m)) || (ident.contains("microsoft") && ident.contains("virtual")) {
        return HostKind::Virtual;
    }
    let code = chassis_type.and_then(|c| c.trim().parse::<u32>().ok());
    match code {
        Some(8 | 9 | 10 | 14 | 30 | 31 | 32) => HostKind::Laptop,
        Some(3..=7 | 13 | 15 | 16 | 35 | 36) => HostKind::Desktop,
        Some(17 | 23 | 25 | 28 | 29) => HostKind::Server,
        // other or unreadable chassis (1 other, 2 unknown, 0, missing): a battery says laptop
        _ if has_battery => HostKind::Laptop,
        _ => HostKind::Unknown,
    }
}

#[cfg(target_os = "linux")]
fn read_host() -> HostKind {
    let dmi = |name: &str| std::fs::read_to_string(format!("/sys/class/dmi/id/{name}")).ok();
    let has_battery = std::fs::read_dir("/sys/class/power_supply")
        .map(|d| {
            d.flatten().any(|e| {
                std::fs::read_to_string(e.path().join("type")).is_ok_and(|t| t.trim().eq_ignore_ascii_case("battery"))
            })
        })
        .unwrap_or(false);
    classify(
        dmi("chassis_type").as_deref(),
        dmi("sys_vendor").unwrap_or_default().trim(),
        dmi("product_name").unwrap_or_default().trim(),
        has_battery,
    )
}

#[cfg(not(target_os = "linux"))]
fn read_host() -> HostKind {
    HostKind::Unknown
}

/// The kind of this machine, read once.
pub fn detect() -> HostKind {
    static KIND: OnceLock<HostKind> = OnceLock::new();
    *KIND.get_or_init(read_host)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chassis_codes_give_laptop_desktop_server() {
        assert_eq!(classify(Some("10\n"), "Acer", "Aspire", false), HostKind::Laptop);
        assert_eq!(classify(Some("3"), "Dell", "OptiPlex", false), HostKind::Desktop);
        assert_eq!(classify(Some("23"), "Dell", "PowerEdge", false), HostKind::Server);
    }

    #[test]
    fn virtual_machines_are_recognised_by_vendor_or_product() {
        assert_eq!(classify(Some("1"), "QEMU", "Standard PC", false), HostKind::Virtual);
        assert_eq!(classify(None, "VMware, Inc.", "VMware7,1", false), HostKind::Virtual);
        assert_eq!(classify(Some("3"), "Microsoft Corporation", "Virtual Machine", false), HostKind::Virtual);
    }

    #[test]
    fn a_battery_hints_a_laptop_only_when_the_chassis_is_unclear() {
        assert_eq!(classify(Some("2"), "x", "y", true), HostKind::Laptop);
        assert_eq!(classify(None, "", "", true), HostKind::Laptop);
        assert_eq!(classify(Some("23"), "x", "y", true), HostKind::Server);
    }

    #[test]
    fn unknown_hardware_still_counts_as_a_server() {
        let kind = classify(None, "", "", false);
        assert_eq!(kind, HostKind::Unknown);
        assert!(kind.counts_as_server());
        assert!(!HostKind::Laptop.counts_as_server() && !HostKind::Desktop.counts_as_server());
        assert!(HostKind::Server.counts_as_server() && HostKind::Virtual.counts_as_server());
    }
}
