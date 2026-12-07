// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! What an installed program or a device firmware is, in the names the lists use. Every input
//! here is attacker data (a PC reports its own software, a device writes its own sysDescr): it is
//! only parsed into candidate names that are looked up locally, never used to decide an action.
//! Anything Omnia cannot read with certainty is "not identified" with a fixed reason code.

use super::version::{normalise, Scheme};
use regex::Regex;
use std::sync::LazyLock;

/// Fixed reasons for "not identified" (`vuln.reason.<code>` in the UI).
pub const NO_VERSION: &str = "no_version";
pub const UNKNOWN_PRODUCT: &str = "unknown_product";
pub const NO_SOURCE: &str = "no_source";
pub const DISTRO_KERNEL: &str = "distro_kernel";
pub const UNKNOWN_DEVICE: &str = "unknown_device";
pub const VENDOR_MISMATCH: &str = "vendor_mismatch";
pub const NO_SYS_DESCR: &str = "no_sys_descr";

/// Candidate names to look up: the first (vendor, product) pair present in the local lists wins.
#[derive(Debug, Clone, PartialEq)]
pub struct Candidate {
    /// `a` applications, `o` operating systems and firmware, `p` distribution packages (OSV).
    pub part: &'static str,
    pub pairs: Vec<(String, String)>,
    pub version: String,
    pub scheme: Scheme,
}

const PUBLISHER_NOISE: &[&str] = &["inc", "incorporated", "corporation", "corp", "ltd", "limited", "llc", "gmbh", "co", "srl", "spa", "ag", "sa", "bv", "the"];
const NAME_NOISE: &[&str] = &["x64", "x86", "64-bit", "32-bit", "64bit", "32bit", "amd64", "arm64", "win64", "win32", "(x64)", "(x86)"];

/// Well-known Windows programs whose list names differ from what they display.
static ALIASES: LazyLock<Vec<(Regex, &'static str, &'static str)>> = LazyLock::new(|| {
    [
        (r"^mozilla firefox\b", "mozilla", "firefox"),
        (r"^mozilla thunderbird\b", "mozilla", "thunderbird"),
        (r"^google chrome\b", "google", "chrome"),
        (r"^microsoft edge$", "microsoft", "edge_chromium"),
        (r"^7-zip\b", "7-zip", "7-zip"),
        (r"^notepad\+\+", "notepad-plus-plus", "notepad\\+\\+"),
        (r"^vlc media player\b", "videolan", "vlc_media_player"),
        (r"^adobe acrobat reader\b", "adobe", "acrobat_reader_dc"),
        (r"^winrar\b", "rarlab", "winrar"),
        (r"^putty\b", "putty", "putty"),
        (r"^wireshark\b", "wireshark", "wireshark"),
        (r"^filezilla client\b", "filezilla-project", "filezilla_client"),
        (r"^keepass\b", "keepass", "keepass"),
        (r"^openvpn\b", "openvpn", "openvpn"),
        (r"^git\b", "git-scm", "git"),
        (r"^teamviewer\b", "teamviewer", "teamviewer"),
        (r"^anydesk\b", "anydesk", "anydesk"),
        (r"^libreoffice\b", "libreoffice", "libreoffice"),
        (r"^node\.js\b", "nodejs", "node.js"),
        (r"^python 3\b", "python", "python"),
    ]
    .into_iter()
    .filter_map(|(re, v, p)| Regex::new(re).ok().map(|re| (re, v, p)))
    .collect()
});

fn words(text: &str) -> Vec<String> {
    text.to_ascii_lowercase()
        .split(|c: char| c.is_whitespace() || c == ',')
        .map(|w| w.trim_matches(|c: char| c == '.' || c == '"' || c == '\''))
        .filter(|w| !w.is_empty())
        .map(str::to_string)
        .collect()
}

fn publisher_names(publisher: &str) -> Vec<String> {
    let kept: Vec<String> = words(publisher).into_iter().filter(|w| !PUBLISHER_NOISE.contains(&w.as_str())).collect();
    let mut out = Vec::new();
    if !kept.is_empty() {
        out.push(kept.join("_"));
        out.push(kept[0].clone());
    }
    out.dedup();
    out
}

fn product_names(name: &str, vendors: &[String]) -> Vec<String> {
    let cut = name.split('(').next().unwrap_or(name);
    let kept: Vec<String> = words(cut)
        .into_iter()
        .filter(|w| !NAME_NOISE.contains(&w.as_str()))
        // version-like words ("118.0.1", "v2.3") and locales ("en-us") are not part of the name
        .filter(|w| !(w.bytes().any(|b| b.is_ascii_digit()) && w.contains('.')))
        .filter(|w| !(w.len() == 5 && w.as_bytes()[2] == b'-'))
        .collect();
    let mut out = Vec::new();
    if kept.is_empty() {
        return out;
    }
    out.push(kept.join("_"));
    if kept.len() > 1 && vendors.iter().any(|v| v == &kept[0]) {
        out.push(kept[1..].join("_"));
    }
    out
}

/// A program reported by an agent. `kind` is `app` (Windows/registry), `user` (Windows, per-user
/// registry, matched like `app`), `store` (Windows Store / MSIX package, matched like `app`), `rpm`,
/// `apk` or `dpkg`;
/// `os_id`/`os_version` come from the agent's os-release.
pub fn software(name: &str, version: &str, publisher: &str, kind: &str, os_id: &str, os_version: &str) -> Result<Candidate, &'static str> {
    let Some(version) = normalise(version) else { return Err(NO_VERSION) };
    let package = |ecosystem: String, scheme: Scheme| -> Result<Candidate, &'static str> {
        let name = name.trim();
        if name.is_empty() || name.len() > 128 {
            return Err(UNKNOWN_PRODUCT);
        }
        Ok(Candidate { part: "p", pairs: vec![(ecosystem, name.to_string())], version: version.clone(), scheme })
    };
    let major = os_version.split('.').next().unwrap_or("").trim();
    match kind {
        "rpm" if os_id == "almalinux" && !major.is_empty() => package(format!("AlmaLinux:{major}"), Scheme::Rpm),
        "rpm" if os_id == "rocky" && !major.is_empty() => package(format!("Rocky Linux:{major}"), Scheme::Rpm),
        "apk" if os_id == "alpine" => {
            let release: Vec<&str> = os_version.split('.').take(2).collect();
            if release.len() < 2 {
                return Err(NO_VERSION);
            }
            package(format!("Alpine:v{}", release.join(".")), Scheme::Generic)
        }
        // Debian / Ubuntu: only the curated upstream server programs, against NVD (session 19f)
        "dpkg" => match super::identify_dpkg::candidate(name, &version) {
            Ok(Some(c)) => Ok(c),
            Ok(None) => Err(NO_SOURCE),
            Err(()) => Err(NO_VERSION),
        },
        // distributions without a licensed local source, or package names the lists do not use
        "rpm" | "apk" => Err(NO_SOURCE),
        _ => {
            let lower = name.trim().to_ascii_lowercase();
            if let Some((_, v, p)) = ALIASES.iter().find(|(re, _, _)| re.is_match(&lower)) {
                return Ok(Candidate { part: "a", pairs: vec![(v.to_string(), p.replace('\\', ""))], version, scheme: Scheme::Generic });
            }
            let vendors = publisher_names(publisher);
            let products = product_names(name, &vendors);
            let pairs: Vec<(String, String)> = vendors.iter().flat_map(|v| products.iter().map(move |p| (v.clone(), p.clone()))).collect();
            if pairs.is_empty() {
                return Err(UNKNOWN_PRODUCT);
            }
            Ok(Candidate { part: "a", pairs, version, scheme: Scheme::Generic })
        }
    }
}

struct FirmwarePattern {
    re: Regex,
    /// Private enterprise numbers (sysObjectID 1.3.6.1.4.1.<n>) of the vendor.
    enterprises: &'static [u32],
    pairs: &'static [(&'static str, &'static str)],
}

static FIRMWARE: LazyLock<Vec<FirmwarePattern>> = LazyLock::new(|| {
    let p = |re: &str, enterprises: &'static [u32], pairs: &'static [(&'static str, &'static str)]| Regex::new(re).ok().map(|re| FirmwarePattern { re, enterprises, pairs });
    [
        p(r"(?i)\bCisco IOS[ -]XE Software\b.*?\bVersion\s+([0-9][0-9A-Za-z.()]*)", &[9], &[("cisco", "ios_xe")]),
        p(r"(?i)\bCisco NX-OS\b.*?\bVersion\s+([0-9][0-9A-Za-z.()]*)", &[9], &[("cisco", "nx-os")]),
        p(r"(?i)\bCisco Adaptive Security Appliance Version\s+([0-9][0-9A-Za-z.()]*)", &[9], &[("cisco", "adaptive_security_appliance_software")]),
        p(r"(?i)\b(?:Cisco IOS Software|IOS \(tm\))\b.*?\bVersion\s+([0-9][0-9A-Za-z.()]*)", &[9], &[("cisco", "ios")]),
        p(r"(?i)\bJUNOS\s+([0-9]+\.[0-9][0-9A-Za-z.\-]*)", &[2636], &[("juniper", "junos")]),
        p(r"(?i)\bSonicOS(?: Enhanced)?\s+([0-9]+\.[0-9][0-9.]*)", &[8741], &[("sonicwall", "sonicos")]),
        p(r"(?i)\bFortiOS\s+v?([0-9]+\.[0-9]+\.[0-9]+)", &[12356], &[("fortinet", "fortios")]),
        p(r"(?i)\bRouterOS\s+v?([0-9]+\.[0-9][0-9.]*)", &[14988], &[("mikrotik", "routeros")]),
        p(r"(?i)\brevision\s+[A-Z]{1,2}\.([0-9]+\.[0-9]+\.[0-9]+)", &[11, 47196], &[("arubanetworks", "arubaos-switch"), ("hp", "arubaos-switch"), ("hpe", "arubaos-switch")]),
    ]
    .into_iter()
    .flatten()
    .collect()
});

/// Vendors recognised by sysObjectID alone, whose sysDescr carries no version.
const KNOWN_ENTERPRISES: &[u32] = &[9, 11, 2636, 8741, 12356, 14988, 47196, 41112, 25461, 4526, 171, 890, 6527];

fn enterprise_of(sys_object_id: &str) -> Option<u32> {
    let oid = sys_object_id.trim().trim_start_matches('.');
    oid.strip_prefix("1.3.6.1.4.1.")?.split('.').next()?.parse().ok()
}

/// The firmware of an SNMP device from its sysDescr and sysObjectID.
pub fn firmware(sys_descr: &str, sys_object_id: &str) -> Result<Candidate, &'static str> {
    // devices may pad or break lines; the length is capped before any regex runs
    let descr: String = sys_descr.chars().take(512).map(|c| if c.is_control() { ' ' } else { c }).collect();
    if descr.trim().is_empty() {
        return Err(NO_SYS_DESCR);
    }
    let enterprise = enterprise_of(sys_object_id);
    for pattern in FIRMWARE.iter() {
        let Some(caps) = pattern.re.captures(&descr) else { continue };
        if enterprise.is_some_and(|e| !pattern.enterprises.contains(&e)) {
            return Err(VENDOR_MISMATCH);
        }
        let Some(version) = caps.get(1).and_then(|m| normalise(m.as_str())) else { return Err(NO_VERSION) };
        let pairs = pattern.pairs.iter().map(|(v, p)| (v.to_string(), p.to_string())).collect();
        return Ok(Candidate { part: "o", pairs, version, scheme: Scheme::Generic });
    }
    if descr.trim_start().starts_with("Linux ") {
        // net-snmp on a Linux box reports the distribution kernel, whose fixes are backported
        return Err(DISTRO_KERNEL);
    }
    if enterprise.is_some_and(|e| KNOWN_ENTERPRISES.contains(&e)) {
        return Err(NO_VERSION);
    }
    Err(UNKNOWN_DEVICE)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_programs() {
        let c = software("Mozilla Firefox (x64 en-US)", "118.0.1", "Mozilla", "app", "", "").unwrap();
        assert_eq!(c.pairs, vec![("mozilla".into(), "firefox".into())]);
        assert_eq!(c.version, "118.0.1");
        let c = software("Notepad++ (64-bit x64)", "8.5.3", "Notepad++ Team", "app", "", "").unwrap();
        assert_eq!(c.pairs[0].1, "notepad++");
        let c = software("Acme Widget Studio 2.3.1", "2.3.1", "Acme Software Inc.", "app", "", "").unwrap();
        assert!(c.pairs.contains(&("acme_software".into(), "acme_widget_studio".into())));
        assert!(c.pairs.contains(&("acme".into(), "widget_studio".into())));
        assert_eq!(software("Something", "latest", "X", "app", "", ""), Err(NO_VERSION));
    }

    #[test]
    fn linux_packages() {
        let c = software("httpd", "2.4.37-56.el8", "", "rpm", "almalinux", "8.9").unwrap();
        assert_eq!((c.pairs[0].0.as_str(), c.scheme), ("AlmaLinux:8", Scheme::Rpm));
        assert_eq!(software("openssl", "3.1.4-r0", "", "apk", "alpine", "3.19.1").unwrap().pairs[0].0, "Alpine:v3.19");
        // Debian / Ubuntu: listed upstream programs against NVD with the upstream version, the rest no source
        let c = software("openssl", "3.0.11-1~deb12u2", "", "dpkg", "debian", "12").unwrap();
        assert_eq!((c.part, c.pairs[0].0.as_str(), c.version.as_str()), ("a", "openssl", "3.0.11"));
        assert_eq!(software("libxml2", "2.9.14+dfsg-1.3~deb12u1", "", "dpkg", "debian", "12"), Err(NO_SOURCE));
        assert_eq!(software("bash", "5.1-6ubuntu1", "", "dpkg", "ubuntu", "22.04"), Err(NO_SOURCE));
        // RHEL family and Alpine keep OSV
        assert_eq!(software("openssl-libs", "1:3.0.7-27.el9", "", "rpm", "rocky", "9.4").unwrap().pairs[0].0, "Rocky Linux:9");
        assert_eq!(software("httpd", "2.4.57-11.el9", "", "rpm", "rhel", "9.4"), Err(NO_SOURCE));
    }

    #[test]
    fn firmware_patterns() {
        let ios = "Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(4)E10, RELEASE SOFTWARE (fc2)\r\nTechnical Support";
        let c = firmware(ios, "1.3.6.1.4.1.9.1.1208").unwrap();
        assert_eq!((c.pairs[0].1.as_str(), c.version.as_str()), ("ios", "15.2(4)e10"));
        assert_eq!(firmware(ios, ".1.3.6.1.4.1.2636.1.1").unwrap_err(), VENDOR_MISMATCH);
        let xe = "Cisco IOS Software [Amsterdam], Catalyst L3 Switch Software, Cisco IOS-XE Software Version 17.3.4a";
        assert_eq!(firmware(xe, "").unwrap().pairs[0].1, "ios_xe");
        let junos = "Juniper Networks, Inc. ex2200-24t-4g Ethernet Switch, kernel JUNOS 12.3R12.4, Build date: 2016-01-20";
        assert_eq!(firmware(junos, "1.3.6.1.4.1.2636.1.1.1.2.30").unwrap().version, "12.3r12.4");
        let hp = "HP J9773A 2530-24G-PoEP Switch, revision YA.16.04.0008, ROM YA.15.20 (/ws/swbuildm/rel_ukiah_qaoff/code/build/lakes(swbuildm_rel_ukiah_qaoff_rel_ukiah))";
        assert_eq!(firmware(hp, "1.3.6.1.4.1.11.2.3.7.11.181").unwrap().version, "16.04.0008");
        assert_eq!(firmware("Linux nas 5.10.0-21-amd64 #1 SMP Debian", "1.3.6.1.4.1.8072.3.2.10"), Err(DISTRO_KERNEL));
        assert_eq!(firmware("RouterOS CRS326-24G-2S+", "1.3.6.1.4.1.14988.1"), Err(NO_VERSION));
        assert_eq!(firmware("Some camera", ""), Err(UNKNOWN_DEVICE));
        assert_eq!(firmware("", ""), Err(NO_SYS_DESCR));
        assert_eq!(firmware(&"Cisco IOS Software Version ".repeat(200), "1.3.6.1.4.1.9"), Err(NO_VERSION));
    }
}
