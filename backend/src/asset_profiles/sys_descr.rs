// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Manufacturer, model family and firmware read from an SNMP sysDescr. Cisco is the first
//! complete model: IOS, IOS-XE, IOS-XR, NX-OS, ASA and Firepower Threat Defense. Any other text
//! gives nothing (no guess): the card then takes what ENTITY-MIB and the MAC vendor say.
//!
//! sysDescr is written by the device: it is cut before any regex runs and every part found is
//! cleaned (`fields::clean_device_text`).

use super::fields::clean_device_text;
use regex::Regex;
use std::sync::LazyLock;

/// Characters of sysDescr looked at.
const DESCR_MAX: usize = 512;
/// Characters of a model family.
const FAMILY_MAX: usize = 64;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Identity {
    pub manufacturer: Option<String>,
    pub model: Option<String>,
    pub firmware: Option<String>,
}

const VERSION: &str = r"([0-9][0-9A-Za-z.()]*)";

static CISCO: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\bcisco\b").expect("literal regex"));
static IOS_XR: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(&format!(r"(?i)\bCisco IOS XR Software\s*\((?:Cisco\s+)?([A-Za-z0-9-]+)[^)]*\),\s*Version\s+{VERSION}")).expect("literal regex"));
static NX_OS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(&format!(r"(?i)\bCisco NX-OS(?:\(tm\))?\s+([A-Za-z0-9._-]+),\s*Software\s*\([^)]*\),\s*Version\s+{VERSION}")).expect("literal regex"));
static NX_OS_ANY: LazyLock<Regex> = LazyLock::new(|| Regex::new(&format!(r"(?i)\bNX-OS\b.*?\bVersion\s+{VERSION}")).expect("literal regex"));
static ASA: LazyLock<Regex> = LazyLock::new(|| Regex::new(&format!(r"(?i)\bCisco Adaptive Security Appliance Version\s+{VERSION}")).expect("literal regex"));
static FTD: LazyLock<Regex> = LazyLock::new(|| Regex::new(&format!(r"(?i)\bCisco Firepower Threat Defense,\s*Version\s+{VERSION}")).expect("literal regex"));
static IOS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(r"(?i)\b(?:Cisco IOS Software|IOS \(tm\))(?:\s*\[[^\]]*\])?,?\s*(.*?)\s*Software\s*\(([^)]*)\),\s*Version\s+{VERSION}")).expect("literal regex")
});
static XE_MARK: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)IOS[- ]?XE|IOSD|Cisco IOS Software\s*\[").expect("literal regex"));
static XE_PREFIX: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)^IOS[- ]?XE Software,?\s*").expect("literal regex"));

fn family(raw: &str) -> Option<String> {
    clean_device_text(raw).map(|f| f.chars().take(FAMILY_MAX).collect::<String>().trim().to_string()).filter(|f| !f.is_empty())
}

fn cisco(model: Option<String>, os: &str, version: &str) -> Identity {
    Identity { manufacturer: Some("Cisco".into()), model, firmware: clean_device_text(&format!("{os} {version}")) }
}

/// The identity a sysDescr gives; empty for a text that is not a known Cisco form.
pub fn parse(sys_descr: &str) -> Identity {
    let descr: String = sys_descr.chars().take(DESCR_MAX).map(|c| if c.is_control() { ' ' } else { c }).collect();
    if !CISCO.is_match(&descr) {
        return Identity::default();
    }
    if let Some(c) = IOS_XR.captures(&descr) {
        return cisco(family(&c[1]), "IOS-XR", &c[2]);
    }
    if let Some(c) = NX_OS.captures(&descr) {
        // newer NX-OS names its image file there ("nxos.9.3.8.bin"), not a platform
        let platform = c[1].to_string();
        let model = (!platform.to_lowercase().starts_with("nxos") && !platform.contains(".bin")).then(|| family(&platform.to_uppercase())).flatten();
        return cisco(model, "NX-OS", &c[2]);
    }
    if let Some(c) = NX_OS_ANY.captures(&descr) {
        return cisco(None, "NX-OS", &c[1]);
    }
    if let Some(c) = FTD.captures(&descr) {
        return cisco(Some("Firepower".into()), "FTD", &c[1]);
    }
    if let Some(c) = ASA.captures(&descr) {
        return cisco(Some("ASA".into()), "ASA", &c[1]);
    }
    if let Some(c) = IOS.captures(&descr) {
        let version = &c[3];
        let major: u32 = version.split(['.', '(']).next().and_then(|m| m.parse().ok()).unwrap_or(0);
        let os = if XE_MARK.is_match(&descr) || major >= 16 { "IOS-XE" } else { "IOS" };
        let named = XE_PREFIX.replace(c[1].trim(), "").trim().trim_end_matches(',').to_string();
        // without a family name, the image's prefix ("C2960X" of "C2960X-UNIVERSALK9-M")
        let model = family(&named).or_else(|| c[2].split(['-', '_']).next().and_then(family));
        return cisco(model, os, version);
    }
    Identity { manufacturer: Some("Cisco".into()), ..Identity::default() }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(manufacturer: &str, model: Option<&str>, firmware: Option<&str>) -> Identity {
        Identity { manufacturer: Some(manufacturer.into()), model: model.map(Into::into), firmware: firmware.map(Into::into) }
    }

    #[test]
    fn cisco_ios_classic_and_old() {
        let ios = "Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(7)E4, RELEASE SOFTWARE (fc2)\r\n\
                   Technical Support: http://www.cisco.com/techsupport\r\nCopyright (c) 1986-2021 by Cisco Systems, Inc.\r\nCompiled Fri 26-Mar-21 21:47 by mcpre";
        assert_eq!(parse(ios), id("Cisco", Some("C2960X"), Some("IOS 15.2(7)E4")));
        let old = "Cisco Internetwork Operating System Software \r\nIOS (tm) C2950 Software (C2950-I6Q4L2-M), Version 12.1(22)EA14, RELEASE SOFTWARE (fc1)";
        assert_eq!(parse(old), id("Cisco", Some("C2950"), Some("IOS 12.1(22)EA14")));
        let router = "Cisco IOS Software, C2900 Software (C2900-UNIVERSALK9-M), Version 15.7(3)M8, RELEASE SOFTWARE (fc1)";
        assert_eq!(parse(router), id("Cisco", Some("C2900"), Some("IOS 15.7(3)M8")));
    }

    #[test]
    fn cisco_ios_xe_forms() {
        let cat9k = "Cisco IOS Software [Amsterdam], Catalyst L3 Switch Software (CAT9K_IOSXE), Version 17.3.4a, RELEASE SOFTWARE (fc3)\r\nTechnical Support";
        assert_eq!(parse(cat9k), id("Cisco", Some("Catalyst L3 Switch"), Some("IOS-XE 17.3.4a")));
        let isr = "Cisco IOS Software [Fuji], ISR Software (X86_64_LINUX_IOSD-UNIVERSALK9-M), Version 16.9.4, RELEASE SOFTWARE (fc2)";
        assert_eq!(parse(isr), id("Cisco", Some("ISR"), Some("IOS-XE 16.9.4")));
        let xe3 = "Cisco IOS Software, IOS-XE Software, Catalyst 4500 L3 Switch Software (cat4500e-UNIVERSALK9-M), Version 03.06.06E RELEASE SOFTWARE (fc1)";
        assert_eq!(parse(xe3), id("Cisco", Some("Catalyst 4500 L3 Switch"), Some("IOS-XE 03.06.06E")));
    }

    #[test]
    fn cisco_nx_os_asa_xr_and_ftd() {
        let n9k = "Cisco NX-OS(tm) n9000, Software (n9000-dk9), Version 9.3(8), RELEASE SOFTWARE Copyright (c) 2002-2021 by Cisco Systems, Inc.";
        assert_eq!(parse(n9k), id("Cisco", Some("N9000"), Some("NX-OS 9.3(8)")));
        let nxos_bin = "Cisco NX-OS(tm) nxos.7.0.3.I7.4.bin, Software (nxos), Version 7.0.3.I7(4), RELEASE SOFTWARE";
        assert_eq!(parse(nxos_bin), id("Cisco", None, Some("NX-OS 7.0.3.I7(4)")));
        let n5k = "Cisco Nexus Operating System (NX-OS) Software, Version 7.3(8)N1(1)";
        assert_eq!(parse(n5k), id("Cisco", None, Some("NX-OS 7.3(8)N1(1)")));
        assert_eq!(parse("Cisco Adaptive Security Appliance Version 9.8(4)32"), id("Cisco", Some("ASA"), Some("ASA 9.8(4)32")));
        let xr = "Cisco IOS XR Software (Cisco ASR9K Series),  Version 6.5.3[Default]\r\nCopyright (c) 2019 by Cisco Systems, Inc.";
        assert_eq!(parse(xr), id("Cisco", Some("ASR9K"), Some("IOS-XR 6.5.3")));
        let ftd = "Cisco Firepower Threat Defense, Version 6.6.5 (Build 81), ASA Version 9.14(3)18";
        assert_eq!(parse(ftd), id("Cisco", Some("Firepower"), Some("FTD 6.6.5")));
    }

    #[test]
    fn other_texts_give_nothing_or_only_the_maker() {
        assert_eq!(parse("Cisco Controller"), id("Cisco", None, None));
        assert_eq!(parse("Linux nas 5.10.0-21-amd64 #1 SMP Debian"), Identity::default());
        assert_eq!(parse("HP J9773A 2530-24G-PoEP Switch, revision YA.16.04.0008"), Identity::default());
        assert_eq!(parse("Franciscobank router"), Identity::default());
        assert_eq!(parse(""), Identity::default());
        // device text is cleaned and cut, a huge or hostile text cannot blow up the result
        let hostile = format!("Cisco IOS Software, {}\u{202e}<b> Software (X-Y), Version 15.0(1)", "A".repeat(200));
        let got = parse(&hostile);
        assert!(got.model.unwrap().chars().count() <= FAMILY_MAX);
        assert_eq!(parse(&"Cisco IOS Software Version ".repeat(200)), id("Cisco", None, None));
    }
}
