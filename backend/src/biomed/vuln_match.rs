// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Part C, pure helpers: what of a biomedical product is looked up in the local lists, which part
//! (the device itself or its communication module) a finding belongs to, which fields are missing,
//! and the Threat centre severity of a finding.
//!
//! **Part of a finding.** A product is checked as one asset (`vuln_findings.asset_kind = 'biomed'`,
//! `asset_id` = the product id), so its card, B's list summary and the advice job read one asset.
//! The part is not stored in `vuln_findings`: it is the candidate the finding came from. Each
//! finding stores its product as `"<vendor> <product>"`, the (vendor, product) pair of the list
//! that matched; a pair of the communication module's candidates is `comm`, any other `device`
//! (a pair both have is `device`). `parts` rebuilds both sets from the product row, without the
//! database.
//!
//! All inputs are free text typed by a user (or read from a device): only turned into candidate
//! names that are looked up locally.

use crate::vuln::identify::Candidate;
use crate::vuln::identify_device;
use std::collections::HashSet;

pub const DEVICE: &str = "device";
pub const COMM: &str = "comm";

/// The fields of a product the matching reads.
#[derive(Debug, Clone, Default, PartialEq, sqlx::FromRow)]
pub struct Product {
    pub name: String,
    pub vendor: String,
    pub model: String,
    pub firmware: String,
    pub comm_vendor: String,
    pub comm_model: String,
    pub comm_firmware: String,
}

impl Product {
    /// Whether a communication module was described at all.
    pub fn has_comm(&self) -> bool {
        [&self.comm_vendor, &self.comm_model, &self.comm_firmware].iter().any(|f| !f.trim().is_empty())
    }
}

/// What one part shows in the "not identified" list: "vendor model", trimmed.
pub fn label(vendor: &str, model: &str) -> String {
    format!("{} {}", vendor.trim(), model.trim()).trim().to_string()
}

/// The candidates of one part, in the order they are tried (the first one whose names the lists
/// hold is used). With a readable version: the firmware (`o`, as for IoT devices) and the
/// software (`a`, NVD lists much medical software that way), both at that version. Without one:
/// firmware, software and hardware, at any version (an empty version: every range applies, the
/// findings are "probable — check the version").
pub fn candidates(vendor: &str, model: &str, version: &str) -> Result<Vec<Candidate>, &'static str> {
    let c = identify_device::candidate(vendor, model, version)?;
    if c.part == "o" {
        let apps: Vec<(String, String)> = c.pairs.iter().filter(|(_, p)| !p.ends_with("_firmware")).cloned().collect();
        let software = Candidate { part: "a", pairs: apps, version: c.version.clone(), scheme: c.scheme };
        return Ok(vec![c, software]);
    }
    let firmware: Vec<(String, String)> = c.pairs.iter().flat_map(|(v, p)| [(v.clone(), format!("{p}_firmware")), (v.clone(), p.clone())]).collect();
    Ok(vec![
        Candidate { part: "o", pairs: firmware, version: String::new(), scheme: c.scheme },
        Candidate { part: "a", pairs: c.pairs.clone(), version: String::new(), scheme: c.scheme },
        c,
    ])
}

fn pair_names(result: Result<Vec<Candidate>, &'static str>) -> HashSet<String> {
    result.unwrap_or_default().into_iter().flat_map(|c| c.pairs).map(|(v, p)| format!("{v} {p}")).collect()
}

/// The finding products ("vendor product") each part can produce: (device, comm).
pub fn parts(p: &Product) -> (HashSet<String>, HashSet<String>) {
    let device = pair_names(candidates(&p.vendor, &p.model, &p.firmware));
    let comm = if p.has_comm() { pair_names(candidates(&p.comm_vendor, &p.comm_model, &p.comm_firmware)) } else { HashSet::new() };
    (device, comm)
}

/// The part of a finding whose stored product is `product`.
pub fn part_of(product: &str, device: &HashSet<String>, comm: &HashSet<String>) -> &'static str {
    if comm.contains(product) && !device.contains(product) {
        COMM
    } else {
        DEVICE
    }
}

fn version_readable(text: &str) -> bool {
    identify_device::firmware_version(text).is_some()
}

/// The fields that keep Omnia from a precise match: `vendor`, `model`, `version` of the device,
/// and, when a communication module is described, `comm_vendor`, `comm_model`, `comm_version`.
pub fn missing(p: &Product) -> Vec<&'static str> {
    let mut out = Vec::new();
    for (value, key) in [(&p.vendor, "vendor"), (&p.model, "model")] {
        if value.trim().is_empty() {
            out.push(key);
        }
    }
    if !version_readable(&p.firmware) {
        out.push("version");
    }
    if p.has_comm() {
        for (value, key) in [(&p.comm_vendor, "comm_vendor"), (&p.comm_model, "comm_model")] {
            if value.trim().is_empty() {
                out.push(key);
            }
        }
        if !version_readable(&p.comm_firmware) {
            out.push("comm_version");
        }
    }
    out
}

/// The Threat centre severity of a finding: already exploited (KEV) is the highest; otherwise
/// the CVSS score (9+ critical, 7+ high, 4+ medium, else low), or the list's word without a score.
pub fn threat_severity(kev: bool, cvss: Option<f64>, severity: &str) -> &'static str {
    if kev {
        return "CRITICAL";
    }
    match cvss {
        Some(s) if s >= 9.0 => "CRITICAL",
        Some(s) if s >= 7.0 => "HIGH",
        Some(s) if s >= 4.0 => "MEDIUM",
        Some(_) => "LOW",
        None => match severity {
            "CRITICAL" => "CRITICAL",
            "HIGH" => "HIGH",
            "LOW" => "LOW",
            _ => "MEDIUM",
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn product(vendor: &str, model: &str, firmware: &str) -> Product {
        Product { name: "p".into(), vendor: vendor.into(), model: model.into(), firmware: firmware.into(), ..Default::default() }
    }

    #[test]
    fn with_a_version_firmware_then_software() {
        let c = candidates("Philips", "IntelliVue MX40", "B.05.12").unwrap();
        assert_eq!(c.iter().map(|c| c.part).collect::<Vec<_>>(), ["o", "a"]);
        assert_eq!(c[0].version, "05.12");
        assert!(c[0].pairs.contains(&("philips".into(), "intellivue_mx40_firmware".into())));
        assert!(c[1].pairs.contains(&("philips".into(), "intellivue_mx40".into())));
        assert!(!c[1].pairs.iter().any(|(_, p)| p.ends_with("_firmware")));
    }

    #[test]
    fn without_a_version_every_part_at_any_version() {
        let c = candidates("Dräger", "Infinity Delta", "").unwrap();
        assert_eq!(c.iter().map(|c| c.part).collect::<Vec<_>>(), ["o", "a", "h"]);
        assert!(c.iter().all(|c| c.version.is_empty()));
        assert!(c[0].pairs.contains(&("draeger".into(), "infinity_delta_firmware".into())));
        assert!(candidates("", "", "").is_err());
    }

    #[test]
    fn findings_of_the_module_are_part_comm() {
        let mut p = product("B. Braun", "Infusomat Space", "686E");
        p.comm_vendor = "Lantronix".into();
        p.comm_model = "XPort".into();
        p.comm_firmware = "6.10.0.0".into();
        let (device, comm) = parts(&p);
        assert_eq!(part_of("lantronix xport_firmware", &device, &comm), COMM);
        assert_eq!(part_of("bbraun infusomat_space", &device, &comm), DEVICE);
        assert_eq!(part_of("someone else", &device, &comm), DEVICE);
        assert!(parts(&product("B. Braun", "Infusomat Space", "")).1.is_empty(), "no module, no comm part");
    }

    #[test]
    fn missing_fields_are_named() {
        assert_eq!(missing(&product("", "", "")), ["vendor", "model", "version"]);
        assert_eq!(missing(&product("Mindray", "BeneVision N12", "build abc")), ["version"]);
        assert!(missing(&product("Mindray", "BeneVision N12", "02.10.00")).is_empty());
        let mut p = product("Mindray", "BeneVision N12", "02.10.00");
        p.comm_vendor = "Moxa".into();
        assert_eq!(missing(&p), ["comm_model", "comm_version"]);
    }

    #[test]
    fn kev_is_the_highest_severity() {
        assert_eq!(threat_severity(true, Some(3.1), "LOW"), "CRITICAL");
        assert_eq!(threat_severity(false, Some(9.8), "HIGH"), "CRITICAL");
        assert_eq!(threat_severity(false, Some(7.5), ""), "HIGH");
        assert_eq!(threat_severity(false, Some(5.0), ""), "MEDIUM");
        assert_eq!(threat_severity(false, Some(2.0), ""), "LOW");
        assert_eq!(threat_severity(false, None, "HIGH"), "HIGH");
        assert_eq!(threat_severity(false, None, "UNKNOWN"), "MEDIUM");
    }
}
