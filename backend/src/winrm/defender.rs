// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The fixed allow-list of what Omnia runs on a Windows PC over WinRM: Microsoft Defender's
//! status, its detections, the antivirus products registered in Windows Security Center, and
//! starting a quick or full Defender scan. Nothing else: the scripts are constants, no text from a
//! user or a PC is ever put into them, and none changes a setting.
//!
//! The output is attacker data (a PC can answer anything): parsed into fixed fields, numbers and
//! capped strings, never used to decide anything but the alert thresholds below.
//!
//! Another antivirus (e.g. Avast) puts Defender in passive mode: then the PC counts as protected by
//! that product when Security Center reports it enabled and up to date. Omnia cannot read the
//! detections of third-party antivirus products, only Defender's.

use serde::{Deserialize, Serialize};

/// Signatures older than this many days raise an alert.
pub const SIGNATURE_MAX_AGE_DAYS: f64 = 3.0;
/// Detections read per check at most (the newest).
pub const MAX_DETECTIONS: usize = 50;
pub const MAX_PRODUCTS: usize = 8;
const NAME_MAX: usize = 200;
const RESOURCE_MAX: usize = 260;
const RESOURCES_MAX: usize = 5;
const VERSION_MAX: usize = 64;
const MODE_MAX: usize = 32;
const PRODUCT_NAME_MAX: usize = 80;

/// The only commands Omnia may run on a PC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    Status,
    Detections,
    Products,
    QuickScan,
    FullScan,
}

impl Command {
    pub fn script(self) -> &'static str {
        match self {
            Command::Status => STATUS_SCRIPT,
            Command::Detections => DETECTIONS_SCRIPT,
            Command::Products => PRODUCTS_SCRIPT,
            Command::QuickScan => QUICK_SCAN_SCRIPT,
            Command::FullScan => FULL_SCAN_SCRIPT,
        }
    }

    /// A scan type as the API names it.
    pub fn parse_scan(raw: &str) -> Option<Command> {
        match raw.trim() {
            "quick" => Some(Command::QuickScan),
            "full" => Some(Command::FullScan),
            _ => None,
        }
    }
}

const STATUS_SCRIPT: &str = concat!(
    "$ErrorActionPreference='Stop'\n",
    "function U($d){ if($d -and $d.Year -gt 1601){ [int64](([DateTimeOffset]$d).ToUnixTimeSeconds()) } else { $null } }\n",
    "$s=Get-MpComputerStatus\n",
    "[pscustomobject]@{ antivirus_enabled=[bool]$s.AntivirusEnabled; service_enabled=[bool]$s.AMServiceEnabled; ",
    "realtime_enabled=[bool]$s.RealTimeProtectionEnabled; running_mode=[string]$s.AMRunningMode; ",
    "signature_age_days=[int]$s.AntivirusSignatureAge; ",
    "signature_updated=(U $s.AntivirusSignatureLastUpdated); signature_version=[string]$s.AntivirusSignatureVersion; ",
    "quick_scan_end=(U $s.QuickScanEndTime); full_scan_end=(U $s.FullScanEndTime); tamper_protected=[bool]$s.IsTamperProtected } ",
    "| ConvertTo-Json -Compress\n",
);

const DETECTIONS_SCRIPT: &str = concat!(
    "$ErrorActionPreference='Stop'\n",
    "function U($d){ if($d -and $d.Year -gt 1601){ [int64](([DateTimeOffset]$d).ToUnixTimeSeconds()) } else { $null } }\n",
    "$n=@{}; $v=@{}\n",
    "Get-MpThreat | ForEach-Object { $n[[string]$_.ThreatID]=[string]$_.ThreatName; $v[[string]$_.ThreatID]=[int]$_.SeverityID }\n",
    "$d=@(Get-MpThreatDetection | Sort-Object InitialDetectionTime -Descending | Select-Object -First 50 | ForEach-Object { ",
    "[pscustomobject]@{ detection_id=[string]$_.DetectionID; threat_id=[string]$_.ThreatID; name=$n[[string]$_.ThreatID]; ",
    "severity=$v[[string]$_.ThreatID]; detected_at=(U $_.InitialDetectionTime); status=[int]$_.ThreatStatusID; ",
    "resources=@($_.Resources | Select-Object -First 5 | ForEach-Object { [string]$_ }) } })\n",
    "ConvertTo-Json -InputObject $d -Compress -Depth 4\n",
);

/// Windows Security Center (workstations only: the namespace does not exist on Windows Server).
const PRODUCTS_SCRIPT: &str = concat!(
    "try { $p=@(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop | Select-Object -First 8 | ",
    "ForEach-Object { [pscustomobject]@{ name=[string]$_.displayName; state=[int64]$_.productState } })\n",
    "ConvertTo-Json -InputObject ([pscustomobject]@{ available=$true; products=$p }) -Compress -Depth 3 }\n",
    "catch { '{\"available\":false,\"products\":[]}' }\n",
);

const QUICK_SCAN_SCRIPT: &str = "$ErrorActionPreference='Stop'\nStart-MpScan -ScanType QuickScan\n'done'\n";
const FULL_SCAN_SCRIPT: &str = "$ErrorActionPreference='Stop'\nStart-MpScan -ScanType FullScan\n'done'\n";

/// Defender's state on one PC.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Status {
    #[serde(default)]
    pub antivirus_enabled: bool,
    #[serde(default)]
    pub service_enabled: bool,
    #[serde(default)]
    pub realtime_enabled: bool,
    /// `AMRunningMode`: "Normal", "Passive", "SxS Passive Mode", "EDR Block Mode", "Not running".
    #[serde(default)]
    pub running_mode: Option<String>,
    #[serde(default)]
    pub signature_age_days: Option<i64>,
    #[serde(default)]
    pub signature_updated: Option<i64>,
    #[serde(default)]
    pub signature_version: Option<String>,
    #[serde(default)]
    pub quick_scan_end: Option<i64>,
    #[serde(default)]
    pub full_scan_end: Option<i64>,
    #[serde(default)]
    pub tamper_protected: bool,
}

impl Status {
    /// Defender is the antivirus protecting the PC (not passive, not off).
    pub fn active(&self) -> bool {
        let mode_active = match self.running_mode.as_deref().map(str::trim) {
            None | Some("") => true,
            Some(mode) => mode.eq_ignore_ascii_case("Normal"),
        };
        mode_active && self.antivirus_enabled && self.service_enabled
    }
}

/// One antivirus product registered in Windows Security Center. `name` is attacker data.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Product {
    pub name: String,
    pub enabled: bool,
    pub up_to_date: bool,
    pub is_defender: bool,
}

/// Security Center's list; `available` is false on Windows Server (no Security Center there).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Products {
    pub available: bool,
    pub products: Vec<Product>,
}

/// `productState`: bits 12-15 = 1 when the real-time scanner is on, bit 4 set when the
/// signatures are out of date (the documented-by-practice layout every tool decodes).
pub fn decode_product_state(state: i64) -> (bool, bool) {
    let enabled = (state >> 12) & 0xF == 1;
    let up_to_date = state & 0x10 == 0;
    (enabled, up_to_date)
}

/// One Defender detection.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Detection {
    #[serde(default)]
    pub detection_id: String,
    #[serde(default)]
    pub threat_id: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub severity: Option<i64>,
    #[serde(default)]
    pub detected_at: Option<i64>,
    #[serde(default)]
    pub status: Option<i64>,
    #[serde(default)]
    pub resources: Vec<String>,
}

fn cut(text: &str, max: usize) -> String {
    text.chars().filter(|c| !c.is_control()).take(max).collect::<String>().trim().to_string()
}

/// PowerShell may write a byte-order mark or blank lines around the JSON.
fn json_part(stdout: &str) -> &str {
    stdout.trim_start_matches('\u{feff}').trim()
}

pub fn parse_status(stdout: &str) -> Option<Status> {
    let mut s: Status = serde_json::from_str(json_part(stdout)).ok()?;
    s.signature_version = s.signature_version.map(|v| cut(&v, VERSION_MAX));
    s.running_mode = s.running_mode.map(|v| cut(&v, MODE_MAX)).filter(|v| !v.is_empty());
    Some(s)
}

pub fn parse_products(stdout: &str) -> Option<Products> {
    let value: serde_json::Value = serde_json::from_str(json_part(stdout)).ok()?;
    let available = value.get("available")?.as_bool()?;
    let items = match value.get("products") {
        Some(serde_json::Value::Array(items)) => items.clone(),
        Some(obj @ serde_json::Value::Object(_)) => vec![obj.clone()],
        _ => Vec::new(),
    };
    let products = items
        .iter()
        .take(MAX_PRODUCTS)
        .filter_map(|p| {
            let name = cut(p.get("name")?.as_str()?, PRODUCT_NAME_MAX);
            let (enabled, up_to_date) = decode_product_state(p.get("state")?.as_i64()?);
            let is_defender = name.to_ascii_lowercase().contains("defender");
            (!name.is_empty()).then_some(Product { name, enabled, up_to_date, is_defender })
        })
        .collect();
    Some(Products { available, products })
}

pub fn parse_detections(stdout: &str) -> Option<Vec<Detection>> {
    let text = json_part(stdout);
    if text.is_empty() {
        return Some(Vec::new());
    }
    // ConvertTo-Json writes a single object (not a list) on old PowerShell versions
    let value: serde_json::Value = serde_json::from_str(text).ok()?;
    let items = match value {
        serde_json::Value::Array(items) => items,
        serde_json::Value::Object(_) => vec![value],
        serde_json::Value::Null => Vec::new(),
        _ => return None,
    };
    let mut out = Vec::new();
    for item in items.into_iter().take(MAX_DETECTIONS) {
        let mut d: Detection = serde_json::from_value(item).ok()?;
        d.detection_id = cut(&d.detection_id, 80);
        d.threat_id = cut(&d.threat_id, 40);
        d.name = d.name.map(|n| cut(&n, NAME_MAX)).filter(|n| !n.is_empty());
        d.resources = d.resources.iter().take(RESOURCES_MAX).map(|r| cut(r, RESOURCE_MAX)).collect();
        if !d.detection_id.is_empty() {
            out.push(d);
        }
    }
    Some(out)
}

/// What is wrong with a PC's antivirus protection, as fixed codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Finding {
    /// No antivirus protects the PC: Defender is not active and no other product is enabled.
    DefenderOff,
    RealtimeOff,
    SignaturesOld,
    /// Another antivirus is the active one but reports its signatures out of date.
    OtherAvOutdated,
}

impl Finding {
    pub fn code(self) -> &'static str {
        match self {
            Finding::DefenderOff => "defender_off",
            Finding::RealtimeOff => "realtime_off",
            Finding::SignaturesOld => "signatures_old",
            Finding::OtherAvOutdated => "other_av_outdated",
        }
    }
}

/// Who protects the PC and what is wrong.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Evaluation {
    pub findings: Vec<&'static str>,
    /// "defender", "other" (a third-party antivirus) or "none".
    pub protection: &'static str,
    /// Name of the third-party antivirus protecting the PC (attacker data: escaped by the UI).
    pub protected_by: Option<String>,
    pub defender_active: bool,
}

/// Age of the signatures in days: the larger of what Defender reports and what its update time says.
pub fn signature_age_days(s: &Status, now: f64) -> Option<f64> {
    let from_time = s.signature_updated.map(|t| ((now - t as f64) / 86_400.0).max(0.0));
    let reported = s.signature_age_days.map(|d| d.max(0) as f64);
    match (from_time, reported) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    }
}

fn defender_findings(s: &Status, now: f64) -> Vec<Finding> {
    let mut out = Vec::new();
    if !s.realtime_enabled {
        out.push(Finding::RealtimeOff);
    }
    // unknown age counts as old: never a false "up to date"
    if signature_age_days(s, now).is_none_or(|age| age > SIGNATURE_MAX_AGE_DAYS) {
        out.push(Finding::SignaturesOld);
    }
    out
}

/// Defender active → its own checks. Defender passive/off → protected when another enabled
/// antivirus is up to date (alert only if it reports out of date); nothing enabled → alert.
pub fn evaluate(status: Option<&Status>, products: Option<&Products>, now: f64) -> Evaluation {
    let defender_active = status.is_some_and(Status::active);
    if let (true, Some(s)) = (defender_active, status) {
        let findings = defender_findings(s, now);
        return Evaluation { findings: findings.iter().map(|f| f.code()).collect(), protection: "defender", protected_by: None, defender_active };
    }
    let others: Vec<&Product> = products.map(|p| p.products.iter().filter(|p| !p.is_defender && p.enabled).collect()).unwrap_or_default();
    if let Some(current) = others.iter().find(|p| p.up_to_date) {
        return Evaluation { findings: vec![], protection: "other", protected_by: Some(current.name.clone()), defender_active };
    }
    if let Some(outdated) = others.first() {
        return Evaluation {
            findings: vec![Finding::OtherAvOutdated.code()],
            protection: "other",
            protected_by: Some(outdated.name.clone()),
            defender_active,
        };
    }
    Evaluation { findings: vec![Finding::DefenderOff.code()], protection: "none", protected_by: None, defender_active }
}

/// Detection states where Defender did not finish its action (still a risk on the PC).
pub fn detection_unresolved(status: Option<i64>) -> bool {
    !matches!(status, Some(2 | 3 | 4 | 6))
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: f64 = 1_800_000_000.0;

    fn healthy() -> Status {
        Status {
            antivirus_enabled: true,
            service_enabled: true,
            realtime_enabled: true,
            running_mode: Some("Normal".into()),
            signature_age_days: Some(0),
            signature_updated: Some(NOW as i64 - 3600),
            ..Status::default()
        }
    }

    fn avast(enabled: bool, up_to_date: bool) -> Products {
        let state = 0x060000 | if enabled { 0x1000 } else { 0 } | if up_to_date { 0 } else { 0x10 };
        parse_products(&format!(r#"{{"available":true,"products":[{{"name":"Windows Defender","state":393472}},{{"name":"Avast Antivirus","state":{state}}}]}}"#)).unwrap()
    }

    #[test]
    fn the_scripts_only_read_or_start_a_scan() {
        for cmd in [Command::Status, Command::Detections, Command::Products, Command::QuickScan, Command::FullScan] {
            let script = cmd.script();
            for forbidden in ["Set-Mp", "Add-Mp", "Remove-Mp", "Update-Mp", "Invoke-Expression", "iex ", "Remove-Item", "DownloadString", "Start-Process", "Set-Cim", "Invoke-Cim"] {
                assert!(!script.contains(forbidden), "{cmd:?} contains {forbidden}");
            }
            assert!(script.encode_utf16().count() < 2000, "fits the command line");
        }
        let unix_time_fn = "function U($d){ if($d -and $d.Year -gt 1601){ [int64](([DateTimeOffset]$d).ToUnixTimeSeconds()) } else { $null } }";
        assert!(STATUS_SCRIPT.contains(unix_time_fn) && DETECTIONS_SCRIPT.contains(unix_time_fn));
        assert_eq!(Command::parse_scan("quick"), Some(Command::QuickScan));
        assert_eq!(Command::parse_scan("full"), Some(Command::FullScan));
        assert_eq!(Command::parse_scan("custom; rm -rf"), None);
    }

    #[test]
    fn defender_active_raises_its_own_alerts() {
        let ok = format!(
            "\u{feff}{{\"antivirus_enabled\":true,\"service_enabled\":true,\"realtime_enabled\":true,\"running_mode\":\"Normal\",\"signature_age_days\":0,\"signature_updated\":{},\"signature_version\":\"1.401.0.0\",\"quick_scan_end\":null,\"full_scan_end\":null,\"tamper_protected\":true}}\r\n",
            NOW as i64 - 3600
        );
        let s = parse_status(&ok).unwrap();
        let e = evaluate(Some(&s), None, NOW);
        assert_eq!((e.findings.clone(), e.protection), (vec![], "defender"));
        let rt_off = Status { realtime_enabled: false, ..s.clone() };
        assert_eq!(evaluate(Some(&rt_off), None, NOW).findings, vec!["realtime_off"]);
        let old = Status { signature_updated: Some(NOW as i64 - 4 * 86_400), ..s.clone() };
        assert_eq!(evaluate(Some(&old), None, NOW).findings, vec!["signatures_old"]);
        let reported_old = Status { signature_age_days: Some(5), ..s.clone() };
        assert_eq!(evaluate(Some(&reported_old), None, NOW).findings, vec!["signatures_old"]);
        let unknown = Status { signature_age_days: None, signature_updated: None, ..s.clone() };
        assert_eq!(evaluate(Some(&unknown), None, NOW).findings, vec!["signatures_old"], "unknown age is never 'up to date'");
        let off = Status { antivirus_enabled: false, realtime_enabled: false, ..s };
        let e = evaluate(Some(&off), Some(&Products { available: false, products: vec![] }), NOW);
        assert_eq!((e.findings, e.protection), (vec!["defender_off"], "none"), "Server: no Security Center, Defender off");
        assert!(parse_status("Get-MpComputerStatus : not recognized").is_none());
    }

    #[test]
    fn another_antivirus_up_to_date_protects_the_pc_with_defender_passive() {
        let passive = Status { running_mode: Some("Passive".into()), realtime_enabled: false, ..healthy() };
        assert!(!passive.active());
        let e = evaluate(Some(&passive), Some(&avast(true, true)), NOW);
        assert_eq!(e.findings, Vec::<&str>::new(), "no 'Defender off' alarm");
        assert_eq!((e.protection, e.protected_by.as_deref()), ("other", Some("Avast Antivirus")));
        let e = evaluate(Some(&passive), Some(&avast(true, false)), NOW);
        assert_eq!(e.findings, vec!["other_av_outdated"]);
        let e = evaluate(Some(&passive), Some(&avast(false, true)), NOW);
        assert_eq!((e.findings, e.protection), (vec!["defender_off"], "none"), "nothing enabled");
        // Defender not installed / cmdlets missing, Avast fine
        let e = evaluate(None, Some(&avast(true, true)), NOW);
        assert_eq!(e.protection, "other");
        assert_eq!(evaluate(None, None, NOW).findings, vec!["defender_off"]);
    }

    #[test]
    fn security_center_states_and_hostile_names_are_decoded() {
        assert_eq!(decode_product_state(397568), (true, true)); // 0x061100
        assert_eq!(decode_product_state(397584), (true, false)); // 0x061110
        assert_eq!(decode_product_state(393472), (false, true)); // 0x060100
        let p = parse_products(&format!(r#"{{"available":true,"products":{{"name":"<img src=x>{}\u001b","state":397568}}}}"#, "A".repeat(500))).unwrap();
        assert_eq!(p.products.len(), 1);
        assert!(p.products[0].name.chars().count() <= PRODUCT_NAME_MAX && !p.products[0].name.chars().any(char::is_control));
        assert_eq!(parse_products(r#"{"available":false,"products":[]}"#).unwrap(), Products::default());
        assert!(parse_products("garbage").is_none());
    }

    #[test]
    fn detections_parse_single_objects_lists_and_hostile_text() {
        assert_eq!(parse_detections("[]").unwrap(), vec![]);
        assert_eq!(parse_detections("").unwrap(), vec![]);
        let single = r#"{"detection_id":"{A}","threat_id":"2147519003","name":"Virus:DOS/EICAR_Test_File","severity":5,"detected_at":1800000000,"status":3,"resources":["file:_C:\\Users\\u\\eicar.com"]}"#;
        let one = parse_detections(single).unwrap();
        assert_eq!(one.len(), 1);
        assert_eq!(one[0].name.as_deref(), Some("Virus:DOS/EICAR_Test_File"));
        assert!(!detection_unresolved(one[0].status));
        let hostile = format!(r#"[{{"detection_id":"x","name":"<script>{}</script>\u001b","resources":["{}","b","c","d","e","f","g"]}}]"#, "A".repeat(500), "R".repeat(1000));
        let d = &parse_detections(&hostile).unwrap()[0];
        assert!(d.name.as_ref().unwrap().chars().count() <= NAME_MAX);
        assert!(!d.name.as_ref().unwrap().chars().any(char::is_control));
        assert_eq!(d.resources.len(), RESOURCES_MAX);
        assert!(d.resources[0].chars().count() <= RESOURCE_MAX);
        assert!(detection_unresolved(d.status));
        assert!(parse_detections("\"text\"").is_none());
    }
}
