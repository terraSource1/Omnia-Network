// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Findings of the malware scans (`/api/security/scan-directory`, targets `directory` and `url`)
//! become threats: they go through `ThreatEngine::record_threat`, so they appear in the
//! threat list and raise the realtime alert and the e-mail like any other threat.
//!
//! One scan records at most one threat per threat type and host, not one per file: the engine
//! keeps one active row per host and type (`NewThreat::scan_finding`), and a row per file would
//! only be overwritten by the next file. The row's details carry the number of findings, the
//! rule ids and up to `MAX_LISTED` findings (rule, path, SHA-256), cleaned of control characters.

use crate::context::AppContext;
use crate::server_msg::Msg;
use crate::threats::{is_test_env, NewThreat};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::net::{Ipv4Addr, UdpSocket};

pub const MALWARE_FILE: &str = "MALWARE_FILE_DETECTED";
pub const RANSOMWARE_PAYLOAD: &str = "RANSOMWARE_PAYLOAD_DETECTED";
pub const MALICIOUS_URL: &str = "MALICIOUS_URL_DETECTED";
/// Findings listed in the threat details per scan (all of them are counted).
pub const MAX_LISTED: usize = 20;
const MAX_PATH_CHARS: usize = 200;
const MAX_LABEL_CHARS: usize = 100;
const MAX_RULE_CHARS: usize = 64;
const RANSOMWARE_RULES: [&str; 2] = ["RANSOMWARE_SIGNATURE", "RANSOMWARE_BEHAVIOR_OR_NOTE"];

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Target {
    Local,
    Url,
}

/// The host a scan looked at: the source of the threats it raises.
#[derive(Debug, Clone, PartialEq)]
pub struct ScanSource {
    pub target: Target,
    pub ip: String,
    pub hostname: String,
}

/// One threat to record: every finding of one type in one scan.
#[derive(Debug, Clone, PartialEq)]
pub struct Group {
    pub threat_type: &'static str,
    pub severity: &'static str,
    pub count: usize,
    pub rules: BTreeSet<String>,
    pub listed: Vec<String>,
}

impl Group {
    pub fn details(&self) -> String {
        let rules: Vec<&str> = self.rules.iter().map(String::as_str).collect();
        let mut text = format!("Omnia malware scan: {} finding(s); rules: {}", self.count, rules.join(", "));
        for item in &self.listed {
            text.push_str(" | ");
            text.push_str(item);
        }
        if self.listed.len() < self.count {
            text.push_str(&format!(" | {} more not listed", self.count - self.listed.len()));
        }
        text
    }

    /// `details` as a translatable message: the listed findings are data, joined as in the text.
    pub fn details_msg(&self) -> Msg {
        let rules: Vec<&str> = self.rules.iter().map(String::as_str).collect();
        let items: String = self.listed.iter().map(|item| format!(" | {item}")).collect();
        let msg = Msg::new("scan_alerts.findings").with("count", self.count).with("rules", rules.join(", ")).with("items", items);
        if self.listed.len() < self.count {
            msg.with("more", Msg::new("scan_alerts.more_not_listed").with("count", self.count - self.listed.len()))
        } else {
            msg.with("more", "")
        }
    }
}

/// Removes control and invisible direction/zero-width characters, then keeps `max` characters.
pub fn clean(text: &str, max: usize) -> String {
    let invisible = |c: char| matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}');
    text.chars().filter(|c| !c.is_control() && !invisible(*c)).take(max).collect::<String>().trim().to_string()
}

/// Letters, digits, `_` and the `:` of the engine's `hash:<source>` / `yara:<rule>` ids.
fn rule_id(text: &str) -> String {
    let id: String = text.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == ':').take(MAX_RULE_CHARS).collect();
    if id.is_empty() { "UNKNOWN_RULE".into() } else { id }
}

fn rank(severity: &str) -> u8 {
    match severity {
        "CRITICAL" => 2,
        "HIGH" => 1,
        _ => 0,
    }
}

/// The threat type of one scanner finding.
pub fn threat_type(target: Target, finding: &Value) -> &'static str {
    if target == Target::Url {
        return MALICIOUS_URL;
    }
    let rule = finding["rule"].as_str().or(finding["threat_type"].as_str()).unwrap_or_default();
    if RANSOMWARE_RULES.contains(&rule) {
        RANSOMWARE_PAYLOAD
    } else {
        MALWARE_FILE
    }
}

/// Groups the findings of one scan by threat type, in order of first appearance. Severity is the
/// highest the scanner gave (CRITICAL or HIGH); at most `MAX_LISTED` findings are listed overall.
pub fn group(target: Target, findings: &[Value]) -> Vec<Group> {
    let mut groups: Vec<Group> = Vec::new();
    let mut listed = 0usize;
    for finding in findings {
        let kind = threat_type(target, finding);
        let index = match groups.iter().position(|g| g.threat_type == kind) {
            Some(i) => i,
            None => {
                groups.push(Group { threat_type: kind, severity: "HIGH", count: 0, rules: BTreeSet::new(), listed: Vec::new() });
                groups.len() - 1
            }
        };
        let g = &mut groups[index];
        let rule = rule_id(finding["rule"].as_str().or(finding["threat_type"].as_str()).unwrap_or_default());
        if finding["severity"].as_str().is_some_and(|s| rank(s) > rank(g.severity)) {
            g.severity = "CRITICAL";
        }
        g.count += 1;
        if listed < MAX_LISTED {
            let path = clean(finding["file"].as_str().unwrap_or_default(), MAX_PATH_CHARS);
            let sha = finding["sha256"].as_str().filter(|s| s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit()));
            g.listed.push(match sha {
                Some(sha) => format!("{rule}: {path} (sha256 {sha})"),
                None => format!("{rule}: {path}"),
            });
            listed += 1;
        }
        g.rules.insert(rule);
    }
    groups
}

/// This server: its primary IPv4 address (the one its default route uses; no packet is sent),
/// else its first non-loopback address.
pub async fn local_source(ctx: &AppContext) -> ScanSource {
    let host = ctx.threats.host_identity().await;
    let routed = UdpSocket::bind("0.0.0.0:0")
        .and_then(|s| s.connect("192.0.2.1:9").map(|_| s))
        .and_then(|s| s.local_addr())
        .ok()
        .map(|a| a.ip().to_string())
        .filter(|ip| ip.parse::<Ipv4Addr>().is_ok_and(|ip| !ip.is_loopback() && !ip.is_unspecified()));
    let ip = routed.unwrap_or_else(|| {
        let mut candidates: Vec<&String> =
            host.local_ips.iter().filter(|ip| ip.parse::<Ipv4Addr>().is_ok_and(|ip| !ip.is_loopback() && !ip.is_unspecified())).collect();
        candidates.sort();
        candidates.first().map(|s| s.to_string()).unwrap_or_else(|| "127.0.0.1".into())
    });
    let hostname = crate::platform::hostname();
    ScanSource { target: Target::Local, ip, hostname: clean(&hostname, MAX_LABEL_CHARS) }
}

/// The audited URL: the IPv4 address the audit resolved, and its host name.
pub fn url_source(report: &Value) -> ScanSource {
    let ip = report["resolved_ip"].as_str().filter(|ip| ip.parse::<Ipv4Addr>().is_ok()).unwrap_or_default().to_string();
    let host = report["url"].as_str().and_then(|u| reqwest::Url::parse(u).ok()).and_then(|u| u.host_str().map(str::to_string)).unwrap_or_default();
    ScanSource { target: Target::Url, ip, hostname: clean(&host, MAX_LABEL_CHARS) }
}

/// The `record` answer of a scan without findings.
pub fn nothing_recorded() -> Value {
    json!({ "recorded": 0, "new": 0, "alert_sent": false, "threats": [] })
}

/// Records the findings of one scan and returns what the scan answer reports:
/// `{recorded, new, alert_sent, threats: [{id, threat_type, severity, status, new}]}`.
/// `recorded` counts the threats now active in the list; `alert_sent` is true when a new one raised
/// the realtime alert (and the e-mail, if configured). A threat the user dismissed or resolved
/// stays so (the engine's rule) and is not counted.
pub async fn record(ctx: &AppContext, source: &ScanSource, findings: &[Value]) -> Value {
    let groups = group(source.target, findings);
    if groups.is_empty() {
        return nothing_recorded();
    }
    let before: i64 = sqlx::query_scalar("SELECT COALESCE(MAX(id), 0) FROM Network_Threats").fetch_one(&ctx.pool).await.unwrap_or(i64::MAX);
    let mut threats = Vec::new();
    for g in &groups {
        let input = NewThreat {
            threat_type: g.threat_type.into(),
            source_ip: source.ip.clone(),
            details: g.details(),
            details_msg: Some(g.details_msg()),
            severity: g.severity.into(),
            hostname: Some(source.hostname.clone()).filter(|h| !h.is_empty()),
            scan_finding: true,
            ..Default::default()
        };
        match ctx.threats.record_threat(input).await {
            Ok(r) => {
                let new = r.id.is_some_and(|id| id > before);
                threats.push(json!({ "id": r.id, "threat_type": r.threat_type, "severity": r.severity, "status": r.status, "new": new }));
            }
            Err(e) => tracing::error!("could not record the {} scan finding: {e}", g.threat_type),
        }
    }
    let recorded = threats.iter().filter(|t| t["status"] == "active").count();
    let new = threats.iter().filter(|t| t["status"] == "active" && t["new"] == true).count();
    json!({ "recorded": recorded, "new": new, "alert_sent": new > 0 && !is_test_env(), "threats": threats })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(rule: &str, file: &str, severity: &str) -> Value {
        json!({ "threat_type": rule, "file": file, "severity": severity, "sha256": "a".repeat(64) })
    }

    #[test]
    fn rules_map_to_the_three_threat_types() {
        assert_eq!(threat_type(Target::Local, &finding("RANSOMWARE_SIGNATURE", "/x", "CRITICAL")), RANSOMWARE_PAYLOAD);
        assert_eq!(threat_type(Target::Local, &finding("RANSOMWARE_BEHAVIOR_OR_NOTE", "/x", "HIGH")), RANSOMWARE_PAYLOAD);
        assert_eq!(threat_type(Target::Local, &finding("WEBSHELL_BACKDOOR", "/x", "HIGH")), MALWARE_FILE);
        assert_eq!(threat_type(Target::Url, &finding("WEBSHELL_BACKDOOR", "/x", "HIGH")), MALICIOUS_URL);
    }

    #[test]
    fn groups_count_everything_and_list_twenty() {
        let mut findings: Vec<Value> = (0..25).map(|i| finding("WEBSHELL_BACKDOOR", &format!("/srv/{i}.php"), "HIGH")).collect();
        findings.push(finding("RANSOMWARE_SIGNATURE", "/srv/hive.exe", "CRITICAL"));
        let groups = group(Target::Local, &findings);
        assert_eq!(groups.len(), 2);
        assert_eq!((groups[0].threat_type, groups[0].count, groups[0].listed.len(), groups[0].severity), (MALWARE_FILE, 25, 20, "HIGH"));
        assert_eq!((groups[1].threat_type, groups[1].count, groups[1].listed.len(), groups[1].severity), (RANSOMWARE_PAYLOAD, 1, 0, "CRITICAL"));
        assert!(groups[0].details().starts_with("Omnia malware scan: 25 finding(s); rules: WEBSHELL_BACKDOOR | WEBSHELL_BACKDOOR: /srv/0.php (sha256 "));
        assert!(groups[0].details().ends_with(" | 5 more not listed"));
    }

    #[test]
    fn hostile_paths_are_cleaned_and_cut() {
        let long = format!("/tmp/<script>\u{7}\n\u{202e}{}", "x".repeat(400));
        let g = &group(Target::Local, &[finding("WEBSHELL_BACKDOOR", &long, "HIGH")])[0];
        let item = &g.listed[0];
        assert!(!item.chars().any(|c| c.is_control() || c == '\u{202e}'));
        assert!(item.contains("/tmp/<script>xxx"));
        assert_eq!(clean(&long, MAX_PATH_CHARS).chars().count(), MAX_PATH_CHARS);
        assert_eq!(rule_id("A B<c>"), "ABc");
        assert_eq!(rule_id("yara:Win32_Ransomware_Ryuk"), "yara:Win32_Ransomware_Ryuk");
    }

    #[test]
    fn url_source_keeps_only_an_ipv4_address() {
        let s = url_source(&json!({ "url": "https://evil.example/x.exe", "resolved_ip": "203.0.113.5" }));
        assert_eq!((s.ip.as_str(), s.hostname.as_str()), ("203.0.113.5", "evil.example"));
        assert_eq!(url_source(&json!({ "url": "https://h.example", "resolved_ip": "2001:db8::1" })).ip, "");
    }
}
