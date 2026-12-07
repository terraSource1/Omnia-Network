// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Part C: the fixed rules over the normalised model (`cloud::model::RULE_IDS`), as pure functions of
//! the stored resources of one account. A rule fires only on a value that proves the problem; a `null`
//! (not readable) value never counts as fine either: the rule reports it as `unknown`, which the sync
//! shows as "not checked" and which never resolves an open finding.

use crate::cloud::model::MGMT_PORTS;
use serde_json::{json, Value};
use std::collections::HashMap;

pub const CRITICAL: &str = "CRITICAL";
pub const HIGH: &str = "HIGH";
pub const MEDIUM: &str = "MEDIUM";
pub const LOW: &str = "LOW";

/// Keys older than this many days are old; keys unused this long are unused.
pub const KEY_MAX_AGE_DAYS: i64 = 90;
pub const KEY_MAX_UNUSED_DAYS: i64 = 90;
/// A key never used is flagged once it is older than this.
pub const KEY_NEVER_USED_DAYS: i64 = 30;

/// Sources that mean "the whole Internet".
const ANY_SOURCES: [&str; 6] = ["0.0.0.0/0", "::/0", "*", "any", "internet", "0.0.0.0-255.255.255.255"];

/// One stored resource (`cloud_resources`).
#[derive(Debug, Clone, PartialEq)]
pub struct Stored {
    pub id: i64,
    pub kind: String,
    pub provider_id: String,
    pub name: String,
    pub data: Value,
}

/// One finding: `resource_id` 0 is the account as a whole.
#[derive(Debug, Clone, PartialEq)]
pub struct Finding {
    pub resource_id: i64,
    pub rule_id: &'static str,
    pub severity: &'static str,
    pub detail: Value,
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct Evaluation {
    pub findings: Vec<Finding>,
    /// (resource_id, rule_id) that could not be decided because a value is null.
    pub unknown: Vec<(i64, &'static str)>,
}

impl Evaluation {
    fn hit(&mut self, resource_id: i64, rule_id: &'static str, severity: &'static str, detail: Value) {
        self.findings.push(Finding { resource_id, rule_id, severity, detail });
    }

    fn unknown(&mut self, resource_id: i64, rule_id: &'static str) {
        self.unknown.push((resource_id, rule_id));
    }
}

/// CRITICAL 4 … LOW 1 (sorting).
pub fn severity_rank(severity: &str) -> i64 {
    match severity {
        CRITICAL => 4,
        HIGH => 3,
        MEDIUM => 2,
        LOW => 1,
        _ => 0,
    }
}

/// The fixed severity of a rule (`audit_log_off` and `mgmt_port_open` can also be MEDIUM).
pub fn base_severity(rule_id: &str) -> &'static str {
    match rule_id {
        "root_no_mfa" | "root_access_keys" => CRITICAL,
        "mgmt_port_open" | "bucket_public" | "snapshot_public" | "database_public" | "audit_log_off" | "vm_exploited_vuln" => HIGH,
        "key_unused" => LOW,
        _ => MEDIUM,
    }
}

fn flag(data: &Value, key: &str) -> Option<bool> {
    data.get(key).and_then(Value::as_bool)
}

fn int(data: &Value, key: &str) -> Option<i64> {
    data.get(key).and_then(Value::as_i64)
}

fn is_any_source(source: &str) -> bool {
    let s = source.trim().to_ascii_lowercase();
    ANY_SOURCES.contains(&s.as_str())
}

/// The management ports an inbound rule opens to the whole Internet (`None`: the rule does not).
/// Unreadable ports count as every port.
fn open_mgmt_ports(rule: &Value) -> Option<Vec<u16>> {
    if rule["direction"].as_str() != Some("in") {
        return None;
    }
    let protocol = rule["protocol"].as_str().unwrap_or("all");
    if !matches!(protocol, "tcp" | "udp" | "all") {
        return None;
    }
    if !rule["sources"].as_array().into_iter().flatten().filter_map(Value::as_str).any(is_any_source) {
        return None;
    }
    let range = match (rule["port_from"].as_u64(), rule["port_to"].as_u64()) {
        (Some(from), Some(to)) if protocol != "all" => from..=to,
        _ => 0..=u64::from(u16::MAX),
    };
    let ports: Vec<u16> = MGMT_PORTS.iter().copied().filter(|p| range.contains(&u64::from(*p))).collect();
    (!ports.is_empty()).then_some(ports)
}

fn mgmt_port_open(r: &Stored, out: &mut Evaluation) {
    let Some(rules) = r.data.get("rules").and_then(Value::as_array) else {
        out.unknown(r.id, "mgmt_port_open");
        return;
    };
    let mut ports: Vec<u16> = rules.iter().filter_map(open_mgmt_ports).flatten().collect();
    if ports.is_empty() {
        return;
    }
    ports.sort_unstable();
    ports.dedup();
    // not readable counts as attached
    let attached = r.data.get("attached_to").and_then(Value::as_array).map(Vec::len);
    let severity = if attached == Some(0) { MEDIUM } else { HIGH };
    out.hit(r.id, "mgmt_port_open", severity, json!({ "ports": ports, "attached": attached }));
}

fn no_firewall(r: &Stored, out: &mut Evaluation) {
    let firewalls = r.data.get("firewall_ids").and_then(Value::as_array).map(Vec::len);
    let public = r.data.get("public_ips").and_then(Value::as_array).map(|ips| ips.iter().filter_map(Value::as_str).filter(|ip| !ip.is_empty()).count());
    match (public, firewalls) {
        (Some(0), _) | (_, Some(1..)) => {}
        (Some(n), Some(0)) => out.hit(r.id, "no_firewall", MEDIUM, json!({ "public_ips": n })),
        _ => out.unknown(r.id, "no_firewall"),
    }
}

/// `value = true` fires, `false` passes, `null` is unknown.
fn when_true(r: &Stored, key: &str, rule_id: &'static str, out: &mut Evaluation) {
    match flag(&r.data, key) {
        Some(true) => out.hit(r.id, rule_id, base_severity(rule_id), json!({})),
        Some(false) => {}
        None => out.unknown(r.id, rule_id),
    }
}

/// `value = false` fires, `true` passes, `null` is unknown.
fn when_false(r: &Stored, key: &str, rule_id: &'static str, out: &mut Evaluation) {
    match flag(&r.data, key) {
        Some(false) => out.hit(r.id, rule_id, base_severity(rule_id), json!({})),
        Some(true) => {}
        None => out.unknown(r.id, rule_id),
    }
}

fn database_public(r: &Stored, out: &mut Evaluation) {
    let open: Vec<&str> = r.data.get("authorized_networks").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).filter(|n| is_any_source(n)).collect();
    if !open.is_empty() {
        out.hit(r.id, "database_public", HIGH, json!({ "authorized_networks": open }));
        return;
    }
    when_true(r, "public", "database_public", out);
}

fn account(r: &Stored, out: &mut Evaluation) {
    when_false(r, "root_mfa", "root_no_mfa", out);
    match int(&r.data, "root_keys") {
        Some(n) if n > 0 => out.hit(r.id, "root_access_keys", CRITICAL, json!({ "root_keys": n })),
        Some(_) => {}
        None => out.unknown(r.id, "root_access_keys"),
    }
}

fn key(r: &Stored, out: &mut Evaluation) {
    // an unreadable state counts as active
    if flag(&r.data, "active") == Some(false) {
        return;
    }
    let age = int(&r.data, "age_days");
    match age {
        Some(days) if days > KEY_MAX_AGE_DAYS => out.hit(r.id, "key_old", MEDIUM, json!({ "age_days": days })),
        Some(_) => {}
        None => out.unknown(r.id, "key_old"),
    }
    // last_used_days null: the provider reports no use at all
    match (int(&r.data, "last_used_days"), age) {
        (Some(days), _) if days > KEY_MAX_UNUSED_DAYS => out.hit(r.id, "key_unused", LOW, json!({ "last_used_days": days })),
        (Some(_), _) => {}
        (None, Some(age)) if age > KEY_NEVER_USED_DAYS => out.hit(r.id, "key_unused", LOW, json!({ "last_used_days": null, "age_days": age })),
        (None, Some(_)) => {}
        (None, None) => out.unknown(r.id, "key_unused"),
    }
}

/// Account level (resource 0): HIGH when no audit log is enabled, MEDIUM when the enabled ones do
/// not cover every region. Nothing when the provider reported no audit log resource at all.
fn audit_log_off(logs: &[&Stored], out: &mut Evaluation) {
    if logs.is_empty() {
        return;
    }
    let enabled: Vec<&&Stored> = logs.iter().filter(|r| flag(&r.data, "enabled") == Some(true)).collect();
    if enabled.is_empty() {
        if logs.iter().any(|r| flag(&r.data, "enabled") == Some(false)) {
            out.hit(0, "audit_log_off", HIGH, json!({ "logs": logs.len(), "enabled": 0 }));
        } else {
            out.unknown(0, "audit_log_off");
        }
        return;
    }
    let regions: Vec<Option<bool>> = enabled.iter().map(|r| flag(&r.data, "all_regions")).collect();
    if regions.contains(&Some(true)) {
        return;
    }
    if regions.contains(&Some(false)) {
        out.hit(0, "audit_log_off", MEDIUM, json!({ "logs": logs.len(), "enabled": enabled.len(), "all_regions": false }));
    } else {
        out.unknown(0, "audit_log_off");
    }
}

/// Every rule over the resources of one account. `kev` lists, per VM resource id, the CISA KEV
/// vulnerabilities its linked server agent reports.
pub fn evaluate(resources: &[Stored], kev: &HashMap<i64, Vec<String>>) -> Evaluation {
    let mut out = Evaluation::default();
    let mut logs = Vec::new();
    for r in resources {
        match r.kind.as_str() {
            "firewall" => mgmt_port_open(r, &mut out),
            "vm" => {
                no_firewall(r, &mut out);
                if let Some(cves) = kev.get(&r.id).filter(|c| !c.is_empty()) {
                    out.hit(r.id, "vm_exploited_vuln", HIGH, json!({ "kev": cves.len(), "cves": cves.iter().take(10).collect::<Vec<_>>() }));
                }
            }
            "bucket" => when_true(r, "public", "bucket_public", &mut out),
            "snapshot" => {
                when_true(r, "public", "snapshot_public", &mut out);
                when_false(r, "encrypted", "disk_unencrypted", &mut out);
            }
            "disk" => when_false(r, "encrypted", "disk_unencrypted", &mut out),
            "database" => {
                database_public(r, &mut out);
                when_false(r, "encrypted", "database_unencrypted", &mut out);
            }
            "account" => account(r, &mut out),
            "key" => key(r, &mut out),
            "audit_log" => logs.push(r),
            _ => {}
        }
    }
    audit_log_off(&logs, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cloud::model::RULE_IDS;

    fn res(id: i64, kind: &str, data: Value) -> Stored {
        Stored { id, kind: kind.into(), provider_id: format!("p{id}"), name: format!("r{id}"), data }
    }

    fn run(resources: &[Stored]) -> Evaluation {
        evaluate(resources, &HashMap::new())
    }

    fn fired(e: &Evaluation, rule: &str) -> Vec<(i64, &'static str)> {
        e.findings.iter().filter(|f| f.rule_id == rule).map(|f| (f.resource_id, f.severity)).collect()
    }

    fn unknown(e: &Evaluation, rule: &str) -> bool {
        e.unknown.iter().any(|(_, r)| *r == rule)
    }

    fn fw(id: i64, rule: Value, attached: Value) -> Stored {
        res(id, "firewall", json!({ "rules": [rule], "attached_to": attached }))
    }

    #[test]
    fn every_rule_has_a_severity() {
        for rule in RULE_IDS {
            assert!(severity_rank(base_severity(rule)) > 0, "{rule}");
        }
    }

    #[test]
    fn mgmt_port_open() {
        let ssh = json!({ "direction": "in", "protocol": "tcp", "port_from": 22, "port_to": 22, "sources": ["0.0.0.0/0"] });
        assert_eq!(fired(&run(&[fw(1, ssh.clone(), json!(["vm-1"]))]), "mgmt_port_open"), vec![(1, HIGH)]);
        assert_eq!(fired(&run(&[fw(1, ssh.clone(), json!([]))]), "mgmt_port_open"), vec![(1, MEDIUM)], "unattached");
        assert_eq!(fired(&run(&[fw(1, ssh.clone(), Value::Null)]), "mgmt_port_open"), vec![(1, HIGH)], "attachment not readable counts as attached");
        let all = json!({ "direction": "in", "protocol": "all", "port_from": null, "port_to": null, "sources": ["::/0"] });
        let e = run(&[fw(2, all, json!(["x"]))]);
        assert_eq!(e.findings[0].detail["ports"].as_array().unwrap().len(), MGMT_PORTS.len());
        let unknown_ports = json!({ "direction": "in", "protocol": "tcp", "port_from": null, "port_to": null, "sources": ["*"] });
        assert_eq!(fired(&run(&[fw(3, unknown_ports, json!(["x"]))]), "mgmt_port_open"), vec![(3, HIGH)], "null ports are never fine");
        // negatives: a web port, a restricted source, outbound, ICMP
        for rule in [
            json!({ "direction": "in", "protocol": "tcp", "port_from": 80, "port_to": 443, "sources": ["0.0.0.0/0"] }),
            json!({ "direction": "in", "protocol": "tcp", "port_from": 22, "port_to": 22, "sources": ["198.51.100.0/24"] }),
            json!({ "direction": "out", "protocol": "tcp", "port_from": 22, "port_to": 22, "sources": ["0.0.0.0/0"] }),
            json!({ "direction": "in", "protocol": "icmp", "port_from": null, "port_to": null, "sources": ["0.0.0.0/0"] }),
        ] {
            assert!(run(&[fw(4, rule.clone(), json!(["x"]))]).findings.is_empty(), "{rule}");
        }
        let range = json!({ "direction": "in", "protocol": "tcp", "port_from": 3000, "port_to": 3400, "sources": ["0.0.0.0/0"] });
        assert_eq!(run(&[fw(5, range, json!(["x"]))]).findings[0].detail["ports"], json!([3306, 3389]));
        let e = run(&[res(6, "firewall", json!({ "rules": null, "attached_to": [] }))]);
        assert!(e.findings.is_empty() && unknown(&e, "mgmt_port_open"));
    }

    #[test]
    fn no_firewall() {
        let vm = |public: Value, fws: Value| res(1, "vm", json!({ "public_ips": public, "firewall_ids": fws }));
        assert_eq!(fired(&run(&[vm(json!(["203.0.113.1"]), json!([]))]), "no_firewall"), vec![(1, MEDIUM)]);
        assert!(run(&[vm(json!(["203.0.113.1"]), json!(["38"]))]).findings.is_empty());
        assert!(run(&[vm(json!([]), json!([]))]).findings.is_empty(), "no public address");
        let e = run(&[vm(json!(["203.0.113.1"]), Value::Null)]);
        assert!(e.findings.is_empty() && unknown(&e, "no_firewall"));
        let e = run(&[vm(Value::Null, json!([]))]);
        assert!(e.findings.is_empty() && unknown(&e, "no_firewall"));
    }

    #[test]
    fn public_storage_snapshots_and_databases() {
        for (kind, rule) in [("bucket", "bucket_public"), ("snapshot", "snapshot_public")] {
            assert_eq!(fired(&run(&[res(1, kind, json!({ "public": true, "encrypted": true }))]), rule), vec![(1, HIGH)]);
            assert!(fired(&run(&[res(1, kind, json!({ "public": false, "encrypted": true }))]), rule).is_empty());
            let e = run(&[res(1, kind, json!({ "public": null, "encrypted": true }))]);
            assert!(fired(&e, rule).is_empty() && unknown(&e, rule));
        }
        let db = |data: Value| res(7, "database", data);
        assert_eq!(fired(&run(&[db(json!({ "public": true, "encrypted": true, "authorized_networks": [] }))]), "database_public"), vec![(7, HIGH)]);
        assert_eq!(fired(&run(&[db(json!({ "public": false, "encrypted": true, "authorized_networks": ["0.0.0.0/0"] }))]), "database_public"), vec![(7, HIGH)]);
        assert!(run(&[db(json!({ "public": false, "encrypted": true, "authorized_networks": ["10.0.0.0/8"] }))]).findings.is_empty());
        let e = run(&[db(json!({ "public": null, "encrypted": true, "authorized_networks": [] }))]);
        assert!(e.findings.is_empty() && unknown(&e, "database_public"));
        assert_eq!(fired(&run(&[db(json!({ "public": false, "encrypted": false }))]), "database_unencrypted"), vec![(7, MEDIUM)]);
        let e = run(&[db(json!({ "public": false, "encrypted": null }))]);
        assert!(e.findings.is_empty() && unknown(&e, "database_unencrypted"));
    }

    #[test]
    fn unencrypted_disks_and_snapshots() {
        assert_eq!(fired(&run(&[res(1, "disk", json!({ "encrypted": false }))]), "disk_unencrypted"), vec![(1, MEDIUM)]);
        assert_eq!(fired(&run(&[res(2, "snapshot", json!({ "encrypted": false, "public": false }))]), "disk_unencrypted"), vec![(2, MEDIUM)]);
        assert!(run(&[res(1, "disk", json!({ "encrypted": true }))]).findings.is_empty());
        let e = run(&[res(1, "disk", json!({ "encrypted": null }))]);
        assert!(e.findings.is_empty() && unknown(&e, "disk_unencrypted"), "Hetzner volumes: not checked, never fine");
    }

    #[test]
    fn root_account() {
        let e = run(&[res(1, "account", json!({ "root_mfa": false, "root_keys": 2 }))]);
        assert_eq!(fired(&e, "root_no_mfa"), vec![(1, CRITICAL)]);
        assert_eq!(fired(&e, "root_access_keys"), vec![(1, CRITICAL)]);
        assert!(run(&[res(1, "account", json!({ "root_mfa": true, "root_keys": 0 }))]).findings.is_empty());
        let e = run(&[res(1, "account", json!({ "root_mfa": null, "root_keys": null }))]);
        assert!(e.findings.is_empty() && unknown(&e, "root_no_mfa") && unknown(&e, "root_access_keys"));
    }

    #[test]
    fn access_keys() {
        let k = |data: Value| res(3, "key", data);
        let e = run(&[k(json!({ "active": true, "age_days": 120, "last_used_days": 100 }))]);
        assert_eq!(fired(&e, "key_old"), vec![(3, MEDIUM)]);
        assert_eq!(fired(&e, "key_unused"), vec![(3, LOW)]);
        assert!(run(&[k(json!({ "active": true, "age_days": 20, "last_used_days": 1 }))]).findings.is_empty());
        assert!(run(&[k(json!({ "active": false, "age_days": 500, "last_used_days": 400 }))]).findings.is_empty(), "inactive keys are not flagged");
        assert_eq!(fired(&run(&[k(json!({ "active": true, "age_days": 40, "last_used_days": null }))]), "key_unused"), vec![(3, LOW)], "never used");
        assert!(run(&[k(json!({ "active": true, "age_days": 10, "last_used_days": null }))]).findings.is_empty(), "new key");
        assert_eq!(fired(&run(&[k(json!({ "active": null, "age_days": 120, "last_used_days": 1 }))]), "key_old"), vec![(3, MEDIUM)], "state not readable counts as active");
        let e = run(&[k(json!({ "active": true, "age_days": null, "last_used_days": null }))]);
        assert!(e.findings.is_empty() && unknown(&e, "key_old") && unknown(&e, "key_unused"));
    }

    #[test]
    fn audit_log() {
        let log = |id: i64, enabled: Value, all: Value| res(id, "audit_log", json!({ "enabled": enabled, "all_regions": all }));
        assert_eq!(fired(&run(&[log(1, json!(false), Value::Null)]), "audit_log_off"), vec![(0, HIGH)]);
        assert_eq!(fired(&run(&[log(1, json!(true), json!(false))]), "audit_log_off"), vec![(0, MEDIUM)]);
        assert!(run(&[log(1, json!(true), json!(true)), log(2, json!(false), Value::Null)]).findings.is_empty());
        let e = run(&[log(1, Value::Null, Value::Null)]);
        assert!(e.findings.is_empty() && unknown(&e, "audit_log_off"));
        let e = run(&[log(1, json!(true), Value::Null)]);
        assert!(e.findings.is_empty() && unknown(&e, "audit_log_off"));
        assert!(run(&[]).findings.is_empty() && run(&[]).unknown.is_empty(), "no audit log resource: nothing to judge");
    }

    #[test]
    fn exploited_vulnerability_on_a_linked_agent() {
        let vm = res(9, "vm", json!({ "public_ips": [], "firewall_ids": [] }));
        let kev = HashMap::from([(9, vec!["CVE-2024-1111".to_string()])]);
        let e = evaluate(std::slice::from_ref(&vm), &kev);
        assert_eq!(fired(&e, "vm_exploited_vuln"), vec![(9, HIGH)]);
        assert_eq!(e.findings[0].detail["cves"], json!(["CVE-2024-1111"]));
        assert!(evaluate(&[vm], &HashMap::from([(9, vec![])])).findings.is_empty());
    }
}
