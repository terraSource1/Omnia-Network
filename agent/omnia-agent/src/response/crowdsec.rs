// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! CrowdSec backend (method `auto` picks it when `cscli` answers): Omnia's block is a CrowdSec
//! decision with the reason `omnia-agent`, so it sits next to the Admin's own decisions. Only
//! decisions with that reason and an IP scope are ever deleted, by their id.
//! Flags used: `cscli decisions add --ip X --duration Ns --reason omnia-agent`,
//! `cscli decisions list -o json`, `cscli decisions delete --id N`. Not checked against the
//! CrowdSec documentation from here (no Context7 access, no cscli on the development PC): see the report.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use super::{Fail, Firewall, OWN_NAME};
use crate::exec;
use serde_json::Value;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

const LIST_MAX_BYTES: usize = 8 * 1024 * 1024;

/// The `cscli` program in a system folder, if installed.
pub fn program() -> Option<PathBuf> {
    exec::find_program("cscli")
}

/// Omnia's decisions `(ip, id)` from `cscli decisions list -o json`. An empty list may print `null`.
/// None when the output is not JSON (then CrowdSec is not usable). A decision counts as Omnia's
/// when its scenario or reason is `omnia-agent` and its scope is an IP; one without an id is skipped.
pub fn parse_list(text: &str) -> Option<Vec<(IpAddr, i64)>> {
    let alerts = match serde_json::from_str::<Value>(text.trim()).ok()? {
        Value::Null => Vec::new(),
        Value::Array(items) => items,
        _ => return None,
    };
    let mut own = Vec::new();
    for alert in &alerts {
        let alert_is_ours = alert.get("scenario").and_then(Value::as_str) == Some(OWN_NAME);
        // a list of alerts holds `decisions`; a flat list holds the decision itself
        let decisions: Vec<&Value> = match alert.get("decisions").and_then(Value::as_array) {
            Some(list) => list.iter().collect(),
            None => vec![alert],
        };
        for decision in decisions {
            let ours = alert_is_ours || [decision.get("scenario"), decision.get("reason")].iter().any(|v| v.and_then(Value::as_str) == Some(OWN_NAME));
            let ip_scope = decision.get("scope").and_then(Value::as_str).is_some_and(|s| s.eq_ignore_ascii_case("ip"));
            let ip = decision.get("value").and_then(Value::as_str).and_then(|v| v.parse::<IpAddr>().ok());
            let id = decision.get("id").and_then(Value::as_i64);
            if let (true, true, Some(ip), Some(id)) = (ours, ip_scope, ip, id) {
                own.push((ip, id));
            }
        }
    }
    Some(own)
}

pub struct Cscli {
    program: PathBuf,
}

/// `Ok(None)` when `cscli` is not installed (absent). `Err` when it is installed but its decision
/// list does not read: CrowdSec may still hold Omnia's decisions, so that is not "absent".
pub fn usable() -> Result<Option<Cscli>, Fail> {
    let Some(program) = program() else {
        return Ok(None);
    };
    list(&program).ok_or(Fail::Apply)?;
    Ok(Some(Cscli { program }))
}

/// Only decisions made with cscli (`decisions add` sets the origin `cscli`), all of them: the
/// default list stops at 100 alerts. The parser then keeps only Omnia's own reason.
fn list(program: &Path) -> Option<Vec<(IpAddr, i64)>> {
    let out = exec::run(program, &["decisions", "list", "--origin", "cscli", "--limit", "0", "-o", "json"], exec::TIMEOUT, LIST_MAX_BYTES).ok().filter(|o| o.success)?;
    parse_list(&String::from_utf8_lossy(&out.stdout))
}

impl Cscli {
    /// Removes every decision Omnia made (the uninstall and the switch to another method).
    pub fn remove_all(&self) -> Result<(), Fail> {
        let ids: Vec<i64> = list(&self.program).ok_or(Fail::Apply)?.into_iter().map(|(_, id)| id).collect();
        self.delete(&ids)
    }

    fn delete(&self, ids: &[i64]) -> Result<(), Fail> {
        for id in ids {
            let text = id.to_string();
            let out = exec::run(&self.program, &["decisions", "delete", "--id", text.as_str()], exec::TIMEOUT, 4096).ok().filter(|o| o.success);
            out.ok_or(Fail::Apply)?;
        }
        Ok(())
    }
}

impl Firewall for Cscli {
    fn method(&self) -> &'static str {
        "crowdsec"
    }

    fn list_own(&mut self) -> Result<Vec<IpAddr>, Fail> {
        Ok(list(&self.program).ok_or(Fail::Apply)?.into_iter().map(|(ip, _)| ip).collect())
    }

    fn add(&mut self, ip: IpAddr, seconds: u64) -> Result<(), Fail> {
        let ip_text = ip.to_string();
        let duration = format!("{seconds}s");
        let args = ["decisions", "add", "--ip", ip_text.as_str(), "--duration", duration.as_str(), "--reason", OWN_NAME];
        exec::run(&self.program, &args, exec::TIMEOUT, 4096).ok().filter(|o| o.success).map(|_| ()).ok_or(Fail::Apply)
    }

    fn remove(&mut self, ip: IpAddr) -> Result<(), Fail> {
        let ids: Vec<i64> = list(&self.program).ok_or(Fail::Apply)?.into_iter().filter(|(own, _)| *own == ip).map(|(_, id)| id).collect();
        self.delete(&ids)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The shape of `cscli decisions list -o json`: alerts, each with its decisions.
    const LIST: &str = r#"[
        {"id": 7, "scenario": "omnia-agent", "decisions": [
            {"id": 11, "origin": "cscli", "scenario": "omnia-agent", "scope": "Ip", "value": "203.0.113.9", "type": "ban", "duration": "23h59m"}]},
        {"id": 8, "scenario": "crowdsecurity/ssh-bf", "decisions": [
            {"id": 12, "origin": "crowdsec", "scenario": "crowdsecurity/ssh-bf", "scope": "Ip", "value": "198.51.100.4", "type": "ban"},
            {"id": 13, "origin": "crowdsec", "scenario": "crowdsecurity/ssh-bf", "scope": "Range", "value": "198.51.100.0/24", "type": "ban"}]},
        {"id": 9, "scenario": "omnia-agent", "decisions": [
            {"scope": "Ip", "value": "203.0.113.10", "type": "ban"},
            {"id": 14, "scope": "Ip", "value": "2001:db8::9", "type": "ban", "scenario": "omnia-agent"}]}
    ]"#;

    #[test]
    fn only_omnia_decisions_are_listed_and_others_are_never_touched() {
        assert_eq!(parse_list(LIST), Some(vec![("203.0.113.9".parse::<IpAddr>().unwrap(), 11), ("2001:db8::9".parse().unwrap(), 14)]));
        assert_eq!(parse_list("null"), Some(Vec::new()), "an empty list prints null");
        assert_eq!(parse_list("[]"), Some(Vec::new()));
        assert_eq!(parse_list("Error: no local API"), None, "not JSON: CrowdSec is not usable");
        assert_eq!(parse_list(r#"{"not": "a list"}"#), None);
    }

    #[test]
    fn a_flat_list_of_decisions_is_read_too() {
        let flat = r#"[{"id": 3, "origin": "cscli", "scenario": "omnia-agent", "scope": "ip", "value": "198.51.100.77", "type": "ban"}]"#;
        assert_eq!(parse_list(flat), Some(vec![("198.51.100.77".parse::<IpAddr>().unwrap(), 3)]));
    }
}
