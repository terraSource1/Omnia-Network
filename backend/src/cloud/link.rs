// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Part C: links a cloud VM to the devices (`Asset_Hardware`) and endpoint/server agents
//! (`endpoint_agents`) Omnia already knows: same instance id or hostname first, then a public
//! address, then a private one (only when a single device has it, since private ranges repeat
//! between the office and the cloud). The KEV findings of a linked agent feed `vm_exploited_vuln`.

use serde_json::{json, Value};
use sqlx::SqlitePool;
use std::collections::HashMap;

/// CVE ids read per agent at most.
const MAX_KEV_PER_AGENT: usize = 20;

/// What one VM is linked to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Link {
    pub asset_id: Option<i64>,
    pub agent_id: Option<i64>,
}

impl Link {
    /// `{"asset_id", "agent_id"}`, or null when nothing is linked.
    pub fn to_json(link: Option<Link>) -> Value {
        match link {
            Some(l) => json!({ "asset_id": l.asset_id, "agent_id": l.agent_id }),
            None => Value::Null,
        }
    }
}

/// (id, lower-case name, address) of one known device or agent.
type Known = (i64, String, String);

/// The devices and agents a VM can be linked to, read once per sync or listing.
#[derive(Debug, Default, Clone)]
pub struct LinkIndex {
    assets: Vec<Known>,
    agents: Vec<Known>,
}

fn lower(s: &str) -> String {
    s.trim().to_lowercase()
}

/// The short host name (before the first dot).
fn short(name: &str) -> &str {
    name.split('.').next().unwrap_or(name)
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array().map(|a| a.iter().filter_map(Value::as_str).map(str::trim).filter(|s| !s.is_empty()).map(str::to_string).collect()).unwrap_or_default()
}

/// The VM's keys for matching: names (instance id, hostname, name) and addresses.
struct Keys {
    ids: Vec<String>,
    names: Vec<String>,
    public: Vec<String>,
    private: Vec<String>,
}

fn keys(provider_id: &str, name: &str, data: &Value) -> Keys {
    let ids = [provider_id].into_iter().map(lower).filter(|s| !s.is_empty()).collect();
    let mut names: Vec<String> = Vec::new();
    for n in [data["hostname"].as_str().unwrap_or_default(), name] {
        let n = lower(n);
        if !n.is_empty() {
            names.push(short(&n).to_string());
            names.push(n);
        }
    }
    names.sort();
    names.dedup();
    Keys { ids, names, public: strings(&data["public_ips"]), private: strings(&data["private_ips"]) }
}

/// The best match in `known`: instance id, then name, then public address, then a private address
/// held by exactly one entry.
fn best(known: &[Known], k: &Keys) -> Option<i64> {
    let by_name = |wanted: &[String]| known.iter().find(|(_, n, _)| !n.is_empty() && (wanted.contains(n) || wanted.iter().any(|w| w.as_str() == short(n)))).map(|(id, _, _)| *id);
    if let Some(id) = by_name(&k.ids) {
        return Some(id);
    }
    if let Some(id) = by_name(&k.names) {
        return Some(id);
    }
    if let Some((id, _, _)) = known.iter().find(|(_, _, ip)| !ip.is_empty() && k.public.contains(ip)) {
        return Some(*id);
    }
    let private: Vec<i64> = known.iter().filter(|(_, _, ip)| !ip.is_empty() && k.private.contains(ip)).map(|(id, _, _)| *id).collect();
    match private[..] {
        [id] => Some(id),
        _ => None,
    }
}

impl LinkIndex {
    /// Builds an index from rows (tests and callers that already hold them).
    pub fn new(assets: Vec<Known>, agents: Vec<Known>) -> Self {
        let norm = |rows: Vec<Known>| rows.into_iter().map(|(id, name, ip)| (id, lower(&name), ip.trim().to_string())).collect();
        Self { assets: norm(assets), agents: norm(agents) }
    }

    /// Reads the inventory and the active agents; a missing table simply links nothing.
    pub async fn load(pool: &SqlitePool) -> Self {
        let assets: Vec<Known> = sqlx::query_as("SELECT ID, COALESCE(Nome, ''), COALESCE(IP_Address, '') FROM Asset_Hardware ORDER BY ID")
            .fetch_all(pool)
            .await
            .unwrap_or_default();
        let agents: Vec<Known> = sqlx::query_as("SELECT id, hostname, last_ip FROM endpoint_agents WHERE revoked = 0 ORDER BY id")
            .fetch_all(pool)
            .await
            .unwrap_or_default();
        Self::new(assets, agents)
    }

    /// What the VM (`provider_id`, `name`, normalised `data`) is linked to, if anything.
    pub fn link(&self, provider_id: &str, name: &str, data: &Value) -> Option<Link> {
        let k = keys(provider_id, name, data);
        let link = Link { asset_id: best(&self.assets, &k), agent_id: best(&self.agents, &k) };
        (link.asset_id.is_some() || link.agent_id.is_some()).then_some(link)
    }
}

/// The CISA KEV vulnerabilities each agent reports (`vuln_findings`, kind `agent`), at most
/// `MAX_KEV_PER_AGENT` each; empty while the vulnerability tables do not exist.
pub async fn kev_by_agent(pool: &SqlitePool) -> HashMap<i64, Vec<String>> {
    let rows: Vec<(i64, String)> = sqlx::query_as("SELECT DISTINCT asset_id, cve_id FROM vuln_findings WHERE asset_kind = ? AND kev = 1 ORDER BY asset_id, cve_id LIMIT 50000")
        .bind(crate::vuln::matcher::AGENT)
        .fetch_all(pool)
        .await
        .unwrap_or_default();
    let mut out: HashMap<i64, Vec<String>> = HashMap::new();
    for (agent, cve) in rows {
        let list = out.entry(agent).or_default();
        if list.len() < MAX_KEV_PER_AGENT {
            list.push(cve);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn index() -> LinkIndex {
        LinkIndex::new(
            vec![(1, "printer".into(), "10.0.0.2".into()), (2, "web-01".into(), "".into()), (3, "nas".into(), "203.0.113.50".into()), (4, "pc-a".into(), "10.9.9.9".into()), (5, "pc-b".into(), "10.9.9.9".into())],
            vec![(7, "WEB-01.example.com".into(), "198.51.100.7".into()), (8, "i-0abc".into(), "".into())],
        )
    }

    #[test]
    fn links_by_name_then_public_then_unique_private_address() {
        let ix = index();
        let vm = json!({ "hostname": "web-01", "public_ips": ["203.0.113.10"], "private_ips": ["10.0.0.2"] });
        assert_eq!(ix.link("42", "web-01", &vm), Some(Link { asset_id: Some(2), agent_id: Some(7) }), "hostname wins over the private address; FQDN agent matches the short name");
        let by_ip = json!({ "hostname": "other", "public_ips": ["203.0.113.50"], "private_ips": [] });
        assert_eq!(ix.link("43", "other", &by_ip), Some(Link { asset_id: Some(3), agent_id: None }));
        let private = json!({ "hostname": "x", "public_ips": [], "private_ips": ["10.0.0.2"] });
        assert_eq!(ix.link("44", "x", &private), Some(Link { asset_id: Some(1), agent_id: None }));
        let shared = json!({ "hostname": "y", "public_ips": [], "private_ips": ["10.9.9.9"] });
        assert_eq!(ix.link("45", "y", &shared), None, "a private address held by two devices links nothing");
        let by_id = json!({ "hostname": "", "public_ips": null, "private_ips": null });
        assert_eq!(ix.link("i-0abc", "", &by_id), Some(Link { asset_id: None, agent_id: Some(8) }), "instance id");
        assert_eq!(Link::to_json(None), Value::Null);
        assert_eq!(Link::to_json(Some(Link { asset_id: Some(2), agent_id: None })), json!({ "asset_id": 2, "agent_id": null }));
    }

    #[test]
    fn empty_names_and_addresses_never_match() {
        let ix = LinkIndex::new(vec![(1, "".into(), "".into())], vec![]);
        assert_eq!(ix.link("", "", &json!({ "hostname": "", "public_ips": [""], "private_ips": [""] })), None);
    }
}
