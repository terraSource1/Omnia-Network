// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Passive IoC matching, as `ThreatIntelEngine.check_ip` (src/core/threat_intel.py), against the
//! downloaded blocklists of `threat_feeds`. The few hardcoded entries of `generated_tables` are only
//! an offline fallback, labelled `builtin`, used while no downloaded copy exists.

use crate::generated_tables::{IOC_NETWORKS, MALICIOUS_IPS};
use crate::threat_feeds;
use ipnet::Ipv4Net;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

#[derive(Debug, Clone, PartialEq)]
pub struct IocHit {
    pub feed: String,
    pub threat: String,
    pub severity: String,
}

/// Private, loopback and link-local addresses are never matched against public feeds.
fn is_internal(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_loopback() || v4.is_link_local() || v4.is_unspecified(),
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified(),
    }
}

/// Evaluations and hits since start, as the counters of Python's singleton engine; each
/// process counts its own checks while both backends run.
static TOTAL_CHECKS: AtomicU64 = AtomicU64::new(0);
static TOTAL_HITS: AtomicU64 = AtomicU64::new(0);
static LAST_HIT: Mutex<Option<serde_json::Value>> = Mutex::new(None);

pub fn check_ip(ip: &str) -> Option<IocHit> {
    check_ip_details(ip).map(|d| {
        let field = |name: &str| d[name].as_str().unwrap_or_default().to_string();
        IocHit { feed: field("feed"), threat: field("threat"), severity: field("severity") }
    })
}

/// The full match as `ThreatIntelEngine.check_ip` returns it, counted in the statistics.
pub fn check_ip_details(ip: &str) -> Option<serde_json::Value> {
    if ip.is_empty() {
        return None;
    }
    TOTAL_CHECKS.fetch_add(1, Ordering::Relaxed);
    let hit = lookup(ip.trim())?;
    TOTAL_HITS.fetch_add(1, Ordering::Relaxed);
    *LAST_HIT.lock().unwrap_or_else(|e| e.into_inner()) = Some(hit.clone());
    Some(hit)
}

/// The feed name of the hardcoded offline fallback.
pub const BUILTIN: &str = "builtin";
const RECOMMENDED_ACTION: &str = "ALERT_ONLY_OR_QUARANTINE_ON_CONFIRMATION";

/// Entries of the offline fallback.
pub fn builtin_entries() -> usize {
    MALICIOUS_IPS.len() + IOC_NETWORKS.len()
}

fn lookup(clean: &str) -> Option<serde_json::Value> {
    let v4 = clean.parse::<Ipv4Addr>().ok();
    match v4.map(threat_feeds::lookup) {
        Some(Ok(hit)) => {
            let ip = v4?;
            if is_internal(&IpAddr::V4(ip)) {
                return None;
            }
            hit.map(|h| feed_hit_json(clean, ip, &h))
        }
        // not IPv4, or no downloaded copy yet: the builtin fallback
        Some(Err(())) | None => builtin_lookup(clean),
    }
}

fn feed_hit_json(clean: &str, ip: Ipv4Addr, hit: &threat_feeds::FeedHit) -> serde_json::Value {
    let source = hit.source;
    let mut value = serde_json::json!({
        "matched_ip": clean, "feed": source.name, "source": source.id, "threat": source.threat, "severity": source.severity,
        "type": "exact_ip_match", "recommended_action": RECOMMENDED_ACTION,
    });
    if hit.first != hit.last {
        // the listed networks are merged when adjacent: name the CIDR block of the range holding ip
        let subnet = ipnet::Ipv4Subnets::new(hit.first, hit.last, 0)
            .find(|net| net.contains(&ip))
            .map_or_else(|| format!("{}-{}", hit.first, hit.last), |net| net.to_string());
        value["matched_subnet"] = subnet.into();
        value["type"] = "subnet_cidr_match".into();
    }
    value
}

fn builtin_lookup(clean: &str) -> Option<serde_json::Value> {
    if let Some((_, _, threat, severity)) = MALICIOUS_IPS.iter().find(|(addr, ..)| *addr == clean) {
        return Some(serde_json::json!({
            "matched_ip": clean, "feed": BUILTIN, "threat": threat, "severity": severity,
            "type": "exact_ip_match", "recommended_action": RECOMMENDED_ACTION,
        }));
    }
    let parsed: IpAddr = clean.parse().ok()?;
    if is_internal(&parsed) {
        return None;
    }
    let IpAddr::V4(v4) = parsed else {
        return None;
    };
    IOC_NETWORKS.iter().find_map(|(cidr, _, threat, severity)| {
        let net: Ipv4Net = cidr.parse().ok()?;
        net.contains(&v4).then(|| serde_json::json!({
            "matched_ip": clean, "matched_subnet": net.to_string(), "feed": BUILTIN, "threat": threat, "severity": severity,
            "type": "subnet_cidr_match", "recommended_action": RECOMMENDED_ACTION,
        }))
    })
}

/// `ThreatIntelEngine.get_stats`, with the real counts: the downloaded sources in use, or the
/// builtin fallback while none is.
pub fn stats() -> serde_json::Value {
    let (sources, ranges) = threat_feeds::loaded_summary();
    let (feeds, subnets, singles) =
        if sources.is_empty() { (vec![BUILTIN], IOC_NETWORKS.len(), MALICIOUS_IPS.len()) } else { (sources, ranges, 0) };
    serde_json::json!({
        "active_feeds_count": feeds.len(),
        "feeds": feeds,
        "monitored_subnets": subnets,
        "monitored_single_iocs": singles,
        "total_evaluations": TOTAL_CHECKS.load(Ordering::Relaxed),
        "threat_hits": TOTAL_HITS.load(Ordering::Relaxed),
        "last_hit": LAST_HIT.lock().unwrap_or_else(|e| e.into_inner()).clone(),
        "mode": "passive_out_of_band",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_and_subnet_matches() {
        assert_eq!(check_ip("185.156.73.54").unwrap().severity, "CRITICAL");
        let tor = check_ip("185.220.101.77").unwrap();
        assert_eq!(tor.feed, BUILTIN);
        assert_eq!(tor.severity, "MEDIUM");
    }

    #[test]
    fn checks_and_hits_are_counted() {
        let before = stats();
        let count = |v: &serde_json::Value, k: &str| v[k].as_u64().unwrap();
        assert!(check_ip("185.156.73.54").is_some());
        assert!(check_ip("8.8.4.4").is_none());
        let after = stats();
        assert!(count(&after, "total_evaluations") >= count(&before, "total_evaluations") + 2);
        assert!(count(&after, "threat_hits") > count(&before, "threat_hits"));
        assert_eq!(after["monitored_single_iocs"].as_u64().unwrap() as usize, MALICIOUS_IPS.len());
    }

    #[test]
    fn internal_or_unknown_addresses_do_not_match() {
        assert_eq!(check_ip("192.168.50.20"), None);
        assert_eq!(check_ip("8.8.8.8"), None);
        assert_eq!(check_ip("not-an-ip"), None);
        assert_eq!(check_ip(""), None);
    }
}
