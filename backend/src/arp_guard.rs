// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! ARP spoofing check: someone impersonating the default gateway.
//!
//! The gateway's MAC is remembered the first time it is seen (`system_settings` key
//! `arp_gateway_mac`). `ARP_SPOOFING` (HIGH) is raised when the gateway IP later answers with a
//! different MAC, or when another IPv4 address in the ARP table carries the MAC the gateway shows
//! now (the attacker's own address next to the gateway it poisons). The same anomaly must be seen
//! on two consecutive checks before it is raised. A router doing proxy ARP answers for many
//! addresses with its own MAC: when the gateway's MAC is shared by `PROXY_ARP_MIN_IPS` or more IPv4
//! addresses on two consecutive checks (and is the remembered one, or none is remembered yet), that
//! is logged as an info note, not raised; a change of the gateway's own MAC is still raised. A
//! legitimate gateway replacement is accepted with
//! `POST /api/security/arp/accept-gateway`. The safe-list does not apply here: it holds the gateway
//! itself, which is exactly what is being impersonated.

use crate::auth_routes::detail;
use crate::context::AppContext;
use crate::server_msg::Msg;
use crate::threats::NewThreat;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;
use std::net::Ipv4Addr;
use std::sync::Mutex;

pub const GATEWAY_MAC_KEY: &str = "arp_gateway_mac";
pub const THREAT_TYPE: &str = "ARP_SPOOFING";
const SEVERITY: &str = "HIGH";
/// IPv4 addresses (the gateway included) sharing one MAC from which it is read as proxy ARP.
pub const PROXY_ARP_MIN_IPS: usize = 3;

/// The anomaly seen on the previous check, if any (its `signature`).
static PENDING: Mutex<Option<String>> = Mutex::new(None);
/// The proxy-ARP MAC last logged, so the info note is written once per MAC.
static PROXY_NOTED: Mutex<Option<String>> = Mutex::new(None);

/// What one look at the ARP table means.
#[derive(Debug, Clone, PartialEq)]
pub enum ArpDecision {
    /// Nothing to report (gateway not in the table, or as remembered).
    Quiet,
    /// No MAC remembered yet: remember this one.
    Learn(String),
    /// An anomaly seen for the first time: wait for the next check.
    Watch(Anomaly),
    /// The same anomaly on two consecutive checks: raise it.
    Alarm(Anomaly),
    /// The gateway's MAC answers for `ips` IPv4 addresses (proxy ARP): never raised. `confirmed`
    /// after two consecutive checks; `learn` when no MAC was remembered yet and it is confirmed.
    ProxyArp { mac: String, ips: usize, confirmed: bool, learn: bool, signature: String },
}

#[derive(Debug, Clone, PartialEq)]
pub struct Anomaly {
    /// The address the threat is recorded for.
    pub source_ip: String,
    /// The impersonating MAC.
    pub mac: String,
    /// The gateway's remembered MAC, when one is.
    pub known_mac: Option<String>,
    /// Identifies the anomaly across checks.
    pub signature: String,
}

fn is_ipv4(ip: &str) -> bool {
    ip.parse::<Ipv4Addr>().is_ok()
}

/// Pure decision. `table` is (IP, upper-case MAC) pairs; only IPv4 entries count (the gateway's
/// IPv6 link-local address legitimately shares its MAC). `known` is the remembered gateway MAC,
/// `pending` the signature of the anomaly seen on the previous check.
pub fn decide(gateway_ip: &str, known: Option<&str>, pending: Option<&str>, table: &[(String, String)]) -> ArpDecision {
    let ipv4: Vec<&(String, String)> = table.iter().filter(|(ip, mac)| is_ipv4(ip) && !mac.is_empty()).collect();
    let Some(seen) = ipv4.iter().find(|(ip, _)| ip == gateway_ip).map(|(_, mac)| mac.to_uppercase()) else {
        return ArpDecision::Quiet;
    };
    let known = known.map(str::to_uppercase).filter(|k| !k.is_empty());
    let sharing: Vec<&&(String, String)> = ipv4.iter().filter(|(ip, mac)| ip != gateway_ip && mac.to_uppercase() == seen).collect();
    let gateway_mac_unchanged = known.as_ref().is_none_or(|k| *k == seen);
    if sharing.len() + 1 >= PROXY_ARP_MIN_IPS && gateway_mac_unchanged {
        let signature = format!("proxy:{seen}");
        let confirmed = pending == Some(signature.as_str());
        return ArpDecision::ProxyArp { mac: seen, ips: sharing.len() + 1, confirmed, learn: confirmed && known.is_none(), signature };
    }
    let anomaly = if let Some(other) = sharing.first() {
        Some(Anomaly {
            source_ip: other.0.clone(),
            mac: seen.clone(),
            known_mac: known.clone(),
            signature: format!("shared:{}:{seen}", other.0),
        })
    } else {
        match &known {
            Some(k) if *k != seen => {
                Some(Anomaly { source_ip: gateway_ip.to_string(), mac: seen.clone(), known_mac: known.clone(), signature: format!("changed:{seen}") })
            }
            _ => None,
        }
    };
    match (anomaly, known) {
        (Some(a), _) if pending == Some(a.signature.as_str()) => ArpDecision::Alarm(a),
        (Some(a), _) => ArpDecision::Watch(a),
        (None, None) => ArpDecision::Learn(seen),
        (None, Some(_)) => ArpDecision::Quiet,
    }
}

/// The IPv4 neighbour table as (IP, upper-case MAC) pairs (`platform::arp_table`: complete entries
/// only, the ones `ip neigh show` lists with a link-layer address).
fn arp_table() -> Vec<(String, String)> {
    crate::platform::arp_table().into_iter().map(|e| (e.ip.to_string(), e.mac.to_uppercase())).collect()
}

async fn known_mac(ctx: &AppContext) -> Option<String> {
    sqlx::query_scalar("SELECT value FROM system_settings WHERE key = ?").bind(GATEWAY_MAC_KEY).fetch_optional(&ctx.pool).await.ok().flatten()
}

async fn remember(ctx: &AppContext, mac: &str) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO system_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
        .bind(GATEWAY_MAC_KEY)
        .bind(mac)
        .execute(&ctx.pool)
        .await
        .map(|_| ())
}

fn set_pending(value: Option<String>) {
    *PENDING.lock().unwrap_or_else(|e| e.into_inner()) = value;
}

/// Logs a confirmed proxy-ARP gateway once per MAC.
fn note_proxy_arp(gateway_ip: &str, mac: &str, ips: usize) {
    let mut noted = PROXY_NOTED.lock().unwrap_or_else(|e| e.into_inner());
    if noted.as_deref() != Some(mac) {
        tracing::info!("gateway {gateway_ip} ({mac}) answers ARP for {ips} IPv4 addresses: proxy ARP, not reported as spoofing");
        *noted = Some(mac.to_string());
    }
}

/// Applies a decision: remembers a first MAC, records the threat on an alarm.
pub async fn apply(ctx: &AppContext, gateway_ip: &str, decision: ArpDecision) {
    match decision {
        ArpDecision::Quiet => set_pending(None),
        ArpDecision::Learn(mac) => {
            set_pending(None);
            if let Err(e) = remember(ctx, &mac).await {
                tracing::warn!("could not remember the gateway MAC: {e}");
            }
        }
        ArpDecision::Watch(a) => {
            tracing::warn!("ARP anomaly seen once (gateway {gateway_ip}): {}", a.signature);
            set_pending(Some(a.signature));
        }
        ArpDecision::ProxyArp { mac, ips, confirmed, learn, signature } => {
            set_pending(Some(signature));
            if !confirmed {
                return;
            }
            note_proxy_arp(gateway_ip, &mac, ips);
            if learn {
                if let Err(e) = remember(ctx, &mac).await {
                    tracing::warn!("could not remember the gateway MAC: {e}");
                }
            }
        }
        ArpDecision::Alarm(a) => {
            set_pending(Some(a.signature.clone()));
            let details = format!(
                "Possibile ARP spoofing / man-in-the-middle: il gateway predefinito {gateway_ip} è impersonato dal MAC {} \
                 (MAC del gateway memorizzato: {}; indirizzo coinvolto: {}). Visto in due controlli consecutivi. Se il \
                 gateway è stato sostituito, confermare il nuovo MAC dalla vista Sicurezza.",
                a.mac,
                a.known_mac.as_deref().unwrap_or("nessuno"),
                a.source_ip
            );
            let details_msg = Msg::new("arp.gateway_impersonated")
                .with("gateway", gateway_ip.to_string())
                .with("mac", a.mac.as_str())
                .with("known_mac", a.known_mac.as_deref().map_or_else(|| Msg::new("arp.no_known_mac").to_value(), serde_json::Value::from))
                .with("ip", a.source_ip.as_str());
            ctx.threats
                .record_quietly(NewThreat {
                    threat_type: THREAT_TYPE.into(),
                    source_ip: a.source_ip,
                    source_mac: Some(a.mac),
                    details,
                    details_msg: Some(details_msg),
                    severity: SEVERITY.into(),
                    skip_safe_list: true,
                    ..Default::default()
                })
                .await;
        }
    }
}

/// One check: reads the ARP table, decides, applies.
pub async fn check_arp_integrity(ctx: &AppContext) {
    let gateway_ip = ctx.threats.host_identity().await.gateway_ip;
    let table = tokio::task::spawn_blocking(arp_table).await.unwrap_or_default();
    let known = known_mac(ctx).await;
    let pending = PENDING.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let decision = decide(&gateway_ip, known.as_deref(), pending.as_deref(), &table);
    apply(ctx, &gateway_ip, decision).await;
}

/// `POST /api/security/arp/accept-gateway` (Admin): the gateway's current MAC becomes the one
/// remembered (after a legitimate router replacement).
pub async fn accept_gateway(State(ctx): State<AppContext>) -> Response {
    let gateway_ip = ctx.threats.host_identity().await.gateway_ip;
    let table = tokio::task::spawn_blocking(arp_table).await.unwrap_or_default();
    let Some(mac) = table.iter().find(|(ip, _)| *ip == gateway_ip).map(|(_, mac)| mac.clone()) else {
        return detail(StatusCode::CONFLICT, "Il gateway predefinito non è nella tabella ARP: nessun MAC da confermare.");
    };
    if let Err(e) = remember(&ctx, &mac).await {
        tracing::error!("could not store the gateway MAC: {e}");
        return crate::py_compat::internal_server_error();
    }
    set_pending(None);
    tracing::info!("gateway MAC accepted: {gateway_ip} is {mac}");
    Json(json!({ "status": "success", "gateway_ip": gateway_ip, "gateway_mac": mac })).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    const GW: &str = "192.168.1.1";
    const REAL: &str = "AA:AA:AA:00:00:01";
    const EVIL: &str = "EE:EE:EE:00:00:66";

    fn table(rows: &[(&str, &str)]) -> Vec<(String, String)> {
        rows.iter().map(|(ip, mac)| (ip.to_string(), mac.to_string())).collect()
    }

    #[test]
    fn learns_the_first_mac_and_then_stays_quiet() {
        let t = table(&[(GW, REAL), ("192.168.1.20", "BB:BB:BB:00:00:20"), ("fe80::1", REAL)]);
        assert_eq!(decide(GW, None, None, &t), ArpDecision::Learn(REAL.into()));
        assert_eq!(decide(GW, Some(REAL), None, &t), ArpDecision::Quiet);
        assert_eq!(decide(GW, Some(&REAL.to_lowercase()), None, &t), ArpDecision::Quiet);
    }

    #[test]
    fn gateway_missing_from_the_table_is_quiet() {
        assert_eq!(decide(GW, Some(REAL), Some("changed:X"), &table(&[("192.168.1.20", EVIL)])), ArpDecision::Quiet);
    }

    #[test]
    fn a_changed_gateway_mac_needs_two_consecutive_checks() {
        let t = table(&[(GW, EVIL)]);
        let ArpDecision::Watch(first) = decide(GW, Some(REAL), None, &t) else { panic!("first sight only watches") };
        assert_eq!((first.source_ip.as_str(), first.mac.as_str(), first.known_mac.as_deref()), (GW, EVIL, Some(REAL)));
        let ArpDecision::Alarm(second) = decide(GW, Some(REAL), Some(&first.signature), &t) else { panic!("second sight raises") };
        assert_eq!(second, first);
        // a different anomaly in between restarts the count
        assert!(matches!(decide(GW, Some(REAL), Some("changed:11:22:33:44:55:66"), &t), ArpDecision::Watch(_)));
    }

    #[test]
    fn another_ipv4_address_with_the_gateway_mac_is_an_impersonation() {
        let t = table(&[(GW, EVIL), ("192.168.1.66", EVIL)]);
        let ArpDecision::Watch(a) = decide(GW, Some(REAL), None, &t) else { panic!() };
        assert_eq!((a.source_ip.as_str(), a.mac.as_str()), ("192.168.1.66", EVIL));
        assert!(matches!(decide(GW, Some(REAL), Some(&a.signature), &t), ArpDecision::Alarm(_)));
        // even before a MAC was learned: a poisoned first sight is never learned
        assert!(matches!(decide(GW, None, None, &t), ArpDecision::Watch(_)));
    }

    #[test]
    fn a_proxy_arp_gateway_is_never_raised() {
        let t = table(&[(GW, REAL), ("192.168.1.66", REAL), ("192.168.1.67", REAL), ("192.168.1.20", "BB:BB:BB:00:00:20")]);
        let first = decide(GW, Some(REAL), None, &t);
        let ArpDecision::ProxyArp { confirmed: false, ips: 3, ref signature, learn: false, .. } = first else { panic!("{first:?}") };
        let second = decide(GW, Some(REAL), Some(signature), &t);
        assert!(matches!(second, ArpDecision::ProxyArp { confirmed: true, learn: false, .. }), "{second:?}");
        // before a MAC is remembered, a confirmed proxy-ARP gateway is learned
        let ArpDecision::ProxyArp { signature, .. } = decide(GW, None, None, &t) else { panic!() };
        assert!(matches!(decide(GW, None, Some(&signature), &t), ArpDecision::ProxyArp { confirmed: true, learn: true, .. }));
        // the pattern shrinking to one other address is the impersonation case again
        let two = table(&[(GW, REAL), ("192.168.1.66", REAL)]);
        assert!(matches!(decide(GW, Some(REAL), Some(&signature), &two), ArpDecision::Watch(_)));
    }

    #[test]
    fn a_changed_gateway_mac_is_raised_even_when_shared_by_many() {
        let t = table(&[(GW, EVIL), ("192.168.1.66", EVIL), ("192.168.1.67", EVIL), ("192.168.1.68", EVIL)]);
        let ArpDecision::Watch(a) = decide(GW, Some(REAL), None, &t) else { panic!("a changed MAC is not proxy ARP") };
        assert_eq!(a.known_mac.as_deref(), Some(REAL));
        assert!(matches!(decide(GW, Some(REAL), Some(&a.signature), &t), ArpDecision::Alarm(_)));
        // a remembered proxy-ARP pattern does not hide the change either
        assert!(matches!(decide(GW, Some(REAL), Some(&format!("proxy:{REAL}")), &t), ArpDecision::Watch(_)));
    }

    #[test]
    fn ipv6_neighbours_and_empty_macs_are_ignored() {
        let t = table(&[(GW, REAL), ("fe80::1", REAL), ("2001:db8::1", REAL), ("192.168.1.30", "")]);
        assert_eq!(decide(GW, Some(REAL), None, &t), ArpDecision::Quiet);
    }
}
