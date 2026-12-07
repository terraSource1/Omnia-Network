// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The watched services: the protections in force (`shield_protections`: device address, ports
//! and allowed sources, as validated when the protection was proposed) and the open KEV findings
//! without one (`crate::shield::candidates`: address and the ports of their measures). Built only from validated values: an
//! address that does not parse is not watched, an allowed entry that does not parse allows
//! nobody (so it can only add alerts, never hide one).

use super::{MAX_TARGETS, TCP, UDP};
use sqlx::SqlitePool;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};

/// Registered device addresses read at most (the allowed set of a KEV finding without protection).
const MAX_REGISTERED: i64 = 20_000;

/// An allowed source: one address or an IPv4 network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Net {
    V4 { base: u32, prefix: u8 },
    Exact(IpAddr),
}

impl Net {
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        if let Some((addr, prefix)) = text.split_once('/') {
            let addr: Ipv4Addr = addr.trim().parse().ok()?;
            let prefix: u8 = prefix.trim().parse().ok().filter(|p| *p <= 32)?;
            let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
            return Some(Net::V4 { base: u32::from(addr) & mask, prefix });
        }
        text.parse::<IpAddr>().ok().map(|ip| Net::Exact(crate::flow_collector::canonical(ip)))
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = crate::flow_collector::canonical(ip);
        match (self, ip) {
            (Net::Exact(a), b) => *a == b,
            (Net::V4 { base, prefix }, IpAddr::V4(v4)) => {
                let mask = if *prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
                u32::from(v4) & mask == *base
            }
            (Net::V4 { .. }, IpAddr::V6(_)) => false,
        }
    }
}

/// The allowed sources stored with a protection: a JSON list of strings, or text separated by
/// commas, semicolons or blanks. Unparseable entries are left out.
pub fn parse_allowed(stored: &str) -> Vec<Net> {
    let stored = stored.trim();
    let items: Vec<String> = match serde_json::from_str::<serde_json::Value>(stored) {
        Ok(serde_json::Value::Array(list)) => list.iter().filter_map(|v| v.as_str().map(str::to_string)).collect(),
        _ => stored.split([',', ';', ' ', '\n', '\t']).map(str::to_string).collect(),
    };
    items.iter().filter_map(|s| Net::parse(s)).take(256).collect()
}

/// One watched service of one vulnerable device for one vulnerability.
#[derive(Debug, Clone, PartialEq)]
pub struct Target {
    pub asset_kind: String,
    pub asset_id: i64,
    pub ip: IpAddr,
    pub proto: u8,
    pub port: u16,
    pub cve: String,
    pub kev: bool,
    pub protection_id: Option<i64>,
    /// The protection's allowed sources; `None` (KEV finding without protection): every
    /// registered device is allowed, anything else is reported.
    pub allowed: Option<Vec<Net>>,
}

impl Target {
    /// Whether traffic from `src` is outside what this target allows.
    pub fn is_outside(&self, src: IpAddr, registered: &HashSet<IpAddr>) -> bool {
        match &self.allowed {
            Some(list) => !list.iter().any(|n| n.contains(src)),
            None => !registered.contains(&crate::flow_collector::canonical(src)),
        }
    }
}

#[derive(Debug, Default)]
pub struct Targets {
    pub by_key: HashMap<(IpAddr, u8, u16), Vec<Target>>,
    pub registered: HashSet<IpAddr>,
}

impl Targets {
    pub fn keys(&self) -> HashSet<(IpAddr, u8, u16)> {
        self.by_key.keys().copied().collect()
    }

    pub fn len(&self) -> usize {
        self.by_key.values().map(Vec::len).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.by_key.is_empty()
    }

    fn push(&mut self, t: Target) {
        if self.by_key.len() >= MAX_TARGETS && !self.by_key.contains_key(&(t.ip, t.proto, t.port)) {
            return;
        }
        let list = self.by_key.entry((t.ip, t.proto, t.port)).or_default();
        if !list.contains(&t) {
            list.push(t);
        }
    }
}

/// An active protection as the watch needs it.
#[derive(Debug, Clone, PartialEq)]
pub struct Protection {
    pub id: i64,
    pub asset_kind: String,
    pub asset_id: i64,
    pub cve: String,
    pub measure_id: String,
    /// The device address stored with the protection (`None` when unknown: the finding's is used).
    pub ip: Option<IpAddr>,
    /// The protected (protocol, port) list stored with it (empty: the finding's measure ports).
    pub ports: Vec<(u8, u16)>,
    pub allowed: Vec<Net>,
}

/// A vulnerable device as the watch needs it (from `crate::shield::Candidate`).
#[derive(Debug, Clone, PartialEq)]
pub struct Vulnerable {
    pub asset_kind: String,
    pub asset_id: i64,
    pub ip: Option<String>,
    pub cve: String,
    pub kev: bool,
    /// (measure id, protocol, port)
    pub ports: Vec<(String, u8, u16)>,
}

fn proto_of(text: &str) -> Option<u8> {
    match text.trim().to_ascii_lowercase().as_str() {
        "tcp" => Some(TCP),
        "udp" => Some(UDP),
        _ => None,
    }
}

impl From<&crate::shield::Candidate> for Vulnerable {
    fn from(c: &crate::shield::Candidate) -> Self {
        let ports = c
            .measures
            .iter()
            .flat_map(|m| m.ports.iter().filter_map(move |(p, port)| proto_of(p).filter(|_| *port > 0).map(|p| (m.id.clone(), p, *port))))
            .collect();
        Self { asset_kind: c.asset_kind.clone(), asset_id: c.asset_id, ip: c.ip.clone(), cve: c.cve.clone(), kev: c.kev, ports }
    }
}

fn parse_ip(text: &str) -> Option<IpAddr> {
    text.trim().parse::<IpAddr>().ok().map(crate::flow_collector::canonical)
}

/// The targets: every protection in force is watched with its allowed list, on its own address
/// and ports (falling back to the finding's address and the ports of the protection's measure, or
/// every port of the finding when the measure names none); a KEV finding without a protection in
/// force is watched with the registered devices allowed. A non-KEV finding without protection is
/// not watched.
pub fn build(vulnerable: &[Vulnerable], protections: &[Protection], registered: HashSet<IpAddr>) -> Targets {
    let mut targets = Targets { registered, ..Targets::default() };
    let same = |p: &Protection, v: &Vulnerable| p.asset_kind == v.asset_kind && p.asset_id == v.asset_id && p.cve.eq_ignore_ascii_case(&v.cve);
    for p in protections {
        let finding = vulnerable.iter().find(|v| same(p, v));
        let Some(ip) = p.ip.or_else(|| finding.and_then(|v| v.ip.as_deref()).and_then(parse_ip)) else { continue };
        let mut ports: HashSet<(u8, u16)> = p.ports.iter().copied().filter(|(_, port)| *port > 0).collect();
        if ports.is_empty() {
            if let Some(v) = finding {
                ports = v.ports.iter().filter(|(m, _, _)| *m == p.measure_id).map(|(_, pr, port)| (*pr, *port)).collect();
                if ports.is_empty() {
                    ports = v.ports.iter().map(|(_, pr, port)| (*pr, *port)).collect();
                }
            }
        }
        for (proto, port) in ports {
            targets.push(Target {
                asset_kind: p.asset_kind.clone(),
                asset_id: p.asset_id,
                ip,
                proto,
                port,
                cve: p.cve.clone(),
                kev: finding.is_some_and(|v| v.kev),
                protection_id: Some(p.id),
                allowed: Some(p.allowed.clone()),
            });
        }
    }
    for v in vulnerable.iter().filter(|v| v.kev && !protections.iter().any(|p| same(p, v))) {
        let Some(ip) = v.ip.as_deref().and_then(parse_ip) else { continue };
        let ports: HashSet<(u8, u16)> = v.ports.iter().map(|(_, p, port)| (*p, *port)).collect();
        for (proto, port) in ports {
            targets.push(Target {
                asset_kind: v.asset_kind.clone(),
                asset_id: v.asset_id,
                ip,
                proto,
                port,
                cve: v.cve.clone(),
                kev: true,
                protection_id: None,
                allowed: None,
            });
        }
    }
    targets
}

async fn table_exists(pool: &SqlitePool, name: &str) -> Result<bool, sqlx::Error> {
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?").bind(name).fetch_one(pool).await?;
    Ok(n > 0)
}

/// Protections in force (`crate::shield::protections::active`: an Admin acted on them, not
/// removed) that have not expired yet (the expiry job removes them within its own period).
pub async fn active_protections(pool: &SqlitePool, now: f64) -> Result<Vec<Protection>, sqlx::Error> {
    let rows = crate::shield::protections::active(pool).await?;
    Ok(rows
        .into_iter()
        .filter(|p| p.is_active() && p.removed_at.is_none() && p.expires_at > now)
        .map(|p| Protection {
            id: p.id,
            ip: parse_ip(&p.ip),
            ports: p.port_list().iter().filter_map(|(proto, port)| proto_of(proto).map(|pr| (pr, *port))).collect(),
            // an entry that does not parse allows nobody (it can only add alerts)
            allowed: p.source_list().iter().filter_map(|s| Net::parse(s)).collect(),
            asset_kind: p.asset_kind,
            asset_id: p.asset_id,
            cve: p.cve,
            measure_id: p.measure_id,
        })
        .collect())
}

/// Addresses of the devices registered in the inventory and the OT register.
pub async fn registered(pool: &SqlitePool) -> Result<HashSet<IpAddr>, sqlx::Error> {
    let mut out: HashSet<IpAddr> = HashSet::new();
    let hw: Vec<(Option<String>,)> =
        sqlx::query_as("SELECT IP_Address FROM Asset_Hardware WHERE COALESCE(IP_Address, '') != '' LIMIT ?").bind(MAX_REGISTERED).fetch_all(pool).await?;
    out.extend(hw.into_iter().filter_map(|(ip,)| ip?.trim().parse::<IpAddr>().ok()));
    if table_exists(pool, "ot_assets").await? {
        let ot: Vec<(String,)> = sqlx::query_as("SELECT ip FROM ot_assets LIMIT ?").bind(MAX_REGISTERED).fetch_all(pool).await?;
        out.extend(ot.into_iter().filter_map(|(ip,)| ip.trim().parse::<IpAddr>().ok()));
    }
    Ok(out.into_iter().map(crate::flow_collector::canonical).collect())
}

/// Reads candidates, protections and registered devices and builds the targets.
pub async fn load(pool: &SqlitePool, lite: bool) -> Result<Targets, sqlx::Error> {
    let candidates = crate::shield::candidates(pool, &crate::scope::Scope::unrestricted(), lite).await?;
    let vulnerable: Vec<Vulnerable> = candidates.iter().map(Vulnerable::from).collect();
    let protections = active_protections(pool, crate::util_time::now_secs()).await?;
    let registered = registered(pool).await?;
    Ok(build(&vulnerable, &protections, registered))
}
