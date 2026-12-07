// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Omnia Shield (session 12): virtual patching. Omnia proposes temporary measures that
//! reduce who can reach a vulnerable service until the real update is installed; it never
//! changes network configuration by itself (see docs/S12_SHIELD.md).
//!
//! Shared contract of the session: `MeasureKind`, `Measure`, `Candidate` and `candidates`.
//! The catalogue (VP1) and the exposure/priority list (VP2) are agent A's part.

pub mod autopilot;
pub mod catalogue;
pub mod expiry;
pub mod exposure;
mod findings;
pub mod host;
pub mod proposals;
pub mod protection_routes;
pub mod protections;
pub mod reminders;
pub mod routes;
pub mod rules;
pub mod verify;
#[cfg(test)]
mod tests;

use serde::Serialize;
use sqlx::SqlitePool;
use std::collections::HashSet;

/// What a temporary measure does (a fixed enum: rule text is built from it, never from feed text).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MeasureKind {
    /// Allow only listed sources to reach the ports.
    RestrictPort,
    /// Nobody reaches the ports.
    BlockPort,
    /// Turn a feature off on the device itself (done by a person, Omnia only explains it).
    DisableFeature,
    /// Move the device to a separate network segment.
    Segment,
    /// No rule: watch the port (VP4) until the update is installed.
    MonitorOnly,
}

/// One temporary measure of the catalogue.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Measure {
    /// Catalogue id, `[a-z0-9_]+` (also the suffix of its locale keys `shield.catalogue.<id>.*`).
    pub id: String,
    pub kind: MeasureKind,
    /// (`tcp` | `udp`, port 1-65535).
    pub ports: Vec<(String, u16)>,
    /// Locale key prefix of the texts: `<text_key>.why`, `<text_key>.side_effects`.
    pub text_key: String,
    /// References, https only.
    pub refs: Vec<String>,
}

/// One open finding to protect, with its exposure and priority.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Candidate {
    /// As in `vuln_findings.asset_kind`.
    pub asset_kind: String,
    pub asset_id: i64,
    pub ip: Option<String>,
    pub cve: String,
    pub kev: bool,
    pub cvss: Option<f64>,
    /// Some(true): an affected port was seen open by a scan; Some(false): scanned, none open;
    /// None: Omnia has no port data for the device (unknown, never "safe").
    pub reachable: Option<bool>,
    /// Higher first: exploited (KEV) > reachable > CVSS.
    pub priority: u8,
    pub measures: Vec<Measure>,
}

/// The open findings the scope reaches, highest priority first, each with its catalogue measures.
/// Findings are the vulnerability matcher's (`vuln_findings`, CVE ids) and the threat centre's CVE
/// matches (`threat_news_matches`, `via = 'cve'`: the CVE behind a distribution advisory).
/// A refused catalogue gives no candidate (logged by `catalogue::builtin`).
pub async fn candidates(pool: &SqlitePool, scope: &crate::scope::Scope, lite: bool) -> Result<Vec<Candidate>, sqlx::Error> {
    let Ok(catalogue) = catalogue::builtin() else { return Ok(Vec::new()) };
    let findings = findings::open(pool, scope, lite).await?;
    let ips: HashSet<String> = findings.iter().filter_map(|f| f.ip.clone()).collect();
    let observed = exposure::observe(pool, &ips, lite).await?;
    let mut out: Vec<Candidate> = findings
        .into_iter()
        .map(|f| {
            let measures = catalogue.measures_for(&f.cve, &f.product);
            let ports: Vec<exposure::Port> = measures.iter().flat_map(|m| m.ports.iter().cloned()).collect();
            let reachable = exposure::reachable(f.ip.as_deref().and_then(|ip| observed.get(ip)), &ports);
            Candidate { priority: priority(f.kev, reachable, f.cvss), asset_kind: f.asset_kind, asset_id: f.asset_id, ip: f.ip, cve: f.cve, kev: f.kev, cvss: f.cvss, reachable, measures }
        })
        .collect();
    out.sort_by(|a, b| b.priority.cmp(&a.priority).then_with(|| a.cve.cmp(&b.cve)).then_with(|| (&a.asset_kind, a.asset_id).cmp(&(&b.asset_kind, b.asset_id))));
    Ok(out)
}

/// Exploited (KEV, 128) > reachable (open 64, unknown 32, checked closed 0) > CVSS (0-30).
pub fn priority(kev: bool, reachable: Option<bool>, cvss: Option<f64>) -> u8 {
    let kev = if kev { 128 } else { 0 };
    let reach = match reachable {
        Some(true) => 64,
        None => 32,
        Some(false) => 0,
    };
    let score = cvss.filter(|c| c.is_finite()).map_or(0.0, |c| c.clamp(0.0, 10.0) * 3.0).round() as u8;
    kev + reach + score
}
