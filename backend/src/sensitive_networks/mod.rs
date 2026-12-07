// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Sensitive networks (session 19e, part D; the medical networks of session 19b made general):
//! address ranges where Omnia only observes, because the devices in them can misbehave when they
//! are scanned. Each range has a kind:
//! - `medical`: monitors, pumps, ventilators, scanners
//! - `industrial`: PLCs, drives, robots, HMIs (Omnia never opens a connection to an OT port anyway,
//!   see `ot_assets`)
//!
//! Inside a sensitive range, whatever its kind:
//! - the LAN scan only discovers hosts with ARP and ICMP, one host at a time, at least
//!   `HOST_GAP` apart (`network_scanner`); no port check, no reverse DNS lookup, no IoT probe
//!   (HTTP, mDNS, SSDP)
//! - the network monitor pings one host at a time, `HOST_GAP` apart, and makes no service-port
//!   check (`network_monitor::cycle`)
//! - no Wake-on-LAN (`wol_proposal`, `ai_tools_routes::wake_device`), no port fingerprint of the
//!   device form (`presets_routes::fingerprint_ip`), no crawl (`crawler_routes`)
//! - Autopilot never isolates by itself: quarantine is only proposed (`quarantine_proposal`), the
//!   canary trap does not contain the prober (`canary`)
//!
//! The one exception is opt-in and medical only: a range's "gentle identification" (`gentle`)
//! sends at most one DICOM C-ECHO per host per day. Never inside an industrial range.
//!
//! Targets a person configured one by one (service checks, SNMP devices, Shield checks, endpoint
//! agents, WinRM) are not gated: someone chose to probe that address.
//!
//! Other parts ask through [`is_sensitive_ip`] and [`is_industrial_ip`] (or, in a loop, [`load`]
//! then [`SensitiveNets::contains`] / [`SensitiveNets::is_industrial`]).
//!
//! - `GET /api/it-assets/scan-config/sensitive-networks`:
//!   `{networks: [{network, kind, gentle_identification}], kinds, max, min_gap_ms, gentle}`
//! - `PUT /api/it-assets/scan-config/sensitive-networks` `{networks: [{network, kind,
//!   gentle_identification}]}` (Admin only: every write without a rule in `access_control` needs
//!   Admin). At most 64 rows; each network is an IPv4 address or an IPv4 CIDR with a prefix from /8
//!   to /32, stored as its network address.
//!
//! Stored in `system_settings` under `scan_sensitive_networks`; the 19b list
//! `scan_medical_networks` (plain CIDRs) is read as medical rows and moved once by [`migrate`].

pub mod dicom;
pub mod gentle;

use crate::context::AppContext;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

pub const SETTING_KEY: &str = "scan_sensitive_networks";
/// The medical list of session 19b, migrated into `SETTING_KEY`.
pub const LEGACY_SETTING_KEY: &str = "scan_medical_networks";
pub const MAX_ENTRIES: usize = 64;
/// The smallest pause between two hosts of a sensitive range.
pub const HOST_GAP: Duration = Duration::from_millis(200);
const MIN_PREFIX: u8 = 8;
const PATH: &str = "/api/it-assets/scan-config/sensitive-networks";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Medical,
    Industrial,
}

impl Kind {
    pub const ALL: [Kind; 2] = [Kind::Medical, Kind::Industrial];

    pub fn id(self) -> &'static str {
        match self {
            Kind::Medical => "medical",
            Kind::Industrial => "industrial",
        }
    }

    pub fn parse(raw: &str) -> Option<Kind> {
        Kind::ALL.into_iter().find(|k| k.id() == raw.trim())
    }
}

/// One configured range: the network in canonical form, its kind and, for medical ranges only,
/// whether the gentle identification is on.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Range {
    pub network: String,
    pub kind: Kind,
    #[serde(default)]
    pub gentle_identification: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Net {
    net: u32,
    mask: u32,
    kind: Kind,
    gentle: bool,
}

impl Net {
    fn contains(&self, ip: u32) -> bool {
        ip & self.mask == self.net
    }
}

/// The configured sensitive ranges.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SensitiveNets(Vec<Net>);

fn mask_of(prefix: u8) -> u32 {
    if prefix == 0 { 0 } else { u32::MAX << (32 - u32::from(prefix)) }
}

/// One entry: an IPv4 address (a /32) or an IPv4 CIDR from /8 to /32. Answers the network in
/// canonical form (`a.b.c.d/nn`, host bits cleared).
pub fn parse_entry(raw: &str) -> Result<String, String> {
    let raw = raw.trim();
    let (address, prefix) = match raw.split_once('/') {
        Some((a, p)) => (a.trim(), p.trim()),
        None => (raw, "32"),
    };
    let ip: Ipv4Addr = address.parse().map_err(|_| format!("'{raw}' is not an IPv4 address or CIDR"))?;
    let digits = !prefix.is_empty() && prefix.len() <= 2 && prefix.chars().all(|c| c.is_ascii_digit());
    let prefix: u8 = digits
        .then(|| prefix.parse::<u8>().ok())
        .flatten()
        .filter(|p| (MIN_PREFIX..=32).contains(p))
        .ok_or_else(|| format!("'{raw}': the prefix must be from /{MIN_PREFIX} to /32"))?;
    let network = u32::from(ip) & mask_of(prefix);
    Ok(format!("{}/{prefix}", Ipv4Addr::from(network)))
}

/// A refused list: the `code` the frontend translates and an English detail.
#[derive(Debug, PartialEq, Eq)]
pub struct Refusal {
    pub code: &'static str,
    pub detail: String,
}

fn refusal(code: &'static str, detail: impl Into<String>) -> Refusal {
    Refusal { code, detail: detail.into() }
}

/// One row of a PUT body: `{network, kind, gentle_identification}`, or a plain string (a medical
/// row, the 19b format).
fn parse_row(row: &Value) -> Result<Range, Refusal> {
    let (raw, kind, gentle) = match row {
        Value::String(s) => (s.as_str(), Kind::Medical, false),
        Value::Object(map) => {
            let raw = map.get("network").and_then(Value::as_str).ok_or_else(|| refusal("invalid_input", "every row needs a network"))?;
            let kind = match map.get("kind") {
                None | Some(Value::Null) => Kind::Medical,
                Some(k) => k.as_str().and_then(Kind::parse).ok_or_else(|| refusal("invalid_kind", "kind must be medical or industrial"))?,
            };
            let gentle = match map.get("gentle_identification") {
                None | Some(Value::Null) => false,
                Some(g) => g.as_bool().ok_or_else(|| refusal("invalid_input", "gentle_identification must be true or false"))?,
            };
            (raw, kind, gentle)
        }
        _ => return Err(refusal("invalid_input", "networks must be a list of rows")),
    };
    let network = parse_entry(raw).map_err(|e| refusal("invalid_cidr", e))?;
    if gentle && kind == Kind::Industrial {
        return Err(refusal("gentle_not_allowed", format!("{network}: the gentle identification is for medical networks only")));
    }
    Ok(Range { network, kind, gentle_identification: gentle })
}

/// The rows of a PUT body, validated. The same network twice with the same kind collapses (order
/// kept); with two kinds it is refused, as is the gentle identification of an industrial row.
pub fn parse_rows(rows: &[Value]) -> Result<Vec<Range>, Refusal> {
    let mut out: Vec<Range> = Vec::new();
    for row in rows {
        let range = parse_row(row)?;
        match out.iter_mut().find(|r| r.network == range.network) {
            Some(existing) if existing.kind != range.kind => {
                return Err(refusal("duplicate_network", format!("{} is listed as both medical and industrial", range.network)));
            }
            Some(existing) => existing.gentle_identification |= range.gentle_identification,
            None => out.push(range),
        }
    }
    if out.len() > MAX_ENTRIES {
        return Err(refusal("too_many", format!("at most {MAX_ENTRIES} sensitive networks")));
    }
    Ok(out)
}

/// (network, mask) of a canonical entry.
fn net_and_mask(entry: &str) -> Option<(u32, u32)> {
    let (a, p) = entry.split_once('/')?;
    let prefix: u8 = p.parse().ok()?;
    Some((u32::from(a.parse::<Ipv4Addr>().ok()?), mask_of(prefix)))
}

fn ipv4(ip: &str) -> Option<u32> {
    ip.trim().parse::<Ipv4Addr>().ok().map(u32::from)
}

impl SensitiveNets {
    /// From stored rows; a row whose network does not parse is skipped, and an industrial row never
    /// keeps the gentle identification.
    pub fn from_ranges(ranges: &[Range]) -> Self {
        Self(
            ranges
                .iter()
                .filter_map(|r| {
                    let (net, mask) = parse_entry(&r.network).ok().as_deref().and_then(net_and_mask)?;
                    Some(Net { net, mask, kind: r.kind, gentle: r.gentle_identification && r.kind == Kind::Medical })
                })
                .collect(),
        )
    }

    /// Ranges of one kind, gentle identification off (tests and callers building a list by hand).
    pub fn of(kind: Kind, entries: &[&str]) -> Self {
        let ranges: Vec<Range> = entries.iter().map(|e| Range { network: e.to_string(), kind, gentle_identification: false }).collect();
        Self::from_ranges(&ranges)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn any(&self, ip: &str, test: impl Fn(&Net) -> bool) -> bool {
        let Some(ip) = ipv4(ip) else { return false };
        self.0.iter().any(|n| n.contains(ip) && test(n))
    }

    /// Whether `ip` (an IPv4 address in text) is inside a sensitive range of any kind.
    pub fn contains(&self, ip: &str) -> bool {
        self.any(ip, |_| true)
    }

    /// Whether `ip` is inside an industrial range.
    pub fn is_industrial(&self, ip: &str) -> bool {
        self.any(ip, |n| n.kind == Kind::Industrial)
    }

    /// Whether `ip` is inside a medical range.
    pub fn is_medical(&self, ip: &str) -> bool {
        self.any(ip, |n| n.kind == Kind::Medical)
    }

    /// Whether the gentle identification may contact `ip`: inside a medical range that has it on,
    /// and inside no industrial range.
    pub fn gentle_identification(&self, ip: &str) -> bool {
        self.any(ip, |n| n.gentle) && !self.is_industrial(ip)
    }

    /// Whether any range has the gentle identification on.
    pub fn any_gentle(&self) -> bool {
        self.0.iter().any(|n| n.gentle)
    }

    /// The addresses split into (ordinary, sensitive), order kept.
    pub fn split(&self, ips: impl IntoIterator<Item = String>) -> (Vec<String>, Vec<String>) {
        ips.into_iter().partition(|ip| !self.contains(ip))
    }
}

async fn setting(pool: &sqlx::SqlitePool, key: &str) -> Option<String> {
    sqlx::query_scalar("SELECT value FROM system_settings WHERE key = ?")
        .bind(key)
        .fetch_optional(pool)
        .await
        .unwrap_or_else(|e| {
            tracing::warn!("sensitive networks unreadable: {e}");
            None
        })
}

/// The 19b list (plain CIDRs) as medical rows; an entry that no longer parses is dropped, not the list.
fn legacy_rows(raw: &str) -> Vec<Range> {
    let entries: Vec<String> = serde_json::from_str(raw).unwrap_or_default();
    let rows: Vec<Range> = entries.iter().filter_map(|e| parse_row(&Value::from(e.as_str())).ok()).collect();
    let mut out: Vec<Range> = Vec::new();
    for row in rows {
        if !out.iter().any(|r| r.network == row.network) {
            out.push(row);
        }
    }
    out.truncate(MAX_ENTRIES);
    out
}

/// The stored rows (empty when none or unreadable); before the migration, the 19b medical list.
pub async fn stored(pool: &sqlx::SqlitePool) -> Vec<Range> {
    if let Some(raw) = setting(pool, SETTING_KEY).await {
        return serde_json::from_str::<Vec<Range>>(&raw).unwrap_or_default();
    }
    setting(pool, LEGACY_SETTING_KEY).await.map(|raw| legacy_rows(&raw)).unwrap_or_default()
}

/// The configured sensitive ranges.
pub async fn load(pool: &sqlx::SqlitePool) -> SensitiveNets {
    SensitiveNets::from_ranges(&stored(pool).await)
}

/// Whether `ip` is inside any sensitive range (medical or industrial).
pub async fn is_sensitive_ip(pool: &sqlx::SqlitePool, ip: &str) -> bool {
    load(pool).await.contains(ip)
}

/// Whether `ip` is inside an industrial range.
pub async fn is_industrial_ip(pool: &sqlx::SqlitePool, ip: &str) -> bool {
    load(pool).await.is_industrial(ip)
}

/// Stores the rows under `SETTING_KEY` and removes the 19b key, in one transaction.
async fn save(pool: &sqlx::SqlitePool, rows: &[Range]) -> Result<(), sqlx::Error> {
    let value = serde_json::to_string(rows).unwrap_or_else(|_| "[]".into());
    let mut tx = pool.begin().await?;
    sqlx::query("INSERT INTO system_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
        .bind(SETTING_KEY)
        .bind(value)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM system_settings WHERE key = ?").bind(LEGACY_SETTING_KEY).execute(&mut *tx).await?;
    tx.commit().await
}

/// Moves the 19b medical list into the sensitive list once (at startup). Answers how many rows
/// were moved (0 when there was nothing to move).
pub async fn migrate(pool: &sqlx::SqlitePool) -> usize {
    let Some(raw) = setting(pool, LEGACY_SETTING_KEY).await else { return 0 };
    // a sensitive list saved meanwhile wins: the old key is only removed
    let current = setting(pool, SETTING_KEY).await.is_some();
    let rows = if current { stored(pool).await } else { legacy_rows(&raw) };
    let moved = if current { 0 } else { rows.len() };
    match save(pool, &rows).await {
        Ok(()) => {
            tracing::info!("Medical networks moved into the sensitive networks: {moved} rows");
            moved
        }
        Err(e) => {
            tracing::warn!("medical networks not migrated: {e}");
            0
        }
    }
}

/// Runs `probe` on each address one after another, waiting `gap` after each one, and answers
/// the results in the same order.
pub async fn one_at_a_time<T, F, Fut>(ips: &[String], gap: Duration, mut probe: F) -> Vec<T>
where
    F: FnMut(String) -> Fut,
    Fut: Future<Output = T>,
{
    let mut out = Vec::with_capacity(ips.len());
    for (index, ip) in ips.iter().enumerate() {
        if index > 0 {
            tokio::time::sleep(gap).await;
        }
        out.push(probe(ip.clone()).await);
    }
    out
}

fn refused(status: StatusCode, text: &str, code: &str) -> Response {
    (status, Json(json!({ "detail": text, "code": code }))).into_response()
}

/// `GET /api/it-assets/scan-config/sensitive-networks`
pub async fn get_networks(State(ctx): State<AppContext>) -> Response {
    Json(json!({
        "status": "success",
        "networks": stored(&ctx.pool).await,
        "kinds": Kind::ALL.map(Kind::id),
        "max": MAX_ENTRIES,
        "min_gap_ms": HOST_GAP.as_millis() as u64,
        "gentle": {
            "ports": gentle::DICOM_PORTS,
            "timeout_ms": dicom::TIMEOUT.as_millis() as u64,
            "per_host_hours": gentle::PER_HOST_HOURS,
        },
    }))
    .into_response()
}

/// `PUT /api/it-assets/scan-config/sensitive-networks` (Admin)
pub async fn set_networks(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    let rows: Option<Vec<Value>> = serde_json::from_slice::<Value>(&body).ok().and_then(|b| b.get("networks")?.as_array().cloned());
    let Some(rows) = rows else {
        return refused(StatusCode::BAD_REQUEST, "networks must be a list of rows", "invalid_input");
    };
    if rows.len() > MAX_ENTRIES * 4 {
        return refused(StatusCode::BAD_REQUEST, "Too many entries", "too_many");
    }
    let ranges = match parse_rows(&rows) {
        Ok(r) => r,
        Err(e) => return refused(StatusCode::BAD_REQUEST, &e.detail, e.code),
    };
    if let Err(e) = save(&ctx.pool, &ranges).await {
        tracing::warn!("sensitive networks not saved: {e}");
        return refused(StatusCode::INTERNAL_SERVER_ERROR, "Storage error", "storage");
    }
    let listed: Vec<String> = ranges
        .iter()
        .map(|r| format!("{} {}{}", r.network, r.kind.id(), if r.gentle_identification { " (gentle identification)" } else { "" }))
        .collect();
    let text = format!("Sensitive networks set: {}", if listed.is_empty() { "none".to_string() } else { listed.join(", ") });
    crate::vuln::routes::audit(&ctx, peer, &headers, PATH, "SENSITIVE_NETWORKS_SET", &text).await;
    Json(json!({ "status": "success", "networks": ranges })).into_response()
}

#[cfg(test)]
mod tests;
