// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The Admin's list of subnets for LAN scans (session 9): IPv4 CIDR blocks from /16 to /32,
//! private ranges (10/8, 172.16/12, 192.168/16) unless the Admin confirms a public one, never a
//! reserved block (0/8, loopback, link-local, multicast, 240/4). Each block is split into /24
//! chunks (hosts .1-.254 of each; a block narrower than /24 is one chunk of its own hosts) that
//! `scan_subnets_routes` sweeps one after another.
//!
//! Bounds: at most `MAX_ENTRIES` blocks; the hosts of one run are capped by `max_hosts`, which the
//! Admin tunes between `MIN_HOSTS` and the hard cap of the profile (`HARD_MAX_HOSTS`, or
//! `LITE_MAX_HOSTS` under `OMNIA_PROFILE=lite`). A list over the cap is refused when saved; if the
//! cap is lowered later, a run stops at the last chunk that fits and reports the rest as skipped.
//!
//! Stored in `system_settings`: `scan_subnet_list` (JSON array of normalised CIDR strings) and
//! `scan_subnet_max_hosts`. An empty list keeps the scans as they were (one /24, the detected one).

use crate::context::AppContext;
use serde_json::{json, Value};
use std::net::Ipv4Addr;

pub const LIST_KEY: &str = "scan_subnet_list";
pub const MAX_HOSTS_KEY: &str = "scan_subnet_max_hosts";
/// Blocks in the list.
pub const MAX_ENTRIES: usize = 64;
/// Hosts of one run: 64 chunks of /24.
pub const HARD_MAX_HOSTS: usize = 64 * 254;
/// The same under `OMNIA_PROFILE=lite`: 16 chunks of /24.
pub const LITE_MAX_HOSTS: usize = 16 * 254;
/// What a run may cover when the Admin has not chosen (also the Lite hard cap).
pub const DEFAULT_MAX_HOSTS: usize = 16 * 254;
/// The lowest cap the Admin can set: one /24.
pub const MIN_HOSTS: usize = 254;
/// The widest block accepted.
pub const MIN_PREFIX: u8 = 16;
const MAX_ENTRY_LEN: usize = 18;

/// The addresses one sweep covers: `prefix` followed by each last octet in `first..=last`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chunk {
    pub label: String,
    /// The first three octets with the trailing dot, e.g. `10.0.4.`.
    pub prefix: String,
    pub first: u8,
    pub last: u8,
}

impl Chunk {
    pub fn host_count(&self) -> usize {
        usize::from(self.last - self.first) + 1
    }

    /// Whether `ip` is one of this chunk's addresses.
    pub fn contains(&self, ip: &str) -> bool {
        ip.strip_prefix(self.prefix.as_str())
            .filter(|rest| !rest.is_empty() && rest.len() <= 3 && rest.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|rest| rest.parse::<u8>().ok())
            .is_some_and(|octet| (self.first..=self.last).contains(&octet))
    }
}

/// An IPv4 block with its host bits cleared.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    pub net: u32,
    pub len: u8,
}

/// Blocks no list may name, even with the Admin's confirmation.
const RESERVED: [(u32, u8); 5] = [
    (0x0000_0000, 8),  // "this network"
    (0x7F00_0000, 8),  // loopback
    (0xA9FE_0000, 16), // link-local
    (0xE000_0000, 4),  // multicast
    (0xF000_0000, 4),  // reserved and broadcast
];
const PRIVATE: [(u32, u8); 3] = [(0x0A00_0000, 8), (0xAC10_0000, 12), (0xC0A8_0000, 16)];

fn mask(len: u8) -> u32 {
    if len == 0 { 0 } else { u32::MAX << (32 - u32::from(len)) }
}

impl Cidr {
    pub fn last(&self) -> u32 {
        self.net | !mask(self.len)
    }

    fn within(&self, net: u32, len: u8) -> bool {
        self.len >= len && self.net & mask(len) == net
    }

    pub fn overlaps(&self, other: &Cidr) -> bool {
        self.net <= other.last() && other.net <= self.last()
    }

    pub fn is_private(&self) -> bool {
        PRIVATE.iter().any(|&(net, len)| self.within(net, len))
    }

    pub fn is_reserved(&self) -> bool {
        RESERVED.iter().any(|&(net, len)| self.overlaps(&Cidr { net, len }))
    }

    /// The /24 chunks, in address order. A /24 or wider block skips .0 and .255 of each /24;
    /// a narrower one skips its own network and broadcast address (/31 and /32 have none).
    pub fn chunks(&self) -> Vec<Chunk> {
        let label = |net: u32, len: u8| format!("{}/{len}", Ipv4Addr::from(net));
        let prefix = |net: u32| {
            let o = Ipv4Addr::from(net).octets();
            format!("{}.{}.{}.", o[0], o[1], o[2])
        };
        if self.len <= 24 {
            let count = 1u32 << (24 - self.len);
            return (0..count).map(|i| self.net + (i << 8)).map(|net| Chunk { label: label(net, 24), prefix: prefix(net), first: 1, last: 254 }).collect();
        }
        let (low, high) = ((self.net & 0xFF) as u8, (self.last() & 0xFF) as u8);
        let (first, last) = if self.len >= 31 { (low, high) } else { (low + 1, high - 1) };
        vec![Chunk { label: label(self.net, self.len), prefix: prefix(self.net), first, last }]
    }

    pub fn host_count(&self) -> usize {
        self.chunks().iter().map(Chunk::host_count).sum()
    }
}

impl std::fmt::Display for Cidr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", Ipv4Addr::from(self.net), self.len)
    }
}

/// Why an entry of the list was refused; the code is what the UI translates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryError {
    NotCidr,
    PrefixTooWide,
    Reserved,
    PublicNeedsConfirm,
    Overlap,
}

impl EntryError {
    pub fn code(self) -> &'static str {
        match self {
            EntryError::NotCidr => "not_cidr",
            EntryError::PrefixTooWide => "prefix_too_wide",
            EntryError::Reserved => "reserved",
            EntryError::PublicNeedsConfirm => "public_needs_confirm",
            EntryError::Overlap => "overlap",
        }
    }
}

/// `a.b.c.d/len` with 16 <= len <= 32 (host bits are cleared); no other form.
pub fn parse_cidr(text: &str) -> Result<Cidr, EntryError> {
    let text = text.trim();
    if text.len() > MAX_ENTRY_LEN {
        return Err(EntryError::NotCidr);
    }
    let (ip, len) = text.split_once('/').ok_or(EntryError::NotCidr)?;
    if len.is_empty() || len.len() > 2 || !len.bytes().all(|b| b.is_ascii_digit()) {
        return Err(EntryError::NotCidr);
    }
    let len: u8 = len.parse().map_err(|_| EntryError::NotCidr)?;
    let ip: Ipv4Addr = ip.parse().map_err(|_| EntryError::NotCidr)?;
    if len > 32 {
        return Err(EntryError::NotCidr);
    }
    if len < MIN_PREFIX {
        return Err(EntryError::PrefixTooWide);
    }
    Ok(Cidr { net: u32::from(ip) & mask(len), len })
}

/// The hard cap of the profile.
pub fn hard_cap(lite: bool) -> usize {
    if lite { LITE_MAX_HOSTS } else { HARD_MAX_HOSTS }
}

/// The cap a run uses: the Admin's choice (or the default) kept within `MIN_HOSTS..=hard cap`.
pub fn effective_max_hosts(chosen: Option<usize>, lite: bool) -> usize {
    chosen.unwrap_or(DEFAULT_MAX_HOSTS).clamp(MIN_HOSTS, hard_cap(lite))
}

/// Checks a list as the Admin sent it: every entry a valid block, no reserved block, public
/// blocks only with `confirm_public`, no two blocks overlapping, at most `MAX_ENTRIES` and at
/// most `max_hosts` hosts in all. Ok: the normalised blocks in the Admin's order.
pub fn validate(entries: &[String], confirm_public: bool, max_hosts: usize) -> Result<Vec<Cidr>, Vec<Value>> {
    if entries.len() > MAX_ENTRIES {
        return Err(vec![json!({ "entry": null, "code": "too_many_entries", "max": MAX_ENTRIES })]);
    }
    let mut errors = Vec::new();
    let mut blocks: Vec<Cidr> = Vec::with_capacity(entries.len());
    for entry in entries {
        let checked = parse_cidr(entry).and_then(|cidr| {
            if cidr.is_reserved() {
                Err(EntryError::Reserved)
            } else if !cidr.is_private() && !confirm_public {
                Err(EntryError::PublicNeedsConfirm)
            } else if blocks.iter().any(|b| b.overlaps(&cidr)) {
                Err(EntryError::Overlap)
            } else {
                Ok(cidr)
            }
        });
        match checked {
            Ok(cidr) => blocks.push(cidr),
            Err(e) => errors.push(json!({ "entry": entry.chars().take(MAX_ENTRY_LEN * 2).collect::<String>(), "code": e.code() })),
        }
    }
    if !errors.is_empty() {
        return Err(errors);
    }
    let hosts: usize = blocks.iter().map(Cidr::host_count).sum();
    if hosts > max_hosts {
        return Err(vec![json!({ "entry": null, "code": "over_cap", "hosts": hosts, "max": max_hosts })]);
    }
    Ok(blocks)
}

/// The chunks one run sweeps, in list order, cut at `max_hosts`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Plan {
    pub chunks: Vec<Chunk>,
    pub hosts: usize,
    /// Chunks left out because the cap was reached.
    pub skipped: usize,
}

pub fn plan(blocks: &[Cidr], max_hosts: usize) -> Plan {
    let mut out = Plan::default();
    for chunk in blocks.iter().flat_map(Cidr::chunks) {
        if out.skipped == 0 && out.hosts + chunk.host_count() <= max_hosts {
            out.hosts += chunk.host_count();
            out.chunks.push(chunk);
        } else {
            out.skipped += 1;
        }
    }
    out
}

/// What is saved: the blocks (entries that no longer parse are dropped) and the chosen cap.
#[derive(Debug, Clone, Default)]
pub struct Saved {
    pub blocks: Vec<Cidr>,
    pub max_hosts: Option<usize>,
}

pub async fn load(ctx: &AppContext) -> Saved {
    let rows: Vec<(String, String)> = sqlx::query_as("SELECT key, value FROM system_settings WHERE key IN (?, ?)")
        .bind(LIST_KEY)
        .bind(MAX_HOSTS_KEY)
        .fetch_all(&ctx.pool)
        .await
        .unwrap_or_else(|e| {
            tracing::error!("Could not read the subnet list: {e}");
            Vec::new()
        });
    let mut saved = Saved::default();
    for (key, value) in rows {
        if key == LIST_KEY {
            let entries: Vec<String> = serde_json::from_str(&value).unwrap_or_default();
            saved.blocks = entries.iter().take(MAX_ENTRIES).filter_map(|e| parse_cidr(e).ok()).filter(|c| !c.is_reserved()).collect();
        } else {
            saved.max_hosts = value.trim().parse().ok();
        }
    }
    saved
}

pub async fn save(ctx: &AppContext, blocks: &[Cidr], max_hosts: Option<usize>) -> Result<(), sqlx::Error> {
    let list = Value::from(blocks.iter().map(Cidr::to_string).collect::<Vec<_>>()).to_string();
    let mut tx = ctx.pool.begin().await?;
    let upsert = "INSERT INTO system_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value";
    sqlx::query(upsert).bind(LIST_KEY).bind(list).execute(&mut *tx).await?;
    match max_hosts {
        Some(n) => sqlx::query(upsert).bind(MAX_HOSTS_KEY).bind(n.to_string()).execute(&mut *tx).await?,
        None => sqlx::query("DELETE FROM system_settings WHERE key = ?").bind(MAX_HOSTS_KEY).execute(&mut *tx).await?,
    };
    tx.commit().await
}

/// The plan of the saved list for this profile.
pub async fn current_plan(ctx: &AppContext) -> Plan {
    let saved = load(ctx).await;
    plan(&saved.blocks, effective_max_hosts(saved.max_hosts, ctx.settings.lite))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cidr(s: &str) -> Cidr {
        parse_cidr(s).unwrap()
    }

    fn list(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn parses_and_normalises_cidr() {
        assert_eq!(cidr("192.168.1.77/24").to_string(), "192.168.1.0/24");
        assert_eq!(cidr(" 10.20.0.0/16 ").to_string(), "10.20.0.0/16");
        assert_eq!(cidr("10.0.0.9/32").to_string(), "10.0.0.9/32");
        for bad in ["", "10.0.0.0", "10.0.0.0/", "10.0.0.0/33", "10.0.0.0/+8", "10.0.0/24", "10.0.0.256/24", "010.0.0.0/24", "a.b.c.d/24", "10.0.0.0/24/1", "10.0.0.0/ 24", "1234567890.0.0.0/24"] {
            assert_eq!(parse_cidr(bad), Err(EntryError::NotCidr), "{bad:?}");
        }
        assert_eq!(parse_cidr("10.0.0.0/15"), Err(EntryError::PrefixTooWide));
        assert_eq!(parse_cidr("10.0.0.0/8"), Err(EntryError::PrefixTooWide));
    }

    #[test]
    fn splits_into_slash_24_chunks_in_order() {
        let chunks = cidr("10.1.2.0/23").chunks();
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0], Chunk { label: "10.1.2.0/24".into(), prefix: "10.1.2.".into(), first: 1, last: 254 });
        assert_eq!(chunks[1].label, "10.1.3.0/24");
        assert_eq!(cidr("172.16.0.0/16").chunks().len(), 256);
        assert_eq!(cidr("172.16.0.0/16").chunks()[255].label, "172.16.255.0/24");
        let small = cidr("192.168.5.128/26").chunks();
        assert_eq!(small, vec![Chunk { label: "192.168.5.128/26".into(), prefix: "192.168.5.".into(), first: 129, last: 190 }]);
        assert_eq!(cidr("192.168.5.4/31").chunks()[0].host_count(), 2);
        assert_eq!(cidr("192.168.5.4/32").chunks()[0].host_count(), 1);
        assert_eq!(cidr("192.168.0.0/22").host_count(), 4 * 254);
    }

    #[test]
    fn chunk_contains_only_its_range() {
        let chunk = cidr("192.168.5.128/26").chunks().remove(0);
        assert!(chunk.contains("192.168.5.129"));
        assert!(chunk.contains("192.168.5.190"));
        for ip in ["192.168.5.128", "192.168.5.191", "192.168.5.1", "192.168.50.130", "192.168.5.", "192.168.5.1300", "192.168.5.+13"] {
            assert!(!chunk.contains(ip), "{ip}");
        }
        let legacy = Chunk { label: "x".into(), prefix: "10.0.0.".into(), first: 1, last: 254 };
        assert!(!legacy.contains("10.0.0.0") && !legacy.contains("10.0.0.255") && legacy.contains("10.0.0.10"));
    }

    #[test]
    fn private_public_and_reserved_ranges() {
        for private in ["10.0.0.0/16", "172.16.0.0/16", "172.31.255.0/24", "192.168.0.0/16"] {
            assert!(cidr(private).is_private(), "{private}");
        }
        for public in ["172.32.0.0/16", "8.8.8.0/24", "192.169.0.0/16", "100.64.0.0/16"] {
            assert!(!cidr(public).is_private(), "{public}");
        }
        for reserved in ["127.0.0.0/16", "169.254.0.0/16", "224.0.0.0/24", "255.255.255.255/32", "0.0.0.0/16", "240.0.0.0/16"] {
            assert!(cidr(reserved).is_reserved(), "{reserved}");
        }
        assert!(!cidr("10.0.0.0/16").is_reserved());
    }

    #[test]
    fn validation_codes_and_public_confirmation() {
        let errors = validate(&list(&["10.0.0.0/24", "nope", "10.0.0.0/8", "127.0.0.0/24", "8.8.8.0/24", "10.0.0.128/25"]), false, HARD_MAX_HOSTS).unwrap_err();
        let codes: Vec<&str> = errors.iter().map(|e| e["code"].as_str().unwrap()).collect();
        assert_eq!(codes, ["not_cidr", "prefix_too_wide", "reserved", "public_needs_confirm", "overlap"]);
        assert_eq!(errors[0]["entry"], "nope");
        // the Admin confirms the public block; a reserved one stays refused
        let ok = validate(&list(&["8.8.8.0/24", "10.0.0.0/24"]), true, HARD_MAX_HOSTS).unwrap();
        assert_eq!(ok, vec![cidr("8.8.8.0/24"), cidr("10.0.0.0/24")]);
        assert_eq!(validate(&list(&["127.0.0.0/24"]), true, HARD_MAX_HOSTS).unwrap_err()[0]["code"], "reserved");
        assert_eq!(validate(&[], false, MIN_HOSTS).unwrap(), vec![]);
    }

    #[test]
    fn caps_are_enforced() {
        // a /16 is 65,024 hosts: over every cap
        let over = validate(&list(&["10.9.0.0/16"]), false, HARD_MAX_HOSTS).unwrap_err();
        assert_eq!(over[0]["code"], "over_cap");
        assert_eq!(over[0]["hosts"], 65_024);
        assert!(validate(&list(&["10.9.0.0/18"]), false, HARD_MAX_HOSTS).is_ok());
        assert_eq!(validate(&list(&["10.9.0.0/18"]), false, LITE_MAX_HOSTS).unwrap_err()[0]["code"], "over_cap");
        let many: Vec<String> = (0..=MAX_ENTRIES).map(|i| format!("10.{i}.0.0/24")).collect();
        assert_eq!(validate(&many, false, HARD_MAX_HOSTS).unwrap_err()[0]["code"], "too_many_entries");

        assert_eq!(effective_max_hosts(None, false), DEFAULT_MAX_HOSTS);
        assert_eq!(effective_max_hosts(Some(1), false), MIN_HOSTS);
        assert_eq!(effective_max_hosts(Some(usize::MAX), false), HARD_MAX_HOSTS);
        assert_eq!(effective_max_hosts(Some(usize::MAX), true), LITE_MAX_HOSTS);
        assert!(LITE_MAX_HOSTS < HARD_MAX_HOSTS);
    }

    #[test]
    fn plan_keeps_list_order_and_stops_at_the_cap() {
        let blocks = [cidr("192.168.7.0/24"), cidr("10.0.0.0/23"), cidr("172.16.4.0/24")];
        let all = plan(&blocks, HARD_MAX_HOSTS);
        let labels: Vec<&str> = all.chunks.iter().map(|c| c.label.as_str()).collect();
        assert_eq!(labels, ["192.168.7.0/24", "10.0.0.0/24", "10.0.1.0/24", "172.16.4.0/24"]);
        assert_eq!((all.hosts, all.skipped), (4 * 254, 0));
        // the cap was lowered after saving: the run stops at the last chunk that fits
        let cut = plan(&blocks, 2 * 254 + 10);
        assert_eq!(cut.chunks.len(), 2);
        assert_eq!((cut.hosts, cut.skipped), (2 * 254, 2));
    }
}
