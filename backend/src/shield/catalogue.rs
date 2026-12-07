// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! VP1: the Shield catalogue, fixed rules under `backend/rules/shield/` (built into the binary):
//! - `measures.json`: the temporary measures (id, kind, ports, https references); their texts
//!   are locale keys `shield.catalogue.<id>.title|why|side_effects` in the 5 languages;
//! - `cves.json`: measures for a CVE (KEV first);
//! - `products.json`: measures for a product (`vendor:product`, the vulnerability matcher's names);
//! - `services.json`: measures for a service by port/protocol (SMB, RDP, Telnet, Modbus...).
//!
//! The files are parsed strictly: unknown fields, unknown kinds, bad ports, non-https
//! references, duplicate ids and references to missing measures refuse the whole catalogue
//! (no measure is better than a wrong one). Rule text is built later only from these validated
//! values, never from device or feed text.

use super::{Measure, MeasureKind};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::OnceLock;

pub const MEASURES_JSON: &str = include_str!("../../rules/shield/measures.json");
pub const CVES_JSON: &str = include_str!("../../rules/shield/cves.json");
pub const PRODUCTS_JSON: &str = include_str!("../../rules/shield/products.json");
pub const SERVICES_JSON: &str = include_str!("../../rules/shield/services.json");

/// The measure every finding without a catalogue entry gets: watch it until it is patched.
pub const FALLBACK_MEASURE: &str = "generic_monitor";
/// Locale key prefix of the measure texts.
pub const TEXT_PREFIX: &str = "shield.catalogue";
/// The text parts every measure has in every locale.
pub const TEXT_PARTS: [&str; 3] = ["title", "why", "side_effects"];

const MAX_ID_LEN: usize = 48;
const MAX_PORTS: usize = 16;
const MAX_REFS: usize = 8;
const MAX_REF_LEN: usize = 300;
const MAX_MEASURES_PER_ENTRY: usize = 8;
const MAX_ENTRIES: usize = 2_000;

/// What a catalogue entry matches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "by", rename_all = "snake_case")]
pub enum Match {
    Cve { cve: String },
    Product { vendor: String, product: String },
    Service { id: String, proto: String, port: u16 },
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Entry {
    #[serde(rename = "match")]
    pub matches: Match,
    /// Measure ids, all present in the catalogue.
    pub measures: Vec<String>,
    pub refs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Catalogue {
    pub measures: Vec<Measure>,
    pub entries: Vec<Entry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMeasures {
    measures: Vec<RawMeasure>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMeasure {
    id: String,
    kind: String,
    ports: Vec<String>,
    refs: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEntries<T> {
    entries: Vec<T>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCve {
    cve: String,
    measures: Vec<String>,
    #[serde(default)]
    refs: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProduct {
    product: String,
    measures: Vec<String>,
    #[serde(default)]
    refs: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawService {
    id: String,
    port: String,
    measures: Vec<String>,
    #[serde(default)]
    refs: Vec<String>,
}

impl MeasureKind {
    pub fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "restrict_port" => Self::RestrictPort,
            "block_port" => Self::BlockPort,
            "disable_feature" => Self::DisableFeature,
            "segment" => Self::Segment,
            "monitor_only" => Self::MonitorOnly,
            _ => return None,
        })
    }

    /// Whether the measure is about who reaches its ports (it needs at least one).
    fn needs_ports(self) -> bool {
        matches!(self, Self::RestrictPort | Self::BlockPort | Self::Segment)
    }
}

fn valid_id(id: &str) -> bool {
    let b = id.as_bytes();
    (2..=MAX_ID_LEN).contains(&b.len()) && b[0].is_ascii_lowercase() && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

/// `tcp/445` → ("tcp", 445); the protocol is `tcp` or `udp`, the port 1-65535 without sign or zeros in front.
pub fn parse_port(text: &str) -> Result<(String, u16), String> {
    let (proto, port) = text.split_once('/').ok_or_else(|| format!("port {text:?}: expected tcp/N or udp/N"))?;
    if proto != "tcp" && proto != "udp" {
        return Err(format!("port {text:?}: protocol must be tcp or udp"));
    }
    let digits_ok = !port.is_empty() && port.len() <= 5 && port.bytes().all(|b| b.is_ascii_digit()) && !port.starts_with('0');
    let number = digits_ok.then(|| port.parse::<u16>().ok()).flatten().filter(|p| *p > 0);
    number.map(|p| (proto.to_string(), p)).ok_or_else(|| format!("port {text:?}: number must be 1-65535"))
}

/// An https reference with a host, no credentials, no spaces.
fn check_ref(text: &str) -> Result<(), String> {
    let bad = || Err(format!("reference {text:?}: must be an https URL"));
    if text.len() > MAX_REF_LEN || text.chars().any(|c| c.is_whitespace() || c.is_control()) || !text.starts_with("https://") {
        return bad();
    }
    match reqwest::Url::parse(text) {
        Ok(url) if url.scheme() == "https" && url.host_str().is_some_and(|h| !h.is_empty()) && url.username().is_empty() && url.password().is_none() => Ok(()),
        _ => bad(),
    }
}

fn check_refs(refs: &[String], required: bool, at: &str) -> Result<(), String> {
    if refs.len() > MAX_REFS || (required && refs.is_empty()) {
        return Err(format!("{at}: 1-{MAX_REFS} references needed"));
    }
    refs.iter().try_for_each(|r| check_ref(r).map_err(|e| format!("{at}: {e}")))
}

fn parse_measures(text: &str) -> Result<Vec<Measure>, String> {
    let raw: RawMeasures = serde_json::from_str(text).map_err(|e| format!("measures.json: {e}"))?;
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(raw.measures.len());
    for m in raw.measures {
        let at = format!("measure {:?}", m.id);
        if !valid_id(&m.id) || !seen.insert(m.id.clone()) {
            return Err(format!("{at}: id must be unique, [a-z][a-z0-9_]{{1,47}}"));
        }
        let kind = MeasureKind::parse(&m.kind).ok_or_else(|| format!("{at}: unknown kind {:?}", m.kind))?;
        if m.ports.len() > MAX_PORTS || (kind.needs_ports() && m.ports.is_empty()) {
            return Err(format!("{at}: ports missing or too many"));
        }
        let ports = m.ports.iter().map(|p| parse_port(p)).collect::<Result<Vec<_>, _>>().map_err(|e| format!("{at}: {e}"))?;
        if ports.iter().collect::<HashSet<_>>().len() != ports.len() {
            return Err(format!("{at}: duplicate port"));
        }
        check_refs(&m.refs, true, &at)?;
        out.push(Measure { text_key: format!("{TEXT_PREFIX}.{}", m.id), id: m.id, kind, ports, refs: m.refs });
    }
    if !out.iter().any(|m| m.id == FALLBACK_MEASURE) {
        return Err(format!("measures.json: the fallback measure {FALLBACK_MEASURE:?} is missing"));
    }
    Ok(out)
}

fn check_measure_list(list: &[String], known: &HashSet<&str>, at: &str) -> Result<(), String> {
    if list.is_empty() || list.len() > MAX_MEASURES_PER_ENTRY || list.iter().collect::<HashSet<_>>().len() != list.len() {
        return Err(format!("{at}: 1-{MAX_MEASURES_PER_ENTRY} different measures needed"));
    }
    match list.iter().find(|id| !known.contains(id.as_str())) {
        Some(id) => Err(format!("{at}: unknown measure {id:?}")),
        None => Ok(()),
    }
}

/// `vendor:product` in the lists' spelling (lower case, `[a-z0-9_.+-]`).
fn parse_product(text: &str) -> Option<(String, String)> {
    let ok = |s: &str| !s.is_empty() && s.len() <= 100 && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_.+-".contains(&b));
    let (vendor, product) = text.split_once(':')?;
    (ok(vendor) && ok(product)).then(|| (vendor.to_string(), product.to_string()))
}

/// Parses and validates the four files; any error refuses the whole catalogue.
pub fn parse(measures: &str, cves: &str, products: &str, services: &str) -> Result<Catalogue, String> {
    let measures = parse_measures(measures)?;
    let known: HashSet<&str> = measures.iter().map(|m| m.id.as_str()).collect();
    let mut entries = Vec::new();
    let mut keys = HashSet::new();
    let mut add = |matches: Match, list: Vec<String>, refs: Vec<String>, at: String| -> Result<(), String> {
        check_measure_list(&list, &known, &at)?;
        check_refs(&refs, false, &at)?;
        let key = match &matches {
            Match::Cve { cve } => format!("cve:{cve}"),
            Match::Product { vendor, product } => format!("product:{vendor}:{product}"),
            Match::Service { id, .. } => format!("service:{id}"),
        };
        if !keys.insert(key) || entries.len() >= MAX_ENTRIES {
            return Err(format!("{at}: duplicate entry or too many entries"));
        }
        entries.push(Entry { matches, measures: list, refs });
        Ok(())
    };
    let raw: RawEntries<RawCve> = serde_json::from_str(cves).map_err(|e| format!("cves.json: {e}"))?;
    for e in raw.entries {
        let at = format!("cve {:?}", e.cve);
        // canonical spelling only, so lookups need no second form
        let cve = crate::threat_news::relevance::cve_key(&e.cve).filter(|c| *c == e.cve).ok_or_else(|| format!("{at}: not a CVE id"))?;
        add(Match::Cve { cve }, e.measures, e.refs, at)?;
    }
    let raw: RawEntries<RawProduct> = serde_json::from_str(products).map_err(|e| format!("products.json: {e}"))?;
    for e in raw.entries {
        let at = format!("product {:?}", e.product);
        let (vendor, product) = parse_product(&e.product).ok_or_else(|| format!("{at}: expected vendor:product"))?;
        add(Match::Product { vendor, product }, e.measures, e.refs, at)?;
    }
    let raw: RawEntries<RawService> = serde_json::from_str(services).map_err(|e| format!("services.json: {e}"))?;
    let mut service_ports = HashSet::new();
    for e in raw.entries {
        let at = format!("service {:?}", e.id);
        if !valid_id(&e.id) {
            return Err(format!("{at}: bad id"));
        }
        let (proto, port) = parse_port(&e.port).map_err(|err| format!("{at}: {err}"))?;
        if !service_ports.insert((proto.clone(), port)) {
            return Err(format!("{at}: port listed twice"));
        }
        add(Match::Service { id: e.id, proto, port }, e.measures, e.refs, at)?;
    }
    Ok(Catalogue { measures, entries })
}

/// The built-in catalogue, parsed once. An error is logged and keeps the Shield empty.
pub fn builtin() -> Result<&'static Catalogue, &'static str> {
    static CATALOGUE: OnceLock<Result<Catalogue, String>> = OnceLock::new();
    CATALOGUE
        .get_or_init(|| {
            let parsed = parse(MEASURES_JSON, CVES_JSON, PRODUCTS_JSON, SERVICES_JSON);
            if let Err(e) = &parsed {
                tracing::error!("Shield catalogue refused: {e}");
            }
            parsed
        })
        .as_ref()
        .map_err(String::as_str)
}

impl Catalogue {
    pub fn measure(&self, id: &str) -> Option<&Measure> {
        self.measures.iter().find(|m| m.id == id)
    }

    fn collect<S: AsRef<str>>(&self, ids: impl IntoIterator<Item = S>, out: &mut Vec<Measure>) {
        for id in ids {
            if let Some(m) = self.measure(id.as_ref()) {
                if !out.iter().any(|o| o.id == m.id) {
                    out.push(m.clone());
                }
            }
        }
    }

    /// The measures for a finding: its CVE's entry first, then its product's (`vendor product`
    /// as `vuln_findings.product` stores it); the fallback when the catalogue has neither.
    pub fn measures_for(&self, cve: &str, product: &str) -> Vec<Measure> {
        let (vendor, name) = product.trim().split_once(' ').unwrap_or((product.trim(), ""));
        let mut out = Vec::new();
        for entry in &self.entries {
            if matches!(&entry.matches, Match::Cve { cve: c } if c == cve) {
                self.collect(entry.measures.iter(), &mut out);
            }
        }
        for entry in &self.entries {
            if matches!(&entry.matches, Match::Product { vendor: v, product: p } if v == vendor && p == name) {
                self.collect(entry.measures.iter(), &mut out);
            }
        }
        if out.is_empty() {
            self.collect([FALLBACK_MEASURE], &mut out);
        }
        out
    }

    /// The measures for a service seen on `proto/port` (the by-port entries).
    pub fn measures_for_port(&self, proto: &str, port: u16) -> Vec<Measure> {
        let mut out = Vec::new();
        for entry in &self.entries {
            if matches!(&entry.matches, Match::Service { proto: p, port: n, .. } if p == proto && *n == port) {
                self.collect(entry.measures.iter(), &mut out);
            }
        }
        out
    }
}
