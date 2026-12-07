// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Device recognition rules brought by a customisation pack (session 19g, `recognition/*.json`):
//! the shape of `rules::CATEGORY_RULES` written as JSON, so TerraSource can teach one customer's
//! Omnia a particular device without a new program version. Data only: evidence keys + a pattern
//! -> a category of `iot::CATEGORIES` (and maybe a vendor name), with a weight like the built-in
//! rules. A label never decides an action alone.
//!
//! ```json
//! {"rules": [{"id": "acme_plc", "keys": [["upnp", "model_name"], ["http", "title"]],
//!             "pattern": "(?i)acme plc-?[0-9]+", "category": "industrial", "vendor": "ACME", "weight": 30}]}
//! ```
//!
//! The classifier uses them next to the built-in rules (`classify::probe_hits`), as `pack:<id>`.

use super::rules::{key_strength, NAME_KEYS};
use regex::{Regex, RegexBuilder};
use serde::Deserialize;
use std::sync::{Arc, Mutex, RwLock};

pub const MAX_RULES_PER_FILE: usize = 100;
const MAX_PATTERN_CHARS: usize = 256;
const MAX_REGEX_BYTES: usize = 64 * 1024;
const MAX_KEYS: usize = 16;
const MAX_ID_CHARS: usize = 48;
const MAX_VENDOR_CHARS: usize = 64;
/// The weight of the strongest built-in rule.
pub const MAX_WEIGHT: u32 = 40;
/// Distinct vendor names kept for the classifier (the names stay for the life of the process).
const MAX_VENDOR_NAMES: usize = 256;

/// Evidence keys a rule may read besides the brand keys: the mDNS service type.
const EXTRA_KEYS: &[(&str, &str)] = &[(super::evidence::MDNS, "service")];

pub struct PackRule {
    pub id: String,
    pub keys: Vec<(&'static str, &'static str)>,
    pub re: Regex,
    pub category: &'static str,
    pub vendor: Option<&'static str>,
    pub weight: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFile {
    rules: Vec<RawRule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRule {
    id: String,
    keys: Vec<(String, String)>,
    pattern: String,
    category: String,
    #[serde(default)]
    vendor: Option<String>,
    weight: u32,
}

fn valid_id(id: &str) -> bool {
    let mut chars = id.chars();
    chars.next().is_some_and(|c| c.is_ascii_lowercase())
        && id.len() <= MAX_ID_CHARS
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

fn static_key(source: &str, key: &str) -> Option<(&'static str, &'static str)> {
    if key_strength(source, key) == 0 {
        return None;
    }
    NAME_KEYS.iter().chain(EXTRA_KEYS).find(|(s, k)| *s == source && *k == key).copied()
}

static VENDORS: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());

/// A `'static` vendor name: a built-in brand, or one kept from an earlier pack, or a new one while
/// fewer than `MAX_VENDOR_NAMES` are kept (`None` past that: the rule keeps its category only).
fn vendor_name(name: &str) -> Option<&'static str> {
    if let Some((brand, _, _)) = super::rules::BRANDS.iter().find(|(b, _, _)| *b == name) {
        return Some(brand);
    }
    let mut kept = VENDORS.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(found) = kept.iter().find(|v| **v == name) {
        return Some(found);
    }
    if kept.len() >= MAX_VENDOR_NAMES {
        tracing::warn!("Recognition rules: vendor name not kept (more than {MAX_VENDOR_NAMES} names)");
        return None;
    }
    let leaked: &'static str = Box::leak(name.to_string().into_boxed_str());
    kept.push(leaked);
    Some(leaked)
}

fn checked(raw: RawRule) -> Result<(RawRule, Regex, &'static str, Vec<(&'static str, &'static str)>), &'static str> {
    if !valid_id(&raw.id) {
        return Err("bad_id");
    }
    if raw.keys.is_empty() || raw.keys.len() > MAX_KEYS {
        return Err("bad_keys");
    }
    let keys = raw.keys.iter().map(|(s, k)| static_key(s, k)).collect::<Option<Vec<_>>>().ok_or("bad_keys")?;
    if raw.pattern.is_empty() || raw.pattern.chars().count() > MAX_PATTERN_CHARS {
        return Err("bad_pattern");
    }
    let re = RegexBuilder::new(&raw.pattern).size_limit(MAX_REGEX_BYTES).dfa_size_limit(MAX_REGEX_BYTES).build().map_err(|_| "bad_pattern")?;
    let category = super::CATEGORIES.iter().copied().find(|c| *c == raw.category && *c != "unknown").ok_or("bad_category")?;
    if !(1..=MAX_WEIGHT).contains(&raw.weight) {
        return Err("bad_weight");
    }
    if let Some(v) = &raw.vendor {
        if v.trim() != v || v.is_empty() || v.chars().count() > MAX_VENDOR_CHARS || v.chars().any(char::is_control) {
            return Err("bad_vendor");
        }
    }
    Ok((raw, re, category, keys))
}

/// Checks a `recognition/*.json` file; the reason code of the first problem otherwise.
pub fn validate(bytes: &[u8]) -> Result<usize, &'static str> {
    let file: RawFile = serde_json::from_slice(bytes).map_err(|_| "bad_json")?;
    if file.rules.is_empty() || file.rules.len() > MAX_RULES_PER_FILE {
        return Err("too_many_entries");
    }
    let mut ids = std::collections::HashSet::new();
    for raw in file.rules {
        let (raw, ..) = checked(raw)?;
        if !ids.insert(raw.id) {
            return Err("duplicate_id");
        }
    }
    Ok(ids.len())
}

/// The rules of a checked file, ready for the classifier.
pub fn compile(bytes: &[u8]) -> Result<Vec<PackRule>, &'static str> {
    validate(bytes)?;
    let file: RawFile = serde_json::from_slice(bytes).map_err(|_| "bad_json")?;
    file.rules
        .into_iter()
        .map(|raw| {
            let (raw, re, category, keys) = checked(raw)?;
            let vendor = raw.vendor.as_deref().and_then(vendor_name);
            Ok(PackRule { id: raw.id, keys, re, category, vendor, weight: raw.weight })
        })
        .collect()
}

static ACTIVE: RwLock<Option<Arc<Vec<PackRule>>>> = RwLock::new(None);

/// Replaces the pack rules in use (the installed packs, `packs::reload`).
pub fn set_active(rules: Vec<PackRule>) {
    *ACTIVE.write().unwrap_or_else(|e| e.into_inner()) = (!rules.is_empty()).then(|| Arc::new(rules));
}

/// The pack rules in use (none without an installed pack).
pub fn active() -> Option<Arc<Vec<PackRule>>> {
    ACTIVE.read().unwrap_or_else(|e| e.into_inner()).clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_are_checked() {
        let good = br#"{"rules":[{"id":"acme_plc","keys":[["upnp","model_name"],["http","title"]],"pattern":"(?i)acme plc","category":"industrial","vendor":"ACME","weight":30}]}"#;
        assert_eq!(validate(good), Ok(1));
        let rules = compile(good).unwrap();
        assert_eq!((rules[0].category, rules[0].vendor), ("industrial", Some("ACME")));
        assert!(rules[0].re.is_match("ACME PLC-7"));
        for (bad, code) in [
            (r#"{"rules":[]}"#, "too_many_entries"),
            (r#"{"rules":[{"id":"x","keys":[["upnp","model_name"]],"pattern":"a","category":"industrial","weight":3,"exec":"rm"}]}"#, "bad_json"),
            (r#"{"rules":[{"id":"X","keys":[["upnp","model_name"]],"pattern":"a","category":"industrial","weight":3}]}"#, "bad_id"),
            (r#"{"rules":[{"id":"x","keys":[["shell","cmd"]],"pattern":"a","category":"industrial","weight":3}]}"#, "bad_keys"),
            (r#"{"rules":[{"id":"x","keys":[["upnp","model_name"]],"pattern":"(","category":"industrial","weight":3}]}"#, "bad_pattern"),
            (r#"{"rules":[{"id":"x","keys":[["upnp","model_name"]],"pattern":"a{1000}{1000}","category":"industrial","weight":3}]}"#, "bad_pattern"),
            (r#"{"rules":[{"id":"x","keys":[["upnp","model_name"]],"pattern":"a","category":"rocket","weight":3}]}"#, "bad_category"),
            (r#"{"rules":[{"id":"x","keys":[["upnp","model_name"]],"pattern":"a","category":"unknown","weight":3}]}"#, "bad_category"),
            (r#"{"rules":[{"id":"x","keys":[["upnp","model_name"]],"pattern":"a","category":"industrial","weight":99}]}"#, "bad_weight"),
            (r#"{"rules":[{"id":"x","keys":[["upnp","model_name"]],"pattern":"a","category":"industrial","weight":3,"vendor":" x"}]}"#, "bad_vendor"),
            (r#"{"rules":[{"id":"x","keys":[["upnp","model_name"]],"pattern":"a","category":"camera","weight":3},{"id":"x","keys":[["upnp","model_name"]],"pattern":"b","category":"camera","weight":3}]}"#, "duplicate_id"),
        ] {
            assert_eq!(validate(bad.as_bytes()), Err(code), "{bad}");
        }
    }
}
