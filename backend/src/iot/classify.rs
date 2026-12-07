// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Evidence in `iot_observations` (plus the weak OUI vendor and hostname of the last LAN scan) ->
//! category, vendor, model, firmware and confidence in `iot_devices`, by the fixed tables of `rules`.
//!
//! The classification is a label, never an action: it does not touch `Asset_Hardware` (the type of
//! a registered device stays what a person set). For a device still waiting in a `new_device_triage`
//! proposal it adds the category as a suggestion (`iot_category`, and `suggested_type` when an
//! inventory type fits and the scanner had none); the register handler still accepts only its own
//! fixed list of types.
//!
//! Medical devices (session 19b) rarely answer a probe, and none is sent inside medical networks:
//! a device of the last LAN scan without any observation still gets a row when its weak evidence
//! (the OUI of a medical maker, maybe a hostname) says `medical`. Industrial devices (session 19e)
//! the same way, for the same reason (industrial networks), with `industrial`. No other category
//! is given from the weak evidence alone.
//!
//! The SNMP identity of a device an Admin monitors (`snmp_devices.sys_descr`, `sys_object_id`,
//! read by the SNMP poller, never by the classifier) counts as what the device says about itself:
//! a scanned device with such an identity gets a row whatever its category.

use super::rules::{self, Field, BRAND_WEIGHT, BRAND_WEIGHT_HOSTNAME, BRAND_WEIGHT_OUI, COMPILED, FIELD_RULES, INDUSTRIAL, MEDICAL, PORT_RULES, SNMP, WEAK_CAP, WEAK_HOSTNAME, WEAK_OUI};
use super::{db, evidence, is_iot_category};
use crate::context::AppContext;
use serde::Serialize;
use serde_json::Value;
use sqlx::SqlitePool;
use std::collections::{BTreeMap, HashMap, HashSet};

/// Devices classified per run at most (64 observations each).
const MAX_DEVICES: i64 = 4096;
/// Largest `devices_json` of a LAN scan read for the weak evidence.
const MAX_SCAN_JSON_BYTES: usize = 2 << 20;
/// Characters of an evidence value kept in `evidence_json`.
const MAX_SHOWN_VALUE: usize = 128;
/// Characters of a vendor or model name.
const MAX_NAME_CHARS: usize = 64;

/// One stored probe answer.
#[derive(Debug, Clone, PartialEq)]
pub struct Observation {
    pub source: String,
    pub key: String,
    pub value: String,
}

impl Observation {
    pub fn new(source: &str, key: &str, value: &str) -> Self {
        Self { source: source.into(), key: key.into(), value: evidence::clean(value) }
    }
}

/// The weak evidence: what the OUI table and the last scan's hostname say.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Weak {
    pub oui_vendor: String,
    pub hostname: String,
}

/// One piece of evidence that counted, as listed in `evidence_json`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Used {
    pub source: String,
    pub key: String,
    pub value: String,
    pub rule: String,
    pub weight: u32,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Classification {
    pub category: &'static str,
    pub vendor: String,
    pub model: String,
    pub firmware: String,
    pub confidence: u32,
    pub is_iot: bool,
    pub evidence: Vec<Used>,
}

struct Hit<'a> {
    rule: String,
    source: &'a str,
    key: &'a str,
    value: &'a str,
    vendor: Option<&'static str>,
    category: Option<&'static str>,
    vendor_weight: u32,
    category_weight: u32,
    /// Weight that counts whatever the result (a model or firmware was reported).
    plain_weight: u32,
    weak: bool,
    /// Where a brand name was found in `value` (brand hits only).
    span: Option<(usize, usize)>,
}

impl<'a> Hit<'a> {
    fn new(rule: String, source: &'a str, key: &'a str, value: &'a str) -> Self {
        Hit { rule, source, key, value, vendor: None, category: None, vendor_weight: 0, category_weight: 0, plain_weight: 0, weak: false, span: None }
    }
}

fn pct(weight: u32, strength: u32) -> u32 {
    weight * strength / 100
}

fn cut(text: &str, max: usize) -> String {
    text.chars().take(max).collect::<String>().trim().to_string()
}

/// The strongest (key strength) observation among `keys` whose value matches `re`.
fn strongest<'a>(obs: &'a [Observation], keys: &[(&str, &str)], re: &regex::Regex) -> Option<(&'a Observation, u32)> {
    obs.iter()
        .filter(|o| keys.iter().any(|(s, k)| o.source == *s && o.key == *k))
        .filter(|o| re.is_match(&o.value))
        .map(|o| (o, rules::key_strength(&o.source, &o.key)))
        .max_by_key(|(_, strength)| *strength)
}

fn probe_hits(obs: &[Observation]) -> Vec<Hit<'_>> {
    let mut hits = Vec::new();
    for (brand, re, implied) in &COMPILED.brands {
        if let Some((o, strength)) = strongest(obs, rules::NAME_KEYS, re) {
            let weight = pct(BRAND_WEIGHT, strength);
            let mut hit = Hit::new(format!("brand:{brand}"), &o.source, &o.key, &o.value);
            hit.span = re.find(&o.value).map(|m| (m.start(), m.end()));
            hit.vendor = Some(*brand);
            hit.vendor_weight = weight;
            hit.category = *implied;
            hit.category_weight = if implied.is_some() { weight / 2 } else { 0 };
            hits.push(hit);
        }
    }
    for (rule, re) in &COMPILED.categories {
        if let Some((o, strength)) = strongest(obs, rule.keys, re) {
            let weight = pct(rule.weight, strength);
            let mut hit = Hit::new(rule.id.to_string(), &o.source, &o.key, &o.value);
            hit.category = Some(rule.category);
            hit.category_weight = weight;
            hit.vendor = rule.vendor;
            hit.vendor_weight = if rule.vendor.is_some() { weight } else { 0 };
            hits.push(hit);
        }
    }
    // rules of the installed customisation packs (session 19g), the same way
    for rule in super::pack_rules::active().iter().flat_map(|rules| rules.iter()) {
        if let Some((o, strength)) = strongest(obs, &rule.keys, &rule.re) {
            let weight = pct(rule.weight, strength);
            let mut hit = Hit::new(format!("pack:{}", rule.id), &o.source, &o.key, &o.value);
            hit.category = Some(rule.category);
            hit.category_weight = weight;
            hit.vendor = rule.vendor;
            hit.vendor_weight = if rule.vendor.is_some() { weight } else { 0 };
            hits.push(hit);
        }
    }
    // the maker an SNMP sysObjectID names (its enterprise number)
    if let Some(o) = obs.iter().find(|o| o.source == SNMP && o.key == "sys_object_id") {
        if let Some((brand, implied)) = rules::snmp_enterprise_brand(&o.value).and_then(|b| rules::BRANDS.iter().find(|(name, _, _)| *name == b)).map(|(n, _, c)| (*n, *c)) {
            let mut hit = Hit::new(format!("snmp_enterprise:{brand}"), &o.source, &o.key, &o.value);
            hit.vendor = Some(brand);
            hit.vendor_weight = BRAND_WEIGHT;
            hit.category = implied;
            hit.category_weight = if implied.is_some() { BRAND_WEIGHT / 2 } else { 0 };
            hits.push(hit);
        }
    }
    for &(port, category, weight) in PORT_RULES {
        let key = format!("port.{port}");
        if let Some(o) = obs.iter().find(|o| o.source == evidence::PORTS && o.key == key && o.value == "open") {
            let mut hit = Hit::new(format!("port_{port}"), &o.source, &o.key, &o.value);
            hit.category = Some(category);
            hit.category_weight = weight;
            hits.push(hit);
        }
    }
    hits
}

fn weak_hits<'a>(weak: &'a Weak) -> Vec<Hit<'a>> {
    let mut hits = Vec::new();
    for (source, value, weight) in [(WEAK_OUI, weak.oui_vendor.as_str(), BRAND_WEIGHT_OUI), (WEAK_HOSTNAME, weak.hostname.as_str(), BRAND_WEIGHT_HOSTNAME)] {
        if value.is_empty() {
            continue;
        }
        for (brand, re, implied) in &COMPILED.brands {
            if let Some(found) = re.find(value) {
                let mut hit = Hit::new(format!("brand:{brand}"), source, source, value);
                hit.span = Some((found.start(), found.end()));
                hit.vendor = Some(*brand);
                hit.vendor_weight = weight;
                hit.category = *implied;
                hit.category_weight = match implied {
                    Some(c) if *c == MEDICAL && source == WEAK_OUI => rules::MEDICAL_OUI_CATEGORY_WEIGHT,
                    Some(c) if *c == INDUSTRIAL && source == WEAK_OUI => rules::INDUSTRIAL_OUI_CATEGORY_WEIGHT,
                    Some(_) => weight / 2,
                    None => 0,
                };
                hit.weak = true;
                hits.push(hit);
            }
        }
    }
    if !weak.hostname.is_empty() {
        // product words only (`name_*` rules), never device types or banners
        for (rule, re) in COMPILED.categories.iter().filter(|(r, _)| r.id.starts_with("name_")) {
            if re.is_match(&weak.hostname) {
                let mut hit = Hit::new(rule.id.to_string(), WEAK_HOSTNAME, WEAK_HOSTNAME, &weak.hostname);
                hit.category = Some(rule.category);
                hit.category_weight = rules::HOSTNAME_CATEGORY_WEIGHT;
                hit.weak = true;
                hits.push(hit);
            }
        }
        // one hit however many medical words the name holds: a hostname alone never makes the category
        if COMPILED.medical_hostname.as_ref().is_some_and(|re| re.is_match(&weak.hostname)) {
            let mut hit = Hit::new("hostname_medical".into(), WEAK_HOSTNAME, WEAK_HOSTNAME, &weak.hostname);
            hit.category = Some(MEDICAL);
            hit.category_weight = rules::HOSTNAME_CATEGORY_WEIGHT;
            hit.weak = true;
            hits.push(hit);
        }
        // the same for factory names (`PLC-L3`, `SIMATIC-S7-1500`): one weak hit, never the category alone
        if COMPILED.industrial_hostname.as_ref().is_some_and(|re| re.is_match(&weak.hostname)) {
            let mut hit = Hit::new("hostname_industrial".into(), WEAK_HOSTNAME, WEAK_HOSTNAME, &weak.hostname);
            hit.category = Some(INDUSTRIAL);
            hit.category_weight = rules::HOSTNAME_CATEGORY_WEIGHT;
            hit.weak = true;
            hits.push(hit);
        }
    }
    hits
}

/// A brand whose name lies inside a longer brand name found in the same text is dropped:
/// "Canon Medical Systems" is Canon Medical, not also the printer maker Canon.
fn drop_shadowed_brands<'a>(hits: &mut Vec<Hit<'a>>) {
    let spans: Vec<(&'a str, usize, usize)> = hits.iter().filter_map(|h| h.span.map(|(start, end)| (h.value, start, end))).collect();
    hits.retain(|h| !h.span.is_some_and(|(start, end)| spans.iter().any(|&(value, s, e)| value == h.value && s <= start && end <= e && e - s > end - start)));
}

/// The value of the first `(source, key)` of `field` present, with the rule's weight.
fn field_value<'a>(obs: &'a [Observation], field: Field) -> Option<(&'a Observation, u32)> {
    FIELD_RULES
        .iter()
        .filter(|(_, _, f, _)| *f == field)
        .find_map(|(s, k, _, w)| obs.iter().find(|o| o.source == *s && o.key == *k && !o.value.is_empty()).map(|o| (o, *w)))
}

fn value_of<'a>(obs: &'a [Observation], source: &str, key: &str) -> Option<&'a str> {
    obs.iter().find(|o| o.source == source && o.key == key).map(|o| o.value.as_str()).filter(|v| !v.is_empty())
}

/// The highest score; ties go to the first in `order`.
fn winner<'a>(scores: &BTreeMap<&'a str, u32>, order: &[&'a str]) -> Option<(&'a str, u32)> {
    order.iter().filter_map(|c| scores.get(c).map(|s| (*c, *s))).fold(None, |best, (c, s)| match best {
        Some((_, b)) if b >= s => best,
        _ => Some((c, s)),
    })
}

/// The fixed-rule classification of one device.
pub fn classify(obs: &[Observation], weak: &Weak) -> Classification {
    let mut hits = probe_hits(obs);
    hits.extend(weak_hits(weak));
    drop_shadowed_brands(&mut hits);
    let model_hit = field_value(obs, Field::Model);
    let firmware_hit = field_value(obs, Field::Firmware);
    for (found, name) in [(model_hit, "model"), (firmware_hit, "firmware")] {
        if let Some((o, weight)) = found {
            let mut hit = Hit::new(name.into(), &o.source, &o.key, &o.value);
            hit.plain_weight = weight;
            hits.push(hit);
        }
    }

    let mut category_scores: BTreeMap<&str, u32> = BTreeMap::new();
    let mut vendor_scores: BTreeMap<&str, u32> = BTreeMap::new();
    let mut vendor_order: Vec<&str> = Vec::new();
    for hit in &hits {
        if let Some(c) = hit.category {
            *category_scores.entry(c).or_default() += hit.category_weight;
        }
        if let Some(v) = hit.vendor {
            *vendor_scores.entry(v).or_default() += hit.vendor_weight;
            if !vendor_order.contains(&v) {
                vendor_order.push(v);
            }
        }
    }
    let category = winner(&category_scores, &super::CATEGORIES).filter(|(_, s)| *s >= rules::MIN_CATEGORY_SCORE).map_or("unknown", |(c, _)| c);
    let vendor = winner(&vendor_scores, &vendor_order).filter(|(_, s)| *s > 0).map(|(v, _)| v);

    let (mut strong, mut weak_sum) = (0u32, 0u32);
    let mut used = Vec::new();
    for hit in &hits {
        let v_part = if hit.vendor.is_some() && hit.vendor == vendor { hit.vendor_weight } else { 0 };
        let c_part = if hit.category == Some(category) && category != "unknown" { hit.category_weight } else { 0 };
        let weight = v_part.max(c_part).max(hit.plain_weight);
        if weight == 0 {
            continue;
        }
        if hit.weak {
            weak_sum += weight;
        } else {
            strong += weight;
        }
        used.push(Used { source: hit.source.into(), key: hit.key.into(), value: cut(hit.value, MAX_SHOWN_VALUE), rule: hit.rule.clone(), weight });
    }
    let confidence = (strong + weak_sum.min(WEAK_CAP)).min(100);

    let vendor = match vendor {
        Some(v) => v.to_string(),
        // no known brand: the manufacturer the device names, as it names it
        None => value_of(obs, evidence::UPNP, "manufacturer").or_else(|| value_of(obs, evidence::MDNS, "manufacturer")).map(|m| cut(m, MAX_NAME_CHARS)).unwrap_or_default(),
    };
    let model = model_hit
        .map(|(o, _)| {
            let number = (o.key == "model_name").then(|| value_of(obs, evidence::UPNP, "model_number")).flatten();
            match number {
                Some(n) if !o.value.to_lowercase().contains(&n.to_lowercase()) => format!("{} {n}", o.value),
                _ => o.value.clone(),
            }
        })
        .map(|m| cut(&m, MAX_NAME_CHARS))
        .unwrap_or_default();
    let firmware = firmware_hit.map(|(o, _)| cut(&o.value, MAX_NAME_CHARS)).unwrap_or_default();
    Classification { category, is_iot: is_iot_category(category), vendor, model, firmware, confidence, evidence: used }
}

/// A device of the latest LAN scan: its address and the weak evidence about it.
struct Scanned {
    ip: String,
    weak: Weak,
    /// The Omnia server itself: never a candidate.
    own_server: bool,
}

/// The devices of the latest LAN scan by MAC (upper case); empty when there is none.
async fn last_scan(pool: &SqlitePool) -> BTreeMap<String, Scanned> {
    let json: Option<String> = sqlx::query_scalar("SELECT devices_json FROM lan_scan_history ORDER BY id DESC LIMIT 1").fetch_optional(pool).await.ok().flatten();
    let Some(json) = json.filter(|j| j.len() <= MAX_SCAN_JSON_BYTES) else {
        return BTreeMap::new();
    };
    let devices: Vec<Value> = serde_json::from_str(&json).unwrap_or_default();
    devices
        .iter()
        .filter_map(|d| {
            let mac = d["mac_address"].as_str()?.trim().to_uppercase();
            let text = |k: &str| cut(&evidence::clean(d[k].as_str().unwrap_or("")), MAX_SHOWN_VALUE);
            let scanned = Scanned { ip: text("ip_address"), weak: Weak { oui_vendor: text("vendor"), hostname: text("hostname") }, own_server: d["is_host_server"].as_bool().unwrap_or(false) };
            Some((mac, scanned))
        })
        .collect()
}

/// The scanned devices without any observation that the weak evidence calls medical or
/// industrial, that have an SNMP identity which says what they are, or that already have a row
/// from an earlier run (kept up to date, whatever they are now).
fn without_observations<'a>(
    scan: &'a BTreeMap<String, Scanned>,
    observed: &BTreeMap<String, (String, Vec<Observation>)>,
    stored: &HashMap<String, Stored>,
    snmp: &HashMap<String, Vec<Observation>>,
) -> Vec<(&'a String, &'a Scanned, Classification)> {
    scan.iter()
        .filter(|(mac, seen)| !seen.own_server && !observed.contains_key(*mac) && super::probe::normalize_mac(mac).as_deref() == Some(mac.as_str()))
        .map(|(mac, seen)| (mac, seen, classify(snmp.get(&seen.ip).map_or(&[][..], Vec::as_slice), &seen.weak)))
        .filter(|(mac, _, c)| {
            let self_described = c.category != "unknown" && c.evidence.iter().any(|used| used.source == SNMP);
            rules::OUI_ONLY_CATEGORIES.contains(&c.category) || self_described || stored.contains_key(*mac)
        })
        .take(MAX_DEVICES as usize)
        .collect()
}

/// Longest SNMP identity text read.
const MAX_SNMP_TEXT: usize = 256;

/// The SNMP identity of the monitored devices by address, as observations of source `snmp`
/// (empty while the SNMP tables do not exist). sysDescr is device text: cleaned and capped.
async fn snmp_identities(pool: &SqlitePool) -> HashMap<String, Vec<Observation>> {
    let rows: Vec<(String, String, String)> =
        sqlx::query_as("SELECT ip, sys_descr, sys_object_id FROM snmp_devices WHERE sys_descr != '' OR sys_object_id != ''").fetch_all(pool).await.unwrap_or_default();
    rows.into_iter()
        .map(|(ip, descr, object_id)| {
            let obs: Vec<Observation> = [("sys_descr", descr), ("sys_object_id", object_id)]
                .into_iter()
                .filter(|(_, v)| !v.trim().is_empty())
                .map(|(key, value)| Observation::new(SNMP, key, &cut(&value, MAX_SNMP_TEXT)))
                .collect();
            (ip.trim().to_string(), obs)
        })
        .collect()
}

/// `Asset_Hardware` ids by MAC (upper case); empty when the table is not readable.
async fn registered(pool: &SqlitePool) -> HashMap<String, i64> {
    let rows: Vec<(i64, Option<String>)> = sqlx::query_as("SELECT ID, MAC_Address FROM Asset_Hardware").fetch_all(pool).await.unwrap_or_default();
    rows.into_iter().filter_map(|(id, mac)| mac.map(|m| (m.trim().to_uppercase(), id))).collect()
}

/// What `iot_devices` holds about a device: ip, category, vendor, model, firmware, confidence, asset.
type Stored = (String, String, String, String, String, i64, Option<i64>);

/// The inventory type a category may suggest (only types the triage handler accepts): a label or
/// multifunction printer only when its kind says so, any other printer the generic one.
fn inventory_type(category: &str, kind: Option<&str>) -> Option<&'static str> {
    match (category, kind) {
        ("router_ap", _) => Some("Access Point"),
        ("phone_tablet", _) => Some("Smartphone"),
        ("printer", Some("label_printer")) => Some("Stampante Etichette"),
        ("printer", Some("multifunction_printer")) => Some("Stampante Multifunzione"),
        ("printer", _) => Some(crate::hardware_triage::catalogue::GENERIC_PRINTER),
        _ => None,
    }
}

/// Adds the category (and the kind, the catalogue key of session 19e) to the open registration
/// proposal of `mac`, if any (a suggestion only).
async fn suggest_to_triage(pool: &SqlitePool, mac: &str, c: &Classification) {
    let evidence_json = serde_json::to_string(&c.evidence).unwrap_or_else(|_| "[]".into());
    let kind = super::kinds::kind(c.category, &c.vendor, &c.model, &evidence_json);
    let result = sqlx::query(
        "UPDATE automation_log SET details_json = json_set(details_json, '$.iot_category', ?, '$.iot_confidence', ?, '$.iot_kind', ?, \
         '$.suggested_type', COALESCE(json_extract(details_json, '$.suggested_type'), ?)) \
         WHERE activity = ? AND action = ? AND target = ? AND status IN ('proposed', 'awaiting_confirmation') AND json_valid(details_json)",
    )
    .bind(c.category)
    .bind(c.confidence)
    .bind(kind)
    .bind(inventory_type(c.category, kind))
    .bind(crate::device_triage::ACTIVITY)
    .bind(crate::device_triage::ACTION)
    .bind(mac.to_uppercase())
    .execute(pool)
    .await;
    if let Err(e) = result {
        if !e.to_string().contains("no such table") {
            tracing::warn!("IoT: triage proposal of {mac} not updated: {e}");
        }
    }
}

/// Writes one classification into `iot_devices`; true when the row is new or differs from `stored`.
async fn store(tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>, stored: &HashMap<String, Stored>, mac: &str, ip: &str, c: &Classification, asset_id: Option<i64>, now: &str) -> Result<bool, sqlx::Error> {
    let row: Stored = (ip.to_string(), c.category.to_string(), c.vendor.clone(), c.model.clone(), c.firmware.clone(), c.confidence as i64, asset_id);
    let evidence_json = serde_json::to_string(&c.evidence).unwrap_or_else(|_| "[]".into());
    // the classifier's own verdict always goes to auto_*; `category`/`is_iot` (what every reader
    // uses) take it only while no person decided (session 19h B, `super::manual`)
    sqlx::query(
        "INSERT INTO iot_devices (mac, ip, category, vendor, model, firmware, confidence, is_iot, evidence_json, first_seen, last_classified, asset_id, \
         auto_category, auto_is_iot) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (mac) DO UPDATE SET ip = excluded.ip, \
         category = COALESCE(iot_devices.manual_category, excluded.category), vendor = excluded.vendor, model = excluded.model, \
         firmware = excluded.firmware, confidence = excluded.confidence, is_iot = COALESCE(iot_devices.manual_is_iot, excluded.is_iot), \
         evidence_json = excluded.evidence_json, last_classified = excluded.last_classified, asset_id = excluded.asset_id, \
         auto_category = excluded.auto_category, auto_is_iot = excluded.auto_is_iot",
    )
    .bind(mac)
    .bind(ip)
    .bind(c.category)
    .bind(&c.vendor)
    .bind(&c.model)
    .bind(&c.firmware)
    .bind(c.confidence)
    .bind(c.is_iot)
    .bind(evidence_json)
    .bind(now)
    .bind(now)
    .bind(asset_id)
    .bind(c.category)
    .bind(c.is_iot)
    .execute(&mut **tx)
    .await?;
    Ok(stored.get(mac) != Some(&row))
}

/// Classifies every device with observations, and the medical devices of the last scan without
/// any, and returns the MACs whose row changed (new, or a different ip, category, vendor, model,
/// firmware, confidence or registered asset).
pub async fn classify_changed(pool: &SqlitePool) -> Result<Vec<String>, sqlx::Error> {
    let present = db::schema_present(pool).await?;
    let scan = last_scan(pool).await;
    let mut devices: BTreeMap<String, (String, Vec<Observation>)> = BTreeMap::new();
    let mut stored: HashMap<String, Stored> = HashMap::new();
    // devices whose verdict a person gave: never proposed to the triage again
    let mut manual: HashSet<String> = HashSet::new();
    if present {
        db::ensure_manual_columns(pool).await?;
        let rows: Vec<(String, String, String, String, String)> = sqlx::query_as(
            "SELECT mac, ip, source, key, value FROM iot_observations WHERE mac IN \
             (SELECT DISTINCT mac FROM iot_observations ORDER BY mac LIMIT ?) ORDER BY mac, observed_at DESC, rowid DESC",
        )
        .bind(MAX_DEVICES)
        .fetch_all(pool)
        .await?;
        for (mac, ip, source, key, value) in rows {
            // the newest observation comes first: its address is the device's current one
            let entry = devices.entry(mac).or_insert_with(|| (ip, Vec::new()));
            entry.1.push(Observation { source, key, value });
        }
        // the classifier compares with its own last verdict, not with the person's
        let rows = sqlx::query_as::<_, (String, String, String, String, String, String, i64, Option<i64>, bool)>(
            "SELECT mac, ip, COALESCE(auto_category, category), vendor, model, firmware, confidence, asset_id, manual_category IS NOT NULL FROM iot_devices",
        )
        .fetch_all(pool)
        .await?;
        for (mac, ip, c, v, m, f, conf, asset, by_hand) in rows {
            if by_hand {
                manual.insert(mac.clone());
            }
            stored.insert(mac, (ip, c, v, m, f, conf, asset));
        }
    }
    let snmp = snmp_identities(pool).await;
    let unobserved = without_observations(&scan, &devices, &stored, &snmp);
    if !present {
        // nothing was ever probed: the tables are needed only for a medical or industrial device of the scan
        if unobserved.is_empty() {
            return Ok(Vec::new());
        }
        db::ensure_manual_columns(pool).await?;
    }
    let assets = registered(pool).await;
    let now = crate::util_time::now_iso();
    let mut changed = Vec::new();
    let mut suggestions = Vec::new();
    let mut tx = pool.begin().await?;
    let no_weak = Weak::default();
    let observed = devices.iter().map(|(mac, (ip, obs))| {
        let weak = scan.get(&mac.to_uppercase()).map_or(&no_weak, |seen| &seen.weak);
        let c = match snmp.get(ip) {
            Some(identity) => classify(&[obs.as_slice(), identity.as_slice()].concat(), weak),
            None => classify(obs, weak),
        };
        (mac, ip, c)
    });
    for (mac, ip, c) in observed.chain(unobserved.into_iter().map(|(mac, seen, c)| (mac, &seen.ip, c))) {
        let asset_id = assets.get(&mac.to_uppercase()).copied();
        if store(&mut tx, &stored, mac, ip, &c, asset_id, &now).await? {
            changed.push(mac.clone());
            if asset_id.is_none() && c.category != "unknown" && !manual.contains(mac) {
                suggestions.push((mac.clone(), c));
            }
        }
    }
    tx.commit().await?;
    for (mac, c) in &suggestions {
        suggest_to_triage(pool, mac, c).await;
    }
    Ok(changed)
}

/// The kind of a device labelled `medical` (`rules::MEDICAL_KINDS`), from what is stored about it:
/// its model, the names that counted as evidence and its vendor. `None` for every other category.
pub fn medical_kind(category: &str, vendor: &str, model: &str, evidence_json: &str) -> Option<&'static str> {
    if category != MEDICAL {
        return None;
    }
    let evidence: Vec<Value> = serde_json::from_str(evidence_json).unwrap_or_default();
    let mut texts = vec![model];
    texts.extend(evidence.iter().filter_map(|used| used["value"].as_str()));
    texts.push(vendor);
    rules::medical_kind(&texts)
}

/// What the fixed rules recognised at one address (the fingerprint of the device form, session 19e).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Recognised {
    pub category: String,
    pub kind: Option<&'static str>,
    pub sector: Option<&'static str>,
    pub vendor: String,
    pub model: String,
    pub confidence: i64,
    pub evidence: Value,
}

/// The stored classification of the device at `ip`, or, when there is none, the classification
/// of the device the last LAN scan saw there from its weak evidence and SNMP identity. `None`
/// when nothing is known or nothing was recognised. Opens no connection.
pub async fn recognised_at(pool: &SqlitePool, ip: &str) -> Option<Recognised> {
    type Row = (String, String, String, i64, String);
    let stored: Option<Row> = if db::schema_present(pool).await.unwrap_or(false) {
        sqlx::query_as("SELECT category, vendor, model, confidence, evidence_json FROM iot_devices WHERE ip = ? ORDER BY last_classified DESC LIMIT 1")
            .bind(ip)
            .fetch_optional(pool)
            .await
            .ok()
            .flatten()
    } else {
        None
    };
    let (category, vendor, model, confidence, evidence_json) = match stored {
        Some(row) => row,
        None => {
            let scan = last_scan(pool).await;
            let seen = scan.values().find(|seen| seen.ip == ip && !seen.own_server)?;
            let snmp = snmp_identities(pool).await;
            let c = classify(snmp.get(ip).map_or(&[][..], Vec::as_slice), &seen.weak);
            let evidence_json = serde_json::to_string(&c.evidence).unwrap_or_else(|_| "[]".into());
            (c.category.to_string(), c.vendor, c.model, i64::from(c.confidence), evidence_json)
        }
    };
    if category == "unknown" || !super::CATEGORIES.contains(&category.as_str()) {
        return None;
    }
    let kind = super::kinds::kind(&category, &vendor, &model, &evidence_json);
    let sector = super::kinds::sector(&category, kind);
    let evidence = serde_json::from_str(&evidence_json).unwrap_or_else(|_| Value::Array(Vec::new()));
    Some(Recognised { category, kind, sector, vendor, model, confidence, evidence })
}

/// Classifies every device with observations; returns how many rows of `iot_devices` changed.
pub async fn classify_all(pool: &SqlitePool) -> Result<usize, sqlx::Error> {
    classify_changed(pool).await.map(|changed| changed.len())
}

/// What runs after a probe run: the classification, then the policy threats of the devices.
/// Never fails the caller: errors are logged. Returns how many rows changed.
pub async fn run(ctx: &AppContext) -> usize {
    let changed = match classify_all(&ctx.pool).await {
        Ok(n) => n,
        Err(e) => {
            tracing::warn!("IoT classification failed: {e}");
            return 0;
        }
    };
    if let Err(e) = super::policy::check_all(ctx).await {
        tracing::warn!("IoT policy check failed: {e}");
    }
    changed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_printer_of_unknown_kind_is_proposed_as_a_generic_printer() {
        assert_eq!(inventory_type("printer", Some("label_printer")), Some("Stampante Etichette"));
        assert_eq!(inventory_type("printer", Some("multifunction_printer")), Some("Stampante Multifunzione"));
        assert_eq!(inventory_type("printer", None), Some("Stampante"));
        assert_eq!(inventory_type("printer", Some("network_printer")), Some("Stampante"));
        assert_eq!(inventory_type("printer", Some("mobile_printer")), Some("Stampante"));
        assert_eq!(inventory_type("camera", None), None);
    }

    fn o(source: &str, key: &str, value: &str) -> Observation {
        Observation::new(source, key, value)
    }

    #[test]
    fn model_number_is_appended_when_the_name_lacks_it() {
        let c = classify(&[o("upnp", "manufacturer", "Signify"), o("upnp", "model_name", "Philips hue bridge 2015"), o("upnp", "model_number", "BSB002")], &Weak::default());
        assert_eq!(c.model, "Philips hue bridge 2015 BSB002");
        assert_eq!(c.vendor, "Philips Hue");
        assert_eq!(c.category, "hub");
    }

    #[test]
    fn an_unknown_manufacturer_is_kept_as_named() {
        let c = classify(&[o("upnp", "manufacturer", "Acme Gadgets"), o("upnp", "model_name", "Widget 3")], &Weak::default());
        assert_eq!((c.vendor.as_str(), c.category), ("Acme Gadgets", "unknown"));
    }

    #[test]
    fn evidence_lists_only_what_agrees_with_the_result() {
        let c = classify(&[o("mdns", "service", "_googlecast._tcp"), o("upnp", "model_name", "LaserJet")], &Weak::default());
        assert_eq!(c.category, "printer");
        assert!(c.evidence.iter().all(|u| u.rule != "mdns_googlecast"));
    }
}
