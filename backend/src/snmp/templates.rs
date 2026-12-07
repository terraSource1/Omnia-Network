// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Built-in device templates: JSON files under `backend/rules/snmp_templates/`, each listed with
//! its SHA-256 in `MANIFEST.sha256` (`<hex>  <file>` lines, as `sha256sum` writes them). A file
//! missing from the manifest, or whose hash differs, is refused and never used: that is what
//! "signed templates" means here. A template only says which OIDs to read and how to turn them
//! into metrics; it cannot name a write, a command or code.
//!
//! The choice is automatic: the template with the highest priority whose rules match (a
//! sysObjectID prefix, a word in sysDescr, or a probe OID the device answers under) wins, and
//! `generic` is the fallback. Add-on templates (`"addon": true`, e.g. temperature sensors) are
//! applied on top of the chosen one when their probe OID answers.

use super::ber::Oid;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::path::Path;

pub const TEMPLATES_DIR: &str = "backend/rules/snmp_templates";
pub const MANIFEST: &str = "MANIFEST.sha256";
pub const FALLBACK_ID: &str = "generic";
const MAX_FILE_BYTES: u64 = 64 * 1024;
const MAX_FILES: usize = 64;
const MAX_METRICS: usize = 64;
const MAX_RULES: usize = 32;
const MAX_ID_CHARS: usize = 48;
const MAX_KEY_CHARS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// The value times `scale`.
    Gauge,
    /// Change per second of a counter, times `scale`.
    Rate,
    /// The value as a percentage of `of_oid` (same row); negative values (unknown) are skipped.
    PercentOf,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMetric {
    key: String,
    oid: String,
    #[serde(default)]
    table: bool,
    kind: Kind,
    #[serde(default = "one")]
    scale: f64,
    of_oid: Option<String>,
    where_oid: Option<String>,
    where_equals: Option<i64>,
    precision_oid: Option<String>,
}

fn one() -> f64 {
    1.0
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMatch {
    #[serde(default)]
    sys_object_id_prefixes: Vec<String>,
    #[serde(default)]
    sys_descr_keywords: Vec<String>,
    #[serde(default)]
    probe_oids: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTemplate {
    id: String,
    category: String,
    #[serde(default)]
    priority: i32,
    #[serde(default)]
    addon: bool,
    #[serde(default, rename = "match")]
    matching: RawMatch,
    #[serde(default)]
    mac_table: bool,
    label_oid: Option<String>,
    metrics: Vec<RawMetric>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Metric {
    pub key: String,
    pub oid: Oid,
    pub table: bool,
    pub kind: Kind,
    pub scale: f64,
    pub of_oid: Option<Oid>,
    pub where_oid: Option<Oid>,
    pub where_equals: Option<i64>,
    pub precision_oid: Option<Oid>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Template {
    pub id: String,
    /// Fixed enum: switch, router, printer, ups, sensor, generic.
    pub category: String,
    pub priority: i32,
    pub addon: bool,
    pub sys_object_id_prefixes: Vec<Oid>,
    pub sys_descr_keywords: Vec<String>,
    pub probe_oids: Vec<Oid>,
    pub mac_table: bool,
    pub label_oid: Option<Oid>,
    pub metrics: Vec<Metric>,
    pub sha256: String,
}

const CATEGORIES: [&str; 6] = ["switch", "router", "printer", "ups", "sensor", "generic"];

#[derive(Debug, Clone, Default)]
pub struct TemplateSet {
    pub templates: Vec<Template>,
    /// (file name, reason code) of every refused file.
    pub refused: Vec<(String, &'static str)>,
}

impl TemplateSet {
    pub fn get(&self, id: &str) -> Option<&Template> {
        self.templates.iter().find(|t| t.id == id)
    }

    /// The probe OIDs of every template (asked with one GETNEXT).
    pub fn probe_oids(&self) -> Vec<Oid> {
        let mut all: Vec<Oid> = self.templates.iter().flat_map(|t| t.probe_oids.iter().cloned()).collect();
        all.sort();
        all.dedup();
        all
    }

    /// The main template for a device and the add-ons that apply.
    pub fn choose(&self, sys_object_id: &str, sys_descr: &str, answered: &HashSet<Oid>) -> (Option<&Template>, Vec<&Template>) {
        let object_id = Oid::parse(sys_object_id);
        let descr = sys_descr.to_lowercase();
        let matches = |t: &Template| {
            object_id.as_ref().is_some_and(|o| t.sys_object_id_prefixes.iter().any(|p| o.starts_with(p)))
                || t.sys_descr_keywords.iter().any(|k| descr.contains(k.as_str()))
                || t.probe_oids.iter().any(|p| answered.contains(p))
        };
        let main = self
            .templates
            .iter()
            .filter(|t| !t.addon && t.id != FALLBACK_ID && matches(t))
            .max_by(|a, b| a.priority.cmp(&b.priority).then_with(|| b.id.cmp(&a.id)))
            .or_else(|| self.get(FALLBACK_ID));
        let addons = self.templates.iter().filter(|t| t.addon && t.probe_oids.iter().any(|p| answered.contains(p))).collect();
        (main, addons)
    }
}

fn parse_oid(text: &str) -> Result<Oid, &'static str> {
    Oid::parse(text).ok_or("bad_oid")
}

fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= MAX_ID_CHARS && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn valid_key(key: &str, table: bool) -> bool {
    !key.is_empty()
        && key.len() <= MAX_KEY_CHARS
        && key.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._{}".contains(&b))
        && (key.contains("{i}") == table)
        && key.replace("{i}", "").bytes().all(|b| b != b'{' && b != b'}')
}

/// A template from the bytes of a file whose hash was already checked.
pub fn parse_template(bytes: &[u8], sha256: String) -> Result<Template, &'static str> {
    let raw: RawTemplate = serde_json::from_slice(bytes).map_err(|_| "bad_json")?;
    if !valid_id(&raw.id) {
        return Err("bad_id");
    }
    if !CATEGORIES.contains(&raw.category.as_str()) {
        return Err("bad_category");
    }
    let m = &raw.matching;
    if raw.metrics.is_empty() || raw.metrics.len() > MAX_METRICS || m.sys_object_id_prefixes.len() + m.sys_descr_keywords.len() + m.probe_oids.len() > MAX_RULES {
        return Err("too_many_entries");
    }
    if raw.addon && m.probe_oids.is_empty() {
        return Err("addon_without_probe");
    }
    let mut metrics = Vec::with_capacity(raw.metrics.len());
    for rm in raw.metrics {
        if !valid_key(&rm.key, rm.table) || !rm.scale.is_finite() {
            return Err("bad_metric_key");
        }
        if (rm.kind == Kind::PercentOf) != rm.of_oid.is_some() || rm.where_oid.is_some() != rm.where_equals.is_some() {
            return Err("bad_metric_fields");
        }
        let optional = |o: &Option<String>| o.as_deref().map(parse_oid).transpose();
        metrics.push(Metric {
            key: rm.key,
            oid: parse_oid(&rm.oid)?,
            table: rm.table,
            kind: rm.kind,
            scale: rm.scale,
            of_oid: optional(&rm.of_oid)?,
            where_oid: optional(&rm.where_oid)?,
            where_equals: rm.where_equals,
            precision_oid: optional(&rm.precision_oid)?,
        });
    }
    Ok(Template {
        id: raw.id,
        category: raw.category,
        priority: raw.priority,
        addon: raw.addon,
        sys_object_id_prefixes: m.sys_object_id_prefixes.iter().map(|o| parse_oid(o)).collect::<Result<_, _>>()?,
        sys_descr_keywords: m.sys_descr_keywords.iter().map(|k| k.trim().to_lowercase()).filter(|k| !k.is_empty()).collect(),
        probe_oids: m.probe_oids.iter().map(|o| parse_oid(o)).collect::<Result<_, _>>()?,
        mac_table: raw.mac_table,
        label_oid: raw.label_oid.as_deref().map(parse_oid).transpose()?,
        metrics,
        sha256,
    })
}

/// `<hex>  <name>` lines (one or two spaces, optional `*` before the name).
pub fn parse_manifest(text: &str) -> BTreeMap<String, String> {
    text.lines()
        .filter_map(|line| {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                return None;
            }
            let (hash, name) = line.split_once(char::is_whitespace)?;
            let name = name.trim().trim_start_matches('*');
            (hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit())).then(|| (name.to_string(), hash.to_ascii_lowercase()))
        })
        .collect()
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Every `*.json` in `dir` that the manifest lists with its hash; the others are refused.
pub fn load_dir(dir: &Path) -> TemplateSet {
    let mut set = TemplateSet::default();
    let manifest = std::fs::read_to_string(dir.join(MANIFEST)).map(|t| parse_manifest(&t)).unwrap_or_default();
    let Ok(entries) = std::fs::read_dir(dir) else { return set };
    let mut names: Vec<String> = entries.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.ends_with(".json")).collect();
    names.sort();
    for name in names.into_iter().take(MAX_FILES) {
        let path = dir.join(&name);
        let too_big = std::fs::metadata(&path).map_or(true, |m| !m.is_file() || m.len() > MAX_FILE_BYTES);
        if too_big {
            set.refused.push((name, "too_large"));
            continue;
        }
        let Ok(bytes) = std::fs::read(&path) else {
            set.refused.push((name, "unreadable"));
            continue;
        };
        let hash = sha256_hex(&bytes);
        match manifest.get(&name) {
            None => set.refused.push((name, "not_in_manifest")),
            Some(listed) if *listed != hash => set.refused.push((name, "hash_mismatch")),
            Some(_) => match parse_template(&bytes, hash) {
                Ok(t) if set.get(&t.id).is_some() => set.refused.push((name, "duplicate_id")),
                Ok(t) => set.templates.push(t),
                Err(reason) => set.refused.push((name, reason)),
            },
        }
    }
    for (name, reason) in &set.refused {
        tracing::warn!("SNMP template {name} refused: {reason}");
    }
    set
}

static LOADED: std::sync::OnceLock<TemplateSet> = std::sync::OnceLock::new();

/// The shipped templates, read and checked once per process.
pub fn builtin(project_root: &Path) -> &'static TemplateSet {
    LOADED.get_or_init(|| load_dir(&project_root.join(TEMPLATES_DIR)))
}

/// The shipped templates plus those of the installed customisation packs (session 19g), when any.
static WITH_PACKS: std::sync::RwLock<Option<std::sync::Arc<TemplateSet>>> = std::sync::RwLock::new(None);

/// The templates in use: the shipped ones, plus the installed packs' ones.
pub fn current(project_root: &Path) -> std::sync::Arc<TemplateSet> {
    if let Some(set) = WITH_PACKS.read().unwrap_or_else(|e| e.into_inner()).clone() {
        return set;
    }
    static SHARED: std::sync::OnceLock<std::sync::Arc<TemplateSet>> = std::sync::OnceLock::new();
    SHARED.get_or_init(|| std::sync::Arc::new(builtin(project_root).clone())).clone()
}

/// Replaces the pack templates in use (`packs::reload`). A pack template never replaces a shipped
/// one: an id already in use is skipped (`packs` refuses such a pack at import).
pub fn set_pack_templates(project_root: &Path, templates: Vec<Template>) {
    let merged = (!templates.is_empty()).then(|| {
        let mut set = builtin(project_root).clone();
        for t in templates {
            if set.get(&t.id).is_some() {
                tracing::warn!("SNMP template {} of a pack skipped: the id is already in use", t.id);
                continue;
            }
            set.templates.push(t);
        }
        std::sync::Arc::new(set)
    });
    *WITH_PACKS.write().unwrap_or_else(|e| e.into_inner()) = merged;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shipped_dir() -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().join(TEMPLATES_DIR)
    }

    #[test]
    fn every_shipped_template_is_in_the_manifest_and_valid() {
        let set = load_dir(&shipped_dir());
        assert!(set.refused.is_empty(), "refused: {:?}", set.refused);
        for id in ["generic", "switch", "printer", "ups", "apc-ups", "entity-sensor", "cisco-envmon"] {
            assert!(set.get(id).is_some(), "{id} missing");
        }
    }

    #[test]
    fn a_changed_file_is_refused() {
        let dir = std::env::temp_dir().join(format!("omnia-snmp-tpl-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let good = std::fs::read(shipped_dir().join("ups.json")).unwrap();
        std::fs::write(dir.join("ups.json"), &good).unwrap();
        let mut bad = good.clone();
        bad.extend_from_slice(b"\n");
        std::fs::write(dir.join("printer.json"), &bad).unwrap();
        std::fs::write(dir.join("extra.json"), &good).unwrap();
        let manifest = format!("{}  ups.json\n{}  printer.json\n", sha256_hex(&good), sha256_hex(&good));
        std::fs::write(dir.join(MANIFEST), manifest).unwrap();
        let set = load_dir(&dir);
        assert_eq!(set.templates.iter().map(|t| t.id.as_str()).collect::<Vec<_>>(), ["ups"]);
        assert!(set.refused.contains(&("printer.json".into(), "hash_mismatch")));
        assert!(set.refused.contains(&("extra.json".into(), "not_in_manifest")));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn invalid_templates_are_refused() {
        let cases = [
            r#"{"id":"Bad Id","category":"switch","metrics":[{"key":"a","oid":"1.3.6","kind":"gauge"}]}"#,
            r#"{"id":"x","category":"toaster","metrics":[{"key":"a","oid":"1.3.6","kind":"gauge"}]}"#,
            r#"{"id":"x","category":"switch","metrics":[]}"#,
            r#"{"id":"x","category":"switch","metrics":[{"key":"a","oid":"not","kind":"gauge"}]}"#,
            r#"{"id":"x","category":"switch","metrics":[{"key":"a.{i}","oid":"1.3.6","kind":"gauge"}]}"#,
            r#"{"id":"x","category":"switch","metrics":[{"key":"a","oid":"1.3.6","kind":"percent_of"}]}"#,
            r#"{"id":"x","category":"switch","metrics":[{"key":"a","oid":"1.3.6","kind":"set"}]}"#,
            r#"{"id":"x","category":"switch","command":"reboot","metrics":[{"key":"a","oid":"1.3.6","kind":"gauge"}]}"#,
            r#"{"id":"x","category":"sensor","addon":true,"metrics":[{"key":"a","oid":"1.3.6","kind":"gauge"}]}"#,
        ];
        for case in cases {
            assert!(parse_template(case.as_bytes(), String::new()).is_err(), "{case}");
        }
    }

    #[test]
    fn choice_follows_object_id_words_and_probes() {
        let set = load_dir(&shipped_dir());
        let none = HashSet::new();
        assert_eq!(set.choose("1.3.6.1.4.1.318.1.3.27", "", &none).0.unwrap().id, "apc-ups");
        assert_eq!(set.choose("1.3.6.1.4.1.99999", "HP LaserJet 400", &none).0.unwrap().id, "printer");
        assert_eq!(set.choose("1.3.6.1.4.1.99999", "something", &none).0.unwrap().id, "generic");
        let bridge: HashSet<Oid> = [Oid::parse("1.3.6.1.2.1.17.1.2").unwrap(), Oid::parse("1.3.6.1.2.1.99.1.1.1.1").unwrap()].into();
        let (main, addons) = set.choose("", "", &bridge);
        assert_eq!(main.unwrap().id, "switch");
        assert_eq!(addons.iter().map(|t| t.id.as_str()).collect::<Vec<_>>(), ["entity-sensor"]);
    }

    #[test]
    fn manifest_lines_parse_like_sha256sum() {
        let h = "a".repeat(64);
        let m = parse_manifest(&format!("# comment\n{h}  a.json\n{h} *b.json\nshort c.json\n"));
        assert_eq!(m.len(), 2);
        assert_eq!(m["b.json"], h);
    }
}
