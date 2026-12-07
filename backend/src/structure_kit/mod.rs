// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Structure kits (session 10): ready-made environments (office, warehouse, production hall,
//! retail, school/clinic) that an Admin applies to a site through a wizard, preview first.
//!
//! - kits are data files under `backend/rules/structure_kits/` (read by path, per request: a few KB),
//!   each a small template of buildings -> floors -> zones with names in the 5 languages
//! - `plan`: the rooms applying a kit to a site would create (label "<building> · <floor>", session
//!   4p) and those that already exist (same label and name, case-insensitive), then the apply
//!   itself in one transaction
//! - `routes`: `GET /api/structure/kits`, `POST /api/structure/kits/:id/preview`,
//!   `POST /api/structure/kits/:id/apply` (POST is Admin level, the apply is audited)
//!
//! Applying never changes or deletes an existing node: it only adds the missing ones.

pub mod plan;
pub mod routes;

#[cfg(test)]
mod tests;

use crate::structure::store::{MAX_FLOOR_LEVEL, MAX_NAME_CHARS, MIN_FLOOR_LEVEL};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::Path;

pub const KITS_DIR: &str = "backend/rules/structure_kits";
/// The languages every name of a kit is written in.
pub const LANGS: [&str; 5] = ["it", "de", "en", "fr", "es"];
const MAX_FILE_BYTES: u64 = 64 * 1024;
const MAX_FILES: usize = 32;
const MAX_ID_CHARS: usize = 40;
const MAX_BUILDINGS: usize = 10;
const MAX_FLOORS: usize = 20;
const MAX_ZONES: usize = 40;
const MAX_NODES: usize = 300;

/// A name in the 5 languages (`LANGS`).
pub type Names = BTreeMap<String, String>;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KitZone {
    pub name: Names,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KitFloor {
    pub name: Names,
    #[serde(default)]
    pub level: i64,
    #[serde(default)]
    pub zones: Vec<KitZone>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KitBuilding {
    pub name: Names,
    #[serde(default)]
    pub floors: Vec<KitFloor>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Kit {
    pub id: String,
    pub title: Names,
    pub buildings: Vec<KitBuilding>,
}

/// The name in `lang`, English when the kit lacks it (validation requires all 5 anyway).
pub fn name_in<'a>(names: &'a Names, lang: &str) -> &'a str {
    names.get(lang).or_else(|| names.get("en")).map(String::as_str).unwrap_or("")
}

/// The language of a request, English for anything that is not one of `LANGS`.
pub fn lang_of(raw: Option<&str>) -> &'static str {
    let raw = raw.unwrap_or("").trim();
    LANGS.iter().copied().find(|l| l.eq_ignore_ascii_case(raw)).unwrap_or("en")
}

impl Kit {
    /// (buildings, floors, zones) of the template.
    pub fn sizes(&self) -> (usize, usize, usize) {
        let floors = self.buildings.iter().map(|b| b.floors.len()).sum();
        let zones = self.buildings.iter().flat_map(|b| &b.floors).map(|f| f.zones.len()).sum();
        (self.buildings.len(), floors, zones)
    }
}

fn check_names(names: &Names, what: &str) -> Result<(), String> {
    for lang in LANGS {
        let Some(value) = names.get(lang) else { return Err(format!("{what}: no '{lang}' name")) };
        let trimmed = value.trim();
        if trimmed.is_empty() || trimmed != value || value.chars().count() > MAX_NAME_CHARS || value.chars().any(char::is_control) {
            return Err(format!("{what}: invalid '{lang}' name"));
        }
    }
    if names.len() != LANGS.len() {
        return Err(format!("{what}: unknown language"));
    }
    Ok(())
}

/// Names of siblings must differ (case-insensitive) in every language, or one would hide another.
fn check_siblings<'a>(list: impl Iterator<Item = &'a Names> + Clone, what: &str) -> Result<(), String> {
    for lang in LANGS {
        let mut seen = std::collections::HashSet::new();
        for names in list.clone() {
            if !seen.insert(name_in(names, lang).to_lowercase()) {
                return Err(format!("{what}: two names alike in '{lang}'"));
            }
        }
    }
    Ok(())
}

fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= MAX_ID_CHARS && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// Checks a kit against the limits and the name rules of the hierarchy.
pub fn validate(kit: &Kit) -> Result<(), String> {
    if !valid_id(&kit.id) {
        return Err("invalid id".into());
    }
    check_names(&kit.title, "title")?;
    if kit.buildings.is_empty() || kit.buildings.len() > MAX_BUILDINGS {
        return Err("buildings: 1 to 10".into());
    }
    check_siblings(kit.buildings.iter().map(|b| &b.name), "buildings")?;
    let mut nodes = 0usize;
    for b in &kit.buildings {
        check_names(&b.name, "building")?;
        if b.floors.len() > MAX_FLOORS {
            return Err("too many floors".into());
        }
        check_siblings(b.floors.iter().map(|f| &f.name), "floors")?;
        nodes += 1 + b.floors.len();
        for f in &b.floors {
            check_names(&f.name, "floor")?;
            if !(MIN_FLOOR_LEVEL..=MAX_FLOOR_LEVEL).contains(&f.level) {
                return Err("floor level out of range".into());
            }
            if f.zones.len() > MAX_ZONES {
                return Err("too many zones".into());
            }
            check_siblings(f.zones.iter().map(|z| &z.name), "zones")?;
            for z in &f.zones {
                check_names(&z.name, "zone")?;
            }
            nodes += f.zones.len();
        }
    }
    if nodes > MAX_NODES {
        return Err("too many nodes".into());
    }
    Ok(())
}

/// Reads one kit file: size-capped, parsed, validated, its id equal to the file name.
fn load_file(path: &Path) -> Result<Kit, String> {
    let meta = std::fs::metadata(path).map_err(|e| e.to_string())?;
    if !meta.is_file() || meta.len() > MAX_FILE_BYTES {
        return Err("not a file or too large".into());
    }
    let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    let kit: Kit = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    validate(&kit)?;
    if path.file_stem().and_then(|s| s.to_str()) != Some(kit.id.as_str()) {
        return Err("id differs from the file name".into());
    }
    Ok(kit)
}

/// Every valid kit of `dir`, sorted by id; a broken file is logged and left out.
pub fn load_dir(dir: &Path) -> Vec<Kit> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        tracing::warn!("structure kits: folder {} not readable", dir.display());
        return Vec::new();
    };
    let mut paths: Vec<_> = entries.filter_map(|e| e.ok()).map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "json")).collect();
    paths.sort();
    let mut kits = Vec::new();
    for path in paths.into_iter().take(MAX_FILES) {
        match load_file(&path) {
            Ok(kit) => kits.push(kit),
            Err(e) => tracing::warn!("structure kit {} refused: {e}", path.display()),
        }
    }
    kits.sort_by(|a, b| a.id.cmp(&b.id));
    kits
}

/// The shipped kits (`KITS_DIR` under the project root).
pub fn builtin(project_root: &Path) -> Vec<Kit> {
    load_dir(&project_root.join(KITS_DIR))
}

/// One shipped kit by id; the id is checked before it is compared, never used as a path.
pub fn find(project_root: &Path, id: &str) -> Option<Kit> {
    if !valid_id(id) {
        return None;
    }
    builtin(project_root).into_iter().find(|k| k.id == id)
}
