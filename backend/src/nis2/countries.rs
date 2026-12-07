// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Country profiles: plain JSON files under `backend/rules/nis2_countries/<CC>.json`, each with
//! the authority, the reporting stages and their deadlines, and the official sources checked.
//! A rule that could not be verified carries `"verified": false` and the UI says so. Adding a
//! country is adding a file; nothing here knows a country by name.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Folder of the profiles, relative to the project root.
pub const DIR: &str = "backend/rules/nis2_countries";
/// A profile file larger than this is ignored.
const MAX_FILE_BYTES: u64 = 64 * 1024;
/// At most this many profiles are read.
const MAX_PROFILES: usize = 64;

/// The three stages Omnia counts down, in order.
pub const STAGES: [&str; 3] = ["early_warning", "notification", "final_report"];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Authority {
    pub name: String,
    pub portal_url: String,
    pub verified: bool,
}

/// One reporting stage. Its deadline is `deadline_hours` or `deadline_months` after `from`:
/// `awareness` (the incident's `confirmed_at`) or `notification_sent` (when the notification
/// stage was marked sent).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Stage {
    pub id: String,
    pub local_name: String,
    #[serde(default)]
    pub deadline_hours: Option<u32>,
    #[serde(default)]
    pub deadline_months: Option<u32>,
    pub from: String,
    pub law_ref: String,
    #[serde(default)]
    pub contents: Vec<String>,
    pub verified: bool,
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Source {
    pub title: String,
    pub url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Profile {
    pub country: String,
    pub name: serde_json::Map<String, serde_json::Value>,
    pub law: String,
    pub authority: Authority,
    pub awareness: serde_json::Value,
    pub stages: Vec<Stage>,
    #[serde(default)]
    pub other_reports: Vec<serde_json::Value>,
    #[serde(default)]
    pub significant_incident_cases: Vec<serde_json::Value>,
    #[serde(default)]
    pub applies_from: serde_json::Value,
    #[serde(default)]
    pub notes: String,
    pub sources: Vec<Source>,
    pub checked_at: String,
}

impl Profile {
    pub fn stage(&self, id: &str) -> Option<&Stage> {
        self.stages.iter().find(|s| s.id == id)
    }

    /// A profile Omnia can count down: a two-letter code, the three stages each with one
    /// deadline from a known start, and at least one source.
    fn usable(&self) -> bool {
        let code_ok = self.country.len() == 2 && self.country.chars().all(|c| c.is_ascii_uppercase());
        let stages_ok = STAGES.iter().all(|id| {
            self.stage(id).is_some_and(|s| {
                s.deadline_hours.is_some() != s.deadline_months.is_some() && matches!(s.from.as_str(), "awareness" | "notification_sent")
            })
        });
        code_ok && stages_ok && !self.sources.is_empty()
    }
}

pub fn dir(project_root: &Path) -> PathBuf {
    project_root.join(DIR)
}

/// Parses one profile; None when it is not a usable profile or its name is not `<country>.json`.
pub fn parse(file_stem: &str, text: &str) -> Option<Profile> {
    let profile: Profile = serde_json::from_str(text).ok()?;
    (profile.usable() && profile.country == file_stem).then_some(profile)
}

/// Every usable profile in `dir`, sorted by country code. Unreadable or invalid files are skipped
/// with a warning.
pub fn load_all(dir: &Path) -> Vec<Profile> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        tracing::warn!("NIS2 country profiles not found in {}", dir.display());
        return Vec::new();
    };
    let mut profiles: Vec<Profile> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .take(MAX_PROFILES)
        .filter_map(|path| {
            let stem = path.file_stem()?.to_str()?.to_string();
            let too_big = std::fs::metadata(&path).map(|m| m.len() > MAX_FILE_BYTES).unwrap_or(true);
            let profile = if too_big { None } else { std::fs::read_to_string(&path).ok().and_then(|t| parse(&stem, &t)) };
            if profile.is_none() {
                tracing::warn!("NIS2 country profile skipped: {}", path.display());
            }
            profile
        })
        .collect();
    profiles.sort_by(|a, b| a.country.cmp(&b.country));
    profiles
}

/// The profile of `country`, if there is a usable one.
pub fn load(dir: &Path, country: &str) -> Option<Profile> {
    if country.len() != 2 || !country.chars().all(|c| c.is_ascii_uppercase()) {
        return None;
    }
    let path = dir.join(format!("{country}.json"));
    if std::fs::metadata(&path).ok()?.len() > MAX_FILE_BYTES {
        return None;
    }
    parse(country, &std::fs::read_to_string(path).ok()?)
}
