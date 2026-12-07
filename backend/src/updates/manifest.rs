// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! What a release says about itself. `omnia-manifest.json` (app) and `omnia-rules-manifest.json`
//! (YARA rules bundle) are release assets, each with a detached `.sig` (base64 Ed25519 of the exact
//! file bytes, `signing::verify`). Nothing in a manifest is trusted before its signature verifies,
//! and every field is validated here before use.

use crate::vuln::version::{compare, Scheme};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::BTreeMap;

pub const MANIFEST_FILE: &str = "omnia-manifest.json";
pub const RULES_MANIFEST_FILE: &str = "omnia-rules-manifest.json";
pub const SIGNATURE_SUFFIX: &str = ".sig";
pub const SCHEMA: u32 = 1;
/// Release channels: `stable` follows only full releases, `beta` also GitHub pre-releases.
pub const CHANNELS: [&str; 2] = ["stable", "beta"];
/// The languages of the release notes (all five are required).
pub const NOTE_LANGUAGES: [&str; 5] = ["it", "de", "en", "fr", "es"];
pub const MAX_MANIFEST_BYTES: usize = 256 * 1024;
pub const MAX_PACKAGE_BYTES: u64 = 300 * 1024 * 1024;
pub const MAX_RULES_BUNDLE_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_NOTE_CHARS: usize = 8_000;

/// The files and folders an app package carries, relative to the project root. Installing replaces
/// exactly these; `data/`, `logs/` and `.env` are never in a package and never touched.
pub const PAYLOAD_PATHS: [&str; 5] = [
    BINARY_NAME,
    "frontend/",
    "backend/rules/",
    "backend/tools/omnia_server_agent.py",
    "backend/deploy/config/guardrails",
];

#[cfg(windows)]
pub const BINARY_NAME: &str = "omnia_backend_rust.exe";
#[cfg(not(windows))]
pub const BINARY_NAME: &str = "omnia_backend_rust";

/// This build's package platform (`omnia-<version>-<platform>.zip`).
pub const PLATFORM: &str = if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
    "linux-x86_64"
} else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
    "linux-aarch64"
} else if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
    "windows-x86_64"
} else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
    "macos-aarch64"
} else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
    "macos-x86_64"
} else {
    "unknown"
};

/// The running version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Asset {
    pub platform: String,
    pub file: String,
    pub sha256: String,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Manifest {
    pub schema: u32,
    pub version: String,
    pub channel: String,
    /// RFC 3339 UTC, e.g. `2026-11-10T09:00:00Z`.
    pub published_at: String,
    /// A security release: shown first and highlighted, never installed without the Admin.
    #[serde(default)]
    pub security: bool,
    /// Language code → plain text (never HTML).
    pub notes: BTreeMap<String, String>,
    pub assets: Vec<Asset>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RulesManifest {
    pub schema: u32,
    /// `YYYY.MM` or `YYYY.MM.N`.
    pub version: String,
    pub published_at: String,
    pub file: String,
    pub sha256: String,
    pub size: u64,
    /// Rule sources inside (names of the folders under `backend/rules/yara/`).
    pub sources: Vec<String>,
}

/// Why a manifest was refused (`server_msg.updates.error.bad_manifest` for all of them).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManifestError {
    Parse,
    Schema,
    Version,
    Channel,
    Notes,
    Asset,
    Date,
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// `MAJOR.MINOR.PATCH` with an optional `-beta.N` / `-rc.N` style suffix (ASCII, short).
pub fn valid_version(v: &str) -> bool {
    let (core, pre) = match v.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (v, None),
    };
    let parts: Vec<&str> = core.split('.').collect();
    parts.len() == 3
        && parts.iter().all(|p| !p.is_empty() && p.len() <= 6 && p.bytes().all(|b| b.is_ascii_digit()))
        && pre.is_none_or(|p| !p.is_empty() && p.len() <= 20 && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.'))
}

/// Ordering of two valid versions (pre-releases sort before their release).
pub fn compare_versions(a: &str, b: &str) -> Ordering {
    compare(Scheme::Generic, a, b)
}

fn valid_date(s: &str) -> bool {
    chrono::DateTime::parse_from_rfc3339(s).is_ok()
}

fn valid_rules_version(v: &str) -> bool {
    let parts: Vec<&str> = v.split('.').collect();
    (parts.len() == 2 || parts.len() == 3)
        && parts[0].len() == 4
        && parts[1].len() == 2
        && parts.iter().all(|p| !p.is_empty() && p.len() <= 4 && p.bytes().all(|b| b.is_ascii_digit()))
}

impl Manifest {
    /// Parses and validates a manifest whose signature already verified; `tag_version` is the
    /// version read from the GitHub tag (`v1.2.0` → `1.2.0`) and must match.
    pub fn parse(bytes: &[u8], tag_version: &str) -> Result<Self, ManifestError> {
        if bytes.len() > MAX_MANIFEST_BYTES {
            return Err(ManifestError::Parse);
        }
        let m: Manifest = serde_json::from_slice(bytes).map_err(|_| ManifestError::Parse)?;
        if m.schema != SCHEMA {
            return Err(ManifestError::Schema);
        }
        if !valid_version(&m.version) || m.version != tag_version {
            return Err(ManifestError::Version);
        }
        if !CHANNELS.contains(&m.channel.as_str()) {
            return Err(ManifestError::Channel);
        }
        if !valid_date(&m.published_at) {
            return Err(ManifestError::Date);
        }
        let notes_ok = NOTE_LANGUAGES.iter().all(|l| m.notes.get(*l).is_some_and(|n| !n.trim().is_empty() && n.chars().count() <= MAX_NOTE_CHARS))
            && m.notes.len() == NOTE_LANGUAGES.len();
        if !notes_ok {
            return Err(ManifestError::Notes);
        }
        let assets_ok = !m.assets.is_empty()
            && m.assets.iter().all(|a| {
                a.file == format!("omnia-{}-{}.zip", m.version, a.platform)
                    && a.platform.len() <= 32
                    && a.platform.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
                    && is_hex64(&a.sha256)
                    && a.size > 0
                    && a.size <= MAX_PACKAGE_BYTES
            });
        if !assets_ok {
            return Err(ManifestError::Asset);
        }
        Ok(m)
    }

    /// The package for this build's platform, if the release has one.
    pub fn asset_for(&self, platform: &str) -> Option<&Asset> {
        self.assets.iter().find(|a| a.platform == platform)
    }
}

impl RulesManifest {
    /// Parses and validates a rules manifest whose signature already verified; `tag_version` comes
    /// from the GitHub tag (`rules-2026.12` → `2026.12`).
    pub fn parse(bytes: &[u8], tag_version: &str) -> Result<Self, ManifestError> {
        if bytes.len() > MAX_MANIFEST_BYTES {
            return Err(ManifestError::Parse);
        }
        let m: RulesManifest = serde_json::from_slice(bytes).map_err(|_| ManifestError::Parse)?;
        if m.schema != SCHEMA {
            return Err(ManifestError::Schema);
        }
        if !valid_rules_version(&m.version) || m.version != tag_version {
            return Err(ManifestError::Version);
        }
        if !valid_date(&m.published_at) {
            return Err(ManifestError::Date);
        }
        let sources_ok = !m.sources.is_empty()
            && m.sources.len() <= 32
            && m.sources.iter().all(|s| !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
        if m.file != format!("omnia-rules-{}.bundle", m.version) || !is_hex64(&m.sha256) || m.size == 0 || m.size > MAX_RULES_BUNDLE_BYTES || !sources_ok {
            return Err(ManifestError::Asset);
        }
        Ok(m)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn notes() -> serde_json::Value {
        json!({"it": "Correzioni", "de": "Korrekturen", "en": "Fixes", "fr": "Corrections", "es": "Correcciones"})
    }

    fn manifest(version: &str) -> serde_json::Value {
        json!({"schema": 1, "version": version, "channel": "stable", "published_at": "2026-11-10T09:00:00Z",
               "security": true, "notes": notes(),
               "assets": [{"platform": "linux-x86_64", "file": format!("omnia-{version}-linux-x86_64.zip"),
                           "sha256": "a".repeat(64), "size": 1000}]})
    }

    #[test]
    fn a_good_manifest_parses() {
        let m = Manifest::parse(manifest("1.2.0").to_string().as_bytes(), "1.2.0").unwrap();
        assert!(m.security);
        assert!(m.asset_for("linux-x86_64").is_some());
        assert!(m.asset_for("windows-x86_64").is_none());
    }

    #[test]
    fn bad_manifests_are_refused() {
        let good = manifest("1.2.0");
        assert_eq!(Manifest::parse(good.to_string().as_bytes(), "1.2.1"), Err(ManifestError::Version));
        let mut m = good.clone();
        m["notes"].as_object_mut().unwrap().remove("fr");
        assert_eq!(Manifest::parse(m.to_string().as_bytes(), "1.2.0"), Err(ManifestError::Notes));
        let mut m = good.clone();
        m["assets"][0]["file"] = json!("../../omnia_backend_rust");
        assert_eq!(Manifest::parse(m.to_string().as_bytes(), "1.2.0"), Err(ManifestError::Asset));
        let mut m = good.clone();
        m["assets"][0]["size"] = json!(MAX_PACKAGE_BYTES + 1);
        assert_eq!(Manifest::parse(m.to_string().as_bytes(), "1.2.0"), Err(ManifestError::Asset));
        let mut m = good.clone();
        m["channel"] = json!("nightly");
        assert_eq!(Manifest::parse(m.to_string().as_bytes(), "1.2.0"), Err(ManifestError::Channel));
        let mut m = good;
        m["schema"] = json!(2);
        assert_eq!(Manifest::parse(m.to_string().as_bytes(), "1.2.0"), Err(ManifestError::Schema));
        assert_eq!(Manifest::parse(b"{", "1.2.0"), Err(ManifestError::Parse));
    }

    #[test]
    fn versions_order_with_pre_releases_first() {
        assert!(valid_version("1.2.0") && valid_version("1.2.0-beta.1") && !valid_version("1.2") && !valid_version("v1.2.0"));
        assert_eq!(compare_versions("1.2.0-beta.1", "1.2.0"), Ordering::Less);
        assert_eq!(compare_versions("1.10.0", "1.9.3"), Ordering::Greater);
        assert_eq!(compare_versions("0.1.0", "0.1.0"), Ordering::Equal);
    }

    #[test]
    fn rules_manifest_checks_its_file_name() {
        let m = json!({"schema": 1, "version": "2026.12", "published_at": "2026-12-07T09:00:00Z",
                       "file": "omnia-rules-2026.12.bundle", "sha256": "b".repeat(64), "size": 10, "sources": ["omnia", "malpedia"]});
        assert!(RulesManifest::parse(m.to_string().as_bytes(), "2026.12").is_ok());
        let mut bad = m.clone();
        bad["file"] = json!("rules.zip");
        assert_eq!(RulesManifest::parse(bad.to_string().as_bytes(), "2026.12"), Err(ManifestError::Asset));
        assert_eq!(RulesManifest::parse(m.to_string().as_bytes(), "2027.01"), Err(ManifestError::Version));
    }
}
