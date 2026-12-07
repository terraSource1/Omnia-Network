// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The GitHub releases list of the Omnia repository, reduced to what the update channel needs.
//! App releases are tagged `vMAJOR.MINOR.PATCH[-pre]` (GitHub "pre-release" = beta channel); rules
//! bundles are tagged `rules-YYYY.MM[.N]`. Drafts are ignored. Nothing here is trusted: the
//! manifest signature decides (see `manifest`, `signing`).

use super::manifest::{compare_versions, valid_version};
use serde::Deserialize;

/// Default repository (`owner/name`); `OMNIA_UPDATE_REPO` overrides it (signatures still decide).
pub const DEFAULT_REPO: &str = "terraSource1/Omnia-Network";
pub const REPO_ENV: &str = "OMNIA_UPDATE_REPO";
const MAX_RELEASES: usize = 30;

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct ReleaseAsset {
    pub name: String,
    #[serde(rename = "browser_download_url")]
    pub url: String,
    #[serde(default)]
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct Release {
    #[serde(rename = "tag_name")]
    pub tag: String,
    #[serde(default)]
    pub prerelease: bool,
    #[serde(default)]
    pub draft: bool,
    #[serde(default)]
    pub published_at: Option<String>,
    #[serde(default)]
    pub assets: Vec<ReleaseAsset>,
}

impl Release {
    pub fn asset(&self, name: &str) -> Option<&ReleaseAsset> {
        self.assets.iter().find(|a| a.name == name)
    }
    /// `v1.2.0` → `1.2.0` for app releases.
    pub fn app_version(&self) -> Option<&str> {
        self.tag.strip_prefix('v').filter(|v| valid_version(v))
    }
    /// `rules-2026.12` → `2026.12` for rules releases.
    pub fn rules_version(&self) -> Option<&str> {
        self.tag.strip_prefix("rules-").filter(|v| !v.is_empty() && v.len() <= 12 && v.bytes().all(|b| b.is_ascii_digit() || b == b'.'))
    }
}

fn valid_repo(repo: &str) -> bool {
    let mut parts = repo.split('/');
    let ok = |p: Option<&str>| p.is_some_and(|p| !p.is_empty() && p.len() <= 100 && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.') && p != "." && p != "..");
    ok(parts.next()) && ok(parts.next()) && parts.next().is_none()
}

/// The repository to read (the env override only when it is a plain `owner/name`).
pub fn repo() -> String {
    std::env::var(REPO_ENV).ok().filter(|r| valid_repo(r)).unwrap_or_else(|| DEFAULT_REPO.to_string())
}

pub fn list_url(repo: &str) -> String {
    format!("https://api.github.com/repos/{repo}/releases?per_page={MAX_RELEASES}")
}

/// Parses the API answer (a JSON array), dropping drafts and unknown tags.
pub fn parse_list(body: &[u8]) -> Option<Vec<Release>> {
    let all: Vec<Release> = serde_json::from_slice(body).ok()?;
    Some(all.into_iter().filter(|r| !r.draft && (r.app_version().is_some() || r.rules_version().is_some())).take(MAX_RELEASES).collect())
}

/// The newest app release of a channel (`stable`: full releases only; `beta`: pre-releases too).
pub fn latest_app<'a>(releases: &'a [Release], channel: &str) -> Option<&'a Release> {
    releases
        .iter()
        .filter(|r| r.app_version().is_some() && (channel == "beta" || !r.prerelease))
        .max_by(|a, b| compare_versions(a.app_version().unwrap_or("0.0.0"), b.app_version().unwrap_or("0.0.0")))
}

/// The newest rules release (never a pre-release).
pub fn latest_rules(releases: &[Release]) -> Option<&Release> {
    releases
        .iter()
        .filter(|r| r.rules_version().is_some() && !r.prerelease)
        .max_by(|a, b| compare_versions(a.rules_version().unwrap_or("0"), b.rules_version().unwrap_or("0")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn rel(tag: &str, pre: bool, draft: bool) -> serde_json::Value {
        json!({"tag_name": tag, "prerelease": pre, "draft": draft, "published_at": "2026-11-10T09:00:00Z",
               "assets": [{"name": "omnia-manifest.json", "browser_download_url": format!("https://github.com/o/r/releases/download/{tag}/omnia-manifest.json"), "size": 900}]})
    }

    #[test]
    fn picks_the_newest_per_channel() {
        let body = json!([rel("v1.2.0", false, false), rel("v1.3.0-beta.1", true, false), rel("v1.4.0", false, true),
                          rel("rules-2026.11", false, false), rel("rules-2026.12", false, false), rel("nightly", false, false)]).to_string();
        let list = parse_list(body.as_bytes()).unwrap();
        assert_eq!(list.len(), 4);
        assert_eq!(latest_app(&list, "stable").unwrap().tag, "v1.2.0");
        assert_eq!(latest_app(&list, "beta").unwrap().tag, "v1.3.0-beta.1");
        assert_eq!(latest_rules(&list).unwrap().tag, "rules-2026.12");
        assert!(list[0].asset("omnia-manifest.json").is_some());
    }

    #[test]
    fn repo_override_must_be_plain() {
        assert!(valid_repo("terraSource1/Omnia-Network"));
        for bad in ["a", "a/b/c", "../x", "a/..", "a b/c", "a/b?x=1", ""] {
            assert!(!valid_repo(bad), "{bad}");
        }
        assert_eq!(list_url("o/r"), "https://api.github.com/repos/o/r/releases?per_page=30");
        assert!(parse_list(b"{}").is_none());
    }
}
