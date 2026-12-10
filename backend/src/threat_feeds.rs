// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Downloaded IP blocklists for `threat_intel` (abuse.ch Feodo Tracker, Spamhaus DROP).
//!
//! Each source has a fixed HTTPS URL (never one from user input or scan data). A background job
//! (`spawn`) refreshes a source when its copy under `data/feeds/` is older than the source allows
//! (`FeedSource::refresh`, which respects the source's rate rules); a failed attempt is retried no
//! sooner than `RETRY_AFTER`. A download is capped in size and time and must parse completely
//! before it replaces the previous copy, so a bad, oversized or HTML answer keeps the last good
//! copy. Copies are read lazily on the first lookup into sorted, merged IPv4 ranges (8 bytes per
//! range, binary search). Licences and terms: backend/deploy/THIRD_PARTY_FEEDS.md.
//! `OMNIA_THREAT_FEEDS=off` stops the job; test runs never download.

use axum::response::{IntoResponse, Response};
use crate::util_parse::switch_env;
use axum::Json;
use ipnet::Ipv4Net;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::future::Future;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use std::time::{Duration, Instant, SystemTime};

pub const ENABLE_ENV: &str = "OMNIA_THREAT_FEEDS";
/// How often the job looks for a due source.
pub const TICK: Duration = Duration::from_secs(10 * 60);
/// The least time between two attempts on one source after a failure.
pub const RETRY_AFTER: Duration = Duration::from_secs(60 * 60);
const FETCH_TIMEOUT: Duration = Duration::from_secs(30);
const USER_AGENT: &str = "Omnia-Network threat feed updater";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// One IPv4 address or CIDR per line, `#` comments (abuse.ch plain lists).
    PlainIps,
    /// Spamhaus DROP v4 JSON lines: `{"cidr": ...}` records and a final `{"type": "metadata"}`.
    SpamhausJson,
}

#[derive(Debug)]
pub struct FeedSource {
    /// Fixed id: file name under `data/feeds/` and key in the status.
    pub id: &'static str,
    /// The real source name shown with every hit.
    pub name: &'static str,
    pub url: &'static str,
    pub licence: &'static str,
    pub format: Format,
    /// The least age of the stored copy before it is downloaded again.
    pub refresh: Duration,
    pub max_bytes: usize,
    pub severity: &'static str,
    pub threat: &'static str,
}

pub const SOURCES: &[FeedSource] = &[
    FeedSource {
        id: "feodo",
        name: "abuse.ch Feodo Tracker",
        url: "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt",
        licence: "CC0 (abuse.ch terms of use)",
        format: Format::PlainIps,
        refresh: Duration::from_secs(6 * 60 * 60),
        max_bytes: 1 << 20,
        severity: "CRITICAL",
        threat: "Server di comando e controllo di una botnet (Feodo Tracker)",
    },
    FeedSource {
        id: "spamhaus_drop",
        name: "Spamhaus DROP",
        url: "https://www.spamhaus.org/drop/drop_v4.json",
        licence: "Spamhaus DROP terms (free of charge, attribution)",
        format: Format::SpamhausJson,
        // Spamhaus asks for at most one download a day from its website
        refresh: Duration::from_secs(24 * 60 * 60),
        max_bytes: 4 << 20,
        severity: "HIGH",
        threat: "Rete dirottata o gestita da criminali (Spamhaus DROP)",
    },
];

/// Sorted, non-overlapping inclusive IPv4 ranges.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct RangeSet(Vec<(u32, u32)>);

impl RangeSet {
    pub fn new(mut ranges: Vec<(u32, u32)>) -> Self {
        ranges.sort_unstable();
        let mut merged: Vec<(u32, u32)> = Vec::with_capacity(ranges.len());
        for (start, end) in ranges {
            match merged.last_mut() {
                Some(last) if start <= last.1.saturating_add(1) => last.1 = last.1.max(end),
                _ => merged.push((start, end)),
            }
        }
        merged.shrink_to_fit();
        Self(merged)
    }

    /// The range holding `ip`, if any.
    pub fn find(&self, ip: Ipv4Addr) -> Option<(Ipv4Addr, Ipv4Addr)> {
        let ip = u32::from(ip);
        let at = self.0.partition_point(|(start, _)| *start <= ip);
        let (start, end) = *self.0.get(at.checked_sub(1)?)?;
        (ip <= end).then(|| (Ipv4Addr::from(start), Ipv4Addr::from(end)))
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

fn range_of(text: &str) -> Option<(u32, u32)> {
    if let Ok(ip) = text.parse::<Ipv4Addr>() {
        return Some((ip.into(), ip.into()));
    }
    let net: Ipv4Net = text.parse().ok()?;
    Some((net.network().into(), net.broadcast().into()))
}

/// Parses a whole download; any line that is not understood rejects it (an HTML error page, a
/// truncated or changed format), so the previous copy is kept.
pub fn parse(format: Format, body: &[u8]) -> Result<Vec<(u32, u32)>, String> {
    let text = std::str::from_utf8(body).map_err(|_| "not UTF-8 text".to_string())?;
    let trimmed = text.trim_start();
    if trimmed.is_empty() {
        return Err("empty answer".into());
    }
    if trimmed.starts_with('<') {
        return Err("HTML answer instead of a list".into());
    }
    let mut ranges = Vec::new();
    let mut metadata = false;
    for (n, line) in text.lines().enumerate().map(|(n, l)| (n + 1, l.trim())) {
        if line.is_empty() || (format == Format::PlainIps && line.starts_with('#')) {
            continue;
        }
        let entry = match format {
            Format::PlainIps => range_of(line),
            Format::SpamhausJson => {
                let record: Value = serde_json::from_str(line).map_err(|_| format!("line {n}: not JSON"))?;
                if record["type"] == "metadata" {
                    metadata = true;
                    continue;
                }
                record["cidr"].as_str().and_then(range_of)
            }
        };
        ranges.push(entry.ok_or_else(|| format!("line {n}: not an IPv4 address or network"))?);
    }
    if format == Format::SpamhausJson && (!metadata || ranges.is_empty()) {
        return Err("incomplete DROP list (no metadata record or no networks)".into());
    }
    Ok(ranges)
}

fn copy_path(dir: &Path, source: &FeedSource) -> PathBuf {
    dir.join(format!("{}.txt", source.id))
}

/// Checks a download and, when it is good, makes it the stored copy (atomically). Returns the
/// number of entries; on any error the previous copy stays.
pub fn store_download(dir: &Path, source: &FeedSource, download: Result<Vec<u8>, String>) -> Result<usize, String> {
    let body = download?;
    if body.len() > source.max_bytes {
        return Err(format!("answer larger than {} bytes", source.max_bytes));
    }
    let entries = parse(source.format, &body)?.len();
    std::fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let target = copy_path(dir, source);
    let partial = target.with_extension("part");
    std::fs::write(&partial, &body).and_then(|()| std::fs::rename(&partial, &target)).map_err(|e| {
        let _ = std::fs::remove_file(&partial);
        format!("cannot store {}: {e}", target.display())
    })?;
    Ok(entries)
}

struct LoadedFeed {
    source: &'static FeedSource,
    ranges: RangeSet,
    updated_at: Option<String>,
}

#[derive(Clone)]
struct Attempt {
    at: Instant,
    error: Option<String>,
}

#[derive(Default)]
struct FeedState {
    dir: Option<PathBuf>,
    /// `None` until the copies are read (lazily, on the first lookup or status).
    loaded: Option<Vec<LoadedFeed>>,
    attempts: BTreeMap<&'static str, Attempt>,
}

static STATE: RwLock<FeedState> = RwLock::new(FeedState { dir: None, loaded: None, attempts: BTreeMap::new() });

fn modified_at(path: &Path) -> Option<SystemTime> {
    std::fs::metadata(path).and_then(|m| m.modified()).ok()
}

fn load_all(dir: &Path) -> Vec<LoadedFeed> {
    SOURCES
        .iter()
        .filter_map(|source| {
            let path = copy_path(dir, source);
            let body = std::fs::read(&path).ok()?;
            match parse(source.format, &body) {
                Ok(ranges) => Some(LoadedFeed {
                    source,
                    ranges: RangeSet::new(ranges),
                    updated_at: modified_at(&path).map(|t| chrono::DateTime::<chrono::Utc>::from(t).to_rfc3339()),
                }),
                Err(e) => {
                    tracing::warn!("threat feed copy {} ignored: {e}", path.display());
                    None
                }
            }
        })
        .collect()
}

/// `data/feeds/` under the project root.
pub fn feeds_dir(project_root: &Path) -> PathBuf {
    project_root.join("data").join("feeds")
}

/// Where the copies live (`data/feeds/`); forgets what was loaded from another folder.
pub fn configure(dir: PathBuf) {
    let mut state = STATE.write().unwrap_or_else(|e| e.into_inner());
    state.dir = Some(dir);
    state.loaded = None;
    state.attempts.clear();
}

fn with_loaded<T>(read: impl Fn(&[LoadedFeed]) -> T) -> T {
    {
        let state = STATE.read().unwrap_or_else(|e| e.into_inner());
        if let Some(loaded) = &state.loaded {
            return read(loaded);
        }
    }
    let mut state = STATE.write().unwrap_or_else(|e| e.into_inner());
    if state.loaded.is_none() {
        let loaded = state.dir.as_deref().map(load_all).unwrap_or_default();
        state.loaded = Some(loaded);
    }
    read(state.loaded.as_deref().unwrap_or_default())
}

/// A downloaded list matched `ip`.
#[derive(Debug, Clone)]
pub struct FeedHit {
    pub source: &'static FeedSource,
    pub first: Ipv4Addr,
    pub last: Ipv4Addr,
}

/// `None` when no list holds `ip`. `Err(())` when no downloaded copy is available at all (the
/// caller then uses its builtin fallback).
pub fn lookup(ip: Ipv4Addr) -> Result<Option<FeedHit>, ()> {
    with_loaded(|loaded| {
        if loaded.is_empty() {
            return Err(());
        }
        Ok(loaded.iter().find_map(|f| f.ranges.find(ip).map(|(first, last)| FeedHit { source: f.source, first, last })))
    })
}

/// (source names with a copy, total ranges); empty when only the builtin fallback is active.
pub fn loaded_summary() -> (Vec<&'static str>, usize) {
    with_loaded(|loaded| (loaded.iter().map(|f| f.source.name).collect(), loaded.iter().map(|f| f.ranges.len()).sum()))
}

/// Whether `source` should be downloaded now: its copy is missing or older than its refresh
/// interval, and the last attempt in this process failed long enough ago.
pub fn is_due(dir: &Path, source: &FeedSource, now: SystemTime, last_attempt: Option<Instant>) -> bool {
    if last_attempt.is_some_and(|at| at.elapsed() < RETRY_AFTER) {
        return false;
    }
    match modified_at(&copy_path(dir, source)) {
        Some(at) => now.duration_since(at).map_or(false, |age| age >= source.refresh),
        None => true,
    }
}

/// One pass of the job with an injected downloader: every due source is fetched and stored.
/// Returns (source id, entries or error) for each source tried.
pub async fn refresh_due<F, Fut>(dir: &Path, fetch: F) -> Vec<(&'static str, Result<usize, String>)>
where
    F: Fn(&'static FeedSource) -> Fut,
    Fut: Future<Output = Result<Vec<u8>, String>>,
{
    let mut outcomes = Vec::new();
    // no consent, or the group is off: the downloader is never called
    if !crate::egress::allowed(crate::egress::Group::ThreatFeeds) {
        return outcomes;
    }
    for source in SOURCES {
        // a success writes a fresh copy, so only failures need the in-memory retry guard
        let last_failure = STATE.read().unwrap_or_else(|e| e.into_inner()).attempts.get(source.id).filter(|a| a.error.is_some()).map(|a| a.at);
        if !is_due(dir, source, SystemTime::now(), last_failure) {
            continue;
        }
        let outcome = store_download(dir, source, fetch(source).await);
        match &outcome {
            Ok(n) => tracing::info!("threat feed {} updated: {n} entries", source.name),
            Err(e) => tracing::warn!("threat feed {} not updated, last good copy kept: {e}", source.name),
        }
        let mut state = STATE.write().unwrap_or_else(|e| e.into_inner());
        state.attempts.insert(source.id, Attempt { at: Instant::now(), error: outcome.as_ref().err().cloned() });
        if outcome.is_ok() {
            state.loaded = None;
        }
        outcomes.push((source.id, outcome));
    }
    outcomes
}

/// The real downloader: fixed HTTPS URL, no redirects, time and size capped.
pub async fn fetch_https(source: &'static FeedSource) -> Result<Vec<u8>, String> {
    if !crate::egress::allowed(crate::egress::Group::ThreatFeeds) {
        return Err("outbound traffic for threat feeds is not allowed".into());
    }
    let client = crate::http_client::internet()
        .timeout(FETCH_TIMEOUT)
        .user_agent(USER_AGENT)
        .build()
        .map_err(|e| e.to_string())?;
    let mut response = client.get(source.url).send().await.map_err(|e| e.to_string())?;
    if !response.status().is_success() {
        return Err(format!("HTTP {}", response.status()));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| e.to_string())? {
        if body.len() + chunk.len() > source.max_bytes {
            return Err(format!("answer larger than {} bytes", source.max_bytes));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Starts the refresh job (not in test runs, not with `OMNIA_THREAT_FEEDS=off`).
pub fn spawn(dir: PathBuf) {
    if crate::threats::is_test_env() || !switch_env(ENABLE_ENV, true) {
        tracing::info!("threat feed downloads are off");
        return;
    }
    tokio::spawn(async move {
        loop {
            refresh_due(&dir, fetch_https).await;
            tokio::time::sleep(TICK).await;
        }
    });
}

/// Per source `{id, name, url, licence, entries, updated_at, ok, error}`, the builtin fallback
/// and the total of ranges in use.
pub fn status() -> Value {
    let attempts = STATE.read().unwrap_or_else(|e| e.into_inner()).attempts.clone();
    let (sources, total) = with_loaded(|loaded| {
        let rows: Vec<Value> = SOURCES
            .iter()
            .map(|source| {
                let copy = loaded.iter().find(|f| f.source.id == source.id);
                let error = attempts.get(source.id).and_then(|a| a.error.clone());
                json!({
                    "id": source.id, "name": source.name, "url": source.url, "licence": source.licence,
                    "entries": copy.map_or(0, |f| f.ranges.len()),
                    "updated_at": copy.and_then(|f| f.updated_at.clone()),
                    "ok": copy.is_some() && error.is_none(),
                    "error": error,
                })
            })
            .collect();
        (rows, loaded.iter().map(|f| f.ranges.len()).sum::<usize>())
    });
    let builtin_active = total == 0 && sources.iter().all(|s| s["entries"] == 0);
    let builtin_entries = crate::threat_intel::builtin_entries();
    json!({
        "sources": sources,
        "builtin": { "id": crate::threat_intel::BUILTIN, "name": crate::threat_intel::BUILTIN, "entries": builtin_entries, "active": builtin_active },
        "total": if builtin_active { builtin_entries } else { total },
    })
}

/// `GET /api/security/threat-intel/status`
pub async fn status_route() -> Response {
    let status = tokio::task::spawn_blocking(status).await.unwrap_or_else(|_| json!({}));
    Json(json!({ "status": "success", "threat_intel": status })).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges_merge_and_find() {
        let set = RangeSet::new(vec![(10, 20), (15, 30), (31, 31), (50, 60)]);
        assert_eq!(set.0, vec![(10, 31), (50, 60)]);
        assert!(set.find(Ipv4Addr::from(9)).is_none());
        assert_eq!(set.find(Ipv4Addr::from(31)), Some((Ipv4Addr::from(10), Ipv4Addr::from(31))));
        assert!(set.find(Ipv4Addr::from(40)).is_none());
        assert!(set.find(Ipv4Addr::from(60)).is_some());
        assert!(set.find(Ipv4Addr::from(61)).is_none());
    }

    #[test]
    fn switch_values() {
        assert!(crate::util_parse::switch_is_on(None));
        assert!(!crate::util_parse::switch_is_on(Some(" OFF ")));
    }
}
