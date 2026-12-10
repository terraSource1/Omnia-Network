// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The refresh job: every `TICK` it downloads the enabled sources that are due (each source's
//! own interval; after a failure not again for `RETRY_AFTER`), stores what parsed and applies
//! retention. Offline, every attempt fails quietly (one warning when a source's error changes)
//! and the stored items stay. `OMNIA_THREAT_NEWS=off` keeps the job from starting; test runs
//! never download.

use super::import::{self, Retention, SourceState};
use super::sources::{self, Format, Source};
use crate::context::AppContext;
use crate::util_parse::switch_env;
use sqlx::SqlitePool;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

pub const ENABLE_ENV: &str = "OMNIA_THREAT_NEWS";
const TICK: Duration = Duration::from_secs(15 * 60);
const FIRST_DELAY: Duration = Duration::from_secs(90);
/// The least time between two attempts on one source after a failure.
pub const RETRY_AFTER_SECS: i64 = 3600;
/// A manual refresh still waits this long after the last attempt on a source.
pub const MANUAL_GAP_SECS: i64 = 15 * 60;

/// Whether the environment allows downloads (`OMNIA_THREAT_NEWS=off` forbids them).
pub fn env_enabled() -> bool {
    switch_env(ENABLE_ENV, true)
}

static RUNNING: AtomicBool = AtomicBool::new(false);

pub fn is_running() -> bool {
    RUNNING.load(Ordering::SeqCst)
}

fn age_secs(at: Option<&str>, now: chrono::DateTime<chrono::Utc>) -> Option<i64> {
    let at = chrono::DateTime::parse_from_rfc3339(at?).ok()?;
    Some((now - at.with_timezone(&chrono::Utc)).num_seconds())
}

/// Whether `source` should be downloaded now. `manual`: an Admin asked, so the interval is
/// skipped but not the gap that protects the source.
pub fn is_due(source: &Source, state: &SourceState, now: chrono::DateTime<chrono::Utc>, manual: bool) -> bool {
    if !state.enabled {
        return false;
    }
    let since_attempt = age_secs(state.last_attempt.as_deref(), now);
    if manual {
        return since_attempt.map_or(true, |a| a >= MANUAL_GAP_SECS);
    }
    if state.last_error.is_some() && since_attempt.is_some_and(|a| a < RETRY_AFTER_SECS) {
        return false;
    }
    age_secs(state.last_ok.as_deref(), now).map_or(true, |a| a >= source.refresh_secs as i64)
}

/// Where the KEV download is written while it is imported (deleted afterwards).
pub fn download_dir(project_root: &Path) -> PathBuf {
    project_root.join("data").join("threat_news")
}

/// The KEV source: the catalogue is downloaded through the vulnerability database (one copy,
/// one download for both features) when its copy there is a day old, then turned into items.
async fn refresh_kev<K, KFut>(pool: &SqlitePool, lite: bool, dir: &Path, retention: Retention, kev_fetch: &K) -> Result<usize, String>
where
    K: Fn(String, PathBuf, u64) -> KFut,
    KFut: Future<Output = Result<(), String>>,
{
    use crate::vuln::{feeds, store, Caps};
    store::ensure_tables(pool).await.map_err(|e| format!("storage error: {e}"))?;
    let caps = Caps::new(lite);
    let year = chrono::Datelike::year(&chrono::Utc::now());
    let kev = feeds::sources(&caps, year, false, false).into_iter().find(|s| s.kind == feeds::Kind::Kev).ok_or("no KEV source")?;
    let rows = store::sources(pool).await;
    if feeds::is_due(&kev, &rows, crate::util_time::now_secs()) && !crate::vuln::is_running() {
        let outcome = feeds::refresh_one(pool, &caps, dir, &kev, kev_fetch).await;
        if let Err(e) = store::record_attempt(pool, &kev.id, &outcome).await {
            tracing::warn!("vulnerability source status not saved: {e}");
        }
        outcome?;
    }
    let since = (chrono::Utc::now() - chrono::Duration::days(retention.max_days)).format("%Y-%m-%d").to_string();
    let items = import::kev_items(pool, &since).await.map_err(|e| format!("storage error: {e}"))?;
    if items.is_empty() {
        return Err("the KEV catalogue is not downloaded yet".into());
    }
    let source = sources::find(sources::KEV).ok_or("no KEV source")?;
    let stored = import::store_items(pool, source, &items, retention).await.map_err(|e| format!("storage error: {e}"))?;
    import::mark_kev_items(pool).await.map_err(|e| format!("storage error: {e}"))?;
    Ok(stored)
}

/// Downloads, parses and stores one feed source; a bad answer leaves the stored items alone.
async fn refresh_feed<F, Fut>(pool: &SqlitePool, source: &'static Source, retention: Retention, fetch: &F) -> Result<usize, String>
where
    F: Fn(&'static Source, String) -> Fut,
    Fut: Future<Output = Result<Vec<u8>, String>>,
{
    let body = fetch(source, source.url.to_string()).await?;
    if body.len() > source.max_bytes {
        return Err(format!("answer larger than {} bytes", source.max_bytes));
    }
    let format = source.format;
    let items = tokio::task::spawn_blocking(move || super::parse::parse(format, &body)).await.map_err(|e| e.to_string())??;
    import::store_items(pool, source, &items, retention).await.map_err(|e| format!("storage error: {e}"))
}

/// The CSAF source: each folder's change list, then the advisories changed since the last good
/// run (a day of overlap; the newest `csaf::MAX_FILES` on the first run). A bad advisory file is
/// skipped; a folder whose list cannot be read fails the run (what was stored stays).
async fn refresh_csaf<F, Fut>(pool: &SqlitePool, source: &'static Source, state: &SourceState, retention: Retention, fetch: &F) -> Result<usize, String>
where
    F: Fn(&'static Source, String) -> Fut,
    Fut: Future<Output = Result<Vec<u8>, String>>,
{
    use super::csaf;
    let since = state
        .last_ok
        .as_deref()
        .and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok())
        .map(|t| (t.with_timezone(&chrono::Utc) - chrono::Duration::days(1)).format("%Y-%m-%dT%H:%M:%SZ").to_string());
    let mut items = Vec::new();
    let mut failed = Vec::new();
    for folder in csaf::FOLDERS {
        let base = format!("{}{folder}", source.url);
        let list = csaf::parse_changes(&fetch(source, format!("{base}changes.csv")).await?).map_err(|e| format!("{folder}changes.csv: {e}"))?;
        for change in csaf::due_files(&list, since.as_deref()) {
            let parsed = match fetch(source, format!("{base}{}", change.path)).await {
                Ok(body) if body.len() <= source.max_bytes => tokio::task::spawn_blocking(move || csaf::parse_document(&body)).await.map_err(|e| e.to_string()).and_then(|r| r),
                Ok(_) => Err(format!("answer larger than {} bytes", source.max_bytes)),
                Err(e) => Err(e),
            };
            match parsed {
                Ok(item) => items.push(item),
                Err(e) => failed.push(format!("{folder}{}: {e}", change.path)),
            }
        }
    }
    if items.is_empty() && !failed.is_empty() {
        return Err(failed.join("; "));
    }
    if !failed.is_empty() {
        tracing::warn!("threat news: {} CISA CSAF files skipped, first: {}", failed.len(), failed[0]);
    }
    import::store_items(pool, source, &items, retention).await.map_err(|e| format!("storage error: {e}"))
}

/// One pass over the due sources with injected downloaders. Returns (source id, outcome) for
/// each source tried. `None` when another pass was running.
pub async fn refresh_due<F, Fut, K, KFut>(pool: &SqlitePool, lite: bool, dir: &Path, manual: bool, fetch: F, kev_fetch: K) -> Option<Vec<(&'static str, Result<usize, String>)>>
where
    F: Fn(&'static Source, String) -> Fut,
    Fut: Future<Output = Result<Vec<u8>, String>>,
    K: Fn(String, PathBuf, u64) -> KFut,
    KFut: Future<Output = Result<(), String>>,
{
    if RUNNING.swap(true, Ordering::SeqCst) {
        return None;
    }
    struct Running;
    impl Drop for Running {
        fn drop(&mut self) {
            RUNNING.store(false, Ordering::SeqCst);
        }
    }
    let _running = Running;
    let retention = Retention::new(lite);
    let states = match import::states(pool).await {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!("threat news tables not ready: {e}");
            return Some(Vec::new());
        }
    };
    let now = chrono::Utc::now();
    let mut tried = Vec::new();
    for source in sources::SOURCES {
        let Some(state) = states.iter().find(|s| s.id == source.id) else { continue };
        if !is_due(source, state, now, manual) {
            continue;
        }
        // no consent or the group is off: no attempt, the downloaders are never called. The KEV
        // catalogue follows the vulnerability lists, and their Admin switch too.
        let permitted = match source.format {
            Format::Kev => crate::egress::allowed(crate::egress::Group::VulnLists) && crate::vuln::admin_enabled(pool).await,
            _ => crate::egress::allowed(crate::egress::Group::ThreatNews),
        };
        if !permitted {
            continue;
        }
        let outcome = match source.format {
            Format::Kev => refresh_kev(pool, lite, dir, retention, &kev_fetch).await,
            Format::Csaf => refresh_csaf(pool, source, state, retention, &fetch).await,
            _ => refresh_feed(pool, source, retention, &fetch).await,
        };
        match &outcome {
            Ok(n) => tracing::info!("threat news source {} updated: {n} items", source.id),
            // one warning per new error; the same failure again (offline) is only a debug line
            Err(e) if state.last_error.as_deref() != Some(e.as_str()) => tracing::warn!("threat news source {} not updated, stored items kept: {e}", source.id),
            Err(e) => tracing::debug!("threat news source {} still failing: {e}", source.id),
        }
        if let Err(e) = import::record_attempt(pool, source, &outcome).await {
            tracing::warn!("threat news source status not saved: {e}");
        }
        tried.push((source.id, outcome));
    }
    if tried.iter().any(|(_, o)| o.is_ok()) {
        if let Err(e) = import::mark_exploited(pool).await {
            tracing::warn!("threat news KEV flags not updated: {e}");
        }
    }
    if let Err(e) = import::apply_retention(pool, retention).await {
        tracing::warn!("threat news retention not applied: {e}");
    }
    Some(tried)
}

/// One pass with the real downloaders.
pub async fn refresh(ctx: &AppContext, manual: bool) -> bool {
    let dir = download_dir(&ctx.settings.project_root);
    refresh_due(&ctx.pool, ctx.settings.lite, &dir, manual, super::fetch::fetch_https, crate::vuln::feeds::fetch_https).await.is_some()
}

/// Starts the job (not in test runs, not with `OMNIA_THREAT_NEWS=off`).
pub fn spawn(ctx: AppContext) {
    if crate::threats::is_test_env() || cfg!(test) || !env_enabled() {
        tracing::info!("threat news downloads are off");
        return;
    }
    tokio::spawn(async move {
        tokio::time::sleep(FIRST_DELAY).await;
        loop {
            refresh(&ctx, false).await;
            tokio::time::sleep(TICK).await;
        }
    });
}
