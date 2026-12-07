// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Local vulnerability database (session 8). Official lists are downloaded on a schedule and
//! matched here, on the Omnia server: product names, versions and hostnames never leave the
//! company (there is no online lookup anywhere in this module).
//!
//! - Sources (`feeds`): CISA KEV (already exploited, sorted first), NVD CVE JSON 2.0 year feeds
//!   plus the daily "modified" feed (CPE matches for Windows programs and network firmware), OSV
//!   exports of AlmaLinux, Rocky Linux and Alpine (distribution packages); CISA ICS / ICSMA
//!   advisories (`cisa`, off by default), which name the advisory of a finding.
//! - Assets (`matcher`): software lists sent by endpoint agents (`POST /api/endpoint/software`)
//!   and the firmware of SNMP devices read from sysDescr/sysObjectID (`identify`).
//! - Imported by hand (session 19g, `import_routes`): the same official files, uploaded by an Admin
//!   for a server without internet, read by the same importers.
//! - Results: per asset the CVEs with severity, KEV flag and fixed version, and the items that
//!   could not be identified with the reason (never a silent "no vulnerabilities").
//!
//! Off by default: an Admin enables the downloads (`/api/vuln/settings`). `OMNIA_VULN=off` keeps
//! the job from starting at all (tests, smoke server). Memory: one record in memory while a feed
//! is read, at most two batches queued; rows capped (`Caps`, halved or tighter in Lite).

pub mod cisa;
pub mod feeds;
pub mod host_check;
pub mod identify;
pub mod identify_dpkg;
pub mod identify_device;
pub mod identify_hardware;
pub mod import_routes;
pub mod matcher;
pub mod notices;
pub mod nvd;
pub mod osv;
pub mod routes;
pub mod store;
pub mod stream;
pub mod version;

#[cfg(test)]
mod tests;

use crate::context::AppContext;
use crate::util_parse::switch_is_on;
use sqlx::SqlitePool;
use std::future::Future;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

pub const ENABLE_ENV: &str = "OMNIA_VULN";
pub const ENABLED_KEY: &str = "vuln_enabled";
pub const OSV_KEY: &str = "vuln_osv_enabled";
pub const CISA_ICS_KEY: &str = "vuln_cisa_ics_enabled";
const TICK: Duration = Duration::from_secs(30 * 60);
/// SNMP devices are re-checked at most this often (their sysDescr changes after a firmware update).
const SNMP_RECHECK_SECS: f64 = 6.0 * 3600.0;

/// Whether the environment allows the job (`OMNIA_VULN=off` forbids it).
pub fn env_enabled() -> bool {
    switch_is_on(std::env::var(ENABLE_ENV).ok().as_deref())
}

/// One vulnerability as stored (NVD CVE or OSV advisory).
#[derive(Debug, Clone, PartialEq)]
pub struct CveRecord {
    pub id: String,
    pub severity: &'static str,
    pub cvss: Option<f64>,
    pub published: String,
    pub summary: String,
    /// CVE ids an OSV advisory fixes, comma-separated.
    pub aliases: String,
    pub affected: Vec<Affected>,
    /// NVD marks withdrawn ids "Rejected": their rows are removed.
    pub rejected: bool,
}

/// One affected product and version range.
#[derive(Debug, Clone, PartialEq)]
pub struct Affected {
    pub source: &'static str,
    pub part: String,
    pub vendor: String,
    pub product: String,
    pub range: version::Range,
}

/// Row caps and stored detail; Lite keeps fewer years (`feeds::LITE_YEARS`), no summaries and
/// about a third of the rows.
#[derive(Debug, Clone, PartialEq)]
pub struct Caps {
    pub lite: bool,
    pub affected_rows: i64,
    pub summary_chars: usize,
    pub findings_per_asset: usize,
    pub unidentified_per_asset: usize,
    pub software_per_agent: usize,
}

impl Caps {
    pub fn new(lite: bool) -> Self {
        if lite {
            Caps { lite, affected_rows: 600_000, summary_chars: 0, findings_per_asset: 200, unidentified_per_asset: 150, software_per_agent: 2_500 }
        } else {
            Caps { lite, affected_rows: 2_000_000, summary_chars: 240, findings_per_asset: 500, unidentified_per_asset: 300, software_per_agent: 5_000 }
        }
    }
}

pub async fn admin_enabled(pool: &SqlitePool) -> bool {
    store::get_setting(pool, ENABLED_KEY).await.is_some_and(|v| v == "1")
}

pub async fn osv_enabled(pool: &SqlitePool) -> bool {
    // on unless an Admin switched the distribution lists off
    store::get_setting(pool, OSV_KEY).await.map_or(true, |v| v == "1")
}

pub async fn cisa_ics_enabled(pool: &SqlitePool) -> bool {
    // off unless an Admin switched the CISA ICS advisories on
    store::get_setting(pool, CISA_ICS_KEY).await.is_some_and(|v| v == "1")
}

/// Set while a refresh runs, so a manual refresh never overlaps the scheduled one.
static RUNNING: AtomicBool = AtomicBool::new(false);

pub fn is_running() -> bool {
    RUNNING.load(Ordering::SeqCst)
}

/// Clears `RUNNING` however the work holding it ends (a panic or a dropped task included).
pub struct Running(());

impl Drop for Running {
    fn drop(&mut self) {
        RUNNING.store(false, Ordering::SeqCst);
    }
}

/// Marks a refresh or a manual import running; `None` when one already is.
pub fn try_start() -> Option<Running> {
    (!RUNNING.swap(true, Ordering::SeqCst)).then_some(Running(()))
}

/// One refresh: due downloads, then a re-check of every asset when a list changed. Returns false
/// when another refresh was already running.
pub async fn refresh(ctx: &AppContext) -> bool {
    refresh_with(ctx, feeds::fetch_https).await
}

/// [`refresh`] with the given downloader (`feeds::fetch_https` outside tests). Every source tried
/// is recorded in `vuln_sources` by `feeds::refresh_due` (a failure with its error and a warning
/// line); a pass that tried anything ends with one summary line.
pub async fn refresh_with<F, Fut>(ctx: &AppContext, fetch: F) -> bool
where
    F: Fn(String, PathBuf, u64) -> Fut,
    Fut: Future<Output = Result<(), String>>,
{
    let Some(_running) = try_start() else {
        tracing::info!("vulnerability list update skipped: another update or import is running");
        return false;
    };
    let caps = Caps::new(ctx.settings.lite);
    let pool = &ctx.pool;
    if let Err(e) = store::ensure_tables(pool).await {
        tracing::warn!("vulnerability lists not updated, tables not ready: {e}");
        return true;
    }
    let year = chrono::Datelike::year(&chrono::Utc::now());
    let list = feeds::sources(&caps, year, osv_enabled(pool).await, cisa_ics_enabled(pool).await);
    let dir = feeds::download_dir(&ctx.settings.project_root);
    let tried = feeds::refresh_due(pool, &caps, &dir, &list, fetch).await;
    let failed = tried.iter().filter(|(_, outcome)| outcome.is_err()).count();
    if failed > 0 {
        tracing::warn!("vulnerability list update: {} of {} lists failed (errors on the Vulnerabilities page)", failed, tried.len());
    } else if !tried.is_empty() {
        tracing::info!("vulnerability list update: {} lists updated", tried.len());
    }
    if tried.iter().any(|(_, outcome)| outcome.is_ok()) {
        recheck_all(ctx).await;
    }
    true
}

/// One tick of the scheduled job: nothing until an Admin switched the downloads on, then
/// [`refresh_with`]. Returns whether a refresh ran.
pub async fn scheduled_refresh<F, Fut>(ctx: &AppContext, fetch: F) -> bool
where
    F: Fn(String, PathBuf, u64) -> Fut,
    Fut: Future<Output = Result<(), String>>,
{
    admin_enabled(&ctx.pool).await && refresh_with(ctx, fetch).await
}

/// Starts a refresh in the background (`POST /api/vuln/refresh`, and the downloads just switched
/// on); false when one is already running.
pub fn start_refresh(ctx: &AppContext) -> bool {
    if is_running() {
        return false;
    }
    let ctx = ctx.clone();
    tokio::spawn(async move {
        refresh(&ctx).await;
    });
    true
}

/// The matching run after a list changed (downloaded or imported by hand): every asset again.
pub async fn recheck_all(ctx: &AppContext) {
    let caps = Caps::new(ctx.settings.lite);
    if let Err(e) = matcher::check_all(&ctx.pool, &caps).await {
        tracing::warn!("vulnerability re-check failed: {e}");
    }
    // session 19b C: biomedical products, with their Threat centre notices
    if let Err(e) = crate::biomed::vulns::check_all_products(ctx).await {
        tracing::warn!("biomedical vulnerability re-check failed: {e}");
    }
    // session 19e C: OT assets (PLCs, HMIs, drives), with their Threat centre notices
    if let Err(e) = crate::ot_vulns::check_all(ctx).await {
        tracing::warn!("OT vulnerability re-check failed: {e}");
    }
    // session 20f: Threat centre notices for the PCs, SNMP devices and SSH servers
    notices::raise_logged(ctx).await;
    // session 15 C: advice for the new findings, in the background (paced sends)
    let advice_ctx = ctx.clone();
    tokio::spawn(async move {
        if let Err(e) = crate::iot::advice_job::run(&advice_ctx).await {
            tracing::warn!("vulnerability advice run failed: {e}");
        }
    });
}

/// Starts the scheduled job (not in test runs, not with `OMNIA_VULN=off`). Each tick does nothing
/// until an Admin enabled the downloads; the switch is logged whenever it changes, so the journal
/// always tells why no list arrives.
pub fn spawn(ctx: AppContext) {
    if crate::threats::is_test_env() || !env_enabled() {
        tracing::info!("vulnerability downloads are off");
        return;
    }
    tokio::spawn(async move {
        let mut last_snmp = 0.0;
        let mut was_enabled = None;
        loop {
            let enabled = admin_enabled(&ctx.pool).await;
            if was_enabled != Some(enabled) {
                was_enabled = Some(enabled);
                if enabled {
                    tracing::info!("vulnerability list downloads are on: due lists are looked for every {} minutes", TICK.as_secs() / 60);
                } else {
                    tracing::info!("vulnerability list downloads are off until an Admin switches them on (Vulnerabilities page): no CVE list is fetched, devices are not checked");
                }
            }
            if enabled {
                scheduled_refresh(&ctx, feeds::fetch_https).await;
                let now = crate::util_time::now_secs();
                if now - last_snmp >= SNMP_RECHECK_SECS {
                    last_snmp = now;
                    match matcher::check_snmp_devices(&ctx.pool, &Caps::new(ctx.settings.lite)).await {
                        Ok(_) => notices::raise_logged(&ctx).await,
                        Err(e) => tracing::warn!("SNMP firmware check failed: {e}"),
                    }
                }
            }
            tokio::time::sleep(TICK).await;
        }
    });
}
