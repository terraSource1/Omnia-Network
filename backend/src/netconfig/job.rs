// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The backups: once a day at `netconfig_hour` (server local time, 0-23, default 2, through the
//! digest scheduler like `network_check_hour` and `nightly-scan`), switched off with
//! `netconfig_enabled = false`, plus "Back up now". One device at a time (`RUN_LOCK`), each session
//! with its own time limit. No job runs in tests or with `OMNIA_NETCONFIG=off`.
//!
//! Alerts go through the existing threat path (`ThreatEngine::record_threat`, as the new-open-port
//! alert of the server inventory does): the Threat centre, the open pages, the e-mail and the alert
//! channels. `NETCONFIG_CHANGED` for every stored version after the first, `NETCONFIG_BACKUP_FAILING`
//! when a device fails three times in a row. Both are scan findings (the device is not an
//! attacker, the safe-list does not apply) re-armed at once: a change after a handled alert is
//! alerted again; while an alert of the same device is still open, the new change updates it.
//! Both are also written to the security audit chain (`netconfig_changed`,
//! `netconfig_backup_failing`), with the line counts and the version, never configuration text.

use super::collect::{self, Profile};
use super::redact::{self, Redactor, MAX_CONFIG_BYTES};
use super::store::{self, Device, NewVersion};
use crate::audit_chain::SYSTEM_ACTOR;
use crate::context::AppContext;
use crate::digest_schedule::{DigestJob, RunFuture};
use crate::server_msg::Msg;
use crate::threats::NewThreat;
use crate::util_time::now_iso;
use chrono::Local;
use std::collections::HashSet;
use std::sync::Mutex;

pub const HOUR_KEY: &str = "netconfig_hour";
pub const DEFAULT_HOUR: u32 = 2;
pub const MAX_HOUR: u32 = 23;
pub const ENABLED_KEY: &str = "netconfig_enabled";
pub const CHANGED_THREAT: &str = "NETCONFIG_CHANGED";
pub const FAILING_THREAT: &str = "NETCONFIG_BACKUP_FAILING";
/// Failures in a row that raise the "backup failing" alert (once, when reached).
pub const FAILURES_ALERT: i64 = 3;

/// The daily run at `netconfig_hour`.
pub static JOB: DigestJob = DigestJob { name: "netconfig", weekday_setting: None, hour_setting: (HOUR_KEY, DEFAULT_HOUR), run: run_job };

/// One device at a time, scheduled or not.
static RUN_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
/// Devices with a "Back up now" waiting or running.
static QUEUED: Mutex<Option<HashSet<i64>>> = Mutex::new(None);

/// What one backup did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The configuration is the stored one (volatile lines aside): nothing stored.
    Unchanged,
    /// The device's first version.
    First { version: i64 },
    Changed { version: i64, added: i64, removed: i64 },
    Failed(&'static str),
}

pub fn job_enabled() -> bool {
    !crate::threats::is_test_env() && super::env_enabled()
}

/// The Admin switch of the daily run (on until switched off).
pub async fn schedule_enabled(pool: &sqlx::SqlitePool) -> bool {
    let stored: Option<String> = sqlx::query_scalar("SELECT value FROM system_settings WHERE key = ?").bind(ENABLED_KEY).fetch_optional(pool).await.unwrap_or(None);
    stored.as_deref().map(str::trim) != Some("false")
}

fn run_job(ctx: AppContext) -> RunFuture {
    Box::pin(async move {
        if !schedule_enabled(&ctx.pool).await {
            return Ok(None);
        }
        run_all(&ctx).await.map(Some).map_err(|e| e.to_string())
    })
}

/// Backs up every enabled device with an accepted host key, one after the other; returns how many ran.
pub async fn run_all(ctx: &AppContext) -> Result<i64, sqlx::Error> {
    store::ensure_schema(&ctx.pool).await?;
    let ids: Vec<i64> =
        sqlx::query_scalar("SELECT id FROM netconfig_devices WHERE enabled = 1 AND host_key IS NOT NULL AND pending_host_key IS NULL ORDER BY id").fetch_all(&ctx.pool).await?;
    let mut ran = 0;
    for id in ids {
        if backup_device(ctx, id).await?.is_some() {
            ran += 1;
        }
    }
    Ok(ran)
}

/// Reads, redacts and stores one device's configuration, then alerts. `Ok(None)`: no such device.
pub async fn backup_device(ctx: &AppContext, id: i64) -> Result<Option<Outcome>, sqlx::Error> {
    let _turn = RUN_LOCK.lock().await;
    store::ensure_schema(&ctx.pool).await?;
    let Some(device) = store::load(&ctx.pool, id).await? else { return Ok(None) };
    let outcome = match take(ctx, &device).await? {
        Ok(outcome) => outcome,
        Err(code) => Outcome::Failed(code),
    };
    let at = now_iso();
    match &outcome {
        Outcome::Failed(code) => {
            let failures = store::record_run(&ctx.pool, id, &at, Some(code)).await?;
            tracing::info!("netconfig device {id}: backup failed: {code} ({failures} in a row)");
            if failures == FAILURES_ALERT {
                alert_failing(ctx, &device, failures, code).await;
            }
        }
        Outcome::Unchanged | Outcome::First { .. } | Outcome::Changed { .. } => {
            store::record_run(&ctx.pool, id, &at, None).await?;
            if let Outcome::Changed { version, added, removed } = outcome {
                tracing::info!("netconfig device {id}: configuration changed (version {version}, +{added} -{removed})");
                alert_changed(ctx, &device, version, added, removed).await;
            }
        }
    }
    Ok(Some(outcome))
}

/// The backup itself. `Ok(Err(code))`: the device could not be read or its text not stored.
async fn take(ctx: &AppContext, device: &Device) -> Result<Result<Outcome, &'static str>, sqlx::Error> {
    let Some(profile) = Profile::parse(&device.profile) else { return Ok(Err("local_error")) };
    let known_hosts = match store::write_known_hosts(&ctx.pool, &ctx.settings.project_root).await? {
        Ok(path) => path,
        Err(e) => return Ok(Err(e.code())),
    };
    let config = match collect::fetch_config(&ctx.settings.project_root, device, &known_hosts).await {
        Ok(config) => config,
        Err(code) => return Ok(Err(code)),
    };
    let key = match redact::redact_key(&ctx.pool).await {
        Ok(key) => key,
        Err(e) => {
            tracing::error!("netconfig: {e}");
            return Ok(Err("local_error"));
        }
    };
    // pure noise (byte counts, clock-period, checksums, export timestamps) is not even stored
    let content = redact::for_diff(&Redactor::new(&key).redact(profile, &config));
    drop(config);
    if content.len() > MAX_CONFIG_BYTES {
        return Ok(Err("output_too_large"));
    }
    let sha256 = redact::fingerprint(&content);
    let previous = store::latest_version(&ctx.pool, device.id).await?;
    if previous.as_ref().is_some_and(|(_, sha, _)| *sha == sha256) {
        return Ok(Ok(Outcome::Unchanged));
    }
    let (added, removed) = super::diff::counts(previous.as_ref().map_or("", |(_, _, text)| text.as_str()), &content);
    let taken_at = now_iso();
    let version = store::insert_version(&ctx.pool, &NewVersion { device_id: device.id, taken_at: &taken_at, sha256: &sha256, content: &content, lines_added: added, lines_removed: removed }).await?;
    Ok(Ok(match previous {
        None => Outcome::First { version },
        Some(_) => Outcome::Changed { version, added, removed },
    }))
}

fn threat(device: &Device, threat_type: &str, details: String, msg: Msg) -> NewThreat {
    NewThreat {
        threat_type: threat_type.into(),
        source_ip: crate::host_inventory::port_watch::ip_of(&device.address),
        details,
        details_msg: Some(msg),
        severity: "MEDIUM".into(),
        hostname: Some(device.name.clone()),
        // Omnia's own reading of the device, not an attacker: the safe-list does not apply
        scan_finding: true,
        // a handled alert never hides the next change
        rearm_after_secs: Some(0),
        ..Default::default()
    }
}

async fn alert_changed(ctx: &AppContext, device: &Device, version: i64, added: i64, removed: i64) {
    let details = format!("Configuration of network device {} changed (version {version}): +{added} -{removed} lines", device.name);
    let msg = Msg::new("netconfig.changed").with("device", device.name.as_str()).with("version", version).with("added", added).with("removed", removed).with("id", device.id);
    ctx.threats.record_quietly(threat(device, CHANGED_THREAT, details, msg)).await;
    let audit = format!("Network device {} ({}): configuration changed, version {version}, +{added} -{removed} lines", device.id, device.name);
    crate::audit_chain::record(&ctx.pool, SYSTEM_ACTOR, "", "netconfig_changed", &audit).await;
}

async fn alert_failing(ctx: &AppContext, device: &Device, failures: i64, code: &str) {
    let details = format!("Configuration backup of network device {} failed {failures} times in a row: {code}", device.name);
    let msg = Msg::new("netconfig.backup_failing").with("device", device.name.as_str()).with("count", failures).with("error", code).with("id", device.id);
    ctx.threats.record_quietly(threat(device, FAILING_THREAT, details, msg)).await;
    let audit = format!("Network device {} ({}): configuration backup failed {failures} times in a row ({code})", device.id, device.name);
    crate::audit_chain::record(&ctx.pool, SYSTEM_ACTOR, "", "netconfig_backup_failing", &audit).await;
}

pub fn is_queued(id: i64) -> bool {
    QUEUED.lock().unwrap_or_else(|e| e.into_inner()).as_ref().is_some_and(|set| set.contains(&id))
}

/// "Back up now": runs in a task of its own after any backup already running (a caller that goes
/// away does not cut it short); the handle gives its outcome. `Err`: one is already waiting or
/// running for this device.
pub fn start(ctx: &AppContext, id: i64) -> Result<tokio::task::JoinHandle<Option<Outcome>>, &'static str> {
    {
        let mut queued = QUEUED.lock().unwrap_or_else(|e| e.into_inner());
        if !queued.get_or_insert_with(HashSet::new).insert(id) {
            return Err("already_running");
        }
    }
    let ctx = ctx.clone();
    Ok(tokio::spawn(async move {
        let outcome = backup_device(&ctx, id).await.unwrap_or_else(|e| {
            tracing::warn!("netconfig device {id}: backup not stored: {e}");
            Some(Outcome::Failed("local_error"))
        });
        if let Some(set) = QUEUED.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
            set.remove(&id);
        }
        outcome
    }))
}

/// The daily run; nothing starts in tests or with `OMNIA_NETCONFIG=off`.
pub fn spawn(ctx: AppContext) {
    if !job_enabled() {
        tracing::info!("Network configuration backup job off (test run or {}=off)", super::ENABLE_ENV);
        return;
    }
    tokio::spawn(async move {
        loop {
            crate::digest_schedule::tick(&ctx, &JOB, Local::now().naive_local()).await;
            tokio::time::sleep(crate::digest_schedule::TICK).await;
        }
    });
}
