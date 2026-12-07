// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Microsoft Defender on Windows PCs without an agent (session 8): WS-Management over HTTPS
//! (port 5986), per-PC credentials sealed with `secret_box`, optional pinned certificate.
//!
//! Read only plus "start a Defender scan": the fixed allow-list is in `defender.rs`. Omnia never
//! changes a Defender or PC setting. Alerts (threats): Defender off, real-time protection off,
//! signatures older than 3 days (or of unknown age), new detections. A check that could not run
//! stores its error code and never a status: the UI shows the error, never "all OK".
//!
//! Off by default: an Admin switches the checks on (`PUT /api/winrm/settings`);
//! `OMNIA_WINRM=off` keeps them off and the background loop never starts.

pub mod client;
pub mod defender;
pub mod routes;

use crate::context::AppContext;
use crate::server_msg::Msg;
use crate::service_checks::Policy;
use crate::threats::NewThreat;
use crate::util_time::now_secs;
use client::{Session, Target, WinrmError};
use defender::{Command, Detection, Evaluation, Products, Status};
use serde_json::{json, Value};
use sqlx::{Row, SqlitePool};
use std::collections::HashSet;
use std::sync::Mutex;
use std::time::Duration;

pub const ENABLE_ENV: &str = "OMNIA_WINRM";
pub const ENABLED_KEY: &str = "winrm_enabled";
pub const INTERVAL_KEY: &str = "winrm_interval_minutes";
pub const DEFAULT_INTERVAL_MINUTES: i64 = 60;
pub const MIN_INTERVAL_MINUTES: i64 = 15;
pub const MAX_INTERVAL_MINUTES: i64 = 1440;
/// PCs at most (Lite halves it).
pub const MAX_HOSTS: i64 = 500;
/// Stored detections per PC and in total (Lite halves the total).
pub const MAX_DETECTIONS_PER_HOST: i64 = 200;
pub const MAX_DETECTIONS_TOTAL: i64 = 20_000;
/// Scans running at the same time, all PCs together.
pub const MAX_RUNNING_SCANS: usize = 4;
const LOOP_TICK: Duration = Duration::from_secs(60);
/// PCs checked by one loop tick at most (the rest wait for the next tick).
const CHECKS_PER_TICK: i64 = 10;
const STATUS_WAIT: Duration = Duration::from_secs(120);
const QUICK_SCAN_WAIT: Duration = Duration::from_secs(2 * 3600);
const FULL_SCAN_WAIT: Duration = Duration::from_secs(12 * 3600);
/// Detections older than this when first seen are listed but raise no alert.
const DETECTION_ALERT_WINDOW_SECS: f64 = 7.0 * 86_400.0;
pub const THREAT_DEFENDER_OFF: &str = "DEFENDER_DISABLED";
pub const THREAT_REALTIME_OFF: &str = "DEFENDER_REALTIME_OFF";
pub const THREAT_SIGNATURES_OLD: &str = "DEFENDER_SIGNATURES_OLD";
pub const THREAT_DETECTION: &str = "DEFENDER_DETECTION";

const TABLES: &str = "
    CREATE TABLE IF NOT EXISTS winrm_hosts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        host TEXT NOT NULL,
        port INTEGER NOT NULL DEFAULT 5986,
        username TEXT NOT NULL,
        password_sealed TEXT NOT NULL,
        cert_sha256 TEXT,
        enabled INTEGER NOT NULL DEFAULT 1,
        created_at REAL NOT NULL,
        created_by TEXT NOT NULL DEFAULT '',
        last_checked_at REAL,
        last_ok INTEGER,
        last_error TEXT,
        presented_sha256 TEXT,
        status_json TEXT,
        status_at REAL,
        findings TEXT NOT NULL DEFAULT '',
        scan_state TEXT NOT NULL DEFAULT '',
        scan_type TEXT NOT NULL DEFAULT '',
        scan_started_at REAL,
        scan_finished_at REAL,
        scan_error TEXT);
    CREATE TABLE IF NOT EXISTS winrm_detections (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        host_id INTEGER NOT NULL,
        detection_id TEXT NOT NULL,
        threat_id TEXT NOT NULL DEFAULT '',
        name TEXT,
        severity INTEGER,
        detected_at REAL,
        status INTEGER,
        resources_json TEXT NOT NULL DEFAULT '[]',
        first_seen REAL NOT NULL,
        UNIQUE (host_id, detection_id));
    CREATE INDEX IF NOT EXISTS idx_winrm_detections_host ON winrm_detections (host_id, first_seen);
";

pub async fn ensure_tables(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::raw_sql(TABLES).execute(pool).await.map(|_| ())
}

pub fn env_enabled() -> bool {
    crate::util_parse::switch_is_on(std::env::var(ENABLE_ENV).ok().as_deref())
}

pub async fn setting(pool: &SqlitePool, key: &str) -> Option<String> {
    sqlx::query_scalar("SELECT value FROM system_settings WHERE key = ?").bind(key).fetch_optional(pool).await.ok().flatten()
}

pub async fn store_setting(pool: &SqlitePool, key: &str, value: &str) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO system_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
        .bind(key)
        .bind(value)
        .execute(pool)
        .await
        .map(|_| ())
}

pub async fn setting_enabled(pool: &SqlitePool) -> bool {
    setting(pool, ENABLED_KEY).await.is_some_and(|v| v.trim() == "true")
}

/// The checks are on: the Admin switched them on and the environment does not force them off.
pub async fn enabled(pool: &SqlitePool) -> bool {
    env_enabled() && setting_enabled(pool).await
}

pub async fn interval_minutes(pool: &SqlitePool) -> i64 {
    setting(pool, INTERVAL_KEY)
        .await
        .and_then(|v| v.trim().parse::<i64>().ok())
        .filter(|m| (MIN_INTERVAL_MINUTES..=MAX_INTERVAL_MINUTES).contains(m))
        .unwrap_or(DEFAULT_INTERVAL_MINUTES)
}

pub fn max_hosts(lite: bool) -> i64 {
    if lite {
        MAX_HOSTS / 2
    } else {
        MAX_HOSTS
    }
}

fn max_detections_total(lite: bool) -> i64 {
    if lite {
        MAX_DETECTIONS_TOTAL / 2
    } else {
        MAX_DETECTIONS_TOTAL
    }
}

/// Addresses a PC may have: the LAN, never loopback/link-local/metadata (tests may allow loopback).
pub fn policy() -> Policy {
    Policy::from_env()
}

/// The connection data of one stored PC, the password opened from its seal. A seal that cannot
/// be opened is `Err(CredentialsUnreadable)`: the PC is never contacted with empty credentials
/// (that would read as "wrong password" and count as a failed logon on the PC).
pub async fn target_of(pool: &SqlitePool, id: i64) -> Result<Option<(String, Result<Target, WinrmError>)>, sqlx::Error> {
    let row = sqlx::query("SELECT name, host, port, username, password_sealed, cert_sha256 FROM winrm_hosts WHERE id = ?").bind(id).fetch_optional(pool).await?;
    let Some(row) = row else { return Ok(None) };
    let password = match crate::secret_box::open_or_plain(&row.get::<String, _>("password_sealed")) {
        Ok(p) => p,
        Err(e) => {
            tracing::error!("winrm host {id}: password not readable: {e:?}");
            return Ok(Some((row.get("name"), Err(WinrmError::CredentialsUnreadable))));
        }
    };
    let port: i64 = row.get("port");
    Ok(Some((
        row.get("name"),
        Ok(Target {
            host: row.get("host"),
            port: u16::try_from(port).unwrap_or(client::DEFAULT_PORT),
            username: row.get("username"),
            password,
            pinned_sha256: row.get("cert_sha256"),
        }),
    )))
}

/// What one check read from a PC. Each part is None when its command could not run (Defender
/// missing or not running, Security Center absent on Server); a connection failure fails the
/// whole check instead.
#[derive(Debug, Clone, PartialEq)]
pub struct Reading {
    pub status: Option<Status>,
    pub products: Option<Products>,
    pub detections: Option<Vec<Detection>>,
}

async fn run(session: &Session, command: Command, wait: Duration) -> Result<String, WinrmError> {
    let out = session.run_powershell(command.script(), wait).await?;
    if out.exit_code.unwrap_or(0) != 0 {
        return Err(WinrmError::DefenderUnavailable);
    }
    Ok(out.stdout)
}

/// A command whose failure on the PC side is an answer ("not available"), not an error.
async fn optional(session: &Session, command: Command) -> Result<Option<String>, WinrmError> {
    match run(session, command, STATUS_WAIT).await {
        Ok(out) => Ok(Some(out)),
        Err(WinrmError::DefenderUnavailable) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Reads Defender's status and detections and the Security Center products (fixed commands).
pub async fn read_defender(target: &Target, policy: Policy) -> Result<Reading, WinrmError> {
    let session = Session::open(target, policy).await?;
    let status = optional(&session, Command::Status).await?.and_then(|o| defender::parse_status(&o));
    let products = optional(&session, Command::Products).await?.and_then(|o| defender::parse_products(&o));
    let detections = match status {
        Some(_) => optional(&session, Command::Detections).await?.and_then(|o| defender::parse_detections(&o)),
        None => None,
    };
    if status.is_none() && products.as_ref().is_none_or(|p| !p.available) {
        return Err(WinrmError::DefenderUnavailable);
    }
    Ok(Reading { status, products, detections })
}

/// Starts a Defender scan and waits until Defender reports it finished.
pub async fn run_scan(target: &Target, policy: Policy, scan: Command) -> Result<(), WinrmError> {
    let wait = if scan == Command::FullScan { FULL_SCAN_WAIT } else { QUICK_SCAN_WAIT };
    let session = Session::open(target, policy).await?;
    run(&session, scan, wait).await.map(|_| ())
}

/// Threat type, severity and translated message of a finding (literal codes: the locale check
/// reads literal Msg::new calls).
fn finding_threat(code: &str) -> Option<(&'static str, &'static str, Msg)> {
    match code {
        "defender_off" => Some((THREAT_DEFENDER_OFF, "HIGH", Msg::new("winrm.threat.defender_off"))),
        "realtime_off" => Some((THREAT_REALTIME_OFF, "HIGH", Msg::new("winrm.threat.realtime_off"))),
        "signatures_old" => Some((THREAT_SIGNATURES_OLD, "MEDIUM", Msg::new("winrm.threat.signatures_old"))),
        "other_av_outdated" => Some((THREAT_SIGNATURES_OLD, "MEDIUM", Msg::new("winrm.threat.other_av_outdated"))),
        _ => None,
    }
}

fn finding_text(code: &str, name: &str, host: &str, product: &str) -> String {
    match code {
        "defender_off" => format!("Nessun antivirus attivo sul PC {name} ({host}): Microsoft Defender spento e nessun altro antivirus abilitato."),
        "realtime_off" => format!("Protezione in tempo reale di Microsoft Defender disattivata sul PC {name} ({host})."),
        "other_av_outdated" => format!("L'antivirus {product} sul PC {name} ({host}) segnala firme non aggiornate."),
        _ => format!("Firme di Microsoft Defender più vecchie di 3 giorni (o di età sconosciuta) sul PC {name} ({host})."),
    }
}

/// Raises a threat for every finding that was not there at the previous check.
async fn alert_findings(ctx: &AppContext, name: &str, host: &str, previous: &str, eval: &Evaluation) {
    let before: HashSet<&str> = previous.split(',').filter(|c| !c.is_empty()).collect();
    let product = eval.protected_by.clone().unwrap_or_default();
    for code in eval.findings.iter().filter(|c| !before.contains(**c)) {
        let Some((threat_type, severity, msg)) = finding_threat(code) else { continue };
        ctx.threats
            .record_quietly(NewThreat {
                threat_type: threat_type.into(),
                source_ip: host.to_string(),
                hostname: Some(name.to_string()),
                details: finding_text(code, name, host, &product),
                details_msg: Some(msg.with("name", name).with("host", host).with("product", product.as_str())),
                severity: severity.into(),
                scan_finding: true,
                ..Default::default()
            })
            .await;
    }
}

/// Stores new detections (capped) and raises a threat for each recent one.
async fn store_detections(ctx: &AppContext, host_id: i64, name: &str, host: &str, detections: &[Detection], now: f64) -> Result<usize, sqlx::Error> {
    let mut alerted = 0;
    for d in detections {
        let inserted = sqlx::query(
            "INSERT OR IGNORE INTO winrm_detections (host_id, detection_id, threat_id, name, severity, detected_at, status, resources_json, first_seen) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(host_id)
        .bind(&d.detection_id)
        .bind(&d.threat_id)
        .bind(&d.name)
        .bind(d.severity)
        .bind(d.detected_at.map(|t| t as f64))
        .bind(d.status)
        .bind(serde_json::to_string(&d.resources).unwrap_or_else(|_| "[]".into()))
        .bind(now)
        .execute(&ctx.pool)
        .await?;
        if inserted.rows_affected() == 0 {
            // known: keep its state current (Defender may have quarantined it since)
            sqlx::query("UPDATE winrm_detections SET status = ? WHERE host_id = ? AND detection_id = ?").bind(d.status).bind(host_id).bind(&d.detection_id).execute(&ctx.pool).await?;
            continue;
        }
        let recent = d.detected_at.is_none_or(|t| now - (t as f64) < DETECTION_ALERT_WINDOW_SECS);
        if !recent {
            continue;
        }
        alerted += 1;
        let threat = d.name.clone().unwrap_or_else(|| d.threat_id.clone());
        let unresolved = defender::detection_unresolved(d.status);
        let file = d.resources.first().cloned().unwrap_or_default();
        ctx.threats
            .record_quietly(NewThreat {
                threat_type: THREAT_DETECTION.into(),
                source_ip: host.to_string(),
                hostname: Some(name.to_string()),
                details: format!("Microsoft Defender ha rilevato {threat} sul PC {name} ({host}). {file}"),
                details_msg: Some(
                    (if unresolved { Msg::new("winrm.threat.detection_active") } else { Msg::new("winrm.threat.detection_handled") })
                        .with("threat", threat.as_str())
                        .with("name", name)
                        .with("host", host)
                        .with("file", file.as_str()),
                ),
                severity: if unresolved { "CRITICAL".into() } else { "HIGH".into() },
                scan_finding: true,
                ..Default::default()
            })
            .await;
    }
    // caps: newest per PC, then newest overall
    sqlx::query("DELETE FROM winrm_detections WHERE host_id = ? AND id NOT IN (SELECT id FROM winrm_detections WHERE host_id = ? ORDER BY id DESC LIMIT ?)")
        .bind(host_id)
        .bind(host_id)
        .bind(MAX_DETECTIONS_PER_HOST)
        .execute(&ctx.pool)
        .await?;
    sqlx::query("DELETE FROM winrm_detections WHERE id NOT IN (SELECT id FROM winrm_detections ORDER BY id DESC LIMIT ?)")
        .bind(max_detections_total(ctx.settings.lite))
        .execute(&ctx.pool)
        .await?;
    Ok(alerted)
}

/// Checks one PC now, stores the outcome and raises alerts. The JSON is what the route returns.
pub async fn check_host(ctx: &AppContext, id: i64, policy: Policy) -> Result<Option<Value>, sqlx::Error> {
    ensure_tables(&ctx.pool).await?;
    let Some((name, target)) = target_of(&ctx.pool, id).await? else { return Ok(None) };
    let previous: String = sqlx::query_scalar("SELECT findings FROM winrm_hosts WHERE id = ?").bind(id).fetch_one(&ctx.pool).await?;
    let now = now_secs();
    let read = match &target {
        Ok(target) => read_defender(target, policy).await,
        Err(unreadable) => Err(unreadable.clone()),
    };
    let host = target.as_ref().map(|t| t.host.clone()).unwrap_or_default();
    match read {
        Ok(reading) => {
            let eval = defender::evaluate(reading.status.as_ref(), reading.products.as_ref(), now);
            let stored = json!({
                "defender": reading.status,
                "products": reading.products,
                "protection": eval.protection,
                "protected_by": eval.protected_by,
                "defender_active": eval.defender_active,
                "detections_available": reading.detections.is_some(),
            });
            sqlx::query(
                "UPDATE winrm_hosts SET last_checked_at = ?, last_ok = 1, last_error = NULL, presented_sha256 = NULL, status_json = ?, status_at = ?, findings = ? WHERE id = ?",
            )
            .bind(now)
            .bind(stored.to_string())
            .bind(now)
            .bind(eval.findings.join(","))
            .bind(id)
            .execute(&ctx.pool)
            .await?;
            alert_findings(ctx, &name, &host, &previous, &eval).await;
            let detections = reading.detections.unwrap_or_default();
            let alerted = store_detections(ctx, id, &name, &host, &detections, now).await?;
            Ok(Some(json!({ "ok": true, "status": stored, "findings": eval.findings, "detections": detections.len(), "new_alerts": alerted })))
        }
        Err(e) => {
            // the last good status stays stored with its own time; the error is what the UI shows first
            sqlx::query("UPDATE winrm_hosts SET last_checked_at = ?, last_ok = 0, last_error = ?, presented_sha256 = ? WHERE id = ?")
                .bind(now)
                .bind(e.code())
                .bind(e.presented_fingerprint())
                .bind(id)
                .execute(&ctx.pool)
                .await?;
            tracing::info!("winrm host {id}: check failed: {}", e.code());
            Ok(Some(json!({ "ok": false, "error": e.code(), "presented_sha256": e.presented_fingerprint() })))
        }
    }
}

static RUNNING_SCANS: Mutex<Option<HashSet<i64>>> = Mutex::new(None);

/// Marks a scan as running; false when this PC already scans or too many scans run.
fn claim_scan(id: i64) -> Result<(), &'static str> {
    let mut guard = RUNNING_SCANS.lock().unwrap_or_else(|p| p.into_inner());
    let running = guard.get_or_insert_with(HashSet::new);
    if running.contains(&id) {
        return Err("scan_already_running");
    }
    if running.len() >= MAX_RUNNING_SCANS {
        return Err("too_many_scans");
    }
    running.insert(id);
    Ok(())
}

fn release_scan(id: i64) {
    if let Some(running) = RUNNING_SCANS.lock().unwrap_or_else(|p| p.into_inner()).as_mut() {
        running.remove(&id);
    }
}

/// Starts a Defender scan on a PC in the background; its detections are read when it ends.
pub async fn start_scan(ctx: &AppContext, id: i64, scan: Command, policy: Policy) -> Result<Result<(), &'static str>, sqlx::Error> {
    ensure_tables(&ctx.pool).await?;
    let Some((_, target)) = target_of(&ctx.pool, id).await? else { return Ok(Err("host_not_found")) };
    let target = match target {
        Ok(target) => target,
        Err(unreadable) => {
            sqlx::query("UPDATE winrm_hosts SET last_error = ?, last_ok = 0 WHERE id = ?").bind(unreadable.code()).bind(id).execute(&ctx.pool).await?;
            return Ok(Err(unreadable.code()));
        }
    };
    if let Err(refusal) = claim_scan(id) {
        return Ok(Err(refusal));
    }
    let kind = if scan == Command::FullScan { "full" } else { "quick" };
    let marked = sqlx::query("UPDATE winrm_hosts SET scan_state = 'running', scan_type = ?, scan_started_at = ?, scan_finished_at = NULL, scan_error = NULL WHERE id = ?")
        .bind(kind)
        .bind(now_secs())
        .bind(id)
        .execute(&ctx.pool)
        .await;
    if let Err(e) = marked {
        release_scan(id);
        return Err(e);
    }
    let ctx = ctx.clone();
    tokio::spawn(async move {
        let result = run_scan(&target, policy, scan).await;
        let (state, error) = match &result {
            Ok(()) => ("done", None),
            Err(e) => ("failed", Some(e.code())),
        };
        let stored = sqlx::query("UPDATE winrm_hosts SET scan_state = ?, scan_finished_at = ?, scan_error = ? WHERE id = ?")
            .bind(state)
            .bind(now_secs())
            .bind(error)
            .bind(id)
            .execute(&ctx.pool)
            .await;
        if let Err(e) = stored {
            tracing::error!("winrm host {id}: scan result not stored: {e}");
        }
        if result.is_ok() {
            if let Err(e) = check_host(&ctx, id, policy).await {
                tracing::error!("winrm host {id}: check after scan failed: {e}");
            }
        }
        release_scan(id);
    });
    Ok(Ok(()))
}

/// Scans interrupted by a restart are marked so, never left "running".
pub async fn mark_interrupted_scans(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    ensure_tables(pool).await?;
    sqlx::query("UPDATE winrm_hosts SET scan_state = 'failed', scan_error = 'interrupted', scan_finished_at = ? WHERE scan_state = 'running'").bind(now_secs()).execute(pool).await.map(|_| ())
}

/// One loop tick: checks the PCs whose last check is older than the interval.
pub async fn tick(ctx: &AppContext) -> Result<usize, sqlx::Error> {
    if !enabled(&ctx.pool).await {
        return Ok(0);
    }
    ensure_tables(&ctx.pool).await?;
    let due_before = now_secs() - (interval_minutes(&ctx.pool).await * 60) as f64;
    let ids: Vec<i64> = sqlx::query_scalar("SELECT id FROM winrm_hosts WHERE enabled = 1 AND COALESCE(last_checked_at, 0) < ? ORDER BY COALESCE(last_checked_at, 0) LIMIT ?")
        .bind(due_before)
        .bind(CHECKS_PER_TICK)
        .fetch_all(&ctx.pool)
        .await?;
    for id in &ids {
        check_host(ctx, *id, policy()).await?;
    }
    Ok(ids.len())
}

/// The background checks; nothing starts with `OMNIA_WINRM=off`.
pub fn spawn(ctx: AppContext) {
    if !env_enabled() {
        tracing::info!("WinRM Defender checks off ({ENABLE_ENV}=off)");
        return;
    }
    tokio::spawn(async move {
        if let Err(e) = mark_interrupted_scans(&ctx.pool).await {
            tracing::warn!("winrm: interrupted scans not marked: {e}");
        }
        let mut ticker = tokio::time::interval(LOOP_TICK);
        loop {
            ticker.tick().await;
            if let Err(e) = tick(&ctx).await {
                tracing::warn!("winrm: check cycle failed: {e}");
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn an_unreadable_password_is_its_own_error_and_never_an_empty_password() {
        let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
        ensure_tables(&pool).await.unwrap();
        for (name, sealed) in [("broken", "sb1:not-a-valid-seal"), ("plain", "s3cret")] {
            sqlx::query("INSERT INTO winrm_hosts (name, host, port, username, password_sealed, created_at) VALUES (?, 'pc.lan', 5986, 'omnia', ?, 0)")
                .bind(name)
                .bind(sealed)
                .execute(&pool)
                .await
                .unwrap();
        }
        let (name, broken) = target_of(&pool, 1).await.unwrap().unwrap();
        assert_eq!(name, "broken");
        let err = broken.err().expect("an unreadable seal is not a target");
        assert_eq!((err.clone(), err.code()), (WinrmError::CredentialsUnreadable, "credentials_unreadable"));
        let (_, plain) = target_of(&pool, 2).await.unwrap().unwrap();
        assert_eq!(plain.expect("an old plain password still works").password, "s3cret");
        assert!(target_of(&pool, 3).await.unwrap().is_none());
    }
}
