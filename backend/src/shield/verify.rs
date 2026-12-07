// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Omnia Shield VP5: lifecycle verification, the checks list and the evidence-pack rows.
//!
//! A protection an Admin acted on (`copied`, `applied`, `recorded_only`, `verified`; see
//! `protections.rs`) is re-checked against the latest scan data through the shared exposure
//! `candidates()` (VP2):
//! - the scan no longer sees the vulnerable port reachable from where Omnia stands -> `verified`
//!   (`protections::mark_verified`, or a fresh `verified_at` when it already was);
//! - the scan still sees it -> "still reachable": a `verified` row goes back to the state its
//!   `enforcement` says (`firewall` -> `applied`, `recorded_only` -> `recorded_only`, else
//!   `copied`) and loses `verified_at`, so a past verification is never shown as current;
//! - no port data, or Omnia's view proves nothing -> `unknown` (never "safe"): rules in this host's
//!   own firewall (Omnia's scans start on this host and do not cross the filtered path) and
//!   protections whose allowed sources include this host (Omnia is let through by design);
//! - the finding is gone -> `gone`, left to the expiry job, which removes the protection.
//!
//! Nothing here changes a firewall: it only reads and records. The last result per protection is
//! kept in `shield_checks` (Rust-only, created on first use) and listed by `GET /api/shield/checks`.
//! The job runs every `CHECK_EVERY` unless `OMNIA_SHIELD_VERIFY=off`; `POST /api/shield/verify`
//! (Admin) runs it now.

use super::protections::{self as store, Protection};
use super::Candidate;
use crate::context::AppContext;
use crate::scope::Scope;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;
use serde_json::json;
use sqlx::SqlitePool;
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

pub const ENABLE_ENV: &str = "OMNIA_SHIELD_VERIFY";
const FIRST_CHECK: Duration = Duration::from_secs(300);
const CHECK_EVERY: Duration = Duration::from_secs(3600);
/// Rows the ACN pack lists at most.
pub const EVIDENCE_ROWS: i64 = 60;
/// Removed protections stay in the ACN pack this long.
pub const EVIDENCE_REMOVED_DAYS: f64 = 180.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Check {
    /// The latest scan sees the vulnerable port no longer reachable from Omnia.
    Verified,
    /// The latest scan still sees a vulnerable port open.
    StillReachable,
    /// No port data, or Omnia's own view cannot tell.
    Unknown,
    /// The finding is no longer open (the expiry job removes the protection).
    Gone,
}

impl Check {
    pub fn as_str(self) -> &'static str {
        match self {
            Check::Verified => "verified",
            Check::StillReachable => "still_reachable",
            Check::Unknown => "unknown",
            Check::Gone => "gone",
        }
    }
}

/// Whether `ip` is one of the allowed sources (plain IPv4 or IPv4/CIDR, validated when stored).
fn allowed(ip: Ipv4Addr, sources: &[String]) -> bool {
    sources.iter().any(|source| {
        let (net, prefix) = source.split_once('/').unwrap_or((source.as_str(), "32"));
        let (Ok(net), Ok(prefix)) = (net.parse::<Ipv4Addr>(), prefix.parse::<u32>()) else { return false };
        if prefix > 32 {
            return false;
        }
        let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
        u32::from(ip) & mask == u32::from(net) & mask
    })
}

/// What Omnia's latest scan data says about one protection.
pub fn classify(row: &Protection, candidate: Option<&Candidate>, omnia_ips: &[Ipv4Addr]) -> Check {
    let Some(candidate) = candidate else { return Check::Gone };
    if row.enforcement == store::ENFORCEMENT_FIREWALL {
        return Check::Unknown;
    }
    let sources = row.source_list();
    if omnia_ips.iter().any(|ip| allowed(*ip, &sources)) {
        return Check::Unknown;
    }
    match candidate.reachable {
        Some(true) => Check::StillReachable,
        Some(false) => Check::Verified,
        None => Check::Unknown,
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
pub struct Summary {
    pub checked: usize,
    pub verified: usize,
    pub still_reachable: usize,
    pub unknown: usize,
    pub gone: usize,
}

pub async fn ensure_table(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query("CREATE TABLE IF NOT EXISTS shield_checks (protection_id INTEGER PRIMARY KEY, result TEXT NOT NULL, checked_at REAL NOT NULL)")
        .execute(pool)
        .await?;
    Ok(())
}

fn key(kind: &str, id: i64, cve: &str) -> (String, i64, String) {
    (kind.to_string(), id, cve.to_ascii_uppercase())
}

/// Records what a check found on one row.
async fn record(pool: &SqlitePool, row: &Protection, check: Check, at: f64) -> Result<(), sqlx::Error> {
    match check {
        Check::Verified if row.state == store::VERIFIED => {
            sqlx::query("UPDATE shield_protections SET verified_at = ? WHERE id = ? AND state = 'verified'").bind(at).bind(row.id).execute(pool).await?;
        }
        Check::Verified => {
            store::mark_verified(pool, row.id, at).await?;
        }
        Check::StillReachable => {
            sqlx::query(
                "UPDATE shield_protections SET state = CASE enforcement WHEN 'firewall' THEN 'applied' WHEN 'recorded_only' THEN 'recorded_only' ELSE 'copied' END, \
                 verified_at = NULL WHERE id = ? AND state = 'verified'",
            )
            .bind(row.id)
            .execute(pool)
            .await?;
        }
        Check::Unknown | Check::Gone => {}
    }
    sqlx::query(
        "INSERT INTO shield_checks (protection_id, result, checked_at) VALUES (?, ?, ?) \
         ON CONFLICT(protection_id) DO UPDATE SET result = excluded.result, checked_at = excluded.checked_at",
    )
    .bind(row.id)
    .bind(check.as_str())
    .bind(at)
    .execute(pool)
    .await?;
    Ok(())
}

/// Re-checks the protections an Admin acted on against `exposure` (the open findings of every
/// site with their reachability) as seen from `omnia_ips`.
pub async fn run_with(pool: &SqlitePool, exposure: Vec<Candidate>, omnia_ips: &[Ipv4Addr], at: f64) -> Result<Summary, sqlx::Error> {
    ensure_table(pool).await?;
    let rows = store::active(pool).await?;
    let exposure: HashMap<_, Candidate> = exposure.into_iter().map(|c| (key(&c.asset_kind, c.asset_id, &c.cve), c)).collect();
    let mut summary = Summary::default();
    for row in rows {
        let check = classify(&row, exposure.get(&key(&row.asset_kind, row.asset_id, &row.cve)), omnia_ips);
        summary.checked += 1;
        match check {
            Check::Verified => summary.verified += 1,
            Check::StillReachable => summary.still_reachable += 1,
            Check::Unknown => summary.unknown += 1,
            Check::Gone => summary.gone += 1,
        }
        record(pool, &row, check, at).await?;
    }
    Ok(summary)
}

/// One pass on the live data (all sites: a server job and an Admin action, never a per-user view).
pub async fn run(ctx: &AppContext) -> Result<Summary, sqlx::Error> {
    if store::active(&ctx.pool).await?.is_empty() {
        return Ok(Summary::default());
    }
    let exposure = super::candidates(&ctx.pool, &Scope::unrestricted(), ctx.settings.lite).await?;
    let omnia_ips: Vec<Ipv4Addr> = ctx.threats.host_identity().await.local_ips.iter().filter_map(|ip| ip.parse().ok()).collect();
    run_with(&ctx.pool, exposure, &omnia_ips, crate::util_time::now_secs()).await
}

pub fn enabled() -> bool {
    crate::util_parse::switch_is_on(std::env::var(ENABLE_ENV).ok().as_deref())
}

/// Starts the hourly re-check (and the expiry reminders, `reminders.rs`) unless `OMNIA_SHIELD_VERIFY=off`.
pub fn spawn(ctx: AppContext) {
    if !enabled() {
        tracing::info!("Omnia Shield verification off ({ENABLE_ENV}=off)");
        return;
    }
    tokio::spawn(async move {
        tokio::time::sleep(FIRST_CHECK).await;
        loop {
            match run(&ctx).await {
                Ok(summary) if summary == Summary::default() => {}
                Ok(summary) => tracing::info!("Omnia Shield verification: {summary:?}"),
                Err(e) => tracing::warn!("Omnia Shield verification not run: {e}"),
            }
            match super::reminders::run(&ctx.pool, crate::util_time::now_secs()).await {
                Ok(0) => {}
                Ok(n) => tracing::info!("Omnia Shield expiry reminders sent: {n}"),
                Err(e) => tracing::warn!("Omnia Shield expiry reminders not checked: {e}"),
            }
            tokio::time::sleep(CHECK_EVERY).await;
        }
    });
}

/// `POST /api/shield/verify` (Admin): re-check every protection now.
pub async fn verify_now(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap) -> Response {
    match run(&ctx).await {
        Ok(summary) => {
            let note = format!(
                "Shield re-check: {} checked, {} verified, {} still reachable, {} unknown, {} gone",
                summary.checked, summary.verified, summary.still_reachable, summary.unknown, summary.gone
            );
            crate::vuln::routes::audit(&ctx, peer, &headers, "/api/shield/verify", "SHIELD_VERIFY", &note).await;
            Json(summary).into_response()
        }
        Err(e) => {
            tracing::warn!("shield re-check failed: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "detail": "Storage error", "code": "storage" }))).into_response()
        }
    }
}

/// `GET /api/shield/checks`: the last check of each protection of the devices the scope reaches
/// (narrowed by the protection's address, as `GET /api/shield/protections`).
pub async fn checks(State(ctx): State<AppContext>, scope: Scope) -> Response {
    let rows = async {
        store::ensure_table(&ctx.pool).await?;
        ensure_table(&ctx.pool).await?;
        let in_scope = scope.by_ip("p.ip");
        let sql = format!(
            "SELECT c.protection_id, c.result, c.checked_at FROM shield_checks c JOIN shield_protections p ON p.id = c.protection_id \
             WHERE p.state <> 'removed'{} ORDER BY c.protection_id DESC LIMIT ?",
            in_scope.sql
        );
        let mut query = sqlx::query_as::<_, (i64, String, f64)>(&sql);
        for value in &in_scope.binds {
            query = query.bind(value.as_str());
        }
        query.bind(store::LIST_CAP).fetch_all(&ctx.pool).await
    }
    .await;
    match rows {
        Ok(rows) => {
            let items: Vec<_> = rows.into_iter().map(|(id, result, at)| json!({ "protection_id": id, "result": result, "checked_at": at })).collect();
            Json(json!({ "checks": items })).into_response()
        }
        Err(e) => {
            tracing::warn!("shield checks not read: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "detail": "Storage error", "code": "storage" }))).into_response()
        }
    }
}

/// Temporary protections for the ACN pack: every one an Admin acted on and not removed, and those
/// removed in the last `EVIDENCE_REMOVED_DAYS`, newest first. Empty when the table does not exist.
pub async fn evidence_rows(pool: &SqlitePool) -> Vec<crate::compliance::report::ShieldRow> {
    let since = crate::util_time::now_secs() - EVIDENCE_REMOVED_DAYS * store::DAY_SECS;
    let rows: Vec<(String, i64, String, String, String, String, Option<f64>, f64, f64, Option<f64>)> = sqlx::query_as(
        "SELECT asset_kind, asset_id, cve, measure_id, state, enforcement, verified_at, created_at, expires_at, removed_at FROM shield_protections \
         WHERE state <> 'proposed' AND enforcement <> 'none' AND (removed_at IS NULL OR removed_at >= ?) ORDER BY id DESC LIMIT ?",
    )
    .bind(since)
    .bind(EVIDENCE_ROWS)
    .fetch_all(pool)
    .await
    .unwrap_or_default();
    let names: HashMap<(String, i64), String> = sqlx::query_as::<_, (String, i64, String)>("SELECT asset_kind, asset_id, name FROM vuln_assets")
        .fetch_all(pool)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|(k, id, name)| ((k, id), name))
        .collect();
    rows.into_iter()
        .map(|(kind, id, cve, measure, state, enforcement, verified_at, created_at, expires_at, removed_at)| {
            let device = names.get(&(kind.clone(), id)).filter(|n| !n.trim().is_empty()).cloned().unwrap_or_else(|| format!("{kind} #{id}"));
            crate::compliance::report::ShieldRow {
                device,
                cve,
                measure,
                state,
                enforcement,
                verified_at,
                created_at: Some(created_at),
                expires_at: Some(expires_at),
                removed_at,
            }
        })
        .collect()
}

#[cfg(test)]
#[path = "verify_tests.rs"]
mod tests;
