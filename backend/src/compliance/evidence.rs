// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The evidence items. Each is gathered from data Omnia already has; the state is one of three
//! fixed values and the facts are numbers and dates only (no names; the cloud item adds fixed API
//! names and error codes), so the report can be shown to every role that reaches it.

use crate::context::AppContext;
use serde::Serialize;
use serde_json::{json, Map, Value};
use sqlx::SqlitePool;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

pub const ADMIN_2FA: &str = "admin_2fa";
pub const BACKUP: &str = "backup";
pub const RESTORE_TEST: &str = "restore_test";
pub const INVENTORY: &str = "inventory";
pub const VULNERABILITIES: &str = "vulnerabilities";
pub const OPERATIONS_LOG: &str = "operations_log";
pub const INCIDENT_PLAN: &str = "incident_plan";
pub const SUPPLIERS: &str = "suppliers";
/// Omnia Cloud (session 16b): not part of any clause, its own section in the PDF.
pub const CLOUD: &str = "cloud";

/// Every item, in report order.
pub const ALL: [&str; 9] = [ADMIN_2FA, BACKUP, RESTORE_TEST, INVENTORY, VULNERABILITIES, OPERATIONS_LOG, INCIDENT_PLAN, SUPPLIERS, CLOUD];

/// A backup older than this does not count as evidence.
pub const BACKUP_MAX_AGE_DAYS: f64 = 7.0;
pub const RESTORE_TEST_MAX_AGE_DAYS: f64 = 90.0;
pub const VULN_LIST_MAX_AGE_DAYS: f64 = 7.0;
pub const OPERATIONS_WINDOW_DAYS: f64 = 90.0;
/// A cloud account read longer ago than this does not count as checked.
pub const CLOUD_SYNC_MAX_AGE_DAYS: f64 = 7.0;
/// "Not checked" entries listed in the facts at most.
pub const CLOUD_NOT_CHECKED_LISTED: i64 = 30;

/// `system_settings` keys of this module.
pub const RESTORE_TEST_KEY: &str = "compliance_restore_test";
pub const PLAN_KEY: &str = "compliance_incident_plan";
pub const PLAN_MAX_CHARS: usize = 20_000;

const DAY: f64 = 86_400.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Found,
    Missing,
    /// The check could not run (a table or file could not be read).
    NotVerified,
}

#[derive(Debug, Clone, Serialize)]
pub struct Evidence {
    pub id: &'static str,
    pub state: State,
    pub facts: Map<String, Value>,
}

fn item(id: &'static str, found: bool, facts: Value) -> Evidence {
    Evidence { id, state: if found { State::Found } else { State::Missing }, facts: facts.as_object().cloned().unwrap_or_default() }
}

fn not_verified(id: &'static str, why: &str) -> Evidence {
    tracing::warn!("compliance evidence {id} not verified: {why}");
    Evidence { id, state: State::NotVerified, facts: Map::new() }
}

fn age_days(at: f64, now: f64) -> f64 {
    ((now - at) / DAY).max(0.0)
}

async fn setting(pool: &SqlitePool, key: &str) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar("SELECT value FROM system_settings WHERE key = ?").bind(key).fetch_optional(pool).await
}

async fn admin_2fa(pool: &SqlitePool) -> Evidence {
    let admins: Result<Vec<String>, _> = sqlx::query_scalar("SELECT username FROM users WHERE role IN ('Administrator', 'IT Manager')").fetch_all(pool).await;
    let Ok(admins) = admins else { return not_verified(ADMIN_2FA, "users not readable") };
    if crate::two_factor::ensure_tables(pool).await.is_err() {
        return not_verified(ADMIN_2FA, "2FA tables not readable");
    }
    let mut enrolled = 0;
    for name in &admins {
        match crate::two_factor::is_enabled(pool, name).await {
            Ok(true) => enrolled += 1,
            Ok(false) => {}
            Err(_) => return not_verified(ADMIN_2FA, "2FA state not readable"),
        }
    }
    let policy = crate::two_factor::admin_required(pool).await.unwrap_or(false);
    item(ADMIN_2FA, !admins.is_empty() && enrolled == admins.len(), json!({ "admins": admins.len(), "with_2fa": enrolled, "policy_required": policy }))
}

fn mtime_secs(path: &Path) -> Option<f64> {
    let t = std::fs::metadata(path).and_then(|m| m.modified()).ok()?;
    t.duration_since(SystemTime::UNIX_EPOCH).ok().map(|d| d.as_secs_f64())
}

/// The newest `omnia_*` backup in `dir` (metadata files left out), with its time.
pub fn newest_backup(dir: &Path) -> Option<(PathBuf, f64)> {
    std::fs::read_dir(dir)
        .ok()?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("omnia_") && !n.ends_with(".meta.json") && !n.contains("restore_sandbox")))
        .filter_map(|p| mtime_secs(&p).map(|t| (p, t)))
        .max_by(|a, b| a.1.total_cmp(&b.1))
}

fn backup(ctx: &AppContext, now: f64) -> Evidence {
    match newest_backup(&crate::system_routes::backup_dir(ctx)) {
        Some((_, at)) => item(BACKUP, age_days(at, now) <= BACKUP_MAX_AGE_DAYS, json!({ "last_at": at, "age_days": age_days(at, now).floor(), "max_age_days": BACKUP_MAX_AGE_DAYS })),
        None => item(BACKUP, false, json!({ "last_at": null, "max_age_days": BACKUP_MAX_AGE_DAYS })),
    }
}

/// Saves the outcome of a restore test (called by `/api/server/actions/test-backup-restore`).
pub async fn record_restore_test(pool: &SqlitePool, ok: bool) {
    let value = json!({ "at": crate::util_time::now_secs(), "ok": ok }).to_string();
    let saved = sqlx::query("INSERT INTO system_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
        .bind(RESTORE_TEST_KEY)
        .bind(value)
        .execute(pool)
        .await;
    if let Err(e) = saved {
        tracing::warn!("restore test result not recorded: {e}");
    }
}

async fn restore_test(pool: &SqlitePool, now: f64) -> Evidence {
    let raw = match setting(pool, RESTORE_TEST_KEY).await {
        Ok(raw) => raw,
        Err(_) => return not_verified(RESTORE_TEST, "settings not readable"),
    };
    let saved: Value = raw.and_then(|r| serde_json::from_str(&r).ok()).unwrap_or(Value::Null);
    let (mut at, mut ok) = (saved["at"].as_f64(), saved["ok"].as_bool().unwrap_or(false));
    // the scheduled test (session 8b, `restore_test`) counts too: the newest result wins
    match crate::restore_test::store::latest(pool).await {
        Ok(Some((test_at, test_ok))) if at.is_none_or(|a| test_at >= a) => (at, ok) = (Some(test_at), test_ok),
        Ok(_) => {}
        Err(_) => return not_verified(RESTORE_TEST, "restore_tests not readable"),
    }
    let fresh = at.is_some_and(|at| age_days(at, now) <= RESTORE_TEST_MAX_AGE_DAYS);
    item(RESTORE_TEST, ok && fresh, json!({ "last_at": at, "ok": at.map(|_| ok), "max_age_days": RESTORE_TEST_MAX_AGE_DAYS }))
}

async fn count_or_none(pool: &SqlitePool, sql: &str) -> Option<i64> {
    sqlx::query_scalar(sql).fetch_one(pool).await.ok()
}

async fn inventory(pool: &SqlitePool) -> Evidence {
    let Some(devices) = count_or_none(pool, "SELECT COUNT(*) FROM Asset_Hardware").await else { return not_verified(INVENTORY, "inventory not readable") };
    let snmp = count_or_none(pool, "SELECT COUNT(*) FROM snmp_devices").await.unwrap_or(0);
    let agents = count_or_none(pool, "SELECT COUNT(*) FROM endpoint_agents WHERE revoked = 0").await.unwrap_or(0);
    item(INVENTORY, devices > 0, json!({ "devices": devices, "snmp_devices": snmp, "endpoint_agents": agents }))
}

async fn vulnerabilities(pool: &SqlitePool, now: f64) -> Evidence {
    if crate::vuln::store::ensure_tables(pool).await.is_err() {
        return not_verified(VULNERABILITIES, "vulnerability tables not readable");
    }
    let enabled = crate::vuln::admin_enabled(pool).await;
    let last: Option<f64> = sqlx::query_scalar("SELECT MAX(updated_at) FROM vuln_sources").fetch_one(pool).await.ok().flatten();
    let fresh = last.is_some_and(|at| age_days(at, now) <= VULN_LIST_MAX_AGE_DAYS);
    let sums: (i64, i64, i64, i64, i64) = sqlx::query_as(
        "SELECT COUNT(*), COALESCE(SUM(findings), 0), COALESCE(SUM(kev), 0), COALESCE(SUM(critical), 0), COALESCE(SUM(not_identified), 0) FROM vuln_assets",
    )
    .fetch_one(pool)
    .await
    .unwrap_or_default();
    item(
        VULNERABILITIES,
        enabled && fresh && sums.0 > 0,
        json!({ "enabled": enabled, "lists_updated_at": last, "assets_checked": sums.0, "open_findings": sums.1, "kev": sums.2, "critical": sums.3, "not_identified": sums.4, "max_age_days": VULN_LIST_MAX_AGE_DAYS }),
    )
}

async fn operations_log(ctx: &AppContext, now: f64) -> Evidence {
    let since = chrono::DateTime::<chrono::Utc>::from_timestamp((now - OPERATIONS_WINDOW_DAYS * DAY) as i64, 0).map(|t| t.format("%Y-%m-%dT%H:%M:%SZ").to_string()).unwrap_or_default();
    let entries: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM automation_log WHERE created_at >= ?").bind(since).fetch_one(&ctx.pool).await.unwrap_or(0);
    let audit = ctx.settings.project_root.join("logs").join("security_audit.log");
    let audit_at = mtime_secs(&audit);
    let audit_recent = audit_at.is_some_and(|at| age_days(at, now) <= OPERATIONS_WINDOW_DAYS);
    item(OPERATIONS_LOG, entries > 0 || audit_recent, json!({ "entries": entries, "audit_log_at": audit_at, "window_days": OPERATIONS_WINDOW_DAYS }))
}

/// The plan as saved: `{text, updated_at, updated_by}`.
pub async fn plan(pool: &SqlitePool) -> Result<Value, sqlx::Error> {
    let raw = setting(pool, PLAN_KEY).await?;
    Ok(raw.and_then(|r| serde_json::from_str(&r).ok()).unwrap_or_else(|| json!({ "text": "", "updated_at": null, "updated_by": null })))
}

pub async fn save_plan(pool: &SqlitePool, text: &str, user: &str) -> Result<Value, sqlx::Error> {
    let value = json!({ "text": text, "updated_at": crate::util_time::now_secs(), "updated_by": user });
    sqlx::query("INSERT INTO system_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
        .bind(PLAN_KEY)
        .bind(value.to_string())
        .execute(pool)
        .await?;
    Ok(value)
}

async fn incident_plan(pool: &SqlitePool) -> Evidence {
    let Ok(plan) = plan(pool).await else { return not_verified(INCIDENT_PLAN, "settings not readable") };
    let chars = plan["text"].as_str().map_or(0, |t| t.trim().chars().count());
    item(INCIDENT_PLAN, chars > 0, json!({ "chars": chars, "updated_at": plan["updated_at"] }))
}

/// The supplier register (session 8b): found when it lists suppliers, each assessed and none
/// past its review date.
async fn suppliers(pool: &SqlitePool) -> Evidence {
    let Ok(s) = crate::suppliers::summary(pool, chrono::Local::now().date_naive()).await else { return not_verified(SUPPLIERS, "supplier register not readable") };
    item(
        SUPPLIERS,
        s.suppliers > 0 && s.review_overdue == 0 && s.not_assessed == 0,
        json!({ "suppliers": s.suppliers, "high_risk": s.high_risk, "review_overdue": s.review_overdue, "not_assessed": s.not_assessed, "missing_clauses": s.missing_clauses }),
    )
}

fn iso_secs(at: &str) -> Option<f64> {
    chrono::DateTime::parse_from_rfc3339(at).ok().map(|t| t.timestamp() as f64)
}

/// The cloud accounts read by Omnia Cloud: found when every enabled account was read in the last
/// week. Facts are counts and dates; `not_checked_apis` holds fixed API names and codes (never an
/// account or resource name). No account at all is "missing", and it never claims the cloud is safe.
async fn cloud(pool: &SqlitePool, now: f64) -> Evidence {
    match crate::cloud::db::schema_present(pool).await {
        Ok(true) => {}
        Ok(false) => return item(CLOUD, false, json!({ "accounts": 0, "enabled": 0, "synced": 0, "oldest_sync_at": null, "open_critical": 0, "open_high": 0,
                                                       "open_medium": 0, "open_low": 0, "not_checked": 0, "not_checked_apis": [], "max_age_days": CLOUD_SYNC_MAX_AGE_DAYS })),
        Err(_) => return not_verified(CLOUD, "cloud tables not readable"),
    }
    let Ok(accounts) = sqlx::query_as::<_, (bool, Option<String>, String)>("SELECT enabled, last_sync_at, last_status FROM cloud_accounts").fetch_all(pool).await else {
        return not_verified(CLOUD, "cloud accounts not readable");
    };
    let enabled: Vec<(Option<f64>, String)> = accounts.iter().filter(|a| a.0).map(|a| (a.1.as_deref().and_then(iso_secs), a.2.clone())).collect();
    let synced = enabled.iter().filter(|(at, status)| at.is_some_and(|at| age_days(at, now) <= CLOUD_SYNC_MAX_AGE_DAYS) && (status == "ok" || status == "partial")).count();
    let oldest = if enabled.iter().any(|(at, _)| at.is_none()) { None } else { enabled.iter().filter_map(|(at, _)| *at).reduce(f64::min) };
    let open: (i64, i64, i64, i64) = sqlx::query_as(
        "SELECT COALESCE(SUM(severity = 'CRITICAL'), 0), COALESCE(SUM(severity = 'HIGH'), 0), COALESCE(SUM(severity = 'MEDIUM'), 0), COALESCE(SUM(severity = 'LOW'), 0) \
         FROM cloud_findings WHERE resolved_at IS NULL",
    )
    .fetch_one(pool)
    .await
    .unwrap_or_default();
    let not_checked: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM cloud_not_checked").fetch_one(pool).await.unwrap_or(0);
    let apis: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT DISTINCT a.provider, n.api, n.code FROM cloud_not_checked n JOIN cloud_accounts a ON a.id = n.account_id ORDER BY a.provider, n.api LIMIT ?",
    )
    .bind(CLOUD_NOT_CHECKED_LISTED)
    .fetch_all(pool)
    .await
    .unwrap_or_default();
    let apis: Vec<Value> = apis.into_iter().map(|(provider, api, code)| json!({ "provider": provider, "api": api, "code": code })).collect();
    item(
        CLOUD,
        !enabled.is_empty() && synced == enabled.len(),
        json!({ "accounts": accounts.len(), "enabled": enabled.len(), "synced": synced, "oldest_sync_at": oldest, "open_critical": open.0, "open_high": open.1,
                "open_medium": open.2, "open_low": open.3, "not_checked": not_checked, "not_checked_apis": apis, "max_age_days": CLOUD_SYNC_MAX_AGE_DAYS }),
    )
}

/// Every evidence item, gathered now.
pub async fn gather(ctx: &AppContext) -> Vec<Evidence> {
    let now = crate::util_time::now_secs();
    let pool = &ctx.pool;
    vec![
        admin_2fa(pool).await,
        backup(ctx, now),
        restore_test(pool, now).await,
        inventory(pool).await,
        vulnerabilities(pool, now).await,
        operations_log(ctx, now).await,
        incident_plan(pool).await,
        suppliers(pool).await,
        cloud(pool, now).await,
    ]
}
