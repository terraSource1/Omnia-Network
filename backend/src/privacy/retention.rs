// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! How long each kind of personal data without a rule of its own is kept (session 20a). The
//! weekly housekeeping run (Sundays 03:30, `housekeeping::work`) applies it after its own steps.
//!
//! - Settings: `system_settings.privacy_retention` = `{"enabled": bool, "days": {<kind>: days}}`;
//!   0 days keeps that kind for ever, any other value is between the kind's minimum and 3650.
//!   Defaults are generous on purpose: nothing younger than a year is deleted unless an Admin
//!   chooses it (the existing rules: closed threats 365 days, logs 90 days).
//! - Off under the test environment unless a test turns it on (`allow_in_tests`), and with the
//!   switch `enabled` off. The last result is in `system_settings.privacy_retention_last`.
//! - Never touched: user accounts, NIS2 incidents, manual backups (nothing here reads the backup
//!   folder), threats and logs (housekeeping's own rules), the audit chain's verifiability (old
//!   rows go behind its anchor, `audit_chain::prune_older_than`).

use crate::context::AppContext;
use serde_json::{json, Map, Value};
use sqlx::SqlitePool;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};

pub const SETTINGS_KEY: &str = "privacy_retention";
pub const LAST_KEY: &str = "privacy_retention_last";
pub const MAX_DAYS: i64 = 3650;

/// One kind of personal data with its default and minimum retention in days (0 = keep).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Kind {
    pub id: &'static str,
    pub default_days: i64,
    pub min_days: i64,
}

/// The kinds, in the order the settings page shows them.
pub const KINDS: [Kind; 10] = [
    // user_sessions not used for this long (sessions never expire by default)
    Kind { id: "sessions", default_days: 365, min_days: 30 },
    // login_known_ips: the addresses each user logged in from
    Kind { id: "login_addresses", default_days: 365, min_days: 30 },
    // Valutazioni_Operative_Hardware: maintenance evaluations with the operator's name
    Kind { id: "evaluations", default_days: 3650, min_days: 365 },
    // maintenance_checks (session 20a-man): checks with the operator's name, kept unless an Admin sets an age
    Kind { id: "maintenance_checks", default_days: 0, min_days: 365 },
    // calendar: finished one-time items (creator, e-mail recipient) and scheduled scan results
    Kind { id: "calendar", default_days: 3650, min_days: 365 },
    // Log_Stampe_Rete: print jobs with the terminal's name and address
    Kind { id: "print_log", default_days: 365, min_days: 30 },
    // lan_scan_history: device names and addresses found by each scan, who started it
    Kind { id: "scan_history", default_days: 730, min_days: 90 },
    // endpoint agents revoked this long ago, with their inventory, samples and posture
    Kind { id: "revoked_agents", default_days: 365, min_days: 30 },
    // logs/security_audit.log, the text copy of the security audit trail
    Kind { id: "audit_text_log", default_days: 730, min_days: 365 },
    // security_audit_chain by age (its own rule, the newest 200,000 rows, always applies)
    Kind { id: "audit_chain", default_days: 0, min_days: 365 },
];

static ALLOW_IN_TESTS: AtomicBool = AtomicBool::new(false);

/// Lets a test run the automatic step under the test environment.
pub fn allow_in_tests(on: bool) {
    ALLOW_IN_TESTS.store(on, Ordering::SeqCst);
}

/// Whether the weekly step may delete anything in this process.
pub fn automatic_allowed() -> bool {
    !crate::threats::is_test_env() || ALLOW_IN_TESTS.load(Ordering::SeqCst)
}

fn kind(id: &str) -> Option<&'static Kind> {
    KINDS.iter().find(|k| k.id == id)
}

fn valid_days(kind: &Kind, days: i64) -> bool {
    days == 0 || (kind.min_days..=MAX_DAYS).contains(&days)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    pub enabled: bool,
    pub days: BTreeMap<&'static str, i64>,
}

impl Default for Settings {
    fn default() -> Self {
        Self { enabled: true, days: KINDS.iter().map(|k| (k.id, k.default_days)).collect() }
    }
}

impl Settings {
    pub fn days_of(&self, id: &str) -> i64 {
        self.days.get(id).copied().unwrap_or(0)
    }

    /// The stored settings; a missing or invalid value takes its default (never creates anything).
    pub async fn load(pool: &SqlitePool) -> Self {
        let mut settings = Self::default();
        let stored = super::get_setting(pool, SETTINGS_KEY).await.ok().flatten().and_then(|raw| serde_json::from_str::<Value>(&raw).ok());
        let Some(stored) = stored else { return settings };
        if let Some(enabled) = stored.get("enabled").and_then(Value::as_bool) {
            settings.enabled = enabled;
        }
        for k in &KINDS {
            if let Some(days) = stored.get("days").and_then(|d| d.get(k.id)).and_then(Value::as_i64).filter(|d| valid_days(k, *d)) {
                settings.days.insert(k.id, days);
            }
        }
        settings
    }

    pub fn to_json(&self) -> Value {
        json!({ "enabled": self.enabled, "days": self.days })
    }

    pub async fn save(&self, pool: &SqlitePool) -> Result<(), sqlx::Error> {
        super::set_setting(pool, SETTINGS_KEY, &self.to_json().to_string()).await
    }
}

/// A PUT body `{"enabled"?: bool, "days"?: {<kind>: days}}` applied over `current`. Unknown keys or
/// kinds, and days out of range, are refused (`invalid_input`).
pub fn parse_update(body: &[u8], current: &Settings) -> Option<Settings> {
    let Value::Object(map) = serde_json::from_slice::<Value>(body).ok()? else { return None };
    let mut next = current.clone();
    for (key, value) in &map {
        match key.as_str() {
            "enabled" => next.enabled = value.as_bool()?,
            "days" => {
                let days: &Map<String, Value> = value.as_object()?;
                for (id, d) in days {
                    let k = kind(id)?;
                    let d = d.as_i64().filter(|d| valid_days(k, *d))?;
                    next.days.insert(k.id, d);
                }
            }
            _ => return None,
        }
    }
    (!map.is_empty()).then_some(next)
}

/// `GET /api/privacy/retention`: the settings, each kind's default and minimum, the last result.
pub async fn summary(pool: &SqlitePool) -> Value {
    let settings = Settings::load(pool).await;
    let kinds: Vec<Value> = KINDS
        .iter()
        .map(|k| json!({ "id": k.id, "days": settings.days_of(k.id), "default_days": k.default_days, "min_days": k.min_days }))
        .collect();
    let last = super::get_setting(pool, LAST_KEY).await.ok().flatten().and_then(|raw| serde_json::from_str::<Value>(&raw).ok()).filter(Value::is_object);
    json!({ "enabled": settings.enabled, "max_days": MAX_DAYS, "kinds": kinds, "last_run": last })
}

fn cutoff_secs(days: i64) -> f64 {
    crate::util_time::now_secs() - (days as f64) * 86_400.0
}

fn sql_age(days: i64) -> String {
    format!("-{days} days")
}

async fn delete_older(pool: &SqlitePool, table: &str, sql: &str, bind: Value) -> Result<u64, sqlx::Error> {
    if !super::table_exists(pool, table).await? {
        return Ok(0);
    }
    let query = sqlx::query(sql);
    let query = match bind {
        Value::String(s) => query.bind(s),
        other => query.bind(other.as_f64().unwrap_or(0.0)),
    };
    Ok(query.execute(pool).await?.rows_affected())
}

/// Finished one-time calendar items older than `days` (by their date) and scheduled scan results
/// older than `days`. Recurring, planned or running items always stay.
async fn delete_calendar(pool: &SqlitePool, days: i64) -> Result<u64, sqlx::Error> {
    let mut deleted =
        delete_older(pool, "scheduled_scan_results", "DELETE FROM scheduled_scan_results WHERE julianday(execution_timestamp) < julianday('now', ?)", json!(sql_age(days)))
            .await?;
    let cols = super::columns(pool, "scheduled_scans").await?;
    if cols.iter().any(|c| c == "status") && cols.iter().any(|c| c == "scheduled_date") {
        let recurring = if cols.iter().any(|c| c == "recurrence") { " AND COALESCE(recurrence, 'none') IN ('none', '')" } else { "" };
        let sql = format!(
            "DELETE FROM scheduled_scans WHERE status IN ('Completata', 'Fallita'){recurring} AND julianday(scheduled_date) < julianday('now', ?)"
        );
        deleted += sqlx::query(&sql).bind(sql_age(days)).execute(pool).await?.rows_affected();
    }
    Ok(deleted)
}

/// Revoked endpoint agents whose revocation is older than `days`, with what `DELETE
/// /api/endpoint/agents/:id` removes too (inventory, samples, posture, network snapshot).
async fn delete_revoked_agents(pool: &SqlitePool, days: i64) -> Result<u64, sqlx::Error> {
    if !super::table_exists(pool, "endpoint_agents").await? {
        return Ok(0);
    }
    let ids: Vec<i64> = sqlx::query_scalar("SELECT id FROM endpoint_agents WHERE revoked = 1 AND revoked_at IS NOT NULL AND revoked_at < ?")
        .bind(cutoff_secs(days))
        .fetch_all(pool)
        .await?;
    let mut deleted = 0;
    for id in ids {
        if sqlx::query("DELETE FROM endpoint_agents WHERE id = ? AND revoked = 1").bind(id).execute(pool).await?.rows_affected() == 1 {
            crate::endpoint_inventory::delete_history(pool, id).await?;
            crate::host_inventory::agent::delete_snapshot(pool, id).await?;
            deleted += 1;
        }
    }
    Ok(deleted)
}

/// Lines of the text audit log older than `days` (a line without a time of its own goes with the
/// line before it).
pub fn trim_text_log(log: &crate::audit::AuditLog, days: i64, now: chrono::NaiveDateTime) -> std::io::Result<u64> {
    let cutoff = now - chrono::Duration::days(days);
    let mut keep = true;
    let (_, dropped) = log.rewrite_lines(&mut |line| {
        if let Some(at) = crate::audit::line_time(line) {
            keep = at >= cutoff;
        }
        keep.then(|| line.to_string())
    })?;
    Ok(dropped)
}

/// Applies every rule with a number of days (0 = keep): `{<kind>: rows deleted}` and the kinds
/// that failed (logged; the others still run). The caller decides whether it may run.
pub async fn apply(ctx: &AppContext, settings: &Settings) -> (BTreeMap<&'static str, u64>, Vec<&'static str>) {
    let pool = &ctx.pool;
    let mut deleted = BTreeMap::new();
    let mut failed = Vec::new();
    for k in &KINDS {
        let days = settings.days_of(k.id);
        if days <= 0 {
            continue;
        }
        let result: Result<u64, String> = match k.id {
            "sessions" => delete_older(pool, "user_sessions", "DELETE FROM user_sessions WHERE last_active < ?", json!(cutoff_secs(days))).await.map_err(|e| e.to_string()),
            "login_addresses" => {
                delete_older(pool, "login_known_ips", "DELETE FROM login_known_ips WHERE last_seen < ?", json!(cutoff_secs(days))).await.map_err(|e| e.to_string())
            }
            "evaluations" => delete_older(
                pool,
                "Valutazioni_Operative_Hardware",
                "DELETE FROM Valutazioni_Operative_Hardware WHERE julianday(Data_Valutazione) < julianday('now', ?)",
                json!(sql_age(days)),
            )
            .await
            .map_err(|e| e.to_string()),
            "maintenance_checks" => delete_older(
                pool,
                "maintenance_checks",
                "DELETE FROM maintenance_checks WHERE julianday(checked_on) < julianday('now', ?)",
                json!(sql_age(days)),
            )
            .await
            .map_err(|e| e.to_string()),
            "calendar" => delete_calendar(pool, days).await.map_err(|e| e.to_string()),
            "print_log" => delete_older(pool, "Log_Stampe_Rete", "DELETE FROM Log_Stampe_Rete WHERE julianday(Timestamp) < julianday('now', ?)", json!(sql_age(days)))
                .await
                .map_err(|e| e.to_string()),
            "scan_history" => {
                delete_older(pool, "lan_scan_history", "DELETE FROM lan_scan_history WHERE julianday(timestamp) < julianday('now', ?)", json!(sql_age(days)))
                    .await
                    .map_err(|e| e.to_string())
            }
            "revoked_agents" => delete_revoked_agents(pool, days).await.map_err(|e| e.to_string()),
            "audit_text_log" => {
                let log = crate::audit::AuditLog::new(&ctx.settings.project_root);
                let now = chrono::Local::now().naive_local();
                tokio::task::spawn_blocking(move || trim_text_log(&log, days, now).map_err(|e| e.to_string()))
                    .await
                    .unwrap_or_else(|e| Err(e.to_string()))
            }
            "audit_chain" => {
                if super::table_exists(pool, "security_audit_chain").await.unwrap_or(false) {
                    crate::audit_chain::prune_older_than(pool, days).await.map_err(|e| e.to_string())
                } else {
                    Ok(0)
                }
            }
            _ => Ok(0),
        };
        match result {
            Ok(n) => {
                deleted.insert(k.id, n);
            }
            Err(e) => {
                tracing::warn!("Privacy retention: {} failed: {e}", k.id);
                failed.push(k.id);
            }
        }
    }
    (deleted, failed)
}

/// The housekeeping step: runs when allowed in this process and switched on, stores the result in
/// `privacy_retention_last` and returns it (`None` when it did not run).
pub async fn run_step(ctx: &AppContext) -> Option<Value> {
    if !automatic_allowed() {
        return None;
    }
    let settings = Settings::load(&ctx.pool).await;
    if !settings.enabled {
        return None;
    }
    let (deleted, failed) = apply(ctx, &settings).await;
    let at = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let report = json!({ "at": at, "deleted": deleted, "failed": failed, "result": if failed.is_empty() { "ok" } else { "failed" } });
    let total: u64 = deleted.values().sum();
    tracing::info!("Privacy retention: {total} item(s) deleted ({})", if failed.is_empty() { "ok" } else { "with errors" });
    if let Err(e) = super::set_setting(&ctx.pool, LAST_KEY, &report.to_string()).await {
        tracing::warn!("Privacy retention: result not stored: {e}");
    }
    Some(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_never_go_below_a_year() {
        for k in &KINDS {
            assert!(k.default_days == 0 || k.default_days >= 365, "{}", k.id);
            assert!(k.min_days >= 30 && valid_days(k, k.default_days), "{}", k.id);
        }
        assert_eq!(Settings::default().days_of("audit_chain"), 0, "the chain keeps only its own row rule unless an Admin sets an age");
    }

    #[test]
    fn updates_merge_over_the_current_settings_and_refuse_anything_else() {
        let current = Settings::default();
        let next = parse_update(br#"{"days":{"sessions":30,"evaluations":0}}"#, &current).unwrap();
        assert_eq!((next.days_of("sessions"), next.days_of("evaluations"), next.days_of("print_log"), next.enabled), (30, 0, 365, true));
        assert!(!parse_update(br#"{"enabled":false}"#, &current).unwrap().enabled);
        for bad in [
            r#"{"days":{"sessions":29}}"#,
            r#"{"days":{"sessions":3651}}"#,
            r#"{"days":{"evaluations":300}}"#,
            r#"{"days":{"nope":400}}"#,
            r#"{"days":{"sessions":"400"}}"#,
            r#"{"days":{"sessions":400.5}}"#,
            r#"{"enabled":"yes"}"#,
            r#"{"extra":1}"#,
            r#"{}"#,
            r#"[]"#,
            "nope",
        ] {
            assert_eq!(parse_update(bad.as_bytes(), &current), None, "{bad}");
        }
    }

    #[tokio::test]
    async fn stored_values_load_and_bad_ones_fall_back_to_defaults() {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::query("CREATE TABLE system_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)").execute(&pool).await.unwrap();
        assert_eq!(Settings::load(&pool).await, Settings::default());
        super::super::set_setting(&pool, SETTINGS_KEY, r#"{"enabled":false,"days":{"sessions":45,"print_log":5,"scan_history":0}}"#).await.unwrap();
        let s = Settings::load(&pool).await;
        assert_eq!((s.enabled, s.days_of("sessions"), s.days_of("print_log"), s.days_of("scan_history")), (false, 45, 365, 0));
    }

    #[test]
    fn the_text_log_keeps_recent_lines_and_their_continuations() {
        let dir = std::env::temp_dir().join(format!("omnia-privacy-textlog-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let log = crate::audit::AuditLog::new(&dir);
        std::fs::create_dir_all(log.path().parent().unwrap()).unwrap();
        std::fs::write(
            log.path(),
            "[2023-01-01 10:00:00] [LOGIN_OK] IP=1 | old\nold continuation\n[2026-11-01 10:00:00] [LOGIN_OK] IP=2 | new\nnew continuation\nno time at all\n",
        )
        .unwrap();
        let now = chrono::NaiveDateTime::parse_from_str("2026-11-12 12:00:00", "%Y-%m-%d %H:%M:%S").unwrap();
        assert_eq!(trim_text_log(&log, 730, now).unwrap(), 2);
        assert_eq!(std::fs::read_to_string(log.path()).unwrap(), "[2026-11-01 10:00:00] [LOGIN_OK] IP=2 | new\nnew continuation\nno time at all\n");
        assert_eq!(trim_text_log(&log, 730, now).unwrap(), 0, "nothing more to drop");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
