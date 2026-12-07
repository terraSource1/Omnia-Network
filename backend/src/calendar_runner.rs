// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Execution of scheduled scans, ported from src/routers/calendar_scheduler.py: "run
//! now" (`POST /api/calendar/items/{id}/run-now`) and the background scheduler that
//! runs due items every 30 seconds. Both go through `run_scheduled_scan`, which first
//! claims the item in the database, so a scan never runs twice, not even from a double
//! click. `OMNIA_CALENDAR_SCHEDULER=off` stops the scheduler; any other value (the old
//! "python" and "both" included, see legacy_switches.rs) leaves it on.

use crate::access_control::{self, Level};
use crate::auth_routes::detail;
use crate::calendar_routes::{int_path, parse_date, MALWARE_SCAN};
use crate::context::AppContext;
use crate::db_json::row_to_object;
use crate::malware_engine;
use crate::notifier::{self, ScanCompleted};
use crate::py_compat::{float_repr, internal_server_error, py_str, round, truthy};
use crate::py_json;
use crate::scan_alerts;
use crate::scan_subnets::{self, Cidr};
use crate::security_routes::CONSOLE_USER;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{Datelike, Days, NaiveDate};
use serde_json::{json, Map, Value};
use sqlx::SqlitePool;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};
use tokio::sync::watch;

pub const SCHEDULER_ENV: &str = "OMNIA_CALENDAR_SCHEDULER";
pub const POLL_INTERVAL: Duration = Duration::from_secs(30);
/// A run left 'In Corso' this long ago was interrupted (crash, kill): "run now" may restart it.
const STALE_CLAIM: &str = "-1 hour";
const ALREADY_RUNNING: &str = "Scansione già in esecuzione per questa attività.";
const ALL_DEPARTMENTS: [&str; 4] = ["tutti", "tutte", "all", ""];

/// Whether this process runs the scheduler, from `OMNIA_CALENDAR_SCHEDULER`.
pub fn scheduler_enabled() -> bool {
    scheduler_enabled_for(std::env::var(SCHEDULER_ENV).ok().as_deref())
}

fn scheduler_enabled_for(value: Option<&str>) -> bool {
    !matches!(value.map(|v| v.trim().to_lowercase()).as_deref(), Some("off"))
}

/// Who starts a run, and so which state the item must be in to be taken.
#[derive(Debug, Clone, Copy)]
pub enum Claim<'a> {
    /// "Run now": any item that is not already running.
    Manual,
    /// The scheduler: this occurrence of a planned item, exactly as it was read as due.
    Occurrence { date: &'a str, time: &'a str },
}

#[derive(Debug)]
pub enum RunError {
    NotFound,
    AlreadyRunning,
    /// Another scheduler took this occurrence first.
    Skipped,
    Db(sqlx::Error),
}

impl From<sqlx::Error> for RunError {
    fn from(e: sqlx::Error) -> Self {
        RunError::Db(e)
    }
}

/// Marks the item 'In Corso' in one statement, so of two concurrent callers (threads or
/// processes) exactly one gets it.
pub async fn claim(pool: &SqlitePool, id: i64, how: Claim<'_>) -> Result<bool, sqlx::Error> {
    let done = match how {
        Claim::Manual => sqlx::query(
            "UPDATE scheduled_scans SET status = 'In Corso', updated_at = CURRENT_TIMESTAMP WHERE id = ? \
             AND (status IS NOT 'In Corso' OR updated_at IS NULL OR updated_at < datetime('now', ?))",
        )
        .bind(id)
        .bind(STALE_CLAIM)
        .execute(pool)
        .await?,
        Claim::Occurrence { date, time } => sqlx::query(
            "UPDATE scheduled_scans SET status = 'In Corso', updated_at = CURRENT_TIMESTAMP WHERE id = ? \
             AND status = 'Pianificata' AND scheduled_date = ? AND scheduled_time = ?",
        )
        .bind(id)
        .bind(date)
        .bind(time)
        .execute(pool)
        .await?,
    };
    Ok(done.rows_affected() == 1)
}

/// `run_scheduled_scan_now`: claim, sweep, archive the result, plan the next occurrence, e-mail.
pub async fn run_scheduled_scan(ctx: &AppContext, id: i64, how: Claim<'_>) -> Result<Value, RunError> {
    if !claim(&ctx.pool, id, how).await? {
        let exists = sqlx::query_scalar::<_, i64>("SELECT id FROM scheduled_scans WHERE id = ?").bind(id).fetch_optional(&ctx.pool).await?;
        return Err(match (exists, how) {
            (None, _) => RunError::NotFound,
            (Some(_), Claim::Manual) => RunError::AlreadyRunning,
            (Some(_), Claim::Occurrence { .. }) => RunError::Skipped,
        });
    }
    let Some(row) = sqlx::query("SELECT * FROM scheduled_scans WHERE id = ?").bind(id).fetch_optional(&ctx.pool).await? else {
        return Err(RunError::NotFound);
    };
    let outcome = execute(ctx, id, &row_to_object(&row)).await;
    if let Err(e) = &outcome {
        tracing::error!("Scheduled scan #{id} failed: {e}");
        let _ = sqlx::query("UPDATE scheduled_scans SET status = 'Fallita' WHERE id = ? AND status = 'In Corso'").bind(id).execute(&ctx.pool).await;
    }
    Ok(outcome?)
}

/// Python's `item.get(key) or default`.
fn or_text(value: Option<&Value>, default: &str) -> String {
    value.filter(|v| truthy(v)).map(py_str).unwrap_or_else(|| default.to_string())
}

/// Department, device-type and printer/PC filters of a scheduled scan.
pub fn filter_devices(devices: Vec<Value>, scan_type: Option<&str>, device_filter: &str, department: &str) -> Vec<Value> {
    let (printers, pcs) = (scan_type == Some("stampanti"), scan_type == Some("pc"));
    if !(printers || pcs || !device_filter.is_empty() || !department.is_empty()) {
        return devices;
    }
    let filter = device_filter.to_lowercase();
    let dept = department.to_lowercase();
    let has = |text: &str, words: &[&str]| words.iter().any(|w| text.contains(w));
    devices
        .into_iter()
        .filter(|d| {
            let first = |keys: &[&str]| keys.iter().map(|k| &d[*k]).find(|v| truthy(v)).map(py_str).unwrap_or_default().to_lowercase();
            let kind = first(&["registered_type", "suggested_type"]);
            let vendor = first(&["vendor"]);
            let mut keep = true;
            if printers || filter.contains("stampant") {
                keep = has(&kind, &["stampante", "printer"]) || has(&vendor, &["zebra", "sato", "citizen", "tsc", "brother"]);
            } else if pcs || filter.contains("pc") || filter.contains("terminal") {
                keep = has(&kind, &["pc", "computer", "terminale", "laptop", "desktop", "workstation"]);
            }
            if !ALL_DEPARTMENTS.contains(&dept.as_str()) && !first(&["registered_dept"]).contains(&dept) && !first(&["registered_name", "hostname"]).contains(&dept) {
                keep = false;
            }
            keep
        })
        .collect()
}

/// Next date of a recurring item; `None` when the stored date does not parse.
pub fn next_occurrence(date: Option<&str>, recurrence: &str) -> Option<String> {
    let current = parse_date(date?)?;
    let next = match recurrence {
        "daily" => current.checked_add_days(Days::new(1)),
        "monthly" => {
            let (year, month) = if current.month() < 12 { (current.year(), current.month() + 1) } else { (current.year() + 1, 1) };
            // 31 January has no 31 February: Python falls back to 30 days later
            NaiveDate::from_ymd_opt(year, month, current.day()).or_else(|| current.checked_add_days(Days::new(30)))
        }
        "quarterly" => current.checked_add_days(Days::new(91)),
        _ => current.checked_add_days(Days::new(7)),
    }?;
    Some(next.format("%Y-%m-%d").to_string())
}

/// Moves a recurring item to its next date, or marks a single one 'Completata'.
async fn plan_next(tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>, id: i64, item: &Map<String, Value>, now: &str) -> Result<(), sqlx::Error> {
    let recurrence = or_text(item.get("recurrence"), "none");
    let next = if recurrence == "none" { None } else { next_occurrence(item.get("scheduled_date").and_then(Value::as_str), &recurrence) };
    if recurrence != "none" && next.is_none() {
        tracing::warn!("Error calculating next recurrence of scheduled scan #{id}");
    }
    match &next {
        Some(date) => sqlx::query(
            "UPDATE scheduled_scans SET scheduled_date = ?, status = 'Pianificata', last_run_timestamp = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
        )
        .bind(date)
        .bind(now)
        .bind(id)
        .execute(&mut **tx)
        .await?,
        None => sqlx::query("UPDATE scheduled_scans SET status = 'Completata', last_run_timestamp = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?")
            .bind(now)
            .bind(id)
            .execute(&mut **tx)
            .await?,
    };
    Ok(())
}

/// A `malware_scan` item: scans its folder on this server with the malware engine; findings
/// become threats through `scan_alerts` (list, realtime alert, e-mail). The folder is checked
/// again at run time (it may have been removed or replaced by a link since it was planned).
async fn execute_malware_scan(ctx: &AppContext, id: i64, item: &Map<String, Value>) -> Result<Value, sqlx::Error> {
    let started = Instant::now();
    let target = or_text(item.get("target"), "");
    let title = or_text(item.get("title"), "Scansione malware");
    tracing::info!("Executing scheduled malware scan #{id} {title:?} of {target:?}...");
    let engine = malware_engine::engine(ctx);
    let outcome = match malware_engine::validate_scan_root(&target) {
        Err(message) => Err(message.to_string()),
        Ok(root) => match tokio::task::spawn_blocking(move || crate::directory_scanner_routes::scan_tree(&engine, &root)).await {
            Ok(Ok((scanned, _logs, threats))) => Ok((scanned, threats)),
            Ok(Err(error)) => Err(error["message"].as_str().unwrap_or("scan failed").to_string()),
            Err(_) => Err("scan task failed".to_string()),
        },
    };
    let (scanned, threats, error) = match outcome {
        Ok((scanned, threats)) => (scanned, threats, None),
        Err(e) => (0, Vec::new(), Some(e)),
    };
    let alerts = if threats.is_empty() {
        scan_alerts::nothing_recorded()
    } else {
        scan_alerts::record(ctx, &scan_alerts::local_source(ctx).await, &threats).await
    };
    let duration = round(started.elapsed().as_secs_f64(), 2);
    let now = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    let summary = match &error {
        Some(e) => format!("Scansione malware '{title}' di {target} non eseguita: {e}"),
        None => format!(
            "Scansione malware '{title}' di {target} completata. File controllati: {scanned}. Minacce rilevate: {} in {}s.",
            threats.len(),
            float_repr(duration)
        ),
    };
    let status = if error.is_some() { "Fallita" } else { "Completata" };
    let mut tx = ctx.pool.begin().await?;
    let result_id = sqlx::query(
        "INSERT INTO scheduled_scan_results (schedule_id, execution_timestamp, scan_title, scan_type, target, department, location, \
         total_devices, new_devices, registered_devices, duration_seconds, status, email_sent, email_recipient, summary, devices_json) \
         VALUES (?, ?, ?, 'malware', ?, '', ?, 0, 0, 0, ?, ?, 0, '', ?, '[]')",
    )
    .bind(id)
    .bind(&now)
    .bind(&title)
    .bind(&target)
    .bind(or_text(item.get("location"), "Tutte"))
    .bind(duration)
    .bind(status)
    .bind(&summary)
    .execute(&mut *tx)
    .await?
    .last_insert_rowid();
    plan_next(&mut tx, id, item, &now).await?;
    tx.commit().await?;
    Ok(json!({
        "status": if error.is_some() { "error" } else { "success" },
        "schedule_id": id,
        "result_id": result_id,
        "summary": summary,
        "scanned_files": scanned,
        "threats_count": threats.len(),
        "threat_alerts": alerts,
    }))
}

/// The /24 a network-scan target makes the sweep cover (`network_scanner` sweeps the whole /24
/// of the address it is given): `Ok(None)` for no target (the sweep takes the Admin's subnet list,
/// or the detected LAN), `Err` for a target that is not an IPv4 address or block.
fn swept_block(target: &str) -> Result<Option<Cidr>, ()> {
    let target = target.trim();
    if target.is_empty() {
        return Ok(None);
    }
    let address = target.split_once('/').map_or(target, |(address, _)| address).trim();
    let ip: Ipv4Addr = address.parse().map_err(|_| ())?;
    Ok(Some(Cidr { net: u32::from(ip) & 0xFFFF_FF00, len: 24 }))
}

/// Whether a network scan of `target` stays inside the subnet list the Admin saved (s20o M3):
/// no target does; an address or block does when its whole /24 lies in one saved block. Loopback
/// (this server only, never in a list) is always allowed.
pub(crate) async fn target_in_subnet_list(ctx: &AppContext, target: &str) -> bool {
    match swept_block(target) {
        Ok(None) => true,
        Err(()) => false,
        Ok(Some(block)) if Ipv4Addr::from(block.net).is_loopback() => true,
        Ok(Some(block)) => scan_subnets::load(ctx).await.blocks.iter().any(|saved| saved.net <= block.net && block.last() <= saved.last()),
    }
}

/// Whether `author` (the stored `created_by`) may plan network scans now: an Admin-level user,
/// or the local console when it is trusted.
async fn planned_by_admin(ctx: &AppContext, author: &str) -> bool {
    if author == CONSOLE_USER {
        return ctx.settings.local_console_trusted;
    }
    let role: Option<String> = sqlx::query_scalar("SELECT role FROM users WHERE username = ?")
        .bind(author.trim())
        .fetch_optional(&ctx.pool)
        .await
        .unwrap_or(None);
    role.is_some_and(|role| access_control::role_level(&role) >= Level::Admin)
}

/// Why a network-scan item may not run, checked again at run time for items saved before the
/// rules of s20o M3 (planned by a Manager, or naming a network outside the Admin's list).
async fn scan_refusal(ctx: &AppContext, item: &Map<String, Value>) -> Option<&'static str> {
    if !planned_by_admin(ctx, &or_text(item.get("created_by"), "")).await {
        return Some("pianificata da un utente che non è amministratore");
    }
    if !target_in_subnet_list(ctx, &or_text(item.get("target"), "")).await {
        return Some("il bersaglio è fuori dalla lista di sottoreti dell'amministratore");
    }
    None
}

/// Records a network-scan item that was not run as a failed result and leaves it 'Fallita'
/// (not planned again: an Admin plans it anew).
async fn refuse_scan(ctx: &AppContext, id: i64, item: &Map<String, Value>, why: &str) -> Result<Value, sqlx::Error> {
    let title = or_text(item.get("title"), "Scansione Pianificata");
    tracing::warn!("Scheduled scan #{id} {title:?} not run: {why}");
    let summary = format!("Scansione '{title}' non eseguita: {why}.");
    let now = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    let mut tx = ctx.pool.begin().await?;
    let result_id = sqlx::query(
        "INSERT INTO scheduled_scan_results (schedule_id, execution_timestamp, scan_title, scan_type, target, department, location, \
         total_devices, new_devices, registered_devices, duration_seconds, status, email_sent, email_recipient, summary, devices_json) \
         VALUES (?, ?, ?, ?, ?, ?, ?, 0, 0, 0, 0, 'Fallita', 0, '', ?, '[]')",
    )
    .bind(id)
    .bind(&now)
    .bind(&title)
    .bind(or_text(item.get("scan_type"), "globale"))
    .bind(or_text(item.get("target"), ""))
    .bind(or_text(item.get("department"), ""))
    .bind(or_text(item.get("location"), "Tutte"))
    .bind(&summary)
    .execute(&mut *tx)
    .await?
    .last_insert_rowid();
    sqlx::query("UPDATE scheduled_scans SET status = 'Fallita', last_run_timestamp = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?")
        .bind(&now)
        .bind(id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(json!({ "status": "error", "code": "scan_not_allowed", "schedule_id": id, "result_id": result_id, "summary": summary }))
}

async fn execute(ctx: &AppContext, id: i64, item: &Map<String, Value>) -> Result<Value, sqlx::Error> {
    if item.get("item_type").and_then(Value::as_str) == Some(MALWARE_SCAN) {
        // a malware scan runs only when an Admin planned it (s20t B18): an item a Manager turned
        // into one, or saved before the rule, is refused like a network scan
        if !planned_by_admin(ctx, &or_text(item.get("created_by"), "")).await {
            return refuse_scan(ctx, id, item, "pianificata da un utente che non è amministratore").await;
        }
        return execute_malware_scan(ctx, id, item).await;
    }
    if let Some(why) = scan_refusal(ctx, item).await {
        return refuse_scan(ctx, id, item, why).await;
    }
    let started = Instant::now();
    let scan_type = item.get("scan_type").cloned().unwrap_or_else(|| json!("globale"));
    let target = or_text(item.get("target"), "");
    let department = or_text(item.get("department"), "");
    let device_filter = or_text(item.get("device_filter"), "");
    let location = or_text(item.get("location"), "Tutte");
    let title = or_text(item.get("title"), "Scansione Pianificata");
    let triggered_by = or_text(item.get("created_by"), "Scheduler");
    tracing::info!("Executing scheduled scan #{id} {title:?} (type={}, target={target:?})...", py_str(&scan_type));

    // only digits reach `ping`: anything else falls back to the detected LAN
    let subnet = (target.contains('/') || target.matches('.').count() == 3).then_some(target.as_str());
    // no target: the Admin's subnet list when one is saved, the detected /24 otherwise
    let mut scan = crate::scan_subnets_routes::scan_or_list(ctx, subnet, "standard", "scheduled", &triggered_by, true).await;
    let discovered = match scan["devices"].take() {
        Value::Array(devices) => devices,
        _ => Vec::new(),
    };
    let devices = filter_devices(discovered, scan_type.as_str(), &device_filter, &department);

    let total = devices.len();
    let new = devices.iter().filter(|d| !truthy(&d["is_registered"]) && !truthy(&d["is_exception"])).count();
    let registered = devices.iter().filter(|d| truthy(&d["is_registered"])).count();
    let duration = round(started.elapsed().as_secs_f64(), 2);
    let now = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    let summary = format!(
        "Scansione '{title}' ({}) completata. Rilevati {total} dispositivi ({new} nuovi, {registered} censiti) in {}s.",
        py_str(&scan_type),
        float_repr(duration)
    );
    let archived_target = if !target.is_empty() {
        target.clone()
    } else if !department.is_empty() {
        format!("Reparto: {department}")
    } else {
        "Rete Locale".into()
    };

    let mut tx = ctx.pool.begin().await?;
    let result_id = sqlx::query(
        "INSERT INTO scheduled_scan_results (schedule_id, execution_timestamp, scan_title, scan_type, target, department, location, \
         total_devices, new_devices, registered_devices, duration_seconds, status, email_sent, email_recipient, summary, devices_json) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Completata', 0, ?, ?, ?)",
    )
    .bind(id)
    .bind(&now)
    .bind(&title)
    .bind(scan_type.as_str())
    .bind(&archived_target)
    .bind(&department)
    .bind(&location)
    .bind(total as i64)
    .bind(new as i64)
    .bind(registered as i64)
    .bind(duration)
    .bind(or_text(item.get("recipient_email"), ""))
    .bind(&summary)
    .bind(py_json::dumps(&devices))
    .execute(&mut *tx)
    .await?
    .last_insert_rowid();

    plan_next(&mut tx, id, item, &now).await?;
    tx.commit().await?;

    // Python reports the e-mail as sent once it is handed to the background sender
    let mut email_sent = 0;
    if truthy(item.get("send_email").unwrap_or(&json!(1))) {
        let shown_target = if !target.is_empty() {
            target.clone()
        } else {
            let scope = [device_filter.as_str(), department.as_str()].into_iter().find(|s| !s.is_empty()).unwrap_or("Standard");
            format!("Filtro: {scope}")
        };
        let report = ScanCompleted {
            title: title.clone(),
            scan_type: py_str(&scan_type),
            timestamp: now.clone(),
            target: shown_target,
            location: location.clone(),
            total_devices: total,
            new_devices: new,
            duration: float_repr(duration),
        };
        let recipient = item.get("recipient_email").and_then(Value::as_str).map(str::to_string);
        notifier::send_scan_completed(ctx.pool.clone(), report, recipient);
        email_sent = 1;
        if let Err(e) = sqlx::query("UPDATE scheduled_scan_results SET email_sent = 1 WHERE id = ?").bind(result_id).execute(&ctx.pool).await {
            tracing::warn!("Could not mark the scan e-mail as sent: {e}");
        }
    }
    Ok(json!({
        "status": "success",
        "schedule_id": id,
        "result_id": result_id,
        "summary": summary,
        "total_devices": total,
        "new_devices": new,
        "email_sent": email_sent,
    }))
}

pub async fn run_now(State(ctx): State<AppContext>, Path(raw): Path<String>) -> Response {
    let id = match int_path("item_id", raw) {
        Ok(id) => id,
        Err(response) => return response,
    };
    match run_scheduled_scan(&ctx, id, Claim::Manual).await {
        Ok(result) => Json(result).into_response(),
        Err(RunError::NotFound) => detail(StatusCode::NOT_FOUND, "Pianificazione non trovata."),
        Err(RunError::AlreadyRunning | RunError::Skipped) => detail(StatusCode::CONFLICT, ALREADY_RUNNING),
        Err(RunError::Db(_)) => internal_server_error(),
    }
}

/// Puts back an occurrence whose run was cut short by shutdown, so it runs at the next start.
async fn release(pool: &SqlitePool, id: i64) {
    if let Err(e) = sqlx::query("UPDATE scheduled_scans SET status = 'Pianificata' WHERE id = ? AND status = 'In Corso'").bind(id).execute(pool).await {
        tracing::warn!("Could not release interrupted scheduled scan #{id}: {e}");
    }
}

/// One poll: every planned scan whose date and time have come, oldest first.
async fn run_due(ctx: &AppContext, shutdown: &mut watch::Receiver<bool>) -> Result<(), sqlx::Error> {
    let now = chrono::Local::now();
    let (today, time) = (now.format("%Y-%m-%d").to_string(), now.format("%H:%M").to_string());
    let due: Vec<(i64, String, String, String)> = sqlx::query_as(
        "SELECT id, title, scheduled_date, scheduled_time FROM scheduled_scans WHERE status = 'Pianificata' AND item_type IN ('scan', 'malware_scan') \
         AND (scheduled_date < ? OR (scheduled_date = ? AND scheduled_time <= ?)) ORDER BY scheduled_date ASC, scheduled_time ASC",
    )
    .bind(&today)
    .bind(&today)
    .bind(&time)
    .fetch_all(&ctx.pool)
    .await?;
    for (id, title, date, time) in due {
        if *shutdown.borrow() {
            break;
        }
        tracing::info!("Triggering due scheduled scan #{id} {title:?}...");
        let run = run_scheduled_scan(ctx, id, Claim::Occurrence { date: &date, time: &time });
        tokio::select! {
            outcome = run => match outcome {
                Ok(_) | Err(RunError::Skipped) => {}
                Err(e) => tracing::error!("Error executing due scan #{id}: {e:?}"),
            },
            _ = shutdown.changed() => {
                release(&ctx.pool, id).await;
                break;
            }
        }
    }
    Ok(())
}

/// The scheduler loop (`_calendar_scheduler_worker`): polls at start and then every
/// `interval`, until `shutdown` turns true or its sender goes away.
pub async fn run_scheduler(ctx: AppContext, interval: Duration, mut shutdown: watch::Receiver<bool>) {
    tracing::info!("Calendar scheduler started (every {}s).", interval.as_secs());
    while !*shutdown.borrow() {
        crate::wol_proposal::check(&ctx, chrono::Local::now().naive_local()).await;
        if let Err(e) = run_due(&ctx, &mut shutdown).await {
            tracing::error!("Error in calendar scheduler loop: {e}");
        }
        tokio::select! {
            _ = tokio::time::sleep(interval) => {}
            changed = shutdown.changed() => if changed.is_err() { break },
        }
    }
    tracing::info!("Calendar scheduler stopped.");
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::sqlite::SqlitePoolOptions;

    #[test]
    fn the_switch_names_the_process_that_schedules() {
        assert!(scheduler_enabled_for(None));
        assert!(scheduler_enabled_for(Some("rust")));
        assert!(scheduler_enabled_for(Some(" Rust ")));
        assert!(scheduler_enabled_for(Some("python")));
        assert!(scheduler_enabled_for(Some("both")));
        assert!(!scheduler_enabled_for(Some("OFF")));
    }

    #[test]
    fn recurrence_matches_python() {
        let next = |d: &str, r: &str| next_occurrence(Some(d), r);
        assert_eq!(next("2026-10-29", "daily").as_deref(), Some("2026-10-30"));
        assert_eq!(next("2026-10-29", "weekly").as_deref(), Some("2026-11-05"));
        assert_eq!(next("2026-12-15", "monthly").as_deref(), Some("2027-01-15"));
        assert_eq!(next("2026-01-31", "monthly").as_deref(), Some("2026-03-02"));
        assert_eq!(next("2026-11-3", "quarterly").as_deref(), Some("2027-02-02"));
        assert_eq!(next("2026-10-29", "yearly").as_deref(), Some("2026-11-05"));
        assert_eq!(next("29/10/2026", "daily"), None);
        assert_eq!(next_occurrence(None, "daily"), None);
    }

    #[test]
    fn filters_keep_what_python_keeps() {
        let dev = |kind: &str, vendor: &str, dept: &str, name: &str| {
            json!({ "registered_type": null, "suggested_type": kind, "vendor": vendor, "registered_dept": dept, "registered_name": null, "hostname": name })
        };
        let devices = vec![
            dev("Stampante", "Netzwerkgerät", "", ""),
            dev("Terminale Fisso", "Zebra Technologies (Stampante)", "", ""),
            dev("PC Industriale", "Dell Inc.", "Logistica", "pc-01"),
            dev("Access Point", "Ubiquiti", "", "ap-magazzino"),
        ];
        assert_eq!(filter_devices(devices.clone(), Some("globale"), "", "").len(), 4);
        assert_eq!(filter_devices(devices.clone(), Some("stampanti"), "", "").len(), 2);
        assert_eq!(filter_devices(devices.clone(), Some("globale"), "Solo PC", "").len(), 2, "PCs and fixed terminals");
        assert_eq!(filter_devices(devices.clone(), Some("globale"), "", "Tutti").len(), 4);
        assert_eq!(filter_devices(devices.clone(), Some("globale"), "", "logistica").len(), 1);
        assert_eq!(filter_devices(devices.clone(), Some("globale"), "", "magazzino").len(), 1);
        assert_eq!(filter_devices(devices, None, "", "").len(), 4);
    }

    async fn calendar_db() -> SqlitePool {
        let pool = SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
        sqlx::query(
            "CREATE TABLE scheduled_scans (id INTEGER PRIMARY KEY, status TEXT, scheduled_date TEXT, scheduled_time TEXT, \
             updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query("INSERT INTO scheduled_scans (id, status, scheduled_date, scheduled_time) VALUES (1, 'Pianificata', '2026-10-28', '09:00')")
            .execute(&pool)
            .await
            .unwrap();
        pool
    }

    #[tokio::test]
    async fn an_occurrence_is_claimed_exactly_once() {
        let pool = calendar_db().await;
        let due = Claim::Occurrence { date: "2026-10-28", time: "09:00" };
        assert!(claim(&pool, 1, due).await.unwrap());
        assert!(!claim(&pool, 1, due).await.unwrap(), "second scheduler");
        assert!(!claim(&pool, 1, Claim::Manual).await.unwrap(), "run now while it runs");
        // finished and moved to the next date: the old occurrence cannot be taken again
        sqlx::query("UPDATE scheduled_scans SET status = 'Pianificata', scheduled_date = '2026-10-29'").execute(&pool).await.unwrap();
        assert!(!claim(&pool, 1, due).await.unwrap());
        assert!(claim(&pool, 1, Claim::Occurrence { date: "2026-10-29", time: "09:00" }).await.unwrap());
    }

    #[tokio::test]
    async fn run_now_restarts_only_runs_that_were_interrupted() {
        let pool = calendar_db().await;
        assert!(claim(&pool, 1, Claim::Manual).await.unwrap());
        assert!(!claim(&pool, 1, Claim::Manual).await.unwrap());
        sqlx::query("UPDATE scheduled_scans SET updated_at = datetime('now', '-2 hours')").execute(&pool).await.unwrap();
        assert!(claim(&pool, 1, Claim::Manual).await.unwrap());
        assert!(!claim(&pool, 2, Claim::Manual).await.unwrap(), "missing item");
    }
}
