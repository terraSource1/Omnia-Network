// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! One housekeeping run: closed threats past their retention, old log rows, leftover update files,
//! `PRAGMA optimize` and a guarded `VACUUM`, then the report (settings + `update_history`).
//!
//! Never deleted: open threats (`active`, `isolated`), threats linked to a NIS2 incident, the audit
//! log (a file, not touched here), NIS2 incidents and their events, anything of `data/updates/previous/`.
//! The personal-data retention an Admin sets in Settings → Privacy runs in the same pass
//! (`privacy::retention`, session 20a: its own switch and rules, the text audit log included).

use super::{HistoryRow, Settings, KEY_LAST_REPORT, KEY_LAST_RUN};
use crate::context::AppContext;
use crate::updates::{db, manifest, UPDATES_DIR};
use serde_json::{json, Value};
use sqlx::SqlitePool;
use std::collections::HashSet;
use std::path::Path;
use std::time::{Duration, SystemTime};

/// Threat statuses that are closed (`active` and `isolated` are open and always kept).
pub const CLOSED_STATUSES: [&str; 2] = ["resolved", "dismissed"];
/// `VACUUM` only when free pages are more than this share of the file ...
pub const VACUUM_FREELIST_SHARE: f64 = 0.20;
/// ... and the disk has at least this many times the database size free (VACUUM writes a copy).
pub const VACUUM_DISK_FACTOR: u64 = 2;
/// Leftover update downloads and staging folders younger than this are left alone (a download may
/// be running); temporary files need a day.
const DOWNLOAD_MIN_AGE: Duration = Duration::from_secs(3600);
const TEMP_MIN_AGE: Duration = Duration::from_secs(24 * 3600);
const DELETE_BATCH: usize = 500;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Vacuum {
    Run,
    NotNeeded,
    LowDisk,
}

impl Vacuum {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Run => "done",
            Self::NotNeeded => "not_needed",
            Self::LowDisk => "low_disk",
        }
    }
}

/// The VACUUM guard: more than 20 % free pages AND free disk of at least twice the database.
pub fn vacuum_decision(page_count: i64, freelist_count: i64, db_bytes: u64, free_disk: Option<u64>) -> Vacuum {
    if page_count <= 0 || (freelist_count as f64) <= page_count as f64 * VACUUM_FREELIST_SHARE {
        return Vacuum::NotNeeded;
    }
    match free_disk {
        Some(free) if free >= db_bytes.saturating_mul(VACUUM_DISK_FACTOR) => Vacuum::Run,
        _ => Vacuum::LowDisk,
    }
}

async fn table_exists(pool: &SqlitePool, table: &str) -> Result<bool, sqlx::Error> {
    let row: Option<(i64,)> = sqlx::query_as("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?").bind(table).fetch_optional(pool).await?;
    Ok(row.is_some())
}

/// Threat ids linked to any NIS2 incident (their evidence: never deleted).
async fn nis2_linked_threats(pool: &SqlitePool) -> Result<HashSet<i64>, sqlx::Error> {
    if !table_exists(pool, "nis2_incidents").await? {
        return Ok(HashSet::new());
    }
    let rows: Vec<(String,)> = sqlx::query_as("SELECT threat_ids FROM nis2_incidents").fetch_all(pool).await?;
    Ok(rows.iter().flat_map(|(ids,)| serde_json::from_str::<Vec<i64>>(ids).unwrap_or_default()).collect())
}

/// Deletes closed threats whose last change is older than `days`, except those linked to a NIS2
/// incident.
pub async fn delete_closed_threats(pool: &SqlitePool, days: i64) -> Result<u64, sqlx::Error> {
    if !table_exists(pool, "Network_Threats").await? {
        return Ok(0);
    }
    let candidates: Vec<(i64,)> = sqlx::query_as(
        "SELECT id FROM Network_Threats WHERE status IN (?, ?) AND julianday(COALESCE(updated_at, created_at)) < julianday('now', ?)",
    )
    .bind(CLOSED_STATUSES[0])
    .bind(CLOSED_STATUSES[1])
    .bind(format!("-{days} days"))
    .fetch_all(pool)
    .await?;
    let linked = nis2_linked_threats(pool).await?;
    let ids: Vec<i64> = candidates.into_iter().map(|(id,)| id).filter(|id| !linked.contains(id)).collect();
    let mut deleted = 0;
    for batch in ids.chunks(DELETE_BATCH) {
        let mut tx = pool.begin().await?;
        for id in batch {
            // the status is checked again: a threat reopened meanwhile stays
            deleted += sqlx::query("DELETE FROM Network_Threats WHERE id = ? AND status IN (?, ?)")
                .bind(id)
                .bind(CLOSED_STATUSES[0])
                .bind(CLOSED_STATUSES[1])
                .execute(&mut *tx)
                .await?
                .rows_affected();
        }
        tx.commit().await?;
    }
    Ok(deleted)
}

/// Old log rows: the log collector's own retention (its setting, its function), and the network
/// telemetry samples (`Log_Rete_Terminali`, no retention of its own) older than `log_days`.
pub async fn prune_logs(ctx: &AppContext, log_days: i64) -> Result<u64, sqlx::Error> {
    let pool = &ctx.pool;
    let mut deleted = 0;
    if table_exists(pool, "log_events").await? {
        let settings = crate::log_collector::store::LogSettings::load(pool).await;
        deleted += crate::log_collector::store::apply_retention(pool, settings.retention_days, ctx.settings.lite).await?;
    }
    if table_exists(pool, "Log_Rete_Terminali").await? {
        deleted += sqlx::query("DELETE FROM Log_Rete_Terminali WHERE julianday(Timestamp) < julianday('now', ?)")
            .bind(format!("-{log_days} days"))
            .execute(pool)
            .await?
            .rows_affected();
    }
    Ok(deleted)
}

fn older_than(meta: &std::fs::Metadata, age: Duration, now: SystemTime) -> bool {
    meta.modified().ok().and_then(|m| now.duration_since(m).ok()).is_some_and(|d| d >= age)
}

fn tree_bytes(path: &Path) -> u64 {
    let Ok(meta) = std::fs::symlink_metadata(path) else { return 0 };
    if !meta.is_dir() {
        return meta.len();
    }
    std::fs::read_dir(path).map(|entries| entries.filter_map(Result::ok).map(|e| tree_bytes(&e.path())).sum()).unwrap_or(0)
}

/// Removes one leftover (file or folder); (items, bytes) freed.
fn remove(path: &Path) -> (u64, u64) {
    let bytes = tree_bytes(path);
    let removed = match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => std::fs::remove_dir_all(path).is_ok(),
        Ok(_) => std::fs::remove_file(path).is_ok(),
        Err(_) => false,
    };
    if removed {
        (1, bytes)
    } else {
        (0, 0)
    }
}

/// Leftover files: update downloads and staging folders of versions other than the running and
/// the next known one, and old temporary files of the update channel and the rules bundle.
/// Returns (items removed, bytes freed).
pub fn clean_files(root: &Path, keep_versions: &[String], now: SystemTime) -> (u64, u64) {
    let mut total = (0u64, 0u64);
    let mut add = |(items, bytes): (u64, u64)| {
        total.0 += items;
        total.1 += bytes;
    };
    let updates = root.join(UPDATES_DIR);
    let kept = |version: &str| keep_versions.iter().any(|k| k == version);
    for (folder, is_dir) in [("downloads", false), ("staging", true)] {
        let Ok(entries) = std::fs::read_dir(updates.join(folder)) else { continue };
        for entry in entries.filter_map(Result::ok) {
            let name = entry.file_name().to_string_lossy().into_owned();
            let Ok(meta) = std::fs::symlink_metadata(entry.path()) else { continue };
            if meta.is_dir() != is_dir || !older_than(&meta, DOWNLOAD_MIN_AGE, now) {
                continue;
            }
            // staging: <version>/; downloads: omnia-<version>-<platform>.zip (a platform holds
            // dashes too, so a package is kept when it starts with a kept version: keeping more is safe)
            let leftover = if is_dir {
                manifest::valid_version(&name) && !kept(&name)
            } else {
                name.starts_with("omnia-") && name.ends_with(".zip") && !keep_versions.iter().any(|k| name.starts_with(&format!("omnia-{k}-")))
            };
            if leftover {
                add(remove(&entry.path()));
            }
        }
    }
    let rules_dir = root.join(crate::updates::rules_bundle::RULES_DATA_DIR);
    for dir in [updates.as_path(), rules_dir.as_path()] {
        let Ok(entries) = std::fs::read_dir(dir) else { continue };
        for entry in entries.filter_map(Result::ok) {
            let name = entry.file_name().to_string_lossy().into_owned();
            let temp = name.ends_with(".tmp") || (dir == rules_dir.as_path() && name == "incoming.bundle");
            let Ok(meta) = std::fs::symlink_metadata(entry.path()) else { continue };
            if temp && meta.is_file() && older_than(&meta, TEMP_MIN_AGE, now) {
                add(remove(&entry.path()));
            }
        }
    }
    total
}

/// The version the update channel knows as the next one (A's verified `latest_json`).
async fn next_version(pool: &SqlitePool) -> Option<String> {
    let latest = db::get_setting(pool, "latest_json").await.ok().flatten()?;
    let value: Value = serde_json::from_str(&latest).ok()?;
    value.get("version").and_then(Value::as_str).filter(|v| manifest::valid_version(v)).map(str::to_string)
}

fn file_len(path: &Path) -> u64 {
    std::fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

/// `PRAGMA optimize`, then `VACUUM` when the guard allows it.
async fn compact(ctx: &AppContext) -> Result<Vacuum, sqlx::Error> {
    sqlx::query("PRAGMA optimize").execute(&ctx.pool).await?;
    let page_count: i64 = sqlx::query_scalar("PRAGMA page_count").fetch_one(&ctx.pool).await?;
    let freelist: i64 = sqlx::query_scalar("PRAGMA freelist_count").fetch_one(&ctx.pool).await?;
    let db_path = ctx.settings.db_path.clone();
    let db_bytes = file_len(&db_path);
    let dir = db_path.parent().map(Path::to_path_buf).unwrap_or_default();
    let free = crate::sysmetrics::disk_usage(&dir.to_string_lossy()).map(|d| d.free as u64);
    let decision = vacuum_decision(page_count, freelist, db_bytes, free);
    if decision == Vacuum::Run {
        sqlx::query("VACUUM").execute(&ctx.pool).await?;
        // in WAL mode the file shrinks at the checkpoint
        sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)").execute(&ctx.pool).await?;
    }
    Ok(decision)
}

fn now_rfc3339() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

/// Runs every step (a failing step is logged and reported, the others still run) and stores the
/// report. The caller holds the "one run at a time" guard. Report keys (numbers and booleans are
/// what the page shows): `threats_deleted`, `log_rows_deleted`, `files_removed`, `bytes_freed`,
/// `vacuum` (bool: done), `db_bytes_before`, `db_bytes_after`; strings: `started_at`, `finished_at`,
/// `result` (ok|failed), `code` ('' or `storage_error`), `vacuum_note` (done|not_needed|low_disk|failed).
pub async fn run_locked(ctx: &AppContext) -> Value {
    let started_at = now_rfc3339();
    let settings = Settings::load(&ctx.pool).await;
    let db_before = file_len(&ctx.settings.db_path);
    let mut failed = false;
    let mut step = |name: &str, result: Result<u64, sqlx::Error>| match result {
        Ok(n) => n,
        Err(e) => {
            tracing::warn!("Housekeeping: {name} failed: {e}");
            failed = true;
            0
        }
    };
    let threats = step("closed threats", delete_closed_threats(&ctx.pool, settings.threat_days).await);
    let logs = step("log retention", prune_logs(ctx, settings.log_days).await);
    // personal data without a rule of its own (session 20a): its own switch and result, off in tests
    crate::privacy::retention::run_step(ctx).await;
    let mut keep = vec![manifest::VERSION.to_string()];
    keep.extend(next_version(&ctx.pool).await);
    let root = ctx.settings.project_root.clone();
    let (files, file_bytes) = tokio::task::spawn_blocking(move || clean_files(&root, &keep, SystemTime::now())).await.unwrap_or((0, 0));
    let vacuum = match compact(ctx).await {
        Ok(v) => v.as_str(),
        Err(e) => {
            tracing::warn!("Housekeeping: optimize/vacuum failed: {e}");
            failed = true;
            "failed"
        }
    };
    let db_after = file_len(&ctx.settings.db_path);
    let (result, code) = if failed { ("failed", "storage_error") } else { ("ok", "") };
    let finished_at = now_rfc3339();
    let report = json!({
        "started_at": started_at, "finished_at": finished_at, "result": result, "code": code,
        "threats_deleted": threats, "log_rows_deleted": logs, "files_removed": files,
        "bytes_freed": file_bytes + db_before.saturating_sub(db_after), "vacuum": vacuum == "done", "vacuum_note": vacuum,
        "db_bytes_before": db_before, "db_bytes_after": db_after,
    });
    tracing::info!("Housekeeping: {threats} closed threat(s), {logs} log row(s), {files} leftover file(s) removed; vacuum {vacuum}.");
    if let Err(e) = store(ctx, &report).await {
        tracing::warn!("Housekeeping: report not stored: {e}");
    }
    report
}

async fn store(ctx: &AppContext, report: &Value) -> Result<(), sqlx::Error> {
    db::ensure_schema(&ctx.pool).await?;
    let finished = report["finished_at"].as_str().unwrap_or_default();
    db::set_setting(&ctx.pool, KEY_LAST_RUN, finished).await?;
    db::set_setting(&ctx.pool, KEY_LAST_REPORT, &report.to_string()).await?;
    super::insert_history(
        &ctx.pool,
        HistoryRow {
            kind: "housekeeping",
            from_version: "",
            to_version: "",
            started_at: report["started_at"].as_str().unwrap_or_default(),
            result: report["result"].as_str().unwrap_or_default(),
            code: report["code"].as_str().unwrap_or_default(),
            detail: report,
        },
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vacuum_only_with_many_free_pages_and_room_on_disk() {
        assert_eq!(vacuum_decision(1000, 200, 4_000_000, Some(100_000_000)), Vacuum::NotNeeded);
        assert_eq!(vacuum_decision(1000, 201, 4_000_000, Some(8_000_000)), Vacuum::Run);
        assert_eq!(vacuum_decision(1000, 500, 4_000_000, Some(7_999_999)), Vacuum::LowDisk);
        assert_eq!(vacuum_decision(1000, 500, 4_000_000, None), Vacuum::LowDisk);
        assert_eq!(vacuum_decision(0, 0, 0, Some(0)), Vacuum::NotNeeded);
    }

    #[test]
    fn leftover_update_files_go_but_current_next_and_young_ones_stay() {
        let root = std::env::temp_dir().join(format!("omnia_hk_files_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let downloads = root.join(UPDATES_DIR).join("downloads");
        let staging = root.join(UPDATES_DIR).join("staging");
        let previous = root.join(UPDATES_DIR).join("previous/0.9.0");
        let rules = root.join("data/rules");
        for d in [&downloads, &staging.join("1.0.0/frontend"), &staging.join("1.2.0"), &previous, &rules] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(downloads.join("omnia-1.0.0-linux-x86_64.zip"), vec![0u8; 100]).unwrap();
        std::fs::write(downloads.join("omnia-1.2.0-linux-x86_64.zip"), vec![0u8; 50]).unwrap();
        std::fs::write(downloads.join("omnia-1.1.0-beta.1-windows-x86_64.zip"), vec![0u8; 10]).unwrap();
        std::fs::write(downloads.join("notes.txt"), "keep").unwrap();
        std::fs::write(staging.join("1.0.0/frontend/app.js"), vec![0u8; 30]).unwrap();
        std::fs::write(previous.join("omnia_backend_rust"), "keep").unwrap();
        std::fs::write(rules.join("incoming.bundle"), vec![0u8; 7]).unwrap();
        std::fs::write(rules.join("current.bundle"), "keep").unwrap();
        std::fs::write(root.join(UPDATES_DIR).join("state.tmp"), vec![0u8; 3]).unwrap();
        let keep = vec!["1.2.0".to_string()];
        // just written: nothing is old enough yet
        assert_eq!(clean_files(&root, &keep, SystemTime::now()), (0, 0));
        let later = SystemTime::now() + Duration::from_secs(2 * 24 * 3600);
        assert_eq!(clean_files(&root, &keep, later), (5, 100 + 10 + 30 + 7 + 3));
        assert!(downloads.join("omnia-1.2.0-linux-x86_64.zip").exists() && downloads.join("notes.txt").exists());
        assert!(staging.join("1.2.0").exists() && !staging.join("1.0.0").exists());
        assert!(previous.join("omnia_backend_rust").exists() && rules.join("current.bundle").exists());
        std::fs::remove_dir_all(&root).unwrap();
    }
}
