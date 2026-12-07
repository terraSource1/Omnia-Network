// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! One restore test: the newest backup is restored into `<data>/restore_test_tmp/` (the live
//! database is only measured, never opened for writing or replaced), the copy is checked, the
//! folder is deleted, and the result is recorded and alerted when it does not pass.

use super::store::{self, Row, Status, Trigger};
use crate::context::AppContext;
use crate::threats::ThreatRecord;
use sqlx::sqlite::SqliteConnectOptions;
use sqlx::{ConnectOptions, Connection};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

/// The folder of the temporary copy, beside the database (same disk, never a RAM-backed /tmp).
pub const WORK_DIR: &str = "restore_test_tmp";
const COPY_NAME: &str = "restored.db";
/// Free space needed, as a multiple of the database size.
pub const SPACE_FACTOR: u64 = 2;
/// Characters of SQLite's text kept in a result.
const MAX_DETAIL_CHARS: usize = 300;
/// Messages `PRAGMA integrity_check` may return.
const INTEGRITY_MESSAGES: i64 = 10;
pub const ALERT_TYPE: &str = "BACKUP_RESTORE_TEST_FAILED";

/// The backup chosen for a test.
#[derive(Debug, Clone)]
pub struct BackupFile {
    pub path: PathBuf,
    pub name: String,
    pub at: f64,
    pub bytes: u64,
}

#[derive(Debug, Clone)]
pub struct Outcome {
    pub status: Status,
    /// Fixed code, translated in the UI (`restoretest.reason.<code>`).
    pub reason: &'static str,
    pub detail: String,
    pub tables: i64,
    pub rows: i64,
}

impl Outcome {
    fn new(status: Status, reason: &'static str, detail: impl Into<String>) -> Self {
        let detail: String = detail.into();
        Outcome { status, reason, detail: detail.chars().take(MAX_DETAIL_CHARS).collect(), tables: 0, rows: 0 }
    }
}

fn mtime_secs(meta: &std::fs::Metadata) -> f64 {
    meta.modified().ok().and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok()).map_or(0.0, |d| d.as_secs_f64())
}

/// A file a restore can use: a SQLite backup or a zip bundle, not a snapshot still being written.
pub fn restorable(name: &str) -> bool {
    name.starts_with("omnia_") && (name.ends_with(".db") || name.ends_with(".zip")) && !name.contains("snapshot") && !name.contains("sandbox")
}

/// The newest restorable backup in `dir`.
pub fn newest_backup(dir: &Path) -> Option<BackupFile> {
    std::fs::read_dir(dir)
        .ok()?
        .filter_map(Result::ok)
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            let meta = e.metadata().ok().filter(std::fs::Metadata::is_file)?;
            restorable(&name).then(|| BackupFile { path: e.path(), name, at: mtime_secs(&meta), bytes: meta.len() })
        })
        .max_by(|a, b| a.at.total_cmp(&b.at))
}

/// The size of the database inside a zip bundle, as its directory declares it.
fn zip_db_size(archive: &Path) -> Result<u64, String> {
    let file = std::fs::File::open(archive).map_err(|e| e.to_string())?;
    let mut zip = zip::ZipArchive::new(file).map_err(|e| e.to_string())?;
    let index = (0..zip.len()).find(|&i| zip.name_for_index(i).is_some_and(|n| n.ends_with(".db"))).ok_or("Zip archive contains no .db file.")?;
    let size = zip.by_index(index).map_err(|e| e.to_string())?.size();
    Ok(size)
}

pub fn enough_space(free: u64, db_bytes: u64) -> bool {
    free >= db_bytes.saturating_mul(SPACE_FACTOR)
}

fn mb(bytes: u64) -> u64 {
    bytes.div_ceil(1024 * 1024)
}

/// Restores `backup` into `work` and checks it. `live_bytes` is the live database size and `free`
/// the free space where `work` lives (`None`: unknown, the test is refused).
pub async fn test_backup(backup: Option<&BackupFile>, work: &Path, live_bytes: u64, free: Option<u64>, cache_kib: i64) -> Outcome {
    let Some(backup) = backup else { return Outcome::new(Status::NoBackup, "no_backup", "") };
    let is_zip = backup.name.ends_with(".zip");
    let db_bytes = if is_zip {
        let path = backup.path.clone();
        match tokio::task::spawn_blocking(move || zip_db_size(&path)).await.map_err(|e| e.to_string()).and_then(|r| r) {
            Ok(size) => size,
            Err(e) => return Outcome::new(Status::Failed, "restore_failed", e),
        }
    } else {
        backup.bytes
    };
    let needed = db_bytes.max(live_bytes);
    let Some(free) = free else { return Outcome::new(Status::Refused, "disk_unknown", "") };
    if !enough_space(free, needed) {
        return Outcome::new(Status::Refused, "low_disk", format!("free {} MB, needed {} MB", mb(free), mb(needed.saturating_mul(SPACE_FACTOR))));
    }
    let _ = std::fs::remove_dir_all(work);
    if let Err(e) = std::fs::create_dir_all(work) {
        return Outcome::new(Status::Failed, "restore_failed", e.to_string());
    }
    let outcome = restore_and_check(backup, is_zip, db_bytes, &work.join(COPY_NAME), cache_kib).await;
    if let Err(e) = std::fs::remove_dir_all(work) {
        tracing::warn!("restore test: temporary copy not removed: {e}");
    }
    outcome
}

async fn restore_and_check(backup: &BackupFile, is_zip: bool, db_bytes: u64, copy: &Path, cache_kib: i64) -> Outcome {
    let (from, to) = (backup.path.clone(), copy.to_path_buf());
    let restored = tokio::task::spawn_blocking(move || {
        if is_zip {
            // never more than the bundle declares (which passed the space check)
            crate::backup_restore::extract_db_to(&from, &to, db_bytes.min(crate::backup_restore::MAX_EXTRACTED_DB_BYTES))
        } else {
            std::fs::copy(&from, &to).map(|_| ()).map_err(|e| e.to_string())
        }
    })
    .await
    .map_err(|e| e.to_string())
    .and_then(|r| r);
    if let Err(e) = restored {
        return Outcome::new(Status::Failed, "restore_failed", e);
    }
    let counted = match integrity_and_counts(copy, cache_kib).await {
        Ok(counted) => counted,
        Err(failed) => return failed,
    };
    if let Err(reason) = crate::backup_restore::check_schema(copy).await {
        return Outcome::new(Status::Failed, "not_omnia", reason);
    }
    Outcome { tables: counted.0, rows: counted.1, ..Outcome::new(Status::Ok, "ok", "") }
}

fn sqlite_text(e: sqlx::Error) -> String {
    match e {
        sqlx::Error::Database(d) => d.message().to_string(),
        other => other.to_string(),
    }
}

/// `PRAGMA integrity_check` and a `COUNT(*)` of every table (at most `MAX_TABLES`).
async fn integrity_and_counts(copy: &Path, cache_kib: i64) -> Result<(i64, i64), Outcome> {
    let unreadable = |e: sqlx::Error| Outcome::new(Status::Failed, "unreadable", sqlite_text(e));
    let mut conn = SqliteConnectOptions::new().filename(copy).connect().await.map_err(unreadable)?;
    let result = async {
        sqlx::query(&format!("PRAGMA cache_size = -{}", cache_kib.max(64))).execute(&mut conn).await.map_err(unreadable)?;
        let verdict: Vec<(String,)> = sqlx::query_as(&format!("PRAGMA integrity_check({INTEGRITY_MESSAGES})")).fetch_all(&mut conn).await.map_err(unreadable)?;
        if verdict.len() != 1 || verdict[0].0 != "ok" {
            let text = verdict.into_iter().map(|(m,)| m).collect::<Vec<_>>().join("; ");
            return Err(Outcome::new(Status::Failed, "integrity", text));
        }
        let tables: Vec<(String,)> = sqlx::query_as("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name LIMIT ?")
            .bind(super::MAX_TABLES as i64)
            .fetch_all(&mut conn)
            .await
            .map_err(unreadable)?;
        let mut rows = 0i64;
        for (table,) in &tables {
            let sql = format!("SELECT COUNT(*) FROM \"{}\"", table.replace('"', "\"\""));
            let (n,): (i64,) = sqlx::query_as(&sql)
                .fetch_one(&mut conn)
                .await
                .map_err(|e| Outcome::new(Status::Failed, "table_unreadable", format!("{table}: {}", sqlite_text(e))))?;
            rows = rows.saturating_add(n);
        }
        Ok((tables.len() as i64, rows))
    }
    .await;
    let _ = conn.close().await;
    result
}

/// The text of the alert sent when a test does not pass.
pub fn alert_details(trigger: Trigger, backup: Option<&BackupFile>, outcome: &Outcome) -> String {
    let backup = backup.map_or("none", |b| b.name.as_str());
    let mut text = format!("Backup restore test ({}) did not pass: {} ({}). Backup: {backup}.", trigger.as_str(), outcome.status.as_str(), outcome.reason);
    if !outcome.detail.is_empty() {
        text.push(' ');
        text.push_str(&outcome.detail);
    }
    text
}

fn alert(ctx: &AppContext, trigger: Trigger, backup: Option<&BackupFile>, outcome: &Outcome) {
    crate::notifier::send_threat_alert(
        ctx.pool.clone(),
        ThreatRecord {
            id: None,
            threat_type: ALERT_TYPE.into(),
            source_ip: String::new(),
            source_mac: String::new(),
            hostname: "Omnia".into(),
            vendor: String::new(),
            switch_port: None,
            severity: if outcome.status == Status::Failed { "HIGH" } else { "MEDIUM" }.into(),
            details: alert_details(trigger, backup, outcome),
            status: "active".into(),
            timestamp: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        },
    );
}

/// Runs one test on the newest backup, records it and alerts when it does not pass; returns the
/// row id. One at a time, and never while a backup is taken or restored (`BACKUP_LOCK`).
pub async fn run_and_record(ctx: &AppContext, trigger: Trigger) -> Result<i64, String> {
    let _one_at_a_time = crate::backup_routes::BACKUP_LOCK.lock().await;
    let started_at = crate::util_time::now_secs();
    let db_dir = ctx.settings.db_path.parent().map_or_else(|| PathBuf::from("."), Path::to_path_buf);
    let backup = newest_backup(&crate::system_routes::backup_dir(ctx));
    let live_bytes = std::fs::metadata(&ctx.settings.db_path).map_or(0, |m| m.len());
    let free = crate::sysmetrics::disk_usage(&db_dir.to_string_lossy()).map(|d| d.free as u64);
    let cache = if ctx.settings.lite { super::CACHE_KIB_LITE } else { super::CACHE_KIB };
    let outcome = test_backup(backup.as_ref(), &db_dir.join(WORK_DIR), live_bytes, free, cache).await;
    let row = Row {
        id: 0,
        started_at,
        finished_at: crate::util_time::now_secs(),
        run_by: trigger.as_str().into(),
        status: outcome.status.as_str().into(),
        reason: outcome.reason.into(),
        detail: outcome.detail.clone(),
        backup_name: backup.as_ref().map(|b| b.name.clone()),
        backup_at: backup.as_ref().map(|b| b.at),
        backup_bytes: backup.as_ref().map(|b| i64::try_from(b.bytes).unwrap_or(i64::MAX)),
        table_count: outcome.tables,
        row_count: outcome.rows,
    };
    tracing::info!(status = outcome.status.as_str(), reason = outcome.reason, tables = outcome.tables, "backup restore test ({})", trigger.as_str());
    if outcome.status != Status::Ok {
        alert(ctx, trigger, backup.as_ref(), &outcome);
    }
    store::insert(&ctx.pool, &row).await.map_err(|e| format!("restore test result not recorded: {e}"))
}
