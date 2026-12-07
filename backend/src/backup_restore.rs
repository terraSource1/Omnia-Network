// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Guarded restore of a backup into the live database (`POST /api/system/backup/restore`),
//! ported from src/routers/system.py: integrity check of the candidate, a safety snapshot
//! of the live database, then SQLite's online-backup API copies the candidate over it.
//! Unlike Python, the candidate must also look like an Omnia database (`check_schema`), and
//! the schema is completed after the copy, as at startup. Every session and pending 2FA login
//! ends with a restore: the backup must not bring back sessions closed after it was taken
//! (security test 2026-11-17, B21); open WebSockets close at their next session check.

use crate::auth_routes::detail;
use crate::backup_routes::BACKUP_LOCK;
use crate::context::AppContext;
use crate::sqlite_backup::copy_database;
use crate::system_routes::{backup_dir, existing_file, verify_sqlite};
use crate::validation::{parse_body, required};
use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;
use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};

/// Largest database a zip archive may expand to, whatever the live database (hard cap). Python
/// reads the whole entry into memory, so a small archive that inflates to gigabytes (a zip bomb)
/// exhausts RAM; here the entry is streamed to disk and refused past the limit.
pub const MAX_EXTRACTED_DB_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// The restore limit follows the live database: this many times its size...
const RESTORE_GROWTH: u64 = 4;
/// ...but never below this, so a young installation still restores a normal backup.
const MIN_RESTORE_BYTES: u64 = 256 * 1024 * 1024;
/// Free disk space an extraction must leave (the live database and the logs keep growing).
const DISK_RESERVE_BYTES: u64 = 256 * 1024 * 1024;
const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";

/// How large the database in a restored archive may be, from the size of the live database
/// (security test 2026-11-17, B22: before, any archive could write 2 GB to disk).
pub(crate) fn restore_limit(live_bytes: u64) -> u64 {
    live_bytes.saturating_mul(RESTORE_GROWTH).clamp(MIN_RESTORE_BYTES, MAX_EXTRACTED_DB_BYTES)
}

enum RestoreError {
    BadRequest(String),
    Failed(String),
}

fn failed(e: impl std::fmt::Display) -> RestoreError {
    RestoreError::Failed(e.to_string())
}

/// Copies the first `.db` entry of the archive to `target`, at most `limit` bytes and never more
/// than the disk can take beyond [`DISK_RESERVE_BYTES`]. Nothing is written unless the entry
/// starts with the SQLite header; a partial file is deleted.
fn extract_db(archive: &Path, target: &Path, limit: u64) -> Result<(), RestoreError> {
    let free = target.parent().and_then(crate::upload_stream::free_space);
    extract_db_with_room(archive, target, limit, free)
}

fn extract_db_with_room(archive: &Path, target: &Path, limit: u64, free: Option<u64>) -> Result<(), RestoreError> {
    use std::io::Write;
    let file = std::fs::File::open(archive).map_err(failed)?;
    let mut zip = zip::ZipArchive::new(file).map_err(failed)?;
    let index = (0..zip.len())
        .find(|&i| zip.name_for_index(i).is_some_and(|name| name.ends_with(".db")))
        .ok_or_else(|| RestoreError::BadRequest("Zip archive contains no .db file.".into()))?;
    let room = free.map_or(u64::MAX, |f| f.saturating_sub(DISK_RESERVE_BYTES));
    let cap = limit.min(room);
    let too_large = || {
        if cap < limit {
            RestoreError::BadRequest("Not enough free disk space to extract the database of the zip archive.".into())
        } else {
            RestoreError::BadRequest(format!("Database in the zip archive is larger than the {} MB restore limit.", limit / (1024 * 1024)))
        }
    };
    let mut entry = zip.by_index(index).map_err(failed)?;
    if entry.size() > cap {
        return Err(too_large());
    }
    let mut head = [0u8; 16];
    if entry.read_exact(&mut head).is_err() || &head != SQLITE_MAGIC {
        return Err(RestoreError::BadRequest("The .db file in the zip archive is not a SQLite database.".into()));
    }
    let mut out = std::fs::File::create(target).map_err(failed)?;
    let written = (|| {
        out.write_all(&head).map_err(failed)?;
        // the declared size can lie: count what actually inflates
        let copied = head.len() as u64 + std::io::copy(&mut (&mut entry).take((cap + 1).saturating_sub(head.len() as u64)), &mut out).map_err(failed)?;
        if copied > cap {
            return Err(too_large());
        }
        out.sync_all().map_err(failed)
    })();
    if written.is_err() {
        drop(out);
        let _ = std::fs::remove_file(target);
    }
    written
}

/// `extract_db` for the scheduled restore test (`restore_test`), with the error as text.
pub(crate) fn extract_db_to(archive: &Path, target: &Path, limit: u64) -> Result<(), String> {
    extract_db(archive, target, limit).map_err(|e| match e {
        RestoreError::BadRequest(m) | RestoreError::Failed(m) => m,
    })
}

async fn extract_db_blocking(archive: PathBuf, target: PathBuf, limit: u64) -> Result<(), RestoreError> {
    tokio::task::spawn_blocking(move || extract_db(&archive, &target, limit)).await.map_err(failed)?
}

/// Ends every session and pending 2FA login: they belong to the database before the restore.
async fn end_sessions(pool: &sqlx::SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM user_sessions").execute(pool).await?;
    crate::two_factor::clear_challenges();
    Ok(())
}

/// Refuses a candidate that is not an Omnia database, would lock everyone out, or carries
/// triggers (Omnia's schema has none; a trigger would run on the app's own writes).
pub(crate) async fn check_schema(candidate: &Path) -> Result<(), String> {
    let options = sqlx::sqlite::SqliteConnectOptions::new().filename(candidate);
    let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect_with(options).await.map_err(|e| e.to_string())?;
    let result = schema_problem(&pool).await;
    pool.close().await;
    result.map_or(Ok(()), Err)
}

async fn schema_problem(pool: &sqlx::SqlitePool) -> Option<String> {
    let tables: i64 = sqlx::query_scalar("SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name IN ('users', 'system_settings')")
        .fetch_one(pool)
        .await
        .unwrap_or(0);
    if tables < 2 {
        return Some("it lacks the users or system_settings table".into());
    }
    let triggers: i64 = sqlx::query_scalar("SELECT count(*) FROM sqlite_master WHERE type = 'trigger'").fetch_one(pool).await.unwrap_or(1);
    if triggers > 0 {
        return Some("it contains triggers".into());
    }
    match sqlx::query_scalar::<_, i64>("SELECT count(*) FROM users WHERE role = 'Administrator' AND length(password) > 0")
        .fetch_one(pool)
        .await
    {
        Ok(n) if n > 0 => None,
        Ok(_) => Some("it has no Administrator account, so nobody could log in".into()),
        Err(_) => Some("its users table lacks the role or password column".into()),
    }
}

struct Restored {
    safety: String,
    tables: i64,
    timestamp: String,
}

async fn restore(ctx: &AppContext, dir: &Path, safe: &str, candidate: &Path) -> Result<Restored, RestoreError> {
    let (ok, message) = verify_sqlite(candidate).await;
    if !ok {
        return Err(RestoreError::BadRequest(format!("Candidate backup failed SQLite integrity check: {message}")));
    }
    if let Err(reason) = check_schema(candidate).await {
        return Err(RestoreError::BadRequest(format!("Candidate backup is not a usable Omnia database: {reason}.")));
    }
    let timestamp = chrono::Local::now().format("%Y%m%d_%H%M%S").to_string();
    let safety = format!("omnia_safety_prerollback_{timestamp}.db");
    let live = &ctx.settings.db_path;
    copy_database(live, &dir.join(&safety)).await.map_err(failed)?;
    copy_database(candidate, live).await.map_err(failed)?;
    // an older backup gets the tables and columns this version expects
    // on a blocking thread: init_db's future is not Send for every lifetime, as a handler needs
    let (pool, runtime) = (ctx.pool.clone(), tokio::runtime::Handle::current());
    tokio::task::spawn_blocking(move || runtime.block_on(crate::schema::init_db(&pool))).await.map_err(failed)?.map_err(failed)?;
    end_sessions(&ctx.pool).await.map_err(failed)?;
    let (tables,): (i64,) = sqlx::query_as("SELECT count(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")
        .fetch_one(&ctx.pool)
        .await
        .map_err(failed)?;
    tracing::info!(restored_from = safe, safety_rollback = %safety, "database restored from backup");
    Ok(Restored { safety, tables, timestamp })
}

pub async fn restore_backup(State(ctx): State<AppContext>, Query(params): Query<HashMap<String, String>>, body: Bytes) -> Response {
    let trimmed = body.trim_ascii();
    let payload = if trimmed.is_empty() || trimmed == b"null" {
        None
    } else {
        match parse_body(&body, &[required("filename")]) {
            Ok(p) => Some(p),
            Err(response) => return response,
        }
    };
    let requested = params
        .get("filename")
        .filter(|f| !f.is_empty())
        .cloned()
        .or_else(|| payload.as_ref().and_then(|p| p["filename"].as_str().map(str::to_string)))
        .unwrap_or_default();
    if requested.is_empty() {
        return detail(StatusCode::BAD_REQUEST, "Missing required 'filename' parameter.");
    }
    let dir = backup_dir(&ctx);
    let Some(source) = existing_file(&dir, &requested) else {
        return detail(StatusCode::NOT_FOUND, format!("Backup file '{requested}' not found."));
    };
    let safe = requested;
    let is_zip = safe.ends_with(".zip");
    if !is_zip && !safe.ends_with(".db") {
        return detail(
            StatusCode::BAD_REQUEST,
            format!("Direct database restore is supported from .db or .zip files (received: {safe})."),
        );
    }

    // never while a backup is being taken, nor two restores at once
    let _one_at_a_time = BACKUP_LOCK.lock().await;
    let extracted = is_zip.then(|| dir.join(format!("temp_restore_{}.db", chrono::Local::now().timestamp())));
    let result = async {
        let candidate = match &extracted {
            Some(target) => {
                let live = std::fs::metadata(&ctx.settings.db_path).map(|m| m.len()).unwrap_or(0);
                extract_db_blocking(source.clone(), target.clone(), restore_limit(live)).await?;
                target.clone()
            }
            None => source.clone(),
        };
        restore(&ctx, &dir, &safe, &candidate).await
    }
    .await;
    if let Some(temp) = &extracted {
        let _ = std::fs::remove_file(temp);
    }
    if result.is_ok() { crate::audit_chain::record_here(&ctx.pool, "backup_restored", &format!("Database restored from '{safe}'")).await; }
    match result {
        Ok(done) => Json(json!({
            "status": "success",
            "message": "Database restored successfully.",
            "restored_from": safe,
            "safety_rollback": done.safety,
            "tables_count": done.tables,
            "timestamp": done.timestamp,
        }))
        .into_response(),
        Err(RestoreError::BadRequest(m)) => detail(StatusCode::BAD_REQUEST, m),
        Err(RestoreError::Failed(m)) => detail(StatusCode::INTERNAL_SERVER_ERROR, format!("Restore operation failed: {m}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn archive(dir: &Path, name: &str, entries: &[(&str, &[u8])]) -> PathBuf {
        let path = dir.join(name);
        let mut zip = zip::ZipWriter::new(std::fs::File::create(&path).unwrap());
        let options = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
        for (entry, data) in entries {
            zip.start_file(*entry, options).unwrap();
            zip.write_all(data).unwrap();
        }
        zip.finish().unwrap();
        path
    }

    fn sqlite_bytes(rest: &[u8]) -> Vec<u8> {
        [SQLITE_MAGIC.as_slice(), rest].concat()
    }

    #[test]
    fn extracts_the_first_db_entry_within_the_limit() {
        let dir = std::env::temp_dir().join(format!("omnia_restore_test_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("out.db");

        let ok = archive(&dir, "ok.zip", &[("MANIFEST.txt", b"m"), ("omnia_database.db", &sqlite_bytes(b"first")), ("other.db", &sqlite_bytes(b"second"))]);
        assert!(extract_db(&ok, &target, 1024).is_ok());
        assert_eq!(std::fs::read(&target).unwrap(), sqlite_bytes(b"first"));
        std::fs::remove_file(&target).unwrap();

        // 10 MB of zeros deflate to a few KB: refused at a 1 MB limit without inflating it all,
        // and the partial file is gone
        let bomb = archive(&dir, "bomb.zip", &[("omnia_database.db", &sqlite_bytes(&vec![0u8; 10 * 1024 * 1024]))]);
        assert!(std::fs::metadata(&bomb).unwrap().len() < 64 * 1024);
        assert!(matches!(extract_db(&bomb, &target, 1024 * 1024), Err(RestoreError::BadRequest(m)) if m.contains("1 MB")));
        assert!(!target.exists(), "partial extraction left on disk");

        let none = archive(&dir, "none.zip", &[("notes.txt", b"x")]);
        assert!(matches!(extract_db(&none, &target, 1024), Err(RestoreError::BadRequest(m)) if m == "Zip archive contains no .db file."));
        std::fs::write(dir.join("broken.zip"), b"not a zip").unwrap();
        assert!(matches!(extract_db(&dir.join("broken.zip"), &target, 1024), Err(RestoreError::Failed(_))));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn nothing_is_written_without_the_sqlite_header_or_the_disk_space() {
        let dir = std::env::temp_dir().join(format!("omnia_restore_room_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("out.db");
        let fake = archive(&dir, "fake.zip", &[("omnia_database.db", &vec![0u8; 4096])]);
        assert!(matches!(extract_db(&fake, &target, 1024 * 1024), Err(RestoreError::BadRequest(m)) if m.contains("not a SQLite database")));
        assert!(!target.exists());

        let real = archive(&dir, "real.zip", &[("omnia_database.db", &sqlite_bytes(&vec![1u8; 64 * 1024]))]);
        let tight = Some(DISK_RESERVE_BYTES + 1024);
        assert!(matches!(extract_db_with_room(&real, &target, 1024 * 1024, tight), Err(RestoreError::BadRequest(m)) if m.contains("free disk space")));
        assert!(!target.exists());
        assert!(extract_db_with_room(&real, &target, 1024 * 1024, Some(DISK_RESERVE_BYTES + 1024 * 1024)).is_ok());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_restore_limit_follows_the_live_database() {
        const MB: u64 = 1024 * 1024;
        assert_eq!(restore_limit(0), MIN_RESTORE_BYTES);
        assert_eq!(restore_limit(100 * MB), 400 * MB);
        assert_eq!(restore_limit(5 * 1024 * MB), MAX_EXTRACTED_DB_BYTES);
    }

    /// A SQLite file at `path` built from `statements`.
    async fn sqlite_file(path: &Path, statements: &[&str]) -> PathBuf {
        use sqlx::{ConnectOptions, Connection};
        let mut conn = sqlx::sqlite::SqliteConnectOptions::new().filename(path).create_if_missing(true).connect().await.unwrap();
        for statement in statements {
            sqlx::query(statement).execute(&mut conn).await.unwrap();
        }
        conn.close().await.unwrap();
        path.to_path_buf()
    }

    #[tokio::test]
    async fn only_an_omnia_database_with_an_administrator_is_restored() {
        let dir = std::env::temp_dir().join(format!("omnia_restore_schema_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let settings = "CREATE TABLE system_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)";
        let users = "CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT)";
        let admin = "INSERT INTO users (username, password, role) VALUES ('admin', 'hash', 'Administrator')";
        let worker = "INSERT INTO users (username, password, role) VALUES ('w', 'hash', 'Worker')";
        let trigger = "CREATE TRIGGER t AFTER INSERT ON system_settings BEGIN UPDATE users SET role = 'Administrator'; END";

        assert_eq!(check_schema(&sqlite_file(&dir.join("ok.db"), &[settings, users, admin]).await).await, Ok(()));
        let no_admin = sqlite_file(&dir.join("no_admin.db"), &[settings, users, worker]).await;
        assert!(check_schema(&no_admin).await.unwrap_err().contains("no Administrator"));
        let no_settings = sqlite_file(&dir.join("no_settings.db"), &[users, admin]).await;
        assert!(check_schema(&no_settings).await.unwrap_err().contains("lacks"));
        let triggered = sqlite_file(&dir.join("trigger.db"), &[settings, users, admin, trigger]).await;
        assert!(check_schema(&triggered).await.unwrap_err().contains("triggers"));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
