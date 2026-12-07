// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Files moved away by Omnia Scan (session 19l): the register of the quarantine folder and the
//! routes that list, restore and delete its files (Admin only, `access_control`).
//! `directory_scanner_routes::quarantine_file` writes one row per file it moves. A quarantined file
//! is never opened, read or run here: restoring moves it back (only to its original path, only
//! when that path is free), deleting removes it. Both are recorded in the security audit trail.

use crate::context::AppContext;
use crate::directory_scanner_routes::{protected, quarantine_dir, resolve};
use crate::util_parse::int_path;
use axum::extract::{Path as UrlPath, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use sqlx::SqlitePool;
use std::path::{Path, PathBuf};

/// Newest rows listed at most (the folder only grows by hand, one file per click).
const LIST_LIMIT: i64 = 500;
/// Permissions a restored file gets back at most (no set-user-id, set-group-id or sticky bit).
#[cfg(unix)]
const RESTORED_MODE_MASK: u32 = 0o777;

pub async fn ensure_schema(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS quarantined_files (id INTEGER PRIMARY KEY AUTOINCREMENT, original_path TEXT NOT NULL, \
         stored_path TEXT NOT NULL, size INTEGER, sha256 TEXT, detection TEXT, mode INTEGER, quarantined_at TEXT NOT NULL, \
         quarantined_by TEXT)",
    )
    .execute(pool)
    .await
    .map(|_| ())
}

/// What `quarantine_file` knows about a file it moved.
pub struct Moved<'a> {
    pub original: &'a Path,
    pub stored: &'a Path,
    pub size: u64,
    pub sha256: &'a str,
    pub detection: &'a str,
    pub mode: Option<u32>,
}

/// One row for a file just moved (logged, never fails the move that already happened).
pub async fn record(ctx: &AppContext, moved: Moved<'_>) {
    let result = async {
        ensure_schema(&ctx.pool).await?;
        sqlx::query(
            "INSERT INTO quarantined_files (original_path, stored_path, size, sha256, detection, mode, quarantined_at, quarantined_by) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(moved.original.to_string_lossy())
        .bind(moved.stored.to_string_lossy())
        .bind(i64::try_from(moved.size).unwrap_or(i64::MAX))
        .bind(moved.sha256)
        .bind(moved.detection)
        .bind(moved.mode.map(i64::from))
        .bind(chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
        .bind(crate::audit_chain::current_actor())
        .execute(&ctx.pool)
        .await
    }
    .await;
    if let Err(e) = result {
        tracing::error!("quarantined file {} not registered: {e}", moved.stored.display());
    }
    crate::audit_chain::record_here(
        &ctx.pool,
        "file_quarantined",
        &format!("{} moved to quarantine (SHA-256 {}, {})", moved.original.display(), moved.sha256, moved.detection),
    )
    .await;
}

fn refusal(status: StatusCode, code: &str) -> Response {
    (status, Json(json!({ "detail": code, "code": code }))).into_response()
}

#[derive(sqlx::FromRow)]
struct Row {
    id: i64,
    original_path: String,
    stored_path: String,
    size: Option<i64>,
    sha256: Option<String>,
    detection: Option<String>,
    mode: Option<i64>,
    quarantined_at: String,
    quarantined_by: Option<String>,
}

/// The stored file, only when it really is inside the quarantine folder (a row cannot point
/// Omnia at another file).
fn stored_inside(ctx: &AppContext, row: &Row) -> Option<PathBuf> {
    let dir = resolve(&quarantine_dir(ctx).to_string_lossy());
    let stored = resolve(&row.stored_path);
    (stored.starts_with(&dir) && stored != dir).then_some(stored)
}

/// `GET /api/security/quarantined-files`
pub async fn list(State(ctx): State<AppContext>) -> Response {
    let rows = async {
        ensure_schema(&ctx.pool).await?;
        let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM quarantined_files").fetch_one(&ctx.pool).await?;
        let rows: Vec<Row> = sqlx::query_as("SELECT * FROM quarantined_files ORDER BY id DESC LIMIT ?").bind(LIST_LIMIT).fetch_all(&ctx.pool).await?;
        Ok::<_, sqlx::Error>((total, rows))
    }
    .await;
    let Ok((total, rows)) = rows else {
        return crate::py_compat::internal_server_error();
    };
    let items: Vec<Value> = rows
        .iter()
        .map(|r| {
            json!({
                "id": r.id, "original_path": r.original_path, "size": r.size, "sha256": r.sha256, "detection": r.detection,
                "quarantined_at": r.quarantined_at, "quarantined_by": r.quarantined_by,
                // false: the file is gone from the folder (removed by hand); only deleting the row is left
                "present": stored_inside(&ctx, r).is_some_and(|p| p.is_file()),
            })
        })
        .collect();
    Json(json!({ "items": items, "total": total })).into_response()
}

async fn row_of(ctx: &AppContext, raw_id: String) -> Result<Row, Response> {
    let id = int_path("file_id", raw_id)?;
    ensure_schema(&ctx.pool).await.map_err(|_| crate::py_compat::internal_server_error())?;
    sqlx::query_as("SELECT * FROM quarantined_files WHERE id = ?")
        .bind(id)
        .fetch_optional(&ctx.pool)
        .await
        .map_err(|_| crate::py_compat::internal_server_error())?
        .ok_or_else(|| refusal(StatusCode::NOT_FOUND, "quarantined_file_not_found"))
}

async fn forget(ctx: &AppContext, id: i64) -> Result<(), Response> {
    sqlx::query("DELETE FROM quarantined_files WHERE id = ?").bind(id).execute(&ctx.pool).await.map(|_| ()).map_err(|e| {
        tracing::error!("quarantined file row {id} not removed: {e}");
        crate::py_compat::internal_server_error()
    })
}

/// Lets the service account move or remove the file again (it was locked by `lock_quarantined`).
fn unlock(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        if let Ok(meta) = std::fs::metadata(path) {
            let mut permissions = meta.permissions();
            permissions.set_readonly(false);
            let _ = std::fs::set_permissions(path, permissions);
        }
    }
}

/// Puts `from` at `to` without ever replacing a file at `to`: a hard link fails when `to` exists
/// (no window between the check and the move); across file systems a copy opened `create_new`.
fn move_back(from: &Path, to: &Path) -> std::io::Result<()> {
    match std::fs::hard_link(from, to) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Err(e),
        Err(_) => {
            let mut source = std::fs::File::open(from)?;
            let mut target = std::fs::OpenOptions::new().write(true).create_new(true).open(to)?;
            if let Err(e) = std::io::copy(&mut source, &mut target) {
                drop(target);
                let _ = std::fs::remove_file(to);
                return Err(e);
            }
        }
    }
    std::fs::remove_file(from)
}

fn restore_on_disk(stored: &Path, original: &Path, mode: Option<i64>) -> Result<(), &'static str> {
    if original.symlink_metadata().is_ok() {
        return Err("restore_target_exists");
    }
    if !original.parent().is_some_and(Path::is_dir) {
        return Err("restore_folder_missing");
    }
    unlock(stored);
    if let Err(e) = move_back(stored, original) {
        crate::directory_scanner_routes::lock_quarantined(stored);
        tracing::warn!("quarantined file not restored to {}: {e}", original.display());
        return Err(if e.kind() == std::io::ErrorKind::AlreadyExists { "restore_target_exists" } else { "restore_failed" });
    }
    #[cfg(unix)]
    if let Some(mode) = mode.and_then(|m| u32::try_from(m).ok()) {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(original, std::fs::Permissions::from_mode(mode & RESTORED_MODE_MASK));
    }
    #[cfg(not(unix))]
    let _ = mode;
    Ok(())
}

/// `POST /api/security/quarantined-files/:file_id/restore`: back to the original path only.
pub async fn restore(State(ctx): State<AppContext>, UrlPath(raw_id): UrlPath<String>) -> Response {
    let row = match row_of(&ctx, raw_id).await {
        Ok(row) => row,
        Err(response) => return response,
    };
    let Some(stored) = stored_inside(&ctx, &row).filter(|p| p.is_file()) else {
        return refusal(StatusCode::NOT_FOUND, "quarantined_file_missing");
    };
    let original = std::path::absolute(Path::new(&row.original_path)).unwrap_or_else(|_| PathBuf::from(&row.original_path));
    // a quarantine never takes protected files, so a row that names one was not written by Omnia
    if protected(&ctx, &resolve(&row.original_path)) {
        return refusal(StatusCode::FORBIDDEN, "restore_protected_path");
    }
    let (from, to, mode) = (stored.clone(), original.clone(), row.mode);
    let moved = tokio::task::spawn_blocking(move || restore_on_disk(&from, &to, mode)).await.unwrap_or(Err("restore_failed"));
    if let Err(code) = moved {
        let status = if code == "restore_failed" { StatusCode::INTERNAL_SERVER_ERROR } else { StatusCode::CONFLICT };
        return refusal(status, code);
    }
    if let Err(response) = forget(&ctx, row.id).await {
        return response;
    }
    let sha = row.sha256.as_deref().unwrap_or("-");
    crate::audit_chain::record_here(&ctx.pool, "file_restored", &format!("Quarantined file restored to {} (SHA-256 {sha})", original.display())).await;
    Json(json!({ "success": true, "original_path": original.to_string_lossy() })).into_response()
}

/// `DELETE /api/security/quarantined-files/:file_id`: the file is removed for good.
pub async fn delete(State(ctx): State<AppContext>, UrlPath(raw_id): UrlPath<String>) -> Response {
    let row = match row_of(&ctx, raw_id).await {
        Ok(row) => row,
        Err(response) => return response,
    };
    if let Some(stored) = stored_inside(&ctx, &row).filter(|p| p.exists()) {
        let path = stored.clone();
        let removed = tokio::task::spawn_blocking(move || {
            unlock(&path);
            std::fs::remove_file(&path)
        })
        .await;
        if !matches!(removed, Ok(Ok(()))) {
            crate::directory_scanner_routes::lock_quarantined(&stored);
            return refusal(StatusCode::INTERNAL_SERVER_ERROR, "delete_failed");
        }
    }
    if let Err(response) = forget(&ctx, row.id).await {
        return response;
    }
    let sha = row.sha256.as_deref().unwrap_or("-");
    crate::audit_chain::record_here(&ctx.pool, "file_deleted", &format!("Quarantined file of {} deleted for good (SHA-256 {sha})", row.original_path)).await;
    Json(json!({ "success": true })).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn moving_back_never_replaces_a_file() {
        let dir = std::env::temp_dir().join(format!("omnia_move_back_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (from, to) = (dir.join("a.quarantined"), dir.join("a.txt"));
        std::fs::write(&from, "quarantined").unwrap();
        std::fs::write(&to, "someone else's").unwrap();
        assert_eq!(move_back(&from, &to).unwrap_err().kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read_to_string(&to).unwrap(), "someone else's");
        std::fs::remove_file(&to).unwrap();
        move_back(&from, &to).unwrap();
        assert!(!from.exists() && std::fs::read_to_string(&to).unwrap() == "quarantined");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
