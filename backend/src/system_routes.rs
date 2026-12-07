// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Status and backup bookkeeping (`/api/status`, `/api/system/backup/*`), ported from
//! src/routers/system.py. Creating and downloading snapshots live in backup_routes.rs,
//! restoring one in backup_restore.rs.

use crate::auth_routes::detail;
use crate::context::AppContext;
use crate::py_compat::{self, internal_server_error};
use crate::py_json;
use crate::validation::{parse_body, parse_params, Field};
use axum::body::Bytes;
use axum::extract::{Multipart, Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use sqlx::sqlite::SqliteConnectOptions;
use sqlx::{ConnectOptions, Connection};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::{Path as FsPath, PathBuf};
use std::time::SystemTime;

const UPLOAD_EXTENSIONS: [&str; 3] = [".db", ".zip", ".sql"];
const DEFAULT_KEEP: i64 = 10;
const MIN_KEEP_FALLBACK: i64 = 5;

pub(crate) fn backup_dir(ctx: &AppContext) -> PathBuf {
    ctx.settings.db_path.parent().unwrap_or(FsPath::new(".")).join("backups")
}

fn mtime(path: &FsPath) -> SystemTime {
    std::fs::metadata(path).and_then(|m| m.modified()).unwrap_or(SystemTime::UNIX_EPOCH)
}

fn local_time(t: SystemTime, format: &str) -> String {
    chrono::DateTime::<chrono::Local>::from(t).format(format).to_string()
}

fn kb(bytes: u64) -> f64 {
    py_compat::round(bytes as f64 / 1024.0, 2)
}

/// `Path.stem`: the name without its last suffix.
pub(crate) fn stem(name: &str) -> &str {
    match name.rfind('.') {
        Some(i) if i > 0 => &name[..i],
        _ => name,
    }
}

/// `backup_dir.glob("omnia_*")` without the metadata files, newest first.
fn backup_files(dir: &FsPath) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| {
                    let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
                    name.starts_with("omnia_") && !name.ends_with(".meta.json")
                })
                .collect()
        })
        .unwrap_or_default();
    files.sort_by_key(|p| std::cmp::Reverse(mtime(p)));
    files
}

pub(crate) fn sha256_file(path: &FsPath) -> std::io::Result<String> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 65536];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// `_verify_sqlite_db`: (ok, message) from PRAGMA integrity_check.
pub(crate) async fn verify_sqlite(path: &FsPath) -> (bool, String) {
    // read-write like Python: a read-only connection would leave a WAL file's -wal/-shm behind
    let options = SqliteConnectOptions::new().filename(path);
    let result = async {
        let mut conn = options.connect().await?;
        let row: Option<(String,)> = sqlx::query_as("PRAGMA integrity_check").fetch_optional(&mut conn).await?;
        conn.close().await?;
        Ok::<_, sqlx::Error>(row)
    }
    .await;
    match result {
        Ok(Some((verdict,))) if verdict == "ok" => (true, "ok".into()),
        Ok(Some((verdict,))) => (false, verdict),
        Ok(None) => (false, "Unknown check failure".into()),
        Err(sqlx::Error::Database(e)) => (false, e.message().to_string()),
        Err(e) => (false, e.to_string()),
    }
}

pub async fn status(State(ctx): State<AppContext>) -> Response {
    let connected = ctx.settings.db_path.exists() && sqlx::query("SELECT 1").execute(&ctx.pool).await.is_ok();
    Json(json!({ "status": "online", "message": "API is running", "database_connected": connected })).into_response()
}

/// `GET /api/system/version`: `{version, build}`, the version of this binary (`Cargo.toml`) and
/// the build id computed at start (`build_id.rs`): an open page reloads when `build` changes.
pub async fn version(State(ctx): State<AppContext>) -> Response {
    Json(json!({ "version": env!("CARGO_PKG_VERSION"), "build": &*ctx.build_id })).into_response()
}

pub async fn backup_info(State(ctx): State<AppContext>) -> Response {
    let db = &ctx.settings.db_path;
    let Ok(db_meta) = std::fs::metadata(db) else {
        return detail(StatusCode::NOT_FOUND, "SQLite database not found.");
    };
    let dir = backup_dir(&ctx);
    if std::fs::create_dir_all(&dir).is_err() {
        return internal_server_error();
    }
    let wal = db.with_file_name(format!("{}-wal", db.file_name().and_then(|n| n.to_str()).unwrap_or("")));
    let wal_kb = std::fs::metadata(&wal).map(|m| kb(m.len())).unwrap_or(0.0);
    let result = async {
        let mode: String = sqlx::query_scalar("PRAGMA journal_mode").fetch_one(&ctx.pool).await?;
        let mut tables: Vec<String> =
            sqlx::query_scalar("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").fetch_all(&ctx.pool).await?;
        tables.sort();
        Ok::<_, sqlx::Error>((mode, tables))
    }
    .await;
    let Ok((journal_mode, tables)) = result else {
        return internal_server_error();
    };
    let (_, integrity) = verify_sqlite(db).await;
    let files = backup_files(&dir);
    let total: u64 = files.iter().filter_map(|f| std::fs::metadata(f).ok()).map(|m| m.len()).sum();
    let last = files.first().map(|f| {
        json!({
            "filename": f.file_name().and_then(|n| n.to_str()),
            "created_at": local_time(mtime(f), "%d/%m/%Y %H:%M:%S"),
            "size_kb": kb(std::fs::metadata(f).map(|m| m.len()).unwrap_or(0)),
        })
    });
    Json(json!({
        "status": "success",
        "database": {
            "path": db.to_string_lossy(),
            "size_kb": kb(db_meta.len()),
            "wal_size_kb": wal_kb,
            "journal_mode": journal_mode,
            "tables_count": tables.len(),
            "tables": tables,
            "integrity": integrity,
        },
        "storage": { "backups_count": files.len(), "total_size_kb": kb(total), "last_backup": last },
    }))
    .into_response()
}

fn read_meta(dir: &FsPath, file: &FsPath) -> Map<String, Value> {
    let name = file.file_name().and_then(|n| n.to_str()).unwrap_or("");
    std::fs::read_to_string(dir.join(format!("{}.meta.json", stem(name))))
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default()
}

pub async fn list_backups(State(ctx): State<AppContext>) -> Response {
    let dir = backup_dir(&ctx);
    if !dir.exists() {
        return Json(json!({ "backups": [] })).into_response();
    }
    let backups: Vec<Value> = backup_files(&dir)
        .iter()
        .map(|f| {
            let name = f.file_name().and_then(|n| n.to_str()).unwrap_or("").to_string();
            let suffix = f.extension().and_then(|e| e.to_str()).unwrap_or("");
            let format = match suffix {
                "zip" => "zip",
                "sql" => "sql",
                "json" => "json",
                "csv" => "csv",
                _ => "sqlite",
            };
            let meta = read_meta(&dir, f);
            let get = |k: &str, default: Value| meta.get(k).cloned().unwrap_or(default);
            json!({
                "filename": name,
                "format": get("format", json!(format)),
                "scope": get("scope", json!("full")),
                "size_kb": kb(std::fs::metadata(f).map(|m| m.len()).unwrap_or(0)),
                "sha256": get("sha256", json!("")),
                "tables_count": get("tables_count", Value::Null),
                "note": get("note", json!("")),
                "created_at": local_time(mtime(f), "%d/%m/%Y %H:%M:%S"),
                "is_safety_rollback": name.contains("safety_prerollback"),
            })
        })
        .collect();
    Json(json!({ "backups": backups })).into_response()
}

/// Longest file name kept in the backup folder or asked for by a request.
pub(crate) const MAX_FILE_NAME: usize = 160;
/// Longest part of an uploaded name kept in the stored name (`omnia_uploaded_<time>_` comes first).
const MAX_UPLOAD_NAME: usize = 120;

fn file_name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')
}

/// A file name a request may use: ASCII letters, digits, `.`, `_` and `-` only, no leading dot,
/// at most [`MAX_FILE_NAME`] characters. Separators of every platform (`/`, `\`, `C:`) are
/// refused, so the name never leaves its folder, on a Windows server too (security test
/// 2026-11-17, M8; Python's `basename` cut only at `/`).
pub(crate) fn is_safe_file_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= MAX_FILE_NAME && !name.starts_with('.') && name.chars().all(file_name_char)
}

/// The regular file called `requested` in `dir`, picked from the folder listing (the path is
/// never built from the request); symlinks and folders do not count.
pub(crate) fn existing_file(dir: &FsPath, requested: &str) -> Option<PathBuf> {
    if !is_safe_file_name(requested) {
        return None;
    }
    std::fs::read_dir(dir)
        .ok()?
        .filter_map(Result::ok)
        .find(|e| e.file_name().to_str() == Some(requested) && e.file_type().is_ok_and(|t| t.is_file()))
        .map(|e| e.path())
}

/// The name an upload is stored under, from the client's name: the part after the last `/` or
/// `\`, other characters replaced by `_`, leading dots dropped, shortened keeping the
/// extension. `None` when nothing usable is left.
pub(crate) fn upload_file_name(given: &str) -> Option<String> {
    let last = given.rsplit(['/', '\\']).next().unwrap_or(given);
    let replaced: String = last.chars().map(|c| if file_name_char(c) { c } else { '_' }).collect();
    let mut clean = replaced.trim_start_matches('.').to_string();
    if clean.len() > MAX_UPLOAD_NAME {
        let extension = clean.rfind('.').map(|i| clean[i..].to_string()).filter(|e| e.len() <= 16).unwrap_or_default();
        clean = format!("{}{extension}", &clean[..MAX_UPLOAD_NAME - extension.len()]);
    }
    is_safe_file_name(&clean).then_some(clean)
}

pub async fn delete_backup(State(ctx): State<AppContext>, Path(filename): Path<String>) -> Response {
    let dir = backup_dir(&ctx);
    let Some(target) = existing_file(&dir, &filename) else {
        return detail(StatusCode::NOT_FOUND, "Backup file not found.");
    };
    let safe = filename;
    let _ = std::fs::remove_file(&target);
    let _ = std::fs::remove_file(dir.join(format!("{}.meta.json", stem(&safe))));
    Json(json!({ "status": "success", "message": format!("Backup '{safe}' deleted successfully.") })).into_response()
}

/// `POST /api/system/backup/cleanup`: keeps the newest `keep_count` automatic copies and deletes
/// the older ones (`auto_backup::apply_retention`). Manual backups, uploads and the safety copies
/// taken before a restore are never deleted (V2-1, session 4h: it used to delete every `omnia_*`
/// file beyond the newest N, whatever made it).
pub async fn cleanup_backups(State(ctx): State<AppContext>, Query(params): Query<HashMap<String, String>>, body: Bytes) -> Response {
    let query = match parse_params(&params, &[Field::int("keep_count").or("10")], "query") {
        Ok(q) => q,
        Err(response) => return response,
    };
    let mut keep = query["keep_count"].as_i64().unwrap_or(DEFAULT_KEEP);
    if !body.iter().all(u8::is_ascii_whitespace) {
        match parse_body(&body, &[Field::int("keep_count").or("10")]) {
            Ok(p) => keep = p["keep_count"].as_i64().unwrap_or(DEFAULT_KEEP),
            Err(response) => return response,
        }
    }
    if keep < 1 {
        keep = MIN_KEEP_FALLBACK;
    }
    let dir = backup_dir(&ctx);
    if !dir.exists() {
        return Json(json!({ "status": "success", "deleted_count": 0, "remaining_count": 0 })).into_response();
    }
    let keep = u32::try_from(keep).unwrap_or(u32::MAX);
    let dir_for_cleanup = dir.clone();
    let deleted = tokio::task::spawn_blocking(move || crate::auto_backup::apply_retention(&dir_for_cleanup, keep)).await.unwrap_or(0);
    Json(json!({
        "status": "success",
        "message": format!("Retention policy applied. Removed {deleted} older automatic backups."),
        "deleted_count": deleted,
        "remaining_count": backup_files(&dir).len(),
        "kept_limit": keep,
    }))
    .into_response()
}

const SQLITE_MAGIC: &[u8] = b"SQLite format 3\0";
const ZIP_MAGIC: &[u8] = b"PK\x03\x04";

/// An uploaded backup must be what its extension says: a SQLite file, a zip archive or UTF-8
/// text (a `.sql` dump), read in chunks so a large dump is never held in memory.
pub(crate) fn content_matches_extension(path: &std::path::Path) -> std::io::Result<bool> {
    use std::io::Read;
    let name = path.to_string_lossy();
    let mut file = std::fs::File::open(path)?;
    let magic = if name.ends_with(".db") {
        SQLITE_MAGIC
    } else if name.ends_with(".zip") {
        ZIP_MAGIC
    } else if name.ends_with(".sql") {
        return is_utf8(&mut file);
    } else {
        return Ok(false);
    };
    let mut head = vec![0u8; magic.len()];
    match file.read_exact(&mut head) {
        Ok(()) => Ok(head == magic),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
        Err(e) => Err(e),
    }
}

fn is_utf8(reader: &mut impl std::io::Read) -> std::io::Result<bool> {
    let mut buffer = vec![0u8; 64 * 1024];
    // bytes of a character cut by the end of the previous chunk (at most 3)
    let mut carry: Vec<u8> = Vec::new();
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            return Ok(carry.is_empty());
        }
        carry.extend_from_slice(&buffer[..read]);
        match std::str::from_utf8(&carry) {
            Ok(_) => carry.clear(),
            // an incomplete character at the end: keep it for the next chunk
            Err(e) if e.error_len().is_none() => {
                carry.drain(..e.valid_up_to());
            }
            Err(_) => return Ok(false),
        }
    }
}

/// Streams the upload to disk instead of holding it in memory (Python reads it whole).
pub async fn upload_backup(State(ctx): State<AppContext>, mut multipart: Multipart) -> Response {
    let dir = backup_dir(&ctx);
    if std::fs::create_dir_all(&dir).is_err() {
        return internal_server_error();
    }
    let timestamp = chrono::Local::now().format("%Y%m%d_%H%M%S").to_string();
    while let Ok(Some(mut field)) = multipart.next_field().await {
        if field.name() != Some("file") {
            continue;
        }
        let given = field.file_name().map(str::to_string).filter(|n| !n.is_empty()).unwrap_or_else(|| {
            format!("upload_{}.db", chrono::Local::now().timestamp())
        });
        let Some(safe) = upload_file_name(&given) else {
            return detail(StatusCode::BAD_REQUEST, "Allowed upload formats: .db, .zip, .sql");
        };
        // the client's own name, as text only (message and note)
        let shown = crate::ot_assets::clean_text(given.rsplit(['/', '\\']).next().unwrap_or(&given), MAX_FILE_NAME);
        if !UPLOAD_EXTENSIONS.iter().any(|ext| safe.ends_with(ext)) {
            return detail(StatusCode::BAD_REQUEST, "Allowed upload formats: .db, .zip, .sql");
        }
        let target_name = format!("omnia_uploaded_{timestamp}_{safe}");
        let target = dir.join(&target_name);
        let Ok(mut file) = std::fs::File::create(&target) else {
            return internal_server_error();
        };
        let mut written: u64 = 0;
        loop {
            match field.chunk().await {
                Ok(Some(chunk)) => {
                    if file.write_all(&chunk).is_err() {
                        let _ = std::fs::remove_file(&target);
                        return internal_server_error();
                    }
                    written += chunk.len() as u64;
                }
                Ok(None) => break,
                Err(e) => {
                    let _ = std::fs::remove_file(&target);
                    return detail(crate::http_limits::multipart_error_status(&e), e.to_string());
                }
            }
        }
        drop(file);
        let checked = target.clone();
        let content_ok = tokio::task::spawn_blocking(move || content_matches_extension(&checked)).await;
        if !matches!(content_ok, Ok(Ok(true))) {
            let _ = std::fs::remove_file(&target);
            // for a .db the same words SQLite gives a file without its header
            let message = if target_name.ends_with(".db") {
                "Uploaded database is corrupted: file is not a database"
            } else {
                "The file content does not match its format (.db, .zip, .sql)."
            };
            return detail(StatusCode::BAD_REQUEST, message);
        }
        if target_name.ends_with(".db") {
            let (ok, message) = verify_sqlite(&target).await;
            if !ok {
                let _ = std::fs::remove_file(&target);
                return detail(StatusCode::BAD_REQUEST, format!("Uploaded database is corrupted: {message}"));
            }
        }
        let Ok(sha256) = sha256_file(&target) else {
            return internal_server_error();
        };
        let format = if target_name.ends_with(".db") { "sqlite" } else if target_name.ends_with(".zip") { "zip" } else { "sql" };
        let meta = json!({
            "backup_filename": target_name,
            "timestamp": timestamp,
            "format": format,
            "scope": "uploaded",
            "size_kb": kb(written),
            "sha256": sha256,
            "note": format!("Uploaded via Web UI ({shown})"),
        });
        if std::fs::write(dir.join(format!("{}.meta.json", stem(&target_name))), py_json::dumps_indent(&meta)).is_err() {
            return internal_server_error();
        }
        return Json(json!({
            "status": "success",
            "message": format!("Backup file '{shown}' uploaded and validated."),
            "filename": target_name,
            "size_kb": kb(written),
            "sha256": sha256,
        }))
        .into_response();
    }
    let error = json!([{ "type": "missing", "loc": ["body", "file"], "msg": "Field required", "input": null }]);
    (StatusCode::UNPROCESSABLE_ENTITY, Json(json!({ "detail": error }))).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_like_python_pathlib() {
        assert_eq!(stem("omnia_backup_full_1.db"), "omnia_backup_full_1");
        assert_eq!(stem("a.tar.gz"), "a.tar");
    }

    #[test]
    fn request_names_never_leave_the_folder() {
        for bad in ["..\\..\\x.db", "C:\\x.db", "C:x.db", "\\\\server\\share\\x.db", "/abs/x.db", "../x.db", "..", ".", "", ".hidden.db",
                    "città.db", "x\u{202e}bd.exe", "a b.db", "x.db\0", &"a".repeat(MAX_FILE_NAME + 1)] {
            assert!(!is_safe_file_name(bad), "{bad:?}");
        }
        for good in ["omnia_backup_full_20261117_120000.db", "omnia_uploaded_1_my-file.v2.zip", &"a".repeat(MAX_FILE_NAME)] {
            assert!(is_safe_file_name(good), "{good:?}");
        }
    }

    #[test]
    fn existing_file_is_picked_from_the_listing() {
        let root = std::env::temp_dir().join(format!("omnia_existing_file_{}", std::process::id()));
        let dir = root.join("backups");
        std::fs::create_dir_all(dir.join("sub.db")).unwrap();
        std::fs::write(dir.join("omnia_a.db"), b"x").unwrap();
        std::fs::write(root.join("secret.env"), b"x").unwrap();
        assert_eq!(existing_file(&dir, "omnia_a.db"), Some(dir.join("omnia_a.db")));
        for outside in ["../secret.env", "..\\secret.env", "C:\\secret.env", "sub.db", "missing.db", "OMNIA_A.DB"] {
            assert_eq!(existing_file(&dir, outside), None, "{outside:?}");
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(root.join("secret.env"), dir.join("link.db")).unwrap();
            assert_eq!(existing_file(&dir, "link.db"), None, "a symlink is not a backup");
        }
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn upload_names_become_safe_stored_names() {
        assert_eq!(upload_file_name("..\\..\\x.db").as_deref(), Some("x.db"));
        assert_eq!(upload_file_name("C:\\Users\\me\\backup.zip").as_deref(), Some("backup.zip"));
        assert_eq!(upload_file_name("\\\\server\\share\\x.sql").as_deref(), Some("x.sql"));
        assert_eq!(upload_file_name("/abs/path/x.db").as_deref(), Some("x.db"));
        assert_eq!(upload_file_name("C:x.db").as_deref(), Some("C_x.db"));
        assert_eq!(upload_file_name("città backup (1).db").as_deref(), Some("citt__backup__1_.db"));
        assert_eq!(upload_file_name("..hidden.db").as_deref(), Some("hidden.db"));
        assert_eq!(upload_file_name("x\u{202e}bd.exe").as_deref(), Some("x_bd.exe"));
        for nothing in ["", "..", "../", "C:\\dir\\", "..."] {
            assert_eq!(upload_file_name(nothing), None, "{nothing:?}");
        }
        let long = upload_file_name(&format!("{}.db", "a".repeat(500))).unwrap();
        assert_eq!(long.len(), MAX_UPLOAD_NAME);
        assert!(long.ends_with(".db") && is_safe_file_name(&long));
    }

    /// Hands out one byte per read, so every multi-byte character is cut between chunks.
    struct OneByte<'a>(&'a [u8]);
    impl std::io::Read for OneByte<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let Some((first, rest)) = self.0.split_first() else { return Ok(0) };
            buf[0] = *first;
            self.0 = rest;
            Ok(1)
        }
    }

    #[test]
    fn utf8_check_survives_characters_cut_between_chunks() {
        assert!(is_utf8(&mut OneByte("INSERT INTO t VALUES ('città € 😀');".as_bytes())).unwrap());
        assert!(!is_utf8(&mut OneByte(b"bad \xff byte")).unwrap());
        // a character cut by the end of the file
        assert!(!is_utf8(&mut OneByte(b"ends in \xe2\x82")).unwrap());
    }

    /// V2-1 (session 4h): "Apply cleanup now" keeps the newest N automatic copies and never
    /// deletes a manual backup, an upload or a safety copy taken before a restore.
    #[tokio::test]
    async fn cleanup_deletes_only_old_automatic_copies() {
        let root = std::env::temp_dir().join(format!("omnia_cleanup_manual_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("data/backups")).unwrap();
        let settings = crate::config::Settings {
            project_root: root.clone(),
            db_path: root.join("data/test.db"),
            agent_token: String::new(),
            cors_origins: Vec::new(),
            web_dir: root.join("frontend"),
            lite: false,
            wol_broadcast: "127.0.0.1:9".into(),
            local_console_trusted: true,
        };
        let ctx = crate::app::context(settings).await.unwrap();
        let dir = backup_dir(&ctx);
        let kept = [
            "omnia_backup_full_20200101_000000.db",
            "omnia_archive_full_20200101_000000.zip",
            "omnia_archive_full_20200101_000000.meta.json",
            "omnia_uploaded_20200101_000000_old.zip",
            "omnia_safety_prerollback_20200101_000000.db",
            "omnia_auto_full_20261103_023000.zip",
            "omnia_auto_full_20261104_023000.zip",
        ];
        let old = ["omnia_auto_full_20261101_023000.zip", "omnia_auto_full_20261102_023000.zip"];
        for name in kept.iter().chain(&old) {
            std::fs::write(dir.join(name), b"x").unwrap();
        }
        std::fs::write(dir.join("omnia_auto_full_20261101_023000.meta.json"), b"{}").unwrap();

        let response = cleanup_backups(State(ctx), Query(HashMap::from([("keep_count".to_string(), "2".to_string())])), Bytes::new()).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body: Value = serde_json::from_slice(&axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap()).unwrap();
        assert_eq!((body["deleted_count"].as_u64(), body["remaining_count"].as_u64(), body["kept_limit"].as_u64()), (Some(2), Some(6), Some(2)));
        for name in kept {
            assert!(dir.join(name).exists(), "{name} must stay");
        }
        for name in old.iter().chain(&["omnia_auto_full_20261101_023000.meta.json"]) {
            assert!(!dir.join(name).exists(), "{name} must go");
        }
        let _ = std::fs::remove_dir_all(&root);
    }
}
