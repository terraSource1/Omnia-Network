// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Backup snapshots (`POST /api/system/backup/create`) and downloads
//! (`GET /api/system/backup/download?filename=`; `POST /api/system/backup/download` and
//! `POST /api/system/backup-db` create a full backup and send it), ported from
//! src/routers/system.py. Files keep Python's names, layout and companion `.meta.json`,
//! so either backend can list, download and restore what the other wrote. Restoring lives in
//! backup_restore.rs.

use crate::auth_routes::detail;
use crate::context::AppContext;
use crate::py_compat::{bytes_repr, csv_row, float_repr, internal_server_error, isoformat, py_str, round};
use crate::py_json;
use crate::sql_dump::iterdump;
use crate::sqlite_backup::copy_database;
use crate::system_routes::{backup_dir, existing_file, sha256_file, stem};
use crate::validation::{optional, parse_body, required, Field, Kind};
use axum::body::{Body, Bytes};
use axum::extract::{Query, State};
use axum::http::{header, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Map, Value};
use sqlx::sqlite::{SqliteConnectOptions, SqliteConnection, SqliteRow};
use sqlx::{Column, ConnectOptions, Connection, Executor, Row, TypeInfo, ValueRef};
use std::collections::HashMap;
use std::io::Write;
use std::path::Path;

const FORMATS: [&str; 5] = ["sqlite", "zip", "sql", "json", "csv"];
const RULE: &str = "-- ============================================================\n";

/// `SCOPE_TABLE_MAP`: the tables a partial backup keeps.
fn scope_tables(scope: &str) -> Option<&'static [&'static str]> {
    match scope {
        "infrastructure" => Some(&[
            "Access_Points", "Asset_Hardware",
            "Settori_Aziendali", "warehouses", "departments",
            // places, rooms and device placements (session 4p), the rooms of departments
            "structure_sites", "structure_zones", "structure_device_zones", "sector_rooms",
        ]),
        "security" => Some(&["users", "system_settings", "Network_Threats", "Quarantined_Devices", "Network_Exceptions"]),
        "logs" => Some(&[
            "Log_Disconnessioni_Muletti", "Log_Rete_Terminali", "Log_Stampe_Rete",
            "Allarmi_Rete", "Valutazioni_Operative_Hardware",
        ]),
        _ => None,
    }
}

enum CreateError {
    NoDatabase,
    Failed(String),
}

impl CreateError {
    fn into_response(self) -> Response {
        match self {
            CreateError::NoDatabase => detail(StatusCode::NOT_FOUND, "SQLite database not found."),
            CreateError::Failed(e) => detail(StatusCode::INTERNAL_SERVER_ERROR, format!("Backup creation error: {e}")),
        }
    }
}

fn failed(e: impl std::fmt::Display) -> CreateError {
    CreateError::Failed(e.to_string())
}

/// One backup or restore at a time: same-second requests share file names, a backup holds
/// its dump in memory, and a restore must not run while a snapshot is being read.
pub(crate) static BACKUP_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Runs file work (writing, compressing, hashing) off the async worker threads.
async fn blocking<T: Send + 'static>(work: impl FnOnce() -> Result<T, CreateError> + Send + 'static) -> Result<T, CreateError> {
    tokio::task::spawn_blocking(work).await.map_err(failed)?
}

async fn write_file(path: &Path, content: String) -> Result<(), CreateError> {
    let path = path.to_path_buf();
    blocking(move || std::fs::write(path, content).map_err(failed)).await
}

async fn sha256(path: &Path) -> Result<String, CreateError> {
    let path = path.to_path_buf();
    blocking(move || sha256_file(&path).map_err(failed)).await
}

/// One SQLite value as Python's sqlite3 returns it.
enum Cell {
    Null,
    Int(i64),
    Real(f64),
    Text(String),
    Blob(Vec<u8>),
}

/// A value that does not decode (TEXT that is not UTF-8) fails the backup, as in Python,
/// instead of being written as NULL.
fn cell(row: &SqliteRow, index: usize) -> Result<Cell, sqlx::Error> {
    let raw = row.try_get_raw(index)?;
    if raw.is_null() {
        return Ok(Cell::Null);
    }
    let kind = raw.type_info().name().to_string();
    Ok(match kind.as_str() {
        "INTEGER" => Cell::Int(row.try_get(index)?),
        "REAL" => Cell::Real(row.try_get(index)?),
        "BLOB" => Cell::Blob(row.try_get(index)?),
        _ => Cell::Text(row.try_get(index)?),
    })
}

impl Cell {
    /// The value `json.dump(..., default=str)` writes.
    fn to_json(&self) -> Value {
        match self {
            Cell::Null => Value::Null,
            Cell::Int(i) => json!(i),
            Cell::Real(f) => json!(f),
            Cell::Text(s) => json!(s),
            Cell::Blob(b) => json!(bytes_repr(b)),
        }
    }

    /// The text `csv.writer` writes.
    fn to_csv(&self) -> String {
        match self {
            Cell::Null => String::new(),
            Cell::Int(i) => i.to_string(),
            Cell::Real(f) => float_repr(*f),
            Cell::Text(s) => s.clone(),
            Cell::Blob(b) => bytes_repr(b),
        }
    }
}

/// Column names and rows of `SELECT * FROM "table"`.
async fn select_all(conn: &mut SqliteConnection, table: &str) -> Result<(Vec<String>, Vec<Vec<Cell>>), sqlx::Error> {
    let sql = format!("SELECT * FROM \"{table}\"");
    let columns: Vec<String> = (&mut *conn).describe(&sql).await?.columns().iter().map(|c| c.name().to_string()).collect();
    let rows = sqlx::query(&sql).fetch_all(&mut *conn).await?;
    let cells = rows.iter().map(|row| (0..row.len()).map(|i| cell(row, i)).collect()).collect::<Result<_, _>>()?;
    Ok((columns, cells))
}

/// `_get_tables`: user tables in schema order, narrowed to the scope when it is known.
async fn tables(conn: &mut SqliteConnection, scope: &str) -> Result<Vec<String>, sqlx::Error> {
    let all: Vec<(String,)> = sqlx::query_as("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")
        .fetch_all(&mut *conn)
        .await?;
    let all = all.into_iter().map(|(name,)| name);
    Ok(match scope_tables(scope) {
        Some(allowed) if scope != "full" => all.filter(|t| allowed.contains(&t.as_str())).collect(),
        _ => all.collect(),
    })
}

async fn write_sql(conn: &mut SqliteConnection, path: &Path, scope: &str, tables: &[String]) -> Result<(), CreateError> {
    let mut out = String::new();
    out.push_str(RULE);
    out.push_str("-- Omnia Network Enterprise SQL Dump\n");
    out.push_str(&format!("-- Generated: {}\n", isoformat(chrono::Local::now().naive_local())));
    out.push_str(&format!("-- Scope: {scope} | Tables: {}\n", tables.len()));
    out.push_str(RULE);
    out.push_str("\nBEGIN TRANSACTION;\n");
    let markers: Vec<[String; 3]> = tables.iter().map(|t| [format!("\"{t}\""), format!("`{t}`"), format!(" {t} ")]).collect();
    for line in iterdump(conn).await.map_err(failed)? {
        if scope == "full" || markers.iter().flatten().any(|m| line.contains(m.as_str())) {
            out.push_str(&line);
            out.push('\n');
        }
    }
    out.push_str("COMMIT;\n");
    write_file(path, out).await
}

async fn write_json(conn: &mut SqliteConnection, path: &Path, timestamp: &str, scope: &str, tables: &[String]) -> Result<(), CreateError> {
    let mut data = Map::new();
    for table in tables {
        let (columns, rows) = select_all(conn, table).await.map_err(failed)?;
        let rows: Vec<Value> = rows
            .iter()
            .map(|row| Value::Object(columns.iter().cloned().zip(row.iter().map(Cell::to_json)).collect()))
            .collect();
        data.insert(table.clone(), json!({ "columns": columns, "row_count": rows.len(), "rows": rows }));
    }
    let export = json!({
        "system": "Omnia Network Enterprise",
        "timestamp": timestamp,
        "scope": scope,
        "tables_count": tables.len(),
        "data": data,
    });
    write_file(path, py_json::dumps_indent(&export)).await
}

async fn write_csv(conn: &mut SqliteConnection, path: &Path) -> Result<(), CreateError> {
    let (columns, rows) = select_all(conn, "Asset_Hardware").await.map_err(failed)?;
    // utf-8-sig: Excel needs the byte-order mark to read the file as UTF-8
    let mut out = String::from("\u{feff}");
    out.push_str(&csv_row(&columns, ','));
    for row in &rows {
        out.push_str(&csv_row(&row.iter().map(Cell::to_csv).collect::<Vec<_>>(), ','));
    }
    write_file(path, out).await
}

/// The only entries a backup bundle carries. The `secret_box` key (`keys/secret.key` beside the
/// database) is never one of them: a bundle stolen with its key would expose every sealed secret.
pub(crate) const BUNDLE_ENTRIES: [&str; 2] = ["omnia_database.db", "MANIFEST.txt"];

/// Refuses key material in a bundle, whatever the entry list becomes later.
pub(crate) fn bundle_entry_allowed(name: &str) -> bool {
    let lower = name.replace('\\', "/").to_lowercase();
    let key_dir = format!("{}/", crate::secret_box::KEY_DIR);
    !(lower.starts_with(&key_dir) || lower.contains(&format!("/{key_dir}")) || lower.ends_with(".key"))
}

fn write_zip(path: &Path, snapshot: &Path, manifest: &str) -> Result<(), CreateError> {
    if !BUNDLE_ENTRIES.iter().all(|name| bundle_entry_allowed(name)) {
        return Err(failed("backup bundle would include key material"));
    }
    let file = std::fs::File::create(path).map_err(failed)?;
    let mut zip = zip::ZipWriter::new(file);
    let options = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
    zip.start_file(BUNDLE_ENTRIES[0], options).map_err(failed)?;
    std::io::copy(&mut std::fs::File::open(snapshot).map_err(failed)?, &mut zip).map_err(failed)?;
    zip.start_file(BUNDLE_ENTRIES[1], options).map_err(failed)?;
    zip.write_all(manifest.as_bytes()).map_err(failed)?;
    zip.finish().map_err(failed)?;
    Ok(())
}

fn size_kb(path: &Path) -> Result<f64, CreateError> {
    Ok(round(std::fs::metadata(path).map_err(failed)?.len() as f64 / 1024.0, 2))
}

/// `create_backup_snapshot`: always a hot snapshot first, then converted to the format.
/// `automatic` names the file as one of the nightly copies (`auto_backup::AUTO_PREFIX`), the
/// only files the nightly retention may delete.
async fn create(ctx: &AppContext, format: &str, scope: &str, note: Value, automatic: bool) -> Result<Value, CreateError> {
    let db = &ctx.settings.db_path;
    if !db.exists() {
        return Err(CreateError::NoDatabase);
    }
    // Python fails on a "/" when it opens a file named after the scope; refusing first leaves
    // no stray snapshot. Control characters would also reach the SQL dump header as new lines.
    if scope.chars().any(char::is_control) || (format != "csv" && scope.contains('/')) {
        return Err(CreateError::Failed(format!("invalid scope: {scope:?}")));
    }
    let _one_at_a_time = BACKUP_LOCK.lock().await;
    let dir = backup_dir(ctx);
    std::fs::create_dir_all(&dir).map_err(failed)?;
    let timestamp = chrono::Local::now().format("%Y%m%d_%H%M%S").to_string();
    let snapshot = dir.join(format!("omnia_database_snapshot_{timestamp}.db"));
    let final_name = match format {
        "zip" if automatic => crate::auto_backup::auto_file_name(&timestamp),
        "sqlite" => format!("omnia_backup_{scope}_{timestamp}.db"),
        "sql" => format!("omnia_dump_{scope}_{timestamp}.sql"),
        "json" => format!("omnia_data_{scope}_{timestamp}.json"),
        "csv" => format!("omnia_inventory_{timestamp}.csv"),
        _ => format!("omnia_archive_{scope}_{timestamp}.zip"),
    };
    let final_path = dir.join(&final_name);

    let result = convert(ctx, format, scope, &note, &timestamp, &snapshot, &final_path).await;
    if snapshot.exists() {
        let _ = std::fs::remove_file(&snapshot);
    }
    let tables_count = match result {
        Ok(done) => done,
        Err(e) => {
            if format != "sqlite" {
                let _ = std::fs::remove_file(&final_path);
            }
            return Err(e);
        }
    };

    let sha256 = sha256(&final_path).await?;
    let size = size_kb(&final_path)?;
    let meta_name = format!("{}.meta.json", stem(&final_name));
    let meta = json!({
        "backup_filename": final_name,
        "timestamp": timestamp,
        "format": format,
        "scope": scope,
        "size_kb": size,
        "sha256": sha256,
        "tables_count": tables_count,
        "note": note,
    });
    write_file(&dir.join(&meta_name), py_json::dumps_indent(&meta)).await?;
    Ok(json!({
        "status": "success",
        "message": format!("Backup created successfully ({} - {scope})", format.to_uppercase()),
        "filename": final_name,
        "filepath": final_path.to_string_lossy(),
        "meta_filename": meta_name,
        "format": format,
        "scope": scope,
        "size_kb": size,
        "sha256": sha256,
        "tables_count": tables_count,
        "note": note,
        "timestamp": timestamp,
    }))
}

/// Takes the snapshot and writes `final_path`; returns the tables count.
async fn convert(
    ctx: &AppContext,
    format: &str,
    scope: &str,
    note: &Value,
    timestamp: &str,
    snapshot: &Path,
    final_path: &Path,
) -> Result<usize, CreateError> {
    copy_database(&ctx.settings.db_path, snapshot).await.map_err(failed)?;
    let mut conn = SqliteConnectOptions::new().filename(snapshot).connect().await.map_err(failed)?;
    let written = export(&mut conn, format, scope, note, timestamp, snapshot, final_path).await;
    // closed on every path, so SQLite removes the snapshot's -wal/-shm before it is deleted
    let _ = conn.close().await;
    let done = written?;
    if format == "sqlite" {
        let (from, to) = (snapshot.to_path_buf(), final_path.to_path_buf());
        blocking(move || std::fs::rename(from, to).map_err(failed)).await?;
    }
    Ok(done)
}

/// Reads the open snapshot and writes `final_path` in the requested format.
async fn export(
    conn: &mut SqliteConnection,
    format: &str,
    scope: &str,
    note: &Value,
    timestamp: &str,
    snapshot: &Path,
    final_path: &Path,
) -> Result<usize, CreateError> {
    let tables = tables(conn, scope).await.map_err(failed)?;
    match format {
        "sqlite" => {}
        "sql" => write_sql(conn, final_path, scope, &tables).await?,
        "json" => write_json(conn, final_path, timestamp, scope, &tables).await?,
        "csv" => write_csv(conn, final_path).await?,
        _ => {
            let sha = sha256(snapshot).await?;
            let manifest = format!(
                "Omnia Network Enterprise - Disaster Recovery Bundle\n\
                 Timestamp: {timestamp}\n\
                 Scope: {scope}\n\
                 Format: ZIP Encapsulated SQLite + Metadata\n\
                 SQLite SHA256: {sha}\n\
                 Tables Count: {}\n\
                 Tables Included: {}\n\
                 Operator Note: {}\n",
                tables.len(),
                tables.join(", "),
                py_str(note),
            );
            let (path, snapshot) = (final_path.to_path_buf(), snapshot.to_path_buf());
            blocking(move || write_zip(&path, &snapshot, &manifest)).await?;
        }
    }
    Ok(tables.len())
}

/// A full `.zip` backup for the nightly job (`auto_backup`); the error as text.
pub(crate) async fn create_automatic(ctx: &AppContext) -> Result<Value, String> {
    create(ctx, "zip", "full", json!("automatic"), true).await.map_err(|e| match e {
        CreateError::NoDatabase => "SQLite database not found.".to_string(),
        CreateError::Failed(e) => e,
    })
}

fn query_text(params: &HashMap<String, String>, name: &str) -> Option<String> {
    params.get(name).filter(|v| !v.is_empty()).cloned()
}

pub async fn create_backup(State(ctx): State<AppContext>, Query(params): Query<HashMap<String, String>>, body: Bytes) -> Response {
    let fields = [
        required("format").or("\"sqlite\""),
        required("scope").or("\"full\""),
        optional("note").or("\"\""),
        Field::int("compress").kind(Kind::Bool).or("true"),
    ];
    let trimmed = body.trim_ascii();
    let payload = if trimmed.is_empty() || trimmed == b"null" {
        None
    } else {
        match parse_body(&body, &fields) {
            Ok(p) => Some(p),
            Err(response) => return response,
        }
    };
    let from_payload = |name: &str, fallback: &str| payload.as_ref().map_or(fallback.to_string(), |p| p[name].as_str().unwrap_or(fallback).to_string());
    let mut format = query_text(&params, "format").unwrap_or_else(|| from_payload("format", "sqlite")).to_lowercase();
    let scope = query_text(&params, "scope").unwrap_or_else(|| from_payload("scope", "full")).to_lowercase();
    let note = match query_text(&params, "note") {
        Some(n) => json!(n),
        None => payload.as_ref().map_or(json!(""), |p| p["note"].clone()),
    };
    if !FORMATS.contains(&format.as_str()) {
        format = "sqlite".into();
    }
    match create(&ctx, &format, &scope, note, false).await {
        Ok(result) => {
            crate::audit_chain::record_here(&ctx.pool, "backup_created", &format!("Backup '{}' created", result["filename"].as_str().unwrap_or_default())).await;
            Json(result).into_response()
        }
        Err(e) => e.into_response(),
    }
}

fn media_type(name: &str) -> &'static str {
    match name.rsplit_once('.').map(|(_, ext)| ext) {
        Some("db") => "application/x-sqlite3",
        Some("zip") => "application/zip",
        Some("sql") => "application/sql",
        Some("json") => "application/json",
        Some("csv") => "text/csv; charset=utf-8",
        _ => "application/octet-stream",
    }
}

/// Starlette's `Content-Disposition`: a plain quoted name, or RFC 5987 when it needs escaping.
fn content_disposition(name: &str) -> String {
    const SAFE: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC.remove(b'_').remove(b'.').remove(b'-').remove(b'~').remove(b'/');
    let quoted = percent_encoding::utf8_percent_encode(name, SAFE).to_string();
    if quoted == name {
        format!("attachment; filename=\"{name}\"")
    } else {
        format!("attachment; filename*=utf-8''{quoted}")
    }
}

/// `FileResponse`: streamed from disk with its size and modification time.
pub(crate) async fn file_response(path: &Path, name: &str, media: &str) -> Response {
    let Ok(file) = tokio::fs::File::open(path).await else { return internal_server_error() };
    let Ok(meta) = file.metadata().await else { return internal_server_error() };
    if !meta.is_file() {
        return internal_server_error();
    }
    let modified = meta.modified().map(chrono::DateTime::<chrono::Utc>::from).unwrap_or_default();
    let body = Body::from_stream(tokio_util::io::ReaderStream::new(file));
    (
        [
            (header::CONTENT_TYPE, media.to_string()),
            (header::CONTENT_DISPOSITION, content_disposition(name)),
            (header::CONTENT_LENGTH, meta.len().to_string()),
            (header::LAST_MODIFIED, modified.format("%a, %d %b %Y %H:%M:%S GMT").to_string()),
        ],
        body,
    )
        .into_response()
}

/// A file that exists is downloaded by name with any method; without a name a new full backup
/// is created, and creating is a change: POST only (security test 2026-11-16, B2), so a link or
/// an image on another page cannot fill the disk with backups.
pub async fn download_backup(State(ctx): State<AppContext>, method: Method, Query(params): Query<HashMap<String, String>>) -> Response {
    if method != Method::POST && query_text(&params, "filename").is_none() {
        let mut refused = detail(StatusCode::METHOD_NOT_ALLOWED, "Method Not Allowed");
        refused.headers_mut().insert(header::ALLOW, header::HeaderValue::from_static("POST"));
        return refused;
    }
    let dir = backup_dir(&ctx);
    if std::fs::create_dir_all(&dir).is_err() {
        return internal_server_error();
    }
    if let Some(filename) = query_text(&params, "filename") {
        let Some(target) = existing_file(&dir, &filename) else {
            return detail(StatusCode::NOT_FOUND, "Requested backup file not found.");
        };
        crate::audit_chain::record_here(&ctx.pool, "backup_downloaded", &format!("Backup '{filename}' downloaded")).await;
        return file_response(&target, &filename, media_type(&filename)).await;
    }
    let requested = query_text(&params, "format").unwrap_or_else(|| "sqlite".into()).to_lowercase();
    let format = if FORMATS.contains(&requested.as_str()) { requested.as_str() } else { "sqlite" };
    let created = match create(&ctx, format, "full", json!(""), false).await {
        Ok(created) => created,
        Err(e) => return e.into_response(),
    };
    let name = created["filename"].as_str().unwrap_or_default().to_string();
    crate::audit_chain::record_here(&ctx.pool, "backup_downloaded", &format!("Backup '{name}' created and downloaded")).await;
    // Python looks the media type up by the requested format, before falling back to sqlite
    let media = if FORMATS.contains(&requested.as_str()) { media_type(&name) } else { "application/octet-stream" };
    file_response(&dir.join(&name), &name, media).await
}

/// SQLite's own message for an error, as Python's `str(e)` shows it.
pub(crate) fn sqlite_text(e: sqlx::Error) -> String {
    match e {
        sqlx::Error::Database(d) => d.message().to_string(),
        other => other.to_string(),
    }
}

/// `GET /api/system/database/backup`: a hot snapshot downloaded at once. Administrators
/// only (access_control.rs); Python let any session download the whole database, password
/// hashes and SMTP settings included, and left every copy in the temp folder.
pub async fn database_backup(State(ctx): State<AppContext>) -> Response {
    if !ctx.settings.db_path.exists() {
        return detail(StatusCode::NOT_FOUND, "SQLite database file not found on disk");
    }
    let name = format!("omnia_database_backup_{}.db", chrono::Local::now().format("%Y-%m-%d_%H%M%S"));
    let snapshot = std::env::temp_dir().join(format!("{}_{name}", hex::encode(rand::random::<[u8; 4]>())));
    if let Err(e) = copy_database(&ctx.settings.db_path, &snapshot).await {
        tracing::error!("Error during SQLite backup snapshot: {e}");
        let _ = std::fs::remove_file(&snapshot);
        return detail(StatusCode::INTERNAL_SERVER_ERROR, format!("Error generating backup: {e}"));
    }
    let response = file_response(&snapshot, &name, "application/x-sqlite3").await;
    crate::audit_chain::record_here(&ctx.pool, "backup_downloaded", &format!("Database snapshot '{name}' downloaded")).await;
    // the open file keeps streaming after its name is gone
    let _ = std::fs::remove_file(&snapshot);
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundles_never_carry_the_secret_key() {
        assert!(BUNDLE_ENTRIES.iter().all(|name| bundle_entry_allowed(name)));
        for refused in ["keys/secret.key", "data/keys/secret.key", "KEYS/x", "secret.key", "a\\keys\\b"] {
            assert!(!bundle_entry_allowed(refused), "{refused}");
        }
    }

    #[test]
    fn download_headers_match_starlette() {
        assert_eq!(content_disposition("omnia_backup_full_1.db"), "attachment; filename=\"omnia_backup_full_1.db\"");
        assert_eq!(content_disposition("città 1.db"), "attachment; filename*=utf-8''citt%C3%A0%201.db");
        assert_eq!(media_type("a.csv"), "text/csv; charset=utf-8");
        assert_eq!(media_type("a.tar"), "application/octet-stream");
    }
}
