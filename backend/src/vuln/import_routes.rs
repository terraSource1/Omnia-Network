// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 19g: the official vulnerability lists imported by hand, for a server without internet.
//! The Admin downloads the official file on a connected computer (`feeds::IMPORT_FEEDS`, also in
//! `GET /api/vuln/status` as `manual_import`) and uploads it here; it is read by the same importer
//! as a download, with the same caps, then deleted, and the usual matching run follows.
//!
//! - `POST /api/vuln/import/:feed/meta` (`nvd_year`, `nvd_modified` only, body cap 4 KiB): the
//!   official `.meta` file, kept for one hour for the next upload of that feed → 200
//!   `{"status": "stored"}`
//! - `POST /api/vuln/import/:feed`: the raw file (`application/octet-stream`), streamed to
//!   `data/vuln/` with the feed's cap → 200 `{"status": "imported", "feed", "source", "records",
//!   "verified"}`; `verified` is true only when a stored `.meta` matched (its SHA-256 checked).
//!   A stored `.meta` that does not match refuses the file (`bad_checksum`).
//!
//! `feed`: `kev`, `nvd_year`, `nvd_modified`, `osv_almalinux`, `osv_rocky`, `osv_alpine`. The year
//! of an `nvd_year` file is read from the file (the year of its CVE ids); an optional `?year=YYYY`
//! must match it (`wrong_year`), and it must be one of the profile's years (`bad_year`). These
//! files are signed by no one: Omnia checks their format and caps only.
//! Refusals `{"detail": code, "code": code, "error": code}`: `unknown_feed`, `bad_year`,
//! `wrong_year`, `too_large`, `busy`, `disk_full`, `upload_failed`, `bad_meta`, `bad_checksum`,
//! `bad_format`, `storage_error`.

use super::{feeds, store, Caps};
use crate::context::AppContext;
use crate::upload_stream::{self, StreamError, Written};
use axum::body::Body;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use serde_json::json;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path as FsPath;
use std::time::Duration;

/// Largest `.meta` file accepted (the real ones are about 200 bytes).
pub const META_MAX_BYTES: usize = 4096;
/// A stored `.meta` is used for an upload within this time, then forgotten.
pub const META_KEEP: Duration = Duration::from_secs(3600);
const META_SUFFIX: &str = ".meta";
const UPLOAD_SUFFIX: &str = ".upload";

pub fn routes() -> Router<AppContext> {
    Router::new()
        .route("/api/vuln/import/:feed", post(import_feed))
        .route("/api/vuln/import/:feed/meta", post(store_meta))
}

fn refusal(status: StatusCode, code: &str) -> Response {
    crate::updates::rules_bundle::routes::refusal(status, code)
}

fn current_year() -> i32 {
    chrono::Datelike::year(&chrono::Utc::now())
}

/// A feed of `feeds::IMPORT_FEEDS`, else `unknown_feed`.
fn known_feed(feed: &str) -> Result<&'static feeds::ImportFeed, Response> {
    feeds::IMPORT_FEEDS.iter().find(|f| f.feed == feed).ok_or_else(|| refusal(StatusCode::NOT_FOUND, "unknown_feed"))
}

/// The optional `?year=YYYY` of `nvd_year` (`bad_year` for anything else in the query).
fn query_year(feed: &str, query: &HashMap<String, String>) -> Result<Option<i32>, Response> {
    let bad = || refusal(StatusCode::BAD_REQUEST, "bad_year");
    if query.keys().any(|k| k != "year") || (feed != "nvd_year" && !query.is_empty()) {
        return Err(bad());
    }
    match query.get("year") {
        None => Ok(None),
        Some(y) if y.len() == 4 && y.bytes().all(|b| b.is_ascii_digit()) => y.parse().map(Some).map_err(|_| bad()),
        Some(_) => Err(bad()),
    }
}

/// The source a file of `feed` fills; for `nvd_year` the year comes from the file (`year`).
fn source_for(ctx: &AppContext, feed: &str, year: Option<i32>) -> Option<feeds::Source> {
    feeds::import_source(&Caps::new(ctx.settings.lite), current_year(), feed, year)
}

fn is_nvd(feed: &str) -> bool {
    feed == "nvd_year" || feed == feeds::NVD_MODIFIED_ID
}

/// A `.meta` is stored per feed (`nvd_year.meta`, `nvd_modified.meta`): it goes with the next
/// upload of that feed.
fn meta_path(dir: &FsPath, feed: &str) -> std::path::PathBuf {
    dir.join(format!("{feed}{META_SUFFIX}"))
}

/// Removes the stored `.meta` files older than `META_KEEP`.
fn forget_old_metas(dir: &FsPath) {
    let Ok(listing) = std::fs::read_dir(dir) else { return };
    for entry in listing.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let old = entry.metadata().ok().and_then(|m| m.modified().ok()).and_then(|t| t.elapsed().ok()).map_or(true, |age| age > META_KEEP);
        if name.ends_with(META_SUFFIX) && old {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// The stored `.meta` of `feed` when still fresh; it is removed (used once).
fn take_meta(dir: &FsPath, feed: &str) -> Option<feeds::NvdMeta> {
    forget_old_metas(dir);
    let path = meta_path(dir, feed);
    let text = std::fs::read_to_string(&path).ok();
    let _ = std::fs::remove_file(&path);
    feeds::parse_nvd_meta(&text?)
}

/// `POST /api/vuln/import/:feed/meta` (Admin)
async fn store_meta(State(ctx): State<AppContext>, Path(feed): Path<String>, headers: HeaderMap, body: Body) -> Response {
    let feed = match known_feed(&feed) {
        Ok(f) if is_nvd(f.feed) => f.feed,
        Ok(_) => return refusal(StatusCode::NOT_FOUND, "unknown_feed"),
        Err(r) => return r,
    };
    if upload_stream::declared_too_large(&headers, META_MAX_BYTES as u64) {
        return refusal(StatusCode::PAYLOAD_TOO_LARGE, "too_large");
    }
    let Ok(bytes) = axum::body::to_bytes(body, META_MAX_BYTES).await else {
        return refusal(StatusCode::PAYLOAD_TOO_LARGE, "too_large");
    };
    let Some(text) = std::str::from_utf8(&bytes).ok().filter(|t| feeds::parse_nvd_meta(t).is_some()) else {
        return refusal(StatusCode::UNPROCESSABLE_ENTITY, "bad_meta");
    };
    let dir = feeds::download_dir(&ctx.settings.project_root);
    if std::fs::create_dir_all(&dir).is_err() {
        return refusal(StatusCode::INSUFFICIENT_STORAGE, "disk_full");
    }
    forget_old_metas(&dir);
    if std::fs::write(meta_path(&dir, feed), text).is_err() {
        return refusal(StatusCode::INSUFFICIENT_STORAGE, "disk_full");
    }
    Json(json!({ "status": "stored" })).into_response()
}

fn stream_refusal(e: StreamError) -> Response {
    match e {
        StreamError::TooLarge => refusal(StatusCode::PAYLOAD_TOO_LARGE, "too_large"),
        StreamError::Io => refusal(StatusCode::INSUFFICIENT_STORAGE, "disk_full"),
        StreamError::Broken | StreamError::Empty => refusal(StatusCode::BAD_REQUEST, "upload_failed"),
    }
}

/// `POST /api/vuln/import/:feed` (Admin)
async fn import_feed(
    State(ctx): State<AppContext>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path(feed): Path<String>,
    Query(query): Query<HashMap<String, String>>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let feed = match known_feed(&feed) {
        Ok(f) => f.feed,
        Err(r) => return r,
    };
    let asked_year = match query_year(feed, &query) {
        Ok(year) => year,
        Err(r) => return r,
    };
    // the cap of the feed (an NVD year feed: the one of this year's feed, the same for every year)
    let Some(cap) = source_for(&ctx, feed, (feed == "nvd_year").then(current_year)).map(|s| s.max_bytes) else {
        return refusal(StatusCode::NOT_FOUND, "unknown_feed");
    };
    if upload_stream::declared_too_large(&headers, cap) {
        return refusal(StatusCode::PAYLOAD_TOO_LARGE, "too_large");
    }
    if let Err(e) = store::ensure_tables(&ctx.pool).await {
        tracing::warn!("vulnerability tables not ready: {e}");
        return refusal(StatusCode::INTERNAL_SERVER_ERROR, "storage_error");
    }
    let Some(running) = super::try_start() else {
        return refusal(StatusCode::CONFLICT, "busy");
    };
    let dir = feeds::download_dir(&ctx.settings.project_root);
    if std::fs::create_dir_all(&dir).is_err() || upload_stream::free_space(&dir).is_some_and(|free| free < cap) {
        return refusal(StatusCode::INSUFFICIENT_STORAGE, "disk_full");
    }
    let upload = dir.join(format!("{feed}{UPLOAD_SUFFIX}"));
    let result = match upload_stream::body_to_file(body, &upload, cap).await {
        Ok(written) => import_upload(&ctx, &dir, feed, asked_year, &upload, written).await,
        Err(e) => Err(stream_refusal(e)),
    };
    let _ = tokio::fs::remove_file(&upload).await;
    let (source_id, records, verified) = match result {
        Ok(done) => done,
        Err(response) => return response,
    };
    let text = format!("Vulnerability list {source_id} imported from a file: {records} records{}", if verified { ", checked against its .meta" } else { "" });
    super::routes::audit(&ctx, peer, &headers, "/api/vuln/import", "VULN_LIST_IMPORTED", &text).await;
    // the usual matching run, after the answer and still marked running
    let recheck = ctx.clone();
    tokio::spawn(async move {
        let _running = running;
        super::recheck_all(&recheck).await;
    });
    Json(json!({ "status": "imported", "feed": feed, "source": source_id, "records": records, "verified": verified })).into_response()
}

/// The source of the file: for `nvd_year` the year read from the file (`bad_format` when none,
/// `wrong_year` when it differs from `?year=`, `bad_year` when outside the profile's years).
async fn source_of_file(ctx: &AppContext, feed: &str, asked_year: Option<i32>, upload: &FsPath) -> Result<feeds::Source, Response> {
    let year = if feed == "nvd_year" {
        let path = upload.to_path_buf();
        let Some(year) = tokio::task::spawn_blocking(move || feeds::nvd_feed_year(&path)).await.ok().flatten() else {
            return Err(refusal(StatusCode::UNPROCESSABLE_ENTITY, "bad_format"));
        };
        if asked_year.is_some_and(|asked| asked != year) {
            return Err(refusal(StatusCode::UNPROCESSABLE_ENTITY, "wrong_year"));
        }
        Some(year)
    } else {
        None
    };
    source_for(ctx, feed, year).ok_or_else(|| refusal(StatusCode::UNPROCESSABLE_ENTITY, "bad_year"))
}

/// The `.meta` check (NVD), then the importer of the feed; returns the source filled, the records
/// read and whether the file was verified.
async fn import_upload(ctx: &AppContext, dir: &FsPath, feed: &str, asked_year: Option<i32>, upload: &FsPath, written: Written) -> Result<(String, usize, bool), Response> {
    let meta = if is_nvd(feed) { take_meta(dir, feed) } else { None };
    let source = source_of_file(ctx, feed, asked_year, upload).await?;
    let verified = meta.is_some();
    if let Some(meta) = meta {
        let path = upload.to_path_buf();
        let matches = tokio::task::spawn_blocking(move || feeds::nvd_file_matches(&path, &meta, &written.sha256, written.size)).await.unwrap_or(false);
        if !matches {
            return Err(refusal(StatusCode::UNPROCESSABLE_ENTITY, "bad_checksum"));
        }
    }
    let caps = Caps::new(ctx.settings.lite);
    match feeds::import_file(&ctx.pool, &caps, &source, upload.to_path_buf()).await {
        Ok((records, truncated)) if records > 0 => {
            if let Err(e) = store::record_manual_import(&ctx.pool, &source.id, records, truncated).await {
                tracing::warn!("vulnerability source status not saved: {e}");
            }
            tracing::info!("vulnerability source {} imported by hand: {records} records{}", source.id, if truncated { " (row cap reached)" } else { "" });
            Ok((source.id, records, verified))
        }
        Ok(_) => Err(refusal(StatusCode::UNPROCESSABLE_ENTITY, "bad_format")),
        Err(e) if e.starts_with("storage error") => {
            tracing::warn!("vulnerability import of {} failed: {e}", source.id);
            Err(refusal(StatusCode::INTERNAL_SERVER_ERROR, "storage_error"))
        }
        Err(e) => {
            tracing::warn!("vulnerability file for {} refused: {e}", source.id);
            Err(refusal(StatusCode::UNPROCESSABLE_ENTITY, "bad_format"))
        }
    }
}
