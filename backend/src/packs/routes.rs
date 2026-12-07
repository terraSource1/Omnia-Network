// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The customisation pack routes (session 19g), Admin only like every `/api/updates/` route.
//!
//! - `POST /api/updates/packs/import`: raw body (`application/octet-stream`), the one
//!   `.omnia-pack` file (tar of `pack` and `pack.sig`, `transport`), streamed to `data/packs/.uploads/` with a 10 MiB cap and always deleted after use
//!   -> `{"status":"installed","pack_id","version","contents","encrypted"}`
//! - `GET /api/updates/packs` -> `{"packs":[{"pack_id","version","label","installed_at","contents","encrypted"}]}`
//! - `DELETE /api/updates/packs/:pack_id` -> `{"status":"removed"}`
//! - `GET /api/updates/packs/installation-key` -> `{"public_key","fingerprint"}` (never the private key)
//!
//! Refusals: 4xx/5xx `{"detail": code, "code": code, "error": code}` (plus `"entry"` for an entry
//! refusal), codes in `packs::ERROR_CODES`.

use super::install::{self, MAX_UPLOAD_BYTES, MIN_FREE_BYTES, UPLOADS_DIR};
use super::{envelope, PackError};
use crate::context::AppContext;
use axum::body::Body;
use axum::extract::{ConnectInfo, Path as UrlPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use http_body::Body as _;
use rand::RngCore;
use serde_json::json;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use tokio::io::AsyncWriteExt;

pub fn routes() -> Router<AppContext> {
    Router::new()
        .route("/api/updates/packs", get(list))
        .route("/api/updates/packs/import", post(import))
        .route("/api/updates/packs/installation-key", get(installation_key))
        .route("/api/updates/packs/:pack_id", delete(remove))
}

fn status_of(e: &PackError) -> StatusCode {
    match e {
        PackError::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
        PackError::DiskFull => StatusCode::INSUFFICIENT_STORAGE,
        PackError::Busy | PackError::NotNewer => StatusCode::CONFLICT,
        PackError::NotFound => StatusCode::NOT_FOUND,
        PackError::InstallFailed | PackError::Storage => StatusCode::INTERNAL_SERVER_ERROR,
        _ => StatusCode::BAD_REQUEST,
    }
}

pub fn refusal(e: &PackError) -> Response {
    let code = e.code();
    let mut body = json!({ "detail": code, "code": code, "error": code });
    if let Some(entry) = e.entry() {
        body["entry"] = json!(entry);
    }
    (status_of(e), Json(body)).into_response()
}

async fn audit(ctx: &AppContext, peer: SocketAddr, headers: &HeaderMap, path: &str, action: &str, text: &str) {
    crate::vuln::routes::audit(ctx, peer, headers, path, action, text).await;
}

/// An upload file, deleted when dropped (whatever the outcome).
struct Upload(PathBuf);

impl Drop for Upload {
    fn drop(&mut self) {
        if let Err(e) = std::fs::remove_file(&self.0) {
            if e.kind() != std::io::ErrorKind::NotFound {
                tracing::warn!("Customisation pack: upload {} not removed: {e}", self.0.display());
            }
        }
    }
}

/// Streams the body to a new file under `dir`, never more than `cap` bytes, never in memory.
async fn receive(mut body: Body, dir: &Path, cap: u64) -> Result<Upload, PackError> {
    tokio::fs::create_dir_all(dir).await.map_err(|_| PackError::Storage)?;
    let mut name = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut name);
    let upload = Upload(dir.join(format!("{}.upload", hex::encode(name))));
    let mut file = tokio::fs::File::create(&upload.0).await.map_err(|_| PackError::Storage)?;
    let mut written: u64 = 0;
    while let Some(frame) = std::future::poll_fn(|cx| std::pin::Pin::new(&mut body).poll_frame(cx)).await {
        let frame = frame.map_err(|_| PackError::BadBundle)?;
        let Ok(chunk) = frame.into_data() else { continue };
        written += chunk.len() as u64;
        if written > cap {
            return Err(PackError::TooLarge);
        }
        file.write_all(&chunk).await.map_err(|_| PackError::DiskFull)?;
    }
    file.flush().await.map_err(|_| PackError::DiskFull)?;
    if written == 0 {
        return Err(PackError::BadBundle);
    }
    Ok(upload)
}

async fn import(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Body) -> Response {
    let Some(_guard) = install::try_begin() else { return refusal(&PackError::Busy) };
    let root = ctx.settings.project_root.clone();
    let packs = install::packs_dir(&root);
    if std::fs::create_dir_all(&packs).is_err() {
        return refusal(&PackError::Storage);
    }
    if install::free_space(&packs).is_some_and(|free| free < MIN_FREE_BYTES) {
        return refusal(&PackError::DiskFull);
    }
    let declared = headers.get(axum::http::header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()?.parse::<u64>().ok());
    if declared.is_some_and(|n| n > MAX_UPLOAD_BYTES) {
        return refusal(&PackError::TooLarge);
    }
    let upload = match receive(body, &packs.join(UPLOADS_DIR), MAX_UPLOAD_BYTES).await {
        Ok(upload) => upload,
        Err(e) => return refusal(&e),
    };
    let outcome = install::install_upload(&ctx, &upload.0).await;
    drop(upload);
    match outcome {
        Ok(record) => {
            let text = format!("Customisation pack {} {} installed (encrypted: {})", record.pack_id, record.version, record.encrypted);
            audit(&ctx, peer, &headers, "/api/updates/packs/import", "UPDATE_PACK_INSTALLED", &text).await;
            Json(json!({ "status": "installed", "pack_id": record.pack_id, "version": record.version, "contents": record.contents, "encrypted": record.encrypted }))
                .into_response()
        }
        Err(e) => {
            audit(&ctx, peer, &headers, "/api/updates/packs/import", "UPDATE_PACK_REFUSED", &format!("Customisation pack refused: {}", e.code())).await;
            refusal(&e)
        }
    }
}

async fn list(State(ctx): State<AppContext>) -> Response {
    let root = ctx.settings.project_root.clone();
    let records = tokio::task::spawn_blocking(move || install::list(&root)).await.unwrap_or_default();
    Json(json!({ "packs": records.iter().map(install::Record::public_json).collect::<Vec<_>>() })).into_response()
}

async fn remove(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, UrlPath(pack_id): UrlPath<String>) -> Response {
    let Some(_guard) = install::try_begin() else { return refusal(&PackError::Busy) };
    match install::remove(&ctx, &pack_id).await {
        Ok(record) => {
            let text = format!("Customisation pack {} {} removed", record.pack_id, record.version);
            audit(&ctx, peer, &headers, "/api/updates/packs", "UPDATE_PACK_REMOVED", &text).await;
            Json(json!({ "status": "removed" })).into_response()
        }
        Err(e) => refusal(&e),
    }
}

async fn installation_key(State(ctx): State<AppContext>) -> Response {
    match envelope::installation_public_key(&ctx.pool).await {
        Ok(public) => Json(json!({ "public_key": STANDARD.encode(public), "fingerprint": envelope::fingerprint(&public) })).into_response(),
        Err(e) => {
            tracing::warn!("Customisation pack: installation key not available: {e}");
            refusal(&PackError::Storage)
        }
    }
}
