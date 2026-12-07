// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 19g part A: a new version imported by hand, for servers without Internet. The Admin
//! uploads the offline bundle `omnia-update-<version>-<platform>.tar` (`bundle`) as the raw request
//! body; it passes the same checks as the online update, then waits in `staging/` for the usual
//! Install step (backup, swap, health check, rollback).
//!
//! `POST /api/updates/import` (Admin, `application/octet-stream`) → 200 `{"status":"ready","version"}`.
//! In this order: declared size, one update activity at a time, free disk; the body is streamed to
//! `data/updates/downloads/` with a cap (largest package + 1 MiB), never held in memory; then the
//! archive structure, the manifest signature (before the manifest is parsed), a valid version newer
//! than the running one, this platform, the package size and SHA-256 and the unpacking, both with
//! `apply::stage_from_file` (the code of the online download). The uploaded file and the package
//! copied out of it are deleted whatever the outcome. Refusals are 4xx (507 for a full disk)
//! `{"detail": code, "code": code, "error": code}`; every outcome but `busy` is a history row with
//! `"source": "import"`.

pub mod bundle;

use super::apply::{self, Activity};
use super::check::{self, KEY_LATEST_JSON, KEY_LATEST_PACKAGE_URL};
use super::manifest::{compare_versions, valid_version, Manifest, MAX_PACKAGE_BYTES, PLATFORM, VERSION};
use super::{db, UpdateError};
use crate::context::AppContext;
use axum::body::Body;
use axum::extract::{ConnectInfo, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use serde_json::{json, Value};
use std::cmp::Ordering;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Mutex;
use tokio::io::AsyncWriteExt;

/// Largest upload: the largest package plus room for the manifest, its signature and the tar headers.
pub const MAX_IMPORT_BYTES: u64 = MAX_PACKAGE_BYTES + 1024 * 1024;
/// The upload while it is checked (one import at a time, removed after each attempt).
const UPLOAD_FILE: &str = "import-upload.tar";

static TEST_MAX_IMPORT: Mutex<Option<u64>> = Mutex::new(None);

/// Lowers the upload cap (integration tests only; ignored outside the test env).
#[doc(hidden)]
pub fn set_max_import_for_tests(bytes: Option<u64>) {
    *TEST_MAX_IMPORT.lock().unwrap_or_else(|e| e.into_inner()) = bytes;
}

fn max_import() -> u64 {
    if crate::threats::is_test_env() {
        if let Some(bytes) = *TEST_MAX_IMPORT.lock().unwrap_or_else(|e| e.into_inner()) {
            return bytes;
        }
    }
    MAX_IMPORT_BYTES
}

pub fn routes() -> Router<AppContext> {
    Router::new().route("/api/updates/import", post(import))
}

/// Why an import was refused (fixed codes, translated by the page as `server_msg.updates.error.<code>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportError {
    Update(UpdateError),
    NotNewer,
    WrongPlatform,
    BadBundle,
}

impl ImportError {
    pub fn code(self) -> &'static str {
        match self {
            // a signed package that does not unpack cleanly is a broken bundle here
            Self::Update(UpdateError::BadAnswer) | Self::BadBundle => "bad_bundle",
            Self::Update(e) => e.code(),
            Self::NotNewer => "not_newer",
            Self::WrongPlatform => "wrong_platform",
        }
    }

    fn status(self) -> StatusCode {
        match self {
            Self::Update(UpdateError::Busy) | Self::NotNewer => StatusCode::CONFLICT,
            Self::Update(UpdateError::TooLarge) => StatusCode::PAYLOAD_TOO_LARGE,
            Self::Update(UpdateError::DiskFull) => StatusCode::INSUFFICIENT_STORAGE,
            Self::WrongPlatform => StatusCode::UNPROCESSABLE_ENTITY,
            _ => StatusCode::BAD_REQUEST,
        }
    }
}

impl From<UpdateError> for ImportError {
    fn from(e: UpdateError) -> Self {
        Self::Update(e)
    }
}

impl From<bundle::BadBundle> for ImportError {
    fn from(_: bundle::BadBundle) -> Self {
        Self::BadBundle
    }
}

/// A file removed when the import ends, whatever the outcome.
struct Removed(PathBuf);

impl Drop for Removed {
    fn drop(&mut self) {
        apply::remove_any(&self.0);
    }
}

fn declared_length(headers: &HeaderMap) -> Option<u64> {
    headers.get(header::CONTENT_LENGTH)?.to_str().ok()?.trim().parse().ok()
}

/// Streams the request body to `dest`, refusing it past `cap` bytes.
async fn receive(mut body: Body, dest: &Path, cap: u64) -> Result<(), ImportError> {
    use http_body::Body as _;
    let mut file = tokio::fs::File::create(dest).await.map_err(|_| UpdateError::DiskFull)?;
    let mut size: u64 = 0;
    while let Some(frame) = std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
        // a client that went away or timed out: the archive is incomplete
        let frame = frame.map_err(|_| ImportError::BadBundle)?;
        let Ok(data) = frame.into_data() else { continue };
        size += data.len() as u64;
        if size > cap {
            return Err(UpdateError::TooLarge.into());
        }
        file.write_all(&data).await.map_err(|_| UpdateError::DiskFull)?;
    }
    file.sync_all().await.map_err(|_| UpdateError::DiskFull)?;
    Ok(())
}

/// The verified manifest of a well-formed bundle (signature first, then the parse).
fn verified_manifest(found: &bundle::Bundle) -> Result<Manifest, ImportError> {
    let signature = std::str::from_utf8(&found.signature).map_err(|_| UpdateError::BadSignature)?;
    if !check::verify_release_signature(&found.manifest, signature) {
        return Err(UpdateError::BadSignature.into());
    }
    // signed: now the manifest may be read; it must name the version it describes
    let version = serde_json::from_slice::<Value>(&found.manifest).ok().and_then(|v| v.get("version")?.as_str().map(str::to_string)).ok_or(UpdateError::BadManifest)?;
    Manifest::parse(&found.manifest, &version).map_err(|_| UpdateError::BadManifest.into())
}

/// The checks after the signature: newer, this platform, the package entry is this platform's.
fn check_target(manifest: &Manifest, found: &bundle::Bundle) -> Result<(), ImportError> {
    if !valid_version(&manifest.version) || compare_versions(&manifest.version, VERSION) != Ordering::Greater {
        return Err(ImportError::NotNewer);
    }
    let asset = manifest.asset_for(PLATFORM).ok_or(ImportError::WrongPlatform)?;
    if found.package_name != asset.file {
        let other_platform = manifest.assets.iter().any(|a| a.file == found.package_name);
        return Err(if other_platform { ImportError::WrongPlatform } else { ImportError::BadBundle });
    }
    if found.package_size != asset.size {
        return Err(UpdateError::BadChecksum.into());
    }
    Ok(())
}

/// The whole import once the guard is held; `version` is filled as soon as the manifest is verified.
async fn run(ctx: &AppContext, body: Body, cap: u64, version: &mut String) -> Result<(), ImportError> {
    let root = ctx.settings.project_root.clone();
    let downloads = apply::downloads_dir(&root)?;
    let upload = Removed(downloads.join(UPLOAD_FILE));
    apply::remove_any(&upload.0);
    receive(body, &upload.0, cap).await?;
    let found = {
        let path = upload.0.clone();
        tokio::task::spawn_blocking(move || bundle::read(&path)).await.map_err(|_| ImportError::BadBundle)??
    };
    let manifest = verified_manifest(&found)?;
    *version = manifest.version.clone();
    check_target(&manifest, &found)?;
    let package = Removed(downloads.join(&found.package_name));
    apply::remove_any(&package.0);
    let copied = {
        let (from, to) = (upload.0.clone(), package.0.clone());
        tokio::task::spawn_blocking(move || bundle::copy_package(&from, &found, &to)).await
    };
    if !matches!(copied, Ok(Ok(()))) {
        return Err(UpdateError::DiskFull.into());
    }
    // the upload is no longer needed: free its space before unpacking
    drop(upload);
    apply::stage_from_file(&root, &manifest, &package.0).await?;
    remember(ctx, &manifest).await;
    Ok(())
}

/// The imported version becomes the known newer one, so the status shows it ready to install.
async fn remember(ctx: &AppContext, manifest: &Manifest) {
    let same = check::latest(&ctx.pool).await.is_some_and(|known| known.version == manifest.version);
    let stored = async {
        let text = serde_json::to_string(manifest).unwrap_or_default();
        db::set_setting(&ctx.pool, KEY_LATEST_JSON, &text).await?;
        if !same {
            // the online download address of another version does not apply
            db::set_setting(&ctx.pool, KEY_LATEST_PACKAGE_URL, "").await?;
        }
        Ok::<_, sqlx::Error>(())
    };
    if let Err(e) = stored.await {
        tracing::warn!("Updates: imported version not stored as the known one: {e}");
    }
}

/// Checks that need no body: declared size, the activity guard, the free disk.
fn admit(ctx: &AppContext, headers: &HeaderMap, cap: u64) -> Result<apply::ActivityGuard, ImportError> {
    let declared = declared_length(headers);
    if declared.is_some_and(|n| n > cap) {
        return Err(UpdateError::TooLarge.into());
    }
    let guard = apply::try_begin(Activity::Downloading).ok_or(UpdateError::Busy)?;
    let needed = declared.unwrap_or(cap).saturating_mul(apply::DISK_FACTOR);
    if apply::free_space(&ctx.settings.project_root).is_some_and(|free| free < needed) {
        return Err(UpdateError::DiskFull.into());
    }
    Ok(guard)
}

fn refusal(e: ImportError) -> Response {
    let code = e.code();
    (e.status(), Json(json!({ "detail": code, "code": code, "error": code }))).into_response()
}

async fn record(ctx: &AppContext, to: &str, started_at: &str, result: &str, code: &str) {
    if let Err(e) = apply::record_history(&ctx.pool, "app", VERSION, to, started_at, result, code, json!({ "source": "import" })).await {
        tracing::warn!("Updates: import history not recorded: {e}");
    }
}

async fn import(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Body) -> Response {
    let started_at = crate::util_time::now_iso();
    let cap = max_import();
    let mut version = String::new();
    let outcome = match admit(&ctx, &headers, cap) {
        Ok(_guard) => run(&ctx, body, cap, &mut version).await,
        Err(e) => Err(e),
    };
    let path = "/api/updates/import";
    match outcome {
        Ok(()) => {
            record(&ctx, &version, &started_at, "verified", "").await;
            let note = format!("Update {version} imported from a file and verified");
            crate::vuln::routes::audit(&ctx, peer, &headers, path, "UPDATE_IMPORTED", &note).await;
            tracing::info!("Updates: version {version} imported from a file and verified");
            Json(json!({ "status": "ready", "version": version })).into_response()
        }
        Err(e) => {
            if e != ImportError::Update(UpdateError::Busy) {
                record(&ctx, &version, &started_at, "failed", e.code()).await;
            }
            let note = format!("Update import refused: {}", e.code());
            crate::vuln::routes::audit(&ctx, peer, &headers, path, "UPDATE_IMPORT_REFUSED", &note).await;
            tracing::warn!("Updates: import refused: {}", e.code());
            refusal(e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_and_statuses_are_fixed() {
        assert_eq!(ImportError::NotNewer.code(), "not_newer");
        assert_eq!(ImportError::WrongPlatform.code(), "wrong_platform");
        assert_eq!(ImportError::BadBundle.code(), "bad_bundle");
        assert_eq!(ImportError::Update(UpdateError::BadAnswer).code(), "bad_bundle");
        assert_eq!(ImportError::Update(UpdateError::BadSignature).code(), "bad_signature");
        assert_eq!(ImportError::Update(UpdateError::TooLarge).status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(ImportError::Update(UpdateError::Busy).status(), StatusCode::CONFLICT);
        assert_eq!(MAX_IMPORT_BYTES, MAX_PACKAGE_BYTES + 1024 * 1024);
    }
}
