// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Installing a rules release (`rules-YYYY.MM`): rules manifest + signature verified, bundle
//! downloaded (size and SHA-256 as the manifest says), bundle signature verified, decoded in memory
//! within the limits, test-compiled by the malware engine, and only then put in place atomically
//! (the old one kept as `previous.bundle`). Every outcome but "no update" is one `rules` row of
//! `update_history` (a failure repeated by the daily check is recorded once).

use super::{current_path, format, signature_path, verify_release_signature, PREVIOUS_BUNDLE, RULES_DATA_DIR};
use crate::context::AppContext;
use crate::housekeeping::{insert_history, HistoryRow};
use crate::updates::http::Client;
use crate::updates::manifest::{compare_versions, RulesManifest, MAX_MANIFEST_BYTES, RULES_MANIFEST_FILE, SIGNATURE_SUFFIX};
use crate::updates::releases::Release;
use crate::updates::{db, UpdateError};
use serde_json::json;
use std::collections::BTreeSet;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

/// Largest `.sig` file read (a base64 Ed25519 signature is 88 characters).
pub const BUNDLE_SIGNATURE_MAX_BYTES: usize = crate::updates::signing::MAX_SIGNATURE_BYTES;
pub(super) const INCOMING: &str = "incoming.bundle";

static INSTALLING: AtomicBool = AtomicBool::new(false);

pub(super) struct Running;

impl Drop for Running {
    fn drop(&mut self) {
        INSTALLING.store(false, Ordering::SeqCst);
    }
}

pub(super) fn now() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

/// The installed bundle's version ("" for the built-in rules).
fn installed_version(root: &Path) -> String {
    super::load_installed(root).ok().flatten().map(|i| i.header.version).unwrap_or_default()
}

/// Downloads, verifies, test-compiles and installs the rules bundle of `release`; returns the
/// installed version. `NoUpdate` when it is not newer than the installed bundle, `Busy` while
/// another install runs.
pub async fn install_from_release(ctx: &AppContext, client: &Client, release: &Release) -> Result<String, UpdateError> {
    let tag_version = release.rules_version().ok_or(UpdateError::BadManifest)?.to_string();
    let _running = begin()?;
    let root = ctx.settings.project_root.clone();
    let from = installed_version_of(&root).await;
    if !from.is_empty() && compare_versions(&tag_version, &from).is_le() {
        return Err(UpdateError::NoUpdate);
    }
    let started_at = now();
    let result = install(ctx, client, release, &tag_version, &root).await;
    finish(ctx, Attempt { from: &from, version: &tag_version, started_at: &started_at, source: "release" }, result).await
}

/// Marks the one rules install running (`Busy` when another one is); cleared on drop.
pub(super) fn begin() -> Result<Running, UpdateError> {
    if INSTALLING.swap(true, Ordering::SeqCst) {
        return Err(UpdateError::Busy);
    }
    Ok(Running)
}

/// The installed bundle's version, read off the async runtime ("" for the built-in rules).
pub(super) async fn installed_version_of(root: &Path) -> String {
    let root = root.to_path_buf();
    tokio::task::spawn_blocking(move || installed_version(&root)).await.unwrap_or_default()
}

/// What one install attempt was, for its history row.
pub(super) struct Attempt<'a> {
    pub from: &'a str,
    pub version: &'a str,
    pub started_at: &'a str,
    /// `release` (downloaded) or `import` (a file uploaded by the Admin).
    pub source: &'a str,
}

/// Records the history row of an attempt and logs it; returns the installed version.
pub(super) async fn finish(ctx: &AppContext, attempt: Attempt<'_>, result: Result<InstalledRules, UpdateError>) -> Result<String, UpdateError> {
    let (outcome, code, to) = match &result {
        Ok(rules) => ("ok", "", rules.version.clone()),
        // an imported bundle that does not decode or compile is `bad_bundle` (its refusal code)
        Err(UpdateError::BadAnswer) if attempt.source == "import" => ("failed", "bad_bundle", attempt.version.to_string()),
        Err(e) => ("failed", e.code(), attempt.version.to_string()),
    };
    let mut detail = match &result {
        Ok(r) => json!({ "rules": r.rules, "files": r.files }),
        Err(_) => json!({}),
    };
    if attempt.source != "release" {
        detail["source"] = json!(attempt.source);
    }
    let row = HistoryRow { kind: "rules", from_version: attempt.from, to_version: &to, started_at: attempt.started_at, result: outcome, code, detail: &detail };
    if let Err(e) = record(ctx, row).await {
        tracing::warn!("Rules bundle: history not recorded: {e}");
    }
    match result {
        Ok(r) => {
            tracing::info!("Rules bundle {} installed ({} rules, {}).", r.version, r.rules, attempt.source);
            Ok(r.version)
        }
        Err(e) => {
            tracing::warn!("Rules bundle {} not installed ({}): {}", attempt.version, attempt.source, e.code());
            Err(e)
        }
    }
}

pub(super) struct InstalledRules {
    version: String,
    rules: usize,
    files: usize,
}

/// One history row; a failure equal to the last row (same version and code) is not repeated.
async fn record(ctx: &AppContext, row: HistoryRow<'_>) -> Result<(), sqlx::Error> {
    db::ensure_schema(&ctx.pool).await?;
    if row.result == "failed" {
        let last: Option<(String, String, String)> =
            sqlx::query_as("SELECT to_version, result, code FROM update_history WHERE kind = 'rules' ORDER BY id DESC LIMIT 1").fetch_optional(&ctx.pool).await?;
        if last.is_some_and(|(v, r, c)| v == row.to_version && r == row.result && c == row.code) {
            return Ok(());
        }
    }
    insert_history(&ctx.pool, row).await
}

fn asset_url<'a>(release: &'a Release, name: &str) -> Result<&'a str, UpdateError> {
    release.asset(name).map(|a| a.url.as_str()).ok_or(UpdateError::NotFound)
}

async fn get_signature(client: &Client, url: &str) -> Result<String, UpdateError> {
    let small = client.get_small(url, "application/octet-stream", BUNDLE_SIGNATURE_MAX_BYTES).await?;
    String::from_utf8(small.body).map_err(|_| UpdateError::BadSignature)
}

async fn install(ctx: &AppContext, client: &Client, release: &Release, tag_version: &str, root: &Path) -> Result<InstalledRules, UpdateError> {
    // 1. the rules manifest, trusted only after its signature verified
    let manifest_url = asset_url(release, RULES_MANIFEST_FILE)?;
    let manifest_sig_url = asset_url(release, &format!("{RULES_MANIFEST_FILE}{SIGNATURE_SUFFIX}"))?;
    let manifest_bytes = client.get_small(manifest_url, "application/octet-stream", MAX_MANIFEST_BYTES).await?.body;
    let manifest_sig = get_signature(client, manifest_sig_url).await?;
    if !verify_release_signature(&manifest_bytes, &manifest_sig) {
        return Err(UpdateError::BadSignature);
    }
    let manifest = RulesManifest::parse(&manifest_bytes, tag_version).map_err(|_| UpdateError::BadManifest)?;

    // 2. the bundle, as large and with the hash the manifest says
    let bundle_url = asset_url(release, &manifest.file)?;
    let bundle_sig_url = asset_url(release, &format!("{}{SIGNATURE_SUFFIX}", manifest.file))?;
    let dir = root.join(RULES_DATA_DIR);
    tokio::fs::create_dir_all(&dir).await.map_err(|_| UpdateError::DiskFull)?;
    let incoming = dir.join(INCOMING);
    let downloaded = client.download(bundle_url, &incoming, format::MAX_BUNDLE_BYTES).await?;
    let checked = async {
        if downloaded.size != manifest.size || downloaded.sha256 != manifest.sha256 {
            return Err(UpdateError::BadChecksum);
        }
        let bytes = tokio::fs::read(&incoming).await.map_err(|_| UpdateError::BadAnswer)?;
        let signature = get_signature(client, bundle_sig_url).await?;
        if !verify_release_signature(&bytes, &signature) {
            return Err(UpdateError::BadSignature);
        }
        Ok((bytes, signature))
    }
    .await;
    let (bytes, signature) = match checked {
        Ok(ok) => ok,
        Err(e) => {
            let _ = tokio::fs::remove_file(&incoming).await;
            return Err(e);
        }
    };

    // 3. decoded in memory within the limits, compiled, then switched
    let expected: BTreeSet<String> = manifest.sources.iter().cloned().collect();
    check_compile_and_switch(ctx, root, bytes, signature, manifest.version.clone(), Some(expected)).await
}

/// The last steps of every install, from `incoming.bundle` whose signature verified (`bytes`):
/// decoded in memory within the limits (version and, when given, sources as expected), test-compiled
/// by the malware engine, then switched into place. `incoming.bundle` is removed on failure.
pub(super) async fn check_compile_and_switch(
    ctx: &AppContext,
    root: &Path,
    bytes: Vec<u8>,
    signature: String,
    version: String,
    sources: Option<BTreeSet<String>>,
) -> Result<InstalledRules, UpdateError> {
    let engine = crate::malware_engine::engine(ctx);
    let incoming = root.join(RULES_DATA_DIR).join(INCOMING);
    let root = root.to_path_buf();
    let result = tokio::task::spawn_blocking(move || {
        let (header, files) = check_bundle(&bytes, &version, sources.as_ref())?;
        let rules = engine
            .switch_to_bundle(&bytes, || switch_files(&root, &signature))
            .map_err(|e| {
                tracing::warn!("Rules bundle {version} refused: {e}");
                UpdateError::BadAnswer
            })?;
        Ok(InstalledRules { version: header.version, rules, files })
    })
    .await
    .unwrap_or(Err(UpdateError::BadAnswer));
    if result.is_err() {
        let _ = tokio::fs::remove_file(&incoming).await;
    }
    result
}

/// The bundle decodes within the limits and says what the manifest says (`sources`: none to compare
/// for an imported bundle, which comes without a manifest).
fn check_bundle(bytes: &[u8], version: &str, sources: Option<&BTreeSet<String>>) -> Result<(format::Header, usize), UpdateError> {
    let header = format::for_each_entry(bytes, |_, _| Ok(())).map_err(|e| {
        tracing::warn!("Rules bundle {version} refused: {e}");
        UpdateError::BadAnswer
    })?;
    if header.version != version || sources.is_some_and(|s| header.sources.iter().cloned().collect::<BTreeSet<_>>() != *s) {
        return Err(UpdateError::BadAnswer);
    }
    let files = header.files;
    Ok((header, files))
}

fn write_synced(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let mut file = std::fs::File::create(path)?;
    file.write_all(data)?;
    file.sync_all()
}

fn rename_if_present(from: &Path, to: &Path) -> std::io::Result<()> {
    match std::fs::rename(from, to) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

/// `incoming.bundle` → `current.bundle` (+ `.sig`), the current pair kept as `previous.bundle`.
/// Renames within one folder; an interrupted switch leaves a pair whose signature does not match,
/// which the engine refuses (built-in rules) until the next install.
fn switch_files(root: &Path, signature: &str) -> std::io::Result<()> {
    let current = current_path(root);
    let previous: PathBuf = root.join(RULES_DATA_DIR).join(PREVIOUS_BUNDLE);
    let incoming = root.join(RULES_DATA_DIR).join(INCOMING);
    let sig_tmp = root.join(RULES_DATA_DIR).join(format!("{INCOMING}{SIGNATURE_SUFFIX}.tmp"));
    write_synced(&sig_tmp, signature.trim().as_bytes())?;
    rename_if_present(&current, &previous)?;
    rename_if_present(&signature_path(&current), &signature_path(&previous))?;
    std::fs::rename(&incoming, &current)?;
    std::fs::rename(&sig_tmp, signature_path(&current))?;
    Ok(())
}
