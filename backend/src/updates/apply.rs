// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Part A: download and verification of the package, Admin-approved install (DB backup, previous
//! version kept, atomic swap of `manifest::PAYLOAD_PATHS`, state file `data/updates/state`, restart),
//! the health mark after a good start, and reading the rollback result left by
//! `backend/deploy/omnia-update-guard.sh`.
//!
//! The download is split into fetch (`download`) and verify + stage from a local file
//! (`stage_from_file`), which the import by hand (`super::import`) shares.
//!
//! Folders under `data/updates/`: `downloads/` (packages), `staging/<version>/` (an unpacked,
//! verified package; `<version>.ready` marks it complete), `previous/<from>/` (the payload paths the
//! install replaced, the guard's rollback source), `failed/<to>/` (what the guard moved aside).

pub mod package;
pub mod state;

use super::check;
use super::manifest::{compare_versions, valid_version, Manifest, BINARY_NAME, PAYLOAD_PATHS, PLATFORM, VERSION};
use super::{db, UpdateError, UPDATES_DIR};
use crate::context::AppContext;
use crate::server_msg::Msg;
use crate::threats::NewThreat;
use serde_json::{json, Value};
use sqlx::SqlitePool;
use state::InstallState;
use std::cmp::Ordering;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8};
use std::sync::Mutex;
use std::time::Duration;

pub(super) const DOWNLOADS: &str = "downloads";
const STAGING: &str = "staging";
const PREVIOUS: &str = "previous";
const FAILED: &str = "failed";
/// The process exit code after an install: the service manager starts the new version.
pub const RESTART_EXIT_CODE: i32 = 75;
/// Time for the 202 answer to reach the browser before the process exits.
const RESTART_DELAY: Duration = Duration::from_secs(2);
/// A new version is healthy after answering `/api/status` with its database for this long.
const HEALTHY_AFTER: Duration = Duration::from_secs(60);
const STATUS_POLL: Duration = Duration::from_secs(2);
const STATUS_POLLS: u32 = 150;
/// Free disk needed to download a package: package + unpacked copy + margin.
pub(super) const DISK_FACTOR: u64 = 3;
/// `previous/` versions kept for a rollback by hand.
const KEEP_PREVIOUS: usize = 2;
/// `OMNIA_SELF_UPDATE=on`: Omnia may replace itself without systemd (another service manager
/// restarts it after exit code 75).
pub const SELF_UPDATE_ENV: &str = "OMNIA_SELF_UPDATE";

// ---- one update activity at a time ------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Activity {
    Idle = 0,
    Checking = 1,
    Downloading = 2,
    Installing = 3,
}

static ACTIVITY: AtomicU8 = AtomicU8::new(0);

/// Held while a check, a download or an install runs.
pub struct ActivityGuard(());

impl Drop for ActivityGuard {
    fn drop(&mut self) {
        ACTIVITY.store(Activity::Idle as u8, std::sync::atomic::Ordering::SeqCst);
    }
}

/// The guard, unless another update activity runs.
pub fn try_begin(activity: Activity) -> Option<ActivityGuard> {
    ACTIVITY.compare_exchange(Activity::Idle as u8, activity as u8, std::sync::atomic::Ordering::SeqCst, std::sync::atomic::Ordering::SeqCst).ok().map(|_| ActivityGuard(()))
}

pub fn activity() -> Activity {
    match ACTIVITY.load(std::sync::atomic::Ordering::SeqCst) {
        1 => Activity::Checking,
        2 => Activity::Downloading,
        3 => Activity::Installing,
        _ => Activity::Idle,
    }
}

// ---- test hooks (no route, setting or environment variable reaches them; test env only) -------

static TEST_FREE_SPACE: Mutex<Option<u64>> = Mutex::new(None);
static TEST_PACKAGED: AtomicBool = AtomicBool::new(false);
static RESTART_REQUESTED: AtomicBool = AtomicBool::new(false);

/// Pretends the disk has this much free space (integration tests only).
#[doc(hidden)]
pub fn set_free_space_for_tests(bytes: Option<u64>) {
    *TEST_FREE_SPACE.lock().unwrap_or_else(|e| e.into_inner()) = bytes;
}

/// Pretends this process runs the binary of the project root (integration tests only).
#[doc(hidden)]
pub fn treat_as_packaged_for_tests(on: bool) {
    TEST_PACKAGED.store(on, std::sync::atomic::Ordering::SeqCst);
}

/// True once an install asked for the restart; under the test env the process never exits.
#[doc(hidden)]
pub fn take_restart_request() -> bool {
    RESTART_REQUESTED.swap(false, std::sync::atomic::Ordering::SeqCst)
}

// ---- folders ----------------------------------------------------------------------------------

pub(super) fn updates_dir(root: &Path) -> PathBuf {
    root.join(UPDATES_DIR)
}

pub fn staging_path(root: &Path, version: &str) -> PathBuf {
    updates_dir(root).join(STAGING).join(version)
}

fn ready_marker(root: &Path, version: &str) -> PathBuf {
    updates_dir(root).join(STAGING).join(format!("{version}.ready"))
}

pub fn previous_path(root: &Path, version: &str) -> PathBuf {
    updates_dir(root).join(PREVIOUS).join(version)
}

/// A downloaded and verified package of `version` waits in `staging/`.
pub fn is_ready(root: &Path, version: &str) -> bool {
    valid_version(version) && ready_marker(root, version).is_file() && staging_path(root, version).join(BINARY_NAME).is_file()
}

pub(super) fn free_space(path: &Path) -> Option<u64> {
    if crate::threats::is_test_env() {
        if let Some(bytes) = *TEST_FREE_SPACE.lock().unwrap_or_else(|e| e.into_inner()) {
            return Some(bytes);
        }
    }
    crate::sysmetrics::disk_usage(path.to_str()?).map(|d| d.free as u64)
}

pub(super) fn remove_any(path: &Path) {
    let result = match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => std::fs::remove_dir_all(path),
        Ok(_) => std::fs::remove_file(path),
        Err(_) => return,
    };
    if let Err(e) = result {
        tracing::warn!("Updates: {} not removed: {e}", path.display());
    }
}

// ---- history ----------------------------------------------------------------------------------

/// One finished row of `update_history` (creates the schema).
pub async fn record_history(pool: &SqlitePool, kind: &str, from: &str, to: &str, started_at: &str, result: &str, code: &str, detail: Value) -> Result<i64, sqlx::Error> {
    db::ensure_schema(pool).await?;
    let id = sqlx::query(
        "INSERT INTO update_history (kind, from_version, to_version, started_at, finished_at, result, code, detail_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(kind)
    .bind(from)
    .bind(to)
    .bind(started_at)
    .bind(crate::util_time::now_iso())
    .bind(result)
    .bind(code)
    .bind(detail.to_string())
    .execute(pool)
    .await?
    .last_insert_rowid();
    Ok(id)
}

async fn history_quietly(pool: &SqlitePool, from: &str, to: &str, started_at: &str, result: &str, code: &str) {
    if let Err(e) = record_history(pool, "app", from, to, started_at, result, code, json!({})).await {
        tracing::warn!("Updates: history not recorded: {e}");
    }
}

// ---- download ---------------------------------------------------------------------------------

/// Starts the download of the verified newer `version` in the background (`NoUpdate` when it is
/// not the known newer version, `NotFound` without a package for this platform, `Busy`).
pub async fn start_download(ctx: &AppContext, version: &str) -> Result<(), UpdateError> {
    let manifest = check::latest(&ctx.pool).await.filter(|m| m.version == version).ok_or(UpdateError::NoUpdate)?;
    let size = manifest.asset_for(PLATFORM).ok_or(UpdateError::NotFound)?.size;
    // refused before answering when the disk is already too full (checked again in `download`)
    if free_space(&ctx.settings.project_root).is_some_and(|free| free < size.saturating_mul(DISK_FACTOR)) {
        return Err(UpdateError::DiskFull);
    }
    let guard = try_begin(Activity::Downloading).ok_or(UpdateError::Busy)?;
    let ctx = ctx.clone();
    tokio::spawn(async move {
        let _guard = guard;
        let started_at = crate::util_time::now_iso();
        match download(&ctx, &manifest).await {
            Ok(()) => tracing::info!("Updates: version {} downloaded and verified", manifest.version),
            Err(e) => {
                tracing::warn!("Updates: download of {} failed: {}", manifest.version, e.code());
                history_quietly(&ctx.pool, VERSION, &manifest.version, &started_at, "failed", e.code()).await;
            }
        }
    });
    Ok(())
}

/// Fetch: downloads the package of this platform into `downloads/`, then `stage_from_file` (the
/// caller holds the activity guard).
pub async fn download(ctx: &AppContext, manifest: &Manifest) -> Result<(), UpdateError> {
    let root = ctx.settings.project_root.clone();
    let asset = manifest.asset_for(PLATFORM).ok_or(UpdateError::NotFound)?.clone();
    let url = db::get_setting(&ctx.pool, check::KEY_LATEST_PACKAGE_URL).await.ok().flatten().filter(|u| !u.is_empty()).ok_or(UpdateError::NotFound)?;
    let downloads = downloads_dir(&root)?;
    if free_space(&downloads).is_some_and(|free| free < asset.size.saturating_mul(DISK_FACTOR)) {
        return Err(UpdateError::DiskFull);
    }
    let zip = downloads.join(&asset.file);
    check::client().download(&url, &zip, asset.size).await?;
    stage_from_file(&root, manifest, &zip).await
}

/// `data/updates/downloads/`, created when missing.
pub(super) fn downloads_dir(root: &Path) -> Result<PathBuf, UpdateError> {
    let downloads = updates_dir(root).join(DOWNLOADS);
    std::fs::create_dir_all(&downloads).map_err(|_| UpdateError::DiskFull)?;
    Ok(downloads)
}

fn sha256_of(path: &Path) -> std::io::Result<(u64, String)> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    let mut size: u64 = 0;
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        size += read as u64;
        hasher.update(&buffer[..read]);
    }
    Ok((size, hex::encode(hasher.finalize())))
}

/// Verify and stage, shared by the online download and the import by hand: checks the size and
/// SHA-256 of the local package `zip` against the verified `manifest` (the file is removed when
/// they differ), unpacks it into `staging/<version>/` and marks the version ready.
pub async fn stage_from_file(root: &Path, manifest: &Manifest, zip: &Path) -> Result<(), UpdateError> {
    let asset = manifest.asset_for(PLATFORM).ok_or(UpdateError::NotFound)?.clone();
    let hashed = {
        let zip = zip.to_path_buf();
        tokio::task::spawn_blocking(move || sha256_of(&zip)).await.map_err(|_| UpdateError::BadAnswer)?
    };
    match hashed {
        Ok((size, sha256)) if size == asset.size && sha256 == asset.sha256 => {}
        _ => {
            remove_any(zip);
            return Err(UpdateError::BadChecksum);
        }
    }
    let staging = updates_dir(root).join(STAGING);
    std::fs::create_dir_all(&staging).map_err(|_| UpdateError::DiskFull)?;
    let version = manifest.version.clone();
    remove_any(&ready_marker(root, &version));
    remove_any(&staging_path(root, &version));
    let part = staging.join(format!("{version}.part"));
    remove_any(&part);
    let unpack = {
        let (zip, part) = (zip.to_path_buf(), part.clone());
        tokio::task::spawn_blocking(move || package::extract(&zip, &part)).await.map_err(|_| UpdateError::BadAnswer)?
    };
    if let Err(e) = unpack {
        remove_any(&part);
        return Err(e);
    }
    std::fs::rename(&part, staging_path(root, &version)).map_err(|_| UpdateError::DiskFull)?;
    std::fs::write(ready_marker(root, &version), &asset.sha256).map_err(|_| UpdateError::DiskFull)?;
    cleanup(root, Some(&version));
    Ok(())
}

// ---- can Omnia replace itself here? -----------------------------------------------------------

fn runs_from_project_root(root: &Path) -> bool {
    if crate::threats::is_test_env() && TEST_PACKAGED.load(std::sync::atomic::Ordering::SeqCst) {
        return true;
    }
    let (Ok(exe), Ok(packaged)) = (std::env::current_exe().and_then(|p| p.canonicalize()), root.join(BINARY_NAME).canonicalize()) else { return false };
    exe == packaged
}

fn dir_writable(dir: &Path) -> bool {
    let probe = dir.join(format!(".omnia-write-probe-{}", std::process::id()));
    match std::fs::OpenOptions::new().write(true).create_new(true).open(&probe) {
        Ok(_) => std::fs::remove_file(&probe).is_ok(),
        Err(_) => false,
    }
}

fn payload_writable(root: &Path) -> bool {
    let mut dirs: Vec<PathBuf> = vec![root.to_path_buf(), updates_dir(root)];
    for p in PAYLOAD_PATHS {
        let live = root.join(p.trim_end_matches('/'));
        if let Some(parent) = live.parent() {
            dirs.push(parent.to_path_buf());
        }
        if p.ends_with('/') {
            dirs.push(live);
        }
    }
    dirs.iter().filter(|d| d.is_dir()).all(|d| dir_writable(d))
}

/// Why this installation cannot replace itself (`docker`, `windows_service`, `no_service_manager`,
/// `system_package`, `not_writable`), or `None` when it can.
pub fn manual_reason(root: &Path) -> Option<&'static str> {
    if Path::new("/.dockerenv").exists() {
        return Some("docker");
    }
    if cfg!(windows) {
        return Some("windows_service");
    }
    let self_update = std::env::var(SELF_UPDATE_ENV).is_ok_and(|v| v.trim().eq_ignore_ascii_case("on"));
    let systemd = cfg!(target_os = "linux") && std::env::var_os("INVOCATION_ID").is_some();
    if !(self_update || systemd) {
        return Some("no_service_manager");
    }
    // a system package (/opt/omnia/bin) or a build checkout: the package's binary would not run
    if !runs_from_project_root(root) {
        return Some("system_package");
    }
    if !payload_writable(root) {
        return Some("not_writable");
    }
    None
}

// ---- install ----------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallError {
    Update(UpdateError),
    /// `manual_update_needed` with its reason code.
    Manual(&'static str),
    BackupFailed,
    InstallFailed,
}

impl InstallError {
    pub fn code(self) -> &'static str {
        match self {
            Self::Update(e) => e.code(),
            Self::Manual(_) => UpdateError::ManualUpdateNeeded.code(),
            Self::BackupFailed => "backup_failed",
            Self::InstallFailed => "install_failed",
        }
    }
}

/// The pre-update backup through SQLite's backup API, integrity-checked.
async fn backup_database(ctx: &AppContext, to: &str) -> Result<PathBuf, String> {
    let dir = crate::system_routes::backup_dir(ctx);
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let name = format!("pre_update_{VERSION}_to_{to}_{}.db", chrono::Local::now().format("%Y%m%d_%H%M%S"));
    let path = dir.join(name);
    let _one_at_a_time = crate::backup_routes::BACKUP_LOCK.lock().await;
    crate::sqlite_backup::copy_database(&ctx.settings.db_path, &path).await?;
    let (ok, verdict) = crate::system_routes::verify_sqlite(&path).await;
    if !ok {
        remove_any(&path);
        return Err(verdict);
    }
    Ok(path)
}

fn copy_tree(src: &Path, dst: &Path) -> std::io::Result<()> {
    let meta = std::fs::symlink_metadata(src)?;
    if meta.is_dir() {
        std::fs::create_dir_all(dst)?;
        for entry in std::fs::read_dir(src)? {
            let entry = entry?;
            copy_tree(&entry.path(), &dst.join(entry.file_name()))?;
        }
        Ok(())
    } else if meta.is_file() {
        std::fs::copy(src, dst)?;
        std::fs::File::open(dst)?.sync_all()
    } else {
        Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "special file"))
    }
}

/// Rename, or (another filesystem) copy + fsync + rename, then the source is removed.
fn move_path(src: &Path, dst: &Path) -> std::io::Result<()> {
    if let Some(parent) = dst.parent() {
        std::fs::create_dir_all(parent)?;
    }
    match std::fs::rename(src, dst) {
        Err(e) if e.kind() == std::io::ErrorKind::CrossesDevices => {
            let tmp = dst.with_file_name(format!("{}.omnia-tmp", dst.file_name().and_then(|n| n.to_str()).unwrap_or("payload")));
            remove_any(&tmp);
            copy_tree(src, &tmp)?;
            std::fs::rename(&tmp, dst)?;
            remove_any(src);
            Ok(())
        }
        other => other,
    }
}

/// Puts back what `swap_in` moved (reverse order).
fn undo(moves: &[(PathBuf, PathBuf)]) {
    for (src, dst) in moves.iter().rev() {
        if let Err(e) = move_path(dst, src) {
            tracing::error!("Updates: could not put back {}: {e}", src.display());
        }
    }
}

/// Moves each live payload path to `previous`, then the staged one in. On error everything done
/// is put back. Returns the moves (src, dst) for a later undo.
fn swap_in(root: &Path, staging: &Path, previous: &Path) -> std::io::Result<Vec<(PathBuf, PathBuf)>> {
    let mut done: Vec<(PathBuf, PathBuf)> = Vec::new();
    for p in PAYLOAD_PATHS {
        let rel = p.trim_end_matches('/');
        let staged = staging.join(rel);
        if std::fs::symlink_metadata(&staged).is_err() {
            continue;
        }
        let live = root.join(rel);
        let step = (|| {
            if std::fs::symlink_metadata(&live).is_ok() {
                let kept = previous.join(rel);
                move_path(&live, &kept)?;
                done.push((live.clone(), kept));
            }
            move_path(&staged, &live)?;
            done.push((staged.clone(), live.clone()));
            Ok::<_, std::io::Error>(())
        })();
        if let Err(e) = step {
            undo(&done);
            return Err(e);
        }
    }
    Ok(done)
}

/// Installs the staged `version` (Admin route): DB backup, payload swap, state file. The caller
/// answers 202 and then calls `schedule_restart`. The activity stays `installing` until the exit.
pub async fn install(ctx: &AppContext, version: &str) -> Result<InstallState, InstallError> {
    if !valid_version(version) || compare_versions(version, VERSION) != Ordering::Greater {
        return Err(InstallError::Update(UpdateError::NoUpdate));
    }
    let guard = try_begin(Activity::Installing).ok_or(InstallError::Update(UpdateError::Busy))?;
    let root = ctx.settings.project_root.clone();
    if !is_ready(&root, version) {
        return Err(InstallError::Update(UpdateError::NotReady));
    }
    if let Some(reason) = manual_reason(&root) {
        return Err(InstallError::Manual(reason));
    }
    let started_at = crate::util_time::now_iso();
    let backup = match backup_database(ctx, version).await {
        Ok(path) => path,
        Err(e) => {
            tracing::warn!("Updates: pre-update backup failed: {e}");
            history_quietly(&ctx.pool, VERSION, version, &started_at, "failed", "backup_failed").await;
            return Err(InstallError::BackupFailed);
        }
    };
    let previous = previous_path(&root, VERSION);
    remove_any(&previous);
    let staging = staging_path(&root, version);
    let swapped = {
        let (root, staging, previous) = (root.clone(), staging.clone(), previous.clone());
        tokio::task::spawn_blocking(move || swap_in(&root, &staging, &previous)).await
    };
    let moves = match swapped {
        Ok(Ok(moves)) => moves,
        Ok(Err(e)) => {
            tracing::error!("Updates: install of {version} failed, previous files put back: {e}");
            history_quietly(&ctx.pool, VERSION, version, &started_at, "failed", "install_failed").await;
            return Err(InstallError::InstallFailed);
        }
        Err(_) => return Err(InstallError::InstallFailed),
    };
    let st = InstallState {
        state: state::INSTALLED.into(),
        from: VERSION.into(),
        to: version.into(),
        attempts: 0,
        backup: state::display_path(&root, &backup),
        previous: state::display_path(&root, &previous),
        db: state::display_path(&root, &ctx.settings.db_path),
        started_at: started_at.clone(),
        recorded: false,
    };
    if let Err(e) = state::write(&root, &st) {
        tracing::error!("Updates: state file not written, install of {version} undone: {e}");
        undo(&moves);
        history_quietly(&ctx.pool, VERSION, version, &started_at, "failed", "install_failed").await;
        return Err(InstallError::InstallFailed);
    }
    // the signed files are in place: the integrity check after the restart takes them as the baseline
    crate::integrity::accept_after_update(&ctx.pool, version).await;
    remove_any(&ready_marker(&root, version));
    remove_any(&staging);
    tracing::info!("Updates: version {version} installed over {VERSION}, restarting");
    // `installing` until the process exits
    std::mem::forget(guard);
    Ok(st)
}

/// Exits the process ~2 s after the install answer so the service manager starts the new version.
/// Under the test env the exit is only recorded.
pub fn schedule_restart(ctx: AppContext) {
    tokio::spawn(async move {
        tokio::time::sleep(RESTART_DELAY).await;
        if crate::threats::is_test_env() {
            RESTART_REQUESTED.store(true, std::sync::atomic::Ordering::SeqCst);
            ACTIVITY.store(Activity::Idle as u8, std::sync::atomic::Ordering::SeqCst);
            return;
        }
        ctx.pool.close().await;
        tracing::info!("Updates: exiting with code {RESTART_EXIT_CODE} for the restart");
        std::process::exit(RESTART_EXIT_CODE);
    });
}

// ---- after the restart ------------------------------------------------------------------------

/// Called once at server start: watches a newly installed version until it is healthy, or records
/// a rollback left by the guard (history row and one notification; the state file stays until the
/// Admin dismisses it).
pub async fn on_startup(ctx: &AppContext) {
    let root = ctx.settings.project_root.clone();
    let Some(st) = state::read(&root) else { return };
    match st.state.as_str() {
        state::INSTALLED if st.to == VERSION => {
            if !crate::threats::is_test_env() {
                tokio::spawn(watch_health(ctx.clone()));
            }
        }
        state::INSTALLED => tracing::warn!("Updates: version {} was installed but {VERSION} is running", st.to),
        state::ROLLED_BACK if !st.recorded => record_rollback(ctx, st).await,
        _ => {}
    }
}

fn local_status_url() -> Option<String> {
    let mut addr = crate::config::listen_addr().ok()?;
    if addr.ip().is_unspecified() {
        addr.set_ip(if addr.is_ipv4() { std::net::Ipv4Addr::LOCALHOST.into() } else { std::net::Ipv6Addr::LOCALHOST.into() });
    }
    Some(format!("http://{addr}/api/status"))
}

/// Our own `/api/status` answers with the database connected.
async fn status_ok(client: &reqwest::Client, url: &str) -> bool {
    let Ok(response) = client.get(url).send().await else { return false };
    let Ok(body) = response.json::<Value>().await else { return false };
    body.get("database_connected").and_then(Value::as_bool) == Some(true)
}

async fn watch_health(ctx: AppContext) {
    let Some(url) = local_status_url() else { return };
    let Ok(client) = reqwest::Client::builder().no_proxy().timeout(Duration::from_secs(5)).build() else { return };
    let mut up = false;
    for _ in 0..STATUS_POLLS {
        if status_ok(&client, &url).await {
            up = true;
            break;
        }
        tokio::time::sleep(STATUS_POLL).await;
    }
    if !up {
        tracing::warn!("Updates: the new version does not answer its own status, no health mark");
        return;
    }
    tokio::time::sleep(HEALTHY_AFTER).await;
    if status_ok(&client, &url).await {
        mark_healthy(&ctx).await;
    }
}

/// `installed` → `healthy` for this version, history `ok`, old files cleaned up (the health watch
/// calls it; tests call it directly).
#[doc(hidden)]
pub async fn mark_healthy(ctx: &AppContext) -> bool {
    let root = ctx.settings.project_root.clone();
    let Some(mut st) = state::read(&root) else { return false };
    if st.state != state::INSTALLED || st.to != VERSION {
        return false;
    }
    st.state = state::HEALTHY.into();
    if let Err(e) = state::write(&root, &st) {
        tracing::warn!("Updates: health mark not written: {e}");
        return false;
    }
    history_quietly(&ctx.pool, &st.from, &st.to, &st.started_at, "ok", "").await;
    tracing::info!("Updates: version {VERSION} is healthy");
    cleanup(&root, None);
    true
}

async fn record_rollback(ctx: &AppContext, mut st: InstallState) {
    // the guard put the previous signed files back: accepted like an install
    crate::integrity::accept_after_update(&ctx.pool, VERSION).await;
    history_quietly(&ctx.pool, &st.from, &st.to, &st.started_at, "rolled_back", "").await;
    let threat = NewThreat {
        threat_type: "OMNIA_UPDATE_ROLLED_BACK".into(),
        details: format!("Omnia {} did not start correctly: version {} and its database were put back.", st.to, st.from),
        details_msg: Some(Msg::new("updates.notice.rolled_back").with("from", st.from.as_str()).with("to", st.to.as_str())),
        severity: "HIGH".into(),
        hostname: Some("Omnia".into()),
        scan_finding: true,
        ..Default::default()
    };
    if let Err(e) = ctx.threats.record_threat(threat).await {
        tracing::warn!("Updates: rollback notice not recorded: {e}");
    }
    st.recorded = true;
    if let Err(e) = state::write(&ctx.settings.project_root, &st) {
        tracing::warn!("Updates: rollback mark not written: {e}");
    }
}

/// Clears a `rolled_back` state (the Admin read it): the state file and the moved-aside files go,
/// the history stays. False when there was nothing to dismiss.
pub fn dismiss(root: &Path) -> bool {
    if state::read(root).is_none_or(|s| s.state != state::ROLLED_BACK) {
        return false;
    }
    if let Err(e) = state::remove(root) {
        tracing::warn!("Updates: state file not removed: {e}");
        return false;
    }
    remove_any(&updates_dir(root).join(FAILED));
    true
}

/// Keeps the last `KEEP_PREVIOUS` previous versions (always the one an install in progress needs)
/// and the downloaded/staged files of the running and the `next` version only.
pub fn cleanup(root: &Path, next: Option<&str>) {
    let keep = |v: &str| v == VERSION || Some(v) == next;
    let pending_from = state::read(root).filter(|s| s.state == state::INSTALLED).map(|s| s.from);
    let names = |dir: &Path| -> Vec<String> {
        std::fs::read_dir(dir).map(|it| it.filter_map(|e| e.ok()?.file_name().into_string().ok()).collect()).unwrap_or_default()
    };
    let previous_dir = updates_dir(root).join(PREVIOUS);
    let mut versions: Vec<String> = names(&previous_dir).into_iter().filter(|v| valid_version(v)).collect();
    versions.sort_by(|a, b| compare_versions(b, a));
    for v in versions.iter().skip(KEEP_PREVIOUS) {
        if pending_from.as_deref() != Some(v.as_str()) {
            remove_any(&previous_dir.join(v));
        }
    }
    let staging_dir = updates_dir(root).join(STAGING);
    for name in names(&staging_dir) {
        let base = name.strip_suffix(".ready").or_else(|| name.strip_suffix(".part")).unwrap_or(&name);
        if valid_version(base) && !keep(base) {
            remove_any(&staging_dir.join(&name));
        }
    }
    let downloads_dir = updates_dir(root).join(DOWNLOADS);
    for name in names(&downloads_dir) {
        let version = name.strip_prefix("omnia-").and_then(|n| n.strip_suffix(&format!("-{PLATFORM}.zip")));
        if version.is_some_and(|v| valid_version(v) && !keep(v)) {
            remove_any(&downloads_dir.join(&name));
        }
    }
}

/// The install state shown by the status route.
pub fn state_label(root: &Path, latest: Option<&str>) -> &'static str {
    match activity() {
        Activity::Installing => return "installing",
        Activity::Downloading => return "downloading",
        _ => {}
    }
    match state::read(root).map(|s| s.state) {
        Some(s) if s == state::INSTALLED => return "installed",
        Some(s) if s == state::ROLLED_BACK => return "rolled_back",
        _ => {}
    }
    if latest.is_some_and(|v| is_ready(root, v)) {
        return "ready";
    }
    "idle"
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("omnia-apply-unit-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn swap_moves_and_undo_restores() {
        let root = temp("swap");
        std::fs::write(root.join(BINARY_NAME), b"old").unwrap();
        std::fs::create_dir_all(root.join("frontend")).unwrap();
        std::fs::write(root.join("frontend/index.html"), b"old").unwrap();
        let staging = root.join("stage");
        std::fs::create_dir_all(staging.join("frontend")).unwrap();
        std::fs::write(staging.join(BINARY_NAME), b"new").unwrap();
        std::fs::write(staging.join("frontend/index.html"), b"new").unwrap();
        let previous = root.join("prev");
        let moves = swap_in(&root, &staging, &previous).unwrap();
        assert_eq!(std::fs::read(root.join(BINARY_NAME)).unwrap(), b"new");
        assert_eq!(std::fs::read(previous.join("frontend/index.html")).unwrap(), b"old");
        undo(&moves);
        assert_eq!(std::fs::read(root.join(BINARY_NAME)).unwrap(), b"old");
        assert_eq!(std::fs::read(root.join("frontend/index.html")).unwrap(), b"old");
        assert_eq!(std::fs::read(staging.join(BINARY_NAME)).unwrap(), b"new");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn copy_fallback_copies_trees() {
        let root = temp("copy");
        std::fs::create_dir_all(root.join("a/b")).unwrap();
        std::fs::write(root.join("a/b/c.txt"), b"x").unwrap();
        copy_tree(&root.join("a"), &root.join("z")).unwrap();
        assert_eq!(std::fs::read(root.join("z/b/c.txt")).unwrap(), b"x");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn cleanup_keeps_two_previous_and_current_next() {
        let root = temp("cleanup");
        let u = updates_dir(&root);
        for v in ["0.0.1", "0.0.2", "0.0.3", "not-a-version"] {
            std::fs::create_dir_all(u.join(PREVIOUS).join(v)).unwrap();
        }
        std::fs::create_dir_all(u.join(STAGING).join("0.0.2")).unwrap();
        std::fs::create_dir_all(u.join(STAGING).join("99.0.0")).unwrap();
        std::fs::write(u.join(STAGING).join("99.0.0.ready"), b"x").unwrap();
        std::fs::create_dir_all(u.join(DOWNLOADS)).unwrap();
        std::fs::write(u.join(DOWNLOADS).join(format!("omnia-0.0.2-{PLATFORM}.zip")), b"x").unwrap();
        std::fs::write(u.join(DOWNLOADS).join(format!("omnia-99.0.0-{PLATFORM}.zip")), b"x").unwrap();
        cleanup(&root, Some("99.0.0"));
        assert!(!u.join(PREVIOUS).join("0.0.1").exists());
        assert!(u.join(PREVIOUS).join("0.0.2").exists() && u.join(PREVIOUS).join("0.0.3").exists());
        assert!(u.join(PREVIOUS).join("not-a-version").exists());
        assert!(!u.join(STAGING).join("0.0.2").exists());
        assert!(u.join(STAGING).join("99.0.0").exists() && u.join(STAGING).join("99.0.0.ready").exists());
        assert!(!u.join(DOWNLOADS).join(format!("omnia-0.0.2-{PLATFORM}.zip")).exists());
        assert!(u.join(DOWNLOADS).join(format!("omnia-99.0.0-{PLATFORM}.zip")).exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn activity_is_exclusive() {
        // the only unit test touching the process-wide activity
        let guard = try_begin(Activity::Checking).unwrap();
        assert_eq!(activity(), Activity::Checking);
        assert!(try_begin(Activity::Downloading).is_none());
        drop(guard);
        assert_eq!(activity(), Activity::Idle);
    }

    #[test]
    fn install_errors_have_codes() {
        assert_eq!(InstallError::Manual("docker").code(), "manual_update_needed");
        assert_eq!(InstallError::BackupFailed.code(), "backup_failed");
        assert_eq!(InstallError::Update(UpdateError::NotReady).code(), "not_ready");
    }
}
