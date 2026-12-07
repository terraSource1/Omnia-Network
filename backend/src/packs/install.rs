// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Installing, listing and removing customisation packs.
//!
//! Order of the checks on an imported file: the tar (`bad_bundle`), the release signature over the
//! file as received, in the pack domain (`bad_signature`), then for an encrypted pack the recipient
//! (`pack_wrong_installation`) and the decryption (`pack_decrypt_failed`), then the format
//! (`bad_pack`), every entry (`pack_entry_not_allowed`, `pack_entry_invalid`) and the version
//! (`not_newer`: never the same or an older version of an installed pack).
//!
//! On disk, per pack: `data/packs/<pack_id>/installed.json` (the record: what it is and what it
//! brought), `<version>/` (its entries) and `before/` (the branding files it replaced). An upgrade
//! takes a snapshot of everything the old and new versions touch, undoes the old version, applies
//! the new one and writes the record; any failure restores the snapshot and keeps the old version.
//! Removing undoes what the pack brought, except what someone changed since.

use super::format::{self, entry_kind, EntryKind, Header};
use super::{envelope, transport, validate, PackError, PACKS_DIR};
use crate::branding::{CUSTOM_LOGO, CUSTOM_LOGO_WEBP, THEME_FILE};
use crate::context::AppContext;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;
use std::cmp::Ordering;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::Mutex;

const RECORD_FILE: &str = "installed.json";
const BEFORE_DIR: &str = "before";
const BEFORE_NEW_DIR: &str = "before.new";
/// Where uploads are streamed (a name no pack id can take).
pub const UPLOADS_DIR: &str = ".uploads";
/// Largest upload: the largest pack plus its signature and the tar framing.
pub const MAX_UPLOAD_BYTES: u64 = format::MAX_PACK_BYTES + 64 * 1024;
/// Free space needed before an upload starts (upload, unpacked copy, branding copies).
pub const MIN_FREE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_RECORD_BYTES: u64 = 256 * 1024;
const LOGO_ACTIVE_KEY: &str = "custom_logo_active";
const BRANDING_FILES: [&str; 3] = [CUSTOM_LOGO, CUSTOM_LOGO_WEBP, THEME_FILE];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FileChange {
    /// File name in `data/branding/`.
    pub name: String,
    /// A copy of the file it replaced is in `before/`.
    pub before: bool,
    /// SHA-256 of the file as the pack left it (`None`: no file).
    pub after_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SettingChange {
    pub key: String,
    pub before: Option<String>,
    pub after: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Brought {
    pub files: Vec<FileChange>,
    pub settings: Vec<SettingChange>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Record {
    pub pack_id: String,
    pub version: String,
    pub label: String,
    pub created_at: String,
    pub installed_at: String,
    pub contents: Vec<String>,
    pub encrypted: bool,
    pub brought: Brought,
}

impl Record {
    /// The answer of the list route (what each pack brought: its entries).
    pub fn public_json(&self) -> Value {
        json!({ "pack_id": self.pack_id, "version": self.version, "label": self.label, "installed_at": self.installed_at,
                "contents": self.contents, "encrypted": self.encrypted })
    }
}

// ---- one pack change at a time ----------------------------------------------------------------

static BUSY: AtomicBool = AtomicBool::new(false);

pub struct Guard(());

impl Drop for Guard {
    fn drop(&mut self) {
        BUSY.store(false, AtomicOrdering::SeqCst);
    }
}

/// The guard, unless a pack change or an update activity runs.
pub fn try_begin() -> Option<Guard> {
    if crate::updates::apply::activity() != crate::updates::apply::Activity::Idle {
        return None;
    }
    BUSY.compare_exchange(false, true, AtomicOrdering::SeqCst, AtomicOrdering::SeqCst).ok().map(|_| Guard(()))
}

static TEST_FREE_SPACE: Mutex<Option<u64>> = Mutex::new(None);

/// Pretends the disk has this much free space (integration tests only; ignored outside them).
#[doc(hidden)]
pub fn set_free_space_for_tests(bytes: Option<u64>) {
    *TEST_FREE_SPACE.lock().unwrap_or_else(|e| e.into_inner()) = bytes;
}

pub fn free_space(path: &Path) -> Option<u64> {
    if crate::threats::is_test_env() {
        if let Some(bytes) = *TEST_FREE_SPACE.lock().unwrap_or_else(|e| e.into_inner()) {
            return Some(bytes);
        }
    }
    crate::sysmetrics::disk_usage(path.to_str()?).map(|d| d.free as u64)
}

// ---- folders and records ----------------------------------------------------------------------

pub fn packs_dir(root: &Path) -> PathBuf {
    root.join(PACKS_DIR)
}

fn pack_dir(root: &Path, pack_id: &str) -> PathBuf {
    packs_dir(root).join(pack_id)
}

fn branding_dir(root: &Path) -> PathBuf {
    root.join(crate::branding::DIR)
}

fn now() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

fn io_failed(what: &str, e: impl std::fmt::Display) -> PackError {
    tracing::warn!("Customisation pack: {what}: {e}");
    PackError::InstallFailed
}

fn read_record(root: &Path, pack_id: &str) -> Option<Record> {
    let path = pack_dir(root, pack_id).join(RECORD_FILE);
    let meta = std::fs::metadata(&path).ok()?;
    if !meta.is_file() || meta.len() > MAX_RECORD_BYTES {
        return None;
    }
    let record: Record = serde_json::from_slice(&std::fs::read(&path).ok()?).ok()?;
    (record.pack_id == pack_id && crate::updates::manifest::valid_version(&record.version)).then_some(record)
}

fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut tmp = path.as_os_str().to_os_string();
    tmp.push(".tmp");
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, path)
}

fn write_record(root: &Path, record: &Record) -> Result<(), PackError> {
    let bytes = serde_json::to_vec_pretty(record).map_err(|e| io_failed("record not encoded", e))?;
    write_atomic(&pack_dir(root, &record.pack_id).join(RECORD_FILE), &bytes).map_err(|e| io_failed("record not written", e))
}

/// The installed packs, by id.
pub fn list(root: &Path) -> Vec<Record> {
    let Ok(dirs) = std::fs::read_dir(packs_dir(root)) else { return Vec::new() };
    let mut ids: Vec<String> = dirs.flatten().map(|d| d.file_name().to_string_lossy().into_owned()).filter(|n| format::valid_pack_id(n)).collect();
    ids.sort();
    ids.iter().filter_map(|id| read_record(root, id)).collect()
}

fn remove_any(path: &Path) {
    let result = match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => std::fs::remove_dir_all(path),
        Ok(_) => std::fs::remove_file(path),
        Err(_) => return,
    };
    if let Err(e) = result {
        tracing::warn!("Customisation pack: {} not removed: {e}", path.display());
    }
}

fn sha256_of(path: &Path) -> Option<String> {
    std::fs::read(path).ok().map(|b| hex::encode(Sha256::digest(b)))
}

// ---- settings ---------------------------------------------------------------------------------

async fn get_setting(pool: &SqlitePool, key: &str) -> Result<Option<String>, PackError> {
    let row: Option<(String,)> = sqlx::query_as("SELECT value FROM system_settings WHERE key = ?").bind(key).fetch_optional(pool).await.map_err(|_| PackError::Storage)?;
    Ok(row.map(|(v,)| v))
}

async fn put_setting(pool: &SqlitePool, key: &str, value: Option<&str>) -> Result<(), PackError> {
    let query = match value {
        Some(v) => sqlx::query("INSERT INTO system_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value").bind(key).bind(v),
        None => sqlx::query("DELETE FROM system_settings WHERE key = ?").bind(key),
    };
    query.execute(pool).await.map(|_| ()).map_err(|e| io_failed("setting not written", e))
}

// ---- snapshot (rollback) ----------------------------------------------------------------------

/// Everything a change may touch, as it was before: the branding files and the settings.
struct Snapshot {
    files: Vec<(PathBuf, Option<Vec<u8>>)>,
    settings: Vec<(String, Option<String>)>,
}

impl Snapshot {
    async fn take(pool: &SqlitePool, root: &Path, records: &[&Record], new_settings: &[(String, String)]) -> Result<Self, PackError> {
        let dir = branding_dir(root);
        let files = BRANDING_FILES.iter().map(|n| (dir.join(n), std::fs::read(dir.join(n)).ok())).collect();
        let mut keys: Vec<String> = vec![LOGO_ACTIVE_KEY.to_string()];
        keys.extend(records.iter().flat_map(|r| r.brought.settings.iter().map(|c| c.key.clone())));
        keys.extend(new_settings.iter().map(|(k, _)| k.clone()));
        keys.sort();
        keys.dedup();
        let mut settings = Vec::with_capacity(keys.len());
        for key in keys {
            let value = get_setting(pool, &key).await?;
            settings.push((key, value));
        }
        Ok(Self { files, settings })
    }

    async fn restore(self, pool: &SqlitePool) {
        for (path, content) in self.files {
            let result = match content {
                Some(bytes) => write_atomic(&path, &bytes),
                None if path.exists() => std::fs::remove_file(&path),
                None => Ok(()),
            };
            if let Err(e) = result {
                tracing::error!("Customisation pack rollback: {} not restored: {e}", path.display());
            }
        }
        for (key, value) in self.settings {
            if put_setting(pool, &key, value.as_deref()).await.is_err() {
                tracing::error!("Customisation pack rollback: setting {key} not restored");
            }
        }
    }
}

// ---- apply and undo ---------------------------------------------------------------------------

/// Copies the branding file `name` into `before` when it exists; true when copied.
fn save_before(root: &Path, before: &Path, name: &str) -> Result<bool, PackError> {
    let current = branding_dir(root).join(name);
    if !current.is_file() {
        return Ok(false);
    }
    std::fs::create_dir_all(before).map_err(|e| io_failed("before copy", e))?;
    std::fs::copy(&current, before.join(name)).map(|_| true).map_err(|e| io_failed("before copy", e))
}

async fn apply_entries(ctx: &AppContext, root: &Path, pack_id: &str, entries: &[(String, Vec<u8>)], settings: &[(String, String)]) -> Result<Brought, PackError> {
    let before = pack_dir(root, pack_id).join(BEFORE_NEW_DIR);
    remove_any(&before);
    let dir = branding_dir(root);
    let mut brought = Brought::default();
    for (path, bytes) in entries {
        match entry_kind(path) {
            Some(EntryKind::Logo) => {
                let saved = [save_before(root, &before, CUSTOM_LOGO)?, save_before(root, &before, CUSTOM_LOGO_WEBP)?];
                let active_before = get_setting(&ctx.pool, LOGO_ACTIVE_KEY).await?;
                ctx.branding.install_logo(&ctx.pool, bytes).await.map_err(|e| io_failed("logo not written", e))?;
                for (name, saved) in [CUSTOM_LOGO, CUSTOM_LOGO_WEBP].into_iter().zip(saved) {
                    brought.files.push(FileChange { name: name.into(), before: saved, after_sha256: sha256_of(&dir.join(name)) });
                }
                brought.settings.push(SettingChange { key: LOGO_ACTIVE_KEY.into(), before: active_before, after: "1".into() });
            }
            Some(EntryKind::Theme) => {
                let saved = save_before(root, &before, THEME_FILE)?;
                write_atomic(&dir.join(THEME_FILE), bytes).map_err(|e| io_failed("theme not written", e))?;
                brought.files.push(FileChange { name: THEME_FILE.into(), before: saved, after_sha256: sha256_of(&dir.join(THEME_FILE)) });
            }
            // the templates and rules are read from the pack folder (`reload`); settings below
            _ => {}
        }
    }
    for (key, value) in settings {
        let previous = get_setting(&ctx.pool, key).await?;
        put_setting(&ctx.pool, key, Some(value)).await?;
        brought.settings.push(SettingChange { key: key.clone(), before: previous, after: value.clone() });
    }
    Ok(brought)
}

/// Puts back what `record` brought, except what changed since it was applied.
async fn undo(pool: &SqlitePool, root: &Path, record: &Record) -> Result<(), PackError> {
    let dir = branding_dir(root);
    let before = pack_dir(root, &record.pack_id).join(BEFORE_DIR);
    for change in &record.brought.files {
        if !BRANDING_FILES.contains(&change.name.as_str()) {
            continue;
        }
        let target = dir.join(&change.name);
        if sha256_of(&target) != change.after_sha256 {
            tracing::info!("Customisation pack {}: {} changed since, kept", record.pack_id, change.name);
            continue;
        }
        let result = if change.before {
            std::fs::read(before.join(&change.name)).and_then(|bytes| write_atomic(&target, &bytes))
        } else if target.exists() {
            std::fs::remove_file(&target)
        } else {
            Ok(())
        };
        result.map_err(|e| io_failed("branding not restored", e))?;
    }
    for change in record.brought.settings.iter().rev() {
        if get_setting(pool, &change.key).await?.as_deref() != Some(change.after.as_str()) {
            tracing::info!("Customisation pack {}: setting {} changed since, kept", record.pack_id, change.key);
            continue;
        }
        put_setting(pool, &change.key, change.before.as_deref()).await?;
    }
    Ok(())
}

fn write_entries(root: &Path, header: &Header, entries: &[(String, Vec<u8>)]) -> Result<PathBuf, PackError> {
    let target = pack_dir(root, &header.pack_id).join(&header.version);
    let partial = pack_dir(root, &header.pack_id).join(format!("{}.partial", header.version));
    remove_any(&partial);
    remove_any(&target);
    for (path, bytes) in entries {
        // the path passed `entry_kind`: fixed folders, plain names, no `..`
        let file = partial.join(path);
        if let Some(parent) = file.parent() {
            std::fs::create_dir_all(parent).map_err(|e| io_failed("unpack", e))?;
        }
        std::fs::write(&file, bytes).map_err(|e| io_failed("unpack", e))?;
    }
    std::fs::rename(&partial, &target).map_err(|e| io_failed("unpack", e))?;
    Ok(target)
}

// ---- install ----------------------------------------------------------------------------------

fn read_capped(path: &Path) -> Result<Vec<u8>, PackError> {
    let meta = std::fs::metadata(path).map_err(|_| PackError::BadBundle)?;
    if meta.len() > MAX_UPLOAD_BYTES {
        return Err(PackError::TooLarge);
    }
    std::fs::read(path).map_err(|_| PackError::BadBundle)
}

/// The signed pack file of an upload (tar + signature checked), and whether it is encrypted.
pub fn signed_pack_of(upload: &Path) -> Result<(Vec<u8>, bool), PackError> {
    let bytes = read_capped(upload)?;
    let (pack, signature) = transport::unbundle(&bytes)?;
    drop(bytes);
    if !crate::updates::signing::verify_pack_signature(&pack, &signature) {
        return Err(PackError::BadSignature);
    }
    let encrypted = envelope::is_envelope(&pack);
    Ok((pack, encrypted))
}

async fn blocking<T: Send + 'static>(job: impl FnOnce() -> Result<T, PackError> + Send + 'static) -> Result<T, PackError> {
    tokio::task::spawn_blocking(job).await.map_err(|e| io_failed("check task", e))?
}

/// Installs the pack of an uploaded file (the caller deletes the file whatever the outcome).
pub async fn install_upload(ctx: &AppContext, upload: &Path) -> Result<Record, PackError> {
    let root = ctx.settings.project_root.clone();
    let path = upload.to_path_buf();
    let (pack, encrypted) = blocking(move || signed_pack_of(&path)).await?;
    let plain = if encrypted { envelope::open_for_installation(&ctx.pool, pack).await? } else { pack };
    let check_root = root.clone();
    let (header, entries, settings) = blocking(move || {
        let (header, entries) = format::decode(&plain)?;
        let settings = validate::validate_entries(&check_root, &entries)?;
        Ok((header, entries, settings))
    })
    .await?;
    let previous = read_record(&root, &header.pack_id);
    if let Some(prev) = &previous {
        if crate::updates::manifest::compare_versions(&header.version, &prev.version) != Ordering::Greater {
            return Err(PackError::NotNewer);
        }
    }
    // a removed pack cannot come back older than the newest version ever installed (replay)
    if let Some(highest) = highest_installed(&root, &header.pack_id) {
        if crate::updates::manifest::compare_versions(&header.version, &highest) == Ordering::Less {
            return Err(PackError::NotNewer);
        }
    }
    let (pack_id, version) = (header.pack_id.clone(), header.version.clone());
    let record = apply_new(ctx, &root, header, &entries, &settings, encrypted, previous).await?;
    note_installed(&root, &pack_id, &version);
    Ok(record)
}

/// The newest version of each pack id ever installed, kept after a removal
/// (`data/packs/.highest.json`: a name no pack id can take).
const HIGHEST_FILE: &str = ".highest.json";

fn highest_installed(root: &Path, pack_id: &str) -> Option<String> {
    let bytes = std::fs::read(packs_dir(root).join(HIGHEST_FILE)).ok()?;
    let map: std::collections::BTreeMap<String, String> = serde_json::from_slice(&bytes).ok()?;
    map.get(pack_id).cloned()
}

fn note_installed(root: &Path, pack_id: &str, version: &str) {
    let path = packs_dir(root).join(HIGHEST_FILE);
    let mut map: std::collections::BTreeMap<String, String> = std::fs::read(&path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    let newer = map.get(pack_id).is_none_or(|old| crate::updates::manifest::compare_versions(version, old) == Ordering::Greater);
    if newer {
        map.insert(pack_id.to_string(), version.to_string());
        let written = serde_json::to_vec_pretty(&map).map_err(std::io::Error::other).and_then(|b| write_atomic(&path, &b));
        if let Err(e) = written {
            tracing::warn!("packs: newest installed version of {pack_id} not recorded: {e}");
        }
    }
}

async fn apply_new(
    ctx: &AppContext,
    root: &Path,
    header: Header,
    entries: &[(String, Vec<u8>)],
    settings: &[(String, String)],
    encrypted: bool,
    previous: Option<Record>,
) -> Result<Record, PackError> {
    let dir = pack_dir(root, &header.pack_id);
    let version_dir = write_entries(root, &header, entries)?;
    let snapshot = Snapshot::take(&ctx.pool, root, &previous.iter().collect::<Vec<_>>(), settings).await?;
    let result = async {
        if let Some(prev) = &previous {
            undo(&ctx.pool, root, prev).await?;
        }
        let brought = apply_entries(ctx, root, &header.pack_id, entries, settings).await?;
        let record = Record {
            pack_id: header.pack_id.clone(),
            version: header.version.clone(),
            label: header.label.clone(),
            created_at: header.created_at.clone(),
            installed_at: now(),
            contents: header.contents.clone(),
            encrypted,
            brought,
        };
        write_record(root, &record)?;
        Ok(record)
    }
    .await;
    match result {
        Ok(record) => {
            remove_any(&dir.join(BEFORE_DIR));
            if dir.join(BEFORE_NEW_DIR).exists() {
                if let Err(e) = std::fs::rename(dir.join(BEFORE_NEW_DIR), dir.join(BEFORE_DIR)) {
                    tracing::warn!("Customisation pack {}: before copies not kept: {e}", record.pack_id);
                }
            }
            if let Some(prev) = &previous {
                remove_any(&dir.join(&prev.version));
            }
            reload(root);
            Ok(record)
        }
        Err(e) => {
            snapshot.restore(&ctx.pool).await;
            remove_any(&version_dir);
            remove_any(&dir.join(BEFORE_NEW_DIR));
            if previous.is_none() {
                remove_any(&dir);
            }
            reload(root);
            tracing::warn!("Customisation pack {} {}: not installed ({e}); previous state kept", header.pack_id, header.version);
            Err(match e {
                PackError::Storage => PackError::Storage,
                _ => PackError::InstallFailed,
            })
        }
    }
}

/// Removes an installed pack with what it brought (except what changed since).
pub async fn remove(ctx: &AppContext, pack_id: &str) -> Result<Record, PackError> {
    if !format::valid_pack_id(pack_id) {
        return Err(PackError::InvalidInput);
    }
    let root = ctx.settings.project_root.clone();
    let record = read_record(&root, pack_id).ok_or(PackError::NotFound)?;
    let snapshot = Snapshot::take(&ctx.pool, &root, &[&record], &[]).await?;
    let dir = pack_dir(&root, pack_id);
    let undone = match undo(&ctx.pool, &root, &record).await {
        Ok(()) => std::fs::remove_file(dir.join(RECORD_FILE)).map_err(|e| io_failed("record not removed", e)),
        Err(e) => Err(e),
    };
    if let Err(e) = undone {
        snapshot.restore(&ctx.pool).await;
        return Err(e);
    }
    remove_any(&dir);
    reload(&root);
    Ok(record)
}

// ---- what the installed packs bring to the rest of Omnia --------------------------------------

/// Puts the templates and rules of every installed pack in use (SNMP templates, recognition rules,
/// tailored sector templates). Entries are checked again; one that no longer passes is skipped.
pub fn reload(root: &Path) {
    use crate::sector_templates::{parse_pack_template, Sector};
    let mut snmp = Vec::new();
    let mut rules = Vec::new();
    let mut sectors: Vec<(Sector, crate::sector_templates::Template)> = Vec::new();
    for record in list(root) {
        let dir = pack_dir(root, &record.pack_id).join(&record.version);
        for path in &record.contents {
            let Some(kind) = entry_kind(path) else { continue };
            if !matches!(kind, EntryKind::SnmpTemplate | EntryKind::Recognition | EntryKind::SectorTemplate) {
                continue;
            }
            let Ok(bytes) = std::fs::read(dir.join(path)) else {
                tracing::warn!("Customisation pack {}: {path} missing", record.pack_id);
                continue;
            };
            let skipped = |reason: &str| tracing::warn!("Customisation pack {}: {path} not used ({reason})", record.pack_id);
            match kind {
                EntryKind::SnmpTemplate => {
                    use crate::snmp::templates::{parse_template, sha256_hex};
                    match parse_template(&bytes, sha256_hex(&bytes)) {
                        Ok(t) => snmp.push(t),
                        Err(reason) => skipped(reason),
                    }
                }
                EntryKind::Recognition => match crate::iot::pack_rules::compile(&bytes) {
                    Ok(list) => rules.extend(list.into_iter().map(|mut r| {
                        r.id = format!("{}/{}", record.pack_id, r.id);
                        r
                    })),
                    Err(reason) => skipped(reason),
                },
                _ => {
                    let key = path.trim_start_matches("sector_templates/").trim_end_matches(".json");
                    match Sector::from_key(key).map(|s| (s, parse_pack_template(s, &bytes))) {
                        Some((sector, Ok(t))) => {
                            sectors.retain(|(s, _)| *s != sector);
                            sectors.push((sector, t));
                        }
                        Some((_, Err(reason))) => skipped(&reason),
                        None => skipped("unknown_sector"),
                    }
                }
            }
        }
    }
    crate::snmp::templates::set_pack_templates(root, snmp);
    crate::iot::pack_rules::set_active(rules);
    crate::sector_templates::set_pack_templates(sectors);
}

/// At startup: removes leftover uploads and puts the installed packs in use.
pub fn on_startup(root: &Path) {
    remove_any(&packs_dir(root).join(UPLOADS_DIR));
    reload(root);
}
