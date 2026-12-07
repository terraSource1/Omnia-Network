// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Part A: the vault. Each uploaded version is stored encrypted at rest under
//! `data/shield/vault/<agent_id>/`, with a manifest (path → SHA-256, size) signed by the Omnia
//! Ed25519 key (`endpoint_signing`). Contract: spec §Vault.
//!
//! Honest limit: the key that seals the archives sits on this host (`data/keys/secret.key`), and
//! root or the service account can read an unpacked version while it runs. What the vault
//! guarantees is encryption at rest and integrity: any change is detected.

pub mod archive;

use super::audit_chain;
use crate::config::Settings;
use crate::context::AppContext;
pub use archive::{ArchiveError as VaultError, FileEntry};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;
use std::io::Write;
use std::path::{Path, PathBuf};

pub const MANIFEST_FORMAT: &str = "omnia-shield-manifest-1";
/// Versions kept per agent; older inactive ones are pruned after an upload.
pub const MAX_VERSIONS: usize = 10;
/// Longest version note.
pub const MAX_NOTE_CHARS: usize = 500;

/// Decrypting or sealing an archive holds it in memory (up to 50 MB): one at a time keeps the
/// server inside its RAM budget.
static HEAVY: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

/// A version unpacked for one run.
#[derive(Debug, Clone)]
pub struct Materialized {
    /// The read-only application folder (`dest/app`).
    pub app_dir: PathBuf,
    pub manifest_json: String,
    pub manifest_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub format: String,
    pub agent_id: i64,
    pub version_no: i64,
    pub files: Vec<FileEntry>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct VersionRow {
    pub id: i64,
    pub agent_id: i64,
    pub version_no: i64,
    pub archive_file: String,
    pub manifest_json: String,
    pub manifest_sha256: String,
    pub signature_hex: String,
    pub size_bytes: i64,
    pub file_count: i64,
    pub note: String,
    pub created_at: String,
    pub created_by: String,
}

impl VersionRow {
    pub fn to_json(&self, current_version_id: Option<i64>) -> serde_json::Value {
        json!({
            "id": self.id, "version_no": self.version_no, "created_at": self.created_at, "created_by": self.created_by,
            "size_bytes": self.size_bytes, "file_count": self.file_count, "note": self.note,
            "manifest_sha256": self.manifest_sha256, "active": current_version_id == Some(self.id),
        })
    }
}

/// `data/shield` under the project root (runtime folders stay there, `OMNIA_PROJECT_ROOT`).
pub fn shield_dir(settings: &Settings) -> PathBuf {
    settings.project_root.join("data").join("shield")
}

pub fn vault_dir(settings: &Settings, agent_id: i64) -> PathBuf {
    shield_dir(settings).join("vault").join(agent_id.to_string())
}

/// The folder of one run (part B creates it): `app/`, `work/`, `run.log`.
pub fn run_dir(settings: &Settings, agent_id: i64, run_id: i64) -> PathBuf {
    shield_dir(settings).join("run").join(agent_id.to_string()).join(run_id.to_string())
}

fn blob_name(version_no: i64) -> String {
    format!("v{version_no}.bin")
}

fn private_dir(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(path)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(path)
}

fn private_file(path: &Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    options.open(path)
}

/// A new owner-only file in the agent's vault folder for an upload being received.
pub fn upload_temp(settings: &Settings, agent_id: i64) -> std::io::Result<(PathBuf, std::fs::File)> {
    let dir = vault_dir(settings, agent_id);
    private_dir(&dir)?;
    let path = dir.join(format!("upload-{}.part", hex::encode(rand::random::<[u8; 8]>())));
    let file = private_file(&path)?;
    Ok((path, file))
}

fn manifest_text(manifest: &Manifest) -> String {
    serde_json::to_string(manifest).expect("a manifest always serialises")
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub async fn load_version(pool: &SqlitePool, agent_id: i64, version_id: i64) -> Result<Option<VersionRow>, sqlx::Error> {
    sqlx::query_as("SELECT * FROM shield_versions WHERE id = ? AND agent_id = ?").bind(version_id).bind(agent_id).fetch_optional(pool).await
}

pub async fn list_versions(pool: &SqlitePool, agent_id: i64) -> Result<Vec<VersionRow>, sqlx::Error> {
    sqlx::query_as("SELECT * FROM shield_versions WHERE agent_id = ? ORDER BY version_no DESC").bind(agent_id).fetch_all(pool).await
}

/// The stored manifest, after checking its SHA-256, the Ed25519 signature and that it names this
/// agent and version. Any failure means the vault row was changed.
pub fn check_manifest(project_root: &Path, row: &VersionRow) -> Result<Manifest, &'static str> {
    if sha256_hex(row.manifest_json.as_bytes()) != row.manifest_sha256 {
        return Err("manifest_hash_mismatch");
    }
    let key = crate::endpoint_signing::load_or_create(project_root).map_err(|e| {
        tracing::error!("Agent Shield: signing key unavailable: {e}");
        "signing_key_unavailable"
    })?;
    let public = crate::endpoint_signing::public_key_hex(&key);
    let signature = hex::decode(row.signature_hex.trim()).map_err(|_| "manifest_signature_invalid")?;
    if !crate::endpoint_signing::verify(&public, row.manifest_json.as_bytes(), &signature) {
        return Err("manifest_signature_invalid");
    }
    let manifest: Manifest = serde_json::from_str(&row.manifest_json).map_err(|_| "manifest_invalid")?;
    if manifest.format != MANIFEST_FORMAT || manifest.agent_id != row.agent_id || manifest.version_no != row.version_no {
        return Err("manifest_invalid");
    }
    Ok(manifest)
}

/// Checks, hashes, signs and seals an uploaded archive (`upload` is removed in every case),
/// stores it as the agent's next version and makes it the current one.
pub async fn store_upload(ctx: &AppContext, agent_id: i64, upload: &Path, note: &str, actor: &str) -> Result<VersionRow, VaultError> {
    let result = store_upload_inner(ctx, agent_id, upload, note, actor).await;
    let _ = std::fs::remove_file(upload);
    result
}

fn internal(detail: impl std::fmt::Display) -> VaultError {
    VaultError { code: "vault_write_failed", detail: detail.to_string() }
}

async fn store_upload_inner(ctx: &AppContext, agent_id: i64, upload: &Path, note: &str, actor: &str) -> Result<VersionRow, VaultError> {
    let _permit = HEAVY.acquire().await.map_err(internal)?;
    let path = upload.to_path_buf();
    let files = tokio::task::spawn_blocking(move || {
        let file = std::fs::File::open(&path).map_err(internal)?;
        let len = file.metadata().map_err(internal)?.len();
        archive::scan(std::io::BufReader::new(file), len, &archive::LIMITS, None)
    })
    .await
    .map_err(internal)??;

    let pool = &ctx.pool;
    let (next,): (i64,) =
        sqlx::query_as("SELECT COALESCE(MAX(version_no), 0) + 1 FROM shield_versions WHERE agent_id = ?").bind(agent_id).fetch_one(pool).await.map_err(internal)?;
    let manifest = Manifest { format: MANIFEST_FORMAT.into(), agent_id, version_no: next, files };
    let manifest_json = manifest_text(&manifest);
    let key = crate::endpoint_signing::load_or_create(&ctx.settings.project_root).map_err(internal)?;
    let signature_hex = hex::encode(crate::endpoint_signing::sign(&key, manifest_json.as_bytes()));
    let manifest_sha256 = sha256_hex(manifest_json.as_bytes());

    let blob = vault_dir(&ctx.settings, agent_id).join(blob_name(next));
    let (source, target) = (upload.to_path_buf(), blob.clone());
    let size_bytes = tokio::task::spawn_blocking(move || write_sealed(&source, &target)).await.map_err(internal)?.map_err(internal)?;

    let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let inserted = async {
        let mut tx = pool.begin().await?;
        let id = sqlx::query(
            "INSERT INTO shield_versions (agent_id, version_no, archive_file, manifest_json, manifest_sha256, signature_hex, size_bytes, file_count, note, created_at, created_by) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(agent_id)
        .bind(next)
        .bind(blob_name(next))
        .bind(&manifest_json)
        .bind(&manifest_sha256)
        .bind(&signature_hex)
        .bind(size_bytes as i64)
        .bind(manifest.files.len() as i64)
        .bind(note)
        .bind(&now)
        .bind(actor)
        .execute(&mut *tx)
        .await?
        .last_insert_rowid();
        sqlx::query("UPDATE shield_agents SET current_version_id = ?, updated_at = ? WHERE id = ?").bind(id).bind(&now).bind(agent_id).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok::<i64, sqlx::Error>(id)
    }
    .await;
    let id = match inserted {
        Ok(id) => id,
        Err(e) => {
            let _ = std::fs::remove_file(&blob);
            return Err(internal(e));
        }
    };
    let detail = json!({"version_no": next, "files": manifest.files.len(), "size_bytes": size_bytes, "manifest_sha256": manifest_sha256});
    if let Err(e) = audit_chain::record(pool, Some(agent_id), "version_uploaded", actor, &detail).await {
        tracing::error!("Agent Shield audit not written: {e}");
    }
    if let Err(e) = prune(ctx, agent_id, actor).await {
        tracing::warn!("Agent Shield: old versions of agent {agent_id} not pruned: {e}");
    }
    load_version(pool, agent_id, id).await.map_err(internal)?.ok_or_else(|| internal("version vanished"))
}

/// Seals `source` into `target` (written to a temporary file, flushed, then renamed).
fn write_sealed(source: &Path, target: &Path) -> std::io::Result<u64> {
    let plain = std::fs::read(source)?;
    let size = plain.len() as u64;
    let sealed = crate::secret_box::seal_bytes(plain);
    let temp = target.with_extension(format!("bin.{}.tmp", hex::encode(rand::random::<[u8; 4]>())));
    let written = (|| {
        let mut file = private_file(&temp)?;
        file.write_all(&sealed)?;
        file.sync_all()?;
        std::fs::rename(&temp, target)
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    written.map(|()| size)
}

/// Removes the versions beyond `MAX_VERSIONS`, oldest first, never the current one or one a run
/// still uses.
async fn prune(ctx: &AppContext, agent_id: i64, actor: &str) -> Result<(), sqlx::Error> {
    let pool = &ctx.pool;
    let rows: Vec<(i64, i64)> = sqlx::query_as("SELECT id, version_no FROM shield_versions WHERE agent_id = ? ORDER BY version_no DESC").bind(agent_id).fetch_all(pool).await?;
    if rows.len() <= MAX_VERSIONS {
        return Ok(());
    }
    let keep: Vec<i64> = sqlx::query_as::<_, (i64,)>(
        "SELECT current_version_id FROM shield_agents WHERE id = ? AND current_version_id IS NOT NULL \
         UNION SELECT version_id FROM shield_runs WHERE agent_id = ? AND stopped_at IS NULL",
    )
    .bind(agent_id)
    .bind(agent_id)
    .fetch_all(pool)
    .await?
    .into_iter()
    .map(|(id,)| id)
    .collect();
    let mut pruned = Vec::new();
    for (id, version_no) in rows.into_iter().skip(MAX_VERSIONS) {
        if keep.contains(&id) {
            continue;
        }
        sqlx::query("DELETE FROM shield_versions WHERE id = ?").bind(id).execute(pool).await?;
        let _ = std::fs::remove_file(vault_dir(&ctx.settings, agent_id).join(blob_name(version_no)));
        pruned.push(version_no);
    }
    if !pruned.is_empty() {
        audit_chain::record(pool, Some(agent_id), "versions_pruned", actor, &json!({"version_nos": pruned})).await?;
    }
    Ok(())
}

/// Removes every vault and run file of a deleted agent.
pub fn remove_agent_files(settings: &Settings, agent_id: i64) -> std::io::Result<()> {
    archive::remove_tree(&vault_dir(settings, agent_id))?;
    archive::remove_tree(&shield_dir(settings).join("run").join(agent_id.to_string()))
}

/// Decrypts the sealed archive of `row` and checks every entry against the signed manifest,
/// extracting into `dest` when given. The error is a stable code.
fn unpack(settings: &Settings, row: &VersionRow, manifest: &Manifest, dest: Option<&Path>) -> Result<(), &'static str> {
    let blob = vault_dir(settings, row.agent_id).join(blob_name(row.version_no));
    let sealed = match std::fs::read(&blob) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err("vault_blob_missing"),
        Err(e) => {
            tracing::error!("Agent Shield: {} not readable: {e}", blob.display());
            return Err("vault_read_failed");
        }
    };
    let plain = crate::secret_box::open_bytes(sealed).map_err(|_| "vault_decrypt_failed")?;
    let len = plain.len() as u64;
    let files = archive::scan(std::io::Cursor::new(plain), len, &archive::LIMITS, dest).map_err(|e| {
        tracing::warn!("Agent Shield: stored version {} of agent {} refused: {} {}", row.version_no, row.agent_id, e.code, e.detail);
        if e.code == "vault_write_failed" { "vault_write_failed" } else { "vault_content_mismatch" }
    })?;
    if files != manifest.files {
        return Err("vault_content_mismatch");
    }
    Ok(())
}

/// Errors that mean the stored version was changed (as opposed to a disk or key problem).
pub fn is_tamper(code: &str) -> bool {
    matches!(
        code,
        "manifest_hash_mismatch" | "manifest_signature_invalid" | "manifest_invalid" | "vault_blob_missing" | "vault_decrypt_failed" | "vault_content_mismatch"
    )
}

/// Decrypts and unpacks `version_id` of `agent_id` into `dest/app`, verifies it against the signed
/// manifest, and makes it read-only. `dest` is created by the caller (part B) and must be empty.
/// A version that fails its checks is reported as tampered (`integrity::report_failure`).
pub async fn materialize(ctx: &AppContext, agent_id: i64, version_id: i64, dest: &Path) -> Result<Materialized, String> {
    let row = load_version(&ctx.pool, agent_id, version_id).await.map_err(|e| format!("database: {e}"))?.ok_or("version_not_found")?;
    match std::fs::read_dir(dest).map(|mut entries| entries.next().is_none()) {
        Ok(true) => {}
        Ok(false) => return Err("dest_not_empty".into()),
        Err(_) => return Err("dest_missing".into()),
    }
    let result = async {
        let manifest = check_manifest(&ctx.settings.project_root, &row)?;
        let _permit = HEAVY.acquire().await.map_err(|_| "vault_busy")?;
        let (settings, row, app) = (ctx.settings.clone(), row.clone(), dest.join("app"));
        tokio::task::spawn_blocking(move || {
            private_dir(&app).map_err(|_| "vault_write_failed")?;
            let unpacked = unpack(&settings, &row, &manifest, Some(&app)).and_then(|()| archive::seal_tree(&app, &manifest.files).map_err(|_| "vault_write_failed"));
            if unpacked.is_err() {
                let _ = archive::remove_tree(&app);
            }
            unpacked.map(|()| app)
        })
        .await
        .map_err(|_| "vault_write_failed")?
    }
    .await;
    match result {
        Ok(app_dir) => Ok(Materialized { app_dir, manifest_json: row.manifest_json, manifest_sha256: row.manifest_sha256 }),
        Err(code) => {
            if is_tamper(code) {
                super::integrity::report_failure(ctx, agent_id, "vault", code, false).await;
            }
            Err(code.to_string())
        }
    }
}

/// Checks the stored version without unpacking it to disk: signature, decryption and every
/// file against the manifest.
pub async fn verify_stored(ctx: &AppContext, agent_id: i64, version_id: i64) -> Result<(), &'static str> {
    let row = load_version(&ctx.pool, agent_id, version_id).await.map_err(|_| "database_error")?.ok_or("version_not_found")?;
    let manifest = check_manifest(&ctx.settings.project_root, &row)?;
    let _permit = HEAVY.acquire().await.map_err(|_| "vault_busy")?;
    let settings = ctx.settings.clone();
    tokio::task::spawn_blocking(move || unpack(&settings, &row, &manifest, None)).await.map_err(|_| "vault_read_failed")?
}

/// Re-hashes `app_dir` against the manifest: `Ok(())` when every file matches and nothing was
/// added, removed or changed; `Err` names the first difference.
pub fn verify_dir(manifest_json: &str, app_dir: &Path) -> Result<(), String> {
    use std::collections::{HashMap, HashSet};
    let manifest: Manifest = serde_json::from_str(manifest_json).map_err(|_| "manifest_invalid".to_string())?;
    let mut expected: HashMap<&str, &FileEntry> = HashMap::new();
    let mut dirs: HashSet<&str> = HashSet::new();
    for file in &manifest.files {
        archive::check_path(&file.path).map_err(|_| "manifest_invalid".to_string())?;
        expected.insert(file.path.as_str(), file);
        let mut prefix = file.path.as_str();
        while let Some((parent, _)) = prefix.rsplit_once('/') {
            dirs.insert(parent);
            prefix = parent;
        }
    }
    let root_meta = std::fs::symlink_metadata(app_dir).map_err(|_| "app_dir_missing".to_string())?;
    if !root_meta.is_dir() {
        return Err("app_dir_missing".into());
    }
    let limit = expected.len() + dirs.len();
    let mut seen = 0usize;
    let mut stack = vec![String::new()];
    while let Some(rel) = stack.pop() {
        let dir = if rel.is_empty() { app_dir.to_path_buf() } else { app_dir.join(&rel) };
        let entries = std::fs::read_dir(&dir).map_err(|_| format!("unreadable: {}", shown(&rel)))?;
        for entry in entries {
            let entry = entry.map_err(|_| format!("unreadable: {}", shown(&rel)))?;
            let name = entry.file_name().into_string().map_err(|_| format!("added: {}/?", shown(&rel)))?;
            let path = if rel.is_empty() { name } else { format!("{rel}/{name}") };
            seen += 1;
            if seen > limit {
                return Err(format!("added: {}", shown(&path)));
            }
            let meta = std::fs::symlink_metadata(entry.path()).map_err(|_| format!("unreadable: {}", shown(&path)))?;
            if meta.is_dir() {
                if !dirs.contains(path.as_str()) {
                    return Err(format!("added: {}", shown(&path)));
                }
                stack.push(path);
                continue;
            }
            let Some(file) = expected.get(path.as_str()) else { return Err(format!("added: {}", shown(&path))) };
            if !meta.is_file() || meta.len() != file.size {
                return Err(format!("changed: {}", shown(&path)));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if (meta.permissions().mode() & 0o111 != 0) != file.exec {
                    return Err(format!("changed: {}", shown(&path)));
                }
            }
            if hash_file(&entry.path()).ok().as_deref() != Some(file.sha256.as_str()) {
                return Err(format!("changed: {}", shown(&path)));
            }
        }
    }
    if seen != limit {
        let missing = manifest.files.iter().find(|f| std::fs::symlink_metadata(app_dir.join(&f.path)).is_err()).map_or("?", |f| f.path.as_str());
        return Err(format!("removed: {}", shown(missing)));
    }
    Ok(())
}

/// A path for a message: at most 200 characters.
fn shown(path: &str) -> String {
    path.chars().take(200).collect()
}

fn hash_file(path: &Path) -> std::io::Result<String> {
    use std::io::Read;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = options.open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            return Ok(hex::encode(hasher.finalize()));
        }
        hasher.update(&buffer[..n]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree(tag: &str, files: &[(&str, &[u8], bool)]) -> (PathBuf, String) {
        let dir = std::env::temp_dir().join(format!("omnia-shield-verify-{tag}-{}-{}", std::process::id(), rand::random::<u32>()));
        let mut entries = Vec::new();
        for (path, data, exec) in files {
            let target = dir.join(path);
            std::fs::create_dir_all(target.parent().unwrap()).unwrap();
            std::fs::write(&target, data).unwrap();
            entries.push(FileEntry { path: path.to_string(), sha256: sha256_hex(data), size: data.len() as u64, exec: *exec });
        }
        entries.sort_by(|a, b| a.path.cmp(&b.path));
        archive::seal_tree(&dir, &entries).unwrap();
        let manifest = Manifest { format: MANIFEST_FORMAT.into(), agent_id: 1, version_no: 1, files: entries };
        (dir, manifest_text(&manifest))
    }

    #[cfg(unix)]
    fn writable(path: &Path) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn verify_dir_finds_changed_added_and_removed_files() {
        use std::os::unix::fs::PermissionsExt;
        let files: &[(&str, &[u8], bool)] = &[("main.py", b"print('hi')\n", false), ("bin/run", b"#!/bin/sh\n", true), ("a/b/c.txt", b"deep", false)];
        let (dir, manifest) = tree("ok", files);
        assert!(manifest.starts_with(r#"{"format":"omnia-shield-manifest-1","agent_id":1,"version_no":1,"files":[{"path":"a/b/c.txt","sha256":""#));
        assert_eq!(verify_dir(&manifest, &dir), Ok(()));

        writable(&dir.join("main.py"));
        std::fs::write(dir.join("main.py"), b"print('hI')\n").unwrap();
        assert_eq!(verify_dir(&manifest, &dir), Err("changed: main.py".into()));
        std::fs::write(dir.join("main.py"), b"print('hi')\n").unwrap();
        std::fs::set_permissions(dir.join("main.py"), std::fs::Permissions::from_mode(0o444)).unwrap();
        assert_eq!(verify_dir(&manifest, &dir), Ok(()));

        writable(&dir);
        std::fs::write(dir.join("extra.py"), b"x").unwrap();
        assert_eq!(verify_dir(&manifest, &dir), Err("added: extra.py".into()));
        std::fs::remove_file(dir.join("extra.py")).unwrap();

        std::os::unix::fs::symlink("/etc/passwd", dir.join("link")).unwrap();
        assert_eq!(verify_dir(&manifest, &dir), Err("added: link".into()));
        std::fs::remove_file(dir.join("link")).unwrap();

        writable(&dir.join("bin"));
        std::fs::remove_file(dir.join("bin/run")).unwrap();
        assert_eq!(verify_dir(&manifest, &dir), Err("removed: bin/run".into()));
        std::fs::write(dir.join("bin/run"), b"#!/bin/sh\n").unwrap();
        assert_eq!(verify_dir(&manifest, &dir), Err("changed: bin/run".into()), "the exec bit is part of the manifest");

        archive::remove_tree(&dir).unwrap();
        assert_eq!(verify_dir(&manifest, &dir), Err("app_dir_missing".into()));
    }

    #[test]
    fn tamper_codes_are_told_apart_from_disk_problems() {
        assert!(is_tamper("manifest_signature_invalid"));
        assert!(is_tamper("vault_content_mismatch"));
        assert!(!is_tamper("vault_write_failed"));
        assert!(!is_tamper("signing_key_unavailable"));
    }
}
