// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Tables, devices, versions and the known_hosts file of the configuration backup.
//!
//! `netconfig_devices`: one row per network device. `auth`: `key` (Omnia's own key) or `password`
//! (`secret_sealed`, sealed with `secret_box`, never returned: `has_secret`). `host_key` is the key
//! an Admin accepted, `pending_host_key` the one read by the last scan and waiting for acceptance
//! (the states of `host_inventory::ssh_hosts::HostKeys`). `last_status`: `ok` / `failed` / NULL
//! (never run); `last_error`: a fixed code. `asset_id`: the linked inventory device
//! (`Asset_Hardware.ID`), NULL when none or when that device was deleted.
//! `netconfig_versions`: one row per configuration that changed, redacted, at most `MAX_VERSIONS`
//! per device (oldest pruned); `sha256` of the significant lines (`redact::fingerprint`),
//! `size` in bytes, the line counts against the previous version.
//! Both tables are created at startup and before use (`ensure_schema`, idempotent).

use crate::host_inventory::ssh::{HostKey, SshError};
use crate::host_inventory::ssh_hosts::{HostKeys, DEFAULT_PORT};
use serde_json::{json, Value};
use sqlx::{Row, SqlitePool};
use std::path::{Path, PathBuf};

pub const MAX_VERSIONS: i64 = 200;
/// Devices at most (Lite halves it).
pub const MAX_DEVICES: i64 = 500;
pub const STATUS_OK: &str = "ok";
pub const STATUS_FAILED: &str = "failed";

const SCHEMA: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS netconfig_devices (id INTEGER PRIMARY KEY AUTOINCREMENT, asset_id INTEGER, name TEXT NOT NULL, \
     address TEXT NOT NULL, port INTEGER NOT NULL DEFAULT 22, username TEXT NOT NULL, auth TEXT NOT NULL DEFAULT 'key', \
     secret_sealed TEXT, profile TEXT NOT NULL DEFAULT 'generic', legacy_algorithms INTEGER NOT NULL DEFAULT 0, \
     enabled INTEGER NOT NULL DEFAULT 1, host_key TEXT, pending_host_key TEXT, last_status TEXT, last_error TEXT, \
     last_run_at TEXT, failures_in_a_row INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL, updated_at TEXT NOT NULL)",
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_netconfig_devices_address ON netconfig_devices (address, port)",
    "CREATE TABLE IF NOT EXISTS netconfig_versions (id INTEGER PRIMARY KEY AUTOINCREMENT, device_id INTEGER NOT NULL, \
     taken_at TEXT NOT NULL, sha256 TEXT NOT NULL, size INTEGER NOT NULL, content TEXT NOT NULL, \
     lines_added INTEGER NOT NULL DEFAULT 0, lines_removed INTEGER NOT NULL DEFAULT 0)",
    "CREATE INDEX IF NOT EXISTS idx_netconfig_versions_device ON netconfig_versions (device_id, id)",
];

pub async fn ensure_schema(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    for statement in SCHEMA {
        sqlx::query(statement).execute(pool).await?;
    }
    Ok(())
}

pub fn max_devices(lite: bool) -> i64 {
    if lite {
        MAX_DEVICES / 2
    } else {
        MAX_DEVICES
    }
}

/// One stored device (the password only sealed).
#[derive(Debug, Clone)]
pub struct Device {
    pub id: i64,
    pub name: String,
    pub address: String,
    pub port: u16,
    pub username: String,
    pub auth: String,
    pub secret_sealed: Option<String>,
    pub profile: String,
    pub legacy_algorithms: bool,
    pub enabled: bool,
    pub keys: HostKeys,
    pub failures_in_a_row: i64,
}

fn key_column(row: &sqlx::sqlite::SqliteRow, column: &str) -> Option<HostKey> {
    row.get::<Option<String>, _>(column).as_deref().and_then(HostKey::from_line)
}

pub async fn load(pool: &SqlitePool, id: i64) -> Result<Option<Device>, sqlx::Error> {
    let row = sqlx::query(
        "SELECT id, name, address, port, username, auth, secret_sealed, profile, legacy_algorithms, enabled, host_key, pending_host_key, \
         failures_in_a_row FROM netconfig_devices WHERE id = ?",
    )
    .bind(id)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|row| Device {
        id: row.get("id"),
        name: row.get("name"),
        address: row.get("address"),
        port: u16::try_from(row.get::<i64, _>("port")).unwrap_or(DEFAULT_PORT),
        username: row.get("username"),
        auth: row.get("auth"),
        secret_sealed: row.get("secret_sealed"),
        profile: row.get("profile"),
        legacy_algorithms: row.get::<i64, _>("legacy_algorithms") != 0,
        enabled: row.get::<i64, _>("enabled") != 0,
        keys: HostKeys { pinned: key_column(&row, "host_key"), pending: key_column(&row, "pending_host_key") },
        failures_in_a_row: row.get("failures_in_a_row"),
    }))
}

/// Stores `keys` only if the device still has the address, port and keys of `before`: a
/// concurrent scan, acceptance or edit is never overwritten. `Ok(false)`: nothing stored.
pub async fn store_keys(pool: &SqlitePool, before: &Device, keys: &HostKeys) -> Result<bool, sqlx::Error> {
    sqlx::query(
        "UPDATE netconfig_devices SET host_key = ?, pending_host_key = ? \
         WHERE id = ? AND address = ? AND port = ? AND host_key IS ? AND pending_host_key IS ?",
    )
    .bind(keys.pinned.as_ref().map(HostKey::line))
    .bind(keys.pending.as_ref().map(HostKey::line))
    .bind(before.id)
    .bind(&before.address)
    .bind(i64::from(before.port))
    .bind(before.keys.pinned.as_ref().map(HostKey::line))
    .bind(before.keys.pending.as_ref().map(HostKey::line))
    .execute(pool)
    .await
    .map(|r| r.rows_affected() == 1)
}

static KNOWN_HOSTS_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Writes `data/netconfig/known_hosts` from the accepted keys only (temporary file, then rename).
/// `Ok(Err)`: the file could not be written.
pub async fn write_known_hosts(pool: &SqlitePool, project_root: &Path) -> Result<Result<PathBuf, SshError>, sqlx::Error> {
    let _guard = KNOWN_HOSTS_LOCK.lock().await;
    let rows: Vec<(i64, String)> = sqlx::query_as("SELECT id, host_key FROM netconfig_devices WHERE host_key IS NOT NULL ORDER BY id").fetch_all(pool).await?;
    let text: String = rows.iter().filter_map(|(id, line)| HostKey::from_line(line).map(|key| format!("{} {}\n", super::host_alias(*id), key.line()))).collect();
    let path = super::known_hosts_path(project_root);
    let written = (|| -> std::io::Result<()> {
        let dir = path.parent().unwrap_or(Path::new("."));
        std::fs::create_dir_all(dir)?;
        let temporary = path.with_extension("tmp");
        std::fs::write(&temporary, text)?;
        std::fs::rename(&temporary, &path)
    })();
    Ok(match written {
        Ok(()) => Ok(path),
        Err(e) => {
            tracing::error!("netconfig: {} not written: {e}", path.display());
            Err(SshError::LocalError)
        }
    })
}

const DEVICE_COLUMNS: &str = "d.id, d.asset_id, d.name, d.address, d.port, d.username, d.auth, d.secret_sealed IS NOT NULL AS sealed, d.profile, \
    d.legacy_algorithms, d.enabled, d.host_key, d.pending_host_key, d.last_status, d.last_error, d.last_run_at, \
    (SELECT COUNT(*) FROM netconfig_versions v WHERE v.device_id = d.id) AS versions_count, \
    (SELECT MAX(v.taken_at) FROM netconfig_versions v WHERE v.device_id = d.id) AS last_change_at";

/// A device as the API shows it: never the password, `has_secret` instead.
fn device_json(row: &sqlx::sqlite::SqliteRow) -> Value {
    let keys = HostKeys { pinned: key_column(row, "host_key"), pending: key_column(row, "pending_host_key") };
    let auth: String = row.get("auth");
    json!({
        "id": row.get::<i64, _>("id"),
        "asset_id": row.get::<Option<i64>, _>("asset_id"),
        "name": row.get::<String, _>("name"),
        "address": row.get::<String, _>("address"),
        "port": row.get::<i64, _>("port"),
        "username": row.get::<String, _>("username"),
        "has_secret": auth == crate::host_inventory::ssh_hosts::AUTH_PASSWORD && row.get::<i64, _>("sealed") != 0,
        "auth": auth,
        "profile": row.get::<String, _>("profile"),
        "legacy_algorithms": row.get::<i64, _>("legacy_algorithms") != 0,
        "enabled": row.get::<i64, _>("enabled") != 0,
        "host_key_accepted": keys.may_collect().is_ok(),
        "host_key_state": keys.state().code(),
        "host_key_fingerprint": keys.pinned.as_ref().map(|k| k.sha256.clone()),
        "last_status": row.get::<Option<String>, _>("last_status"),
        "last_error": row.get::<Option<String>, _>("last_error"),
        "last_run_at": row.get::<Option<String>, _>("last_run_at"),
        "versions_count": row.get::<i64, _>("versions_count"),
        "last_change_at": row.get::<Option<String>, _>("last_change_at"),
    })
}

pub async fn list_devices(pool: &SqlitePool) -> Result<Vec<Value>, sqlx::Error> {
    let rows = sqlx::query(&format!("SELECT {DEVICE_COLUMNS} FROM netconfig_devices d ORDER BY d.name COLLATE NOCASE, d.id")).fetch_all(pool).await?;
    Ok(rows.iter().map(device_json).collect())
}

pub async fn device_json_by_id(pool: &SqlitePool, id: i64) -> Result<Option<Value>, sqlx::Error> {
    let row = sqlx::query(&format!("SELECT {DEVICE_COLUMNS} FROM netconfig_devices d WHERE d.id = ?")).bind(id).fetch_optional(pool).await?;
    Ok(row.as_ref().map(device_json))
}

/// Deletes the device and all its versions in one transaction. `Ok(false)`: no such device.
pub async fn delete_device(pool: &SqlitePool, id: i64) -> Result<bool, sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("DELETE FROM netconfig_versions WHERE device_id = ?").bind(id).execute(&mut *tx).await?;
    let removed = sqlx::query("DELETE FROM netconfig_devices WHERE id = ?").bind(id).execute(&mut *tx).await?.rows_affected();
    tx.commit().await?;
    Ok(removed == 1)
}

/// The newest version of a device: `(id, sha256, content)`.
pub async fn latest_version(pool: &SqlitePool, device_id: i64) -> Result<Option<(i64, String, String)>, sqlx::Error> {
    sqlx::query_as("SELECT id, sha256, content FROM netconfig_versions WHERE device_id = ? ORDER BY id DESC LIMIT 1").bind(device_id).fetch_optional(pool).await
}

pub struct NewVersion<'a> {
    pub device_id: i64,
    pub taken_at: &'a str,
    pub sha256: &'a str,
    pub content: &'a str,
    pub lines_added: i64,
    pub lines_removed: i64,
}

/// Stores a version and prunes the device's oldest beyond `MAX_VERSIONS`, in one transaction.
pub async fn insert_version(pool: &SqlitePool, version: &NewVersion<'_>) -> Result<i64, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let id = sqlx::query("INSERT INTO netconfig_versions (device_id, taken_at, sha256, size, content, lines_added, lines_removed) VALUES (?, ?, ?, ?, ?, ?, ?)")
        .bind(version.device_id)
        .bind(version.taken_at)
        .bind(version.sha256)
        .bind(version.content.len() as i64)
        .bind(version.content)
        .bind(version.lines_added)
        .bind(version.lines_removed)
        .execute(&mut *tx)
        .await?
        .last_insert_rowid();
    sqlx::query(
        "DELETE FROM netconfig_versions WHERE device_id = ? AND id NOT IN \
         (SELECT id FROM netconfig_versions WHERE device_id = ? ORDER BY id DESC LIMIT ?)",
    )
    .bind(version.device_id)
    .bind(version.device_id)
    .bind(MAX_VERSIONS)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(id)
}

/// Records a run's outcome; returns the failures in a row after it.
pub async fn record_run(pool: &SqlitePool, device_id: i64, at: &str, error: Option<&str>) -> Result<i64, sqlx::Error> {
    let failures: Option<i64> = sqlx::query_scalar(
        "UPDATE netconfig_devices SET last_status = ?, last_error = ?, last_run_at = ?, \
         failures_in_a_row = CASE WHEN ? IS NULL THEN 0 ELSE failures_in_a_row + 1 END WHERE id = ? RETURNING failures_in_a_row",
    )
    .bind(if error.is_some() { STATUS_FAILED } else { STATUS_OK })
    .bind(error)
    .bind(at)
    .bind(error)
    .bind(device_id)
    .fetch_optional(pool)
    .await?;
    Ok(failures.unwrap_or(0))
}

/// The versions of a device, newest first, without their content.
pub async fn list_versions(pool: &SqlitePool, device_id: i64) -> Result<Vec<Value>, sqlx::Error> {
    let rows: Vec<(i64, String, String, i64, i64, i64)> = sqlx::query_as(
        "SELECT id, taken_at, sha256, size, lines_added, lines_removed FROM netconfig_versions WHERE device_id = ? ORDER BY id DESC LIMIT ?",
    )
    .bind(device_id)
    .bind(MAX_VERSIONS)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, taken_at, sha256, size, added, removed)| json!({ "id": id, "taken_at": taken_at, "sha256": sha256, "size": size, "lines_added": added, "lines_removed": removed }))
        .collect())
}

/// One version: `(device_id, taken_at, content)`.
pub async fn version(pool: &SqlitePool, id: i64) -> Result<Option<(i64, String, String)>, sqlx::Error> {
    sqlx::query_as("SELECT device_id, taken_at, content FROM netconfig_versions WHERE id = ?").bind(id).fetch_optional(pool).await
}

/// The version stored just before `id` for the same device.
pub async fn previous_version_id(pool: &SqlitePool, device_id: i64, id: i64) -> Result<Option<i64>, sqlx::Error> {
    sqlx::query_scalar("SELECT id FROM netconfig_versions WHERE device_id = ? AND id < ? ORDER BY id DESC LIMIT 1").bind(device_id).bind(id).fetch_optional(pool).await
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn pool() -> SqlitePool {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        ensure_schema(&pool).await.unwrap();
        ensure_schema(&pool).await.unwrap();
        sqlx::query("INSERT INTO netconfig_devices (id, name, address, username, created_at, updated_at) VALUES (1, 'r1', '10.0.0.1', 'omnia', 't', 't')")
            .execute(&pool)
            .await
            .unwrap();
        pool
    }

    #[tokio::test]
    async fn only_the_newest_200_versions_are_kept() {
        let pool = pool().await;
        for n in 0..(MAX_VERSIONS + 5) {
            let content = format!("hostname r{n}\n");
            insert_version(&pool, &NewVersion { device_id: 1, taken_at: "t", sha256: &n.to_string(), content: &content, lines_added: 1, lines_removed: 1 }).await.unwrap();
        }
        let listed = list_versions(&pool, 1).await.unwrap();
        assert_eq!(listed.len() as i64, MAX_VERSIONS);
        assert_eq!(listed[0]["sha256"], (MAX_VERSIONS + 4).to_string());
        assert_eq!(listed.last().unwrap()["sha256"], "5");
        let (_, sha, content) = latest_version(&pool, 1).await.unwrap().unwrap();
        assert_eq!((sha.as_str(), content.as_str()), ("204", "hostname r204\n"));
        assert!(delete_device(&pool, 1).await.unwrap());
        assert!(list_versions(&pool, 1).await.unwrap().is_empty());
        assert!(!delete_device(&pool, 1).await.unwrap());
    }

    #[tokio::test]
    async fn failures_count_up_and_reset_on_success() {
        let pool = pool().await;
        assert_eq!(record_run(&pool, 1, "a", Some("timeout")).await.unwrap(), 1);
        assert_eq!(record_run(&pool, 1, "b", Some("timeout")).await.unwrap(), 2);
        assert_eq!(record_run(&pool, 1, "c", None).await.unwrap(), 0);
        let device = load(&pool, 1).await.unwrap().unwrap();
        assert_eq!(device.failures_in_a_row, 0);
        assert_eq!(record_run(&pool, 99, "c", None).await.unwrap(), 0, "a deleted device records nothing");
    }
}
