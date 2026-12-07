// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Omnia IoT schema. The tables are created on first use: every module calls `ensure_schema` before
//! writing, and background jobs that only read check `schema_present` instead of creating them.
//! Changes to these tables go through the integrator: the parts only add columns they own, with
//! `ALTER TABLE ... ADD COLUMN` guarded by a column check, never by editing the statements below.

use super::evidence;
use sqlx::SqlitePool;

const SCHEMA: &[&str] = &[
    // what the probes saw (part A writes, part B reads); values already cleaned and capped
    "CREATE TABLE IF NOT EXISTS iot_observations (mac TEXT NOT NULL, ip TEXT NOT NULL, source TEXT NOT NULL, \
     key TEXT NOT NULL, value TEXT NOT NULL, observed_at TEXT NOT NULL, UNIQUE (mac, source, key))",
    "CREATE INDEX IF NOT EXISTS idx_iot_observations_mac ON iot_observations (mac, observed_at)",
    // what Omnia thinks each device is (part B writes); asset_id links a registered Asset_Hardware row
    "CREATE TABLE IF NOT EXISTS iot_devices (mac TEXT PRIMARY KEY, ip TEXT NOT NULL DEFAULT '', \
     category TEXT NOT NULL DEFAULT 'unknown', vendor TEXT NOT NULL DEFAULT '', model TEXT NOT NULL DEFAULT '', \
     firmware TEXT NOT NULL DEFAULT '', confidence INTEGER NOT NULL DEFAULT 0, is_iot INTEGER NOT NULL DEFAULT 0, \
     evidence_json TEXT NOT NULL DEFAULT '[]', first_seen TEXT NOT NULL, last_classified TEXT, asset_id INTEGER)",
    "CREATE INDEX IF NOT EXISTS idx_iot_devices_iot ON iot_devices (is_iot, category)",
    // advice already sent per asset and CVE (part C writes); level is `confirmed` or `probable`
    "CREATE TABLE IF NOT EXISTS vuln_advisories (asset_kind TEXT NOT NULL, asset_id INTEGER NOT NULL, \
     cve_id TEXT NOT NULL, level TEXT NOT NULL CHECK (level IN ('confirmed','probable')), \
     first_sent_at TEXT NOT NULL, last_result TEXT NOT NULL DEFAULT '', PRIMARY KEY (asset_kind, asset_id, cve_id))",
];

pub async fn ensure_schema(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    for statement in SCHEMA {
        sqlx::query(statement).execute(pool).await?;
    }
    Ok(())
}

/// The columns of the verdict a person gave (session 19h B, `iot::manual`) and of the classifier's
/// own verdict kept beside it. `category` and `is_iot` stay the verdict every reader uses: the
/// person's when set, else the classifier's.
const MANUAL_COLUMNS: [(&str, &str); 6] = [
    ("manual_category", "TEXT"),
    ("manual_is_iot", "INTEGER"),
    ("manual_by", "TEXT"),
    ("manual_at", "TEXT"),
    ("auto_category", "TEXT"),
    ("auto_is_iot", "INTEGER"),
];

/// Creates the tables and adds the manual verdict columns when missing. Needed before any query
/// that names those columns (the classifier's write, the manual routes, the device answers).
pub async fn ensure_manual_columns(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    ensure_schema(pool).await?;
    let present: Vec<String> = sqlx::query_scalar("SELECT name FROM pragma_table_info('iot_devices')").fetch_all(pool).await?;
    for (name, kind) in MANUAL_COLUMNS {
        if present.iter().any(|p| p == name) {
            continue;
        }
        // `name` and `kind` are the fixed pairs above, never request text
        match sqlx::query(&format!("ALTER TABLE iot_devices ADD COLUMN {name} {kind}")).execute(pool).await {
            Ok(_) => {}
            // another request added it meanwhile
            Err(e) if e.to_string().contains("duplicate column") => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// True once Omnia IoT has written anything on this database.
pub async fn schema_present(pool: &SqlitePool) -> Result<bool, sqlx::Error> {
    let row: Option<(i64,)> = sqlx::query_as("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'iot_devices'")
        .fetch_optional(pool)
        .await?;
    Ok(row.is_some())
}

/// Stores one observation (cleaned, capped). Unknown source/key pairs and new keys beyond
/// `MAX_ROWS_PER_DEVICE` are dropped; returns whether the row was stored.
pub async fn record_observation(pool: &SqlitePool, mac: &str, ip: &str, source: &str, key: &str, raw_value: &str) -> Result<bool, sqlx::Error> {
    if !evidence::is_known_key(source, key) {
        return Ok(false);
    }
    ensure_schema(pool).await?;
    let exists: Option<(i64,)> = sqlx::query_as("SELECT 1 FROM iot_observations WHERE mac = ? AND source = ? AND key = ?")
        .bind(mac)
        .bind(source)
        .bind(key)
        .fetch_optional(pool)
        .await?;
    if exists.is_none() {
        let (rows,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM iot_observations WHERE mac = ?").bind(mac).fetch_one(pool).await?;
        if rows >= evidence::MAX_ROWS_PER_DEVICE {
            return Ok(false);
        }
    }
    sqlx::query(
        "INSERT INTO iot_observations (mac, ip, source, key, value, observed_at) VALUES (?, ?, ?, ?, ?, ?) \
         ON CONFLICT (mac, source, key) DO UPDATE SET ip = excluded.ip, value = excluded.value, observed_at = excluded.observed_at",
    )
    .bind(mac)
    .bind(ip)
    .bind(source)
    .bind(key)
    .bind(evidence::clean(raw_value))
    .bind(crate::util_time::now_iso())
    .execute(pool)
    .await?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn pool() -> SqlitePool {
        SqlitePool::connect("sqlite::memory:").await.unwrap()
    }

    #[tokio::test]
    async fn schema_is_created_on_first_write_only() {
        let pool = pool().await;
        assert!(!schema_present(&pool).await.unwrap());
        assert!(record_observation(&pool, "aa:bb:cc:dd:ee:ff", "192.168.1.20", "upnp", "model_name", "RF23\u{202E}X").await.unwrap());
        assert!(schema_present(&pool).await.unwrap());
        let (value,): (String,) = sqlx::query_as("SELECT value FROM iot_observations").fetch_one(&pool).await.unwrap();
        assert_eq!(value, "RF23 X");
    }

    #[tokio::test]
    async fn unknown_keys_and_rows_over_the_cap_are_dropped() {
        let pool = pool().await;
        assert!(!record_observation(&pool, "m", "10.0.0.2", "http", "cookie", "x").await.unwrap());
        for port in evidence::PROBE_PORTS {
            record_observation(&pool, "m", "10.0.0.2", "ports", &format!("port.{port}"), "open").await.unwrap();
        }
        sqlx::query("INSERT INTO iot_observations (mac, ip, source, key, value, observed_at) \
                     WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 60) \
                     SELECT 'm', '10.0.0.2', 'mdns', 'filler' || i, 'x', '' FROM n")
            .execute(&pool)
            .await
            .unwrap();
        assert!(!record_observation(&pool, "m", "10.0.0.2", "http", "title", "new key").await.unwrap());
        // an existing key is still updated at the cap
        assert!(record_observation(&pool, "m", "10.0.0.3", "ports", "port.23", "open").await.unwrap());
    }
}
