// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Update channel schema, created on first use (`ensure_schema` before writing; background jobs
//! check `schema_present` and never create tables). Parts add columns only with a guarded
//! `ALTER TABLE ... ADD COLUMN`. The install state itself is NOT here but in `data/updates/state`
//! (the database may be restored by a rollback).

use sqlx::SqlitePool;

const SCHEMA: &[&str] = &[
    // check_enabled ("1"/"0", default "1"), channel ("stable"/"beta"), rules_auto ("1"/"0", default "1"),
    // last_check_at, last_check_code, latest_json (the last verified manifest), plus housekeeping keys (C)
    "CREATE TABLE IF NOT EXISTS update_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
    // kind: app | rules | housekeeping; result: ok | failed | rolled_back | verified | skipped;
    // code: a fixed error code or ''; detail_json: counts and versions only (no paths of the user)
    "CREATE TABLE IF NOT EXISTS update_history (id INTEGER PRIMARY KEY AUTOINCREMENT, \
     kind TEXT NOT NULL CHECK (kind IN ('app','rules','housekeeping')), from_version TEXT NOT NULL DEFAULT '', \
     to_version TEXT NOT NULL DEFAULT '', started_at TEXT NOT NULL, finished_at TEXT, \
     result TEXT NOT NULL DEFAULT '', code TEXT NOT NULL DEFAULT '', detail_json TEXT NOT NULL DEFAULT '{}')",
    "CREATE INDEX IF NOT EXISTS idx_update_history_kind ON update_history (kind, started_at)",
];

pub async fn ensure_schema(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    for statement in SCHEMA {
        sqlx::query(statement).execute(pool).await?;
    }
    Ok(())
}

/// True once anything of the update channel was ever stored on this database.
pub async fn schema_present(pool: &SqlitePool) -> Result<bool, sqlx::Error> {
    let row: Option<(i64,)> = sqlx::query_as("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'update_settings'")
        .fetch_optional(pool)
        .await?;
    Ok(row.is_some())
}

pub async fn get_setting(pool: &SqlitePool, key: &str) -> Result<Option<String>, sqlx::Error> {
    if !schema_present(pool).await? {
        return Ok(None);
    }
    let row: Option<(String,)> = sqlx::query_as("SELECT value FROM update_settings WHERE key = ?").bind(key).fetch_optional(pool).await?;
    Ok(row.map(|r| r.0))
}

pub async fn set_setting(pool: &SqlitePool, key: &str, value: &str) -> Result<(), sqlx::Error> {
    ensure_schema(pool).await?;
    sqlx::query("INSERT INTO update_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
        .bind(key)
        .bind(value)
        .execute(pool)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn settings_round_trip_and_lazy_schema() {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        assert!(!schema_present(&pool).await.unwrap());
        assert_eq!(get_setting(&pool, "channel").await.unwrap(), None);
        assert!(!schema_present(&pool).await.unwrap());
        set_setting(&pool, "channel", "beta").await.unwrap();
        set_setting(&pool, "channel", "stable").await.unwrap();
        assert_eq!(get_setting(&pool, "channel").await.unwrap().as_deref(), Some("stable"));
        let bad = sqlx::query("INSERT INTO update_history (kind, started_at) VALUES ('other', '')").execute(&pool).await;
        assert!(bad.is_err());
    }
}
