// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Omnia Cloud schema, created on first use: every module calls `ensure_schema` before writing, and
//! background jobs check `schema_present` instead of creating the tables. Changes go through the
//! integrator: parts only add columns they own, with a guarded `ALTER TABLE ... ADD COLUMN`.

use sqlx::SqlitePool;

const SCHEMA: &[&str] = &[
    // credentials_sealed: secret_box of the credentials JSON; config_json: the non-secret settings
    "CREATE TABLE IF NOT EXISTS cloud_accounts (id INTEGER PRIMARY KEY AUTOINCREMENT, \
     provider TEXT NOT NULL CHECK (provider IN ('aws','azure','gcp','hetzner')), name TEXT NOT NULL, \
     credentials_sealed TEXT NOT NULL, config_json TEXT NOT NULL DEFAULT '{}', enabled INTEGER NOT NULL DEFAULT 1, \
     created_at TEXT NOT NULL, last_sync_at TEXT, last_status TEXT NOT NULL DEFAULT '', last_error TEXT NOT NULL DEFAULT '')",
    // normalised resources only (cloud::model), never the raw API answer
    "CREATE TABLE IF NOT EXISTS cloud_resources (id INTEGER PRIMARY KEY AUTOINCREMENT, account_id INTEGER NOT NULL, \
     kind TEXT NOT NULL, provider_id TEXT NOT NULL, region TEXT NOT NULL DEFAULT '', name TEXT NOT NULL DEFAULT '', \
     data_json TEXT NOT NULL DEFAULT '{}', first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, \
     UNIQUE (account_id, kind, provider_id))",
    "CREATE INDEX IF NOT EXISTS idx_cloud_resources_kind ON cloud_resources (account_id, kind)",
    // resource_id 0 = an account-level finding
    "CREATE TABLE IF NOT EXISTS cloud_findings (id INTEGER PRIMARY KEY AUTOINCREMENT, account_id INTEGER NOT NULL, \
     resource_id INTEGER NOT NULL DEFAULT 0, rule_id TEXT NOT NULL, severity TEXT NOT NULL, detail_json TEXT NOT NULL DEFAULT '{}', \
     first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, resolved_at TEXT, UNIQUE (account_id, resource_id, rule_id))",
    "CREATE INDEX IF NOT EXISTS idx_cloud_findings_open ON cloud_findings (resolved_at, severity)",
    // what could not be read and why (shown as "not checked", never as fine)
    "CREATE TABLE IF NOT EXISTS cloud_not_checked (account_id INTEGER NOT NULL, api TEXT NOT NULL, code TEXT NOT NULL, \
     at TEXT NOT NULL, PRIMARY KEY (account_id, api))",
];

pub async fn ensure_schema(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    for statement in SCHEMA {
        sqlx::query(statement).execute(pool).await?;
    }
    Ok(())
}

/// True once a cloud account was ever added on this database.
pub async fn schema_present(pool: &SqlitePool) -> Result<bool, sqlx::Error> {
    let row: Option<(i64,)> = sqlx::query_as("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'cloud_accounts'")
        .fetch_optional(pool)
        .await?;
    Ok(row.is_some())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn schema_is_created_on_demand_only() {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        assert!(!schema_present(&pool).await.unwrap());
        ensure_schema(&pool).await.unwrap();
        ensure_schema(&pool).await.unwrap();
        assert!(schema_present(&pool).await.unwrap());
        let bad = sqlx::query("INSERT INTO cloud_accounts (provider, name, credentials_sealed, created_at) VALUES ('ftp', 'x', 'x', '')")
            .execute(&pool)
            .await;
        assert!(bad.is_err());
    }
}
