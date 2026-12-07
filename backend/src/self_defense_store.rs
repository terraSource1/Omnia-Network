// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Settings of the self-defence sections (session 19k), one JSON value per section in
//! `system_settings` under `self_defense.<section>`. A missing or unreadable value gives the
//! section's defaults, so a switch never disappears because of a broken row.

use serde::de::DeserializeOwned;
use serde::Serialize;
use sqlx::SqlitePool;

fn key(section: &str) -> String {
    format!("self_defense.{section}")
}

/// The stored section, or its defaults.
pub async fn load<T: DeserializeOwned + Default>(pool: &SqlitePool, section: &str) -> T {
    let raw: Option<String> = sqlx::query_scalar("SELECT value FROM system_settings WHERE key = ?")
        .bind(key(section))
        .fetch_optional(pool)
        .await
        .unwrap_or(None);
    raw.and_then(|value| serde_json::from_str(&value).ok()).unwrap_or_default()
}

/// Stores the section (replaces the previous value).
pub async fn save<T: Serialize>(pool: &SqlitePool, section: &str, value: &T) -> Result<(), sqlx::Error> {
    let json = serde_json::to_string(value).map_err(|e| sqlx::Error::Protocol(e.to_string()))?;
    sqlx::query("INSERT INTO system_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
        .bind(key(section))
        .bind(json)
        .execute(pool)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Debug, Default, PartialEq, Serialize, Deserialize)]
    #[serde(default)]
    struct Section {
        enabled: bool,
        limit: i64,
    }

    async fn pool() -> SqlitePool {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::query("CREATE TABLE system_settings (key TEXT PRIMARY KEY, value TEXT)").execute(&pool).await.unwrap();
        pool
    }

    #[tokio::test]
    async fn a_missing_or_broken_section_gives_its_defaults_and_a_saved_one_comes_back() {
        let pool = pool().await;
        assert_eq!(load::<Section>(&pool, "test").await, Section::default());
        sqlx::query("INSERT INTO system_settings (key, value) VALUES ('self_defense.test', '{broken')").execute(&pool).await.unwrap();
        assert_eq!(load::<Section>(&pool, "test").await, Section::default());
        save(&pool, "test", &Section { enabled: true, limit: 7 }).await.unwrap();
        assert_eq!(load::<Section>(&pool, "test").await, Section { enabled: true, limit: 7 });
    }
}
