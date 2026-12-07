// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Personal data (session 20a part D, GDPR). Contract: `omnia-agent-notes/session20a-spec.md`;
//! what Omnia stores about people, where and for how long: `docs/PRIVACY_BY_DESIGN.md`.
//!
//! - `retention`: how long each kind of personal data without a rule of its own is kept, applied by
//!   the weekly housekeeping run (Sundays 03:30); off under the test environment.
//! - `person`: everything Omnia holds about one user, exported as JSON, and its erasure (account
//!   and private rows deleted, the name replaced by a pseudonym where deleting would break a
//!   record or the audit chain, which still verifies afterwards).
//! - `notice`: the Admin's confirmation of the employee-monitoring notice before installing an
//!   endpoint or server agent.
//! - Routes (`/api/privacy/`, Admin only, reads included): see `routes`.

pub mod names;
pub mod notice;
pub mod person;
pub mod retention;
pub mod routes;

use sqlx::SqlitePool;

pub(crate) async fn table_exists(pool: &SqlitePool, table: &str) -> Result<bool, sqlx::Error> {
    let row: Option<(i64,)> = sqlx::query_as("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?").bind(table).fetch_optional(pool).await?;
    Ok(row.is_some())
}

/// The columns of `table` (empty when it does not exist).
pub(crate) async fn columns(pool: &SqlitePool, table: &str) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar("SELECT name FROM pragma_table_info(?)").bind(table).fetch_all(pool).await
}

/// A value of `system_settings` (part of the base schema).
pub(crate) async fn get_setting(pool: &SqlitePool, key: &str) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar("SELECT value FROM system_settings WHERE key = ?").bind(key).fetch_optional(pool).await
}

pub(crate) async fn set_setting(pool: &SqlitePool, key: &str, value: &str) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO system_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
        .bind(key)
        .bind(value)
        .execute(pool)
        .await
        .map(|_| ())
}
