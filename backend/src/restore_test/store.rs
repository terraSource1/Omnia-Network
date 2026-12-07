// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The `restore_tests` table: one row per test, the newest `MAX_ROWS` kept. Created on first use.

use serde::Serialize;
use sqlx::SqlitePool;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Trigger {
    Scheduled,
    Manual,
}

impl Trigger {
    pub fn as_str(self) -> &'static str {
        match self {
            Trigger::Scheduled => "scheduled",
            Trigger::Manual => "manual",
        }
    }
}

/// How a test ended. Only `Ok` is evidence of a working restore.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Ok,
    /// The copy was restored but a check failed (corrupt, not an Omnia database, unreadable table).
    Failed,
    /// The test did not start (not enough free disk space).
    Refused,
    /// There was no backup to restore.
    NoBackup,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Ok => "ok",
            Status::Failed => "failed",
            Status::Refused => "refused",
            Status::NoBackup => "no_backup",
        }
    }
}

/// One recorded test. `backup_name` (an uploaded file may carry any name) and `detail` (SQLite's
/// text) are shown escaped and capped.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct Row {
    pub id: i64,
    pub started_at: f64,
    pub finished_at: f64,
    pub run_by: String,
    pub status: String,
    pub reason: String,
    pub detail: String,
    pub backup_name: Option<String>,
    pub backup_at: Option<f64>,
    pub backup_bytes: Option<i64>,
    pub table_count: i64,
    pub row_count: i64,
}

pub async fn ensure_tables(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS restore_tests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            started_at REAL NOT NULL,
            finished_at REAL NOT NULL,
            run_by TEXT NOT NULL,
            status TEXT NOT NULL,
            reason TEXT NOT NULL,
            detail TEXT NOT NULL DEFAULT '',
            backup_name TEXT,
            backup_at REAL,
            backup_bytes INTEGER,
            table_count INTEGER NOT NULL DEFAULT 0,
            row_count INTEGER NOT NULL DEFAULT 0
        )",
    )
    .execute(pool)
    .await?;
    sqlx::query("CREATE INDEX IF NOT EXISTS idx_restore_tests_started ON restore_tests(started_at)").execute(pool).await?;
    Ok(())
}

/// Saves a result and drops the rows past `MAX_ROWS`; returns the new id.
pub async fn insert(pool: &SqlitePool, row: &Row) -> Result<i64, sqlx::Error> {
    ensure_tables(pool).await?;
    let id = sqlx::query(
        "INSERT INTO restore_tests (started_at, finished_at, run_by, status, reason, detail, backup_name, backup_at, backup_bytes, table_count, row_count)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(row.started_at)
    .bind(row.finished_at)
    .bind(&row.run_by)
    .bind(&row.status)
    .bind(&row.reason)
    .bind(&row.detail)
    .bind(&row.backup_name)
    .bind(row.backup_at)
    .bind(row.backup_bytes)
    .bind(row.table_count)
    .bind(row.row_count)
    .execute(pool)
    .await?
    .last_insert_rowid();
    sqlx::query("DELETE FROM restore_tests WHERE id NOT IN (SELECT id FROM restore_tests ORDER BY id DESC LIMIT ?)")
        .bind(super::MAX_ROWS)
        .execute(pool)
        .await?;
    Ok(id)
}

/// The newest results first, at most `limit`.
pub async fn recent(pool: &SqlitePool, limit: i64) -> Result<Vec<Row>, sqlx::Error> {
    ensure_tables(pool).await?;
    sqlx::query_as("SELECT * FROM restore_tests ORDER BY id DESC LIMIT ?").bind(limit.clamp(1, super::MAX_ROWS)).fetch_all(pool).await
}

/// `(finished_at, passed)` of the newest test, for the ACN pack (`compliance::evidence`).
pub async fn latest(pool: &SqlitePool) -> Result<Option<(f64, bool)>, sqlx::Error> {
    ensure_tables(pool).await?;
    let row: Option<(f64, String)> = sqlx::query_as("SELECT finished_at, status FROM restore_tests ORDER BY id DESC LIMIT 1").fetch_optional(pool).await?;
    Ok(row.map(|(at, status)| (at, status == Status::Ok.as_str())))
}
