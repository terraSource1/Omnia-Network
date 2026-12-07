// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions, SqliteSynchronous};
use sqlx::SqlitePool;
use std::path::Path;
use std::str::FromStr;
use std::time::Duration;

/// Opens the database shared with the Python backend, with the same PRAGMAs it uses
/// (`init_db_performance` in `src/core/database.py`). Python creates the tables.
///
/// Foreign keys stay unenforced, as in Python's `sqlite3` connections: the schema
/// declares references (for example `Log_Rete_Terminali.MAC_AP` to `Access_Points`)
/// that the data does not honour, such as the "AP-WLAN" placeholder the pinger writes.
/// sqlx would enforce them by default and reject writes Python accepts.
pub async fn open(path: &Path) -> Result<SqlitePool, sqlx::Error> {
    let options = SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(true)
        .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        .foreign_keys(false)
        .busy_timeout(Duration::from_secs(5));
    SqlitePoolOptions::new().max_connections(5).connect_with(options).await
}

pub async fn init_db(database_url: &str) -> Result<SqlitePool, sqlx::Error> {
    let options = SqliteConnectOptions::from_str(database_url)?
        .create_if_missing(true)
        .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
        .foreign_keys(true);

    let pool = SqlitePoolOptions::new()
        .max_connections(10)
        .connect_with(options)
        .await?;

    tracing::info!("SQLite connection established successfully on {}.", database_url);
    Ok(pool)
}
