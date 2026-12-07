// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Database helpers of the read tools. Tables are created lazily by their own modules: a read tool
//! never creates one; a missing table reads as empty and a missing column as null. Every query
//! names its columns one by one (never `SELECT *`), so a column added later, a secret one
//! included, never reaches an agent by accident.

use super::super::registry::{ToolError, MAX_ANSWER_BYTES};
use crate::db_json::{bind_values, row_to_object};
use serde_json::{json, Map, Value};
use sqlx::SqlitePool;
use std::collections::HashSet;

/// Room left under the answer cap for the fields around a list, the sanitiser's notice and its
/// placeholders.
const HEADROOM_BYTES: usize = 32 * 1024;

pub fn storage(e: sqlx::Error) -> ToolError {
    tracing::warn!("mcp read tool: storage error: {e}");
    ToolError::Internal
}

/// The columns of `table`, lowercase; empty when the table does not exist. `table` is always a
/// constant of this crate.
pub async fn columns(pool: &SqlitePool, table: &'static str) -> Result<HashSet<String>, ToolError> {
    let rows: Vec<(String,)> =
        sqlx::query_as(&format!("SELECT name FROM pragma_table_info('{table}')")).fetch_all(pool).await.map_err(storage)?;
    Ok(rows.into_iter().map(|(name,)| name.to_ascii_lowercase()).collect())
}

/// The columns of one table, to build a select list that tolerates missing columns.
pub struct Table {
    cols: HashSet<String>,
    alias: &'static str,
}

impl Table {
    pub async fn load(pool: &SqlitePool, table: &'static str, alias: &'static str) -> Result<Self, ToolError> {
        Ok(Self { cols: columns(pool, table).await?, alias })
    }

    pub fn exists(&self) -> bool {
        !self.cols.is_empty()
    }

    pub fn has(&self, column: &str) -> bool {
        self.cols.contains(&column.to_ascii_lowercase())
    }

    /// `alias.column AS name`, or `NULL AS name` when the column is missing.
    pub fn col(&self, column: &str, name: &str) -> String {
        if self.has(column) {
            format!("{}.{column} AS {name}", self.alias)
        } else {
            format!("NULL AS {name}")
        }
    }

    /// The select list of `(column, name)` pairs.
    pub fn select(&self, pairs: &[(&str, &str)]) -> String {
        pairs.iter().map(|(column, name)| self.col(column, name)).collect::<Vec<_>>().join(", ")
    }
}

/// Runs `sql` with `binds` and answers every row as a JSON object keyed by the column aliases.
pub async fn rows(pool: &SqlitePool, sql: &str, binds: &[Value]) -> Result<Vec<Map<String, Value>>, ToolError> {
    let rows = bind_values(sqlx::query(sql), binds).fetch_all(pool).await.map_err(storage)?;
    Ok(rows.iter().map(row_to_object).collect())
}

pub async fn count(pool: &SqlitePool, sql: &str, binds: &[Value]) -> Result<i64, ToolError> {
    let row = bind_values(sqlx::query(sql), binds).fetch_one(pool).await.map_err(storage)?;
    sqlx::Row::try_get::<Option<i64>, _>(&row, 0).map(Option::unwrap_or_default).map_err(storage)
}

/// One page of a list: `rows` holds up to `limit + 1` rows read from `offset` (the extra row
/// tells that more follow). The page is also cut short when it would not fit under the answer
/// cap; `next_cursor` then points at the first row left out.
pub fn page(key: &str, mut rows: Vec<Value>, limit: i64, offset: i64) -> Value {
    let limit = usize::try_from(limit).unwrap_or(0);
    let mut more = rows.len() > limit;
    rows.truncate(limit);
    let budget = MAX_ANSWER_BYTES - HEADROOM_BYTES;
    let mut used = 0;
    let mut kept = 0;
    for row in &rows {
        used += serde_json::to_vec(row).map_or(budget, |bytes| bytes.len() + 1);
        if used > budget {
            break;
        }
        kept += 1;
    }
    if kept < rows.len() {
        rows.truncate(kept);
        more = true;
    }
    let next = more.then(|| (offset + kept as i64).to_string());
    json!({ key: rows, "next_cursor": next })
}

/// The connection state of an inventory row as the agent reads it.
pub fn online_state(stored: Option<&str>) -> &'static str {
    match stored {
        Some("Connesso") => "online",
        Some("Disconnesso") => "offline",
        _ => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_page_says_where_the_next_one_starts() {
        let rows: Vec<Value> = (0..6).map(|i| json!({ "id": i })).collect();
        let first = page("items", rows.clone(), 5, 0);
        assert_eq!(first["items"].as_array().unwrap().len(), 5);
        assert_eq!(first["next_cursor"], "5");
        let last = page("items", rows[..3].to_vec(), 5, 10);
        assert_eq!(last["items"].as_array().unwrap().len(), 3);
        assert!(last["next_cursor"].is_null());
    }

    #[test]
    fn a_page_stays_under_the_answer_cap() {
        let big = "x".repeat(10_000);
        let rows: Vec<Value> = (0..40).map(|i| json!({ "id": i, "text": big })).collect();
        let answer = page("items", rows, 100, 0);
        let kept = answer["items"].as_array().unwrap().len();
        assert!(kept < 40 && kept > 0);
        assert_eq!(answer["next_cursor"], kept.to_string());
        assert!(serde_json::to_vec(&answer).unwrap().len() < MAX_ANSWER_BYTES);
    }

    #[tokio::test]
    async fn missing_tables_and_columns_read_as_empty_and_null() {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        let t = Table::load(&pool, "Asset_Hardware", "a").await.unwrap();
        assert!(!t.exists());
        sqlx::query("CREATE TABLE Asset_Hardware (ID INTEGER PRIMARY KEY, Nome TEXT)").execute(&pool).await.unwrap();
        let t = Table::load(&pool, "Asset_Hardware", "a").await.unwrap();
        assert!(t.exists() && t.has("nome") && !t.has("room_id"));
        assert_eq!(t.select(&[("Nome", "name"), ("room_id", "room_id")]), "a.Nome AS name, NULL AS room_id");
        // nothing was created
        assert!(columns(&pool, "sector_rooms").await.unwrap().is_empty());
    }
}
