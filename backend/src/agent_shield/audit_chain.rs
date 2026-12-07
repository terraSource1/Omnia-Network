// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Agent Shield audit trail: append-only rows in `shield_audit`, each one carrying the SHA-256 of
//! the previous row's hash plus its own fields, so a deleted or edited row breaks the chain
//! (`verify`). Details never hold secrets, request bodies or query strings.

use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;

/// Hash of the row before the first one.
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Writes are serialised in-process so two rows never take the same `prev_hash`.
static WRITE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn row_hash(prev_hash: &str, at: &str, agent_id: Option<i64>, kind: &str, actor: &str, detail_json: &str) -> String {
    let mut hasher = Sha256::new();
    for part in [prev_hash, at, &agent_id.map(|id| id.to_string()).unwrap_or_default(), kind, actor, detail_json] {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part.as_bytes());
    }
    hex::encode(hasher.finalize())
}

/// Appends one event. `kind` is a short snake_case id (contract list in the spec), `actor` the
/// username, `agent:<id>` or `system`.
pub async fn record(pool: &SqlitePool, agent_id: Option<i64>, kind: &str, actor: &str, detail: &Value) -> Result<i64, sqlx::Error> {
    super::db::ensure_schema(pool).await?;
    let _guard = WRITE_LOCK.lock().await;
    let prev: Option<(String,)> = sqlx::query_as("SELECT hash FROM shield_audit ORDER BY id DESC LIMIT 1").fetch_optional(pool).await?;
    let prev_hash = prev.map(|(h,)| h).unwrap_or_else(|| GENESIS.to_string());
    let at = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let detail_json = detail.to_string();
    let hash = row_hash(&prev_hash, &at, agent_id, kind, actor, &detail_json);
    let id = sqlx::query("INSERT INTO shield_audit (at, agent_id, kind, actor, detail_json, prev_hash, hash) VALUES (?, ?, ?, ?, ?, ?, ?)")
        .bind(&at)
        .bind(agent_id)
        .bind(kind)
        .bind(actor)
        .bind(&detail_json)
        .bind(&prev_hash)
        .bind(&hash)
        .execute(pool)
        .await?
        .last_insert_rowid();
    Ok(id)
}

/// Changes the `actor` and `detail_json` of rows in place and keeps the chain verifiable, like
/// `crate::audit_chain::rewrite`: rows are checked while read (`Ok(Err(id))` when the chain was
/// already broken there, nothing written), `edit` gives the new fields of the rows to change, and
/// every hash from the first changed row on is recomputed in one transaction. Only the erasure of
/// a person's data uses it (`privacy::person`, session 20a). Returns the rows changed.
pub async fn rewrite(
    pool: &SqlitePool,
    edit: &mut (dyn FnMut(&str, &str) -> Option<(String, String)> + Send),
) -> Result<Result<u64, i64>, sqlx::Error> {
    super::db::ensure_schema(pool).await?;
    type Row = (i64, String, Option<i64>, String, String, String, String, String);
    let _guard = WRITE_LOCK.lock().await;
    let mut tx = pool.begin().await?;
    let rows: Vec<Row> =
        sqlx::query_as("SELECT id, at, agent_id, kind, actor, detail_json, prev_hash, hash FROM shield_audit ORDER BY id").fetch_all(&mut *tx).await?;
    let (mut stored_prev, mut new_prev, mut changed) = (GENESIS.to_string(), GENESIS.to_string(), 0_u64);
    for (id, at, agent_id, kind, actor, detail_json, prev_hash, hash) in rows {
        if prev_hash != stored_prev || row_hash(&prev_hash, &at, agent_id, &kind, &actor, &detail_json) != hash {
            return Ok(Err(id));
        }
        stored_prev = hash.clone();
        let edited = edit(&actor, &detail_json);
        let is_changed = edited.is_some();
        let (actor, detail_json) = edited.unwrap_or((actor, detail_json));
        let new_hash = row_hash(&new_prev, &at, agent_id, &kind, &actor, &detail_json);
        if is_changed || new_hash != hash {
            sqlx::query("UPDATE shield_audit SET actor = ?, detail_json = ?, prev_hash = ?, hash = ? WHERE id = ?")
                .bind(&actor)
                .bind(&detail_json)
                .bind(&new_prev)
                .bind(&new_hash)
                .bind(id)
                .execute(&mut *tx)
                .await?;
            changed += u64::from(is_changed);
        }
        new_prev = new_hash;
    }
    tx.commit().await?;
    Ok(Ok(changed))
}

/// `Ok(None)` when the whole chain is intact, `Ok(Some(id))` with the first row that does not match.
pub async fn verify(pool: &SqlitePool) -> Result<Option<i64>, sqlx::Error> {
    super::db::ensure_schema(pool).await?;
    type Row = (i64, String, Option<i64>, String, String, String, String, String);
    let rows: Vec<Row> =
        sqlx::query_as("SELECT id, at, agent_id, kind, actor, detail_json, prev_hash, hash FROM shield_audit ORDER BY id").fetch_all(pool).await?;
    let mut expected_prev = GENESIS.to_string();
    for (id, at, agent_id, kind, actor, detail_json, prev_hash, hash) in rows {
        if prev_hash != expected_prev || row_hash(&prev_hash, &at, agent_id, &kind, &actor, &detail_json) != hash {
            return Ok(Some(id));
        }
        expected_prev = hash;
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    async fn pool() -> SqlitePool {
        SqlitePool::connect("sqlite::memory:").await.expect("memory db")
    }

    #[tokio::test]
    async fn an_intact_chain_verifies_and_an_edited_row_is_found() {
        let pool = pool().await;
        record(&pool, Some(1), "agent_created", "admin", &json!({"name": "a"})).await.unwrap();
        let second = record(&pool, Some(1), "run_started", "admin", &json!({"run": 1})).await.unwrap();
        record(&pool, None, "kill_all", "admin", &json!({})).await.unwrap();
        assert_eq!(verify(&pool).await.unwrap(), None);
        sqlx::query("UPDATE shield_audit SET detail_json = '{\"run\":2}' WHERE id = ?").bind(second).execute(&pool).await.unwrap();
        assert_eq!(verify(&pool).await.unwrap(), Some(second));
    }

    #[tokio::test]
    async fn a_deleted_row_breaks_the_chain() {
        let pool = pool().await;
        let first = record(&pool, Some(1), "a", "admin", &json!({})).await.unwrap();
        let second = record(&pool, Some(1), "b", "admin", &json!({})).await.unwrap();
        sqlx::query("DELETE FROM shield_audit WHERE id = ?").bind(first).execute(&pool).await.unwrap();
        assert_eq!(verify(&pool).await.unwrap(), Some(second));
    }
}
