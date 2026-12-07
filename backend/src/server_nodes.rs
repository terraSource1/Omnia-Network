// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The remote servers of the Python server agent, kept in the database (session 20b-srv B) so a
//! restart of Omnia does not forget them: table `server_nodes`, created on first write, one row
//! per `server_id` with what its last push said (name, site, IP, OS, inventory link) and when it
//! was first and last seen. Their telemetry stays in memory (`server_monitor_routes`).
//!
//! Everything here comes from an agent push: texts are cleaned of control characters and cut
//! (`MAX_TEXT`), and the table holds at most `max_nodes` rows (fewer under `OMNIA_PROFILE=lite`):
//! a push from one more new server is refused, a known one is always updated.

use crate::endpoint_agents::clean_text;
use serde_json::{json, Value};
use sqlx::{Row, SqlitePool};

const TABLE: &str = "CREATE TABLE IF NOT EXISTS server_nodes (id TEXT PRIMARY KEY, name TEXT NOT NULL DEFAULT '', \
     site TEXT NOT NULL DEFAULT '', ip TEXT NOT NULL DEFAULT '', os TEXT NOT NULL DEFAULT '', inventory_kind TEXT, \
     inventory_id INTEGER, first_seen REAL NOT NULL, last_seen REAL NOT NULL)";

/// Longest stored text (name, site, IP, OS), in characters.
pub const MAX_TEXT: usize = 200;
/// Longest server id kept; a longer one is refused like a full table.
pub const MAX_ID: usize = 100;
/// Servers kept at most (normal and lite profile).
pub const MAX_NODES: i64 = 200;
pub const MAX_NODES_LITE: i64 = 50;

pub fn max_nodes(lite: bool) -> i64 {
    if lite { MAX_NODES_LITE } else { MAX_NODES }
}

/// One remote server as stored.
#[derive(Debug, Clone, PartialEq)]
pub struct StoredNode {
    pub id: String,
    pub name: String,
    pub site: String,
    pub ip: String,
    pub os: String,
    /// The endpoint agent whose inventory belongs to this server (`server_node.inventory`).
    pub inventory_agent: Option<i64>,
    pub first_seen: f64,
    pub last_seen: f64,
}

impl StoredNode {
    /// The node record `/api/server/nodes` and `/metrics` use (same keys as a live push).
    pub fn to_json(&self) -> Value {
        let mut node = json!({
            "id": self.id, "name": self.name, "site": self.site, "type": "remote", "last_seen": self.last_seen,
            "status": "online", "ip": self.ip, "first_seen": self.first_seen, "os": self.os,
        });
        if let Some(id) = self.inventory_agent {
            node["inventory"] = json!({ "kind": "agent", "id": id });
        }
        node
    }
}

#[derive(Debug, PartialEq)]
pub enum Refused {
    /// The table already holds `max_nodes` other servers, or the id is too long.
    Full,
    Storage(String),
}

pub fn clean(raw: &str) -> String {
    clean_text(raw, MAX_TEXT)
}

async fn ensure_table(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query(TABLE).execute(pool).await.map(|_| ())
}

async fn table_present(pool: &SqlitePool) -> bool {
    sqlx::query_scalar::<_, i64>("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'server_nodes'")
        .fetch_optional(pool)
        .await
        .ok()
        .flatten()
        .is_some()
}

/// Records a push of `node` at `now`: a new row (first seen now) or the known row updated. A new
/// server beyond `max` rows is refused (`Refused::Full`); the empty OS of an old agent keeps the
/// stored one.
pub async fn upsert(pool: &SqlitePool, node: &StoredNode, now: f64, max: i64) -> Result<(), Refused> {
    let storage = |e: sqlx::Error| Refused::Storage(e.to_string());
    if node.id.is_empty() || node.id.chars().count() > MAX_ID || node.id.chars().any(char::is_control) {
        return Err(Refused::Full);
    }
    ensure_table(pool).await.map_err(storage)?;
    let mut tx = pool.begin().await.map_err(storage)?;
    let known: Option<i64> = sqlx::query_scalar("SELECT 1 FROM server_nodes WHERE id = ?").bind(&node.id).fetch_optional(&mut *tx).await.map_err(storage)?;
    if known.is_none() {
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM server_nodes").fetch_one(&mut *tx).await.map_err(storage)?;
        if count >= max {
            return Err(Refused::Full);
        }
    }
    sqlx::query(
        "INSERT INTO server_nodes (id, name, site, ip, os, inventory_kind, inventory_id, first_seen, last_seen) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8) \
         ON CONFLICT(id) DO UPDATE SET name = excluded.name, site = excluded.site, ip = excluded.ip, \
         os = CASE WHEN excluded.os = '' THEN os ELSE excluded.os END, inventory_kind = excluded.inventory_kind, \
         inventory_id = excluded.inventory_id, last_seen = excluded.last_seen",
    )
    .bind(&node.id)
    .bind(clean(&node.name))
    .bind(clean(&node.site))
    .bind(clean(&node.ip))
    .bind(clean(&node.os))
    .bind(node.inventory_agent.map(|_| "agent"))
    .bind(node.inventory_agent)
    .bind(now)
    .execute(&mut *tx)
    .await
    .map_err(storage)?;
    tx.commit().await.map_err(storage)
}

fn from_row(row: &sqlx::sqlite::SqliteRow) -> StoredNode {
    let kind: Option<String> = row.try_get("inventory_kind").ok().flatten();
    StoredNode {
        id: row.try_get("id").unwrap_or_default(),
        name: row.try_get("name").unwrap_or_default(),
        site: row.try_get("site").unwrap_or_default(),
        ip: row.try_get("ip").unwrap_or_default(),
        os: row.try_get("os").unwrap_or_default(),
        inventory_agent: if kind.as_deref() == Some("agent") { row.try_get("inventory_id").ok().flatten() } else { None },
        first_seen: row.try_get("first_seen").unwrap_or_default(),
        last_seen: row.try_get("last_seen").unwrap_or_default(),
    }
}

const SELECT: &str = "SELECT id, name, site, ip, os, inventory_kind, inventory_id, first_seen, last_seen FROM server_nodes";

/// Every stored server, by id (none while the table does not exist: reads never create it).
pub async fn list(pool: &SqlitePool) -> Vec<StoredNode> {
    if !table_present(pool).await {
        return Vec::new();
    }
    let sql = format!("{SELECT} ORDER BY id LIMIT {MAX_NODES}");
    match sqlx::query(&sql).fetch_all(pool).await {
        Ok(rows) => rows.iter().map(from_row).collect(),
        Err(e) => {
            tracing::warn!("server nodes not read: {e}");
            Vec::new()
        }
    }
}

pub async fn get(pool: &SqlitePool, id: &str) -> Option<StoredNode> {
    if !table_present(pool).await {
        return None;
    }
    let sql = format!("{SELECT} WHERE id = ?");
    sqlx::query(&sql).bind(id).fetch_optional(pool).await.ok().flatten().map(|r| from_row(&r))
}

/// Removes the server's row and its history (`srv:node:<id>` in the three `metrics_store`
/// tables). True when a row was removed.
pub async fn delete(pool: &SqlitePool, id: &str) -> Result<bool, sqlx::Error> {
    let removed = if table_present(pool).await {
        sqlx::query("DELETE FROM server_nodes WHERE id = ?").bind(id).execute(pool).await?.rows_affected() > 0
    } else {
        false
    };
    // samples, online state, uptime intervals, thresholds and alerts (server_history, part A)
    crate::server_history::delete_server(pool, crate::server_history::ServerSource::Node, id).await?;
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::sqlite::SqlitePoolOptions;

    async fn pool() -> SqlitePool {
        SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap()
    }

    fn node(id: &str) -> StoredNode {
        StoredNode {
            id: id.into(), name: "Web".into(), site: "Milano".into(), ip: "10.0.0.5".into(), os: "Linux 6.8".into(),
            inventory_agent: None, first_seen: 0.0, last_seen: 0.0,
        }
    }

    #[tokio::test]
    async fn reads_create_nothing_and_a_push_is_kept() {
        let pool = pool().await;
        assert!(list(&pool).await.is_empty());
        assert!(get(&pool, "web").await.is_none());
        assert!(!table_present(&pool).await, "a read never creates the table");
        upsert(&pool, &node("web"), 100.0, 10).await.unwrap();
        let stored = get(&pool, "web").await.unwrap();
        assert_eq!((stored.first_seen, stored.last_seen, stored.os.as_str()), (100.0, 100.0, "Linux 6.8"));
        // a later push updates what it says and the last seen, keeps the first seen, and an
        // empty OS (an older agent) keeps the stored one
        let later = StoredNode { name: "Web 2".into(), os: String::new(), inventory_agent: Some(7), ..node("web") };
        upsert(&pool, &later, 160.0, 10).await.unwrap();
        let stored = get(&pool, "web").await.unwrap();
        assert_eq!((stored.name.as_str(), stored.first_seen, stored.last_seen), ("Web 2", 100.0, 160.0));
        assert_eq!((stored.os.as_str(), stored.inventory_agent), ("Linux 6.8", Some(7)));
        assert_eq!(stored.to_json()["inventory"], json!({ "kind": "agent", "id": 7 }));
    }

    #[tokio::test]
    async fn texts_are_cleaned_and_the_table_is_capped() {
        let pool = pool().await;
        let dirty = StoredNode { name: format!("a\u{1b}[31m{}", "x".repeat(500)), ..node("n1") };
        upsert(&pool, &dirty, 1.0, 2).await.unwrap();
        let name = get(&pool, "n1").await.unwrap().name;
        assert!(!name.contains('\u{1b}') && name.chars().count() == MAX_TEXT);
        upsert(&pool, &node("n2"), 1.0, 2).await.unwrap();
        assert_eq!(upsert(&pool, &node("n3"), 1.0, 2).await, Err(Refused::Full), "a third server is refused");
        upsert(&pool, &node("n2"), 2.0, 2).await.expect("a known server is still updated");
        assert_eq!(upsert(&pool, &node(&"i".repeat(MAX_ID + 1)), 1.0, 9).await, Err(Refused::Full));
        assert_eq!(upsert(&pool, &node("bad\nid"), 1.0, 9).await, Err(Refused::Full));
        assert_eq!(list(&pool).await.iter().map(|n| n.id.as_str()).collect::<Vec<_>>(), ["n1", "n2"]);
        assert!(max_nodes(true) < max_nodes(false));
    }

    #[tokio::test]
    async fn delete_removes_the_row_and_its_history_only() {
        let pool = pool().await;
        upsert(&pool, &node("web"), 1.0, 10).await.unwrap();
        let sample = |target: &str| crate::metrics_store::Sample {
            source: "agent", device_id: None, target: target.into(), metric: "cpu.percent".into(), value: 5.0, ts: 1_000_000.0,
        };
        crate::metrics_store::record_samples(&pool, &[sample("srv:node:web"), sample("srv:node:db")]).await.unwrap();
        assert!(delete(&pool, "web").await.unwrap());
        assert!(get(&pool, "web").await.is_none());
        assert!(crate::metrics_store::metrics_of(&pool, "srv:node:web").await.is_empty());
        assert_eq!(crate::metrics_store::metrics_of(&pool, "srv:node:db").await, ["cpu.percent"], "other servers keep theirs");
        assert!(!delete(&pool, "web").await.unwrap(), "nothing left to remove");
        // without any table: nothing to remove, no error
        assert!(!delete(&self::pool().await, "x").await.unwrap());
    }
}
