// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Moving a place or a room (sessions 20x, 4p): a room to another site and/or to a position among
//! the rooms of its site, a site to a position among the sites. The devices placed in a room move
//! with it. Sites have no parent.
//!
//! The order is `sort_order` (1, 2, 3...; 0 = never ordered, by name): a position renumbers the
//! siblings. A room moved to another site without a position goes after its ordered rooms.

use super::store::{caps, Node, WriteError, ROOM_ORDER};
use sqlx::SqlitePool;

/// What a move asks for: a new parent site, a position among the siblings (0 = first), or both.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Move {
    pub parent: Option<i64>,
    pub position: Option<i64>,
}

/// Highest position a request may name (the caps are far lower).
const MAX_POSITION: i64 = 10_000;

/// `{parent_id?, position?}` with at least one of them; Err with the refusal code.
pub fn parse_move(body: &[u8]) -> Result<Move, &'static str> {
    let Ok(serde_json::Value::Object(map)) = serde_json::from_slice::<serde_json::Value>(body) else { return Err("bad_json") };
    let read = |key: &str, ok: fn(i64) -> bool| match map.get(key) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(v) => v.as_i64().filter(|n| ok(*n)).map(Some).ok_or("bad_move"),
    };
    let parent = read("parent_id", |n| n > 0)?;
    let position = read("position", |n| (0..=MAX_POSITION).contains(&n))?;
    if parent.is_none() && position.is_none() {
        return Err("bad_move");
    }
    Ok(Move { parent, position })
}

/// Moves `id` of level `node`. NotFound for an unknown node or site, BadMove for a site with a
/// parent, Duplicate when the new site already has a room of that label and name, Full when the
/// new site is at its cap.
pub async fn move_node(pool: &SqlitePool, node: Node, id: i64, wanted: Move, by: &str, lite: bool) -> Result<(), WriteError> {
    let table = node.table();
    if wanted.parent.is_some() && node == Node::Site {
        return Err(WriteError::BadMove);
    }
    let mut tx = pool.begin().await?;
    let current: Option<i64> = match node {
        Node::Zone => sqlx::query_scalar("SELECT site_id FROM structure_zones WHERE id = ?").bind(id).fetch_optional(&mut *tx).await?,
        Node::Site => sqlx::query_scalar("SELECT 0 FROM structure_sites WHERE id = ?").bind(id).fetch_optional(&mut *tx).await?,
    };
    let Some(current) = current else { return Err(WriteError::NotFound) };
    let now = chrono::Utc::now().timestamp_millis() as f64 / 1000.0;
    let mut parent = current;
    if let Some(target) = wanted.parent.filter(|p| *p != current) {
        let found: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM structure_sites WHERE id = ?").bind(target).fetch_one(&mut *tx).await?;
        if found == 0 {
            return Err(WriteError::NotFound);
        }
        let siblings: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM structure_zones WHERE site_id = ?").bind(target).fetch_one(&mut *tx).await?;
        if siblings >= caps(node, lite).per_parent {
            return Err(WriteError::Full);
        }
        sqlx::query(
            "UPDATE structure_zones SET site_id = ?1, sort_order = COALESCE((SELECT MAX(sort_order) + 1 FROM structure_zones WHERE site_id = ?1 AND sort_order > 0), 0), \
             updated_at = ?2, updated_by = ?3 WHERE id = ?4",
        )
        .bind(target)
        .bind(now)
        .bind(by)
        .bind(id)
        .execute(&mut *tx)
        .await?;
        parent = target;
    }
    if let Some(position) = wanted.position {
        let sql = match node {
            Node::Zone => format!("SELECT id FROM structure_zones WHERE site_id = ? ORDER BY {ROOM_ORDER}"),
            Node::Site => "SELECT id FROM structure_sites ORDER BY CASE WHEN sort_order > 0 THEN 0 ELSE 1 END, sort_order, name COLLATE NOCASE, id".to_string(),
        };
        let mut q = sqlx::query_scalar::<_, i64>(&sql);
        if node == Node::Zone {
            q = q.bind(parent);
        }
        let mut order: Vec<i64> = q.fetch_all(&mut *tx).await?.into_iter().filter(|n| *n != id).collect();
        let at = usize::try_from(position).unwrap_or(0).min(order.len());
        order.insert(at, id);
        for (i, node_id) in order.iter().enumerate() {
            sqlx::query(&format!("UPDATE {table} SET sort_order = ? WHERE id = ?")).bind(i as i64 + 1).bind(node_id).execute(&mut *tx).await?;
        }
        sqlx::query(&format!("UPDATE {table} SET updated_at = ?, updated_by = ? WHERE id = ?")).bind(now).bind(by).bind(id).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    Ok(())
}
