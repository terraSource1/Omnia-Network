// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The texts a person edited in a draft: one row per incident and stage (`nis2_drafts`, Rust-only,
//! created on first use). At most three rows per incident; the incident table bounds the rest.

use super::template::{self, Kind, CHOICES};
use serde_json::{Map, Value};
use sqlx::SqlitePool;

/// Characters of one edited field at most.
pub const MAX_FIELD_CHARS: usize = 8000;

pub async fn ensure_tables(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS nis2_drafts (incident_id INTEGER NOT NULL, stage TEXT NOT NULL, fields_json TEXT NOT NULL DEFAULT '{}', \
         updated_at TEXT NOT NULL, updated_by TEXT NOT NULL DEFAULT '', PRIMARY KEY (incident_id, stage))",
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// What was saved for the stage: the edited fields, when and by whom.
#[derive(Default, Debug, Clone)]
pub struct Saved {
    pub fields: Map<String, Value>,
    pub updated_at: Option<String>,
    pub updated_by: String,
}

pub async fn load(pool: &SqlitePool, incident_id: i64, stage: &str) -> Result<Saved, sqlx::Error> {
    ensure_tables(pool).await?;
    let row: Option<(String, String, String)> = sqlx::query_as("SELECT fields_json, updated_at, updated_by FROM nis2_drafts WHERE incident_id = ? AND stage = ?")
        .bind(incident_id)
        .bind(stage)
        .fetch_optional(pool)
        .await?;
    Ok(row
        .map(|(json, at, by)| Saved {
            fields: serde_json::from_str::<Value>(&json).ok().and_then(|v| v.as_object().cloned()).unwrap_or_default(),
            updated_at: Some(at),
            updated_by: by,
        })
        .unwrap_or_default())
}

pub async fn save(pool: &SqlitePool, incident_id: i64, stage: &str, fields: &Map<String, Value>, user: &str) -> Result<(), sqlx::Error> {
    ensure_tables(pool).await?;
    sqlx::query(
        "INSERT INTO nis2_drafts (incident_id, stage, fields_json, updated_at, updated_by) VALUES (?, ?, ?, ?, ?) \
         ON CONFLICT (incident_id, stage) DO UPDATE SET fields_json = excluded.fields_json, updated_at = excluded.updated_at, updated_by = excluded.updated_by",
    )
    .bind(incident_id)
    .bind(stage)
    .bind(Value::Object(fields.clone()).to_string())
    .bind(crate::util_time::now_iso())
    .bind(user)
    .execute(pool)
    .await?;
    Ok(())
}

/// Forgets the edits of a stage (the draft goes back to the prefilled texts).
pub async fn reset(pool: &SqlitePool, incident_id: i64, stage: &str) -> Result<(), sqlx::Error> {
    ensure_tables(pool).await?;
    sqlx::query("DELETE FROM nis2_drafts WHERE incident_id = ? AND stage = ?").bind(incident_id).bind(stage).execute(pool).await?;
    Ok(())
}

/// Validates `{fields: {id: text}}` for `stage`: known field ids only, texts of at most
/// `MAX_FIELD_CHARS` without control characters but line breaks and tabs, choices from `CHOICES`.
/// A field left out keeps its prefilled text.
pub fn parse_fields(stage: &str, body: &[u8]) -> Result<Map<String, Value>, &'static str> {
    let Some(defs) = template::fields(stage) else { return Err("bad_stage") };
    let Ok(Value::Object(root)) = serde_json::from_slice::<Value>(body) else { return Err("bad_json") };
    let Some(Value::Object(fields)) = root.get("fields") else { return Err("bad_fields") };
    let mut out = Map::new();
    for (id, value) in fields {
        let Some(def) = defs.iter().find(|f| f.id == id) else { return Err("unknown_field") };
        let Some(text) = value.as_str() else { return Err("bad_text") };
        match def.kind {
            Kind::Choice if !CHOICES.contains(&text) => return Err("bad_choice"),
            Kind::Text if text.chars().count() > MAX_FIELD_CHARS => return Err("too_long"),
            Kind::Text if text.chars().any(|c| c.is_control() && c != '\n' && c != '\r' && c != '\t') => return Err("bad_text"),
            _ => {}
        }
        out.insert(id.clone(), Value::String(text.replace("\r\n", "\n")));
    }
    Ok(out)
}
