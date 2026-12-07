// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The `suppliers` table (created on first use) and the validation of what an Admin sends.

use super::risk::{self, Inputs, Risk, ACCESS_LEVELS, ACCESS_TYPES, CLAUSES, DATA_ACCESS, LEVELS};
use chrono::NaiveDate;
use serde_json::{json, Map, Value};
use sqlx::{Row, SqlitePool};

pub const MAX_NAME_CHARS: usize = 120;
pub const MAX_SERVICE_CHARS: usize = 200;
pub const MAX_CONTACT_CHARS: usize = 200;
pub const MAX_NOTES_CHARS: usize = 2000;
pub const MAX_REASON_CHARS: usize = 500;
/// Rows at most (halved under `Settings.lite`).
pub const MAX_SUPPLIERS: i64 = 2000;

pub fn max_suppliers(lite: bool) -> i64 {
    if lite {
        MAX_SUPPLIERS / 2
    } else {
        MAX_SUPPLIERS
    }
}

const CLAUSE_COLUMNS: [&str; 5] = ["clause_security", "clause_incident_notification", "clause_audit_right", "clause_data_location", "clause_subcontractors"];

pub async fn ensure_tables(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS suppliers (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, \
         service TEXT NOT NULL DEFAULT '', contact TEXT NOT NULL DEFAULT '', notes TEXT NOT NULL DEFAULT '', \
         access_type TEXT NOT NULL DEFAULT 'none', access_level TEXT NOT NULL DEFAULT 'none', data_access TEXT NOT NULL DEFAULT 'none', \
         clause_security INTEGER NOT NULL DEFAULT 0, clause_incident_notification INTEGER NOT NULL DEFAULT 0, \
         clause_audit_right INTEGER NOT NULL DEFAULT 0, clause_data_location INTEGER NOT NULL DEFAULT 0, \
         clause_subcontractors INTEGER NOT NULL DEFAULT 0, last_assessment TEXT, next_review TEXT, \
         risk_override TEXT, override_reason TEXT NOT NULL DEFAULT '', override_by TEXT NOT NULL DEFAULT '', override_at REAL, \
         created_at REAL NOT NULL, updated_at REAL NOT NULL, updated_by TEXT NOT NULL DEFAULT '', \
         reminded_for TEXT, reminded_stage INTEGER NOT NULL DEFAULT 0)",
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// True when the table exists (the reminder job never creates it).
pub async fn table_exists(pool: &SqlitePool) -> Result<bool, sqlx::Error> {
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'suppliers'").fetch_one(pool).await?;
    Ok(n > 0)
}

/// A supplier as an Admin sends it, validated.
#[derive(Debug, Clone, PartialEq)]
pub struct Draft {
    pub name: String,
    pub service: String,
    pub contact: String,
    pub notes: String,
    pub access_type: String,
    pub access_level: String,
    pub data_access: String,
    pub clauses: [bool; 5],
    pub last_assessment: Option<NaiveDate>,
    pub next_review: Option<NaiveDate>,
}

fn text(map: &Map<String, Value>, key: &str, max: usize, multiline: bool) -> Result<String, &'static str> {
    let raw = match map.get(key) {
        None | Some(Value::Null) => "",
        Some(Value::String(s)) => s.as_str(),
        Some(_) => return Err("bad_text"),
    };
    let value = raw.trim().replace("\r\n", "\n");
    if value.chars().count() > max {
        return Err("too_long");
    }
    if value.chars().any(|c| c.is_control() && !(multiline && (c == '\n' || c == '\t'))) {
        return Err("bad_text");
    }
    Ok(value)
}

fn choice(map: &Map<String, Value>, key: &str, allowed: &[&str]) -> Result<String, &'static str> {
    match map.get(key) {
        None | Some(Value::Null) => Ok("none".into()),
        Some(Value::String(s)) if allowed.contains(&s.as_str()) => Ok(s.clone()),
        Some(_) => Err("bad_choice"),
    }
}

pub fn parse_date(value: Option<&Value>) -> Result<Option<NaiveDate>, &'static str> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if s.trim().is_empty() => Ok(None),
        Some(Value::String(s)) => NaiveDate::parse_from_str(s.trim(), "%Y-%m-%d").map(Some).map_err(|_| "bad_date"),
        Some(_) => Err("bad_date"),
    }
}

/// Validates `{name, service, contact, notes, access_type, access_level, data_access,
/// clauses: {security, incident_notification, audit_right, data_location, subcontractors},
/// last_assessment, next_review}` (dates `YYYY-MM-DD` or empty).
pub fn parse_draft(body: &[u8]) -> Result<Draft, &'static str> {
    let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(body) else { return Err("bad_json") };
    let name = text(&map, "name", MAX_NAME_CHARS, false)?;
    if name.is_empty() {
        return Err("name_required");
    }
    let mut clauses = [false; 5];
    match map.get("clauses") {
        None | Some(Value::Null) => {}
        Some(Value::Object(c)) => {
            for (i, key) in CLAUSES.iter().enumerate() {
                clauses[i] = match c.get(*key) {
                    None | Some(Value::Null) => false,
                    Some(Value::Bool(b)) => *b,
                    Some(_) => return Err("bad_clauses"),
                };
            }
        }
        Some(_) => return Err("bad_clauses"),
    }
    let last_assessment = parse_date(map.get("last_assessment"))?;
    let next_review = parse_date(map.get("next_review"))?;
    if let (Some(last), Some(next)) = (last_assessment, next_review) {
        if next < last {
            return Err("review_before_assessment");
        }
    }
    Ok(Draft {
        name,
        service: text(&map, "service", MAX_SERVICE_CHARS, false)?,
        contact: text(&map, "contact", MAX_CONTACT_CHARS, false)?,
        notes: text(&map, "notes", MAX_NOTES_CHARS, true)?,
        access_type: choice(&map, "access_type", &ACCESS_TYPES)?,
        access_level: choice(&map, "access_level", &ACCESS_LEVELS)?,
        data_access: choice(&map, "data_access", &DATA_ACCESS)?,
        clauses,
        last_assessment,
        next_review,
    })
}

/// Validates `{level, reason}`: a level with a reason (3 to 500 characters), or `level: null`
/// to clear the override.
pub fn parse_override(body: &[u8]) -> Result<Option<(String, String)>, &'static str> {
    let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(body) else { return Err("bad_json") };
    let level = match map.get("level") {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::String(s)) if LEVELS.contains(&s.as_str()) => s.clone(),
        Some(_) => return Err("bad_level"),
    };
    let reason = text(&map, "reason", MAX_REASON_CHARS, true)?;
    if reason.chars().count() < 3 {
        return Err("reason_required");
    }
    Ok(Some((level, reason)))
}

/// A stored supplier with its computed risk.
#[derive(Debug, Clone)]
pub struct Supplier {
    pub id: i64,
    pub draft: Draft,
    pub risk_override: Option<String>,
    pub override_reason: String,
    pub override_by: String,
    pub override_at: Option<f64>,
    pub created_at: f64,
    pub updated_at: f64,
    pub updated_by: String,
    pub reminded_for: Option<String>,
    pub reminded_stage: i64,
}

impl Supplier {
    pub fn risk(&self, today: NaiveDate) -> Risk {
        let d = &self.draft;
        risk::compute(
            &Inputs {
                access_type: &d.access_type,
                access_level: &d.access_level,
                data_access: &d.data_access,
                clauses: d.clauses,
                last_assessment: d.last_assessment,
                next_review: d.next_review,
            },
            today,
        )
    }

    /// The level that counts: the Admin override, otherwise the computed one.
    pub fn level(&self, today: NaiveDate) -> String {
        self.risk_override.clone().unwrap_or_else(|| self.risk(today).level.to_string())
    }

    pub fn to_json(&self, today: NaiveDate) -> Value {
        let d = &self.draft;
        let clauses: Map<String, Value> = CLAUSES.iter().zip(d.clauses).map(|(k, v)| (k.to_string(), Value::Bool(v))).collect();
        let date = |x: Option<NaiveDate>| x.map(|d| d.format("%Y-%m-%d").to_string());
        json!({
            "id": self.id, "name": d.name, "service": d.service, "contact": d.contact, "notes": d.notes,
            "access_type": d.access_type, "access_level": d.access_level, "data_access": d.data_access, "clauses": clauses,
            "last_assessment": date(d.last_assessment), "next_review": date(d.next_review),
            "review_overdue": d.next_review.is_some_and(|n| n < today),
            "risk": self.risk(today), "level": self.level(today),
            "override": self.risk_override.as_ref().map(|l| json!({ "level": l, "reason": self.override_reason, "by": self.override_by, "at": self.override_at })),
            "created_at": self.created_at, "updated_at": self.updated_at, "updated_by": self.updated_by,
        })
    }
}

const COLUMNS: &str = "id, name, service, contact, notes, access_type, access_level, data_access, clause_security, \
    clause_incident_notification, clause_audit_right, clause_data_location, clause_subcontractors, last_assessment, next_review, \
    risk_override, override_reason, override_by, override_at, created_at, updated_at, updated_by, reminded_for, reminded_stage";

fn stored_date(raw: Option<String>) -> Option<NaiveDate> {
    raw.and_then(|s| NaiveDate::parse_from_str(&s, "%Y-%m-%d").ok())
}

fn from_row(row: &sqlx::sqlite::SqliteRow) -> Supplier {
    let mut clauses = [false; 5];
    for (i, col) in CLAUSE_COLUMNS.iter().enumerate() {
        clauses[i] = row.get::<i64, _>(*col) != 0;
    }
    Supplier {
        id: row.get("id"),
        draft: Draft {
            name: row.get("name"),
            service: row.get("service"),
            contact: row.get("contact"),
            notes: row.get("notes"),
            access_type: row.get("access_type"),
            access_level: row.get("access_level"),
            data_access: row.get("data_access"),
            clauses,
            last_assessment: stored_date(row.get("last_assessment")),
            next_review: stored_date(row.get("next_review")),
        },
        risk_override: row.get("risk_override"),
        override_reason: row.get("override_reason"),
        override_by: row.get("override_by"),
        override_at: row.get("override_at"),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
        updated_by: row.get("updated_by"),
        reminded_for: row.get("reminded_for"),
        reminded_stage: row.get("reminded_stage"),
    }
}

pub async fn list(pool: &SqlitePool) -> Result<Vec<Supplier>, sqlx::Error> {
    let rows = sqlx::query(&format!("SELECT {COLUMNS} FROM suppliers ORDER BY name COLLATE NOCASE, id")).fetch_all(pool).await?;
    Ok(rows.iter().map(from_row).collect())
}

pub async fn get(pool: &SqlitePool, id: i64) -> Result<Option<Supplier>, sqlx::Error> {
    let row = sqlx::query(&format!("SELECT {COLUMNS} FROM suppliers WHERE id = ?")).bind(id).fetch_optional(pool).await?;
    Ok(row.as_ref().map(from_row))
}

pub async fn count(pool: &SqlitePool) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT COUNT(*) FROM suppliers").fetch_one(pool).await
}

fn date_text(d: Option<NaiveDate>) -> Option<String> {
    d.map(|d| d.format("%Y-%m-%d").to_string())
}

pub async fn insert(pool: &SqlitePool, d: &Draft, user: &str) -> Result<i64, sqlx::Error> {
    let now = crate::util_time::now_secs();
    let done = sqlx::query(
        "INSERT INTO suppliers (name, service, contact, notes, access_type, access_level, data_access, clause_security, \
         clause_incident_notification, clause_audit_right, clause_data_location, clause_subcontractors, last_assessment, next_review, \
         created_at, updated_at, updated_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&d.name)
    .bind(&d.service)
    .bind(&d.contact)
    .bind(&d.notes)
    .bind(&d.access_type)
    .bind(&d.access_level)
    .bind(&d.data_access)
    .bind(d.clauses[0])
    .bind(d.clauses[1])
    .bind(d.clauses[2])
    .bind(d.clauses[3])
    .bind(d.clauses[4])
    .bind(date_text(d.last_assessment))
    .bind(date_text(d.next_review))
    .bind(now)
    .bind(now)
    .bind(user)
    .execute(pool)
    .await?;
    Ok(done.last_insert_rowid())
}

/// Returns false when no supplier has `id`.
pub async fn update(pool: &SqlitePool, id: i64, d: &Draft, user: &str) -> Result<bool, sqlx::Error> {
    let done = sqlx::query(
        "UPDATE suppliers SET name = ?, service = ?, contact = ?, notes = ?, access_type = ?, access_level = ?, data_access = ?, \
         clause_security = ?, clause_incident_notification = ?, clause_audit_right = ?, clause_data_location = ?, clause_subcontractors = ?, \
         last_assessment = ?, next_review = ?, updated_at = ?, updated_by = ? WHERE id = ?",
    )
    .bind(&d.name)
    .bind(&d.service)
    .bind(&d.contact)
    .bind(&d.notes)
    .bind(&d.access_type)
    .bind(&d.access_level)
    .bind(&d.data_access)
    .bind(d.clauses[0])
    .bind(d.clauses[1])
    .bind(d.clauses[2])
    .bind(d.clauses[3])
    .bind(d.clauses[4])
    .bind(date_text(d.last_assessment))
    .bind(date_text(d.next_review))
    .bind(crate::util_time::now_secs())
    .bind(user)
    .bind(id)
    .execute(pool)
    .await?;
    Ok(done.rows_affected() > 0)
}

pub async fn set_override(pool: &SqlitePool, id: i64, value: Option<(String, String)>, user: &str) -> Result<bool, sqlx::Error> {
    let (level, reason, by, at) = match value {
        Some((level, reason)) => (Some(level), reason, user.to_string(), Some(crate::util_time::now_secs())),
        None => (None, String::new(), String::new(), None),
    };
    let done = sqlx::query("UPDATE suppliers SET risk_override = ?, override_reason = ?, override_by = ?, override_at = ? WHERE id = ?")
        .bind(level)
        .bind(reason)
        .bind(by)
        .bind(at)
        .bind(id)
        .execute(pool)
        .await?;
    Ok(done.rows_affected() > 0)
}

pub async fn delete(pool: &SqlitePool, id: i64) -> Result<bool, sqlx::Error> {
    let done = sqlx::query("DELETE FROM suppliers WHERE id = ?").bind(id).execute(pool).await?;
    Ok(done.rows_affected() > 0)
}

pub async fn mark_reminded(pool: &SqlitePool, id: i64, review: &str, stage: i64) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE suppliers SET reminded_for = ?, reminded_stage = ? WHERE id = ?").bind(review).bind(stage).bind(id).execute(pool).await?;
    Ok(())
}
