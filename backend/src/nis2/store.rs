// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The NIS2 incident tables, created on first use. Incident text and references may hold
//! personal data: the routes are Admin-only and nothing here is logged.

use serde::Serialize;
use sqlx::SqlitePool;

/// Most incidents kept; the oldest closed ones go first when the cap is reached.
pub const MAX_INCIDENTS: i64 = 2000;
/// Most history events kept per incident.
pub const MAX_EVENTS_PER_INCIDENT: i64 = 500;

/// One incident. Times are Unix seconds (UTC). `confirmed_at` is when the company became aware
/// of a significant incident: the deadlines run from it. The `*_sent_at` stage times are set by
/// a person pressing "sent" (Omnia sends nothing), with an optional reference number.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct Incident {
    pub id: i64,
    pub title: String,
    pub description: String,
    /// ISO 3166-1 alpha-2 code of the country profile (`IT`, `DE`).
    pub country: String,
    /// `low` / `medium` / `high` / `critical`
    pub severity: String,
    /// `open` / `closed`
    pub status: String,
    pub detected_at: f64,
    pub confirmed_at: Option<f64>,
    /// Ids of linked rows of the `threats` table, as a JSON list of integers (see `threat_ids()`).
    #[serde(skip)]
    pub threat_ids_json: String,
    pub early_warning_sent_at: Option<f64>,
    pub early_warning_ref: String,
    pub notification_sent_at: Option<f64>,
    pub notification_ref: String,
    pub final_report_sent_at: Option<f64>,
    pub final_report_ref: String,
    pub created_by: String,
    pub created_at: f64,
    pub updated_at: f64,
    pub closed_at: Option<f64>,
}

impl Incident {
    /// The linked threat ids (an unreadable list reads as empty).
    pub fn threat_ids(&self) -> Vec<i64> {
        serde_json::from_str(&self.threat_ids_json).unwrap_or_default()
    }
}

pub(crate) const COLUMNS: &str = "id, title, description, country, severity, status, detected_at, confirmed_at, threat_ids AS threat_ids_json, \
     early_warning_sent_at, early_warning_ref, notification_sent_at, notification_ref, final_report_sent_at, final_report_ref, \
     created_by, created_at, updated_at, closed_at";

pub async fn ensure_tables(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    for sql in [
        "CREATE TABLE IF NOT EXISTS nis2_incidents (id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, \
         description TEXT NOT NULL DEFAULT '', country TEXT NOT NULL, severity TEXT NOT NULL DEFAULT 'medium', \
         status TEXT NOT NULL DEFAULT 'open', detected_at REAL NOT NULL, confirmed_at REAL, threat_ids TEXT NOT NULL DEFAULT '[]', \
         early_warning_sent_at REAL, early_warning_ref TEXT NOT NULL DEFAULT '', notification_sent_at REAL, \
         notification_ref TEXT NOT NULL DEFAULT '', final_report_sent_at REAL, final_report_ref TEXT NOT NULL DEFAULT '', \
         created_by TEXT NOT NULL DEFAULT '', created_at REAL NOT NULL, updated_at REAL NOT NULL, closed_at REAL)",
        "CREATE INDEX IF NOT EXISTS idx_nis2_incidents_status ON nis2_incidents (status, confirmed_at)",
        "CREATE TABLE IF NOT EXISTS nis2_incident_events (id INTEGER PRIMARY KEY AUTOINCREMENT, incident_id INTEGER NOT NULL, \
         at REAL NOT NULL, username TEXT NOT NULL DEFAULT '', action TEXT NOT NULL, note TEXT NOT NULL DEFAULT '')",
        "CREATE INDEX IF NOT EXISTS idx_nis2_incident_events_incident ON nis2_incident_events (incident_id, id)",
        "CREATE TABLE IF NOT EXISTS nis2_reminders_sent (incident_id INTEGER NOT NULL, stage TEXT NOT NULL, kind TEXT NOT NULL, \
         sent_at REAL NOT NULL, PRIMARY KEY (incident_id, stage, kind))",
    ] {
        sqlx::query(sql).execute(pool).await?;
    }
    Ok(())
}

/// The editable fields of an incident, already validated (`super::input`).
#[derive(Debug, Clone, PartialEq)]
pub struct IncidentFields {
    pub title: String,
    pub description: String,
    pub country: String,
    pub severity: String,
    pub detected_at: f64,
    pub confirmed_at: Option<f64>,
    pub threat_ids: Vec<i64>,
}

/// One history entry: what was done to an incident, by whom, when.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct Event {
    pub id: i64,
    pub at: f64,
    pub username: String,
    pub action: String,
    pub note: String,
}

#[derive(Debug, PartialEq)]
pub enum StoreError {
    /// The cap is reached and no closed incident can make room.
    Full,
    NotFound,
    Db(String),
}

impl From<sqlx::Error> for StoreError {
    fn from(e: sqlx::Error) -> Self {
        StoreError::Db(e.to_string())
    }
}

/// Appends a history entry and keeps at most `MAX_EVENTS_PER_INCIDENT` per incident.
pub async fn add_event(pool: &SqlitePool, incident_id: i64, user: &str, action: &str, note: &str) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO nis2_incident_events (incident_id, at, username, action, note) VALUES (?, ?, ?, ?, ?)")
        .bind(incident_id)
        .bind(crate::util_time::now_secs())
        .bind(user)
        .bind(action)
        .bind(note)
        .execute(pool)
        .await?;
    sqlx::query(
        "DELETE FROM nis2_incident_events WHERE incident_id = ? AND id NOT IN \
         (SELECT id FROM nis2_incident_events WHERE incident_id = ? ORDER BY id DESC LIMIT ?)",
    )
    .bind(incident_id)
    .bind(incident_id)
    .bind(MAX_EVENTS_PER_INCIDENT)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn events(pool: &SqlitePool, incident_id: i64) -> Result<Vec<Event>, sqlx::Error> {
    sqlx::query_as("SELECT id, at, username, action, note FROM nis2_incident_events WHERE incident_id = ? ORDER BY id")
        .bind(incident_id)
        .fetch_all(pool)
        .await
}

/// Every incident, open ones first, newest first.
pub async fn list(pool: &SqlitePool) -> Result<Vec<Incident>, sqlx::Error> {
    ensure_tables(pool).await?;
    sqlx::query_as(&format!("SELECT {COLUMNS} FROM nis2_incidents ORDER BY status = 'closed', COALESCE(confirmed_at, detected_at) DESC, id DESC LIMIT ?"))
        .bind(MAX_INCIDENTS)
        .fetch_all(pool)
        .await
}

/// Open incidents that are confirmed (their deadlines run).
pub async fn open_confirmed(pool: &SqlitePool) -> Result<Vec<Incident>, sqlx::Error> {
    ensure_tables(pool).await?;
    sqlx::query_as(&format!("SELECT {COLUMNS} FROM nis2_incidents WHERE status = 'open' AND confirmed_at IS NOT NULL ORDER BY id LIMIT ?"))
        .bind(MAX_INCIDENTS)
        .fetch_all(pool)
        .await
}

fn threat_ids_json(ids: &[i64]) -> String {
    serde_json::to_string(ids).unwrap_or_else(|_| "[]".into())
}

/// Stores a new incident; when the cap is reached the oldest closed incident (and its history)
/// makes room, and with none closed the incident is refused.
pub async fn create(pool: &SqlitePool, fields: &IncidentFields, user: &str) -> Result<i64, StoreError> {
    ensure_tables(pool).await?;
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM nis2_incidents").fetch_one(pool).await?;
    if count >= MAX_INCIDENTS {
        let oldest: Option<i64> =
            sqlx::query_scalar("SELECT id FROM nis2_incidents WHERE status = 'closed' ORDER BY closed_at, id LIMIT 1").fetch_optional(pool).await?;
        let Some(oldest) = oldest else { return Err(StoreError::Full) };
        sqlx::query("DELETE FROM nis2_incident_events WHERE incident_id = ?").bind(oldest).execute(pool).await?;
        sqlx::query("DELETE FROM nis2_reminders_sent WHERE incident_id = ?").bind(oldest).execute(pool).await?;
        sqlx::query("DELETE FROM nis2_incidents WHERE id = ?").bind(oldest).execute(pool).await?;
    }
    let now = crate::util_time::now_secs();
    let id = sqlx::query(
        "INSERT INTO nis2_incidents (title, description, country, severity, status, detected_at, confirmed_at, threat_ids, created_by, created_at, updated_at) \
         VALUES (?, ?, ?, ?, 'open', ?, ?, ?, ?, ?, ?)",
    )
    .bind(&fields.title)
    .bind(&fields.description)
    .bind(&fields.country)
    .bind(&fields.severity)
    .bind(fields.detected_at)
    .bind(fields.confirmed_at)
    .bind(threat_ids_json(&fields.threat_ids))
    .bind(user)
    .bind(now)
    .bind(now)
    .execute(pool)
    .await?
    .last_insert_rowid();
    add_event(pool, id, user, "created", &format!("country={} severity={}", fields.country, fields.severity)).await?;
    if let Some(confirmed) = fields.confirmed_at {
        add_event(pool, id, user, "confirmed", &format!("confirmed_at={confirmed}")).await?;
    }
    Ok(id)
}

/// Replaces the editable fields; the history names which ones changed (not their text).
pub async fn update(pool: &SqlitePool, id: i64, fields: &IncidentFields, user: &str) -> Result<Incident, StoreError> {
    let before = incident(pool, id).await.ok_or(StoreError::NotFound)?;
    sqlx::query(
        "UPDATE nis2_incidents SET title = ?, description = ?, country = ?, severity = ?, detected_at = ?, confirmed_at = ?, threat_ids = ?, updated_at = ? WHERE id = ?",
    )
    .bind(&fields.title)
    .bind(&fields.description)
    .bind(&fields.country)
    .bind(&fields.severity)
    .bind(fields.detected_at)
    .bind(fields.confirmed_at)
    .bind(threat_ids_json(&fields.threat_ids))
    .bind(crate::util_time::now_secs())
    .bind(id)
    .execute(pool)
    .await?;
    let mut changed: Vec<String> = Vec::new();
    if before.title != fields.title {
        changed.push("title".into());
    }
    if before.description != fields.description {
        changed.push("description".into());
    }
    if before.country != fields.country {
        changed.push(format!("country={}", fields.country));
    }
    if before.severity != fields.severity {
        changed.push(format!("severity={}", fields.severity));
    }
    if before.detected_at != fields.detected_at {
        changed.push(format!("detected_at={}", fields.detected_at));
    }
    if before.threat_ids() != fields.threat_ids {
        changed.push("threats".into());
    }
    if !changed.is_empty() {
        add_event(pool, id, user, "updated", &changed.join(" ")).await?;
    }
    if before.confirmed_at != fields.confirmed_at || before.country != fields.country {
        // the deadlines moved: their reminders are due again
        sqlx::query("DELETE FROM nis2_reminders_sent WHERE incident_id = ?").bind(id).execute(pool).await?;
    }
    if before.confirmed_at != fields.confirmed_at {
        let note = fields.confirmed_at.map_or("confirmed_at=none".to_string(), |c| format!("confirmed_at={c}"));
        add_event(pool, id, user, "confirmed", &note).await?;
    }
    incident(pool, id).await.ok_or(StoreError::NotFound)
}

/// Records that a person sent `stage` (`super::countries::STAGES`) at `sent_at`, or clears it
/// (`sent_at` None) when it was marked by mistake. Both stay in the history.
pub async fn mark_sent(pool: &SqlitePool, id: i64, stage: &str, sent_at: Option<f64>, reference: &str, user: &str) -> Result<Incident, StoreError> {
    let (at_col, ref_col) = match stage {
        "early_warning" => ("early_warning_sent_at", "early_warning_ref"),
        "notification" => ("notification_sent_at", "notification_ref"),
        "final_report" => ("final_report_sent_at", "final_report_ref"),
        _ => return Err(StoreError::NotFound),
    };
    incident(pool, id).await.ok_or(StoreError::NotFound)?;
    sqlx::query(&format!("UPDATE nis2_incidents SET {at_col} = ?, {ref_col} = ?, updated_at = ? WHERE id = ?"))
        .bind(sent_at)
        .bind(reference)
        .bind(crate::util_time::now_secs())
        .bind(id)
        .execute(pool)
        .await?;
    // a cleared or corrected stage (and the final report, which counts from the notification) is reminded again
    sqlx::query("DELETE FROM nis2_reminders_sent WHERE incident_id = ? AND (stage = ? OR (? = 'notification' AND stage = 'final_report'))")
        .bind(id)
        .bind(stage)
        .bind(stage)
        .execute(pool)
        .await?;
    let (action, note) = match sent_at {
        Some(at) => ("stage_sent", format!("stage={stage} sent_at={at} reference={reference}")),
        None => ("stage_unmarked", format!("stage={stage}")),
    };
    add_event(pool, id, user, action, &note).await?;
    incident(pool, id).await.ok_or(StoreError::NotFound)
}

/// Closes (`open` false) or reopens an incident. Reminders stop for closed incidents.
pub async fn set_open(pool: &SqlitePool, id: i64, open: bool, user: &str) -> Result<Incident, StoreError> {
    incident(pool, id).await.ok_or(StoreError::NotFound)?;
    let now = crate::util_time::now_secs();
    let (status, closed_at) = if open { ("open", None) } else { ("closed", Some(now)) };
    sqlx::query("UPDATE nis2_incidents SET status = ?, closed_at = ?, updated_at = ? WHERE id = ?")
        .bind(status)
        .bind(closed_at)
        .bind(now)
        .bind(id)
        .execute(pool)
        .await?;
    add_event(pool, id, user, if open { "reopened" } else { "closed" }, "").await?;
    incident(pool, id).await.ok_or(StoreError::NotFound)
}

/// The incident `id`, None when it does not exist or the table cannot be read.
pub async fn incident(pool: &SqlitePool, id: i64) -> Option<Incident> {
    ensure_tables(pool).await.ok()?;
    sqlx::query_as::<_, Incident>(&format!("SELECT {COLUMNS} FROM nis2_incidents WHERE id = ?"))
        .bind(id)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten()
}
