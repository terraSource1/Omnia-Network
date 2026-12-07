// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Deadline computation and countdown of an incident's stages, from its country profile.
//!
//! - A stage `from: awareness` is due `deadline_hours` / `deadline_months` after `confirmed_at`.
//! - A stage `from: notification_sent` (the final report: "one month after the submission of
//!   the incident notification") is due after the time the notification was marked sent; until
//!   then its due time is counted from the notification deadline and marked `provisional`.
//! - No `confirmed_at`, no countdown: the clock starts when the company becomes aware of a
//!   significant incident, which a person states.
//!
//! Months are calendar months in UTC (31 January + 1 month = 28/29 February).

use super::countries::{Profile, Stage, STAGES};
use super::store::Incident;
use chrono::{DateTime, Months, Utc};
use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct StageStatus {
    pub stage: String,
    pub local_name: String,
    pub law_ref: String,
    pub verified: bool,
    /// None before the incident is confirmed.
    pub due_at: Option<f64>,
    /// The due time depends on a stage not yet marked sent.
    pub provisional: bool,
    pub sent_at: Option<f64>,
    pub reference: String,
    /// `waiting` (not confirmed), `pending`, `overdue`, `sent`, `sent_late`
    pub state: &'static str,
    /// Seconds until `due_at` (negative when overdue); None when sent or not confirmed.
    pub remaining_secs: Option<f64>,
}

/// Adds the stage's deadline to `start` (Unix seconds).
pub fn add_deadline(start: f64, stage: &Stage) -> Option<f64> {
    if let Some(hours) = stage.deadline_hours {
        return Some(start + f64::from(hours) * 3600.0);
    }
    let months = stage.deadline_months?;
    let at: DateTime<Utc> = DateTime::from_timestamp(start.floor() as i64, 0)?;
    let due = at.checked_add_months(Months::new(months))?;
    Some(due.timestamp() as f64 + (start - start.floor()))
}

fn sent_of(incident: &Incident, stage: &str) -> (Option<f64>, String) {
    match stage {
        "early_warning" => (incident.early_warning_sent_at, incident.early_warning_ref.clone()),
        "notification" => (incident.notification_sent_at, incident.notification_ref.clone()),
        "final_report" => (incident.final_report_sent_at, incident.final_report_ref.clone()),
        _ => (None, String::new()),
    }
}

/// The due time of `stage` and whether it is provisional.
fn due_of(incident: &Incident, profile: &Profile, stage: &Stage) -> (Option<f64>, bool) {
    let Some(aware) = incident.confirmed_at else { return (None, false) };
    match stage.from.as_str() {
        "awareness" => (add_deadline(aware, stage), false),
        "notification_sent" => match incident.notification_sent_at {
            Some(sent) => (add_deadline(sent, stage), false),
            None => {
                let notification_due = profile.stage("notification").and_then(|n| add_deadline(aware, n));
                (notification_due.and_then(|d| add_deadline(d, stage)), true)
            }
        },
        _ => (None, false),
    }
}

/// The status of the three stages at `now`.
pub fn countdown(incident: &Incident, profile: &Profile, now: f64) -> Vec<StageStatus> {
    STAGES
        .iter()
        .filter_map(|id| profile.stage(id))
        .map(|stage| {
            let (due_at, provisional) = due_of(incident, profile, stage);
            let (sent_at, reference) = sent_of(incident, &stage.id);
            let state = match (sent_at, due_at) {
                (Some(sent), Some(due)) if sent > due => "sent_late",
                (Some(_), _) => "sent",
                (None, None) => "waiting",
                (None, Some(due)) if now > due => "overdue",
                (None, Some(_)) => "pending",
            };
            let remaining_secs = if sent_at.is_none() { due_at.map(|d| d - now) } else { None };
            StageStatus {
                stage: stage.id.clone(),
                local_name: stage.local_name.clone(),
                law_ref: stage.law_ref.clone(),
                verified: stage.verified,
                due_at,
                provisional,
                sent_at,
                reference,
                state,
                remaining_secs,
            }
        })
        .collect()
}
