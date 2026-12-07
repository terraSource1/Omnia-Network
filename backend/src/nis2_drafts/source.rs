// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The incident and its country profile as a draft needs them, read from `crate::nis2`
//! (`nis2::incident`, the profile under `backend/rules/nis2_countries/`, the countdown).

use super::draft::{IncidentView, StageView};
use crate::nis2::{countries, deadlines, Incident};
use std::path::Path;

/// The view of `incident` with `profile` (None: no profile, no deadlines nor authority).
pub fn view(incident: &Incident, profile: Option<&countries::Profile>, now: f64) -> IncidentView {
    let stages = profile
        .map(|p| deadlines::countdown(incident, p, now))
        .unwrap_or_default()
        .into_iter()
        .map(|s| StageView {
            contents: profile.and_then(|p| p.stage(&s.stage)).map(|st| st.contents.clone()).unwrap_or_default(),
            law_ref: s.law_ref,
            stage: s.stage,
            deadline_at: s.due_at.map(|d| d as i64),
            sent_at: s.sent_at.map(|d| d as i64),
            reference: s.reference,
            unverified: !s.verified,
            provisional: s.provisional,
        })
        .collect();
    IncidentView {
        id: incident.id,
        title: incident.title.clone(),
        country: incident.country.clone(),
        severity: incident.severity.clone(),
        status: incident.status.clone(),
        detected_at: incident.detected_at as i64,
        confirmed_at: incident.confirmed_at.map(|c| c as i64),
        threat_ids: incident.threat_ids(),
        authority: profile.map(|p| p.authority.name.clone()).unwrap_or_default(),
        portal: profile.map(|p| p.authority.portal_url.clone()).unwrap_or_default(),
        sources: profile.map(|p| p.sources.iter().map(|s| format!("{} — {}", s.title, s.url)).collect()).unwrap_or_default(),
        stages,
    }
}

pub async fn incident_view(pool: &sqlx::SqlitePool, project_root: &Path, id: i64) -> Option<IncidentView> {
    let incident = crate::nis2::incident(pool, id).await?;
    let profile = countries::load(&countries::dir(project_root), &incident.country);
    Some(view(&incident, profile.as_ref(), crate::util_time::now_secs()))
}
