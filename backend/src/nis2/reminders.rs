// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Reminders before each NIS2 deadline, through the existing alert channels (webhook, Telegram,
//! e-mail). One "due soon" reminder per stage when its deadline is near, one "overdue" when it
//! passed unsent; each is sent once (`nis2_reminders_sent`). The messages name the incident
//! number, the stage and the time left, never the incident text (it may hold personal data).
//! `OMNIA_NIS2_REMINDERS=off` keeps the job from starting.

use super::countries;
use super::deadlines::{self, StageStatus};
use super::store::{self, Incident};
use crate::alert_channels::{self, ChannelMessage};
use crate::context::AppContext;
use crate::iot::advice::Lang;
use crate::util_parse::switch_is_on;
use sqlx::SqlitePool;
use std::time::Duration;

pub const ENABLE_ENV: &str = "OMNIA_NIS2_REMINDERS";
const TICK: Duration = Duration::from_secs(5 * 60);

/// How long before the deadline the "due soon" reminder goes out.
pub fn lead_secs(stage: &str) -> f64 {
    match stage {
        "early_warning" => 6.0 * 3600.0,
        "notification" => 12.0 * 3600.0,
        _ => 3.0 * 86_400.0,
    }
}

pub fn env_enabled() -> bool {
    switch_is_on(std::env::var(ENABLE_ENV).ok().as_deref())
}

/// The reminder a stage needs now: `soon`, `overdue` or none. A provisional due time (the final
/// report before the notification is marked sent) gets no reminder: it is not a deadline yet.
pub fn due_kind(status: &StageStatus) -> Option<&'static str> {
    if status.provisional || status.sent_at.is_some() {
        return None;
    }
    let remaining = status.remaining_secs?;
    if remaining <= 0.0 {
        Some("overdue")
    } else if remaining <= lead_secs(&status.stage) {
        Some("soon")
    } else {
        None
    }
}

/// The name of a stage in `lang`; an unknown stage keeps its id, spaced.
fn stage_name(stage: &str, lang: Lang) -> String {
    let names = match stage {
        "early_warning" => ["preallarme", "Frühwarnung", "early warning", "alerte précoce", "alerta temprana"],
        "notification" => ["notifica", "Meldung", "notification", "notification", "notificación"],
        "final_report" => ["relazione finale", "Abschlussbericht", "final report", "rapport final", "informe final"],
        other => return other.replace('_', " "),
    };
    let index = match lang {
        Lang::It => 0,
        Lang::De => 1,
        Lang::En => 2,
        Lang::Fr => 3,
        Lang::Es => 4,
    };
    names[index].to_string()
}

/// The alert text, in the installation's language.
pub fn message(incident: &Incident, authority: &str, status: &StageStatus, kind: &str, lang: Lang) -> ChannelMessage {
    let hours = (status.remaining_secs.unwrap_or(0.0).abs() / 3600.0).round();
    let stage = stage_name(&status.stage, lang);
    let id = incident.id;
    let overdue = kind == "overdue";
    let title = match (lang, overdue) {
        (Lang::It, true) => format!("Incidente NIS2 n. {id}: scadenza {stage} superata da {hours} h"),
        (Lang::It, false) => format!("Incidente NIS2 n. {id}: {stage} in scadenza tra {hours} h"),
        (Lang::De, true) => format!("NIS2-Vorfall #{id}: Frist für {stage} seit {hours} h abgelaufen"),
        (Lang::De, false) => format!("NIS2-Vorfall #{id}: {stage} fällig in {hours} h"),
        (Lang::En, true) => format!("NIS2 incident #{id}: {stage} deadline passed {hours} h ago"),
        (Lang::En, false) => format!("NIS2 incident #{id}: {stage} due in {hours} h"),
        (Lang::Fr, true) => format!("Incident NIS2 n° {id} : délai de {stage} dépassé depuis {hours} h"),
        (Lang::Fr, false) => format!("Incident NIS2 n° {id} : {stage} à rendre dans {hours} h"),
        (Lang::Es, true) => format!("Incidente NIS2 n.º {id}: plazo de {stage} vencido hace {hours} h"),
        (Lang::Es, false) => format!("Incidente NIS2 n.º {id}: {stage} vence en {hours} h"),
    };
    let (country, local, law) = (&incident.country, &status.local_name, &status.law_ref);
    let details = match lang {
        Lang::It => format!("Paese {country} - {local} ({law}). Omnia non invia segnalazioni: inviala a {authority}, poi segna la fase come inviata in Omnia."),
        Lang::De => format!("Land {country} - {local} ({law}). Omnia sendet keine Meldungen: Reichen Sie sie bei {authority} ein und markieren Sie die Phase dann in Omnia als gesendet."),
        Lang::En => format!("Country {country} - {local} ({law}). Omnia does not send reports: submit it to {authority}, then mark the stage as sent in Omnia."),
        Lang::Fr => format!("Pays {country} - {local} ({law}). Omnia n'envoie pas les déclarations : transmettez-la à {authority}, puis marquez l'étape comme envoyée dans Omnia."),
        Lang::Es => format!("País {country} - {local} ({law}). Omnia no envía informes: preséntelo a {authority} y después marque la fase como enviada en Omnia."),
    };
    ChannelMessage {
        event: "NIS2_DEADLINE".into(),
        severity: if kind == "overdue" || status.stage == "early_warning" { "CRITICAL".into() } else { "HIGH".into() },
        title,
        details,
        timestamp: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
    }
}

/// Claims the reminder (true once per incident, stage and kind).
async fn claim(pool: &SqlitePool, incident_id: i64, stage: &str, kind: &str) -> bool {
    sqlx::query("INSERT OR IGNORE INTO nis2_reminders_sent (incident_id, stage, kind, sent_at) VALUES (?, ?, ?, ?)")
        .bind(incident_id)
        .bind(stage)
        .bind(kind)
        .bind(crate::util_time::now_secs())
        .execute(pool)
        .await
        .map(|r| r.rows_affected() == 1)
        .unwrap_or(false)
}

/// One pass: the reminders due now, already claimed (returned for the tests).
pub async fn due_reminders(ctx: &AppContext, now: f64) -> Vec<ChannelMessage> {
    let incidents = match store::open_confirmed(&ctx.pool).await {
        Ok(incidents) => incidents,
        Err(e) => {
            tracing::warn!("NIS2 reminders: incidents not read: {e}");
            return Vec::new();
        }
    };
    let dir = countries::dir(&ctx.settings.project_root);
    let profiles = countries::load_all(&dir);
    let lang = crate::digests::notification_lang(&ctx.pool).await;
    let mut out = Vec::new();
    for incident in &incidents {
        let Some(profile) = profiles.iter().find(|p| p.country == incident.country) else { continue };
        for status in deadlines::countdown(incident, profile, now) {
            let Some(kind) = due_kind(&status) else { continue };
            if claim(&ctx.pool, incident.id, &status.stage, kind).await {
                let _ = store::add_event(&ctx.pool, incident.id, "omnia", "reminder", &format!("stage={} kind={kind}", status.stage)).await;
                out.push(message(incident, &profile.authority.name, &status, kind, lang));
            }
        }
    }
    out
}

async fn send(ctx: &AppContext, message: &ChannelMessage) {
    alert_channels::dispatch(&ctx.pool, message).await;
    let record = crate::threats::ThreatRecord {
        id: None,
        threat_type: message.event.clone(),
        source_ip: String::new(),
        source_mac: String::new(),
        hostname: String::new(),
        vendor: String::new(),
        switch_port: None,
        severity: message.severity.clone(),
        details: format!("{}\n{}", message.title, message.details),
        status: "active".into(),
        timestamp: message.timestamp.clone(),
    };
    crate::notifier::email_only_alert(&ctx.pool, &record).await;
}

/// Starts the reminder job (not in test runs, not with `OMNIA_NIS2_REMINDERS=off`). With no
/// confirmed open incident each tick is one small query.
pub fn spawn(ctx: AppContext) {
    if crate::threats::is_test_env() || !env_enabled() {
        tracing::info!("NIS2 deadline reminders are off");
        return;
    }
    tokio::spawn(async move {
        loop {
            for message in due_reminders(&ctx, crate::util_time::now_secs()).await {
                send(&ctx, &message).await;
            }
            tokio::time::sleep(TICK).await;
        }
    });
}
