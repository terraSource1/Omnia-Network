// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! A stage's draft: the fixed fields of `template`, each with the text a person saved or, when
//! nothing was saved, the text Omnia prefilled from its data; plus the facts (devices, threats,
//! actions) printed as an annex. Also the plain-text export to paste into the authority's portal.

use super::gather::{clean, Facts, MAX_TEXT_CHARS};
use super::store::Saved;
use super::template::{self as tpl, tr, Kind, T};
use serde::Serialize;
use serde_json::Value;

/// What a draft needs of the incident and of its country profile (read from `crate::nis2`).
#[derive(Clone, Debug, Default, Serialize)]
pub struct IncidentView {
    pub id: i64,
    pub title: String,
    pub country: String,
    pub severity: String,
    pub status: String,
    /// Unix seconds.
    pub detected_at: i64,
    pub confirmed_at: Option<i64>,
    pub threat_ids: Vec<i64>,
    pub authority: String,
    pub portal: String,
    /// Official sources of the profile (URLs).
    pub sources: Vec<String>,
    pub stages: Vec<StageView>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct StageView {
    pub stage: String,
    pub deadline_at: Option<i64>,
    pub sent_at: Option<i64>,
    pub reference: String,
    /// The profile marks this stage's rule as not verified on the official texts.
    pub unverified: bool,
    /// The deadline is counted from another stage's deadline until that stage is marked sent.
    pub provisional: bool,
    /// The national provision of the stage (from the country profile).
    pub law_ref: String,
    /// What the profile says the authority asks for at this stage (ids, translated by the views).
    pub contents: Vec<String>,
}

#[derive(Serialize, Debug, Clone)]
pub struct FieldValue {
    pub id: &'static str,
    pub kind: &'static str,
    pub basis: &'static str,
    pub label: &'static str,
    pub value: String,
    pub prefill: String,
    pub edited: bool,
}

#[derive(Serialize, Debug, Clone)]
pub struct Draft {
    pub stage: String,
    pub lang: &'static str,
    pub title: &'static str,
    pub incident: IncidentView,
    pub stage_info: StageView,
    pub fields: Vec<FieldValue>,
    pub facts: Facts,
    pub updated_at: Option<String>,
    pub updated_by: String,
}

/// A date as the person reads it (local time), from Unix seconds.
pub fn when(secs: i64) -> String {
    chrono::DateTime::<chrono::Utc>::from_timestamp(secs, 0).map(|t| t.with_timezone(&chrono::Local).format("%d/%m/%Y %H:%M").to_string()).unwrap_or_default()
}

fn fill(template: &str, pairs: &[(&str, String)]) -> String {
    pairs.iter().fold(template.to_string(), |text, (k, v)| text.replace(&format!("{{{k}}}"), v))
}

fn threat_types(facts: &Facts) -> String {
    let mut types: Vec<&str> = Vec::new();
    for t in &facts.threats {
        if !t.threat_type.is_empty() && !types.contains(&t.threat_type.as_str()) {
            types.push(&t.threat_type);
        }
    }
    types.join(", ")
}

fn device_line(d: &super::gather::Device) -> String {
    [d.name.as_str(), d.ip.as_str(), d.mac.as_str(), d.kind.as_str(), d.department.as_str()].iter().filter(|s| !s.is_empty()).copied().collect::<Vec<_>>().join(" — ")
}

const SUMMARY: T = [
    "{title}. Rilevato il {detected}. Omnia ha registrato {threats} minacce ({types}) su {devices} dispositivi.",
    "{title}. Erkannt am {detected}. Omnia hat {threats} Bedrohungen ({types}) auf {devices} Geräten erfasst.",
    "{title}. Detected on {detected}. Omnia recorded {threats} threats ({types}) on {devices} devices.",
    "{title}. Détecté le {detected}. Omnia a enregistré {threats} menaces ({types}) sur {devices} appareils.",
    "{title}. Detectado el {detected}. Omnia registró {threats} amenazas ({types}) en {devices} dispositivos.",
];
const SEVERITY_LINE: T = ["Gravità indicata: {severity}. Dispositivi coinvolti: {devices}.", "Angegebener Schweregrad: {severity}. Betroffene Geräte: {devices}.", "Severity stated: {severity}. Devices involved: {devices}.", "Gravité indiquée : {severity}. Appareils concernés : {devices}.", "Gravedad indicada: {severity}. Dispositivos afectados: {devices}."];
const ROOT_CAUSE: T = ["Tipi di minaccia rilevati da Omnia: {types}.", "Von Omnia erkannte Bedrohungsarten: {types}.", "Threat types detected by Omnia: {types}.", "Types de menace détectés par Omnia : {types}.", "Tipos de amenaza detectados por Omnia: {types}."];
const DEFENSE: T = ["Difesa applicata alla minaccia", "Auf die Bedrohung angewandte Abwehr", "Defence applied to the threat", "Défense appliquée à la menace", "Defensa aplicada a la amenaza"];

/// The text Omnia proposes for `field` from its data, in language `l`.
pub fn prefill(field: &str, l: usize, incident: &IncidentView, facts: &Facts) -> String {
    let none = tr(l, &tpl::NONE).to_string();
    let types = Some(threat_types(facts)).filter(|t| !t.is_empty()).unwrap_or_else(|| none.clone());
    let summary = || {
        fill(
            tr(l, &SUMMARY),
            &[("title", clean(&incident.title, MAX_TEXT_CHARS)), ("detected", when(incident.detected_at)), ("threats", facts.threats.len().to_string()), ("types", types.clone()), ("devices", facts.devices.len().to_string())],
        )
    };
    match field {
        "summary" => summary(),
        "suspected_malicious" | "cross_border" => "unknown".into(),
        "severity_impact" => {
            let devices = if facts.devices.is_empty() { none.clone() } else { facts.devices.iter().map(device_line).collect::<Vec<_>>().join("; ") };
            fill(tr(l, &SEVERITY_LINE), &[("severity", clean(&incident.severity, 40)), ("devices", devices)])
        }
        "indicators" => {
            let mut lines: Vec<String> = facts.devices.iter().map(device_line).collect();
            lines.extend(facts.threats.iter().map(|t| format!("{} — {} {}", t.threat_type, t.source_ip, t.source_mac).trim().to_string()));
            lines.dedup();
            lines.join("\n")
        }
        "description" => {
            let mut lines = vec![summary()];
            lines.extend(facts.threats.iter().map(|t| format!("{} — {} — {} {} — {}", t.created_at, t.threat_type, t.source_ip, t.hostname, t.details)));
            lines.join("\n")
        }
        "root_cause" => fill(tr(l, &ROOT_CAUSE), &[("types", types)]),
        "mitigation_applied" => {
            let mut lines: Vec<String> = facts.actions.iter().map(|a| format!("{} — {} — {} ({}, {})", a.at, a.action, a.target, a.status, a.actor)).collect();
            lines.extend(
                facts.threats.iter().filter(|t| !t.defense_action.is_empty() && t.defense_action != "none").map(|t| format!("{}: {} — {} ({})", tr(l, &DEFENSE), t.defense_action, t.threat_type, t.source_ip)),
            );
            lines.join("\n")
        }
        _ => String::new(),
    }
}

/// The draft of `stage` (one of `template::STAGES`) in `lang`.
pub fn build(stage: &str, lang: &str, incident: &IncidentView, facts: Facts, saved: &Saved) -> Option<Draft> {
    let defs = tpl::fields(stage)?;
    let l = tpl::lang_index(lang);
    let fields = defs
        .iter()
        .map(|f| {
            let prefill = prefill(f.id, l, incident, &facts);
            let stored = saved.fields.get(f.id).and_then(Value::as_str).map(str::to_string);
            FieldValue {
                id: f.id,
                kind: if f.kind == Kind::Choice { "choice" } else { "text" },
                basis: f.basis,
                label: tr(l, tpl::field_label(f.id)),
                edited: stored.is_some(),
                value: stored.unwrap_or_else(|| prefill.clone()),
                prefill,
            }
        })
        .collect();
    let stage_info = incident.stages.iter().find(|s| s.stage == stage).cloned().unwrap_or(StageView { stage: stage.into(), ..Default::default() });
    Some(Draft {
        stage: stage.into(),
        lang: tpl::LANGS[l],
        title: tr(l, tpl::stage_title(stage)),
        incident: incident.clone(),
        stage_info,
        fields,
        facts,
        updated_at: saved.updated_at.clone(),
        updated_by: saved.updated_by.clone(),
    })
}

/// A field's value as printed: choices in words, texts as written.
pub fn shown(l: usize, f: &FieldValue) -> String {
    if f.kind == "choice" {
        tr(l, tpl::choice_label(&f.value)).to_string()
    } else {
        f.value.clone()
    }
}

/// The deadline / sent line of the stage.
pub fn status_line(l: usize, s: &StageView) -> String {
    let mut parts = Vec::new();
    if let Some(at) = s.deadline_at {
        let mut d = format!("{}: {}", tr(l, &tpl::DEADLINE), when(at));
        if s.provisional {
            d = format!("{d} {}", tr(l, &tpl::PROVISIONAL));
        }
        if s.unverified {
            d = format!("{d} {}", tr(l, &tpl::UNVERIFIED));
        }
        parts.push(d);
    }
    match s.sent_at {
        Some(at) => parts.push(fill(tr(l, &tpl::SENT_AT), &[("date", when(at))])),
        None => parts.push(tr(l, &tpl::NOT_SENT).to_string()),
    }
    if !s.law_ref.is_empty() {
        parts.push(clean(&s.law_ref, MAX_TEXT_CHARS));
    }
    if !s.reference.is_empty() {
        parts.push(format!("{}: {}", tr(l, &tpl::REFERENCE), clean(&s.reference, MAX_TEXT_CHARS)));
    }
    parts.join(" — ")
}

/// The draft as plain text, to copy into the authority's portal. Control characters of the data
/// were removed when gathered; field texts keep their line breaks.
pub fn plain_text(company: &str, d: &Draft) -> String {
    let l = tpl::lang_index(d.lang);
    let mut out = Vec::new();
    let rule = "=".repeat(60);
    out.push(format!("{} — {}", tr(l, &tpl::DRAFT), d.title));
    out.push(rule.clone());
    out.push(tr(l, &tpl::NOTICE).to_string());
    out.push(String::new());
    if !company.trim().is_empty() {
        out.push(clean(company, MAX_TEXT_CHARS));
    }
    out.push(format!("{}: #{} {}", tr(l, &tpl::INCIDENT), d.incident.id, clean(&d.incident.title, MAX_TEXT_CHARS)));
    if !d.incident.authority.is_empty() {
        out.push(format!("{}: {} ({})", tr(l, &tpl::AUTHORITY), d.incident.authority, d.incident.country));
    }
    out.push(format!("{}: {}", tr(l, &tpl::DETECTED), when(d.incident.detected_at)));
    if let Some(at) = d.incident.confirmed_at {
        out.push(format!("{}: {}", tr(l, &tpl::CONFIRMED), when(at)));
    }
    out.push(status_line(l, &d.stage_info));
    for f in &d.fields {
        out.push(String::new());
        out.push(format!("{} ({})", f.label, f.basis));
        out.push("-".repeat(f.label.chars().count().min(60)));
        out.push(shown(l, f));
    }
    out.push(String::new());
    out.push(format!("{} ({})", tr(l, &tpl::DEVICES), d.facts.devices.len()));
    out.extend(d.facts.devices.iter().map(|x| format!("- {}", device_line(x))));
    out.push(String::new());
    out.push(format!("{} ({})", tr(l, &tpl::THREATS), d.facts.threats.len()));
    out.extend(d.facts.threats.iter().map(|t| format!("- #{} {} — {} — {} {} — {}", t.id, t.created_at, t.threat_type, t.source_ip, t.source_mac, t.severity)));
    out.push(String::new());
    out.push(format!("{} ({})", tr(l, &tpl::ACTIONS), d.facts.actions.len()));
    out.extend(d.facts.actions.iter().map(|a| format!("- {} — {} — {} ({}, {})", a.at, a.action, a.target, a.status, a.actor)));
    if !d.incident.sources.is_empty() {
        out.push(String::new());
        out.push(format!("{}:", tr(l, &tpl::SOURCES)));
        out.extend(d.incident.sources.iter().map(|s| format!("- {s}")));
    }
    out.push(String::new());
    out.join("\n")
}
