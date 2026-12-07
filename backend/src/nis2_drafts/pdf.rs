// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The draft as a PDF (shared typst template, `pdf_render`): the data reaches typst as JSON, so
//! the texts of scanned devices are printed as text, never as markup.

use super::draft::{shown, status_line, when, Draft};
use super::gather::{clean, MAX_TEXT_CHARS};
use super::template::{self as tpl, tr};
use crate::pdf_render::{times, Card, CardItem, Cell, Column, Empty, Metric, Part, Report, Section};

fn paragraphs(text: &str) -> Vec<Part> {
    let lines: Vec<Part> = text.lines().filter(|l| !l.trim().is_empty()).map(|l| Part::Paragraph { spans: vec![Cell::text(l)] }).collect();
    if lines.is_empty() {
        vec![Part::Paragraph { spans: vec![Cell::text("—").colored("#b91c1c")] }]
    } else {
        lines
    }
}

pub fn build(company: &str, d: &Draft) -> Report {
    let l = tpl::lang_index(d.lang);
    let (generated, footer_time) = times();
    let mut sections = vec![Section { title: tr(l, &["Nota importante", "Wichtiger Hinweis", "Important notice", "Avis important", "Aviso importante"]).into(), parts: vec![Part::Paragraph { spans: vec![Cell::text(tr(l, &tpl::NOTICE))] }] }];
    for f in &d.fields {
        sections.push(Section { title: format!("{} ({})", f.label, f.basis), parts: paragraphs(&shown(l, f)) });
    }
    let list = |items: Vec<String>| if items.is_empty() { vec![Part::Paragraph { spans: vec![Cell::text(tr(l, &tpl::NONE))] }] } else { vec![Part::List { items }] };
    sections.push(Section {
        title: tr(l, &tpl::DEVICES).into(),
        parts: list(d.facts.devices.iter().map(|x| [x.name.as_str(), x.ip.as_str(), x.mac.as_str(), x.kind.as_str(), x.department.as_str()].iter().filter(|s| !s.is_empty()).copied().collect::<Vec<_>>().join(" — ")).collect()),
    });
    sections.push(Section {
        title: tr(l, &tpl::ACTIONS).into(),
        parts: list(d.facts.actions.iter().map(|a| format!("{} — {} — {} ({}, {})", a.at, a.action, a.target, a.status, a.actor)).collect()),
    });
    if !d.incident.sources.is_empty() {
        sections.push(Section { title: tr(l, &tpl::SOURCES).into(), parts: vec![Part::List { items: d.incident.sources.clone() }] });
    }
    let mut items = vec![
        CardItem { label: tr(l, &tpl::INCIDENT).into(), value: Cell::bold(format!("#{} {}", d.incident.id, clean(&d.incident.title, MAX_TEXT_CHARS))) },
        CardItem { label: tr(l, &tpl::DETECTED).into(), value: Cell::text(when(d.incident.detected_at)) },
    ];
    if let Some(at) = d.incident.confirmed_at {
        items.push(CardItem { label: tr(l, &tpl::CONFIRMED).into(), value: Cell::text(when(at)) });
    }
    if !d.incident.authority.is_empty() {
        items.push(CardItem { label: tr(l, &tpl::AUTHORITY).into(), value: Cell::text(format!("{} ({})", d.incident.authority, d.incident.country)) });
    }
    items.push(CardItem { label: tr(l, &tpl::SEVERITY).into(), value: Cell::text(clean(&d.incident.severity, 40)) });
    let rows: Vec<Vec<Cell>> = d
        .facts
        .threats
        .iter()
        .map(|t| vec![Cell::mono(t.created_at.clone()), Cell::bold(t.threat_type.clone()), Cell::mono(format!("{} {}", t.source_ip, t.source_mac).trim().to_string()), Cell::text(t.details.clone())])
        .collect();
    let sent = d.stage_info.sent_at.is_some();
    Report {
        company: company.to_string(),
        subtitle: d.title.into(),
        doc_title: format!("{} — {}", tr(l, &tpl::DRAFT), d.title.to_uppercase()),
        stamp: Some(tr(l, &tpl::DRAFT).into()),
        landscape: false,
        generated,
        footer_time,
        metrics: vec![
            Metric { label: tr(l, &tpl::DEVICES).into(), value: d.facts.devices.len().to_string(), ..Default::default() },
            Metric { label: tr(l, &tpl::THREATS).into(), value: d.facts.threats.len().to_string(), ..Default::default() },
            Metric { label: tr(l, &tpl::ACTIONS).into(), value: d.facts.actions.len().to_string(), ..Default::default() },
        ],
        badges: vec![Cell::badge(status_line(l, &d.stage_info), if sent { "success" } else { "warning" })],
        sections,
        cards: vec![Card { title: tr(l, &tpl::INCIDENT).into(), items }],
        section_title: Some(tr(l, &tpl::THREATS).into()),
        plain_columns: true,
        columns: vec![
            Column { title: tr(l, &tpl::TIME), width: 18.0, align: None },
            Column { title: tr(l, &tpl::TYPE), width: 20.0, align: None },
            Column { title: tr(l, &tpl::ADDRESS), width: 24.0, align: None },
            Column { title: tr(l, &tpl::DETAIL), width: 38.0, align: None },
        ],
        rows,
        empty: Empty { text: tr(l, &tpl::NONE).into(), color: "#64748b" },
    }
}
