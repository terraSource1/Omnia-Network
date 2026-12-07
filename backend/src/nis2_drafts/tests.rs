// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Drafts prefilled from real rows, edits that override the prefill, validation, attacker data
//! cleaned and capped, exports in every language that never claim compliance.

use super::draft::{self, IncidentView, StageView};
use super::{gather, pdf, store, template};
use sqlx::SqlitePool;

async fn pool() -> SqlitePool {
    let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
    for sql in [
        "CREATE TABLE Network_Threats (id INTEGER PRIMARY KEY AUTOINCREMENT, threat_type TEXT NOT NULL, source_ip TEXT, source_mac TEXT, hostname TEXT, vendor TEXT, \
         switch_port TEXT, severity TEXT DEFAULT 'HIGH', details TEXT, status TEXT DEFAULT 'active', defense_action TEXT DEFAULT 'none', \
         created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)",
        "CREATE TABLE Asset_Hardware (ID INTEGER PRIMARY KEY, Nome TEXT, Tipo_Dispositivo TEXT, Reparto TEXT, MAC_Address TEXT, IP_Address TEXT)",
        "CREATE TABLE automation_log (id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL, activity TEXT NOT NULL, action TEXT NOT NULL, \
         target TEXT NOT NULL DEFAULT '', level TEXT NOT NULL, status TEXT NOT NULL, reason TEXT NOT NULL DEFAULT '', actor TEXT NOT NULL)",
        "INSERT INTO Network_Threats (threat_type, source_ip, source_mac, hostname, details, defense_action, created_at) VALUES \
         ('ARP spoofing', '10.0.0.5', 'AA:BB:CC:00:00:05', 'evil<script>', 'line1\nline2\u{1b}[31m', 'isolated', '2026-11-05 10:00:00'), \
         ('Port scan', '10.0.0.5', 'aa:bb:cc:00:00:05', 'evil', 'scan', 'none', '2026-11-05 10:05:00'), \
         ('Malware', '10.0.0.9', '', 'pc9', 'x', 'none', '2026-11-05 10:06:00')",
        "INSERT INTO Asset_Hardware (ID, Nome, Tipo_Dispositivo, Reparto, MAC_Address, IP_Address) VALUES (1, 'PLC-Line1', 'PLC', 'Production', 'aa:bb:cc:00:00:05', '10.0.0.5')",
        "INSERT INTO automation_log (created_at, activity, action, target, level, status, actor) VALUES \
         ('2026-11-05T10:10:00Z', 'quarantine', 'isolate_device', 'AA:BB:CC:00:00:05', 'confirm', 'done', 'boss'), \
         ('2026-11-05T10:11:00Z', 'register', 'register_device', '192.168.1.1', 'auto', 'done', 'system'), \
         ('2026-12-30T10:11:00Z', 'quarantine', 'isolate_device', '10.0.0.5', 'auto', 'done', 'system')",
    ] {
        sqlx::query(sql).execute(&pool).await.unwrap();
    }
    pool
}

fn secs(iso: &str) -> i64 {
    chrono::DateTime::parse_from_rfc3339(iso).unwrap().timestamp()
}

fn incident() -> IncidentView {
    IncidentView {
        id: 7,
        title: "Ransomware on line 1".into(),
        country: "IT".into(),
        severity: "high".into(),
        status: "confirmed".into(),
        detected_at: secs("2026-11-05T09:30:00Z"),
        confirmed_at: Some(secs("2026-11-05T10:30:00Z")),
        threat_ids: vec![1, 2, 3, 999],
        authority: "CSIRT Italia".into(),
        portal: "https://example.invalid".into(),
        sources: vec!["https://eur-lex.europa.eu/eli/dir/2022/2555/oj".into()],
        stages: vec![StageView { stage: "early_warning".into(), deadline_at: Some(secs("2026-11-06T10:30:00Z")), sent_at: None, reference: String::new(), unverified: false, provisional: false, law_ref: "D.Lgs. 138/2024, art. 25".into(), contents: vec!["cross_border".into()] }],
    }
}

#[tokio::test]
async fn facts_come_from_threats_inventory_and_operations_log() {
    let pool = pool().await;
    let i = incident();
    let f = gather::facts(&pool, &i.threat_ids, i.detected_at, secs("2026-11-06T00:00:00Z")).await;
    assert_eq!(f.threats.len(), 3, "the missing id is skipped");
    // one device per MAC (case-insensitive), named from the inventory; the IP-only one by host name
    assert_eq!(f.devices.len(), 2);
    assert_eq!(f.devices[0].name, "PLC-Line1");
    assert_eq!(f.devices[0].department, "Production");
    assert_eq!(f.devices[1].name, "pc9");
    // only the actions on the incident's devices, inside the window
    assert_eq!(f.actions.len(), 1);
    assert_eq!(f.actions[0].action, "isolate_device");
    // control characters are gone, markup stays as text (escaped where it is shown)
    assert!(!f.threats[0].details.chars().any(char::is_control));
    assert_eq!(f.threats[0].hostname, "evil<script>");
}

#[tokio::test]
async fn facts_without_tables_are_empty() {
    let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
    let f = gather::facts(&pool, &[1], 0, 10).await;
    assert!(f.threats.is_empty() && f.devices.is_empty() && f.actions.is_empty());
}

#[test]
fn clean_caps_and_flattens() {
    let long = "x".repeat(500);
    assert_eq!(gather::clean(&long, 10).chars().count(), 10);
    assert_eq!(gather::clean(" a\nb\u{7}c ", 10), "a b c");
}

#[tokio::test]
async fn edits_override_the_prefill_and_reset_restores_it() {
    let pool = pool().await;
    let i = incident();
    let saved = store::load(&pool, 7, "notification").await.unwrap();
    let f = gather::facts(&pool, &i.threat_ids, i.detected_at, i.detected_at + 86400).await;
    let d = draft::build("notification", "en", &i, f.clone(), &saved).unwrap();
    let summary = d.fields.iter().find(|x| x.id == "summary").unwrap();
    assert!(!summary.edited);
    assert!(summary.value.contains("Ransomware on line 1") && summary.value.contains("3 threats"));
    assert_eq!(d.fields.iter().find(|x| x.id == "suspected_malicious").unwrap().value, "unknown");
    assert!(d.fields.iter().find(|x| x.id == "indicators").unwrap().value.contains("10.0.0.5"));

    let body = br#"{"fields": {"summary": "Our own words", "suspected_malicious": "yes"}}"#;
    let fields = store::parse_fields("notification", body).unwrap();
    store::save(&pool, 7, "notification", &fields, "boss").await.unwrap();
    let saved = store::load(&pool, 7, "notification").await.unwrap();
    assert_eq!(saved.updated_by, "boss");
    let d = draft::build("notification", "en", &i, f.clone(), &saved).unwrap();
    let summary = d.fields.iter().find(|x| x.id == "summary").unwrap();
    assert!(summary.edited);
    assert_eq!(summary.value, "Our own words");
    assert!(summary.prefill.contains("Ransomware"));
    // another stage keeps its own texts
    assert!(store::load(&pool, 7, "final_report").await.unwrap().fields.is_empty());

    store::reset(&pool, 7, "notification").await.unwrap();
    let d = draft::build("notification", "en", &i, f, &store::load(&pool, 7, "notification").await.unwrap()).unwrap();
    assert!(!d.fields.iter().any(|x| x.edited));
}

#[test]
fn parse_fields_refuses_what_the_stage_does_not_ask() {
    assert_eq!(store::parse_fields("intermediate", b"{}").unwrap_err(), "bad_stage");
    assert_eq!(store::parse_fields("early_warning", b"[1]").unwrap_err(), "bad_json");
    assert_eq!(store::parse_fields("early_warning", br#"{"x": 1}"#).unwrap_err(), "bad_fields");
    assert_eq!(store::parse_fields("early_warning", br#"{"fields": {"root_cause": "x"}}"#).unwrap_err(), "unknown_field");
    assert_eq!(store::parse_fields("early_warning", br#"{"fields": {"cross_border": "maybe"}}"#).unwrap_err(), "bad_choice");
    assert_eq!(store::parse_fields("early_warning", br#"{"fields": {"summary": 5}}"#).unwrap_err(), "bad_text");
    assert_eq!(store::parse_fields("early_warning", br#"{"fields": {"summary": "a\u0000b"}}"#).unwrap_err(), "bad_text");
    let long = format!(r#"{{"fields": {{"summary": "{}"}}}}"#, "x".repeat(store::MAX_FIELD_CHARS + 1));
    assert_eq!(store::parse_fields("early_warning", long.as_bytes()).unwrap_err(), "too_long");
    let ok = store::parse_fields("early_warning", br#"{"fields": {"summary": "a\r\nb", "cross_border": "no"}}"#).unwrap();
    assert_eq!(ok["summary"], "a\nb");
}

#[tokio::test]
async fn exports_in_every_language_never_claim_compliance() {
    let pool = pool().await;
    let i = incident();
    let f = gather::facts(&pool, &i.threat_ids, i.detected_at, i.detected_at + 86400).await;
    for lang in template::LANGS {
        for stage in template::STAGES {
            let d = draft::build(stage, lang, &i, f.clone(), &Default::default()).unwrap();
            let text = draft::plain_text("ACME <b>", &d);
            let lower = text.to_lowercase();
            assert!(!lower.contains("compliant") && !lower.contains("konform") && !lower.contains("conforme"), "{lang} {stage}");
            assert!(text.contains("CSIRT Italia") && text.contains("eur-lex"), "{lang} {stage}");
            assert!(!text.chars().any(|c| c.is_control() && c != '\n'), "{lang} {stage}");
        }
    }
    let d = draft::build("early_warning", "de", &i, f, &Default::default()).unwrap();
    let text = draft::plain_text("ACME", &d);
    assert!(text.contains("ENTWURF") && text.contains("Frist") && text.contains("Noch nicht übermittelt") && text.contains("art. 25"));
}

#[tokio::test]
async fn pdf_renders_with_attacker_text() {
    let pool = pool().await;
    let i = incident();
    let f = gather::facts(&pool, &i.threat_ids, i.detected_at, i.detected_at + 86400).await;
    let mut saved = store::Saved::default();
    saved.fields.insert("description".into(), serde_json::json!("#set page(width: 1pt) ]) $ \\ <script>\nsecond line"));
    let d = draft::build("final_report", "it", &i, f, &saved).unwrap();
    let pdf = crate::pdf_render::render(&pdf::build("ACME", &d)).unwrap();
    assert!(pdf.starts_with(b"%PDF"));
}
