// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Validation, storage round trip, the compliance summary and the reminder pass.

use super::{reminders, store, summary};
use crate::compliance::evidence::{self, State};
use crate::context::AppContext;
use chrono::NaiveDate;
use serde_json::json;

async fn ctx(name: &str) -> AppContext {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("omnia-suppliers-{name}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("data")).unwrap();
    let settings = crate::config::Settings {
        project_root: root.clone(),
        db_path: root.join("data/test.db"),
        agent_token: String::new(),
        cors_origins: Vec::new(),
        web_dir: root.join("frontend"),
        lite: false,
        wol_broadcast: "127.0.0.1:9".into(),
        local_console_trusted: true,
    };
    let ctx = crate::app::context(settings).await.unwrap();
    sqlx::query("CREATE TABLE IF NOT EXISTS system_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)").execute(&ctx.pool).await.unwrap();
    ctx
}

fn day(s: &str) -> NaiveDate {
    NaiveDate::parse_from_str(s, "%Y-%m-%d").unwrap()
}

fn body(v: serde_json::Value) -> Vec<u8> {
    v.to_string().into_bytes()
}

#[test]
fn drafts_are_validated() {
    let ok = store::parse_draft(&body(json!({
        "name": "  ACME Cloud  ", "service": "Hosting", "access_type": "remote", "access_level": "admin", "data_access": "personal",
        "clauses": { "security": true, "audit_right": true }, "last_assessment": "2026-06-01", "next_review": "2027-06-01", "notes": "line 1\r\nline 2"
    })))
    .unwrap();
    assert_eq!(ok.name, "ACME Cloud");
    assert_eq!(ok.clauses, [true, false, true, false, false]);
    assert_eq!(ok.notes, "line 1\nline 2");
    assert_eq!(ok.next_review, Some(day("2027-06-01")));
    let defaults = store::parse_draft(&body(json!({ "name": "X" }))).unwrap();
    assert_eq!((defaults.access_type.as_str(), defaults.access_level.as_str(), defaults.data_access.as_str()), ("none", "none", "none"));

    let bad = |v: serde_json::Value| store::parse_draft(&body(v)).unwrap_err();
    assert_eq!(store::parse_draft(b"[]").unwrap_err(), "bad_json");
    assert_eq!(bad(json!({ "name": " " })), "name_required");
    assert_eq!(bad(json!({ "name": "x".repeat(store::MAX_NAME_CHARS + 1) })), "too_long");
    assert_eq!(bad(json!({ "name": "a\u{7}b" })), "bad_text");
    assert_eq!(bad(json!({ "name": "a\nb" })), "bad_text");
    assert_eq!(bad(json!({ "name": "X", "access_level": "root" })), "bad_choice");
    assert_eq!(bad(json!({ "name": "X", "clauses": { "security": "yes" } })), "bad_clauses");
    assert_eq!(bad(json!({ "name": "X", "next_review": "05/11/2026" })), "bad_date");
    assert_eq!(bad(json!({ "name": "X", "last_assessment": "2026-06-01", "next_review": "2026-01-01" })), "review_before_assessment");
}

#[test]
fn an_override_needs_a_reason() {
    assert_eq!(store::parse_override(&body(json!({ "level": null }))), Ok(None));
    assert_eq!(store::parse_override(&body(json!({ "level": "high", "reason": "Handles payroll" }))), Ok(Some(("high".into(), "Handles payroll".into()))));
    assert_eq!(store::parse_override(&body(json!({ "level": "high", "reason": " " }))), Err("reason_required"));
    assert_eq!(store::parse_override(&body(json!({ "level": "extreme", "reason": "why not" }))), Err("bad_level"));
}

#[tokio::test]
async fn store_round_trip_override_and_summary() {
    let ctx = ctx("store").await;
    let pool = &ctx.pool;
    let today = day("2026-11-05");
    assert_eq!(summary(pool, today).await.unwrap(), super::Summary::default());
    assert!(!store::table_exists(pool).await.unwrap(), "reading the summary does not create the table");
    store::ensure_tables(pool).await.unwrap();

    let msp = store::parse_draft(&body(json!({ "name": "MSP", "access_type": "both", "access_level": "admin", "data_access": "sensitive", "next_review": "2026-10-01" }))).unwrap();
    let id = store::insert(pool, &msp, "boss").await.unwrap();
    let saved = store::get(pool, id).await.unwrap().unwrap();
    assert_eq!(saved.draft, msp);
    assert_eq!(saved.level(today), "critical");
    let json = saved.to_json(today);
    assert_eq!(json["review_overdue"], true);
    assert_eq!(json["risk"]["score"], 14);
    assert!(json["override"].is_null());

    assert!(store::set_override(pool, id, Some(("medium".into(), "Contract renegotiated, audit pending".into())), "boss").await.unwrap());
    let saved = store::get(pool, id).await.unwrap().unwrap();
    assert_eq!(saved.level(today), "medium");
    assert_eq!(saved.risk(today).level, "critical", "the computed level stays visible");
    assert_eq!(saved.to_json(today)["override"]["by"], "boss");

    let s = summary(pool, today).await.unwrap();
    assert_eq!((s.suppliers, s.high_risk, s.review_overdue, s.not_assessed, s.missing_clauses), (1, 0, 1, 1, 5));
    assert!(store::set_override(pool, id, None, "boss").await.unwrap());
    assert_eq!(summary(pool, today).await.unwrap().high_risk, 1);

    assert!(!store::update(pool, 999, &msp, "boss").await.unwrap());
    assert!(store::delete(pool, id).await.unwrap());
    assert!(!store::delete(pool, id).await.unwrap());
}

#[tokio::test]
async fn the_compliance_pack_reads_the_register() {
    let ctx = ctx("evidence").await;
    let state = |items: &[evidence::Evidence]| items.iter().find(|e| e.id == evidence::SUPPLIERS).unwrap().state;
    assert_eq!(state(&evidence::gather(&ctx).await), State::Missing);
    store::ensure_tables(&ctx.pool).await.unwrap();
    let today = chrono::Local::now().date_naive();
    let next = (today + chrono::Duration::days(200)).format("%Y-%m-%d").to_string();
    let last = (today - chrono::Duration::days(10)).format("%Y-%m-%d").to_string();
    let d = store::parse_draft(&body(json!({ "name": "Cleaning Co", "last_assessment": last, "next_review": next }))).unwrap();
    store::insert(&ctx.pool, &d, "boss").await.unwrap();
    let items = evidence::gather(&ctx).await;
    assert_eq!(state(&items), State::Found);
    let nis2 = crate::compliance::frameworks::NIS2.clauses.iter().find(|c| c.measure == "supply_chain").unwrap();
    assert_eq!(crate::compliance::frameworks::clause_state(nis2, &items), State::Found);
    // a supplier never assessed makes the evidence missing
    let d = store::parse_draft(&body(json!({ "name": "New one" }))).unwrap();
    store::insert(&ctx.pool, &d, "boss").await.unwrap();
    assert_eq!(state(&evidence::gather(&ctx).await), State::Missing);
}

#[tokio::test]
async fn reminders_are_recorded_once_per_stage() {
    let ctx = ctx("reminders").await;
    let today = day("2026-11-05");
    assert_eq!(reminders::check_once(&ctx, today).await.unwrap(), 0, "no table, nothing to do");
    assert!(!store::table_exists(&ctx.pool).await.unwrap());
    store::ensure_tables(&ctx.pool).await.unwrap();
    for (name, next) in [("Soon", "2026-11-20"), ("Late", "2026-11-01"), ("Far", "2027-05-01")] {
        let d = store::parse_draft(&body(json!({ "name": name, "next_review": next }))).unwrap();
        store::insert(&ctx.pool, &d, "boss").await.unwrap();
    }
    assert_eq!(reminders::check_once(&ctx, today).await.unwrap(), 2);
    assert_eq!(reminders::check_once(&ctx, today).await.unwrap(), 0, "each reminder goes once");
    let stages: Vec<(String, i64)> = sqlx::query_as("SELECT name, reminded_stage FROM suppliers ORDER BY name").fetch_all(&ctx.pool).await.unwrap();
    assert_eq!(stages, vec![("Far".into(), 0), ("Late".into(), reminders::OVERDUE), ("Soon".into(), reminders::UPCOMING)]);
    // the day after the review the overdue reminder follows
    assert_eq!(reminders::check_once(&ctx, day("2026-11-21")).await.unwrap(), 1);
}

#[test]
fn csv_neutralises_formulas_and_keeps_rows() {
    let today = day("2026-11-05");
    let d = store::parse_draft(&body(json!({ "name": "=HYPERLINK(\"http://x\")", "contact": "@evil", "notes": "-1, \"q\"" }))).unwrap();
    let s = store::Supplier {
        id: 7,
        draft: d,
        risk_override: None,
        override_reason: String::new(),
        override_by: String::new(),
        override_at: None,
        created_at: 0.0,
        updated_at: 0.0,
        updated_by: "boss".into(),
        reminded_for: None,
        reminded_stage: 0,
    };
    let text = super::export::csv(&[s], today);
    assert!(text.starts_with("\u{feff}id,name,service"));
    let rows = crate::py_csv::read(text.trim_start_matches('\u{feff}'));
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].len(), super::export::HEADER.len());
    assert_eq!(rows[1][1], "'=HYPERLINK(\"http://x\")");
    assert_eq!(rows[1][3], "'@evil");
    assert_eq!(rows[1][21], "'-1, \"q\"");
}
