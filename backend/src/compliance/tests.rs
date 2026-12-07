// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Evidence states from real data, clause states, the plan text, and reports that never claim
//! compliance in any language.

use super::evidence::{self, State};
use super::frameworks::{self, clause_state};
use super::{report, routes};
use crate::context::AppContext;
use serde_json::Value;

async fn ctx(name: &str) -> AppContext {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("omnia-compliance-{name}-{}-{n}", std::process::id()));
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
    for sql in [
        "CREATE TABLE IF NOT EXISTS system_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
        "CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL, password TEXT NOT NULL, role TEXT NOT NULL)",
        "CREATE TABLE Asset_Hardware (ID INTEGER PRIMARY KEY, Nome TEXT)",
        "INSERT INTO users (username, password, role) VALUES ('boss', 'x', 'Administrator'), ('worker', 'x', 'Worker')",
    ] {
        sqlx::query(sql).execute(&ctx.pool).await.unwrap();
    }
    ctx
}

fn state_of(items: &[evidence::Evidence], id: &str) -> State {
    items.iter().find(|e| e.id == id).unwrap().state
}

#[tokio::test]
async fn an_empty_install_shows_every_measure_missing() {
    let ctx = ctx("empty").await;
    let items = evidence::gather(&ctx).await;
    assert_eq!(items.len(), evidence::ALL.len());
    for id in evidence::ALL {
        assert_eq!(state_of(&items, id), State::Missing, "{id}");
    }
    for f in frameworks::ALL {
        assert!(f.clauses.iter().all(|c| clause_state(c, &items) == State::Missing), "{}", f.id);
    }
}

#[tokio::test]
async fn evidence_found_when_omnia_has_it() {
    let ctx = ctx("found").await;
    let pool = &ctx.pool;
    sqlx::query("INSERT INTO Asset_Hardware (Nome) VALUES ('PC-1')").execute(pool).await.unwrap();
    evidence::record_restore_test(pool, true).await;
    evidence::save_plan(pool, "1. Call the IT manager\n2. Isolate", "boss").await.unwrap();
    let backups = crate::system_routes::backup_dir(&ctx);
    std::fs::create_dir_all(&backups).unwrap();
    std::fs::write(backups.join("omnia_backup_x.db"), b"x").unwrap();
    std::fs::write(backups.join("omnia_backup_x.db.meta.json"), b"{}").unwrap();
    let items = evidence::gather(&ctx).await;
    for id in [evidence::INVENTORY, evidence::RESTORE_TEST, evidence::INCIDENT_PLAN, evidence::BACKUP] {
        assert_eq!(state_of(&items, id), State::Found, "{id}");
    }
    assert_eq!(state_of(&items, evidence::ADMIN_2FA), State::Missing, "the Admin has no 2FA");
    assert_eq!(state_of(&items, evidence::VULNERABILITIES), State::Missing, "lists not downloaded");
    let continuity = frameworks::NIS2.clauses.iter().find(|c| c.measure == "continuity_backup").unwrap();
    assert_eq!(clause_state(continuity, &items), State::Found);
    // a failed restore test is not evidence
    evidence::record_restore_test(pool, false).await;
    assert_eq!(state_of(&evidence::gather(&ctx).await, evidence::RESTORE_TEST), State::Missing);
}

#[tokio::test]
async fn an_unreadable_source_is_not_verified_never_a_pass() {
    let ctx = ctx("broken").await;
    sqlx::query("DROP TABLE Asset_Hardware").execute(&ctx.pool).await.unwrap();
    let items = evidence::gather(&ctx).await;
    assert_eq!(state_of(&items, evidence::INVENTORY), State::NotVerified);
    let assets = frameworks::ISO27001.clauses.iter().find(|c| c.measure == "asset_management").unwrap();
    assert_eq!(clause_state(assets, &items), State::NotVerified);
}

#[tokio::test]
async fn reports_render_in_every_language_without_claiming_compliance() {
    let ctx = ctx("pdf").await;
    let items = evidence::gather(&ctx).await;
    let extras = report::AcnExtras { plan_text: String::new(), findings: vec![("PC #1 <b>".into(), "CVE-2024-0001".into(), "CRITICAL".into(), true, "119.0".into())], shield: Vec::new() };
    for lang in report::LANGS {
        for f in frameworks::ALL {
            let built = report::build("Omnia", lang, f, &items, if f.id == "acn" { Some(&extras) } else { None });
            let text = serde_json::to_string(&built).unwrap().to_lowercase();
            for claim in ["compliant", "certified", "certificato", "zertifiziert", "certifié", "certificado", "conforme alla", "konform mit"] {
                assert!(!text.contains(claim), "{lang}/{}: {claim}", f.id);
            }
            assert!(text.contains("#dc2626"), "missing measures are red");
        }
    }
    let pdf = crate::pdf_render::render(&report::build("Omnia", "en", &frameworks::ACN, &items, Some(&extras))).unwrap();
    assert!(pdf.starts_with(b"%PDF"));
    let r = routes::report_pdf(axum::extract::State(ctx.clone()), axum::extract::Path("nis2".into()), axum::extract::Query(Default::default())).await;
    assert_eq!(r.status(), axum::http::StatusCode::OK);
    let r = routes::report_pdf(axum::extract::State(ctx.clone()), axum::extract::Path("sox".into()), axum::extract::Query(Default::default())).await;
    assert_eq!(r.status(), axum::http::StatusCode::NOT_FOUND);
}

#[test]
fn the_plan_is_validated() {
    assert_eq!(routes::parse_plan(br#"{"text": "a\r\nb\tc"}"#), Ok("a\nb\tc".into()));
    assert_eq!(routes::parse_plan(br#"{"text": 3}"#), Err("bad_text"));
    assert_eq!(routes::parse_plan(b"[]"), Err("bad_json"));
    assert_eq!(routes::parse_plan(br#"{"text": "\u0007"}"#), Err("bad_text"));
    let long = serde_json::json!({ "text": "x".repeat(evidence::PLAN_MAX_CHARS + 1) });
    assert_eq!(routes::parse_plan(long.to_string().as_bytes()), Err("too_long"));
}

#[tokio::test]
async fn the_evidence_route_lists_frameworks() {
    let ctx = ctx("route").await;
    let r = routes::evidence(axum::extract::State(ctx)).await;
    let body: Value = serde_json::from_slice(&axum::body::to_bytes(r.into_body(), 1 << 20).await.unwrap()).unwrap();
    let ids: Vec<&str> = body["frameworks"].as_array().unwrap().iter().map(|f| f["id"].as_str().unwrap()).collect();
    assert_eq!(ids, vec!["nis2", "gdpr", "iso27001", "acn"]);
    assert_eq!(body["frameworks"][0]["clauses"][0]["state"], "missing");
    assert!(body["evidence"].as_array().unwrap().iter().all(|e| e.get("state").is_some()));
}
