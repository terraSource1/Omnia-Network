// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Threat details as translatable codes: a new threat stores its code + params next to the
//! unchanged text (nullable `details_msg` column added on first use), an update of an active
//! threat refreshes both, the active list sends the code as JSON, and old rows keep only their
//! text (`details_msg: null`).

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::server_msg::Msg;
use omnia_backend_rust::sessions;
use omnia_backend_rust::threats::NewThreat;
use serde_json::{json, Value};
use tower::ServiceExt;

async fn active_threats(app: &TestApp, token: &str) -> Vec<Value> {
    let request = Request::get("/api/security/threats").header("cookie", format!("omnia_session={token}")).body(Body::empty()).unwrap();
    let response = app.from(LAN_CLIENT).oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    json_body(response).await["threats"].as_array().cloned().unwrap()
}

fn brute_force(ip: &str, user: &str) -> NewThreat {
    NewThreat {
        threat_type: "BRUTE_FORCE_ATTACK".into(),
        source_ip: ip.into(),
        details: format!("old text for {user}"),
        details_msg: Some(Msg::new("threat.brute_force").with("service", "ssh").with("user", user)),
        severity: "HIGH".into(),
        broadcast: Some(false),
        ..Default::default()
    }
}

#[tokio::test]
async fn new_threats_store_the_code_and_old_rows_stay_text_only() {
    let app = TestApp::new("threat-details-msg").await;
    // the full schema (the list also reads the quarantine table), as tests/scan_alerts.rs sets it up
    sqlx::query("DROP TABLE Asset_Hardware").execute(&app.pool).await.unwrap();
    omnia_backend_rust::schema::init_db(&app.pool).await.unwrap();
    let admin = sessions::create(&app.pool, "boss", "Administrator", "10.99.0.7").await.unwrap();
    // a row written before this version: the column does not exist yet
    sqlx::query("INSERT INTO Network_Threats (threat_type, source_ip, severity, details, status) VALUES ('ARP_SPOOFING', '198.51.100.1', 'HIGH', 'vecchio testo', 'active')")
        .execute(&app.pool)
        .await
        .unwrap();

    let record = app.ctx.threats.record_threat(brute_force("198.51.100.2", "mario")).await.unwrap();
    assert_eq!(record.details, "old text for mario");

    let stored: (String, Option<String>) =
        sqlx::query_as("SELECT details, details_msg FROM Network_Threats WHERE id = ?").bind(record.id).fetch_one(&app.pool).await.unwrap();
    assert_eq!(stored.0, "old text for mario");
    let msg: Value = serde_json::from_str(stored.1.as_deref().unwrap()).unwrap();
    assert_eq!(msg, json!({ "code": "threat.brute_force", "params": { "service": "ssh", "user": "mario" } }));

    // the active threat is updated in place: text and code both follow
    app.ctx.threats.record_threat(brute_force("198.51.100.2", "luigi")).await.unwrap();

    let listed = active_threats(&app, &admin).await;
    let new = listed.iter().find(|t| t["source_ip"] == "198.51.100.2").unwrap();
    assert_eq!(new["details"], "old text for luigi");
    assert_eq!(new["details_msg"]["params"]["user"], "luigi");
    let old = listed.iter().find(|t| t["source_ip"] == "198.51.100.1").unwrap();
    assert_eq!((old["details"].as_str(), &old["details_msg"]), (Some("vecchio testo"), &Value::Null));

    // a producer without a code stores NULL
    let plain = NewThreat { threat_type: "X".into(), source_ip: "198.51.100.3".into(), details: "d".into(), broadcast: Some(false), ..Default::default() };
    let id = app.ctx.threats.record_threat(plain).await.unwrap().id;
    let none: (Option<String>,) = sqlx::query_as("SELECT details_msg FROM Network_Threats WHERE id = ?").bind(id).fetch_one(&app.pool).await.unwrap();
    assert_eq!(none.0, None);
}

#[tokio::test]
async fn a_restored_database_without_the_column_gets_it_back() {
    let app = TestApp::new("threat-details-msg-restore").await;
    app.ctx.threats.record_threat(brute_force("198.51.100.4", "anna")).await.unwrap();
    // a backup restore swaps in a database file written before this version
    sqlx::query("DROP TABLE Network_Threats").execute(&app.pool).await.unwrap();
    sqlx::query("DROP TABLE Asset_Hardware").execute(&app.pool).await.unwrap();
    omnia_backend_rust::schema::init_db(&app.pool).await.unwrap();

    let record = app.ctx.threats.record_threat(brute_force("198.51.100.5", "paolo")).await.unwrap();
    let stored: (Option<String>,) =
        sqlx::query_as("SELECT details_msg FROM Network_Threats WHERE id = ?").bind(record.id).fetch_one(&app.pool).await.unwrap();
    assert!(stored.0.unwrap().contains("paolo"));
}
