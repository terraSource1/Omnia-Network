// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Autopilot `network_config_change`: the fixed network checks write `proposed`
//! `review_network_config` entries only (no handler, Omnia never changes the network), with dedup,
//! the reject cooldown and hostile scan text kept out of the entries.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::network_config_check;
use omnia_backend_rust::sessions;
use serde_json::{json, Value};
use tower::ServiceExt;

const HOSTILE: &str = "<img src=x onerror=alert(1)>\u{202e}evil";

/// The test app with the real schema (`Asset_Hardware`, `lan_scan_history`) and an admin token.
async fn app(name: &str) -> (TestApp, String) {
    let app = TestApp::new(name).await;
    sqlx::query("DROP TABLE Asset_Hardware").execute(&app.pool).await.unwrap();
    omnia_backend_rust::schema::init_db(&app.pool).await.unwrap();
    let admin = sessions::create(&app.pool, "boss", "Administrator", "10.99.0.7").await.unwrap();
    (app, admin)
}

async fn send(app: &TestApp, token: &str, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let request = Request::builder().method(method).uri(uri).header("cookie", format!("omnia_session={token}"));
    let request = match body {
        Some(body) => request.header("content-type", "application/json").body(Body::from(body.to_string())),
        None => request.body(Body::empty()),
    };
    let response = app.from(LAN_CLIENT).oneshot(request.unwrap()).await.unwrap();
    let status = response.status();
    (status, json_body(response).await)
}

/// Switching the activity on runs the checks at once (the path the end-to-end test uses).
async fn switch_on(app: &TestApp, admin: &str) {
    let (status, body) = send(app, admin, "PUT", "/api/automations/network_config_change", Some(json!({ "level": "suggest" }))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

async fn asset(app: &TestApp, id: i64, ip: &str, mac: &str) {
    sqlx::query("INSERT INTO Asset_Hardware (ID, Nome, Tipo_Dispositivo, Reparto, IP_Address, MAC_Address) VALUES (?, ?, 'PC', 'Ufficio', ?, ?)")
        .bind(id)
        .bind(HOSTILE)
        .bind(ip)
        .bind(mac)
        .execute(&app.pool)
        .await
        .unwrap();
}

async fn scan(app: &TestApp, subnet: &str, devices: &[(&str, &str)]) {
    let devices: Vec<Value> = devices.iter().map(|(ip, mac)| json!({ "ip_address": ip, "mac_address": mac, "hostname": HOSTILE, "vendor": HOSTILE })).collect();
    sqlx::query("INSERT INTO lan_scan_history (subnet, devices_json) VALUES (?, ?)").bind(subnet).bind(Value::from(devices).to_string()).execute(&app.pool).await.unwrap();
}

async fn rules(app: &TestApp, cidrs: &[&str]) {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS device_assignment_rules (id INTEGER PRIMARY KEY AUTOINCREMENT, cidr TEXT NOT NULL UNIQUE, \
         department TEXT NOT NULL, created_at TEXT NOT NULL, created_by TEXT NOT NULL);",
    )
    .execute(&app.pool)
    .await
    .unwrap();
    for cidr in cidrs {
        sqlx::query("INSERT INTO device_assignment_rules (cidr, department, created_at, created_by) VALUES (?, 'Ufficio', '', 'boss')").bind(cidr).execute(&app.pool).await.unwrap();
    }
}

async fn entries(app: &TestApp, token: &str) -> Vec<Value> {
    let (_, body) = send(app, token, "GET", "/api/automations/log?activity=network_config_change", None).await;
    body["entries"].as_array().unwrap().iter().filter(|e| e["action"] == "review_network_config").cloned().collect()
}

async fn targets(app: &TestApp, token: &str) -> Vec<String> {
    let mut found: Vec<String> = entries(app, token).await.iter().map(|e| e["target"].as_str().unwrap().to_string()).collect();
    found.sort();
    found
}

#[tokio::test]
async fn off_writes_nothing_and_the_level_stops_at_suggest() {
    let (app, admin) = app("netcheck-off").await;
    asset(&app, 1, "10.0.0.1", "AA:BB:CC:00:00:01").await;
    asset(&app, 2, "10.0.0.1", "AA:BB:CC:00:00:02").await;
    assert_eq!(network_config_check::run(&app.ctx).await.unwrap(), None);
    assert!(entries(&app, &admin).await.is_empty());
    for level in ["confirm", "auto"] {
        let (status, _) = send(&app, &admin, "PUT", "/api/automations/network_config_change", Some(json!({ "level": level }))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{level}");
    }
}

#[tokio::test]
async fn duplicate_ip_is_proposed_once_with_the_fixed_details() {
    let (app, admin) = app("netcheck-dup-ip").await;
    asset(&app, 1, "10.0.0.1", "AA:BB:CC:00:00:01").await;
    asset(&app, 2, "10.0.0.1", "AA:BB:CC:00:00:02").await;
    asset(&app, 3, "10.0.0.3", "AA:BB:CC:00:00:03").await;
    switch_on(&app, &admin).await;
    let found = entries(&app, &admin).await;
    assert_eq!(found.len(), 1, "{found:?}");
    let entry = &found[0];
    assert_eq!((entry["status"].as_str(), entry["level"].as_str(), entry["reason"].as_str()), (Some("proposed"), Some("suggest"), Some("duplicate_ip")));
    assert_eq!(entry["target"], "duplicate_ip:10.0.0.1");
    assert_eq!(
        entry["details"],
        json!({ "check": "duplicate_ip", "count": 2, "ips": ["10.0.0.1"], "macs": ["AA:BB:CC:00:00:01", "AA:BB:CC:00:00:02"], "cidr": null, "asset_ids": [1, 2] })
    );
    assert_eq!(entry["undo_available"], false);

    assert_eq!(network_config_check::run(&app.ctx).await.unwrap(), Some(0), "an open entry is not written again");
    assert_eq!(entries(&app, &admin).await.len(), 1);
}

#[tokio::test]
async fn duplicate_mac_compares_normalised_macs() {
    let (app, admin) = app("netcheck-dup-mac").await;
    asset(&app, 1, "10.0.0.1", "aa:bb:cc:00:00:01").await;
    asset(&app, 2, "10.0.0.2", "AA:BB:CC:00:00:01").await;
    asset(&app, 3, "10.0.0.3", "AA:BB:CC:00:00:03").await;
    switch_on(&app, &admin).await;
    assert_eq!(targets(&app, &admin).await, vec!["duplicate_mac:AA:BB:CC:00:00:01"]);
}

#[tokio::test]
async fn ip_conflict_needs_a_scan_that_saw_another_mac() {
    let (app, admin) = app("netcheck-conflict").await;
    asset(&app, 1, "10.0.0.1", "AA:BB:CC:00:00:01").await;
    asset(&app, 2, "10.0.0.2", "AA:BB:CC:00:00:02").await;
    switch_on(&app, &admin).await;
    assert!(entries(&app, &admin).await.is_empty(), "no scan, no scan checks");

    scan(&app, "10.0.0.0/24", &[("10.0.0.1", "AA:BB:CC:00:00:01"), ("10.0.0.2", "AA:BB:CC:00:00:99"), ("10.0.0.7", "N/D (Pending ARP)")]).await;
    network_config_check::run(&app.ctx).await.unwrap();
    let found = entries(&app, &admin).await;
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0]["target"], "ip_conflict_seen:10.0.0.2");
    assert_eq!(found[0]["details"]["macs"], json!(["AA:BB:CC:00:00:99", "AA:BB:CC:00:00:02"]));
    assert_eq!(found[0]["details"]["asset_ids"], json!([2]));
}

#[tokio::test]
async fn subnet_nearly_full_reads_the_latest_scan() {
    let (app, admin) = app("netcheck-full").await;
    // the older scan is full, the latest one is not
    scan(&app, "10.0.0.0/30", &[("10.0.0.1", "N/D"), ("10.0.0.2", "N/D")]).await;
    scan(&app, "10.0.0.0/30", &[("10.0.0.1", "N/D")]).await;
    switch_on(&app, &admin).await;
    assert!(entries(&app, &admin).await.is_empty());

    scan(&app, "10.0.0.0/30", &[("10.0.0.1", "N/D"), ("10.0.0.2", "N/D")]).await;
    network_config_check::run(&app.ctx).await.unwrap();
    let found = entries(&app, &admin).await;
    assert_eq!(found.len(), 1);
    assert_eq!(found[0]["target"], "subnet_nearly_full:10.0.0.0/30");
    assert_eq!(found[0]["details"], json!({ "check": "subnet_nearly_full", "count": 2, "ips": [], "macs": [], "cidr": "10.0.0.0/30", "asset_ids": [] }));
}

#[tokio::test]
async fn assets_outside_the_rules_give_one_entry_per_24() {
    let (app, admin) = app("netcheck-rules").await;
    asset(&app, 1, "10.1.0.5", "AA:BB:CC:00:00:01").await;
    asset(&app, 2, "192.168.7.10", "AA:BB:CC:00:00:02").await;
    asset(&app, 3, "192.168.7.20", "AA:BB:CC:00:00:03").await;
    switch_on(&app, &admin).await;
    assert!(entries(&app, &admin).await.is_empty(), "no rules, no check");

    rules(&app, &["10.1.0.0/16"]).await;
    network_config_check::run(&app.ctx).await.unwrap();
    let found = entries(&app, &admin).await;
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0]["target"], "asset_outside_rules:192.168.7.0/24");
    assert_eq!((found[0]["details"]["count"].as_i64(), found[0]["details"]["cidr"].as_str()), (Some(2), Some("192.168.7.0/24")));
    assert_eq!(found[0]["details"]["asset_ids"], json!([2, 3]));
}

#[tokio::test]
async fn hostile_scan_and_asset_text_never_reach_the_entries() {
    let (app, admin) = app("netcheck-hostile").await;
    asset(&app, 1, "10.0.0.1", "AA:BB:CC:00:00:01").await;
    asset(&app, 2, "10.0.0.1", "AA:BB:CC:00:00:02").await;
    scan(&app, "10.0.0.0/30", &[("10.0.0.1", "AA:BB:CC:00:00:99"), ("10.0.0.2", HOSTILE), (HOSTILE, "AA:BB:CC:00:00:98")]).await;
    switch_on(&app, &admin).await;
    let found = entries(&app, &admin).await;
    assert_eq!(found.len(), 3, "{found:?}");
    for entry in &found {
        let text = entry.to_string();
        assert!(!text.contains("onerror") && !text.contains("evil") && !text.contains('\u{202e}'), "{text}");
    }
}

#[tokio::test]
async fn proposals_cannot_be_confirmed_and_rejections_cool_down() {
    let (app, admin) = app("netcheck-decide").await;
    asset(&app, 1, "10.0.0.1", "AA:BB:CC:00:00:01").await;
    asset(&app, 2, "10.0.0.1", "AA:BB:CC:00:00:02").await;
    switch_on(&app, &admin).await;
    let id = entries(&app, &admin).await[0]["id"].as_i64().unwrap();

    // a `proposed` entry is not awaiting confirmation: confirm answers 409
    let (status, _) = send(&app, &admin, "POST", &format!("/api/automations/log/{id}/confirm"), None).await;
    assert_eq!(status, StatusCode::CONFLICT);
    // but it can be dismissed ("Ignore"): reject moves it to `rejected`, nothing runs
    let (status, body) = send(&app, &admin, "POST", &format!("/api/automations/log/{id}/reject"), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "rejected");
    let (status, _) = send(&app, &admin, "POST", &format!("/api/automations/log/{id}/reject"), None).await;
    assert_eq!(status, StatusCode::CONFLICT, "a dismissed entry cannot be dismissed twice");
    let rows: Vec<(i64, String)> = sqlx::query_as("SELECT ID, IP_Address FROM Asset_Hardware ORDER BY ID").fetch_all(&app.pool).await.unwrap();
    assert_eq!(rows, vec![(1, "10.0.0.1".into()), (2, "10.0.0.1".into())], "nothing changed");

    // a rejected finding is not proposed again within 30 days
    assert_eq!(network_config_check::run(&app.ctx).await.unwrap(), Some(0));
    assert_eq!(entries(&app, &admin).await.len(), 1);

    // even an entry forced to `awaiting_confirmation` never runs anything: the level is below
    // `confirm`, so confirming expires it (and `review_network_config` has no handler anyway)
    sqlx::query("UPDATE automation_log SET status = 'awaiting_confirmation' WHERE id = ?").bind(id).execute(&app.pool).await.unwrap();
    let (status, _) = send(&app, &admin, "POST", &format!("/api/automations/log/{id}/confirm"), None).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(entries(&app, &admin).await[0]["status"], "expired");
}
