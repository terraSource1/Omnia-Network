// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The request pipeline in front of Rust routes, exercised as a LAN client would see it
//! (the machine running the tests is always on Python's safe-list, so a real socket
//! cannot reach the WAF). The schema holds only the columns these checks touch.

use crate::common;

use axum::http::StatusCode;
use common::{json_body, post_json, TestApp, LAN_CLIENT};
use tower::ServiceExt;

fn login_request(uri: &str, user_agent: &str, password: &str) -> axum::http::Request<axum::body::Body> {
    post_json(uri, user_agent, &format!(r#"{{"username":"admin","password":"{password}"}}"#))
}

async fn threats(pool: &sqlx::SqlitePool) -> Vec<(String, String, String)> {
    sqlx::query_as("SELECT threat_type, source_ip, severity FROM Network_Threats ORDER BY id")
        .fetch_all(pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn waf_blocks_exploit_and_records_threat() {
    let app = TestApp::new("waf").await;
    let res = app.from(LAN_CLIENT)
        .oneshot(login_request("/api/login?ip=1;%20cat%20/etc/passwd", "Mozilla/5.0", "x"))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    // Python returns the WAF answer outside its security-header middleware
    assert!(res.headers().get("x-frame-options").is_none());
    let body = json_body(res).await;
    assert_eq!(body["violation"], "Remote Command Injection (RCE) Exploit");
    assert_eq!(body["client_ip"], "10.99.0.7");
    assert_eq!(threats(&app.pool).await, vec![("WEB_EXPLOIT_ATTEMPT".into(), "10.99.0.7".into(), "CRITICAL".into())]);
    let audit = std::fs::read_to_string(app.root.join("logs/security_audit.log")).unwrap();
    assert!(audit.contains("[WAF_BLOCKED] IP=10.99.0.7 | Threat=Remote Command Injection (RCE) Exploit"));
}

#[tokio::test]
async fn admin_exception_skips_the_waf() {
    let app = TestApp::new("exception").await;
    sqlx::query("INSERT INTO Network_Exceptions (IP_Address, Hostname, Motivo) VALUES ('10.99.0.7', 'pentest', 'audit')")
        .execute(&app.pool)
        .await
        .unwrap();
    let res = app.from(LAN_CLIENT)
        .oneshot(login_request("/api/login?ip=1;%20cat%20/etc/passwd", "Mozilla/5.0", "x"))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    assert!(threats(&app.pool).await.is_empty());
}

#[tokio::test]
async fn scanner_user_agent_is_recorded_and_the_request_continues() {
    let app = TestApp::new("scanner").await;
    let res = app.from(LAN_CLIENT)
        .oneshot(login_request("/api/login", "Nmap Scripting Engine", "x"))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(res.headers().get("x-frame-options").unwrap(), "DENY");
    assert_eq!(res.headers().get("cache-control").unwrap(), "no-store, no-cache, must-revalidate, max-age=0");
    assert_eq!(threats(&app.pool).await, vec![("AGGRESSIVE_PORT_SCAN".into(), "10.99.0.7".into(), "HIGH".into())]);
}

#[tokio::test]
async fn five_fast_failures_raise_a_brute_force_threat() {
    let app = TestApp::new("bruteforce").await;
    for _ in 0..5 {
        app.from(LAN_CLIENT).oneshot(login_request("/api/login", "Mozilla/5.0", "wrong")).await.unwrap();
    }
    assert_eq!(threats(&app.pool).await, vec![("BRUTE_FORCE_ATTACK".into(), "10.99.0.7".into(), "CRITICAL".into())]);
}

#[tokio::test]
async fn hotspot_subnet_is_recorded() {
    let app = TestApp::new("hotspot").await;
    app.from("192.168.43.20:4000").oneshot(login_request("/api/login", "Mozilla/5.0", "x")).await.unwrap();
    assert_eq!(threats(&app.pool).await, vec![("ROGUE_HOTSPOT_TETHERING".into(), "192.168.43.20".into(), "HIGH".into())]);
}
