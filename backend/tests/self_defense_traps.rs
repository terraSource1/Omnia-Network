// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The traps' switches (session 19k, part D, `self_defense_traps.rs`): `GET/PUT
//! /api/security/self-defense/traps` (Admin only, reads included), the WAF letting requests through
//! when off, a canary hit recorded but not blocked when blocking is off, and the decoy ports closed
//! and opened again by the switch.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use common::{fake_iptables, json_body, session_with_user, TestApp, LAN_CLIENT};
use omnia_backend_rust::port_scan_detector::PortScanDetector;
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;
use tower::ServiceExt;

const TRAPS: &str = "/api/security/self-defense/traps";

async fn send(app: &TestApp, peer: &str, method: &str, uri: &str, token: &str, body: Option<&str>) -> Response {
    let mut request = Request::builder().method(method).uri(uri).header("cookie", format!("omnia_session={token}"));
    if body.is_some() {
        request = request.header("content-type", "application/json");
    }
    let body = body.map_or_else(Body::empty, |b| Body::from(b.to_string()));
    app.from(peer).oneshot(request.body(body).unwrap()).await.unwrap()
}

async fn put_traps(app: &TestApp, token: &str, body: &str) -> Response {
    send(app, LAN_CLIENT, "PUT", TRAPS, token, Some(body)).await
}

async fn threat_types(app: &TestApp) -> Vec<String> {
    sqlx::query_scalar("SELECT threat_type FROM Network_Threats ORDER BY id").fetch_all(&app.pool).await.unwrap()
}

#[tokio::test]
async fn traps_are_set_by_default_admin_only_and_saved() {
    let app = TestApp::new("sd-traps-switches").await;
    let admin = session_with_user(&app.pool, "admin", "Administrator").await;
    let manager = session_with_user(&app.pool, "manager", "Manager").await;

    assert_eq!(send(&app, LAN_CLIENT, "GET", TRAPS, &manager, None).await.status(), StatusCode::FORBIDDEN, "reads are Admin only");
    assert_eq!(put_traps(&app, &manager, r#"{"waf_enabled": false}"#).await.status(), StatusCode::FORBIDDEN);
    let on = json!({ "waf_enabled": true, "canary_block_enabled": true, "decoy_ports_enabled": false, "decoy_ports_bind": [] });
    assert_eq!(json_body(send(&app, LAN_CLIENT, "GET", TRAPS, &admin, None).await).await, on);

    let res = put_traps(&app, &admin, r#"{"canary_block_enabled": false}"#).await;
    assert_eq!(res.status(), StatusCode::OK);
    let saved = json!({ "waf_enabled": true, "canary_block_enabled": false, "decoy_ports_enabled": false, "decoy_ports_bind": [] });
    assert_eq!(json_body(res).await, saved, "a partial PUT keeps the other switches");
    assert_eq!(json_body(send(&app, LAN_CLIENT, "GET", TRAPS, &admin, None).await).await, saved);
    let stored: String = sqlx::query_scalar("SELECT value FROM system_settings WHERE key = 'self_defense.traps'").fetch_one(&app.pool).await.unwrap();
    assert_eq!(serde_json::from_str::<serde_json::Value>(&stored).unwrap(), saved);

    for bad in [r#"{"waf_enabled": "no"}"#, r#"{"waf_enabled": 1}"#, r#"{"other": true}"#, "[]", "not json"] {
        let res = put_traps(&app, &admin, bad).await;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST, "{bad}");
        assert_eq!(json_body(res).await, json!({ "detail": "invalid_request", "code": "invalid_request", "error": "invalid_request" }), "{bad}");
    }
    assert_eq!(json_body(send(&app, LAN_CLIENT, "GET", TRAPS, &admin, None).await).await, saved, "a refused PUT changes nothing");
}

#[tokio::test]
async fn the_waf_lets_requests_through_while_switched_off() {
    let app = TestApp::new("sd-traps-waf").await;
    let admin = session_with_user(&app.pool, "admin", "Administrator").await;
    let exploit = || Request::get("/api/status?ip=1;%20cat%20/etc/passwd").header("user-agent", "Mozilla/5.0").body(Body::empty()).unwrap();

    assert_eq!(app.from(LAN_CLIENT).oneshot(exploit()).await.unwrap().status(), StatusCode::FORBIDDEN);
    assert_eq!(threat_types(&app).await, ["WEB_EXPLOIT_ATTEMPT"]);

    assert_eq!(put_traps(&app, &admin, r#"{"waf_enabled": false}"#).await.status(), StatusCode::OK);
    assert_eq!(app.from(LAN_CLIENT).oneshot(exploit()).await.unwrap().status(), StatusCode::OK, "the route answers itself");
    assert_eq!(threat_types(&app).await, ["WEB_EXPLOIT_ATTEMPT"], "no new WAF threat");

    assert_eq!(put_traps(&app, &admin, r#"{"waf_enabled": true}"#).await.status(), StatusCode::OK);
    assert_eq!(app.from(LAN_CLIENT).oneshot(exploit()).await.unwrap().status(), StatusCode::FORBIDDEN, "on again at once");
}

#[tokio::test]
async fn a_canary_hit_is_recorded_but_not_blocked_while_blocking_is_off() {
    fake_iptables(true);
    let app = TestApp::new("sd-traps-canary").await;
    sqlx::query(
        "CREATE TABLE Quarantined_Devices (mac_address TEXT PRIMARY KEY, ip_address TEXT, hostname TEXT, vendor TEXT, reason TEXT, \
         action_type TEXT DEFAULT 'firewall_drop', switch_port TEXT, isolated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, isolated_by TEXT DEFAULT 'admin')",
    )
    .execute(&app.pool)
    .await
    .unwrap();
    let admin = session_with_user(&app.pool, "admin", "Administrator").await;
    let quarantined = || async { sqlx::query_scalar::<_, String>("SELECT ip_address FROM Quarantined_Devices ORDER BY ip_address").fetch_all(&app.pool).await.unwrap() };
    let probe = |peer: &'static str, path: &'static str| {
        let router = app.from(peer);
        async move { router.oneshot(Request::get(path).body(Body::empty()).unwrap()).await.unwrap() }
    };

    assert_eq!(put_traps(&app, &admin, r#"{"canary_block_enabled": false}"#).await.status(), StatusCode::OK);
    assert_eq!(probe("10.99.0.21:40000", "/.env").await.status(), StatusCode::NOT_FOUND);
    assert_eq!(threat_types(&app).await, ["CANARY_TRAP_TRIGGERED"], "the hit is recorded");
    assert!(quarantined().await.is_empty(), "but the address is not blocked");

    assert_eq!(put_traps(&app, &admin, r#"{"canary_block_enabled": true}"#).await.status(), StatusCode::OK);
    assert_eq!(probe("10.99.0.22:40000", "/wp-login.php").await.status(), StatusCode::NOT_FOUND);
    assert_eq!(quarantined().await, ["10.99.0.22"], "blocked again once switched on");
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

async fn connects(port: u16) -> bool {
    tokio::net::TcpStream::connect(("127.0.0.1", port)).await.is_ok()
}

/// Waits up to 3 s for the port to be open (or closed).
async fn port_becomes(port: u16, open: bool) -> bool {
    for _ in 0..60 {
        if connects(port).await == open {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

#[tokio::test]
async fn the_decoy_ports_close_and_open_with_their_switch() {
    let app = TestApp::new("sd-traps-decoys").await;
    let admin = session_with_user(&app.pool, "admin", "Administrator").await;
    let port = free_port();
    assert_eq!(put_traps(&app, &admin, r#"{"decoy_ports_enabled": true, "decoy_ports_bind": ["127.0.0.1"]}"#).await.status(), StatusCode::OK);
    app.ctx.traps.start_decoys(&app.ctx, Arc::new(PortScanDetector::default()), vec![port]).await;
    assert!(port_becomes(port, true).await, "open at start while the switch is on");
    assert_eq!(app.ctx.traps.open_decoys(), 1);

    assert_eq!(put_traps(&app, &admin, r#"{"decoy_ports_enabled": false}"#).await.status(), StatusCode::OK);
    assert!(port_becomes(port, false).await, "closed by the switch");
    assert_eq!(app.ctx.traps.open_decoys(), 0);

    assert_eq!(put_traps(&app, &admin, r#"{"decoy_ports_enabled": true}"#).await.status(), StatusCode::OK);
    assert!(port_becomes(port, true).await, "opened again");
    assert_eq!(put_traps(&app, &admin, r#"{"decoy_ports_enabled": true}"#).await.status(), StatusCode::OK);
    assert_eq!(app.ctx.traps.open_decoys(), 1, "switching on twice opens each port once");
    assert_eq!(put_traps(&app, &admin, r#"{"decoy_ports_enabled": false}"#).await.status(), StatusCode::OK);
    assert!(port_becomes(port, false).await);
}

#[tokio::test]
async fn decoy_ports_stay_closed_at_start_when_switched_off() {
    let app = TestApp::new("sd-traps-decoys-off").await;
    let admin = session_with_user(&app.pool, "admin", "Administrator").await;
    assert_eq!(put_traps(&app, &admin, r#"{"decoy_ports_enabled": false}"#).await.status(), StatusCode::OK);
    let port = free_port();
    app.ctx.traps.start_decoys(&app.ctx, Arc::new(PortScanDetector::default()), vec![port]).await;
    assert_eq!(app.ctx.traps.open_decoys(), 0);
    assert!(!connects(port).await);
}

#[tokio::test]
async fn decoy_ports_stay_closed_on_a_fresh_database() {
    let app = TestApp::new("sd-traps-decoys-fresh").await;
    let port = free_port();
    app.ctx.traps.start_decoys(&app.ctx, Arc::new(PortScanDetector::default()), vec![port]).await;
    assert_eq!(app.ctx.traps.open_decoys(), 0, "off until an admin opens them");
    assert!(!connects(port).await);
}

#[tokio::test]
async fn decoys_bind_only_to_the_chosen_addresses() {
    let app = TestApp::new("sd-traps-decoys-bind").await;
    let admin = session_with_user(&app.pool, "admin", "Administrator").await;
    let port = free_port();
    assert_eq!(put_traps(&app, &admin, r#"{"decoy_ports_enabled": true, "decoy_ports_bind": ["not an address"]}"#).await.status(), StatusCode::BAD_REQUEST);
    assert_eq!(put_traps(&app, &admin, r#"{"decoy_ports_enabled": true, "decoy_ports_bind": ["127.0.0.2"]}"#).await.status(), StatusCode::OK);
    app.ctx.traps.start_decoys(&app.ctx, Arc::new(PortScanDetector::default()), vec![port]).await;
    assert!(tokio::net::TcpStream::connect(("127.0.0.2", port)).await.is_ok());
    assert!(tokio::net::TcpStream::connect(("127.0.0.1", port)).await.is_err(), "not bound to the other loopback address");
}
