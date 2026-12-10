// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Quarantine that tells the truth: without firewall permission an isolation is `recorded_only`
//! and never claims the traffic is blocked, `/api/security/enforcement` says so, the Autopilot
//! takes back an isolation that blocks nothing, and the ARP gateway-impersonation check.
//! iptables is a fake that fails as an unprivileged process does (the real firewall is never touched).

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::arp_guard::{self, ArpDecision};
use omnia_backend_rust::automation_log::HandlerOutcome;
use omnia_backend_rust::quarantine_proposal;
use omnia_backend_rust::sessions;
use omnia_backend_rust::threats::NewThreat;
use serde_json::{json, Value};
use std::time::Duration;
use tower::ServiceExt;

const IP: &str = "10.78.0.5";

async fn send(app: &TestApp, token: &str, method: &str, uri: &str, body: Option<Value>) -> Response {
    let request = Request::builder().method(method).uri(uri).header("cookie", format!("omnia_session={token}"));
    let request = match body {
        Some(body) => request.header("content-type", "application/json").body(Body::from(body.to_string())),
        None => request.body(Body::empty()),
    };
    app.from(LAN_CLIENT).oneshot(request.unwrap()).await.unwrap()
}

async fn setup(name: &str) -> (TestApp, String) {
    common::fake_iptables(false);
    let app = TestApp::new(name).await;
    sqlx::query("DROP TABLE Asset_Hardware").execute(&app.pool).await.unwrap();
    omnia_backend_rust::schema::init_db(&app.pool).await.unwrap();
    // Omnia may write its own chain (0.3.0 `own_chain`); the fake iptables refuses as without permission
    sqlx::query("INSERT OR REPLACE INTO system_settings (key, value) VALUES ('host_firewall_mode', 'own_chain')").execute(&app.pool).await.unwrap();
    let admin = sessions::create(&app.pool, "boss", "Administrator", "10.99.0.7").await.unwrap();
    (app, admin)
}

async fn quarantined(app: &TestApp) -> Vec<(String, String)> {
    sqlx::query_as("SELECT mac_address, ip_address FROM Quarantined_Devices ORDER BY mac_address").fetch_all(&app.pool).await.unwrap()
}

#[tokio::test]
async fn isolation_without_firewall_permission_is_recorded_only() {
    let (app, admin) = setup("honest-isolate").await;
    let response = send(&app, &admin, "POST", "/api/security/threats/isolate", Some(json!({ "ip": IP }))).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body(response).await;
    println!("isolate answer: {body}");
    assert_eq!(body["success"], true, "the quarantine row is still recorded");
    assert_eq!(body["firewall_applied"], false);
    assert_eq!(body["enforcement"], "recorded_only");
    assert!(body["firewall_log"].as_str().unwrap().contains("Permission denied"));
    let message = body["message"].as_str().unwrap();
    assert!(message.contains("NON è stato applicato") && message.contains("non è bloccato"), "{message}");
    for lie in ["neutralizzato", "con successo", "isolato:"] {
        assert!(!message.contains(lie), "{message}");
    }
    assert_eq!(quarantined(&app).await, vec![(format!("IP-{IP}"), IP.to_string())]);

    // an address iptables must never see: recorded only as well, the firewall not even tried
    let response = send(&app, &admin, "POST", "/api/security/threats/isolate", Some(json!({ "ip": "10.78.0.0/16", "mac": "AA:BB:CC:78:00:09" }))).await;
    let body = json_body(response).await;
    assert_eq!((body["enforcement"].as_str(), body["firewall_applied"].as_bool()), (Some("recorded_only"), Some(false)));

    let response = send(&app, &admin, "POST", "/api/security/threats/unblock", Some(json!({ "ip": IP }))).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(quarantined(&app).await.len(), 1);
}

#[test]
fn the_message_claims_blocked_traffic_only_with_the_firewall() {
    use omnia_backend_rust::security_routes::isolation_message;
    let applied = isolation_message(IP, "N/A", true);
    assert!(applied.contains("OMNIA-INPUT") && applied.contains("stesso switch non sono bloccati"), "{applied}");
    let recorded = isolation_message(IP, "N/A", false);
    assert!(recorded.starts_with("Quarantena registrata") && recorded.contains("non è bloccato"), "{recorded}");
}

#[tokio::test]
async fn remediation_message_follows_the_enforcement() {
    let (app, admin) = setup("honest-remediate").await;
    let response = send(&app, &admin, "POST", "/api/security/threats/remediate", Some(json!({ "target_ip": "10.78.0.7", "lang": "it" }))).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body(response).await;
    assert_eq!(body["isolation_details"]["enforcement"], "recorded_only");
    assert!(body["message"].as_str().unwrap().contains("NON è stato applicato"), "{body}");
}

#[tokio::test]
async fn enforcement_route_reports_the_missing_permission() {
    let (app, _) = setup("honest-enforcement").await;
    let reader = sessions::create(&app.pool, "reader", "Worker", "10.99.0.7").await.unwrap();
    let response = send(&app, &reader, "GET", "/api/security/enforcement", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body(response).await;
    println!("enforcement answer: {body}");
    assert_eq!(body, json!({ "firewall_available": false, "reason": "no_permission" }));

    // "Check again" probes the firewall again instead of answering from the 60 s cache
    let response = send(&app, &reader, "GET", "/api/security/enforcement?refresh=1", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json_body(response).await, json!({ "firewall_available": false, "reason": "no_permission" }));

    // accepting a new gateway MAC is an administrator's decision
    let response = send(&app, &reader, "POST", "/api/security/arp/accept-gateway", None).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn autopilot_never_reports_an_isolation_that_blocks_nothing() {
    let (app, admin) = setup("honest-autopilot").await;
    let response = send(&app, &admin, "PUT", "/api/automations/device_quarantine", Some(json!({ "level": "confirm" }))).await;
    assert_eq!(response.status(), StatusCode::OK);
    let threat = app
        .ctx
        .threats
        .record_threat(NewThreat { threat_type: "BRUTE_FORCE_ATTACK".into(), source_ip: IP.into(), details: "test".into(), severity: "CRITICAL".into(), broadcast: Some(false), ..Default::default() })
        .await
        .unwrap()
        .id
        .unwrap();

    // the proposal the hook writes (waited for first, so the handler below cannot race it)
    let mut id = None;
    for _ in 0..40 {
        id = sqlx::query_scalar("SELECT id FROM automation_log WHERE activity = 'device_quarantine' AND action = 'quarantine_device'")
            .fetch_optional(&app.pool)
            .await
            .unwrap();
        if id.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let id: i64 = id.expect("a proposal");

    let outcome = quarantine_proposal::quarantine_device(&app.ctx, &json!({ "threat_id": threat, "ip": IP })).await;
    assert_eq!(outcome, HandlerOutcome::Failed("firewall not available".into()));
    assert!(quarantined(&app).await.is_empty(), "the row it wrote is taken back");
    let status: String = sqlx::query_scalar("SELECT status FROM Network_Threats WHERE id = ?").bind(threat).fetch_one(&app.pool).await.unwrap();
    assert_eq!(status, "active", "the threat stays visible");

    // the same through the confirmation of the proposal
    let response = send(&app, &admin, "POST", &format!("/api/automations/log/{id}/confirm"), None).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json_body(response).await["status"], "failed");
    assert!(quarantined(&app).await.is_empty());
}

#[test]
fn arp_decision_cases() {
    let gw = "192.168.50.1";
    let real = "AA:AA:AA:50:00:01";
    let evil = "EE:EE:EE:50:00:66";
    let table = |rows: &[(&str, &str)]| rows.iter().map(|(i, m)| (i.to_string(), m.to_string())).collect::<Vec<_>>();
    assert_eq!(arp_guard::decide(gw, None, None, &table(&[(gw, real)])), ArpDecision::Learn(real.into()));
    assert_eq!(arp_guard::decide(gw, Some(real), None, &table(&[(gw, real), ("fe80::1", real)])), ArpDecision::Quiet);
    let changed = table(&[(gw, evil)]);
    let ArpDecision::Watch(first) = arp_guard::decide(gw, Some(real), None, &changed) else { panic!("one sight only watches") };
    assert!(matches!(arp_guard::decide(gw, Some(real), Some(&first.signature), &changed), ArpDecision::Alarm(_)));
    let shared = table(&[(gw, real), ("192.168.50.66", real)]);
    let ArpDecision::Watch(dup) = arp_guard::decide(gw, Some(real), None, &shared) else { panic!("shared MAC is an anomaly") };
    assert_eq!(dup.source_ip, "192.168.50.66");
}

#[tokio::test]
async fn arp_alarm_is_recorded_although_the_gateway_is_safe_listed() {
    let (app, _) = setup("honest-arp").await;
    let gateway = app.ctx.threats.host_identity().await.gateway_ip;
    let evil = "EE:EE:EE:50:00:67";
    let table = vec![(gateway.clone(), evil.to_string())];
    let ArpDecision::Watch(seen) = arp_guard::decide(&gateway, Some("AA:AA:AA:50:00:01"), None, &table) else { panic!() };
    let alarm = arp_guard::decide(&gateway, Some("AA:AA:AA:50:00:01"), Some(&seen.signature), &table);
    arp_guard::apply(&app.ctx, &gateway, alarm).await;
    let row: (String, String, String, String) =
        sqlx::query_as("SELECT threat_type, source_ip, source_mac, severity FROM Network_Threats WHERE threat_type = 'ARP_SPOOFING'")
            .fetch_one(&app.pool)
            .await
            .unwrap();
    assert_eq!(row, ("ARP_SPOOFING".to_string(), gateway, evil.to_string(), "HIGH".to_string()));

    // a first sight is remembered as the gateway's MAC
    arp_guard::apply(&app.ctx, "192.168.50.1", ArpDecision::Learn("AA:AA:AA:50:00:02".into())).await;
    let known: String = sqlx::query_scalar("SELECT value FROM system_settings WHERE key = ?").bind(arp_guard::GATEWAY_MAC_KEY).fetch_one(&app.pool).await.unwrap();
    assert_eq!(known, "AA:AA:AA:50:00:02");
}
