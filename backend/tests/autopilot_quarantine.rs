// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Autopilot `device_quarantine`: the `record_threat` hook (new CRITICAL threats only), the
//! refusals, dedup, the `quarantine_device` handler and its undo, hostile scan text.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::quarantine_proposal;
use omnia_backend_rust::sessions;
use omnia_backend_rust::threats::NewThreat;
use serde_json::{json, Value};
use std::time::Duration;
use tower::ServiceExt;

const IP: &str = "10.55.0.5";
const MAC: &str = "AA:BB:CC:77:00:05";
const HOSTILE: &str = "<img src=x onerror=alert(1)>\u{7}\u{1b}[31m evil";

async fn send(app: &TestApp, token: &str, method: &str, uri: &str, body: Option<Value>) -> Response {
    let request = Request::builder().method(method).uri(uri).header("cookie", format!("omnia_session={token}"));
    let request = match body {
        Some(body) => request.header("content-type", "application/json").body(Body::from(body.to_string())),
        None => request.body(Body::empty()),
    };
    app.from(LAN_CLIENT).oneshot(request.unwrap()).await.unwrap()
}

/// The test app with the real inventory and `Quarantined_Devices`, an administrator session and
/// the activity at `level`. The firewall is a fake that accepts the rules (a host with
/// CAP_NET_ADMIN); the unprivileged path is in honest_quarantine.rs.
async fn setup(name: &str, level: &str) -> (TestApp, String) {
    common::fake_iptables(true);
    let app = TestApp::new(name).await;
    sqlx::query("DROP TABLE Asset_Hardware").execute(&app.pool).await.unwrap();
    omnia_backend_rust::schema::init_db(&app.pool).await.unwrap();
    // a host where the administrator let Omnia write its own chain (0.3.0 `own_chain`)
    sqlx::query("INSERT OR REPLACE INTO system_settings (key, value) VALUES ('host_firewall_mode', 'own_chain')").execute(&app.pool).await.unwrap();
    let admin = sessions::create(&app.pool, "boss", "Administrator", "10.99.0.7").await.unwrap();
    if level != "off" {
        let response = send(&app, &admin, "PUT", "/api/automations/device_quarantine", Some(json!({ "level": level }))).await;
        assert_eq!(response.status(), StatusCode::OK);
    }
    (app, admin)
}

async fn record(app: &TestApp, ip: &str, mac: Option<&str>, severity: &str, hostname: Option<&str>) -> i64 {
    let record = app
        .ctx
        .threats
        .record_threat(NewThreat {
            threat_type: "BRUTE_FORCE_ATTACK".into(),
            source_ip: ip.into(),
            source_mac: mac.map(str::to_string),
            details: "test".into(),
            severity: severity.into(),
            hostname: hostname.map(str::to_string),
            broadcast: Some(false),
            ..Default::default()
        })
        .await
        .unwrap();
    record.id.unwrap()
}

async fn entries(app: &TestApp) -> Vec<(i64, String, String, String, Value)> {
    let rows: Vec<(i64, String, String, String, String)> = sqlx::query_as(
        "SELECT id, status, target, reason, details_json FROM automation_log WHERE activity = 'device_quarantine' \
         AND action != 'policy_changed' ORDER BY id",
    )
    .fetch_all(&app.pool)
    .await
    .unwrap_or_default();
    rows.into_iter().map(|(id, s, t, r, d)| (id, s, t, r, serde_json::from_str(&d).unwrap())).collect()
}

/// The hook is spawned: wait until it wrote `n` entries (or give up after two seconds).
async fn wait_entries(app: &TestApp, n: usize) -> Vec<(i64, String, String, String, Value)> {
    for _ in 0..40 {
        let found = entries(app).await;
        if found.len() >= n {
            return found;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    entries(app).await
}

async fn threat_status(app: &TestApp, id: i64) -> String {
    sqlx::query_scalar("SELECT status FROM Network_Threats WHERE id = ?").bind(id).fetch_one(&app.pool).await.unwrap()
}

async fn quarantined(app: &TestApp) -> Vec<(String, String, String)> {
    sqlx::query_as("SELECT mac_address, ip_address, isolated_by FROM Quarantined_Devices ORDER BY mac_address")
        .fetch_all(&app.pool)
        .await
        .unwrap()
}

async fn insert_threat(app: &TestApp, ip: &str) -> i64 {
    sqlx::query("INSERT INTO Network_Threats (threat_type, source_ip, source_mac, severity, details, status) VALUES ('X', ?, '', 'CRITICAL', '', 'active')")
        .bind(ip)
        .execute(&app.pool)
        .await
        .unwrap()
        .last_insert_rowid()
}

#[tokio::test]
async fn critical_threat_proposes_isolation_of_its_source() {
    let (app, _) = setup("quar-critical", "confirm").await;
    let threat = record(&app, IP, Some(&MAC.to_lowercase()), "CRITICAL", None).await;
    let found = wait_entries(&app, 1).await;
    assert_eq!(found.len(), 1);
    let (_, status, target, reason, details) = &found[0];
    assert_eq!((status.as_str(), target.as_str(), reason.as_str()), ("awaiting_confirmation", IP, "critical_threat"));
    assert_eq!(details["threat_id"], threat);
    assert_eq!(details["ip"], IP);
    assert_eq!(details["mac"], MAC);
    assert_eq!(details["severity"], "CRITICAL");
    assert_eq!(details["threat_type"], "BRUTE_FORCE_ATTACK");

    // the same source again only updates the active threat: no second entry
    record(&app, IP, Some(MAC), "CRITICAL", None).await;
    assert_eq!(quarantine_proposal::consider(&app.ctx, threat).await.unwrap(), None, "already open");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(entries(&app).await.len(), 1);
}

#[tokio::test]
async fn suggest_only_proposes() {
    let (app, _) = setup("quar-suggest", "suggest").await;
    record(&app, IP, None, "CRITICAL", None).await;
    let found = wait_entries(&app, 1).await;
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].1, "proposed");
}

#[tokio::test]
async fn high_threats_and_level_off_write_nothing() {
    let (app, admin) = setup("quar-high", "confirm").await;
    let high = record(&app, IP, None, "HIGH", None).await;
    assert_eq!(quarantine_proposal::consider(&app.ctx, high).await.unwrap(), None);

    let response = send(&app, &admin, "PUT", "/api/automations/device_quarantine", Some(json!({ "level": "off" }))).await;
    assert_eq!(response.status(), StatusCode::OK);
    record(&app, "10.55.0.6", None, "CRITICAL", None).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(entries(&app).await.is_empty());
}

#[tokio::test]
async fn auto_is_refused_by_the_catalogue() {
    let (app, admin) = setup("quar-auto", "off").await;
    let response = send(&app, &admin, "PUT", "/api/automations/device_quarantine", Some(json!({ "level": "auto" }))).await;
    assert_ne!(response.status(), StatusCode::OK, "the activity's maximum is confirm");
}

#[tokio::test]
async fn protected_safe_listed_quarantined_or_invalid_targets_get_no_entry() {
    let (app, _) = setup("quar-refusals", "confirm").await;
    sqlx::query("INSERT INTO Network_Exceptions (IP_Address, Hostname, Motivo) VALUES ('10.55.0.9', 'admin-pc', 'audit')")
        .execute(&app.pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO Quarantined_Devices (mac_address, ip_address, isolated_by) VALUES ('IP-10.55.0.10', '10.55.0.10', 'admin')")
        .execute(&app.pool)
        .await
        .unwrap();
    let gateway = app.ctx.threats.host_identity().await.gateway_ip;
    let mut ips = vec!["127.0.0.1", "10.55.0.9", "10.55.0.10", "", "0.0.0.0", "10.55.0.0/24", "evil.lan"];
    if !gateway.is_empty() {
        ips.push(&gateway);
    }
    for ip in ips {
        let id = insert_threat(&app, ip).await;
        assert_eq!(quarantine_proposal::consider(&app.ctx, id).await.unwrap(), None, "{ip}");
    }
    // the hook path: a safe-listed source is whitelisted before any row is written
    let whitelisted = app
        .ctx
        .threats
        .record_threat(NewThreat { threat_type: "X".into(), source_ip: "10.55.0.9".into(), severity: "CRITICAL".into(), broadcast: Some(false), ..Default::default() })
        .await
        .unwrap();
    assert_eq!(whitelisted.status, "whitelisted");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(entries(&app).await.is_empty());
}

// drives the Linux iptables backend through a fake script (macOS uses pf, Windows netsh)
#[cfg(target_os = "linux")]
#[tokio::test]
async fn confirm_isolates_and_undo_restores() {
    let (app, admin) = setup("quar-confirm", "confirm").await;
    let threat = record(&app, IP, None, "CRITICAL", None).await;
    let id = wait_entries(&app, 1).await[0].0;

    let response = send(&app, &admin, "POST", &format!("/api/automations/log/{id}/confirm"), None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body(response).await;
    assert_eq!((body["status"].as_str(), body["undo_available"].as_bool()), (Some("done"), Some(true)));
    assert_eq!(quarantined(&app).await, vec![(format!("IP-{IP}"), IP.to_string(), "omnia_autopilot".to_string())]);
    assert_eq!(threat_status(&app, threat).await, "isolated");

    let response = send(&app, &admin, "POST", &format!("/api/automations/log/{id}/undo"), None).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json_body(response).await["status"], "undone");
    assert!(quarantined(&app).await.is_empty());
    assert_eq!(threat_status(&app, threat).await, "active", "back to active, not resolved");
}

// drives the Linux iptables backend through a fake script (macOS uses pf, Windows netsh)
#[cfg(target_os = "linux")]
#[tokio::test]
async fn isolation_keys_by_the_registered_mac() {
    let (app, admin) = setup("quar-mac", "confirm").await;
    sqlx::query("INSERT INTO Asset_Hardware (Nome, Reparto, Tipo_Dispositivo, IP_Address, MAC_Address) VALUES ('pc', 'Ufficio', 'PC', ?, ?)")
        .bind(IP)
        .bind(MAC)
        .execute(&app.pool)
        .await
        .unwrap();
    let threat = record(&app, IP, None, "CRITICAL", None).await;
    let id = wait_entries(&app, 1).await[0].0;
    assert_eq!(send(&app, &admin, "POST", &format!("/api/automations/log/{id}/confirm"), None).await.status(), StatusCode::OK);
    assert_eq!(quarantined(&app).await[0].0, MAC);
    assert_eq!(threat_status(&app, threat).await, "isolated");
    assert_eq!(send(&app, &admin, "POST", &format!("/api/automations/log/{id}/undo"), None).await.status(), StatusCode::OK);
    assert!(quarantined(&app).await.is_empty());
    assert_eq!(threat_status(&app, threat).await, "active");
}

// drives the Linux iptables backend through a fake script (macOS uses pf, Windows netsh)
#[cfg(target_os = "linux")]
#[tokio::test]
async fn undo_refuses_after_a_manual_change() {
    let (app, admin) = setup("quar-undo-changed", "confirm").await;
    let threat = record(&app, IP, None, "CRITICAL", None).await;
    let id = wait_entries(&app, 1).await[0].0;
    assert_eq!(send(&app, &admin, "POST", &format!("/api/automations/log/{id}/confirm"), None).await.status(), StatusCode::OK);
    // an administrator isolated the same device by hand afterwards (INSERT OR REPLACE)
    sqlx::query("UPDATE Quarantined_Devices SET isolated_by = 'boss'").execute(&app.pool).await.unwrap();

    let response = send(&app, &admin, "POST", &format!("/api/automations/log/{id}/undo"), None).await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(quarantined(&app).await.len(), 1, "the manual isolation stays");
    assert_eq!(threat_status(&app, threat).await, "isolated");
    assert_eq!(entries(&app).await[0].1, "done");
}

#[tokio::test]
async fn confirm_fails_when_the_threat_was_handled_meanwhile() {
    let (app, admin) = setup("quar-stale", "confirm").await;
    let threat = record(&app, IP, None, "CRITICAL", None).await;
    let id = wait_entries(&app, 1).await[0].0;
    sqlx::query("UPDATE Network_Threats SET status = 'dismissed' WHERE id = ?").bind(threat).execute(&app.pool).await.unwrap();

    let response = send(&app, &admin, "POST", &format!("/api/automations/log/{id}/confirm"), None).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json_body(response).await["status"], "failed");
    assert!(quarantined(&app).await.is_empty());
}

// drives the Linux iptables backend through a fake script (macOS uses pf, Windows netsh)
#[cfg(target_os = "linux")]
#[tokio::test]
async fn hostile_hostname_is_stored_cleaned_and_never_the_target() {
    let (app, admin) = setup("quar-hostile", "confirm").await;
    record(&app, IP, Some("not-a-mac"), "CRITICAL", Some(HOSTILE)).await;
    let found = wait_entries(&app, 1).await;
    let (id, _, target, _, details) = &found[0];
    assert_eq!(target, IP);
    assert_eq!(details["hostname"], "<img src=x onerror=alert(1)>[31m evil");
    assert_eq!(details["mac"], Value::Null);
    assert_eq!(send(&app, &admin, "POST", &format!("/api/automations/log/{id}/confirm"), None).await.status(), StatusCode::OK);
    assert_eq!(quarantined(&app).await[0].1, IP);
}

#[tokio::test]
async fn handlers_refuse_payloads_they_did_not_validate() {
    use omnia_backend_rust::automation_log::HandlerOutcome;
    let (app, _) = setup("quar-payload", "confirm").await;
    for payload in [json!({}), json!({ "threat_id": 1, "ip": "0.0.0.0/0" }), json!({ "threat_id": "1", "ip": IP })] {
        assert_eq!(quarantine_proposal::quarantine_device(&app.ctx, &payload).await, HandlerOutcome::Failed("invalid payload".into()));
    }
    assert_eq!(
        quarantine_proposal::quarantine_device(&app.ctx, &json!({ "threat_id": 999, "ip": IP })).await,
        HandlerOutcome::Failed("threat no longer active".into())
    );
    for payload in [json!({ "ip": IP, "key": "x' OR 1=1" }), json!({ "ip": "-s 0.0.0.0/0", "key": "IP--s" })] {
        assert_eq!(quarantine_proposal::undo_quarantine_device(&app.ctx, &payload).await, HandlerOutcome::Failed("invalid payload".into()));
    }
    assert_eq!(
        quarantine_proposal::undo_quarantine_device(&app.ctx, &json!({ "ip": IP, "key": format!("IP-{IP}") })).await,
        HandlerOutcome::Failed("changed since".into())
    );
}
