// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Autopilot `new_device_triage`: scanned devices → action log entries per level, the
//! `register_device` action and its undo, dedup, hostile scan text.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::device_triage;
use omnia_backend_rust::sessions;
use serde_json::{json, Value};
use tower::ServiceExt;

/// Zebra (curated OUI table) on the printer port: known vendor and type → `low`.
const ZEBRA: &str = "00:07:4D:11:22:33";
/// No vendor anywhere → `unknown`.
const NOBODY: &str = "0C:EE:E6:44:55:66";
/// Locally administered bit set → `suspicious`.
const RANDOM: &str = "02:07:4D:11:22:33";

/// The test app with the real `Asset_Hardware` and `Quarantined_Devices` (the shared test schema
/// holds only some columns of the inventory).
async fn app(name: &str) -> TestApp {
    let app = TestApp::new(name).await;
    sqlx::query("DROP TABLE Asset_Hardware").execute(&app.pool).await.unwrap();
    omnia_backend_rust::schema::init_db(&app.pool).await.unwrap();
    app
}

async fn post(app: &TestApp, token: &str, uri: &str) -> (StatusCode, Value) {
    let request = Request::post(uri).header("cookie", format!("omnia_session={token}")).body(Body::empty()).unwrap();
    let response = app.from(LAN_CLIENT).oneshot(request).await.unwrap();
    let status = response.status();
    (status, json_body(response).await)
}

async fn admin(app: &TestApp) -> String {
    sessions::create(&app.pool, "boss", "Administrator", "10.99.0.7").await.unwrap()
}

async fn level(app: &TestApp, token: &str, level: &str) {
    let request = Request::put("/api/automations/new_device_triage")
        .header("cookie", format!("omnia_session={token}"))
        .header("content-type", "application/json")
        .body(Body::from(format!(r#"{{"level": "{level}"}}"#)))
        .unwrap();
    assert_eq!(app.from(LAN_CLIENT).oneshot(request).await.unwrap().status(), StatusCode::OK);
}

fn device(mac: &str, ip: &str, hostname: &str) -> Value {
    json!({
        "ip_address": ip,
        "mac_address": mac,
        "hostname": hostname,
        "vendor": "whatever the scan said",
        "is_registered": false,
        "is_exception": false,
        "open_services": { "raw_printer_port_9100": true, "web_management_port_80": false },
    })
}

/// The triage entries, oldest first.
async fn entries(app: &TestApp) -> Vec<Value> {
    let rows: Vec<(i64, String, String, String, String, String, Option<String>)> = sqlx::query_as(
        "SELECT id, target, level, status, reason, details_json, undo_json FROM automation_log WHERE activity = 'new_device_triage' AND action = 'register_device' ORDER BY id",
    )
    .fetch_all(&app.pool)
    .await
    .unwrap_or_default();
    rows.into_iter()
        .map(|(id, target, level, status, reason, details, undo)| {
            json!({ "id": id, "target": target, "level": level, "status": status, "reason": reason,
                    "details": serde_json::from_str::<Value>(&details).unwrap(), "undo": undo })
        })
        .collect()
}

async fn asset(app: &TestApp, mac: &str) -> Option<(i64, String, String, String, String, String)> {
    sqlx::query_as("SELECT ID, Nome, Tipo_Dispositivo, Reparto, IP_Address, Note FROM Asset_Hardware WHERE MAC_Address = ?")
        .bind(mac)
        .fetch_optional(&app.pool)
        .await
        .unwrap()
}

async fn register(app: &TestApp, mac: &str, ip: &str) {
    sqlx::query("INSERT INTO Asset_Hardware (Nome, Tipo_Dispositivo, Reparto, MAC_Address, IP_Address) VALUES ('PC', 'PC Industriale', 'Magazzino', ?, ?)")
        .bind(mac)
        .bind(ip)
        .execute(&app.pool)
        .await
        .unwrap();
}

#[tokio::test]
async fn off_writes_nothing() {
    let app = app("triage-off").await;
    level(&app, &admin(&app).await, "off").await;
    device_triage::on_new_devices(&app.ctx, &[device(ZEBRA, "10.0.0.20", "printer")], Some(1)).await;
    assert!(entries(&app).await.is_empty());
}

#[tokio::test]
async fn suggest_proposes_with_the_risk_and_dedups() {
    let app = app("triage-suggest").await;
    // default level is suggest
    let devices = [device(ZEBRA, "10.0.0.20", "printer"), device(NOBODY, "10.0.0.21", ""), device(RANDOM, "10.0.0.22", "")];
    device_triage::on_new_devices(&app.ctx, &devices, Some(7)).await;
    device_triage::on_new_devices(&app.ctx, &devices, Some(8)).await;
    let got = entries(&app).await;
    assert_eq!(got.len(), 3, "a second scan adds nothing while the first entries are open");
    let summary: Vec<(&str, &str, &str, &str)> = got
        .iter()
        .map(|e| (e["target"].as_str().unwrap(), e["status"].as_str().unwrap(), e["reason"].as_str().unwrap(), e["details"]["risk"].as_str().unwrap()))
        .collect();
    assert_eq!(
        summary,
        [
            (ZEBRA, "proposed", "risk_low", "low"),
            (NOBODY, "proposed", "risk_unknown", "unknown"),
            (RANDOM, "proposed", "risk_suspicious", "suspicious"),
        ]
    );
    let details = &got[0]["details"];
    assert_eq!((details["ip"].as_str(), details["scan_id"].as_i64(), details["suggested_type"].as_str()), (Some("10.0.0.20"), Some(7), Some("Stampante Etichette")));
    assert!(details["vendor"].as_str().unwrap().starts_with("Zebra"), "the vendor comes from the OUI table, not the scan");
    assert!(asset(&app, ZEBRA).await.is_none(), "suggest never registers");
}

#[tokio::test]
async fn registered_excepted_and_invalid_devices_are_skipped() {
    let app = app("triage-skip").await;
    register(&app, ZEBRA, "10.0.0.20").await;
    let mut excepted = device(NOBODY, "10.0.0.21", "");
    excepted["is_exception"] = json!(true);
    let devices = [device(&ZEBRA.to_lowercase(), "10.0.0.20", ""), excepted, device("PENDING", "10.0.0.23", ""), device("00:07:4D:00:00:09", "10.0.0.999", "")];
    device_triage::on_new_devices(&app.ctx, &devices, None).await;
    assert!(entries(&app).await.is_empty());
}

#[tokio::test]
async fn ip_clash_and_quarantine_are_suspicious() {
    let app = app("triage-suspicious").await;
    register(&app, "00:1B:63:00:00:01", "10.0.0.30").await;
    sqlx::query("INSERT INTO Quarantined_Devices (mac_address, ip_address) VALUES ('00:07:4D:00:00:02', '10.0.0.31')").execute(&app.pool).await.unwrap();
    let devices = [device("00:07:4D:00:00:01", "10.0.0.30", ""), device("00:07:4d:00:00:02", "10.0.0.31", "")];
    device_triage::on_new_devices(&app.ctx, &devices, None).await;
    let reasons: Vec<String> = entries(&app).await.iter().map(|e| e["reason"].as_str().unwrap().to_string()).collect();
    assert_eq!(reasons, ["risk_suspicious", "risk_suspicious"]);
}

#[tokio::test]
async fn confirm_waits_and_confirming_registers_then_undo_deletes() {
    let app = app("triage-confirm").await;
    let token = admin(&app).await;
    level(&app, &token, "confirm").await;
    device_triage::on_new_devices(&app.ctx, &[device(ZEBRA, "10.0.0.20", "printer")], None).await;
    let entry = &entries(&app).await[0];
    assert_eq!(entry["status"], "awaiting_confirmation");
    assert!(asset(&app, ZEBRA).await.is_none());

    let id = entry["id"].as_i64().unwrap();
    let (status, body) = post(&app, &token, &format!("/api/automations/log/{id}/confirm")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!((body["status"].as_str(), body["undo_available"].as_bool()), (Some("done"), Some(true)));
    let (_, name, kind, department, ip, note) = asset(&app, ZEBRA).await.expect("registered");
    assert_eq!((kind.as_str(), department.as_str(), ip.as_str(), note.as_str()), ("Stampante Etichette", "Da assegnare", "10.0.0.20", device_triage::NOTE));
    assert!(name.starts_with("Stampante Zebra"), "{name}");

    let (status, body) = post(&app, &token, &format!("/api/automations/log/{id}/undo")).await;
    assert_eq!((status, body["status"].as_str()), (StatusCode::OK, Some("undone")));
    assert!(asset(&app, ZEBRA).await.is_none());
}

#[tokio::test]
async fn auto_registers_only_low_risk() {
    let app = app("triage-auto").await;
    level(&app, &admin(&app).await, "auto").await;
    let devices = [device(ZEBRA, "10.0.0.20", ""), device(NOBODY, "10.0.0.21", ""), device(RANDOM, "10.0.0.22", "")];
    device_triage::on_new_devices(&app.ctx, &devices, None).await;
    let got = entries(&app).await;
    let statuses: Vec<(&str, &str)> = got.iter().map(|e| (e["target"].as_str().unwrap(), e["status"].as_str().unwrap())).collect();
    assert_eq!(statuses, [(ZEBRA, "done"), (NOBODY, "awaiting_confirmation"), (RANDOM, "awaiting_confirmation")]);
    assert!(got[0]["undo"].is_string());
    assert!(asset(&app, ZEBRA).await.is_some());
    assert!(asset(&app, NOBODY).await.is_none() && asset(&app, RANDOM).await.is_none());
}

#[tokio::test]
async fn unknown_device_gets_a_fixed_name_and_type() {
    let app = app("triage-fixed-name").await;
    let token = admin(&app).await;
    level(&app, &token, "confirm").await;
    let mut d = device(NOBODY, "10.0.0.21", "");
    d["open_services"]["raw_printer_port_9100"] = json!(false);
    device_triage::on_new_devices(&app.ctx, &[d], None).await;
    let id = entries(&app).await[0]["id"].as_i64().unwrap();
    assert_eq!(post(&app, &token, &format!("/api/automations/log/{id}/confirm")).await.0, StatusCode::OK);
    let (_, name, kind, ..) = asset(&app, NOBODY).await.unwrap();
    assert_eq!((name.as_str(), kind.as_str()), ("Device 44:55:66", "Sconosciuto"));
}

#[tokio::test]
async fn undo_refuses_after_the_row_changed() {
    let app = app("triage-changed").await;
    let token = admin(&app).await;
    level(&app, &token, "auto").await;
    device_triage::on_new_devices(&app.ctx, &[device(ZEBRA, "10.0.0.20", "")], None).await;
    let id = entries(&app).await[0]["id"].as_i64().unwrap();
    sqlx::query("UPDATE Asset_Hardware SET Note = 'checked by hand' WHERE MAC_Address = ?").bind(ZEBRA).execute(&app.pool).await.unwrap();
    let (status, _) = post(&app, &token, &format!("/api/automations/log/{id}/undo")).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(asset(&app, ZEBRA).await.is_some(), "a row a person touched is never deleted");
    assert_eq!(entries(&app).await[0]["status"], "done");
}

#[tokio::test]
async fn confirming_a_mac_registered_meanwhile_fails() {
    let app = app("triage-duplicate").await;
    let token = admin(&app).await;
    level(&app, &token, "confirm").await;
    device_triage::on_new_devices(&app.ctx, &[device(ZEBRA, "10.0.0.20", "")], None).await;
    register(&app, ZEBRA, "10.0.0.40").await;
    let id = entries(&app).await[0]["id"].as_i64().unwrap();
    let (status, body) = post(&app, &token, &format!("/api/automations/log/{id}/confirm")).await;
    assert_eq!((status, body["status"].as_str()), (StatusCode::OK, Some("failed")));
    assert_eq!(asset(&app, ZEBRA).await.unwrap().4, "10.0.0.40", "the existing row is untouched");
}

#[tokio::test]
async fn hostile_hostname_is_stored_clean_and_never_changes_the_decision() {
    let app = app("triage-hostile").await;
    level(&app, &admin(&app).await, "auto").await;
    let hostile = format!("<script>alert(1)</script>\u{0}\r\nrouter-gateway-print{}", "A".repeat(10_000));
    let devices = [device(ZEBRA, "10.0.0.20", &hostile), device(NOBODY, "10.0.0.21", &hostile)];
    device_triage::on_new_devices(&app.ctx, &devices, None).await;
    let got = entries(&app).await;
    let statuses: Vec<&str> = got.iter().map(|e| e["status"].as_str().unwrap()).collect();
    assert_eq!(statuses, ["done", "awaiting_confirmation"], "same decisions as with an empty hostname");
    for e in &got {
        let host = e["details"]["hostname"].as_str().unwrap();
        assert!(host.chars().count() <= 128 && !host.chars().any(char::is_control), "{host:?}");
        assert!(host.starts_with("<script>"), "stored as text, escaped where shown");
    }
    // "router-gateway" in the hostname would make the scanner say Access Point: the triage ignores it
    assert_eq!(got[1]["details"]["suggested_type"], "Stampante", "no vendor on the printer port: a generic printer");
    let (_, name, ..) = asset(&app, ZEBRA).await.unwrap();
    assert!(!name.contains("script") && !name.contains('\0'), "{name}");
}

#[tokio::test]
async fn a_rejected_device_is_not_proposed_again_until_the_cooldown_ends() {
    let app = app("triage-rejected").await;
    let token = admin(&app).await;
    level(&app, &token, "confirm").await;
    device_triage::on_new_devices(&app.ctx, &[device(ZEBRA, "10.0.0.20", "")], None).await;
    let id = entries(&app).await[0]["id"].as_i64().unwrap();
    let (status, body) = post(&app, &token, &format!("/api/automations/log/{id}/reject")).await;
    assert_eq!((status, body["status"].as_str()), (StatusCode::OK, Some("rejected")));

    device_triage::on_new_devices(&app.ctx, &[device(ZEBRA, "10.0.0.20", "")], None).await;
    assert_eq!(entries(&app).await.len(), 1, "the next scan does not propose it again");

    let past = (chrono::Utc::now() - chrono::Duration::days(device_triage::REJECT_COOLDOWN_DAYS + 1)).format("%Y-%m-%dT%H:%M:%SZ").to_string();
    sqlx::query("UPDATE automation_log SET decided_at = ?, created_at = ? WHERE id = ?").bind(&past).bind(&past).bind(id).execute(&app.pool).await.unwrap();
    device_triage::on_new_devices(&app.ctx, &[device(ZEBRA, "10.0.0.20", "")], None).await;
    let got = entries(&app).await;
    assert_eq!((got.len(), got[1]["status"].as_str()), (2, Some("awaiting_confirmation")), "proposed again after the cooldown");
}
