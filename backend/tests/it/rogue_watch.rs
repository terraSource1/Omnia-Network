// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Unauthorized devices in real time (rogue_watch.rs, rogue_routes.rs): a fake neighbour table
//! drives the cycles; baseline, debounce, registries, re-alert, randomised MACs, hostile text and
//! the `/api/rogue/*` routes.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::rogue_watch::{self, Neighbour, Watcher, REALERT_AFTER_SECS, THREAT_TYPE};
use serde_json::{json, Value};
use tower::ServiceExt;

const PRESENT: &str = "00:1B:63:00:00:01";
const NEWCOMER: &str = "00:1B:63:00:00:02";
const REGISTERED: &str = "00:1B:63:00:00:03";
const EXCEPTED: &str = "00:1B:63:00:00:04";
const REJECTED: &str = "00:1B:63:00:00:05";
const T0: f64 = 1_800_000_000.0;

async fn app(name: &str) -> TestApp {
    let app = TestApp::new(name).await;
    sqlx::query("DROP TABLE Asset_Hardware").execute(&app.pool).await.unwrap();
    omnia_backend_rust::schema::init_db(&app.pool).await.unwrap();
    app
}

fn nb(ip: &str, mac: &str) -> Neighbour {
    Neighbour { ip: ip.parse().unwrap(), mac: mac.into() }
}

async fn cycle(app: &TestApp, w: &mut Watcher, table: &[Neighbour], now: f64) -> rogue_watch::CycleReport {
    rogue_watch::run_cycle(&app.ctx, w, table.to_vec(), now).await.unwrap()
}

async fn threats_for(app: &TestApp, mac: &str) -> Vec<(i64, String, String)> {
    sqlx::query_as("SELECT id, severity, details FROM Network_Threats WHERE threat_type = ? AND source_mac = ? ORDER BY id")
        .bind(THREAT_TYPE)
        .bind(mac)
        .fetch_all(&app.pool)
        .await
        .unwrap()
}

async fn row(app: &TestApp, mac: &str) -> Option<(String, i64, String, String, bool, Option<i64>, Option<i64>)> {
    sqlx::query_as("SELECT status, alert_count, vendor, hostname, muted, register_entry, quarantine_entry FROM rogue_devices WHERE mac = ?")
        .bind(mac)
        .fetch_optional(&app.pool)
        .await
        .unwrap()
}

/// A watcher past its first (baseline) cycle, with `PRESENT` learned as present at start.
async fn started(app: &TestApp) -> Watcher {
    let mut w = Watcher::default();
    let report = cycle(app, &mut w, &[nb("10.55.0.10", PRESENT)], T0).await;
    assert!(report.baseline);
    w
}

#[tokio::test]
async fn the_first_cycle_learns_without_alerting() {
    let app = app("rogue-baseline").await;
    let mut w = started(&app).await;
    assert_eq!(row(&app, PRESENT).await.unwrap().0, "baseline");
    for i in 1..4 {
        cycle(&app, &mut w, &[nb("10.55.0.10", PRESENT)], T0 + 30.0 * i as f64).await;
    }
    assert!(threats_for(&app, PRESENT).await.is_empty());
}

#[tokio::test]
async fn a_new_mac_alerts_once_after_two_reads_with_proposals() {
    let app = app("rogue-new").await;
    let mut w = started(&app).await;
    let table = [nb("10.55.0.10", PRESENT), nb("10.55.0.20", NEWCOMER)];
    let first = cycle(&app, &mut w, &table, T0 + 30.0).await;
    assert_eq!(first.alerted, 0, "one sighting is not enough");
    assert!(w.fresh > 0, "the next read comes sooner");
    assert!(row(&app, NEWCOMER).await.is_none());
    let second = cycle(&app, &mut w, &table, T0 + 45.0).await;
    assert_eq!(second.alerted, 1);
    let threats = threats_for(&app, NEWCOMER).await;
    assert_eq!(threats.len(), 1);
    assert!(threats[0].2.starts_with("Dispositivo non autorizzato"), "{}", threats[0].2);
    let (status, count, _, _, muted, register, quarantine) = row(&app, NEWCOMER).await.unwrap();
    assert_eq!((status.as_str(), count, muted), ("new", 1, false));
    for (id, activity, action) in [(register, "new_device_triage", "register_device"), (quarantine, "device_quarantine", "quarantine_device")] {
        let (got_activity, got_action, entry_status): (String, String, String) =
            sqlx::query_as("SELECT activity, action, status FROM automation_log WHERE id = ?").bind(id.unwrap()).fetch_one(&app.pool).await.unwrap();
        assert_eq!((got_activity.as_str(), got_action.as_str(), entry_status.as_str()), (activity, action, "awaiting_confirmation"));
    }
    // nothing was isolated or registered by itself
    let quarantined: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM Quarantined_Devices").fetch_one(&app.pool).await.unwrap();
    let assets: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM Asset_Hardware").fetch_one(&app.pool).await.unwrap();
    assert_eq!((quarantined, assets), (0, 0));
    // still there: no second alert
    for i in 0..3 {
        cycle(&app, &mut w, &table, T0 + 75.0 + 30.0 * i as f64).await;
    }
    assert_eq!(threats_for(&app, NEWCOMER).await.len(), 1);
    assert_eq!(row(&app, NEWCOMER).await.unwrap().1, 1);
}

#[tokio::test]
async fn registered_excepted_and_rejected_macs_never_alert() {
    let app = app("rogue-known").await;
    sqlx::query("INSERT INTO Asset_Hardware (Nome, Tipo_Dispositivo, Reparto, MAC_Address, IP_Address) VALUES ('pc', 'PC', 'IT', ?, '10.55.0.30')")
        .bind(REGISTERED.to_lowercase())
        .execute(&app.pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO Network_Exceptions (MAC_Address, IP_Address, Hostname, Motivo) VALUES (?, '10.55.0.31', 'x', 'y')")
        .bind(EXCEPTED)
        .execute(&app.pool)
        .await
        .unwrap();
    let mut w = started(&app).await;
    // a registration a person rejected (the rejected-registration list); the log table is lazy
    omnia_backend_rust::automation_log::has_open(&app.ctx, "new_device_triage", "register_device", "-").await;
    sqlx::query(
        "INSERT INTO automation_log (created_at, activity, action, target, level, status, reason, actor, details_json) \
         VALUES ('2026-11-01T00:00:00Z', 'new_device_triage', 'register_device', ?, 'confirm', 'rejected', 'risk_unknown', 'omnia', '{}')",
    )
    .bind(REJECTED)
    .execute(&app.pool)
    .await
    .unwrap();
    let table = [nb("10.55.0.30", REGISTERED), nb("10.55.0.32", EXCEPTED), nb("10.55.0.33", REJECTED), nb("10.55.0.31", "00:1B:63:00:00:06")];
    for i in 1..4 {
        let report = cycle(&app, &mut w, &table, T0 + 30.0 * i as f64).await;
        assert_eq!((report.unregistered, report.alerted), (0, 0), "the exception IP covers the last one too");
    }
    let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM rogue_devices").fetch_one(&app.pool).await.unwrap();
    assert_eq!(rows, 1, "only the baseline row");
}

#[tokio::test]
async fn a_mac_back_after_a_long_absence_alerts_again_unless_ignored() {
    let app = app("rogue-realert").await;
    let mut w = started(&app).await;
    let ignored = "00:1B:63:00:00:07";
    let table = [nb("10.55.0.20", NEWCOMER), nb("10.55.0.21", ignored)];
    cycle(&app, &mut w, &table, T0 + 30.0).await;
    cycle(&app, &mut w, &table, T0 + 45.0).await;
    sqlx::query("UPDATE rogue_devices SET status = 'ignored' WHERE mac = ?").bind(ignored).execute(&app.pool).await.unwrap();
    // gone for longer than the re-alert time
    let back = T0 + 45.0 + REALERT_AFTER_SECS + 60.0;
    cycle(&app, &mut w, &[], T0 + 60.0).await;
    cycle(&app, &mut w, &table, back).await;
    cycle(&app, &mut w, &table, back + 15.0).await;
    assert_eq!(row(&app, NEWCOMER).await.unwrap().1, 2);
    assert_eq!(row(&app, ignored).await.unwrap().1, 1);
}

#[tokio::test]
async fn randomised_macs_are_flagged_and_capped() {
    let app = app("rogue-random").await;
    let mut w = started(&app).await;
    let caps = rogue_watch::caps(false);
    let table: Vec<Neighbour> = (0..caps.randomised_per_hour + 2).map(|i| nb(&format!("10.55.1.{}", i + 1), &format!("DA:A1:19:00:00:{i:02X}"))).collect();
    cycle(&app, &mut w, &table, T0 + 30.0).await;
    cycle(&app, &mut w, &table, T0 + 45.0).await;
    let muted: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM rogue_devices WHERE randomised = 1 AND muted = 1").fetch_one(&app.pool).await.unwrap();
    let pushed: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM rogue_devices WHERE randomised = 1 AND muted = 0").fetch_one(&app.pool).await.unwrap();
    assert_eq!((pushed, muted), (caps.randomised_per_hour as i64, 2));
    let severities: Vec<String> = sqlx::query_scalar("SELECT DISTINCT severity FROM Network_Threats WHERE threat_type = ?").bind(THREAT_TYPE).fetch_all(&app.pool).await.unwrap();
    assert_eq!(severities, ["LOW"], "a private Wi-Fi address alone is a phone or tablet, not an attack");
}

#[tokio::test]
async fn alerts_per_cycle_are_capped_and_the_rest_wait() {
    let app = app("rogue-cap").await;
    let mut w = started(&app).await;
    let caps = rogue_watch::caps(false);
    let table: Vec<Neighbour> = (0..caps.alerts_per_cycle + 3).map(|i| nb(&format!("10.55.2.{}", i + 1), &format!("00:1B:63:02:00:{i:02X}"))).collect();
    cycle(&app, &mut w, &table, T0 + 30.0).await;
    let second = cycle(&app, &mut w, &table, T0 + 45.0).await;
    assert_eq!((second.alerted, second.deferred), (caps.alerts_per_cycle, 3));
    let third = cycle(&app, &mut w, &table, T0 + 75.0).await;
    assert_eq!(third.alerted, 3);
}

#[tokio::test]
async fn hostname_and_vendor_are_stored_cleaned() {
    let app = app("rogue-hostile").await;
    let hostile = format!("<img src=x onerror=alert(1)>\u{202E}\r\n\u{1b}[31m{}", "A".repeat(500));
    let devices = json!([{ "mac_address": NEWCOMER.to_lowercase(), "ip_address": "10.55.0.20", "hostname": hostile }]);
    sqlx::query("INSERT INTO lan_scan_history (subnet, devices_json) VALUES ('10.55.0.0/24', ?)").bind(devices.to_string()).execute(&app.pool).await.unwrap();
    let mut w = started(&app).await;
    let table = [nb("10.55.0.20", NEWCOMER)];
    cycle(&app, &mut w, &table, T0 + 30.0).await;
    cycle(&app, &mut w, &table, T0 + 45.0).await;
    let (_, _, vendor, hostname, ..) = row(&app, NEWCOMER).await.unwrap();
    assert!(hostname.starts_with("<img src=x onerror=alert(1)>[31m"), "{hostname}");
    assert!(hostname.chars().count() <= 128);
    assert!(!hostname.chars().any(|c| c.is_control() || c == '\u{202E}'));
    assert!(!vendor.is_empty() && !vendor.chars().any(char::is_control));
}

async fn call(app: &TestApp, role: &str, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let token = common::session_with_user(&app.pool, "someone", role).await;
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("cookie", format!("omnia_session={token}"))
        .header("content-type", "application/json")
        .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
        .unwrap();
    let response = app.from(LAN_CLIENT).oneshot(request).await.unwrap();
    let status = response.status();
    (status, json_body(response).await)
}

#[tokio::test]
async fn routes_list_configure_ignore_and_propose() {
    let app = app("rogue-routes").await;
    let (status, body) = call(&app, "Viewer", "GET", "/api/rogue/settings", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!((body["enabled"].clone(), body["interval_secs"].clone()), (json!(false), json!(30)), "off by default");
    let (status, _) = call(&app, "Manager", "PUT", "/api/rogue/settings", Some(json!({ "enabled": true }))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = call(&app, "Administrator", "PUT", "/api/rogue/settings", Some(json!({ "interval_secs": 5 }))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, body) = call(&app, "Administrator", "PUT", "/api/rogue/settings", Some(json!({ "enabled": true, "interval_secs": 60 }))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!((body["enabled"].clone(), body["interval_secs"].clone()), (json!(true), json!(60)));

    let mut w = started(&app).await;
    let table = [nb("10.55.0.20", NEWCOMER)];
    cycle(&app, &mut w, &table, T0 + 30.0).await;
    cycle(&app, &mut w, &table, T0 + 45.0).await;
    let (status, body) = call(&app, "Viewer", "GET", "/api/rogue/devices", None).await;
    assert_eq!(status, StatusCode::OK);
    let device = body["devices"].as_array().unwrap().iter().find(|d| d["mac"] == NEWCOMER).unwrap().clone();
    assert_eq!((device["registered"].clone(), device["quarantined"].clone()), (json!(false), json!(false)));
    assert_eq!(device["register_status"], "awaiting_confirmation");
    assert_eq!(device["quarantine_status"], "awaiting_confirmation");

    let uri = format!("/api/rogue/devices/{}/ignore", NEWCOMER.to_lowercase());
    let (status, _) = call(&app, "Viewer", "POST", &uri, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, body) = call(&app, "Administrator", "POST", &uri, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["register_entry"], device["register_entry"]);
    assert_eq!(row(&app, NEWCOMER).await.unwrap().0, "ignored");
    let (status, _) = call(&app, "Administrator", "POST", "/api/rogue/devices/not-a-mac/ignore", None).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let (status, _) = call(&app, "Administrator", "POST", "/api/rogue/devices/00:1B:63:99:99:99/ignore", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // proposals still open: none is written twice
    let (status, body) = call(&app, "Administrator", "POST", &format!("/api/rogue/devices/{NEWCOMER}/propose"), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!((body["register_entry"].clone(), body["quarantine_entry"].clone()), (Value::Null, Value::Null));
    let open: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM automation_log WHERE status = 'awaiting_confirmation'").fetch_one(&app.pool).await.unwrap();
    assert_eq!(open, 2);
}
