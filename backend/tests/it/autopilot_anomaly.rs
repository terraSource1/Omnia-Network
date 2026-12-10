// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Autopilot `anomaly_incident`: persistence counting through the detector feed, each level, dedup,
//! the `open_incident` handler and its undo, hostile device labels.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::anomaly_detector;
use omnia_backend_rust::anomaly_incident::{self, ANOMALY_PERSIST_CYCLES};
use omnia_backend_rust::sessions;
use serde_json::{json, Value};
use std::collections::HashMap;
use tower::ServiceExt;

const MAC: &str = "AA:BB:CC:00:11:22";
const HOSTILE: &str = "<img src=x onerror=alert(1)>\u{7}\u{1b}[31m evil";

async fn app(name: &str) -> TestApp {
    let app = TestApp::new(name).await;
    for sql in [
        "ALTER TABLE Asset_Hardware ADD COLUMN Stato_Manutenzione TEXT DEFAULT 'Operativo'",
        "ALTER TABLE Asset_Hardware ADD COLUMN Stato_Connessione TEXT DEFAULT 'Connesso'",
        "ALTER TABLE Asset_Hardware ADD COLUMN Latenza_ms REAL DEFAULT 0",
        "ALTER TABLE Asset_Hardware ADD COLUMN Ultimo_Ping TIMESTAMP",
        "CREATE TABLE Allarmi_Rete (ID INTEGER PRIMARY KEY AUTOINCREMENT, MAC_Address TEXT, Asset_Nome TEXT NOT NULL, Reparto TEXT, \
         Tipo_Allarme TEXT NOT NULL, Severita TEXT DEFAULT 'Warning', Messaggio TEXT NOT NULL, Dettagli TEXT, \
         Timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP, Risolto INTEGER DEFAULT 0)",
    ] {
        sqlx::query(sql).execute(&app.pool).await.unwrap();
    }
    app
}

async fn add_asset(app: &TestApp, name: &str, ip: &str, mac: &str) -> i64 {
    sqlx::query("INSERT INTO Asset_Hardware (Nome, Reparto, Tipo_Dispositivo, IP_Address, MAC_Address) VALUES (?, 'Magazzino', 'PC', ?, ?)")
        .bind(name)
        .bind(ip)
        .bind(mac)
        .execute(&app.pool)
        .await
        .unwrap()
        .last_insert_rowid()
}

async fn admin(app: &TestApp) -> String {
    sessions::create(&app.pool, "boss", "Administrator", "10.99.0.7").await.unwrap()
}

async fn set_level(app: &TestApp, token: &str, level: &str) {
    let request = Request::put("/api/automations/anomaly_incident")
        .header("cookie", format!("omnia_session={token}"))
        .header("content-type", "application/json")
        .body(Body::from(format!(r#"{{"level": "{level}"}}"#)))
        .unwrap();
    assert_eq!(app.from(LAN_CLIENT).oneshot(request).await.unwrap().status(), StatusCode::OK);
}

async fn post(app: &TestApp, token: &str, uri: &str) -> (StatusCode, Value) {
    let request = Request::post(uri).header("cookie", format!("omnia_session={token}")).body(Body::empty()).unwrap();
    let response = app.from(LAN_CLIENT).oneshot(request).await.unwrap();
    let status = response.status();
    (status, json_body(response).await)
}

async fn entries(app: &TestApp) -> Vec<(i64, String, String, String, Value)> {
    let rows: Vec<(i64, String, String, String, String)> = sqlx::query_as(
        "SELECT id, status, target, reason, details_json FROM automation_log WHERE activity = 'anomaly_incident' AND action != 'policy_changed' ORDER BY id",
    )
    .fetch_all(&app.pool)
    .await
    .unwrap_or_default();
    rows.into_iter().map(|(id, s, t, r, d)| (id, s, t, r, serde_json::from_str(&d).unwrap())).collect()
}

async fn alarms(app: &TestApp) -> Vec<(i64, Option<String>, String, Option<String>, String, i64)> {
    sqlx::query_as("SELECT ID, MAC_Address, Asset_Nome, Reparto, Tipo_Allarme, Risolto FROM Allarmi_Rete ORDER BY ID")
        .fetch_all(&app.pool)
        .await
        .unwrap()
}

fn info(label: &str) -> Value {
    json!({ "device": label, "latency_ms": 512.5, "packet_loss": 0.0, "anomaly_score": -0.8, "method": "statistical_heuristic" })
}

struct Feed {
    seen: HashMap<i64, String>,
    tick: u32,
    asset: i64,
}

impl Feed {
    /// One pinger reading of the asset, then one detector feed cycle.
    async fn cycle(&mut self, app: &TestApp, latency: f64) {
        self.tick += 1;
        sqlx::query("UPDATE Asset_Hardware SET Latenza_ms = ?, Ultimo_Ping = ? WHERE ID = ?")
            .bind(latency)
            .bind(format!("ping {}", self.tick))
            .bind(self.asset)
            .execute(&app.pool)
            .await
            .unwrap();
        anomaly_detector::feed_once(&app.ctx, &mut self.seen, false).await.unwrap();
    }
}

/// The only test that drives the real feed (the detector and the counters are process-wide).
#[tokio::test]
async fn the_feed_proposes_an_incident_after_about_five_minutes_and_resets_on_recovery() {
    let app = app("ap3-anomaly-feed").await;
    let id = add_asset(&app, "Feed Pump", "10.55.0.5", MAC).await;
    let mut feed = Feed { seen: HashMap::new(), tick: 0, asset: id };
    for _ in 1..ANOMALY_PERSIST_CYCLES {
        feed.cycle(&app, 900.0).await;
    }
    assert!(entries(&app).await.is_empty());
    // one normal reading: the streak starts again
    feed.cycle(&app, 5.0).await;
    for _ in 1..ANOMALY_PERSIST_CYCLES {
        feed.cycle(&app, 900.0).await;
    }
    assert!(entries(&app).await.is_empty());
    feed.cycle(&app, 900.0).await;
    let found = entries(&app).await;
    assert_eq!(found.len(), 1, "{found:?}");
    let (_, status, target, reason, details) = &found[0];
    assert_eq!((status.as_str(), target.as_str(), reason.as_str()), ("proposed", MAC, "persistent_anomaly"));
    assert_eq!(details["device"], "Feed Pump (10.55.0.5)");
    assert_eq!(details["asset_id"], id);
    assert_eq!(details["ip"], "10.55.0.5");
    assert_eq!(details["latency_ms"], 900.0);
    assert_eq!(details["cycles"], ANOMALY_PERSIST_CYCLES);
    // staying anomalous does not propose it again
    for _ in 0..5 {
        feed.cycle(&app, 900.0).await;
    }
    assert_eq!(entries(&app).await.len(), 1);
    assert!(alarms(&app).await.is_empty(), "suggest never opens an alarm");
}

#[tokio::test]
async fn off_writes_nothing_suggest_and_confirm_write_the_matching_entry() {
    let app = app("ap3-anomaly-levels").await;
    let token = admin(&app).await;
    let id = add_asset(&app, "Lvl Pump", "10.55.1.5", MAC).await;
    let label = "Lvl Pump (10.55.1.5)";

    set_level(&app, &token, "off").await;
    assert_eq!(anomaly_incident::consider(&app.ctx, label, id, &info(label), 100).await.unwrap(), None);
    assert!(entries(&app).await.is_empty());

    set_level(&app, &token, "suggest").await;
    let first = anomaly_incident::consider(&app.ctx, label, id, &info(label), 100).await.unwrap().unwrap();
    // dedup: still proposed
    assert_eq!(anomaly_incident::consider(&app.ctx, label, id, &info(label), 100).await.unwrap(), None);
    sqlx::query("UPDATE automation_log SET status = 'rejected' WHERE id = ?").bind(first).execute(&app.pool).await.unwrap();

    set_level(&app, &token, "confirm").await;
    let second = anomaly_incident::consider(&app.ctx, label, id, &info(label), 100).await.unwrap().unwrap();
    assert_eq!(anomaly_incident::consider(&app.ctx, label, id, &info(label), 100).await.unwrap(), None);
    let found = entries(&app).await;
    assert_eq!(found.iter().map(|e| (e.0, e.1.as_str())).collect::<Vec<_>>(), [(first, "rejected"), (second, "awaiting_confirmation")]);
    assert!(alarms(&app).await.is_empty());

    // confirming opens the alarm, and the entry becomes undoable
    let (status, entry) = post(&app, &token, &format!("/api/automations/log/{second}/confirm")).await;
    assert_eq!(status, StatusCode::OK, "{entry}");
    assert_eq!((entry["status"].as_str(), entry["undo_available"].as_bool()), (Some("done"), Some(true)));
    let opened = alarms(&app).await;
    assert_eq!(opened.len(), 1);
    assert_eq!(opened[0].1.as_deref(), Some(MAC));
    assert_eq!(opened[0].2, "Lvl Pump");
}

#[tokio::test]
async fn auto_opens_the_alarm_and_undo_resolves_it() {
    let app = app("ap3-anomaly-auto").await;
    let token = admin(&app).await;
    set_level(&app, &token, "auto").await;
    let id = add_asset(&app, "Auto Pump", "10.55.2.5", MAC).await;
    let label = "Auto Pump (10.55.2.5)";

    let entry = anomaly_incident::consider(&app.ctx, label, id, &info(label), 100).await.unwrap().unwrap();
    let found = entries(&app).await;
    assert_eq!((found[0].1.as_str(), found[0].2.as_str()), ("done", MAC));
    let opened = alarms(&app).await;
    assert_eq!(opened.len(), 1);
    let (alarm_id, mac, name, department, kind, resolved) = opened[0].clone();
    assert_eq!((mac.as_deref(), name.as_str(), department.as_deref(), kind.as_str(), resolved), (Some(MAC), "Auto Pump", Some("Magazzino"), "anomalia_rete", 0));
    let (severity, details): (String, String) =
        sqlx::query_as("SELECT Severita, Dettagli FROM Allarmi_Rete WHERE ID = ?").bind(alarm_id).fetch_one(&app.pool).await.unwrap();
    assert_eq!(severity, "Warning");
    assert_eq!(serde_json::from_str::<Value>(&details).unwrap()["latency_ms"], 512.5);

    // an open alarm blocks a second incident even once the entry is gone from the open states
    assert_eq!(anomaly_incident::consider(&app.ctx, label, id, &info(label), 100).await.unwrap(), None);

    let (status, undone) = post(&app, &token, &format!("/api/automations/log/{entry}/undo")).await;
    assert_eq!(status, StatusCode::OK, "{undone}");
    assert_eq!(undone["status"], "undone");
    assert_eq!(alarms(&app).await[0].5, 1);
    assert_eq!(alarms(&app).await.len(), 1, "undo never deletes the alarm");
}

#[tokio::test]
async fn undo_is_refused_when_the_alarm_was_already_resolved() {
    let app = app("ap3-anomaly-undo-changed").await;
    let token = admin(&app).await;
    set_level(&app, &token, "auto").await;
    let id = add_asset(&app, "Done Pump", "10.55.3.5", MAC).await;
    let entry = anomaly_incident::consider(&app.ctx, "Done Pump (10.55.3.5)", id, &info("x"), 100).await.unwrap().unwrap();
    sqlx::query("UPDATE Allarmi_Rete SET Risolto = 1").execute(&app.pool).await.unwrap();

    let (status, _) = post(&app, &token, &format!("/api/automations/log/{entry}/undo")).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(entries(&app).await[0].1, "done");
    assert_eq!(alarms(&app).await[0].5, 1);
}

#[tokio::test]
async fn a_hostile_label_never_names_an_existing_asset_and_is_cleaned_otherwise() {
    let app = app("ap3-anomaly-hostile").await;
    let token = admin(&app).await;
    set_level(&app, &token, "auto").await;
    let id = add_asset(&app, "Real Name", "10.55.4.5", MAC).await;

    anomaly_incident::consider(&app.ctx, HOSTILE, id, &info(HOSTILE), 100).await.unwrap().unwrap();
    assert_eq!(alarms(&app).await[0].2, "Real Name");
    let found = entries(&app).await;
    assert_eq!(found[0].2, MAC);
    let device = found[0].4["device"].as_str().unwrap().to_string();
    assert!(!device.chars().any(char::is_control), "{device:?}");

    // the asset is gone: the cleaned label names the alarm, no MAC is invented
    let long = format!("{HOSTILE}{}", "y".repeat(400));
    anomaly_incident::consider(&app.ctx, &long, 9_999, &info(&long), 100).await.unwrap().unwrap();
    let opened = alarms(&app).await;
    let (_, mac, name, department, _, _) = &opened[1];
    assert_eq!((mac.as_deref(), department.as_deref()), (None, None));
    assert!(!name.chars().any(char::is_control) && name.chars().count() <= 128, "{name:?}");
    assert!(name.starts_with("<img src=x onerror=alert(1)>[31m evil"));
    let target = &entries(&app).await[1].2;
    assert_eq!(target, name);
}
