// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 4d, agent B: the Server pages and the disconnection log show what is true.
//! - the security card says "not measured" (`null`) instead of 0 threats when it cannot count, and
//!   each recent threat carries its status (a resolved one is history, not an open threat);
//! - the offline alarm of a remote server names the real threshold (45 s, not 35 s);
//! - the disconnection log records each drop once, with the online time before it only when Omnia
//!   saw the device online (never an invented 10 minutes), and when the device answers again the
//!   moment and how long it was offline; the list says how many days it keeps.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::network_monitor::run_pinger_cycle;
use serde_json::Value;
use tower::ServiceExt;

async fn get(app: &TestApp, uri: &str) -> (StatusCode, Value) {
    let token = common::session_with_user(&app.pool, "anna", "Administrator").await;
    let request = Request::builder().uri(uri).header("cookie", format!("omnia_session={token}")).body(Body::empty()).unwrap();
    let response = app.from(LAN_CLIENT).oneshot(request).await.unwrap();
    let status = response.status();
    (status, json_body(response).await)
}

async fn exec(app: &TestApp, sql: &str) {
    sqlx::query(sql).execute(&app.pool).await.unwrap();
}

#[tokio::test]
async fn the_security_card_says_not_measured_and_each_threat_its_status() {
    let app = TestApp::new("s20x-b-security").await;
    exec(&app, "INSERT INTO Network_Threats (threat_type, source_ip, severity, status) VALUES ('PORT_SCAN', '192.0.2.7', 'HIGH', 'resolved')").await;
    exec(&app, "INSERT INTO Network_Threats (threat_type, source_ip, severity, status) VALUES ('ROGUE_DEVICE', '192.0.2.8', 'CRITICAL', 'active')").await;
    let (status, body) = get(&app, "/api/server/metrics").await;
    assert_eq!(status, StatusCode::OK);
    let security = &body["security"];
    assert_eq!(security["critical_threats_count"], 1, "{security}");
    let statuses: Vec<&str> = security["recent_security_events"].as_array().unwrap().iter().filter_map(|e| e["status"].as_str()).collect();
    assert_eq!(statuses, ["active", "resolved"], "{security}");

    // no table to count from: not measured, never a reassuring 0
    exec(&app, "DROP TABLE Network_Threats").await;
    let (_, body) = get(&app, "/api/server/metrics").await;
    assert_eq!(body["security"]["critical_threats_count"], Value::Null, "{}", body["security"]);
    assert_eq!(body["security"]["recent_security_events"], serde_json::json!([]));
}

#[tokio::test]
async fn the_offline_alarm_names_the_real_threshold() {
    let app = TestApp::new("s20x-b-offline-alarm").await;
    // a node of an earlier run that stopped pushing (the table as server_nodes.rs creates it)
    exec(&app, "CREATE TABLE server_nodes (id TEXT PRIMARY KEY, name TEXT NOT NULL DEFAULT '', site TEXT NOT NULL DEFAULT '', \
        ip TEXT NOT NULL DEFAULT '', os TEXT NOT NULL DEFAULT '', inventory_kind TEXT, inventory_id INTEGER, first_seen REAL NOT NULL, \
        last_seen REAL NOT NULL)").await;
    exec(&app, "INSERT INTO server_nodes (id, name, site, ip, os, first_seen, last_seen) VALUES ('s20x-old', 'Old', 'Roma', '10.20.0.9', '', 1000, 2000)").await;
    let (status, body) = get(&app, "/api/server/metrics?server_id=s20x-old").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let alarm = &body["proactive_alarms"][0];
    assert_eq!(alarm["type"], "SERVER_OFFLINE");
    let threshold = omnia_backend_rust::presence::REMOTE_SERVER_OFFLINE_AFTER_SECS;
    assert!(alarm["message"].as_str().unwrap().contains(&format!("oltre {threshold} secondi")), "{alarm}");
    assert!(!alarm["message"].as_str().unwrap().contains("35"), "{alarm}");
}

async fn drops(app: &TestApp, mac: &str) -> Vec<(Option<i64>, Option<String>, Option<String>, Option<i64>, i64)> {
    sqlx::query_as(
        "SELECT Durata_Online_Secondi, Data_Inizio_Online, Data_Riconnessione, Durata_Offline_Secondi, Numero_Disconnessioni_Totali \
         FROM Log_Disconnessioni_Muletti WHERE MAC_Address = ? ORDER BY ID",
    )
    .bind(mac)
    .fetch_all(&app.pool)
    .await
    .unwrap()
}

/// 127.0.0.1 never counts as an answer (`net_probe::ping_host`), 127.0.0.2 answers on loopback.
// 127.0.0.2 answers ping on Linux only; macOS assigns just 127.0.0.1 to the loopback interface
#[cfg(not(target_os = "macos"))]
#[tokio::test]
async fn the_disconnection_log_records_each_drop_once_and_when_the_device_came_back() {
    let app = TestApp::new("s20x-b-disconnections").await;
    exec(&app, "DROP TABLE Asset_Hardware").await;
    omnia_backend_rust::schema::init_db(&app.pool).await.unwrap();
    let hour_ago = (chrono::Local::now() - chrono::Duration::hours(1)).naive_local().format("%Y-%m-%dT%H:%M:%S").to_string();
    let seen = "AA:00:00:4D:00:01";
    let never = "AA:00:00:4D:00:02";
    sqlx::query(
        "INSERT INTO Asset_Hardware (Nome, Tipo_Dispositivo, Reparto, MAC_Address, IP_Address, Stato_Manutenzione, Stato_Connessione, \
         Fallimenti_Ping, Connesso_Da, Conteggio_Disconnessioni) VALUES \
         ('Sensor seen', 'Sensore', '', ?, '127.0.0.1', 'Operativo', 'Connesso', 0, ?, 0), \
         ('Sensor never seen', 'Sensore', '', ?, '127.0.0.1', 'Operativo', 'Connesso', 0, NULL, 0)",
    )
    .bind(seen)
    .bind(&hour_ago)
    .bind(never)
    .execute(&app.pool)
    .await
    .unwrap();

    // the drop: written once, with the online time since Connesso_Da, still open
    run_pinger_cycle(&app.ctx, true).await;
    let rows = drops(&app, seen).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    let online = rows[0].0.expect("the online time is known");
    assert!((3590..=3700).contains(&online), "about an hour online: {online}");
    assert_eq!((rows[0].2.as_deref(), rows[0].3, rows[0].4), (None, None, 1), "still offline");

    // a device Omnia never saw answer: its drop has no online time (not an invented 10 minutes)
    let unknown = drops(&app, never).await;
    assert_eq!(unknown.len(), 1);
    assert_eq!((unknown[0].0, unknown[0].1.as_deref()), (None, None), "{unknown:?}");
    let tempo: Option<i64> = sqlx::query_scalar("SELECT Tempo_Online_Pre_Errore FROM Asset_Hardware WHERE MAC_Address = ?")
        .bind(never)
        .fetch_one(&app.pool)
        .await
        .unwrap();
    assert_eq!(tempo, None);

    // still offline on the next cycles: no duplicate row
    run_pinger_cycle(&app.ctx, true).await;
    run_pinger_cycle(&app.ctx, true).await;
    assert_eq!(drops(&app, seen).await.len(), 1);

    // back online: the open row gets the moment and the offline time; the device is online again
    exec(&app, &format!("UPDATE Asset_Hardware SET IP_Address = '127.0.0.2' WHERE MAC_Address = '{seen}'")).await;
    let cycle = run_pinger_cycle(&app.ctx, true).await;
    let state: String = sqlx::query_scalar("SELECT Stato_Connessione FROM Asset_Hardware WHERE MAC_Address = ?")
        .bind(seen)
        .fetch_one(&app.pool)
        .await
        .unwrap();
    assert_eq!(state, "Connesso", "loopback 127.0.0.2 answers ping: {cycle}");
    let rows = drops(&app, seen).await;
    assert_eq!(rows.len(), 1);
    assert!(rows[0].2.as_deref().is_some_and(|t| !t.is_empty()), "{rows:?}");
    assert!(rows[0].3.is_some_and(|secs| (1..120).contains(&secs)), "offline for a few seconds at least one: {rows:?}");

    // the page's list: every column, the reconnection included, and the days the history keeps
    let (status, body) = get(&app, "/api/fleet/muletti/disconnections").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["retention_days"], 60);
    let listed = body["disconnections"].as_array().unwrap();
    let row = listed.iter().find(|d| d["MAC_Address"] == seen).expect("listed");
    assert!(row["Data_Riconnessione"].is_string() && row["Durata_Offline_Secondi"].is_i64(), "{row}");
    let open = listed.iter().find(|d| d["MAC_Address"] == never).expect("listed");
    assert_eq!((open["Data_Riconnessione"].clone(), open["Durata_Online_Secondi"].clone()), (Value::Null, Value::Null), "{open}");
}
