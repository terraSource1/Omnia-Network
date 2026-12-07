// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 4d (page review, A): the numbers of the home view (Structure Monitor network summary)
//! and of the "IT diagnostics" page count what their labels say.
//! - a retired device ('Dismesso') is no longer pinged, so it is neither online nor offline;
//! - the network summary counts each device once, also when it matches two sectors or none, and
//!   a sector card counts its monitored devices (retired ones stay listed, uncounted);
//! - the IT overview carries the latency and the failed pings the monitor measured;
//! - the reliability ranking weighs recent or still open problems only, and an empty network
//!   has no average instead of 0 %.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{json_body, session_with_user, TestApp, LAN_CLIENT};
use serde_json::Value;
use tower::ServiceExt;

/// The tables of src/schema.rs these pages read (the test fixture holds only a few columns).
const TABLES: &[&str] = &[
    "DROP TABLE Asset_Hardware",
    "CREATE TABLE Access_Points (MAC_AP TEXT PRIMARY KEY, Nome_Fisico TEXT NOT NULL, Zona TEXT NOT NULL, Stato TEXT DEFAULT 'Online', Note TEXT)",
    "CREATE TABLE Asset_Hardware (ID INTEGER PRIMARY KEY AUTOINCREMENT, Nome TEXT NOT NULL, Tipo_Dispositivo TEXT NOT NULL, Reparto TEXT NOT NULL, \
     MAC_Address TEXT UNIQUE NOT NULL, IP_Address TEXT NOT NULL, Stato_Manutenzione TEXT DEFAULT 'Operativo', Stato_Connessione TEXT DEFAULT 'Connesso', \
     Ultimo_MAC_AP TEXT, Ultimo_RSSI INTEGER DEFAULT -60, Fallimenti_Ping INTEGER DEFAULT 0, Ultimo_Ping TIMESTAMP, Latenza_ms REAL DEFAULT 0, Note TEXT, \
     created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)",
    "CREATE TABLE Log_Rete_Terminali (ID INTEGER PRIMARY KEY AUTOINCREMENT, MAC_Address TEXT NOT NULL, MAC_AP TEXT, Potenza_Segnale INTEGER, \
     Timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP, Stato TEXT NOT NULL)",
    "CREATE TABLE Allarmi_Rete (ID INTEGER PRIMARY KEY AUTOINCREMENT, MAC_Address TEXT, Asset_Nome TEXT NOT NULL, Reparto TEXT, Tipo_Allarme TEXT NOT NULL, \
     Severita TEXT DEFAULT 'Warning', Messaggio TEXT NOT NULL, Dettagli TEXT, Timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP, Risolto INTEGER DEFAULT 0)",
    "CREATE TABLE Settori_Aziendali (ID INTEGER PRIMARY KEY AUTOINCREMENT, Nome TEXT NOT NULL UNIQUE, Codice TEXT, Tipo TEXT DEFAULT '', Descrizione TEXT, \
     Icona TEXT DEFAULT '')",
];

async fn exec(app: &TestApp, sql: &str) {
    sqlx::query(sql).execute(&app.pool).await.unwrap_or_else(|e| panic!("{sql}: {e}"));
}

async fn with_tables(name: &str) -> TestApp {
    let app = TestApp::new(name).await;
    for sql in TABLES {
        exec(&app, sql).await;
    }
    app
}

async fn get(app: &TestApp, uri: &str) -> Value {
    let token = session_with_user(&app.pool, "boss", "Administrator").await;
    let request = Request::get(uri).header("cookie", format!("omnia_session={token}")).body(Body::empty()).unwrap();
    let response = app.from(LAN_CLIENT).oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK, "{uri}");
    json_body(response).await
}

/// Two monitored devices (one online on an access point, one offline with failed pings) and two
/// retired ones whose last state is stale; old problems that are solved and one still open.
async fn network(name: &str) -> TestApp {
    let app = with_tables(name).await;
    for sql in [
        "INSERT INTO Access_Points (MAC_AP, Nome_Fisico, Zona) VALUES ('AP:01', 'ap-1', 'z')",
        "INSERT INTO Asset_Hardware (Nome, Tipo_Dispositivo, Reparto, MAC_Address, IP_Address, Stato_Connessione, Ultimo_MAC_AP, \
         Ultimo_RSSI, Latenza_ms, Fallimenti_Ping) VALUES ('online-pc', 'PC', 'Ufficio Tecnico', 'AA:00:00:00:00:01', '10.0.0.1', \
         'Connesso', 'AP:01', -55, 12.5, 0)",
        "INSERT INTO Asset_Hardware (Nome, Tipo_Dispositivo, Reparto, MAC_Address, IP_Address, Stato_Connessione, Fallimenti_Ping) \
         VALUES ('offline-printer', 'Stampante', 'Magazzino', 'AA:00:00:00:00:02', '10.0.0.2', 'Disconnesso', 3)",
        // retired while offline, and retired while 'online' with a critical signal: both stale
        "INSERT INTO Asset_Hardware (Nome, Tipo_Dispositivo, Reparto, MAC_Address, IP_Address, Stato_Manutenzione, Stato_Connessione) \
         VALUES ('retired-off', 'PC', 'Ufficio', 'AA:00:00:00:00:03', '10.0.0.3', 'Dismesso', 'Disconnesso')",
        "INSERT INTO Asset_Hardware (Nome, Tipo_Dispositivo, Reparto, MAC_Address, IP_Address, Stato_Manutenzione, Stato_Connessione, \
         Ultimo_MAC_AP, Ultimo_RSSI) VALUES ('retired-on', 'PC', 'Ufficio', 'AA:00:00:00:00:04', '10.0.0.4', 'Dismesso', 'Connesso', 'AP:01', -90)",
        // the online device: a solved alarm and a disconnection, both two months old
        "INSERT INTO Allarmi_Rete (MAC_Address, Asset_Nome, Tipo_Allarme, Messaggio, Risolto, Timestamp) \
         VALUES ('AA:00:00:00:00:01', 'online-pc', 'Connection Loss', 'm', 1, datetime('now', '-60 days'))",
        "INSERT INTO Log_Rete_Terminali (MAC_Address, MAC_AP, Potenza_Segnale, Stato, Timestamp) \
         VALUES ('AA:00:00:00:00:01', 'AP:01', -70, 'Disconnesso', datetime('now', '-60 days'))",
        // the offline device: an alarm two months old and still open, a disconnection today
        "INSERT INTO Allarmi_Rete (MAC_Address, Asset_Nome, Tipo_Allarme, Messaggio, Risolto, Timestamp) \
         VALUES ('AA:00:00:00:00:02', 'offline-printer', 'Connection Loss', 'm', 0, datetime('now', '-60 days'))",
        "INSERT INTO Log_Rete_Terminali (MAC_Address, MAC_AP, Potenza_Segnale, Stato) VALUES ('AA:00:00:00:00:02', NULL, 0, 'Disconnesso')",
        "INSERT INTO Settori_Aziendali (Nome) VALUES ('Ufficio')",
        "INSERT INTO Settori_Aziendali (Nome) VALUES ('Ufficio Tecnico')",
    ] {
        exec(&app, sql).await;
    }
    app
}

fn devices(overview: &Value) -> Vec<Value> {
    let mut all: Vec<Value> = overview["access_points"].as_array().unwrap().iter().flat_map(|ap| ap["devices"].as_array().unwrap().clone()).collect();
    all.extend(overview["unassigned_devices"].as_array().unwrap().iter().cloned());
    all
}

#[tokio::test]
async fn it_overview_counts_only_monitored_devices_and_carries_the_measures() {
    let app = network("page-numbers-overview").await;
    let overview = get(&app, "/api/it-assets/overview").await;
    let stats = &overview["stats"];
    assert_eq!(stats["total_assets"], 2, "{stats}");
    assert_eq!(stats["online_assets"], 1, "the stale 'online' of a retired device is not counted");
    assert_eq!(stats["offline_assets"], 1, "a retired device is not offline");
    assert_eq!(stats["critical_signal_assets"], 0, "the stale signal of a retired device is not critical");

    let list = devices(&overview);
    let names: Vec<&str> = list.iter().map(|d| d["Nome"].as_str().unwrap()).collect();
    assert_eq!(names.len(), 2, "{names:?}");
    assert!(!names.iter().any(|n| n.starts_with("retired")), "{names:?}");
    let by_name = |name: &str| list.iter().find(|d| d["Nome"] == name).unwrap().clone();
    // the latency and the failed pings the diagnostics tables show
    assert_eq!(by_name("online-pc")["Latenza_ms"], 12.5);
    assert_eq!(by_name("offline-printer")["Fallimenti_Ping"], 3);
    let ap = &overview["access_points"][0];
    assert_eq!((ap["device_count"].as_i64(), ap["problem_count"].as_i64()), (Some(1), Some(0)), "{ap}");
}

#[tokio::test]
async fn reliability_weighs_recent_or_open_problems_of_monitored_devices() {
    let app = network("page-numbers-reliability").await;
    let rel = get(&app, "/api/it-assets/reliability").await;
    assert_eq!(rel["total_evaluated"], 2, "retired devices are not ranked: {rel}");
    let by_name = |name: &str| rel["devices"].as_array().unwrap().iter().find(|d| d["nome"] == name).unwrap().clone();

    let healthy = by_name("online-pc");
    assert_eq!((healthy["total_alarms"].as_i64(), healthy["disconnect_events"].as_i64()), (Some(0), Some(0)), "{healthy}");
    assert_eq!(healthy["stability_score"], 100, "a problem solved two months ago no longer counts");
    assert_eq!(healthy["has_continuous_issues"], false);

    let failing = by_name("offline-printer");
    assert_eq!(failing["total_alarms"], 1, "an open alarm counts whatever its age");
    assert_eq!(failing["unresolved_alarms"], 1);
    assert_eq!(failing["disconnect_events"], 1);
    // 1 disconnection * 6 + 1 alarm * 8 + 3 failed pings * 10 + offline 25
    assert_eq!(failing["stability_score"], 100 - 69);
    assert_eq!(failing["has_continuous_issues"], true);
    assert_eq!(rel["critical_count"], 1);
    assert_eq!(rel["average_score"], 65.5);
}

#[tokio::test]
async fn reliability_of_an_empty_network_has_no_average() {
    let app = with_tables("page-numbers-empty").await;
    let rel = get(&app, "/api/it-assets/reliability").await;
    assert_eq!(rel["total_evaluated"], 0);
    assert!(rel["average_score"].is_null(), "no device, no average: {rel}");
}

#[tokio::test]
async fn network_summary_counts_each_monitored_device_once() {
    let app = network("page-numbers-sectors").await;
    let body = get(&app, "/api/fleet/sectors").await;
    let sectors = body["sectors"].as_array().unwrap();
    // 'Ufficio' and 'Ufficio Tecnico' match each other's devices (the monitored 'online-pc' sits in
    // both), 'Magazzino' is in no sector: the sum of the sector counts is not the number of devices
    for sector in sectors {
        assert_eq!(sector["devices"].as_array().unwrap().len(), 3, "retired devices stay listed: {sector}");
        assert_eq!(
            (sector["device_count"].as_i64(), sector["online_count"].as_i64()),
            (Some(1), Some(1)),
            "only monitored devices count: {sector}"
        );
        let device = &sector["devices"][0];
        assert!(device.get("omnia_retired").is_none() && device.get("Stato_Connessione").is_some(), "{device}");
    }
    assert_eq!(body["totals"]["devices"], 2, "each monitored device once, retired ones left out: {body}");
    assert_eq!(body["totals"]["online"], 1);
}
