// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 9, part B: the lists that grow with the network take `limit`/`offset`. A caller
//! that sends no paging parameter gets the old response (shape and order); one that does
//! gets one page plus the total, and bad values are a 422.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::TestApp;
use serde_json::Value;
use tower::ServiceExt;

const CONSOLE: &str = "127.0.0.1:51000";

const TABLES: &[&str] = &[
    "CREATE TABLE Allarmi_Rete (ID INTEGER PRIMARY KEY AUTOINCREMENT, MAC_Address TEXT, Asset_Nome TEXT NOT NULL, Reparto TEXT, \
     Tipo_Allarme TEXT NOT NULL, Severita TEXT DEFAULT 'Warning', Messaggio TEXT NOT NULL, Dettagli TEXT, \
     Timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP, Risolto INTEGER DEFAULT 0)",
    "CREATE TABLE lan_scan_history (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP, \
     trigger_type TEXT DEFAULT 'manual', triggered_by TEXT DEFAULT 'x', subnet TEXT NOT NULL, scan_mode TEXT DEFAULT 'standard', \
     total_hosts INTEGER DEFAULT 0, new_hosts INTEGER DEFAULT 0, registered_hosts INTEGER DEFAULT 0, protected_hosts INTEGER DEFAULT 0, \
     duration_seconds REAL DEFAULT 0, devices_json TEXT NOT NULL)",
    "CREATE TABLE Valutazioni_Operative_Hardware (ID INTEGER PRIMARY KEY AUTOINCREMENT, MAC_Address TEXT, Nome_Asset TEXT NOT NULL, \
     Tipo_Asset TEXT, Operatore TEXT NOT NULL, Reparto TEXT, Punteggio_Stabilita INTEGER DEFAULT 4, Note_Problema TEXT, \
     Stato_Manutenzione TEXT DEFAULT 'Operativo', Data_Valutazione TIMESTAMP DEFAULT CURRENT_TIMESTAMP)",
    "CREATE TABLE Quarantined_Devices (mac_address TEXT PRIMARY KEY, ip_address TEXT, hostname TEXT, vendor TEXT, reason TEXT, \
     action_type TEXT DEFAULT 'firewall_drop', switch_port TEXT, isolated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, isolated_by TEXT DEFAULT 'admin')",
    // the evaluation list joins the inventory's connection state
    "ALTER TABLE Asset_Hardware ADD COLUMN Stato_Connessione TEXT",
];

async fn app(name: &str) -> TestApp {
    let app = TestApp::new(name).await;
    for sql in TABLES {
        sqlx::query(sql).execute(&app.pool).await.unwrap();
    }
    for i in 0..30 {
        sqlx::query("INSERT INTO Allarmi_Rete (MAC_Address, Asset_Nome, Tipo_Allarme, Messaggio, Timestamp, Risolto) VALUES (?, ?, 'Latenza', 'm', ?, ?)")
            .bind(format!("AA:{i:02}"))
            .bind(format!("dev{i}"))
            .bind(format!("2026-11-01 10:{i:02}:00"))
            .bind(i % 3 == 0)
            .execute(&app.pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO lan_scan_history (subnet, devices_json) VALUES ('10.0.0.0/24', '[]')").execute(&app.pool).await.unwrap();
        sqlx::query("INSERT INTO Network_Threats (threat_type, source_ip, status) VALUES ('PORT_SCAN', ?, ?)")
            .bind(format!("10.0.0.{i}"))
            .bind(if i < 25 { "active" } else { "dismissed" })
            .execute(&app.pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO Valutazioni_Operative_Hardware (Nome_Asset, Operatore) VALUES (?, 'op')").bind(format!("dev{i}")).execute(&app.pool).await.unwrap();
    }
    app
}

/// A GET of an Administrator at the console (the loopback needs a session like any client).
async fn get(app: &TestApp, uri: &str) -> (StatusCode, Value) {
    let admin = common::session_with_user(&app.pool, "boss", "Administrator").await;
    let request = Request::get(uri).header("cookie", format!("omnia_session={admin}")).body(Body::empty()).unwrap();
    let response = app.from(CONSOLE).oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 22).await.unwrap();
    let body = serde_json::from_slice(&bytes).unwrap_or_else(|_| panic!("{uri}: {status} {}", String::from_utf8_lossy(&bytes)));
    (status, body)
}

fn ids(list: &Value, key: &str) -> Vec<i64> {
    list.as_array().unwrap().iter().map(|v| v[key].as_i64().unwrap()).collect()
}

#[tokio::test]
async fn alarms_keep_the_old_shape_and_page_on_request() {
    let app = app("s9-alarms").await;
    let (status, all) = get(&app, "/api/it-assets/alarms").await;
    assert_eq!(status, StatusCode::OK);
    let mut keys: Vec<&String> = all.as_object().unwrap().keys().collect();
    keys.sort();
    assert_eq!(keys, ["alarms", "status", "total", "unresolved_count"]);
    assert_eq!(all["total"], 30);
    let every = ids(&all["alarms"], "ID");

    let (_, page) = get(&app, "/api/it-assets/alarms?limit=10&offset=10").await;
    assert_eq!(page["total"], 30);
    assert_eq!((page["limit"].as_i64(), page["offset"].as_i64()), (Some(10), Some(10)));
    assert_eq!(ids(&page["alarms"], "ID"), every[10..20]);
    assert_eq!(page["unresolved_count"], all["unresolved_count"]);

    // the total follows the filters, not the table
    let (_, unresolved) = get(&app, "/api/it-assets/alarms?risolto=0&limit=5").await;
    assert_eq!(unresolved["total"], 20);
    assert_eq!(unresolved["alarms"].as_array().unwrap().len(), 5);

    for bad in ["limit=0", "limit=501", "offset=-1", "limit=x", "offset=1000001"] {
        let (status, body) = get(&app, &format!("/api/it-assets/alarms?{bad}")).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{bad}: {body}");
    }
}

#[tokio::test]
async fn threats_page_and_count_every_active_one() {
    let app = app("s9-threats").await;
    let (_, all) = get(&app, "/api/security/threats").await;
    assert_eq!(all["total_active"], 25);
    assert!(all.get("limit").is_none());
    let every = ids(&all["threats"], "id");
    let (_, page) = get(&app, "/api/security/threats?limit=10&offset=20").await;
    assert_eq!(ids(&page["threats"], "id"), every[20..25]);
    assert_eq!(page["total_active"], 25);
    let (status, _) = get(&app, "/api/security/threats?limit=201").await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn scan_history_pages_with_offset_only() {
    let app = app("s9-history").await;
    // `limit` alone is the old call: no new keys
    let (_, old) = get(&app, "/api/it-assets/scan-history?limit=5").await;
    let mut keys: Vec<&String> = old.as_object().unwrap().keys().collect();
    keys.sort();
    assert_eq!(keys, ["history", "scans", "status", "total_count"]);
    let (_, all) = get(&app, "/api/it-assets/scan-history?limit=200").await;
    let every = ids(&all["scans"], "id");
    let (_, page) = get(&app, "/api/it-assets/scan-history?limit=5&offset=25").await;
    assert_eq!(ids(&page["scans"], "id"), every[25..30]);
    assert_eq!((page["total"].as_i64(), page["offset"].as_i64(), page["total_count"].as_i64()), (Some(30), Some(25), Some(5)));
    let (status, _) = get(&app, "/api/it-assets/scan-history?offset=-3").await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn evaluations_page_on_request() {
    let app = app("s9-evaluations").await;
    let (_, all) = get(&app, "/api/fleet/maintenance/evaluations").await;
    assert_eq!(all.as_object().unwrap().len(), 2);
    let every = ids(&all["evaluations"], "ID");
    assert_eq!(every.len(), 30);
    let (_, page) = get(&app, "/api/fleet/maintenance/evaluations?offset=28").await;
    assert_eq!(ids(&page["evaluations"], "ID"), every[28..]);
    assert_eq!(page["total"], 30);
}
