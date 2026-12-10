// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The biomedical card over HTTP (session 19b B): products with and without a network
//! connection, their network cards and maintenance, validation, roles, scope, the delete
//! cascade, the PDF, and the rule that a manual product is never monitored on the network.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::{biomed, sessions};
use serde_json::{json, Value};
use tower::ServiceExt;

async fn send(app: &TestApp, token: &str, method: &str, uri: &str, body: Option<Value>) -> Response {
    let request = Request::builder().method(method).uri(uri).header("cookie", format!("omnia_session={token}")).header("content-type", "application/json");
    let body = body.map_or_else(Body::empty, |b| Body::from(b.to_string()));
    app.from(LAN_CLIENT).oneshot(request.body(body).unwrap()).await.unwrap()
}

async fn user(app: &TestApp, name: &str, role: &str, scope: &str, location: &str, department: &str) -> String {
    sqlx::query("INSERT INTO users (username, password, role, scope, assigned_location, assigned_department) VALUES (?, 'x', ?, ?, ?, ?)")
        .bind(name)
        .bind(role)
        .bind(scope)
        .bind(location)
        .bind(department)
        .execute(&app.pool)
        .await
        .unwrap();
    sessions::create(&app.pool, name, role, "10.99.0.7").await.unwrap()
}

/// Status and refusal code of an answer.
async fn code(response: Response) -> (StatusCode, Value) {
    let status = response.status();
    (status, json_body(response).await["code"].clone())
}

async fn created(app: &TestApp, token: &str, uri: &str, body: Value) -> Value {
    let response = send(app, token, "POST", uri, Some(body)).await;
    assert_eq!(response.status(), StatusCode::CREATED, "{uri}");
    json_body(response).await
}

async fn count(app: &TestApp, sql: &str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(&app.pool).await.unwrap()
}

struct Site {
    radiology: i64,
    icu: i64,
    ct_room: i64,
    xray_room: i64,
    icu_box: i64,
}

/// The inventory tables as the app has them, two departments with rooms and, when asked, two
/// networked devices (10: the CT in Radiologia, 11: a monitor in Terapia Intensiva).
async fn hospital(app: &TestApp, devices: bool) -> Site {
    for sql in [
        "DROP TABLE Asset_Hardware",
        "CREATE TABLE Asset_Hardware (ID INTEGER PRIMARY KEY, Nome TEXT, Tipo_Dispositivo TEXT, Reparto TEXT, MAC_Address TEXT, IP_Address TEXT, \
         Stato_Manutenzione TEXT DEFAULT 'Operativo', Stato_Connessione TEXT DEFAULT 'Connesso', Ultimo_MAC_AP TEXT, Ultimo_RSSI INTEGER DEFAULT -60, \
         Fallimenti_Ping INTEGER DEFAULT 0, Ultimo_Ping TEXT, Latenza_ms REAL DEFAULT 0, Porta_Servizio_Stato TEXT, Dettaglio_Servizio TEXT, \
         Conflitto_IP_Rilevato INTEGER DEFAULT 0, Stampante_Associata TEXT, Stampante_IP TEXT, Stampante_Porta INTEGER, Stampante_Modello TEXT, \
         Note TEXT, created_at TEXT, Connesso_Da TEXT, Tempo_Online_Pre_Errore INTEGER, Conteggio_Disconnessioni INTEGER, Ultima_Disconnessione TEXT)",
        "CREATE TABLE Access_Points (MAC_AP TEXT PRIMARY KEY, Nome_Fisico TEXT, Zona TEXT, Stato TEXT, Note TEXT)",
        "CREATE TABLE Settori_Aziendali (ID INTEGER PRIMARY KEY AUTOINCREMENT, Nome TEXT UNIQUE NOT NULL, Codice TEXT, Tipo TEXT, Descrizione TEXT, Icona TEXT)",
        "INSERT INTO Settori_Aziendali (ID, Nome) VALUES (1, 'Radiologia'), (2, 'Terapia Intensiva')",
    ] {
        sqlx::query(sql).execute(&app.pool).await.unwrap();
    }
    biomed::db::ensure_schema(&app.pool).await.unwrap();
    for (id, sector, name) in [(1, 1, "TAC 1"), (2, 1, "RX"), (3, 2, "Box 1")] {
        sqlx::query("INSERT INTO sector_rooms (id, sector_id, name, created_at) VALUES (?, ?, ?, '2026-11-10T00:00:00Z')")
            .bind(id)
            .bind(sector)
            .bind(name)
            .execute(&app.pool)
            .await
            .unwrap();
    }
    if devices {
        sqlx::query(
            "INSERT INTO Asset_Hardware (ID, Nome, Tipo_Dispositivo, Reparto, MAC_Address, IP_Address) VALUES \
             (10, 'ct-scanner', 'Medicale', 'Radiologia', '00:1A:2B:3C:4D:5E', '10.140.24.50'), \
             (11, 'icu-monitor', 'Medicale', 'Terapia Intensiva', '00:1A:2B:3C:4D:5F', '10.140.30.11')",
        )
        .execute(&app.pool)
        .await
        .unwrap();
    }
    Site { radiology: 1, icu: 2, ct_room: 1, xray_room: 2, icu_box: 3 }
}

fn in_days(days: i64) -> String {
    (chrono::Local::now().date_naive() + chrono::Duration::days(days)).format("%Y-%m-%d").to_string()
}

#[tokio::test]
async fn products_are_created_checked_and_listed() {
    let app = TestApp::new("biomed-crud").await;
    let admin = user(&app, "boss", "Administrator", "Global", "", "").await;
    let site = hospital(&app, true).await;

    // a manual product: located by its own department and room, no device
    let pump = created(
        &app,
        &admin,
        "/api/biomed/assets",
        json!({ "name": " Infusion pump ", "vendor": "B. Braun", "model": "Space", "serial": "SN-1", "emdn": "Z12030101", "sector_id": site.icu, "room_id": site.icu_box }),
    )
    .await;
    assert_eq!((pump["kind"].clone(), pump["name"].clone(), pump["status"].clone()), (json!("manual"), json!("Infusion pump"), json!("active")));
    assert_eq!((pump["sector_name"].clone(), pump["room_name"].clone(), pump["device"].clone()), (json!("Terapia Intensiva"), json!("Box 1"), Value::Null));
    assert_eq!(pump["area"], Value::Null);
    let pump_id = pump["id"].as_i64().unwrap();

    // a networked product: the card places the device, its own location stays empty
    let ct = created(&app, &admin, "/api/biomed/assets", json!({ "name": "CT", "hardware_id": 10, "room_id": site.ct_room, "firmware": "v4.2.1" })).await;
    let ct_id = ct["id"].as_i64().unwrap();
    assert_eq!((ct["kind"].clone(), ct["sector_name"].clone(), ct["room_name"].clone()), (json!("networked"), json!("Radiologia"), json!("TAC 1")));
    assert_eq!(ct["device"], json!({ "ip": "10.140.24.50", "mac": "00:1A:2B:3C:4D:5E", "online": true }));
    let own: (Option<i64>, Option<i64>) = sqlx::query_as("SELECT sector_id, room_id FROM biomed_assets WHERE id = ?").bind(ct_id).fetch_one(&app.pool).await.unwrap();
    assert_eq!(own, (None, None));
    assert_eq!(count(&app, "SELECT room_id FROM Asset_Hardware WHERE ID = 10").await, site.ct_room);
    // moving the card moves the device (department name and room)
    let moved = send(&app, &admin, "PUT", &format!("/api/biomed/assets/{ct_id}"), Some(json!({ "name": "CT", "hardware_id": 10, "sector_id": site.icu, "firmware": "v4.2.2" }))).await;
    assert_eq!(moved.status(), StatusCode::OK);
    let reparto: String = sqlx::query_scalar("SELECT Reparto FROM Asset_Hardware WHERE ID = 10").fetch_one(&app.pool).await.unwrap();
    assert_eq!(reparto, "Terapia Intensiva");
    // "no room" of a department: its manual products without a room and its devices without one
    let no_room = json_body(send(&app, &admin, "GET", &format!("/api/biomed/assets?sector_id={}&room_id=none", site.icu), None).await).await;
    let mut unplaced: Vec<&str> = no_room["items"].as_array().unwrap().iter().map(|i| i["name"].as_str().unwrap()).collect();
    unplaced.sort_unstable();
    assert_eq!(unplaced, ["CT"], "the pump sits in Box 1, the CT device has no room");
    let whole = json_body(send(&app, &admin, "GET", &format!("/api/biomed/assets?sector_id={}", site.icu), None).await).await;
    assert_eq!(whole["items"].as_array().unwrap().len(), 2, "without room_id: the whole department");
    send(&app, &admin, "PUT", &format!("/api/biomed/assets/{ct_id}"), Some(json!({ "name": "CT", "hardware_id": 10, "room_id": site.xray_room }))).await;

    // refusals with fixed codes
    let post = |body: Value| send(&app, &admin, "POST", "/api/biomed/assets", Some(body));
    assert_eq!(code(post(json!({ "name": "CT 2", "hardware_id": 10 })).await).await, (StatusCode::CONFLICT, json!("hardware_taken")));
    assert_eq!(code(post(json!({ "name": "x", "hardware_id": 999 })).await).await, (StatusCode::BAD_REQUEST, json!("hardware_not_found")));
    assert_eq!(code(post(json!({ "name": "x", "sector_id": site.icu, "room_id": site.ct_room })).await).await, (StatusCode::BAD_REQUEST, json!("room_mismatch")));
    assert_eq!(code(post(json!({ "name": "x", "sector_id": 99 })).await).await, (StatusCode::BAD_REQUEST, json!("sector_not_found")));
    assert_eq!(code(post(json!({ "name": "x", "room_id": 99 })).await).await, (StatusCode::BAD_REQUEST, json!("room_not_found")));
    assert_eq!(code(post(json!({ "name": "  " })).await).await, (StatusCode::BAD_REQUEST, json!("name_required")));
    assert_eq!(code(post(json!({ "name": "x".repeat(121) })).await).await, (StatusCode::BAD_REQUEST, json!("too_long")));
    assert_eq!(code(post(json!({ "name": "x", "udi": "u".repeat(201) })).await).await, (StatusCode::BAD_REQUEST, json!("too_long")));
    assert_eq!(code(post(json!({ "name": "x", "status": "broken" })).await).await, (StatusCode::BAD_REQUEST, json!("bad_status")));
    assert_eq!(code(post(json!({ "name": "x", "connected_via_id": 999 })).await).await, (StatusCode::BAD_REQUEST, json!("via_not_found")));
    assert_eq!(count(&app, "SELECT COUNT(*) FROM biomed_assets").await, 2, "nothing stored by a refusal");

    // "connected through": another product, never a loop
    let pump_body = json!({ "name": "Infusion pump", "vendor": "B. Braun", "sector_id": site.icu, "connected_via_id": ct_id, "connected_via": "docking station" });
    let linked = json_body(send(&app, &admin, "PUT", &format!("/api/biomed/assets/{pump_id}"), Some(pump_body)).await).await;
    assert_eq!((linked["connected_via_name"].clone(), linked["connected_via"].clone()), (json!("CT"), json!("docking station")));
    let looped = send(&app, &admin, "PUT", &format!("/api/biomed/assets/{ct_id}"), Some(json!({ "name": "CT", "hardware_id": 10, "connected_via_id": pump_id }))).await;
    assert_eq!(code(looped).await, (StatusCode::BAD_REQUEST, json!("via_cycle")));
    let itself = send(&app, &admin, "PUT", &format!("/api/biomed/assets/{pump_id}"), Some(json!({ "name": "p", "connected_via_id": pump_id }))).await;
    assert_eq!(code(itself).await, (StatusCode::BAD_REQUEST, json!("via_cycle")));
    assert_eq!(send(&app, &admin, "PUT", "/api/biomed/assets/999", Some(json!({ "name": "x" }))).await.status(), StatusCode::NOT_FOUND);

    // network cards
    let nics = format!("/api/biomed/assets/{ct_id}/nics");
    let nic = created(&app, &admin, &nics, json!({ "ip": "10.140.24.50", "mac": "00-1a-2b-3c-4d-5e", "vlan": 40, "switch_port": "SW-RAD-01 / 24", "protocol": "dicom", "service_port": 104 })).await;
    for (body, expected) in [
        (json!({ "ip": "10.0.0.256" }), "bad_ip"),
        (json!({ "mac": "GEN-1" }), "bad_mac"),
        (json!({ "vlan": 4095 }), "bad_vlan"),
        (json!({ "service_port": 0 }), "bad_port"),
        (json!({ "protocol": "modbus" }), "bad_protocol"),
    ] {
        assert_eq!(code(send(&app, &admin, "POST", &nics, Some(body)).await).await, (StatusCode::BAD_REQUEST, json!(expected)));
    }
    let nic_uri = format!("/api/biomed/nics/{}", nic["id"]);
    assert_eq!(send(&app, &admin, "PUT", &nic_uri, Some(json!({ "connection": "wifi", "ssid": "MED-WIFI", "protocol": "hl7" }))).await.status(), StatusCode::OK);
    assert_eq!(send(&app, &admin, "POST", "/api/biomed/assets/999/nics", Some(json!({}))).await.status(), StatusCode::NOT_FOUND);

    // maintenance: next due on the list, marked done, read by the calendar
    let maintenance = format!("/api/biomed/assets/{ct_id}/maintenance");
    let due = in_days(3);
    let entry = created(&app, &admin, &maintenance, json!({ "kind": "preventive", "due_date": due, "notes": "yearly check" })).await;
    assert_eq!(code(send(&app, &admin, "POST", &maintenance, Some(json!({ "kind": "x", "due_date": due }))).await).await, (StatusCode::BAD_REQUEST, json!("bad_kind")));
    assert_eq!(code(send(&app, &admin, "POST", &maintenance, Some(json!({ "kind": "calibration", "due_date": "2026-13-01" }))).await).await, (StatusCode::BAD_REQUEST, json!("bad_date")));
    let detail = json_body(send(&app, &admin, "GET", &format!("/api/biomed/assets/{ct_id}"), None).await).await;
    assert_eq!(detail["next_maintenance"], json!(due));
    assert_eq!(detail["nics"].as_array().unwrap().len(), 1);
    assert_eq!((detail["nics"][0]["connection"].clone(), detail["nics"][0]["mac"].clone(), detail["nics"][0]["protocol"].clone()), (json!("wifi"), json!(""), json!("hl7")));
    assert_eq!((detail["maintenance"][0]["notes"].clone(), detail["firmware"].clone()), (json!("yearly check"), json!("")));
    let calendar = json_body(send(&app, &admin, "GET", &format!("/api/biomed/maintenance?from={}&to={}", in_days(0), in_days(10)), None).await).await;
    assert_eq!(calendar["items"].as_array().unwrap().len(), 1);
    assert_eq!((calendar["items"][0]["name"].clone(), calendar["items"][0]["manual"].clone()), (json!("CT"), json!(false)));
    assert_eq!(code(send(&app, &admin, "GET", "/api/biomed/maintenance?from=2026-01-01&to=2028-01-01", None).await).await, (StatusCode::BAD_REQUEST, json!("bad_range")));
    let done = send(&app, &admin, "PUT", &format!("/api/biomed/maintenance/{}", entry["id"]), Some(json!({ "kind": "preventive", "due_date": due, "done_at": in_days(0) }))).await;
    assert_eq!(done.status(), StatusCode::OK);
    let detail = json_body(send(&app, &admin, "GET", &format!("/api/biomed/assets/{ct_id}"), None).await).await;
    assert_eq!((detail["next_maintenance"].clone(), detail["maintenance"][0]["done_at"].clone()), (Value::Null, json!(in_days(0))));

    // list filters
    let list = |query: &str| {
        let uri = format!("/api/biomed/assets{query}");
        let (app, admin) = (&app, &admin);
        async move { send(app, admin, "GET", &uri, None).await }
    };
    let names = |v: Value| v["items"].as_array().unwrap().iter().map(|i| i["name"].as_str().unwrap().to_string()).collect::<Vec<_>>();
    assert_eq!(names(json_body(list("?kind=manual").await).await), ["Infusion pump"]);
    assert_eq!(names(json_body(list("?kind=networked").await).await), ["CT"]);
    assert_eq!(names(json_body(list("?q=braun").await).await), ["Infusion pump"]);
    assert_eq!(names(json_body(list(&format!("?sector_id={}&room_id={}", site.radiology, site.xray_room)).await).await), ["CT"]);
    assert_eq!(names(json_body(list(&format!("?sector_id={}&room_id=none", site.icu)).await).await), ["Infusion pump"]);
    assert_eq!(code(list("?status=broken").await).await, (StatusCode::BAD_REQUEST, json!("bad_status")));
    assert_eq!(code(list("?kind=robot").await).await, (StatusCode::BAD_REQUEST, json!("bad_kind")));
}

#[tokio::test]
async fn a_worker_reads_but_cannot_write() {
    let app = TestApp::new("biomed-worker").await;
    let admin = user(&app, "boss", "Administrator", "Global", "", "").await;
    let site = hospital(&app, false).await;
    let id = created(&app, &admin, "/api/biomed/assets", json!({ "name": "Ventilator", "sector_id": site.icu })).await["id"].as_i64().unwrap();
    let nic = created(&app, &admin, &format!("/api/biomed/assets/{id}/nics"), json!({})).await["id"].as_i64().unwrap();
    let entry = created(&app, &admin, &format!("/api/biomed/assets/{id}/maintenance"), json!({ "kind": "safety_check", "due_date": in_days(1) })).await["id"].as_i64().unwrap();

    let worker = user(&app, "w", "Worker", "Global", "", "").await;
    assert_eq!(send(&app, &worker, "GET", "/api/biomed/assets", None).await.status(), StatusCode::OK);
    assert_eq!(send(&app, &worker, "GET", &format!("/api/biomed/assets/{id}"), None).await.status(), StatusCode::OK);
    assert_eq!(send(&app, &worker, "GET", "/api/biomed/maintenance", None).await.status(), StatusCode::OK);
    let body = json!({ "name": "x", "kind": "preventive", "due_date": in_days(1) });
    for (method, uri) in [
        ("POST", "/api/biomed/assets".to_string()),
        ("PUT", format!("/api/biomed/assets/{id}")),
        ("DELETE", format!("/api/biomed/assets/{id}")),
        ("POST", format!("/api/biomed/assets/{id}/nics")),
        ("PUT", format!("/api/biomed/nics/{nic}")),
        ("DELETE", format!("/api/biomed/nics/{nic}")),
        ("POST", format!("/api/biomed/assets/{id}/maintenance")),
        ("PUT", format!("/api/biomed/maintenance/{entry}")),
        ("DELETE", format!("/api/biomed/maintenance/{entry}")),
    ] {
        assert_eq!(send(&app, &worker, method, &uri, Some(body.clone())).await.status(), StatusCode::FORBIDDEN, "{method} {uri}");
    }
    assert_eq!(count(&app, "SELECT COUNT(*) FROM biomed_assets WHERE name = 'Ventilator'").await, 1);
}

#[tokio::test]
async fn a_manual_product_is_never_monitored() {
    let app = TestApp::new("biomed-unmonitored").await;
    let admin = user(&app, "boss", "Administrator", "Global", "", "").await;
    let site = hospital(&app, false).await;
    let pump = created(&app, &admin, "/api/biomed/assets", json!({ "name": "Syringe pump", "sector_id": site.icu })).await;
    let id = pump["id"].as_i64().unwrap();
    // even with an address written on its network card
    created(&app, &admin, &format!("/api/biomed/assets/{id}/nics"), json!({ "ip": "10.140.30.99", "mac": "00:1A:2B:3C:4D:60" })).await;
    assert_eq!(pump["device"], Value::Null);
    assert_eq!(count(&app, "SELECT COUNT(*) FROM Asset_Hardware").await, 0, "no device row is made for it");

    // the ping cycle reads only Asset_Hardware: nothing to probe
    let cycle = omnia_backend_rust::network_monitor::run_pinger_cycle(&app.ctx, true).await;
    assert_eq!(cycle["scanned"], 0, "{cycle}");
    let devices = send(&app, &admin, "GET", "/api/it-assets/devices", None).await;
    assert_eq!(devices.status(), StatusCode::OK);
    assert!(!json_body(devices).await.to_string().contains("Syringe pump"), "not in the monitored device list");

    // no monitor, probe, alarm or statistics code reads the biomedical inventory
    let monitors = [
        include_str!("../../src/network_monitor/cycle.rs"),
        include_str!("../../src/network_monitor/asset.rs"),
        include_str!("../../src/network_monitor/transitions.rs"),
        include_str!("../../src/network_monitor/telemetry.rs"),
        include_str!("../../src/network_monitor/scheduler.rs"),
        include_str!("../../src/network_monitor/mod.rs"),
        include_str!("../../src/net_probe.rs"),
        include_str!("../../src/anomaly_detector.rs"),
        include_str!("../../src/scan_alerts.rs"),
        include_str!("../../src/metrics_jobs.rs"),
        include_str!("../../src/presence.rs"),
    ];
    for source in monitors {
        assert!(!source.contains("biomed"), "a monitor reads the biomedical inventory");
    }
}

#[tokio::test]
async fn delete_removes_cards_and_maintenance_and_unlinks() {
    let app = TestApp::new("biomed-delete").await;
    let admin = user(&app, "boss", "Administrator", "Global", "", "").await;
    let site = hospital(&app, true).await;
    let dock = created(&app, &admin, "/api/biomed/assets", json!({ "name": "Docking station", "hardware_id": 11 })).await["id"].as_i64().unwrap();
    let pump = created(&app, &admin, "/api/biomed/assets", json!({ "name": "Pump", "sector_id": site.icu, "connected_via_id": dock })).await["id"].as_i64().unwrap();
    created(&app, &admin, &format!("/api/biomed/assets/{dock}/nics"), json!({ "ip": "10.140.30.11" })).await;
    created(&app, &admin, &format!("/api/biomed/assets/{dock}/maintenance"), json!({ "kind": "corrective", "due_date": in_days(-2) })).await;
    let other_nic = created(&app, &admin, &format!("/api/biomed/assets/{pump}/nics"), json!({})).await["id"].as_i64().unwrap();

    let response = send(&app, &admin, "DELETE", &format!("/api/biomed/assets/{dock}"), None).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(count(&app, &format!("SELECT COUNT(*) FROM biomed_nics WHERE biomed_id = {dock}")).await, 0);
    assert_eq!(count(&app, &format!("SELECT COUNT(*) FROM biomed_maintenance WHERE biomed_id = {dock}")).await, 0);
    assert_eq!(count(&app, &format!("SELECT COUNT(*) FROM biomed_nics WHERE id = {other_nic}")).await, 1, "other products keep theirs");
    let via: Option<i64> = sqlx::query_scalar("SELECT connected_via_id FROM biomed_assets WHERE id = ?").bind(pump).fetch_one(&app.pool).await.unwrap();
    assert_eq!(via, None);
    assert_eq!(count(&app, "SELECT COUNT(*) FROM Asset_Hardware WHERE ID = 11").await, 1, "the device itself stays in the inventory");
    assert_eq!(send(&app, &admin, "GET", &format!("/api/biomed/assets/{dock}"), None).await.status(), StatusCode::NOT_FOUND);
    assert_eq!(send(&app, &admin, "DELETE", &format!("/api/biomed/assets/{dock}"), None).await.status(), StatusCode::NOT_FOUND);
    // the device is free for a new card
    created(&app, &admin, "/api/biomed/assets", json!({ "name": "Docking station 2", "hardware_id": 11 })).await;
}

#[tokio::test]
async fn a_department_user_sees_only_its_manual_products() {
    let app = TestApp::new("biomed-scope").await;
    let admin = user(&app, "boss", "Administrator", "Global", "", "").await;
    let site = hospital(&app, false).await;
    let mine = created(&app, &admin, "/api/biomed/assets", json!({ "name": "Ultrasound", "sector_id": site.radiology })).await["id"].as_i64().unwrap();
    let theirs = created(&app, &admin, "/api/biomed/assets", json!({ "name": "Ventilator", "sector_id": site.icu })).await["id"].as_i64().unwrap();
    created(&app, &admin, "/api/biomed/assets", json!({ "name": "Spare monitor" })).await;
    created(&app, &admin, &format!("/api/biomed/assets/{theirs}/maintenance"), json!({ "kind": "preventive", "due_date": in_days(1) })).await;

    let local = user(&app, "rad", "Manager", "Local", "Hospital", "Radiologia").await;
    let list = json_body(send(&app, &local, "GET", "/api/biomed/assets", None).await).await;
    let mut names: Vec<&str> = list["items"].as_array().unwrap().iter().map(|i| i["name"].as_str().unwrap()).collect();
    names.sort_unstable();
    assert_eq!(names, ["Spare monitor", "Ultrasound"]);
    assert_eq!(send(&app, &local, "GET", &format!("/api/biomed/assets/{theirs}"), None).await.status(), StatusCode::NOT_FOUND);
    assert_eq!(send(&app, &local, "GET", &format!("/api/biomed/assets/{mine}"), None).await.status(), StatusCode::OK);
    let calendar = json_body(send(&app, &local, "GET", "/api/biomed/maintenance", None).await).await;
    assert_eq!(calendar["items"], json!([]));
    assert_eq!(send(&app, &local, "DELETE", &format!("/api/biomed/assets/{theirs}"), None).await.status(), StatusCode::NOT_FOUND);
    let elsewhere = send(&app, &local, "POST", "/api/biomed/assets", Some(json!({ "name": "x", "sector_id": site.icu }))).await;
    assert_eq!(code(elsewhere).await, (StatusCode::FORBIDDEN, json!("out_of_scope")));
    created(&app, &local, "/api/biomed/assets", json!({ "name": "C-arm", "sector_id": site.radiology })).await;
}

#[tokio::test]
async fn the_biomedical_report_is_a_pdf() {
    let app = TestApp::new("biomed-pdf").await;
    let admin = user(&app, "boss", "Administrator", "Global", "", "").await;
    // before anything was ever registered
    let empty = send(&app, &admin, "GET", "/api/biomed/report/pdf", None).await;
    assert_eq!(empty.status(), StatusCode::OK);
    let site = hospital(&app, true).await;
    created(&app, &admin, "/api/biomed/assets", json!({ "name": "CT <scanner>", "hardware_id": 10, "room_id": site.ct_room, "emdn": "Z120102" })).await;
    created(&app, &admin, "/api/biomed/assets", json!({ "name": "Pump", "sector_id": site.icu, "status": "maintenance" })).await;
    let response = send(&app, &admin, "GET", &format!("/api/biomed/report/pdf?lang=de&sector_id={}", site.radiology), None).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["content-type"], "application/pdf");
    let pdf = axum::body::to_bytes(response.into_body(), 32 << 20).await.unwrap();
    assert!(pdf.starts_with(b"%PDF"));
    assert_eq!(code(send(&app, &admin, "GET", "/api/biomed/report/pdf?sector_id=x", None).await).await, (StatusCode::BAD_REQUEST, json!("bad_id")));
}
