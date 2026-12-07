// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Sorting new hardware into its area (session 19h, part A): the list of new devices with their
//! proposal, the assign to each area with that area's create code, a sorted device no longer new,
//! the refusals and the access levels. The network is a fake ARP table (`OMNIA_ARP_TABLE_FILE`).

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{session_with_user, TestApp, LAN_CLIENT};
use serde_json::{json, Value};
use std::sync::Once;
use tower::ServiceExt;

/// The fake neighbours, one per test so the tests stay independent.
const NEIGHBOURS: &[(&str, &str)] = &[
    ("192.0.2.21", "00:07:4d:19:00:21"),
    ("192.0.2.22", "00:07:4d:19:00:22"),
    ("192.0.2.23", "00:07:4d:19:00:23"),
    ("192.0.2.24", "00:07:4d:19:00:24"),
    ("192.0.2.25", "00:07:4d:19:00:25"),
    ("192.0.2.26", "00:07:4d:19:00:26"),
    ("192.0.2.27", "00:07:4d:19:00:27"),
    ("192.0.2.28", "00:07:4d:19:00:28"),
    ("192.0.2.29", "00:07:4d:19:00:29"),
    ("192.0.2.30", "00:07:4d:19:00:30"),
];

const FULL_SCHEMA: &[&str] = &[
    "DROP TABLE Asset_Hardware",
    "CREATE TABLE Asset_Hardware (ID INTEGER PRIMARY KEY AUTOINCREMENT, Nome TEXT NOT NULL, Tipo_Dispositivo TEXT NOT NULL, Reparto TEXT NOT NULL, \
     MAC_Address TEXT UNIQUE NOT NULL, IP_Address TEXT NOT NULL, Stato_Manutenzione TEXT DEFAULT 'Operativo', Stato_Connessione TEXT DEFAULT 'Connesso', \
     Ultimo_MAC_AP TEXT, Ultimo_RSSI INTEGER DEFAULT -60, Stampante_Associata TEXT, Stampante_IP TEXT, Stampante_Porta INTEGER, Note TEXT)",
    "DROP TABLE Network_Exceptions",
    "CREATE TABLE Network_Exceptions (ID INTEGER PRIMARY KEY AUTOINCREMENT, MAC_Address TEXT UNIQUE, IP_Address TEXT, Hostname TEXT, Motivo TEXT)",
    "CREATE TABLE Settori_Aziendali (ID INTEGER PRIMARY KEY AUTOINCREMENT, Nome TEXT NOT NULL UNIQUE, Codice TEXT)",
];

fn fake_network() {
    static SET: Once = Once::new();
    SET.call_once(|| {
        let path = std::env::temp_dir().join(format!("omnia-hardware-triage-arp-{}", std::process::id()));
        let mut text = String::from("IP address       HW type     Flags       HW address            Mask     Device\n");
        for (ip, mac) in NEIGHBOURS {
            text.push_str(&format!("{ip}     0x1         0x2         {mac}     *        eth0\n"));
        }
        std::fs::write(&path, text).unwrap();
        std::env::set_var(omnia_backend_rust::net_probe::ARP_TABLE_FILE_ENV, &path);
        std::env::set_var("OMNIA_TESTING", "1");
    });
}

async fn app(name: &str) -> TestApp {
    fake_network();
    let app = TestApp::new(name).await;
    for statement in FULL_SCHEMA {
        sqlx::query(statement).execute(&app.pool).await.unwrap();
    }
    app
}

async fn call(app: &TestApp, token: &str, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let request = Request::builder().method(method).uri(uri).header("cookie", format!("omnia_session={token}")).header("content-type", "application/json");
    let body = body.map_or_else(Body::empty, |b| Body::from(b.to_string()));
    let response = app.from(LAN_CLIENT).oneshot(request.body(body).unwrap()).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 22).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

fn ours(list: &Value) -> Vec<String> {
    list["items"].as_array().unwrap().iter().filter_map(|i| i["mac"].as_str()).filter(|m| m.starts_with("00:07:4D:19:")).map(str::to_string).collect()
}

#[tokio::test]
async fn the_list_proposes_an_area_and_filters_by_mac() {
    let app = app("hwt-list").await;
    let admin = session_with_user(&app.pool, "admin", "Administrator").await;
    let (status, list) = call(&app, &admin, "GET", "/api/hardware/new?page=1&per_page=500", None).await;
    assert_eq!(status, StatusCode::OK, "{list}");
    assert_eq!(ours(&list).len(), NEIGHBOURS.len());
    assert!(list["total"].as_u64().unwrap() >= NEIGHBOURS.len() as u64);
    let item = list["items"].as_array().unwrap().iter().find(|i| i["mac"] == "00:07:4D:19:00:21").unwrap();
    for key in ["mac", "ip", "hostname", "vendor", "category", "confidence", "evidence", "proposed_area", "proposed_type", "manual"] {
        assert!(item.get(key).is_some(), "{key} missing: {item}");
    }
    assert_eq!(item["ip"], "192.0.2.21");
    assert!(omnia_backend_rust::hardware_triage::AREAS.contains(&item["proposed_area"].as_str().unwrap()));

    let (status, one) = call(&app, &admin, "GET", "/api/hardware/new?mac=00-07-4d-19-00-22", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!((one["total"].as_u64(), ours(&one)), (Some(1), vec!["00:07:4D:19:00:22".to_string()]));
    let (status, none) = call(&app, &admin, "GET", "/api/hardware/new?mac=00:07:4D:19:99:99", None).await;
    assert_eq!((status, none["total"].as_u64()), (StatusCode::OK, Some(0)));
    let (status, bad) = call(&app, &admin, "GET", "/api/hardware/new?mac=nope", None).await;
    assert_eq!((status, bad["code"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_mac")));
    let (status, _) = call(&app, &admin, "GET", "/api/hardware/new?per_page=501", None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, page) = call(&app, &admin, "GET", "/api/hardware/new?page=1000&per_page=500", None).await;
    assert_eq!((status, page["items"].as_array().map(Vec::len)), (StatusCode::OK, Some(0)), "a page past the end is empty");
}

#[tokio::test]
async fn the_catalogue_covers_every_area_with_types() {
    let app = app("hwt-types").await;
    let viewer = session_with_user(&app.pool, "viewer", "Viewer").await;
    let (status, body) = call(&app, &viewer, "GET", "/api/hardware/types", None).await;
    assert_eq!(status, StatusCode::OK);
    let types = body["types"].as_array().unwrap();
    for area in ["it", "printer", "biomed", "iot", "ot"] {
        assert!(types.iter().any(|t| t["area"] == area), "{area}");
    }
    assert!(types.iter().all(|t| t["key"].is_string() && t["label_key"].is_string()));
}

#[tokio::test]
async fn inventory_areas_create_the_row_with_department_and_room() {
    let app = app("hwt-inventory").await;
    let manager = session_with_user(&app.pool, "manager", "Manager").await;
    sqlx::query("INSERT INTO Settori_Aziendali (ID, Nome, Codice) VALUES (4, 'Cardiologia', 'CARDIO'), (5, 'Radiologia', 'RX')").execute(&app.pool).await.unwrap();
    omnia_backend_rust::biomed::db::ensure_schema(&app.pool).await.unwrap();
    sqlx::query("INSERT INTO sector_rooms (id, sector_id, name, sort, created_at) VALUES (9, 4, 'Stanza 1', 0, '')").execute(&app.pool).await.unwrap();

    // biomed: the id is the Asset_Hardware id the biomedical card links
    let body = json!({ "area": "biomed", "type": "Pompa Infusionale", "name": "Pompa 1", "department_id": 4, "room_id": 9, "notes": "letto 3" });
    let (status, answer) = call(&app, &manager, "POST", "/api/hardware/new/00:07:4D:19:00:23/assign", Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!((answer["status"].as_str(), answer["area"].as_str(), answer["prefill"].is_null()), (Some("assigned"), Some("biomed"), true));
    let row: (i64, String, String, String, String, Option<i64>) =
        sqlx::query_as("SELECT ID, Nome, Tipo_Dispositivo, Reparto, IP_Address, room_id FROM Asset_Hardware WHERE MAC_Address = '00:07:4D:19:00:23'").fetch_one(&app.pool).await.unwrap();
    assert_eq!(row, (answer["id"].as_i64().unwrap(), "Pompa 1".into(), "Pompa Infusionale".into(), "Cardiologia".into(), "192.0.2.23".into(), Some(9)));
    let area: String = sqlx::query_scalar("SELECT area FROM hardware_triage WHERE mac = '00:07:4D:19:00:23'").fetch_one(&app.pool).await.unwrap();
    assert_eq!(area, "biomed");

    // printer typed by hand (not in the list): the IP comes with the body
    let body = json!({ "area": "printer", "type": "Stampante Etichette", "name": "Zebra 9", "ip": "192.0.2.99" });
    let (status, answer) = call(&app, &manager, "POST", "/api/hardware/new/00:07:4D:19:00:99/assign", Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let reparto: String = sqlx::query_scalar("SELECT Reparto FROM Asset_Hardware WHERE ID = ?").bind(answer["id"].as_i64()).fetch_one(&app.pool).await.unwrap();
    assert_eq!(reparto, "Generale");

    // a room of another department, an unknown department
    let body = json!({ "area": "it", "type": "PC Fisso", "name": "PC", "department_id": 5, "room_id": 9 });
    let (status, answer) = call(&app, &manager, "POST", "/api/hardware/new/00:07:4D:19:00:24/assign", Some(body)).await;
    assert_eq!((status, answer["code"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_room")));
    let body = json!({ "area": "it", "type": "PC Fisso", "name": "PC", "department_id": 77 });
    let (status, answer) = call(&app, &manager, "POST", "/api/hardware/new/00:07:4D:19:00:24/assign", Some(body)).await;
    assert_eq!((status, answer["code"].as_str()), (StatusCode::NOT_FOUND, Some("not_found")));

    // session 4i: a department of Sedi e reparti, chosen by name (it has no sector id nor rooms)
    sqlx::query("CREATE TABLE IF NOT EXISTS departments (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE NOT NULL, warehouse_id INTEGER)").execute(&app.pool).await.unwrap();
    sqlx::query("INSERT INTO departments (name) VALUES ('Ufficio')").execute(&app.pool).await.unwrap();
    let body = json!({ "area": "it", "type": "PC Fisso", "name": "PC ufficio", "department": "Ufficio" });
    let (status, answer) = call(&app, &manager, "POST", "/api/hardware/new/00:07:4D:19:00:24/assign", Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let reparto: String = sqlx::query_scalar("SELECT Reparto FROM Asset_Hardware WHERE ID = ?").bind(answer["id"].as_i64()).fetch_one(&app.pool).await.unwrap();
    assert_eq!(reparto, "Ufficio");
    let body = json!({ "area": "it", "type": "PC Fisso", "name": "PC", "department": "Nowhere" });
    let (status, answer) = call(&app, &manager, "POST", "/api/hardware/new/00:07:4D:19:00:25/assign", Some(body)).await;
    assert_eq!((status, answer["code"].as_str()), (StatusCode::NOT_FOUND, Some("not_found")), "an unknown department name");

    // the sorted device is no longer new, and a second sort is refused
    let (_, list) = call(&app, &manager, "GET", "/api/hardware/new?per_page=500", None).await;
    assert!(!ours(&list).contains(&"00:07:4D:19:00:23".to_string()));
    let body = json!({ "area": "it", "type": "PC Fisso", "name": "again" });
    let (status, answer) = call(&app, &manager, "POST", "/api/hardware/new/00:07:4d:19:00:23/assign", Some(body)).await;
    assert_eq!((status, answer["code"].as_str()), (StatusCode::CONFLICT, Some("already_registered")));
    // session 4g: the refusal says where the device is
    assert_eq!((answer["detail"].as_str(), answer["area"].as_str()), (Some("already_registered"), Some("inventory")), "{answer}");
}

#[tokio::test]
async fn exception_and_snmp_and_the_new_checks() {
    let app = app("hwt-exception-snmp").await;
    let admin = session_with_user(&app.pool, "admin", "Administrator").await;

    let (status, answer) = call(&app, &admin, "POST", "/api/hardware/new/00:07:4D:19:00:25/assign", Some(json!({ "area": "exception", "type": "", "name": "guest tv" }))).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let (id, ip, hostname): (i64, String, String) =
        sqlx::query_as("SELECT ID, IP_Address, Hostname FROM Network_Exceptions WHERE MAC_Address = '00:07:4D:19:00:25'").fetch_one(&app.pool).await.unwrap();
    assert_eq!((Some(id), ip.as_str(), hostname.as_str()), (answer["id"].as_i64(), "192.0.2.25", "guest tv"));

    let (status, answer) = call(&app, &admin, "POST", "/api/hardware/new/00:07:4D:19:00:26/assign", Some(json!({ "area": "snmp", "type": "", "name": "core switch" }))).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!((answer["id"].is_null(), answer["prefill"].clone()), (true, json!({ "address": "192.0.2.26", "name": "core switch" })));

    // SNMP has no inventory row: the decision alone takes it off every "new" check
    let (_, list) = call(&app, &admin, "GET", "/api/hardware/new?per_page=500", None).await;
    let left = ours(&list);
    assert!(!left.contains(&"00:07:4D:19:00:25".to_string()) && !left.contains(&"00:07:4D:19:00:26".to_string()), "{left:?}");
    let (_, legacy) = call(&app, &admin, "GET", "/api/it-assets/unregistered-devices", None).await;
    assert!(!legacy["devices"].as_array().unwrap().iter().any(|d| d["mac"] == "00:07:4D:19:00:26"));
    let (status, answer) = call(&app, &admin, "POST", "/api/hardware/new/00:07:4D:19:00:26/assign", Some(json!({ "area": "snmp", "type": "" }))).await;
    assert_eq!((status, answer["code"].as_str(), answer["area"].as_str()), (StatusCode::CONFLICT, Some("already_registered"), Some("snmp")));
    let (status, answer) = call(&app, &admin, "POST", "/api/hardware/new/00:07:4D:19:00:25/assign", Some(json!({ "area": "iot", "type": "" }))).await;
    assert_eq!((status, answer["detail"].as_str(), answer["area"].as_str()), (StatusCode::CONFLICT, Some("already_registered"), Some("exception")));
    // the scanner and the Autopilot's triage proposals ask the same question
    assert!(omnia_backend_rust::hardware_triage::is_handled_elsewhere(&app.pool, "00:07:4D:19:00:26").await);
    assert!(!omnia_backend_rust::hardware_triage::is_handled_elsewhere(&app.pool, "00:07:4D:19:00:25").await, "the exception row decides");
}

#[tokio::test]
async fn iot_and_ot_use_part_b() {
    let app = app("hwt-iot-ot").await;
    let admin = session_with_user(&app.pool, "admin", "Administrator").await;

    // the window sets the category through part B's route, then sorts the device
    let (status, saved) = call(&app, &admin, "PUT", "/api/iot/devices/00:07:4D:19:00:28/category", Some(json!({ "category": "camera", "is_iot": true }))).await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    let (_, listed) = call(&app, &admin, "GET", "/api/hardware/new?mac=00:07:4D:19:00:28", None).await;
    let item = &listed["items"][0];
    assert_eq!((item["category"].as_str(), item["manual"].as_bool(), item["proposed_area"].as_str()), (Some("camera"), Some(true), Some("iot")), "{listed}");
    let (status, answer) = call(&app, &admin, "POST", "/api/hardware/new/00:07:4D:19:00:28/assign", Some(json!({ "area": "iot", "type": "camera", "name": "cam" }))).await;
    assert_eq!((status, answer["area"].as_str(), answer["id"].is_null()), (StatusCode::OK, Some("iot"), true), "{answer}");

    // a type sent without the PUT is confirmed here
    let (status, answer) = call(&app, &admin, "POST", "/api/hardware/new/00:07:4D:19:00:29/assign", Some(json!({ "area": "iot", "type": "speaker", "name": "" }))).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let manual: (Option<String>, String) = sqlx::query_as("SELECT manual_category, ip FROM iot_devices WHERE UPPER(mac) = '00:07:4D:19:00:29'").fetch_one(&app.pool).await.unwrap();
    assert_eq!(manual, (Some("speaker".into()), "192.0.2.29".into()));

    // OT: the ot_assets entry, its id in the answer
    let (status, answer) = call(&app, &admin, "POST", "/api/hardware/new/00:07:4D:19:00:30/assign", Some(json!({ "area": "ot", "type": "plc", "name": "PLC linea 1" }))).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let row: (i64, String, String) = sqlx::query_as("SELECT id, ip, name FROM ot_assets WHERE mac = '00:07:4D:19:00:30'").fetch_one(&app.pool).await.unwrap();
    assert_eq!((Some(row.0), row.1.as_str(), row.2.as_str()), (answer["id"].as_i64(), "192.0.2.30", "PLC linea 1"));
    let (status, answer) = call(&app, &admin, "POST", "/api/hardware/new/00:07:4D:19:00:27/assign", Some(json!({ "area": "ot", "type": "camera", "name": "x" }))).await;
    assert_eq!((status, answer["code"].as_str()), (StatusCode::UNPROCESSABLE_ENTITY, Some("invalid_type")));

    // all three are off the list and refused a second time
    let (_, list) = call(&app, &admin, "GET", "/api/hardware/new?per_page=500", None).await;
    for (mac, area) in [("00:07:4D:19:00:28", "iot"), ("00:07:4D:19:00:29", "iot"), ("00:07:4D:19:00:30", "ot")] {
        assert!(!ours(&list).contains(&mac.to_string()), "{mac}");
        let (status, answer) = call(&app, &admin, "POST", &format!("/api/hardware/new/{mac}/assign"), Some(json!({ "area": "snmp", "type": "" }))).await;
        // session 4g: the window says where it is ("already among the smart devices (IoT)")
        assert_eq!((status, answer["detail"].as_str(), answer["area"].as_str()), (StatusCode::CONFLICT, Some("already_registered"), Some(area)), "{mac}");
    }
}

#[tokio::test]
async fn refusals_carry_a_fixed_code() {
    let app = app("hwt-refusals").await;
    let admin = session_with_user(&app.pool, "admin", "Administrator").await;
    let cases = [
        ("/api/hardware/new/zz/assign", json!({ "area": "it", "type": "PC Fisso", "name": "x" }), StatusCode::BAD_REQUEST, "invalid_mac"),
        ("/api/hardware/new/00:07:4D:19:00:27/assign", json!({ "area": "garage" }), StatusCode::UNPROCESSABLE_ENTITY, "invalid_area"),
        ("/api/hardware/new/00:07:4D:19:00:27/assign", json!({ "area": "it", "type": "Teapot", "name": "x" }), StatusCode::UNPROCESSABLE_ENTITY, "invalid_type"),
        ("/api/hardware/new/00:07:4D:19:00:27/assign", json!({ "area": "it", "type": "PC Fisso", "name": "" }), StatusCode::UNPROCESSABLE_ENTITY, "name_required"),
        ("/api/hardware/new/00:07:4D:19:00:27/assign", json!({ "area": "it", "type": "PC Fisso", "name": "x", "ip": "999.1.1.1" }), StatusCode::BAD_REQUEST, "invalid_ip"),
        // typed by hand, not on the network and no address given
        ("/api/hardware/new/00:07:4D:19:77:77/assign", json!({ "area": "it", "type": "PC Fisso", "name": "x" }), StatusCode::BAD_REQUEST, "invalid_ip"),
    ];
    for (uri, body, status, code) in cases {
        let (got, answer) = call(&app, &admin, "POST", uri, Some(body)).await;
        assert_eq!((got, answer["code"].as_str(), answer["detail"].as_str(), answer["error"].as_str()), (status, Some(code), Some(code), Some(code)), "{uri}");
    }
    sqlx::query("INSERT INTO Asset_Hardware (Nome, Tipo_Dispositivo, Reparto, MAC_Address, IP_Address) VALUES ('old', 'PC Fisso', 'IT', '00:07:4D:19:00:27', '192.0.2.27')")
        .execute(&app.pool)
        .await
        .unwrap();
    let (status, answer) = call(&app, &admin, "POST", "/api/hardware/new/00:07:4D:19:00:27/assign", Some(json!({ "area": "snmp", "type": "" }))).await;
    assert_eq!((status, answer["code"].as_str(), answer["area"].as_str()), (StatusCode::CONFLICT, Some("already_registered"), Some("inventory")));
}

#[tokio::test]
async fn levels_follow_the_target_area() {
    let app = app("hwt-levels").await;
    let viewer = session_with_user(&app.pool, "viewer", "Viewer").await;
    let worker = session_with_user(&app.pool, "worker", "Worker").await;
    let manager = session_with_user(&app.pool, "manager", "Manager").await;
    let (status, _) = call(&app, &viewer, "GET", "/api/hardware/new", None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "the list is Operational");
    let (status, _) = call(&app, &worker, "GET", "/api/hardware/new", None).await;
    assert_eq!(status, StatusCode::OK);
    let it = json!({ "area": "it", "type": "PC Fisso", "name": "PC", "ip": "192.0.2.150" });
    let (status, _) = call(&app, &worker, "POST", "/api/hardware/new/00:07:4D:19:01:50/assign", Some(it.clone())).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "sorting is Management");
    // a Manager may create inventory devices, not exceptions, SNMP devices, IoT or OT entries (Admin)
    for area in ["exception", "snmp", "iot", "ot"] {
        let body = json!({ "area": area, "type": if area == "ot" { "plc" } else { "" }, "name": "x", "ip": "192.0.2.151" });
        let (status, answer) = call(&app, &manager, "POST", "/api/hardware/new/00:07:4D:19:01:51/assign", Some(body)).await;
        assert_eq!((status, answer["code"].as_str()), (StatusCode::FORBIDDEN, Some("forbidden")), "{area}");
    }
    let (status, answer) = call(&app, &manager, "POST", "/api/hardware/new/00:07:4D:19:01:50/assign", Some(it)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
}
