// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 19b, part A: the hospital template (idempotent apply with true counts), the rooms of a
//! department and the placement rule of a device (the sensitive networks are in sensitive_networks.rs).

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{session_with_user, TestApp, LAN_CLIENT};
use serde_json::{json, Value};
use tower::ServiceExt;

const EXTRA_SCHEMA: &[&str] = &[
    "CREATE TABLE Settori_Aziendali (ID INTEGER PRIMARY KEY AUTOINCREMENT, Nome TEXT NOT NULL UNIQUE, Codice TEXT, \
     Tipo TEXT DEFAULT 'Staplergang', Descrizione TEXT, Icona TEXT DEFAULT '🚜', tenant_id TEXT DEFAULT 'default', \
     facility_type TEXT DEFAULT 'universal', created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)",
    "CREATE TABLE departments (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE NOT NULL)",
];

async fn app(name: &str) -> TestApp {
    let app = TestApp::new(name).await;
    for statement in EXTRA_SCHEMA {
        sqlx::query(statement).execute(&app.pool).await.unwrap();
    }
    app
}

async fn call(app: &TestApp, token: &str, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let builder = Request::builder().method(method).uri(uri).header("cookie", format!("omnia_session={token}"));
    let request = match body {
        Some(b) => builder.header("content-type", "application/json").body(Body::from(b.to_string())).unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    };
    let response = app.from(LAN_CLIENT).oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 22).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

async fn count(app: &TestApp, sql: &str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(&app.pool).await.unwrap()
}

#[tokio::test]
async fn template_apply_is_idempotent_with_true_counts() {
    let app = app("hosp-apply").await;
    let admin = session_with_user(&app.pool, "boss", "Administrator").await;
    let worker = session_with_user(&app.pool, "nurse", "Worker").await;

    let (status, template) = call(&app, &worker, "GET", "/api/fleet/vertical-presets/hospital/template?lang=de", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(template["areas"].as_array().unwrap().len(), 7);
    let first = &template["areas"][0]["departments"][0];
    assert_eq!(first["key"], "er");
    let er_rooms = first["rooms"].as_array().unwrap().len() as i64;

    // a department already there by name keeps its name and is not duplicated
    sqlx::query("INSERT INTO Settori_Aziendali (Nome, Codice) VALUES ('Radiologie', 'RX-OLD')").execute(&app.pool).await.unwrap();
    let ask = json!({ "lang": "de", "departments": ["er", "radiology", "er"], "rooms": true });
    let (status, body) = call(&app, &admin, "POST", "/api/fleet/vertical-presets/hospital/apply", Some(ask.clone())).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["sectors_created"], 1);
    assert_eq!(body["sectors_existing"], 1);
    let rooms_first = body["rooms_created"].as_i64().unwrap();
    assert!(rooms_first > er_rooms, "rooms of both departments: {rooms_first}");
    assert_eq!(count(&app, "SELECT COUNT(*) FROM sector_rooms").await, rooms_first);
    assert_eq!(count(&app, "SELECT COUNT(*) FROM Settori_Aziendali").await, 2);
    let (code, area): (String, String) = sqlx::query_as("SELECT Codice, area FROM Settori_Aziendali WHERE Nome = 'Notaufnahme / Triage'")
        .fetch_one(&app.pool)
        .await
        .expect("the new department in German");
    assert_eq!((code.as_str(), area.as_str()), ("ER", "emergency"));
    let old: (String, String) = sqlx::query_as("SELECT Codice, area FROM Settori_Aziendali WHERE Nome = 'Radiologie'").fetch_one(&app.pool).await.unwrap();
    assert_eq!(old, ("RX-OLD".to_string(), "diagnostics".to_string()), "kept as it was, area filled in");
    assert_eq!(count(&app, "SELECT COUNT(*) FROM Asset_Hardware").await, 0, "no device is created");

    // the same apply again creates nothing and says so
    let (status, again) = call(&app, &admin, "POST", "/api/fleet/vertical-presets/hospital/apply", Some(ask)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!((again["sectors_created"].as_i64(), again["sectors_existing"].as_i64(), again["rooms_created"].as_i64()), (Some(0), Some(2), Some(0)));
    assert_eq!(count(&app, "SELECT COUNT(*) FROM sector_rooms").await, rooms_first);
    assert_eq!(count(&app, "SELECT COUNT(*) FROM departments").await, 2);

    // refusals
    for (ask, code) in [
        (json!({ "lang": "de", "departments": [] }), "no_departments"),
        (json!({ "lang": "de", "departments": ["nope"] }), "unknown_department"),
        (json!({ "lang": "xx", "departments": ["er"] }), "invalid_lang"),
        (json!({ "departments": ["er"], "rooms": "yes" }), "invalid_input"),
    ] {
        let (status, body) = call(&app, &admin, "POST", "/api/fleet/vertical-presets/hospital/apply", Some(ask)).await;
        assert_eq!((status, body["code"].as_str()), (StatusCode::BAD_REQUEST, Some(code)));
    }
    let (status, _) = call(&app, &worker, "POST", "/api/fleet/vertical-presets/hospital/apply", Some(json!({ "departments": ["icu"] }))).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "a Worker cannot apply the template");
}

#[tokio::test]
async fn rooms_crud_and_device_placement() {
    let app = app("hosp-rooms").await;
    let admin = session_with_user(&app.pool, "boss", "Administrator").await;
    let manager = session_with_user(&app.pool, "head", "Manager").await;
    let worker = session_with_user(&app.pool, "nurse", "Worker").await;
    sqlx::query("INSERT INTO Settori_Aziendali (Nome, Codice) VALUES ('Cardiologia', 'CARDIO'), ('Radiologia', 'RX')").execute(&app.pool).await.unwrap();
    sqlx::query("INSERT INTO Asset_Hardware (ID, Nome, Reparto, IP_Address, MAC_Address) VALUES (7, 'Monitor', 'cardiologia', '10.0.0.7', 'AA:BB:CC:00:00:07')")
        .execute(&app.pool)
        .await
        .unwrap();

    // create, duplicate (any case), invalid names, Worker refused
    let (status, body) = call(&app, &manager, "POST", "/api/fleet/sectors/1/rooms", Some(json!({ "name": "  Box 1 " }))).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let box1 = body["id"].as_i64().unwrap();
    let (status, body) = call(&app, &manager, "POST", "/api/fleet/sectors/1/rooms", Some(json!({ "name": "box 1" }))).await;
    assert_eq!((status, body["code"].as_str()), (StatusCode::CONFLICT, Some("duplicate")));
    for bad in [json!({ "name": "" }), json!({ "name": "x".repeat(81) }), json!({})] {
        let (status, _) = call(&app, &manager, "POST", "/api/fleet/sectors/1/rooms", Some(bad)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    let (status, _) = call(&app, &worker, "POST", "/api/fleet/sectors/1/rooms", Some(json!({ "name": "Box 9" }))).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "a Worker cannot add rooms");
    let (status, _) = call(&app, &worker, "DELETE", &format!("/api/fleet/sector-rooms/{box1}"), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "a Worker cannot delete rooms");
    let (status, _) = call(&app, &manager, "POST", "/api/fleet/sectors/999/rooms", Some(json!({ "name": "Box" }))).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (_, body) = call(&app, &admin, "POST", "/api/fleet/sectors/2/rooms", Some(json!({ "name": "Sala TAC" }))).await;
    let tac = body["id"].as_i64().unwrap();

    // rename, then list (a Worker can read)
    let (status, _) = call(&app, &manager, "PUT", &format!("/api/fleet/sector-rooms/{box1}"), Some(json!({ "name": "Box 1 bis" }))).await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = call(&app, &worker, "GET", "/api/fleet/sectors/1/rooms", None).await;
    assert_eq!(status, StatusCode::OK);
    let names: Vec<&str> = body["rooms"].as_array().unwrap().iter().filter_map(|r| r["name"].as_str()).collect();
    assert_eq!(names, ["Box 1 bis"]);

    // placement: only a room of the device's own department
    let (status, body) = call(&app, &manager, "PUT", "/api/it-assets/devices/AA:BB:CC:00:00:07/room", Some(json!({ "room_id": tac }))).await;
    assert_eq!((status, body["code"].as_str()), (StatusCode::BAD_REQUEST, Some("room_not_in_department")));
    let (status, body) = call(&app, &manager, "PUT", "/api/it-assets/devices/AA:BB:CC:00:00:07/room", Some(json!({ "room_id": 4242 }))).await;
    assert_eq!((status, body["code"].as_str()), (StatusCode::NOT_FOUND, Some("room_not_found")));
    let (status, body) = call(&app, &manager, "PUT", "/api/it-assets/devices/AA:BB:CC:00:00:07/room", Some(json!({ "room_id": box1 }))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["id"], 7, "the device id, for the biomedical card");
    let (status, _) = call(&app, &worker, "PUT", "/api/it-assets/devices/7/room", Some(json!({ "room_id": null }))).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "a Worker cannot move devices");
    sqlx::query("INSERT INTO biomed_assets (name, sector_id, room_id, created_at, updated_at) VALUES ('Pump', 1, ?, 'now', 'now')")
        .bind(box1)
        .execute(&app.pool)
        .await
        .unwrap();

    // deleting the room leaves the device and the product in the department, without a room
    let (status, _) = call(&app, &manager, "DELETE", &format!("/api/fleet/sector-rooms/{box1}"), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(count(&app, "SELECT COUNT(*) FROM Asset_Hardware WHERE ID = 7 AND room_id IS NULL AND Reparto = 'cardiologia'").await, 1);
    assert_eq!(count(&app, "SELECT COUNT(*) FROM biomed_assets WHERE room_id IS NULL AND sector_id = 1").await, 1);
    assert_eq!(count(&app, "SELECT COUNT(*) FROM sector_rooms").await, 1);
    let (status, _) = call(&app, &manager, "DELETE", &format!("/api/fleet/sector-rooms/{box1}"), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}
