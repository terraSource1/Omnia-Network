// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! A person's verdict on a device and the OT create function (session 19h, part B): the manual
//! category survives a new classification run, DELETE returns to the classifier's verdict, a MAC
//! the classifier never saw can be confirmed, the refusals and levels, and a discovered device
//! added to the OT inventory without the industrial-network rule blocking it.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{session_with_user, TestApp, LAN_CLIENT};
use omnia_backend_rust::iot::{classify, db, manual};
use omnia_backend_rust::ot_assets::{self, DiscoveredDevice, OtAdded};
use serde_json::{json, Value};
use tower::ServiceExt;

const PRINTER: &str = "AA:BB:CC:00:00:01";
const UNSEEN: &str = "AA:BB:CC:00:00:02";
const HAND: &str = "AA:BB:CC:00:00:03";

async fn app(name: &str) -> TestApp {
    let app = TestApp::new(name).await;
    sqlx::query("DROP TABLE Asset_Hardware").execute(&app.pool).await.unwrap();
    omnia_backend_rust::schema::init_db(&app.pool).await.unwrap();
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

fn category_path(mac: &str) -> String {
    format!("/api/iot/devices/{mac}/category")
}

async fn stored(app: &TestApp, mac: &str) -> (String, bool, Option<String>, Option<String>) {
    sqlx::query_as("SELECT category, is_iot, manual_category, auto_category FROM iot_devices WHERE mac = ?").bind(mac).fetch_one(&app.pool).await.unwrap()
}

#[tokio::test]
async fn a_manual_category_survives_the_classifier_and_delete_restores_its_verdict() {
    let app = app("iot-manual-survives").await;
    db::record_observation(&app.pool, PRINTER, "10.40.0.20", "upnp", "model_name", "LaserJet Pro M404").await.unwrap();
    classify::classify_all(&app.pool).await.unwrap();
    assert_eq!(stored(&app, PRINTER).await.0, "printer");

    let admin = session_with_user(&app.pool, "boss", "Administrator").await;
    let (status, body) = call(&app, &admin, "PUT", &category_path("aa-bb-cc-00-00-01"), Some(json!({ "category": "camera", "is_iot": true }))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body, json!({ "status": "saved", "category": "camera", "is_iot": true, "manual": true }));
    assert_eq!(stored(&app, PRINTER).await, ("camera".into(), true, Some("camera".into()), Some("printer".into())));

    // a new run keeps writing the classifier's verdict, never over the person's
    db::record_observation(&app.pool, PRINTER, "10.40.0.21", "upnp", "manufacturer", "HP").await.unwrap();
    classify::classify_all(&app.pool).await.unwrap();
    assert_eq!(stored(&app, PRINTER).await, ("camera".into(), true, Some("camera".into()), Some("printer".into())));
    let ip: String = sqlx::query_scalar("SELECT ip FROM iot_devices WHERE mac = ?").bind(PRINTER).fetch_one(&app.pool).await.unwrap();
    assert_eq!(ip, "10.40.0.21", "the classifier still updates the rest of the row");

    // the answers show the verdict in force and the classifier's beside it
    let (status, body) = call(&app, &admin, "GET", &format!("/api/iot/devices/{PRINTER}"), None).await;
    assert_eq!(status, StatusCode::OK);
    let device = &body["device"];
    assert_eq!((device["category"].as_str(), device["is_iot"].as_bool(), device["manual"].as_bool()), (Some("camera"), Some(true), Some(true)));
    assert_eq!((device["auto_category"].as_str(), device["auto_is_iot"].as_bool(), device["manual_by"].as_str()), (Some("printer"), Some(false), Some("boss")));
    let (_, list) = call(&app, &admin, "GET", "/api/iot/devices", None).await;
    assert_eq!(list["devices"][0]["manual"], true);
    let v = manual::verdict(&app.pool, PRINTER).await.unwrap().unwrap();
    assert_eq!((v.category.as_str(), v.manual, v.auto_category.as_str()), ("camera", true, "printer"));

    // DELETE: back to the classifier's verdict, and the classifier's next run decides again
    let (status, body) = call(&app, &admin, "DELETE", &category_path(PRINTER), None).await;
    assert_eq!((status, body), (StatusCode::OK, json!({ "status": "reset" })));
    assert_eq!(stored(&app, PRINTER).await, ("printer".into(), false, None, Some("printer".into())));
    let (_, body) = call(&app, &admin, "GET", &format!("/api/iot/devices/{PRINTER}"), None).await;
    assert_eq!((body["device"]["manual"].as_bool(), body["device"]["manual_by"].clone()), (Some(false), Value::Null));
    classify::classify_all(&app.pool).await.unwrap();
    assert_eq!(stored(&app, PRINTER).await.0, "printer");
    // a reset without a manual verdict changes nothing
    assert_eq!(call(&app, &admin, "DELETE", &category_path(PRINTER), None).await.0, StatusCode::OK);
    assert_eq!(stored(&app, PRINTER).await.0, "printer");
}

#[tokio::test]
async fn a_device_the_classifier_never_saw_can_be_confirmed() {
    let app = app("iot-manual-unseen").await;
    // only in the last scan, with nothing that classifies it
    let scan = json!([{ "ip_address": "10.40.0.50", "mac_address": UNSEEN, "vendor": "Acme", "hostname": "box" }]);
    sqlx::query("INSERT INTO lan_scan_history (subnet, devices_json) VALUES ('10.40.0.0/24', ?)").bind(scan.to_string()).execute(&app.pool).await.unwrap();
    let admin = session_with_user(&app.pool, "boss", "Administrator").await;

    let (status, body) = call(&app, &admin, "PUT", &category_path(UNSEEN), Some(json!({ "category": "nas", "is_iot": false }))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let row: (String, String, bool, String, Option<String>) =
        sqlx::query_as("SELECT ip, category, is_iot, auto_category, last_classified FROM iot_devices WHERE mac = ?").bind(UNSEEN).fetch_one(&app.pool).await.unwrap();
    assert_eq!(row, ("10.40.0.50".into(), "nas".into(), false, "unknown".into(), None), "the address comes from the last scan");

    // reset of a row the classifier never classified: it goes, like before the confirmation
    let (status, _) = call(&app, &admin, "DELETE", &category_path(UNSEEN), None).await;
    assert_eq!(status, StatusCode::OK);
    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM iot_devices WHERE mac = ?").bind(UNSEEN).fetch_one(&app.pool).await.unwrap();
    assert_eq!(left, 0);
    let (status, body) = call(&app, &admin, "DELETE", &category_path(UNSEEN), None).await;
    assert_eq!((status, body["code"].as_str()), (StatusCode::NOT_FOUND, Some("not_found")));
    // typed by hand: the address comes with the body
    let saved = manual::confirm(&app.pool, HAND, Some("10.40.0.60"), "camera", true, "boss").await.unwrap();
    assert!(saved.created);
    assert_eq!(stored(&app, HAND).await.0, "camera");
    // a later classification keeps the person's verdict and adds its own
    db::record_observation(&app.pool, HAND, "10.40.0.60", "upnp", "model_name", "LaserJet Pro").await.unwrap();
    classify::classify_all(&app.pool).await.unwrap();
    assert_eq!(stored(&app, HAND).await, ("camera".into(), true, Some("camera".into()), Some("printer".into())));

    // the classified one is kept with its own verdict
    assert_eq!(manual::reset(&app.pool, HAND).await.unwrap(), manual::Reset::Restored);
    assert_eq!(stored(&app, HAND).await.0, "printer");
}

#[tokio::test]
async fn refusals_and_levels() {
    let app = app("iot-manual-refusals").await;
    let admin = session_with_user(&app.pool, "boss", "Administrator").await;
    for (path, body, code) in [
        (category_path("nope"), json!({ "category": "camera", "is_iot": true }), "invalid_mac"),
        (category_path("00:00:00:00:00:00"), json!({ "category": "camera", "is_iot": true }), "invalid_mac"),
        (category_path(UNSEEN), json!({ "category": "toaster", "is_iot": true }), "invalid_category"),
        (category_path(UNSEEN), json!({ "category": "camera" }), "invalid_is_iot"),
        (category_path(UNSEEN), json!({ "category": "industrial", "is_iot": true }), "category_not_iot"),
        (category_path(UNSEEN), json!({ "category": "medical", "is_iot": true }), "category_not_iot"),
        (category_path(UNSEEN), json!({ "category": "camera", "is_iot": true, "ip": "10.0.0.999" }), "invalid_ip"),
        (category_path(UNSEEN), json!(["camera"]), "invalid_json"),
    ] {
        let (status, answer) = call(&app, &admin, "PUT", &path, Some(body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{code}");
        assert_eq!(answer, json!({ "detail": code, "code": code, "error": code }));
    }
    let (status, body) = call(&app, &admin, "DELETE", &category_path("nope"), None).await;
    assert_eq!((status, body["code"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_mac")));
    let (status, body) = call(&app, &admin, "DELETE", &category_path(UNSEEN), None).await;
    assert_eq!((status, body["code"].as_str()), (StatusCode::NOT_FOUND, Some("not_found")), "nothing stored yet");
    let none: Option<String> = sqlx::query_scalar("SELECT name FROM sqlite_master WHERE name = 'iot_devices'").fetch_optional(&app.pool).await.unwrap();
    assert!(none.is_none(), "a refusal creates nothing");

    // Admin only, like every other IoT write
    for role in ["Viewer", "Worker", "Manager"] {
        let token = session_with_user(&app.pool, &role.to_lowercase(), role).await;
        let (status, _) = call(&app, &token, "PUT", &category_path(UNSEEN), Some(json!({ "category": "camera", "is_iot": true }))).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{role}");
        assert_eq!(call(&app, &token, "DELETE", &category_path(UNSEEN), None).await.0, StatusCode::FORBIDDEN, "{role}");
    }
    let manager = session_with_user(&app.pool, "it", "IT Manager").await;
    assert_eq!(call(&app, &manager, "PUT", &category_path(UNSEEN), Some(json!({ "category": "logistics", "is_iot": false }))).await.0, StatusCode::OK);
}

#[tokio::test]
async fn a_discovered_device_is_added_to_the_ot_inventory_without_the_network_rule() {
    let app = app("iot-manual-ot").await;
    // no industrial network declared, not classified at all: a person's choice is enough
    let device = DiscoveredDevice { ip: "10.40.0.70", mac: "aa-bb-cc-00-00-07", vendor: "Siemens\u{202e}", name: "Press 3\u{0}", kind: "plc", ..Default::default() };
    let added = ot_assets::add_discovered(&app.pool, &device, ot_assets::SOURCE_TRIAGE).await.unwrap();
    let OtAdded::Created(id) = added else { panic!("{added:?}") };
    let row: (String, String, String, String, String, String, i64) =
        sqlx::query_as("SELECT mac, name, brand, kind, role, source, confirmed FROM ot_assets WHERE id = ?").bind(id).fetch_one(&app.pool).await.unwrap();
    assert_eq!(row, ("AA:BB:CC:00:00:07".into(), "Press 3".into(), "Siemens".into(), "plc".into(), "device".into(), "triage".into(), 0), "cleaned, never confirmed by itself");
    assert_eq!(ot_assets::add_discovered(&app.pool, &device, ot_assets::SOURCE_TRIAGE).await.unwrap(), OtAdded::Existing(id));

    // an endpoint the flows found first keeps what it has and gets the empty fields filled in
    let flow = omnia_backend_rust::flow_collector::aggregate::OtSighting {
        ip: "10.40.0.71".parse().unwrap(),
        protocol: omnia_backend_rust::flow_collector::aggregate::OtProtocol::ModbusTcp,
        server: true,
        bytes: 10,
    };
    ot_assets::note_sightings(&app.pool, &[flow], false).await.unwrap();
    let plc = DiscoveredDevice { ip: "10.40.0.71", mac: "AA:BB:CC:00:00:08", vendor: "WAGO", model: "750-8212", kind: "plc", ..Default::default() };
    let OtAdded::Existing(existing) = ot_assets::add_discovered(&app.pool, &plc, ot_assets::SOURCE_TRIAGE).await.unwrap() else { panic!("listed already") };
    let row: (String, String, String, String, String) =
        sqlx::query_as("SELECT mac, name, protocols, kind, source FROM ot_assets WHERE id = ?").bind(existing).fetch_one(&app.pool).await.unwrap();
    assert_eq!(row, ("AA:BB:CC:00:00:08".into(), "WAGO 750-8212".into(), "modbus_tcp".into(), "plc".into(), "flow".into()));

    for (bad, code) in [(DiscoveredDevice { ip: "nope", ..plc.clone() }, "invalid_ip"), (DiscoveredDevice { mac: "x", ..plc.clone() }, "invalid_mac")] {
        assert_eq!(ot_assets::add_discovered(&app.pool, &bad, ot_assets::SOURCE_TRIAGE).await.unwrap_err().code(), code);
    }

    let admin = session_with_user(&app.pool, "boss", "Administrator").await;
    let (status, body) = call(&app, &admin, "GET", "/api/ot/assets", None).await;
    assert_eq!(status, StatusCode::OK);
    let kinds: Vec<&str> = body["assets"].as_array().unwrap().iter().filter_map(|a| a["kind"].as_str()).collect();
    assert_eq!(kinds, ["plc", "plc"]);
}
