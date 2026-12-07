// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 4e A: the technical card of an inventory device (`asset_profiles`). The kinds and their
//! fields, the checks of a PUT, manual values that autofill never overwrites, the Cisco sysDescr
//! read from the SNMP device at the same address, the scope (a device of another site is a 404),
//! the levels (read like the inventory, write like editing a device) and the card deleted with
//! its device.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{TestApp, LAN_CLIENT};
use serde_json::{json, Value};
use tower::ServiceExt;

const SWITCH_IP: &str = "10.1.0.5";
const PRINTER_IP: &str = "10.2.0.9";
/// A curated Cisco prefix (`generated_tables::KNOWN_VENDORS`).
const SWITCH_MAC: &str = "00:1A:E8:00:00:05";
const CISCO_DESCR: &str = "Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(7)E4, RELEASE SOFTWARE (fc2)";

async fn exec(app: &TestApp, sql: &str) {
    sqlx::query(sql).execute(&app.pool).await.unwrap_or_else(|e| panic!("{sql}: {e}"));
}

async fn count(app: &TestApp, sql: &str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(&app.pool).await.unwrap_or_else(|e| panic!("{sql}: {e}"))
}

/// Two devices: a Cisco switch (id 1, site X, registered for SNMP without working credentials,
/// seen by a LAN scan) and a printer (id 2, site Y).
async fn app(name: &str) -> TestApp {
    std::env::set_var("OMNIA_TESTING", "1");
    let app = TestApp::new(name).await;
    exec(&app, "DROP TABLE Asset_Hardware").await;
    omnia_backend_rust::schema::init_db(&app.pool).await.unwrap();
    omnia_backend_rust::structure::store::ensure_tables(&app.pool).await.unwrap();
    omnia_backend_rust::snmp::store::ensure_tables(&app.pool).await.unwrap();
    exec(
        &app,
        &format!(
            "INSERT INTO Asset_Hardware (ID, Nome, Tipo_Dispositivo, Reparto, MAC_Address, IP_Address) VALUES \
             (1, 'core-switch', 'Switch', 'IT', '{SWITCH_MAC}', '{SWITCH_IP}'), (2, 'printer-y', 'Stampante', 'IT', 'AA:BB:CC:00:00:09', '{PRINTER_IP}')"
        ),
    )
    .await;
    // registered by an Admin; no community stored, so the poller's last values are used
    exec(
        &app,
        &format!(
            "INSERT INTO snmp_devices (name, ip, version, created_at, sys_descr, sys_name, last_values_json) \
             VALUES ('core', '{SWITCH_IP}', 'v2c', 'x', '{CISCO_DESCR}', 'sw-core', '{{}}')"
        ),
    )
    .await;
    let devices = json!([
        { "ip_address": SWITCH_IP, "hostname": "core-from-scan" },
        { "ip_address": PRINTER_IP, "hostname": "printer-y.lan" },
    ]);
    exec(&app, &format!("INSERT INTO lan_scan_history (subnet, devices_json) VALUES ('10.0.0.0/8', 'not json'), ('10.0.0.0/8', '{devices}')")).await;
    for (site, n) in [("Hannover", 1), ("Milano", 2)] {
        for sql in [
            format!("INSERT INTO structure_sites (id, name, legacy_location, created_at, updated_at) VALUES ({n}, 'Sede {n}', '{site}', 0, 0)"),
            format!("INSERT INTO structure_buildings (id, site_id, name, created_at, updated_at) VALUES ({n}, {n}, 'B', 0, 0)"),
            format!("INSERT INTO structure_floors (id, building_id, name, created_at, updated_at) VALUES ({n}, {n}, 'F', 0, 0)"),
            format!("INSERT INTO structure_zones (id, site_id, floor_id, name, created_at, updated_at) VALUES ({n}, {n}, {n}, 'Z', 0, 0)"),
            format!("INSERT INTO structure_device_zones (kind, device_id, zone_id, assigned_at) VALUES ('hardware', {n}, {n}, 0)"),
        ] {
            exec(&app, &sql).await;
        }
    }
    app
}

async fn user(app: &TestApp, name: &str, role: &str) -> String {
    common::session_with_user(&app.pool, name, role).await
}

async fn local_user(app: &TestApp, name: &str, role: &str, location: &str) -> String {
    sqlx::query("INSERT INTO users (username, password, role, scope, assigned_location, assigned_department) VALUES (?, 'x', ?, 'Local', ?, 'Tutti')")
        .bind(name)
        .bind(role)
        .bind(location)
        .execute(&app.pool)
        .await
        .unwrap();
    omnia_backend_rust::sessions::create(&app.pool, name, role, "10.99.0.7").await.unwrap()
}

async fn send(app: &TestApp, token: &str, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let mut request = Request::builder().method(method).uri(uri).header("cookie", format!("omnia_session={token}"));
    let body = match body {
        Some(json) => {
            request = request.header("content-type", "application/json");
            Body::from(json.to_string())
        }
        None => Body::empty(),
    };
    let response = app.from(LAN_CLIENT).oneshot(request.body(body).unwrap()).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

#[tokio::test]
async fn the_kinds_list_their_fields_without_labels() {
    let app = app("asset-profiles-types").await;
    let viewer = user(&app, "vera", "Viewer").await;
    let (status, body) = send(&app, &viewer, "GET", "/api/asset-types", None).await;
    assert_eq!(status, StatusCode::OK);
    let kinds: Vec<&str> = body.as_array().unwrap().iter().map(|k| k["kind"].as_str().unwrap()).collect();
    assert_eq!(kinds, ["switch", "router", "firewall", "access_point", "printer", "server", "pc", "plc", "ups", "other"]);
    let switch = &body[0]["fields"];
    assert_eq!(switch[0], json!({ "key": "manufacturer", "type": "text", "group": "identity", "auto": true, "max_length": 200 }));
    let keys: Vec<&str> = switch.as_array().unwrap().iter().map(|f| f["key"].as_str().unwrap()).collect();
    assert!(keys.ends_with(&["port_count", "uplinks", "vlans", "stack_members", "poe_budget_w"]), "{keys:?}");
    assert_eq!(body[9]["fields"].as_array().unwrap().len(), 15, "other: the common fields only");
    let ha_role = body[2]["fields"].as_array().unwrap().iter().find(|f| f["key"] == "ha_role").unwrap();
    assert_eq!(ha_role["options"], json!(["standalone", "active", "passive"]));
    assert!(!body.to_string().contains("label"), "labels are translated by the frontend");
}

#[tokio::test]
async fn a_put_is_checked_field_by_field() {
    let app = app("asset-profiles-validation").await;
    let manager = user(&app, "mara", "Manager").await;
    let put = |body: Value| send(&app, &manager, "PUT", "/api/asset-profiles/1", Some(body));
    let cases = [
        (json!({ "kind": "tank", "values": {} }), "unknown_kind", Some("kind"), None),
        (json!({ "kind": "router", "values": { "poe_budget_w": 10 } }), "unknown_field", Some("poe_budget_w"), None),
        (json!({ "kind": "switch", "values": { "rack_unit": 101 } }), "invalid_value", Some("rack_unit"), Some("out_of_range")),
        (json!({ "kind": "switch", "values": { "port_count": "many" } }), "invalid_value", Some("port_count"), Some("not_an_int")),
        (json!({ "kind": "switch", "values": { "warranty_end": "31/12/2027" } }), "invalid_value", Some("warranty_end"), Some("not_a_date")),
        (json!({ "kind": "switch", "values": { "mgmt_ip": "10.0.0" } }), "invalid_value", Some("mgmt_ip"), Some("not_an_ip")),
        (json!({ "kind": "switch", "values": { "serial": "x".repeat(201) } }), "invalid_value", Some("serial"), Some("too_long")),
        (json!({ "kind": "firewall", "values": { "ha_role": "boss" } }), "invalid_value", Some("ha_role"), Some("not_an_option")),
        (json!({ "kind": "switch", "values": ["a"] }), "invalid_body", None, None),
        (json!("switch"), "invalid_body", None, None),
    ];
    for (body, code, field, reason) in cases {
        let (status, answer) = put(body.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(answer["code"], code, "{body}: {answer}");
        assert_eq!(answer["field"].as_str(), field, "{body}");
        assert_eq!(answer["reason"].as_str(), reason, "{body}");
    }
    assert_eq!(count(&app, "SELECT COUNT(*) FROM asset_profiles").await, 0, "nothing saved");

    let (status, card) = put(json!({ "kind": "switch", "values": { "mgmt_ip": "2001:DB8::5", "warranty_end": "2027-12-31", "notes": "<b>x</b>\nline 2", "rack_unit": 12 } })).await;
    assert_eq!(status, StatusCode::OK, "{card}");
    assert_eq!(card["values"], json!({ "mgmt_ip": "2001:db8::5", "warranty_end": "2027-12-31", "notes": "<b>x</b>\nline 2", "rack_unit": 12 }));
    assert_eq!(card["sources"]["notes"], "manual");
    assert_eq!((card["asset_id"].as_i64(), card["kind"].as_str(), card["updated_by"].as_str()), (Some(1), Some("switch"), Some("mara")));
    assert!(card["updated_at"].as_f64().unwrap() > 0.0);

    // the body is the whole card: a key not sent is removed
    let (_, card) = put(json!({ "kind": "switch", "values": { "rack_unit": 12 } })).await;
    assert_eq!((card["values"].clone(), card["sources"].clone()), (json!({ "rack_unit": 12 }), json!({ "rack_unit": "manual" })));

    for missing in ["/api/asset-profiles/999", "/api/asset-profiles/abc"] {
        let (status, body) = send(&app, &manager, "GET", missing, None).await;
        assert_eq!((status, body["detail"].as_str()), (StatusCode::NOT_FOUND, Some("Asset not found.")), "{missing}");
        let (status, _) = send(&app, &manager, "PUT", missing, Some(json!({ "kind": "switch", "values": {} }))).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{missing}");
    }
    let audit = std::fs::read_to_string(app.root.join("logs/security_audit.log")).unwrap_or_default();
    let line = audit.lines().rev().find(|l| l.contains("[ASSET_PROFILE_UPDATED]")).unwrap_or_default();
    assert!(line.contains("asset ID=1") && line.contains("'mara'") && line.contains("rack_unit"), "{audit}");
    assert!(!audit.contains("<b>x</b>"), "values are not written to the audit log");
}

#[tokio::test]
async fn autofill_reads_snmp_and_the_scan_and_never_overwrites_a_manual_value() {
    let app = app("asset-profiles-autofill").await;
    let manager = user(&app, "mara", "Manager").await;

    let (status, card) = send(&app, &manager, "GET", "/api/asset-profiles/1", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(card, json!({ "asset_id": 1, "kind": null, "suggested_kind": "switch", "values": {}, "sources": {}, "updated_at": null, "updated_by": null }));

    let (status, _) = send(&app, &manager, "PUT", "/api/asset-profiles/1", Some(json!({ "kind": "switch", "values": { "model": "Typed by hand", "port_count": 52 } }))).await;
    assert_eq!(status, StatusCode::OK);
    let (status, card) = send(&app, &manager, "POST", "/api/asset-profiles/1/autofill", None).await;
    assert_eq!(status, StatusCode::OK, "{card}");
    // no working credentials: the poller's last sysDescr and sysName are used, and the answer says so
    assert_eq!((card["snmp"].as_str(), card["snmp_error"].as_str()), (Some("failed"), Some("credentials_error")));
    assert_eq!(
        card["values"],
        json!({ "manufacturer": "Cisco", "firmware": "IOS 15.2(7)E4", "hostname": "sw-core", "mgmt_ip": SWITCH_IP, "model": "Typed by hand", "port_count": 52 })
    );
    assert_eq!(
        card["sources"],
        json!({ "manufacturer": "snmp", "firmware": "snmp", "hostname": "snmp", "mgmt_ip": "scan", "model": "manual", "port_count": "manual" })
    );
    let mut filled: Vec<&str> = card["filled"].as_array().unwrap().iter().map(|k| k.as_str().unwrap()).collect();
    filled.sort_unstable();
    assert_eq!(filled, ["firmware", "hostname", "manufacturer", "mgmt_ip"]);

    // saving the form unchanged keeps the automatic sources; clearing the model lets autofill fill it
    let values = json!({ "manufacturer": "Cisco", "firmware": "IOS 15.2(7)E4", "hostname": "sw-core", "mgmt_ip": SWITCH_IP, "port_count": 52 });
    let (_, card) = send(&app, &manager, "PUT", "/api/asset-profiles/1", Some(json!({ "kind": "switch", "values": values }))).await;
    assert_eq!((card["sources"]["firmware"].as_str(), card["values"].get("model")), (Some("snmp"), None));
    let (_, card) = send(&app, &manager, "POST", "/api/asset-profiles/1/autofill", None).await;
    assert_eq!((card["values"]["model"].as_str(), card["sources"]["model"].as_str()), (Some("C2960X"), Some("snmp")));
    assert_eq!(card["filled"], json!(["model"]));
    let (_, card) = send(&app, &manager, "POST", "/api/asset-profiles/1/autofill", None).await;
    assert_eq!(card["filled"], json!([]), "nothing new");

    // a typed hostname wins over sysName from then on
    let mut values = card["values"].clone();
    values["hostname"] = json!("core-1");
    send(&app, &manager, "PUT", "/api/asset-profiles/1", Some(json!({ "kind": "switch", "values": values }))).await;
    let (_, card) = send(&app, &manager, "POST", "/api/asset-profiles/1/autofill", None).await;
    assert_eq!((card["values"]["hostname"].as_str(), card["sources"]["hostname"].as_str()), (Some("core-1"), Some("manual")));

    // no SNMP device at the printer's address: the scan fills what it can, nothing is invented
    let (status, card) = send(&app, &manager, "POST", "/api/asset-profiles/2/autofill", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!((card["snmp"].as_str(), card.get("snmp_error")), (Some("not_configured"), None));
    assert_eq!(card["kind"], "printer", "the suggested kind when there was no card");
    assert_eq!(card["values"], json!({ "mgmt_ip": PRINTER_IP, "hostname": "printer-y.lan" }));
    assert_eq!(card["sources"], json!({ "mgmt_ip": "scan", "hostname": "scan" }));
    let audit = std::fs::read_to_string(app.root.join("logs/security_audit.log")).unwrap_or_default();
    assert!(audit.contains("[ASSET_PROFILE_AUTOFILLED]"), "{audit}");
}

#[tokio::test]
async fn the_mac_vendor_names_the_maker_when_snmp_does_not() {
    let app = app("asset-profiles-vendor").await;
    exec(&app, "DELETE FROM snmp_devices").await;
    let manager = user(&app, "mara", "Manager").await;
    let (_, card) = send(&app, &manager, "POST", "/api/asset-profiles/1/autofill", None).await;
    assert_eq!((card["values"]["manufacturer"].as_str(), card["sources"]["manufacturer"].as_str()), (Some("Cisco Systems (Access Point)"), Some("scan")));
    assert_eq!(card["values"]["hostname"], "core-from-scan");
}

#[tokio::test]
async fn reads_need_the_read_level_and_writes_the_management_level() {
    let app = app("asset-profiles-levels").await;
    let viewer = user(&app, "vera", "Viewer").await;
    let worker = user(&app, "mario", "Worker").await;
    let manager = user(&app, "mara", "Manager").await;
    assert_eq!(send(&app, &viewer, "GET", "/api/asset-profiles/1", None).await.0, StatusCode::OK);
    assert_eq!(send(&app, &viewer, "GET", "/api/asset-profiles/lifecycle", None).await.0, StatusCode::OK);
    let body = json!({ "kind": "switch", "values": {} });
    for token in [&viewer, &worker] {
        assert_eq!(send(&app, token, "PUT", "/api/asset-profiles/1", Some(body.clone())).await.0, StatusCode::FORBIDDEN);
        assert_eq!(send(&app, token, "POST", "/api/asset-profiles/1/autofill", None).await.0, StatusCode::FORBIDDEN);
    }
    assert_eq!(count(&app, "SELECT COUNT(*) FROM asset_profiles").await, 0);
    assert_eq!(send(&app, &manager, "PUT", "/api/asset-profiles/1", Some(body)).await.0, StatusCode::OK);
}

#[tokio::test]
async fn a_device_of_another_site_has_no_card_for_a_local_user() {
    let app = app("asset-profiles-scope").await;
    let admin = user(&app, "ada", "Administrator").await;
    for id in [1, 2] {
        let body = json!({ "kind": "other", "values": { "warranty_end": format!("2027-0{id}-01"), "end_of_support": "2030-01-01" } });
        assert_eq!(send(&app, &admin, "PUT", &format!("/api/asset-profiles/{id}"), Some(body)).await.0, StatusCode::OK);
    }
    let local = local_user(&app, "lena", "Manager", "Hannover").await;
    assert_eq!(send(&app, &local, "GET", "/api/asset-profiles/1", None).await.0, StatusCode::OK);
    assert_eq!(send(&app, &local, "GET", "/api/asset-types", None).await.0, StatusCode::OK);
    for (method, uri, body) in [
        ("GET", "/api/asset-profiles/2", None),
        ("PUT", "/api/asset-profiles/2", Some(json!({ "kind": "printer", "values": {} }))),
        ("POST", "/api/asset-profiles/2/autofill", None),
    ] {
        let (status, answer) = send(&app, &local, method, uri, body).await;
        assert_eq!((status, answer["detail"].as_str()), (StatusCode::NOT_FOUND, Some("Asset not found.")), "{method} {uri}");
    }
    let card_2: String = sqlx::query_scalar("SELECT kind FROM asset_profiles WHERE asset_id = 2").fetch_one(&app.pool).await.unwrap();
    assert_eq!(card_2, "other", "untouched");

    // the lifecycle list: one row per card, cut to the scope
    let (status, list) = send(&app, &admin, "GET", "/api/asset-profiles/lifecycle", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        list,
        json!([
            { "asset_id": 1, "warranty_end": "2027-01-01", "end_of_support": "2030-01-01" },
            { "asset_id": 2, "warranty_end": "2027-02-01", "end_of_support": "2030-01-01" },
        ])
    );
    let (_, list) = send(&app, &local, "GET", "/api/asset-profiles/lifecycle", None).await;
    assert_eq!(list, json!([{ "asset_id": 1, "warranty_end": "2027-01-01", "end_of_support": "2030-01-01" }]));
    // a card without those dates is listed with nulls
    send(&app, &admin, "PUT", "/api/asset-profiles/1", Some(json!({ "kind": "switch", "values": {} }))).await;
    let (_, list) = send(&app, &local, "GET", "/api/asset-profiles/lifecycle", None).await;
    assert_eq!(list, json!([{ "asset_id": 1, "warranty_end": null, "end_of_support": null }]));
}

#[tokio::test]
async fn deleting_a_device_deletes_its_card_only() {
    let app = app("asset-profiles-delete").await;
    let manager = user(&app, "mara", "Manager").await;
    for id in [1, 2] {
        send(&app, &manager, "PUT", &format!("/api/asset-profiles/{id}"), Some(json!({ "kind": "other", "values": { "owner": "IT" } }))).await;
    }
    let (status, _) = send(&app, &manager, "DELETE", "/api/it-assets/devices/1", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(count(&app, "SELECT COUNT(*) FROM asset_profiles WHERE asset_id = 1").await, 0);
    assert_eq!(count(&app, "SELECT COUNT(*) FROM asset_profiles WHERE asset_id = 2").await, 1, "the other card stays");
    let audit = std::fs::read_to_string(app.root.join("logs/security_audit.log")).unwrap_or_default();
    assert!(audit.lines().any(|l| l.contains("[ASSET_DELETED]") && l.contains("1 technical card(s) removed")), "{audit}");
    let (status, _) = send(&app, &manager, "GET", "/api/asset-profiles/1", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}
