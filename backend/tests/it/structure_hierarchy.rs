// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Places and rooms over HTTP (sessions 10 A, 4p): Admin builds places, Management (not
//! restricted to a site) builds rooms and places devices, other roles cannot write, and every read
//! answers within the caller's scope (a Local user of one site never sees another site's rooms or
//! devices).

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::sessions;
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

async fn created(app: &TestApp, token: &str, uri: &str, body: Value) -> i64 {
    let response = send(app, token, "POST", uri, Some(body)).await;
    assert_eq!(response.status(), StatusCode::CREATED, "{uri}");
    json_body(response).await["id"].as_i64().unwrap()
}

async fn device(app: &TestApp, id: i64, name: &str, department: &str) {
    sqlx::query("INSERT INTO Asset_Hardware (ID, Nome, Reparto, Tipo_Dispositivo, IP_Address, MAC_Address, Stato_Connessione) VALUES (?, ?, ?, 'PC', '10.0.0.1', ?, 'Connesso')")
        .bind(id)
        .bind(name)
        .bind(department)
        .bind(format!("AA:00:{id}"))
        .execute(&app.pool)
        .await
        .unwrap();
}

/// Two sites (Hannover mapped from "HAN", Berlin), one room each, one device placed in each.
async fn build(app: &TestApp, admin: &str) -> (i64, i64) {
    sqlx::query("ALTER TABLE Asset_Hardware ADD COLUMN Stato_Connessione TEXT").execute(&app.pool).await.unwrap();
    let mut zones = Vec::new();
    for (site, legacy) in [("Hannover", "HAN"), ("Berlin", "")] {
        let s = created(app, admin, "/api/structure/sites", json!({ "name": site, "legacy_location": legacy })).await;
        zones.push(created(app, admin, &format!("/api/structure/sites/{s}/zones"), json!({ "name": "Zone", "label": "Hall · Ground", "department": "" })).await);
    }
    device(app, 1, "han-pc", "Logistica").await;
    device(app, 2, "berlin-pc", "Logistica").await;
    for (id, zone) in [(1, zones[0]), (2, zones[1])] {
        let response = send(app, admin, "PUT", &format!("/api/structure/devices/hardware/{id}"), Some(json!({ "zone_id": zone }))).await;
        assert_eq!(response.status(), StatusCode::OK);
    }
    (zones[0], zones[1])
}

async fn code(response: Response) -> (StatusCode, Value) {
    let status = response.status();
    (status, json_body(response).await["code"].clone())
}

#[tokio::test]
async fn admin_builds_places_managers_rooms_and_others_cannot_write() {
    let app = TestApp::new("structure-admin").await;
    let admin = user(&app, "boss", "Administrator", "Global", "Hannover", "").await;
    let (han_zone, berlin_zone) = build(&app, &admin).await;

    let tree = json_body(send(&app, &admin, "GET", "/api/structure/tree", None).await).await;
    assert_eq!(tree["sites"].as_array().unwrap().len(), 2);
    assert_eq!(tree["counts"]["total"], 2);
    assert_eq!(tree["status"], "ok");
    assert_eq!(tree["unassigned"]["total"], 0);
    assert_eq!(tree["sites"][0]["zones"][0]["label"], "Hall · Ground");
    assert!(tree["sites"][0].get("buildings").is_none() && tree["sedi_without_place"].is_array(), "{tree}");
    assert_eq!(tree["pending_departments"], Value::Null);

    // duplicates, bad input, rooms and unknown parents are refused with fixed codes
    let dup = send(&app, &admin, "POST", "/api/structure/sites", Some(json!({ "name": "hannover" }))).await;
    assert_eq!(code(dup).await, (StatusCode::CONFLICT, json!("duplicate")));
    let bad = send(&app, &admin, "POST", "/api/structure/sites", Some(json!({ "name": "" }))).await;
    assert_eq!(code(bad).await, (StatusCode::BAD_REQUEST, json!("name_required")));
    let site_id = tree["sites"][0]["id"].as_i64().unwrap();
    let busy = send(&app, &admin, "DELETE", &format!("/api/structure/sites/{site_id}"), None).await;
    assert_eq!(code(busy).await, (StatusCode::CONFLICT, json!("has_children")));
    assert_eq!(send(&app, &admin, "POST", "/api/structure/sites/999/zones", Some(json!({ "name": "x" }))).await.status(), StatusCode::NOT_FOUND);
    let twin = send(&app, &admin, "POST", &format!("/api/structure/sites/{site_id}/zones"), Some(json!({ "name": "ZONE", "label": "hall · ground" }))).await;
    assert_eq!(code(twin).await, (StatusCode::CONFLICT, json!("duplicate")));
    assert_eq!(send(&app, &admin, "PUT", "/api/structure/devices/printer/1", Some(json!({ "zone_id": han_zone }))).await.status(), StatusCode::NOT_FOUND);
    assert_eq!(send(&app, &admin, "PUT", "/api/structure/devices/hardware/1", Some(json!({}))).await.status(), StatusCode::BAD_REQUEST);

    // buildings and floors are gone: 410 for an old tab
    for (method, uri) in [
        ("POST", format!("/api/structure/sites/{site_id}/buildings")),
        ("PUT", "/api/structure/buildings/1".to_string()),
        ("DELETE", "/api/structure/floors/1".to_string()),
        ("POST", "/api/structure/floors/1/zones".to_string()),
        ("POST", "/api/structure/buildings/1/move".to_string()),
    ] {
        let gone = send(&app, &admin, method, &uri, Some(json!({ "name": "x" }))).await;
        assert_eq!(code(gone).await, (StatusCode::GONE, json!("levels_removed")), "{method} {uri}");
    }

    // a Global Manager creates, labels, moves and deletes rooms and places devices (decision 4A)...
    let manager = user(&app, "mgr", "Manager", "Global", "Hannover", "").await;
    let lab = created(&app, &manager, &format!("/api/structure/sites/{site_id}/zones"), json!({ "name": "Lab", "label": "Annex" })).await;
    assert_eq!(send(&app, &manager, "PUT", &format!("/api/structure/zones/{lab}"), Some(json!({ "name": "Lab 1", "label": "Annex · 1", "department": "IT" }))).await.status(), StatusCode::OK);
    assert_eq!(send(&app, &manager, "POST", &format!("/api/structure/zones/{lab}/move"), Some(json!({ "position": 0 }))).await.status(), StatusCode::OK);
    assert_eq!(send(&app, &manager, "PUT", "/api/structure/devices/hardware/1", Some(json!({ "zone_id": lab }))).await.status(), StatusCode::OK);
    let items = json!({ "items": [{ "kind": "hardware", "id": 1, "zone_id": han_zone }, { "kind": "hardware", "id": 2, "zone_id": berlin_zone }] });
    assert_eq!(send(&app, &manager, "PUT", "/api/structure/devices", Some(items)).await.status(), StatusCode::OK);
    let wrong = json!({ "items": [{ "kind": "hardware", "id": 1, "zone_id": lab }, { "kind": "hardware", "id": 99, "zone_id": lab }] });
    assert_eq!(send(&app, &manager, "PUT", "/api/structure/devices", Some(wrong)).await.status(), StatusCode::NOT_FOUND);
    let still: i64 = sqlx::query_scalar("SELECT zone_id FROM structure_device_zones WHERE device_id = 1").fetch_one(&app.pool).await.unwrap();
    assert_eq!(still, han_zone, "a refused bulk placement changes nothing");
    assert_eq!(send(&app, &manager, "DELETE", &format!("/api/structure/zones/{lab}"), None).await.status(), StatusCode::OK);
    // ...but not places or kits
    for (method, uri) in [("POST", "/api/structure/sites".to_string()), ("PUT", format!("/api/structure/sites/{site_id}")), ("POST", "/api/structure/kits/office/apply".to_string())] {
        let response = send(&app, &manager, method, &uri, Some(json!({ "name": "x" }))).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{method} {uri}");
    }

    // a Local (restricted) Manager writes nothing: a placement changes what other sites see
    let local_manager = user(&app, "lmgr", "Manager", "Local", "Hannover", "").await;
    for (method, uri) in [
        ("POST", format!("/api/structure/sites/{site_id}/zones")),
        ("PUT", format!("/api/structure/zones/{han_zone}")),
        ("POST", format!("/api/structure/zones/{han_zone}/move")),
        ("PUT", "/api/structure/devices/hardware/1".to_string()),
        ("PUT", "/api/structure/devices".to_string()),
    ] {
        let response = send(&app, &local_manager, method, &uri, Some(json!({ "name": "x", "zone_id": null, "position": 0 }))).await;
        let status = response.status();
        // the shared scope gate (scope.rs) puts its fixed code in `detail`
        assert_eq!((status, json_body(response).await["detail"].clone()), (StatusCode::FORBIDDEN, json!("scope_not_allowed")), "{method} {uri}");
    }
    // below Management: no writes at all
    let worker = user(&app, "wk", "Worker", "Global", "Hannover", "").await;
    for (method, uri) in [("POST", "/api/structure/sites".to_string()), ("PUT", format!("/api/structure/zones/{han_zone}")), ("DELETE", format!("/api/structure/zones/{han_zone}")), ("PUT", "/api/structure/devices/hardware/1".to_string())] {
        let response = send(&app, &worker, method, &uri, Some(json!({ "name": "x", "zone_id": null }))).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{method} {uri}");
    }
    assert_eq!(send(&app, &manager, "GET", "/api/structure/legacy-locations", None).await.status(), StatusCode::FORBIDDEN);
    let locations = json_body(send(&app, &admin, "GET", "/api/structure/legacy-locations", None).await).await;
    assert!(locations["locations"].as_array().unwrap().iter().any(|l| l["location"] == "Hannover"), "{locations}");
}

#[tokio::test]
async fn site_devices_answer_within_the_scope() {
    let app = TestApp::new("structure-site-devices").await;
    let admin = user(&app, "boss", "Administrator", "Global", "", "").await;
    let (han_zone, _) = build(&app, &admin).await;
    let tree = json_body(send(&app, &admin, "GET", "/api/structure/tree", None).await).await;
    let id_of = |name: &str| tree["sites"].as_array().unwrap().iter().find(|s| s["name"] == name).unwrap()["id"].as_i64().unwrap();
    let (han, berlin) = (id_of("Hannover"), id_of("Berlin"));

    let all = json_body(send(&app, &admin, "GET", &format!("/api/structure/sites/{han}/devices"), None).await).await;
    assert_eq!(all["site_id"], han);
    assert_eq!(all["zones"][han_zone.to_string()][0]["name"], "han-pc");
    assert_eq!((all["truncated"].clone(), all["limit"].clone()), (json!(false), json!(2000)));
    let local = user(&app, "w", "Worker", "Local", "han", "").await;
    assert_eq!(send(&app, &local, "GET", &format!("/api/structure/sites/{han}/devices"), None).await.status(), StatusCode::OK);
    assert_eq!(send(&app, &local, "GET", &format!("/api/structure/sites/{berlin}/devices"), None).await.status(), StatusCode::NOT_FOUND);
    assert_eq!(send(&app, &admin, "GET", "/api/structure/sites/999/devices", None).await.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn an_unconverted_database_answers_conversion_pending() {
    let app = TestApp::new("structure-pending").await;
    let admin = user(&app, "boss", "Administrator", "Global", "", "").await;
    // the older shape with data, as a database of 4o before its first start with 4p
    sqlx::raw_sql(
        "DROP VIEW IF EXISTS structure_zone_sites; DROP TABLE IF EXISTS structure_zones;
         CREATE TABLE IF NOT EXISTS structure_sites (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, legacy_location TEXT NOT NULL DEFAULT '', sort_order INTEGER NOT NULL DEFAULT 0, created_at REAL NOT NULL, updated_at REAL NOT NULL, updated_by TEXT NOT NULL DEFAULT '', UNIQUE (name COLLATE NOCASE));
         CREATE TABLE IF NOT EXISTS structure_buildings (id INTEGER PRIMARY KEY AUTOINCREMENT, site_id INTEGER NOT NULL, name TEXT NOT NULL, sort_order INTEGER NOT NULL DEFAULT 0, created_at REAL NOT NULL, updated_at REAL NOT NULL, updated_by TEXT NOT NULL DEFAULT '', UNIQUE (site_id, name COLLATE NOCASE));
         CREATE TABLE IF NOT EXISTS structure_floors (id INTEGER PRIMARY KEY AUTOINCREMENT, building_id INTEGER NOT NULL, name TEXT NOT NULL, level INTEGER NOT NULL DEFAULT 0, created_at REAL NOT NULL, updated_at REAL NOT NULL, updated_by TEXT NOT NULL DEFAULT '', UNIQUE (building_id, name COLLATE NOCASE));
         CREATE TABLE structure_zones (id INTEGER PRIMARY KEY AUTOINCREMENT, floor_id INTEGER NOT NULL, name TEXT NOT NULL, department TEXT NOT NULL DEFAULT '', sort_order INTEGER NOT NULL DEFAULT 0, created_at REAL NOT NULL, updated_at REAL NOT NULL, updated_by TEXT NOT NULL DEFAULT '', UNIQUE (floor_id, name COLLATE NOCASE));
         INSERT INTO structure_sites (id, name, created_at, updated_at) VALUES (1, 'Plant', 0, 0);
         INSERT INTO structure_buildings (id, site_id, name, created_at, updated_at) VALUES (1, 1, 'B', 0, 0);
         INSERT INTO structure_floors (id, building_id, name, created_at, updated_at) VALUES (1, 1, 'F', 0, 0);
         INSERT INTO structure_zones (id, floor_id, name, created_at, updated_at) VALUES (1, 1, 'Z', 0, 0);",
    )
    .execute(&app.pool)
    .await
    .unwrap();
    for (method, uri) in [("GET", "/api/structure/tree"), ("GET", "/api/structure/sites/1/devices"), ("POST", "/api/structure/sites/1/zones"), ("PUT", "/api/structure/devices/hardware/1"), ("POST", "/api/structure/kits/office/preview")] {
        let response = send(&app, &admin, method, uri, Some(json!({ "name": "x", "zone_id": null, "site_id": 1 }))).await;
        assert_eq!(code(response).await, (StatusCode::SERVICE_UNAVAILABLE, json!("conversion_pending")), "{method} {uri}");
    }
}

#[tokio::test]
async fn local_user_sees_only_their_site() {
    let app = TestApp::new("structure-local").await;
    let admin = user(&app, "boss", "Administrator", "Global", "", "").await;
    let (han_zone, berlin_zone) = build(&app, &admin).await;
    let local = user(&app, "w", "Worker", "Local", "han", "Logistica").await;

    let tree = json_body(send(&app, &local, "GET", "/api/structure/tree", None).await).await;
    let sites = tree["sites"].as_array().unwrap();
    assert_eq!(sites.iter().map(|s| s["name"].as_str().unwrap()).collect::<Vec<_>>(), ["Hannover"]);
    assert_eq!(tree["counts"]["total"], 1);
    assert_eq!(tree["unassigned"], Value::Null);
    assert!(!tree.to_string().contains("Berlin"));

    let mine = json_body(send(&app, &local, "GET", &format!("/api/structure/zones/{han_zone}/devices"), None).await).await;
    assert_eq!(mine["devices"].as_array().unwrap().len(), 1);
    assert_eq!(mine["devices"][0]["name"], "han-pc");
    let other = send(&app, &local, "GET", &format!("/api/structure/zones/{berlin_zone}/devices"), None).await;
    assert_eq!(other.status(), StatusCode::NOT_FOUND);

    // Global users see every site
    let global = user(&app, "g", "Viewer", "Global", "han", "Logistica").await;
    let tree = json_body(send(&app, &global, "GET", "/api/structure/tree", None).await).await;
    assert_eq!(tree["sites"].as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn managers_list_devices_not_yet_in_a_room_and_place_them() {
    let app = TestApp::new("structure-unplaced").await;
    let admin = user(&app, "boss", "Administrator", "Global", "", "").await;
    let (han_zone, _) = build(&app, &admin).await;
    device(&app, 3, "loose-scanner", "Magazzino").await;
    device(&app, 4, "loose_pc", "Magazzino").await;

    let all = json_body(send(&app, &admin, "GET", "/api/structure/unplaced", None).await).await;
    let names = |v: &Value| v["devices"].as_array().unwrap().iter().map(|d| d["name"].as_str().unwrap().to_string()).collect::<Vec<_>>();
    assert_eq!(names(&all), ["loose-scanner", "loose_pc"], "placed devices are not listed");
    assert_eq!((all["total"].clone(), all["devices"][0]["kind"].clone()), (json!(2), json!("hardware")));
    // the search is a plain text: "_" is not a wildcard
    let found = json_body(send(&app, &admin, "GET", "/api/structure/unplaced?q=e_p", None).await).await;
    assert_eq!(names(&found), ["loose_pc"]);

    // placed, it leaves the list; taken out, it comes back
    let placed = send(&app, &admin, "PUT", "/api/structure/devices/hardware/3", Some(json!({ "zone_id": han_zone }))).await;
    assert_eq!(placed.status(), StatusCode::OK);
    assert_eq!(names(&json_body(send(&app, &admin, "GET", "/api/structure/unplaced", None).await).await), ["loose_pc"]);
    let freed = send(&app, &admin, "PUT", "/api/structure/devices/hardware/3", Some(json!({ "zone_id": null }))).await;
    assert_eq!(freed.status(), StatusCode::OK);
    assert_eq!(json_body(send(&app, &admin, "GET", "/api/structure/unplaced", None).await).await["total"], 2);

    // the room carrying a device's department is proposed
    let tree = json_body(send(&app, &admin, "GET", "/api/structure/tree", None).await).await;
    let store = created(&app, &admin, &format!("/api/structure/sites/{}/zones", tree["sites"][0]["id"]), json!({ "name": "Store", "department": "Magazzino" })).await;
    let listed = json_body(send(&app, &admin, "GET", "/api/structure/unplaced", None).await).await;
    assert!(listed["devices"].as_array().unwrap().iter().all(|d| d["suggested_zone_id"] == json!(store)), "{listed}");
    assert_eq!(send(&app, &admin, "DELETE", &format!("/api/structure/zones/{store}"), None).await.status(), StatusCode::OK);

    // renaming and deleting rooms
    let renamed = send(&app, &admin, "PUT", &format!("/api/structure/zones/{han_zone}"), Some(json!({ "name": "Dock 1", "department": "Logistica" }))).await;
    assert_eq!(renamed.status(), StatusCode::OK);
    let zones = json_body(send(&app, &admin, "GET", &format!("/api/structure/zones/{han_zone}/devices"), None).await).await;
    assert_eq!(zones["devices"].as_array().unwrap().len(), 1);
    assert_eq!(send(&app, &admin, "DELETE", &format!("/api/structure/zones/{han_zone}"), None).await.status(), StatusCode::CONFLICT, "a zone with devices asks first");
    assert_eq!(send(&app, &admin, "DELETE", &format!("/api/structure/zones/{han_zone}?devices=unplace"), None).await.status(), StatusCode::OK);
    assert_eq!(json_body(send(&app, &admin, "GET", "/api/structure/unplaced", None).await).await["total"], 3, "a deleted zone frees its devices");

    // a Global Manager places devices, so it gets the list; a Local Manager or a Worker does not
    // (it names devices of every site)
    let manager = user(&app, "mgr", "Manager", "Global", "", "").await;
    assert_eq!(send(&app, &manager, "GET", "/api/structure/unplaced", None).await.status(), StatusCode::OK);
    for (name, role, scope) in [("lmgr", "Manager", "Local"), ("wk", "Worker", "Global")] {
        let token = user(&app, name, role, scope, "Hannover", "").await;
        let refused = send(&app, &token, "GET", "/api/structure/unplaced", None).await;
        assert_eq!(refused.status(), StatusCode::FORBIDDEN, "{name}");
    }
}

/// The sidebar shows the version of the running binary (session 19l), to signed-in users only.
#[tokio::test]
async fn the_version_comes_from_the_binary() {
    let app = TestApp::new("system-version").await;
    let viewer = user(&app, "v", "Viewer", "Local", "Nowhere", "").await;
    let response = send(&app, &viewer, "GET", "/api/system/version", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body(response).await;
    assert_eq!(body["version"], json!(env!("CARGO_PKG_VERSION")));
    // the build id (session 20a-ssh): 16 hex digits, the same on every read of this process
    let build = body["build"].as_str().unwrap_or_default().to_string();
    assert!(build.len() == 16 && build.chars().all(|c| c.is_ascii_hexdigit()), "{body}");
    let again = json_body(send(&app, &viewer, "GET", "/api/system/version", None).await).await;
    assert_eq!(again["build"], json!(build));
    let anonymous = app.from(LAN_CLIENT).oneshot(Request::builder().uri("/api/system/version").body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);
}
