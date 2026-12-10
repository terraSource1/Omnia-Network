// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Full control of the Structure Monitor over HTTP (sessions 20x Q2, 4p): a room moves to another
//! site (its devices move with it), sites and rooms are ordered by hand, and a room that holds
//! devices is deleted only after saying what happens to them (moved to another room or taken out
//! of any room, never dropped from the inventory). Rooms are Management work, places Admin work.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use common::{json_body, session_with_user, TestApp, LAN_CLIENT};
use serde_json::{json, Value};
use tower::ServiceExt;

async fn send(app: &TestApp, token: &str, method: &str, uri: &str, body: Option<Value>) -> Response {
    let request = Request::builder().method(method).uri(uri).header("cookie", format!("omnia_session={token}")).header("content-type", "application/json");
    let body = body.map_or_else(Body::empty, |b| Body::from(b.to_string()));
    app.from(LAN_CLIENT).oneshot(request.body(body).unwrap()).await.unwrap()
}

async fn created(app: &TestApp, token: &str, uri: &str, body: Value) -> i64 {
    let response = send(app, token, "POST", uri, Some(body)).await;
    assert_eq!(response.status(), StatusCode::CREATED, "{uri}");
    json_body(response).await["id"].as_i64().unwrap()
}

async fn code(response: Response) -> (StatusCode, Value) {
    let status = response.status();
    (status, json_body(response).await["code"].clone())
}

async fn tree(app: &TestApp, token: &str) -> Value {
    json_body(send(app, token, "GET", "/api/structure/tree", None).await).await
}

fn names(list: &Value) -> Vec<String> {
    list.as_array().unwrap().iter().map(|n| n["name"].as_str().unwrap().to_string()).collect()
}

/// The tree reads the connection state of the inventory rows.
async fn with_state_column(app: &TestApp) {
    sqlx::query("ALTER TABLE Asset_Hardware ADD COLUMN Stato_Connessione TEXT").execute(&app.pool).await.unwrap();
}

async fn place(app: &TestApp, token: &str, device: i64, zone: i64) {
    sqlx::query("INSERT OR IGNORE INTO Asset_Hardware (ID, Nome, Reparto, Tipo_Dispositivo, IP_Address, MAC_Address) VALUES (?, ?, '', 'PC', '10.0.0.1', ?)")
        .bind(device)
        .bind(format!("pc-{device}"))
        .bind(format!("AA:00:00:00:00:{device:02}"))
        .execute(&app.pool)
        .await
        .unwrap();
    let response = send(app, token, "PUT", &format!("/api/structure/devices/hardware/{device}"), Some(json!({ "zone_id": zone }))).await;
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn rooms_move_between_sites_and_are_ordered_by_hand() {
    let app = TestApp::new("structure-moves").await;
    with_state_column(&app).await;
    let admin = session_with_user(&app.pool, "boss", "Administrator").await;
    let north = created(&app, &admin, "/api/structure/sites", json!({ "name": "North" })).await;
    let south = created(&app, &admin, "/api/structure/sites", json!({ "name": "South" })).await;
    let mut zones = Vec::new();
    for name in ["Alpha", "Bravo", "Charlie"] {
        zones.push(created(&app, &admin, &format!("/api/structure/sites/{north}/zones"), json!({ "name": name, "label": "Hall · Ground" })).await);
    }
    place(&app, &admin, 1, zones[0]).await;
    let site = |t: &Value, id: i64| t["sites"].as_array().unwrap().iter().find(|s| s["id"] == id).unwrap().clone();

    // a room moves to the other site with its devices
    let moved = send(&app, &admin, "POST", &format!("/api/structure/zones/{}/move", zones[0]), Some(json!({ "parent_id": south }))).await;
    assert_eq!(moved.status(), StatusCode::OK);
    let t = tree(&app, &admin).await;
    assert_eq!(names(&site(&t, south)["zones"]), ["Alpha"]);
    assert_eq!(site(&t, south)["counts"]["total"], 1, "the placed device moved with its room");
    assert_eq!(names(&site(&t, north)["zones"]), ["Bravo", "Charlie"]);

    // manual order: Charlie first; a position past the end means last
    assert_eq!(send(&app, &admin, "POST", &format!("/api/structure/zones/{}/move", zones[2]), Some(json!({ "position": 0 }))).await.status(), StatusCode::OK);
    assert_eq!(names(&site(&tree(&app, &admin).await, north)["zones"]), ["Charlie", "Bravo"]);
    assert_eq!(send(&app, &admin, "POST", &format!("/api/structure/zones/{}/move", zones[2]), Some(json!({ "position": 99 }))).await.status(), StatusCode::OK);
    assert_eq!(names(&site(&tree(&app, &admin).await, north)["zones"]), ["Bravo", "Charlie"]);
    // back to the first site at a given position
    assert_eq!(send(&app, &admin, "POST", &format!("/api/structure/zones/{}/move", zones[0]), Some(json!({ "parent_id": north, "position": 1 }))).await.status(), StatusCode::OK);
    assert_eq!(names(&site(&tree(&app, &admin).await, north)["zones"]), ["Bravo", "Alpha", "Charlie"]);
    // a site moves up among the sites
    assert_eq!(send(&app, &admin, "POST", &format!("/api/structure/sites/{south}/move"), Some(json!({ "position": 0 }))).await.status(), StatusCode::OK);
    assert_eq!(names(&tree(&app, &admin).await["sites"]), ["South", "North"]);

    // the same label and name already in the target site is refused
    created(&app, &admin, &format!("/api/structure/sites/{south}/zones"), json!({ "name": "alpha", "label": "hall · ground" })).await;
    assert_eq!(code(send(&app, &admin, "POST", &format!("/api/structure/zones/{}/move", zones[0]), Some(json!({ "parent_id": south }))).await).await, (StatusCode::CONFLICT, json!("duplicate")));

    // refusals with fixed codes: a site has no parent, an empty move, unknown targets
    assert_eq!(code(send(&app, &admin, "POST", &format!("/api/structure/sites/{north}/move"), Some(json!({ "parent_id": south }))).await).await, (StatusCode::BAD_REQUEST, json!("bad_move")));
    assert_eq!(code(send(&app, &admin, "POST", &format!("/api/structure/zones/{}/move", zones[0]), Some(json!({}))).await).await, (StatusCode::BAD_REQUEST, json!("bad_move")));
    assert_eq!(send(&app, &admin, "POST", &format!("/api/structure/zones/{}/move", zones[0]), Some(json!({ "parent_id": 999 }))).await.status(), StatusCode::NOT_FOUND);
    assert_eq!(send(&app, &admin, "POST", "/api/structure/zones/999/move", Some(json!({ "position": 1 }))).await.status(), StatusCode::NOT_FOUND);

    // a Manager orders rooms but not places; a Viewer does neither
    let manager = session_with_user(&app.pool, "mgr", "Manager").await;
    assert_eq!(send(&app, &manager, "POST", &format!("/api/structure/zones/{}/move", zones[0]), Some(json!({ "position": 0 }))).await.status(), StatusCode::OK);
    assert_eq!(send(&app, &manager, "POST", &format!("/api/structure/sites/{north}/move"), Some(json!({ "position": 0 }))).await.status(), StatusCode::FORBIDDEN);
    let viewer = session_with_user(&app.pool, "v", "Viewer").await;
    assert_eq!(send(&app, &viewer, "POST", &format!("/api/structure/zones/{}/move", zones[0]), Some(json!({ "position": 0 }))).await.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn deleting_a_zone_with_devices_asks_what_happens_to_them() {
    let app = TestApp::new("structure-delete-zone").await;
    with_state_column(&app).await;
    let admin = session_with_user(&app.pool, "boss", "Administrator").await;
    let site = created(&app, &admin, "/api/structure/sites", json!({ "name": "Plant" })).await;
    let room = |name: &'static str| json!({ "name": name, "label": "A · 0" });
    let old = created(&app, &admin, &format!("/api/structure/sites/{site}/zones"), room("Old")).await;
    let new = created(&app, &admin, &format!("/api/structure/sites/{site}/zones"), room("New")).await;
    let other = created(&app, &admin, &format!("/api/structure/sites/{site}/zones"), room("Other")).await;
    let empty = created(&app, &admin, &format!("/api/structure/sites/{site}/zones"), room("Empty")).await;
    place(&app, &admin, 1, old).await;
    place(&app, &admin, 2, old).await;
    place(&app, &admin, 3, other).await;

    // no choice: refused, nothing changes
    assert_eq!(code(send(&app, &admin, "DELETE", &format!("/api/structure/zones/{old}"), None).await).await, (StatusCode::CONFLICT, json!("has_devices")));
    assert_eq!(code(send(&app, &admin, "DELETE", &format!("/api/structure/zones/{old}?devices=move&to={old}"), None).await).await, (StatusCode::BAD_REQUEST, json!("bad_move")));
    assert_eq!(code(send(&app, &admin, "DELETE", &format!("/api/structure/zones/{old}?devices=move"), None).await).await, (StatusCode::BAD_REQUEST, json!("bad_move")));
    assert_eq!(code(send(&app, &admin, "DELETE", &format!("/api/structure/zones/{old}?devices=burn"), None).await).await, (StatusCode::BAD_REQUEST, json!("bad_move")));
    // an empty zone needs no choice
    assert_eq!(send(&app, &admin, "DELETE", &format!("/api/structure/zones/{empty}"), None).await.status(), StatusCode::OK);

    // moved: both devices are now in the new zone
    assert_eq!(send(&app, &admin, "DELETE", &format!("/api/structure/zones/{old}?devices=move&to={new}"), None).await.status(), StatusCode::OK);
    let in_new = json_body(send(&app, &admin, "GET", &format!("/api/structure/zones/{new}/devices"), None).await).await;
    assert_eq!(in_new["devices"].as_array().unwrap().len(), 2);

    // taken out: the device stays in the inventory, placed in no zone
    assert_eq!(send(&app, &admin, "DELETE", &format!("/api/structure/zones/{other}?devices=unplace"), None).await.status(), StatusCode::OK);
    let unplaced = json_body(send(&app, &admin, "GET", "/api/structure/unplaced", None).await).await;
    assert_eq!(unplaced["total"], 1);
    let inventory: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM Asset_Hardware").fetch_one(&app.pool).await.unwrap();
    assert_eq!(inventory, 3, "no device left the inventory");
}
