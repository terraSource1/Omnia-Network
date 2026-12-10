// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Departments inside the sites (session 4i, Configurazione › Sedi e reparti): `POST /api/departments`
//! takes an optional `warehouse_id` of an existing site, `GET /api/departments?detail=1` tells each
//! name's site and source, and the plain list stays the sorted names of departments and sectors.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use common::{json_body, TestApp, LAN_CLIENT};
use serde_json::{json, Value};
use tower::ServiceExt;

async fn send(app: &TestApp, token: &str, method: &str, uri: &str, body: Option<Value>) -> Response {
    let request = Request::builder().method(method).uri(uri).header("cookie", format!("omnia_session={token}"));
    let request = match body {
        Some(body) => request.header("content-type", "application/json").body(Body::from(body.to_string())),
        None => request.body(Body::empty()),
    };
    app.from(LAN_CLIENT).oneshot(request.unwrap()).await.unwrap()
}

/// The tables as an install has them after this version's schema: a site, a department made before
/// (no site) and a Structure Monitor sector.
async fn app_with_a_site(name: &str) -> TestApp {
    let app = TestApp::new(name).await;
    for sql in [
        "CREATE TABLE departments (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE NOT NULL, warehouse_id INTEGER)",
        "CREATE TABLE warehouses (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, city TEXT NOT NULL)",
        "CREATE TABLE Settori_Aziendali (ID INTEGER PRIMARY KEY AUTOINCREMENT, Nome TEXT)",
        "INSERT INTO warehouses (id, name, city) VALUES (7, 'Main site', 'Hannover')",
        "INSERT INTO departments (name) VALUES ('Office')",
        "INSERT INTO Settori_Aziendali (Nome) VALUES ('Shipping'), ('Office')",
    ] {
        sqlx::query(sql).execute(&app.pool).await.unwrap();
    }
    app
}

#[tokio::test]
async fn a_department_can_belong_to_a_site() {
    let app = app_with_a_site("departments-sites").await;
    let manager = common::session_with_user(&app.pool, "mara", "Manager").await;

    let added = send(&app, &manager, "POST", "/api/departments", Some(json!({ "name": "Lab", "warehouse_id": 7 }))).await;
    assert_eq!(added.status(), StatusCode::OK);
    let everywhere = send(&app, &manager, "POST", "/api/departments", Some(json!({ "name": "Front desk" }))).await;
    assert_eq!(everywhere.status(), StatusCode::OK, "a department without a site, as before");
    let explicit_null = send(&app, &manager, "POST", "/api/departments", Some(json!({ "name": "Garage", "warehouse_id": null }))).await;
    assert_eq!(explicit_null.status(), StatusCode::OK);

    let unknown = send(&app, &manager, "POST", "/api/departments", Some(json!({ "name": "Ghost", "warehouse_id": 99 }))).await;
    assert_eq!(unknown.status(), StatusCode::BAD_REQUEST, "the site must exist");
    let twice = send(&app, &manager, "POST", "/api/departments", Some(json!({ "name": "Lab", "warehouse_id": 7 }))).await;
    assert_eq!(twice.status(), StatusCode::BAD_REQUEST, "names stay unique");

    let detail = json_body(send(&app, &manager, "GET", "/api/departments?detail=1", None).await).await;
    assert_eq!(
        detail,
        json!([
            { "name": "Front desk", "warehouse_id": null, "source": "department" },
            { "name": "Garage", "warehouse_id": null, "source": "department" },
            { "name": "Lab", "warehouse_id": 7, "source": "department" },
            { "name": "Office", "warehouse_id": null, "source": "department" },
            { "name": "Shipping", "warehouse_id": null, "source": "sector" }
        ])
    );
    // the plain list keeps its old shape: sorted names, sectors included, no duplicates
    let plain = json_body(send(&app, &manager, "GET", "/api/departments", None).await).await;
    assert_eq!(plain, json!(["Front desk", "Garage", "Lab", "Office", "Shipping"]));

    let removed = send(&app, &manager, "DELETE", "/api/departments/Lab", None).await;
    assert_eq!(removed.status(), StatusCode::OK);
    let plain = json_body(send(&app, &manager, "GET", "/api/departments", None).await).await;
    assert_eq!(plain, json!(["Front desk", "Garage", "Office", "Shipping"]));
}

#[tokio::test]
async fn a_viewer_reads_but_cannot_add() {
    let app = app_with_a_site("departments-viewer").await;
    let viewer = common::session_with_user(&app.pool, "eye", "Viewer").await;
    let refused = send(&app, &viewer, "POST", "/api/departments", Some(json!({ "name": "Lab", "warehouse_id": 7 }))).await;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    let detail = json_body(send(&app, &viewer, "GET", "/api/departments?detail=1", None).await).await;
    assert_eq!(detail.as_array().map(Vec::len), Some(2), "Office and Shipping: {detail}");
}

#[tokio::test]
async fn a_table_from_before_the_site_column_still_lists() {
    let app = TestApp::new("departments-old-table").await;
    sqlx::query("CREATE TABLE departments (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE NOT NULL)").execute(&app.pool).await.unwrap();
    sqlx::query("INSERT INTO departments (name) VALUES ('Office')").execute(&app.pool).await.unwrap();
    let admin = common::session_with_user(&app.pool, "boss", "Administrator").await;
    let detail = json_body(send(&app, &admin, "GET", "/api/departments?detail=1", None).await).await;
    assert_eq!(detail, json!([{ "name": "Office", "warehouse_id": null, "source": "department" }]));
    let added = send(&app, &admin, "POST", "/api/departments", Some(json!({ "name": "Front desk" }))).await;
    assert_eq!(added.status(), StatusCode::OK, "a department without a site needs no new column");
}
