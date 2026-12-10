// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Omnia is community open source (AGPL-3.0): every install has every feature. No licence is
//! read, no tier limits sites, there is no user cap, and the old `/api/licensing/*` routes are
//! the normal unknown-route 404.

use crate::common;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::sessions;
use serde_json::{json, Value};
use tower::ServiceExt;

async fn as_admin(app: &TestApp, method: Method, uri: &str, body: Value) -> (StatusCode, Value) {
    let token = sessions::create(&app.pool, "admin", "Administrator", "10.99.0.7").await.unwrap();
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("cookie", format!("omnia_session={token}"))
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = app.from(LAN_CLIENT).oneshot(request).await.unwrap();
    (response.status(), json_body(response).await)
}

#[tokio::test]
async fn licensing_routes_and_the_user_limit_route_are_gone() {
    let app = TestApp::new("no-licensing-routes").await;
    for (method, path) in [
        (Method::GET, "/api/licensing/status"),
        (Method::GET, "/api/licensing/tiers"),
        (Method::POST, "/api/licensing/activate"),
    ] {
        let (status, body) = as_admin(&app, method.clone(), path, json!({ "license_key": "OMNIA2.x.y" })).await;
        assert_eq!((status, body), (StatusCode::NOT_FOUND, json!({ "detail": "Not Found" })), "{method} {path}");
    }
    // the "N/60" counter is gone: the path is now only `/api/users/:username`, which has no GET
    let token = sessions::create(&app.pool, "admin", "Administrator", "10.99.0.7").await.unwrap();
    let request = Request::get("/api/users/limit").header("cookie", format!("omnia_session={token}")).body(Body::empty()).unwrap();
    assert_eq!(app.from(LAN_CLIENT).oneshot(request).await.unwrap().status(), StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn there_is_no_user_cap() {
    let app = TestApp::new("no-licensing-users").await;
    // accounts made directly: hashing 60 passwords would only slow the test down
    for i in 0..60 {
        sqlx::query("INSERT INTO users (username, password, role, scope, assigned_location, allowed_areas) VALUES (?, 'x', 'Worker', 'Local', 'Hannover', '[]')")
            .bind(format!("user{i}"))
            .execute(&app.pool)
            .await
            .unwrap();
    }
    let user = json!({
        "username": "sixty-first", "password": "User-Pass-12", "role": "Worker", "scope": "Local",
        "assigned_location": "Hannover", "assigned_department": "IT", "allowed_areas": ["scanner-lan"],
    });
    let (status, body) = as_admin(&app, Method::POST, "/api/users", user).await;
    assert_eq!((status, body), (StatusCode::OK, json!({ "success": true })));
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users").fetch_one(&app.pool).await.unwrap();
    assert_eq!(count, 61);
}

#[tokio::test]
async fn edge_probes_register_any_number_of_remote_sites() {
    let app = TestApp::new("no-licensing-sites").await;
    for statement in [
        "CREATE TABLE Settori_Aziendali (ID INTEGER PRIMARY KEY, Nome TEXT, Codice TEXT, Tipo TEXT, Descrizione TEXT, Icona TEXT, tenant_id TEXT, UNIQUE(Nome))",
        "ALTER TABLE Asset_Hardware ADD COLUMN Stato_Manutenzione TEXT",
        "ALTER TABLE Asset_Hardware ADD COLUMN Stato_Connessione TEXT",
        "ALTER TABLE Asset_Hardware ADD COLUMN Ultimo_Ping TEXT",
        "ALTER TABLE Asset_Hardware ADD COLUMN tenant_id TEXT",
    ] {
        sqlx::query(statement).execute(&app.pool).await.unwrap();
    }
    // the old Community tier allowed one site and counted the main one, so even the first remote site was refused
    for (i, tenant) in ["sede-milano", "sede-roma", "sede-torino"].iter().enumerate() {
        let body = json!({ "probe_id": format!("edge-{i}"), "tenant_id": tenant, "site_name": tenant, "devices": [{ "ip": format!("10.88.{i}.1") }] });
        let (status, answer) = as_admin(&app, Method::POST, "/api/fleet/probe-ingest", body).await;
        assert_eq!(status, StatusCode::OK, "{tenant}: {answer}");
    }
    let sites: i64 = sqlx::query_scalar("SELECT COUNT(DISTINCT tenant_id) FROM Settori_Aziendali").fetch_one(&app.pool).await.unwrap();
    assert_eq!(sites, 3);
}
