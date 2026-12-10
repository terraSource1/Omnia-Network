// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! LAN Scanner exceptions (session 20x, Q4): an exception is added in one step from a scan row
//! (the same POST), changed in place (`PUT /api/it-assets/exceptions/:id`, same checks as the
//! POST) and removed by id, MAC or IP. Below Admin no write is allowed.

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

async fn list(app: &TestApp, token: &str) -> Vec<Value> {
    json_body(send(app, token, "GET", "/api/it-assets/exceptions", None).await).await["exceptions"].as_array().unwrap().clone()
}

#[tokio::test]
async fn exceptions_are_added_edited_and_removed() {
    let app = TestApp::new("scanner-exception-edit").await;
    // the shared test schema has no creation date; the real table does
    sqlx::query("ALTER TABLE Network_Exceptions ADD COLUMN created_at TEXT").execute(&app.pool).await.unwrap();
    let admin = session_with_user(&app.pool, "boss", "Administrator").await;

    // one step from a scan row: IP, MAC and name of the row, the default reason
    let added = send(&app, &admin, "POST", "/api/it-assets/exceptions", Some(json!({ "IP_Address": "192.0.2.20", "MAC_Address": "aa:bb:cc:00:00:20", "Hostname": "<b>printer</b>" }))).await;
    assert_eq!(added.status(), StatusCode::OK);
    let id = json_body(added).await["id"].as_i64().unwrap();
    let rows = list(&app, &admin).await;
    assert_eq!((rows[0]["MAC_Address"].clone(), rows[0]["Hostname"].clone()), (json!("AA:BB:CC:00:00:20"), json!("<b>printer</b>")), "kept as typed; the page escapes it");

    // edited in place
    let edited = send(&app, &admin, "PUT", &format!("/api/it-assets/exceptions/{id}"), Some(json!({ "IP_Address": "192.0.2.21", "MAC_Address": "aa:bb:cc:00:00:21", "Hostname": "label printer", "Motivo": "Backup server" }))).await;
    assert_eq!(edited.status(), StatusCode::OK);
    let rows = list(&app, &admin).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(
        (rows[0]["IP_Address"].clone(), rows[0]["MAC_Address"].clone(), rows[0]["Hostname"].clone(), rows[0]["Motivo"].clone()),
        (json!("192.0.2.21"), json!("AA:BB:CC:00:00:21"), json!("label printer"), json!("Backup server"))
    );
    // the same checks as the POST: neither MAC nor IP is refused; an unknown id is 404
    assert_eq!(send(&app, &admin, "PUT", &format!("/api/it-assets/exceptions/{id}"), Some(json!({ "Hostname": "x" }))).await.status(), StatusCode::BAD_REQUEST);
    assert_eq!(send(&app, &admin, "PUT", "/api/it-assets/exceptions/999", Some(json!({ "IP_Address": "192.0.2.9" }))).await.status(), StatusCode::NOT_FOUND);
    assert_eq!(send(&app, &admin, "PUT", "/api/it-assets/exceptions/abc", Some(json!({ "IP_Address": "192.0.2.9" }))).await.status(), StatusCode::NOT_FOUND);

    // below Admin: no writes
    let manager = session_with_user(&app.pool, "mgr", "Manager").await;
    assert_eq!(send(&app, &manager, "PUT", &format!("/api/it-assets/exceptions/{id}"), Some(json!({ "IP_Address": "192.0.2.9" }))).await.status(), StatusCode::FORBIDDEN);
    assert_eq!(send(&app, &manager, "POST", "/api/it-assets/exceptions", Some(json!({ "IP_Address": "192.0.2.9" }))).await.status(), StatusCode::FORBIDDEN);

    // removed from the scan row by its MAC
    assert_eq!(send(&app, &admin, "DELETE", "/api/it-assets/exceptions/aa:bb:cc:00:00:21", None).await.status(), StatusCode::OK);
    assert!(list(&app, &admin).await.is_empty());
}
