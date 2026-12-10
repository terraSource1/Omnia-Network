// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! What each role reaches from the LAN with its own session (see access_control::required_level).

use crate::common;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use common::{json_body, TestApp, LAN_CLIENT};
use tower::ServiceExt;

async fn status_as(app: &TestApp, role: &str, method: Method, uri: &str) -> StatusCode {
    let token = common::session_with_user(&app.pool, "someone", role).await;
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("cookie", format!("omnia_session={token}"))
        .header("content-type", "application/json")
        .body(Body::from("{}"))
        .unwrap();
    app.from(LAN_CLIENT).oneshot(request).await.unwrap().status()
}

#[tokio::test]
async fn worker_is_refused_administration_and_keeps_daily_work() {
    let app = TestApp::new("worker-levels").await;
    for (method, uri) in [
        (Method::GET, "/api/users"),
        (Method::POST, "/api/users"),
        (Method::POST, "/api/security/threats/isolate"),
        (Method::GET, "/api/notifications/email"),
        (Method::POST, "/api/it-assets/devices"),
        (Method::POST, "/api/fleet/pinger/run"),
    ] {
        assert_eq!(status_as(&app, "Worker", method.clone(), uri).await, StatusCode::FORBIDDEN, "{method} {uri}");
    }
    // the test schema lacks some columns, so only the access decision is checked here
    for (method, uri) in [(Method::GET, "/api/security/threats"), (Method::POST, "/api/auth/verify-password")] {
        let status = status_as(&app, "Worker", method.clone(), uri).await;
        assert!(status != StatusCode::FORBIDDEN && status != StatusCode::UNAUTHORIZED, "{method} {uri}: {status}");
    }
}

#[tokio::test]
async fn refusal_names_the_missing_permission() {
    let app = TestApp::new("refusal-body").await;
    let token = common::session_with_user(&app.pool, "someone", "Manager").await;
    let request = Request::post("/api/security/threats/isolate")
        .header("cookie", format!("omnia_session={token}"))
        .body(Body::empty())
        .unwrap();
    let response = app.from(LAN_CLIENT).oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(json_body(response).await["detail"], "Permessi insufficienti per questa operazione.");
}

#[tokio::test]
async fn each_role_reaches_its_own_level() {
    let app = TestApp::new("role-ladder").await;
    assert_ne!(status_as(&app, "Manager", Method::POST, "/api/it-assets/devices").await, StatusCode::FORBIDDEN);
    assert_eq!(status_as(&app, "Manager", Method::GET, "/api/notifications/email").await, StatusCode::FORBIDDEN);
    assert_ne!(status_as(&app, "IT Manager", Method::GET, "/api/notifications/email").await, StatusCode::FORBIDDEN);
    for role in ["IT Manager", "Administrator"] {
        assert_eq!(status_as(&app, role, Method::GET, "/api/users").await, StatusCode::OK, "{role}");
    }
    assert_eq!(status_as(&app, "Manager", Method::POST, "/api/fleet/assets/fingerprint-ip").await, StatusCode::FORBIDDEN);
    assert_ne!(status_as(&app, "Manager", Method::POST, "/api/warehouses").await, StatusCode::FORBIDDEN);
}
