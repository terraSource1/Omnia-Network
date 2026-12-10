// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The user's colour theme kept on the server: `GET/PUT /api/auth/me/theme`.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::sessions;
use serde_json::json;
use tower::ServiceExt;

async fn send(app: &TestApp, token: Option<&str>, method: &str, body: &str) -> Response {
    let mut request = Request::builder().method(method).uri("/api/auth/me/theme").header("content-type", "application/json");
    if let Some(token) = token {
        request = request.header("cookie", format!("omnia_session={token}"));
    }
    app.from(LAN_CLIENT).oneshot(request.body(Body::from(body.to_string())).unwrap()).await.unwrap()
}

async fn user(app: &TestApp, name: &str, role: &str) -> String {
    sqlx::query("INSERT INTO users (username, password, role) VALUES (?, 'x', ?)").bind(name).bind(role).execute(&app.pool).await.unwrap();
    sessions::create(&app.pool, name, role, "10.99.0.7").await.unwrap()
}

#[tokio::test]
async fn theme_defaults_to_system_and_is_saved_per_user() {
    let app = TestApp::new("theme-saved").await;
    let anna = user(&app, "Anna", "Viewer").await;
    let boss = user(&app, "boss", "Administrator").await;
    assert_eq!(json_body(send(&app, Some(&anna), "GET", "").await).await, json!({ "theme": "system" }));
    let response = send(&app, Some(&anna), "PUT", r#"{"theme": " Dark "}"#).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json_body(response).await, json!({ "theme": "dark" }));
    assert_eq!(json_body(send(&app, Some(&anna), "GET", "").await).await, json!({ "theme": "dark" }));
    assert_eq!(json_body(send(&app, Some(&boss), "GET", "").await).await, json!({ "theme": "system" }));
}

#[tokio::test]
async fn unknown_themes_and_bad_bodies_are_refused_with_422() {
    let app = TestApp::new("theme-invalid").await;
    let anna = user(&app, "anna", "Viewer").await;
    for bad in [r#"{"theme": "blue"}"#, r#"{"theme": ""}"#, "{}", "not json"] {
        assert_eq!(send(&app, Some(&anna), "PUT", bad).await.status(), StatusCode::UNPROCESSABLE_ENTITY, "{bad}");
    }
    assert_eq!(json_body(send(&app, Some(&anna), "GET", "").await).await, json!({ "theme": "system" }));
}

#[tokio::test]
async fn theme_needs_a_session() {
    let app = TestApp::new("theme-session").await;
    assert_eq!(send(&app, None, "GET", "").await.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(send(&app, None, "PUT", r#"{"theme": "dark"}"#).await.status(), StatusCode::UNAUTHORIZED);
}
