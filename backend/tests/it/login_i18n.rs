// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The user's interface language kept on the server: `GET/PUT /api/auth/me/language`.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::sessions;
use serde_json::json;
use tower::ServiceExt;

async fn send(app: &TestApp, token: Option<&str>, method: &str, body: &str) -> Response {
    let mut request = Request::builder().method(method).uri("/api/auth/me/language").header("content-type", "application/json");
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
async fn language_defaults_to_italian_and_is_saved_per_user() {
    let app = TestApp::new("lang-saved").await;
    let anna = user(&app, "Anna", "Worker").await;
    let boss = user(&app, "boss", "Administrator").await;

    let response = send(&app, Some(&anna), "GET", "").await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json_body(response).await, json!({ "language": "it" }));

    // any role sets its own language; the value is normalised
    let response = send(&app, Some(&anna), "PUT", r#"{"language": " DE "}"#).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json_body(response).await, json!({ "language": "de" }));
    assert_eq!(json_body(send(&app, Some(&anna), "GET", "").await).await, json!({ "language": "de" }));
    // the other user keeps theirs
    assert_eq!(json_body(send(&app, Some(&boss), "GET", "").await).await, json!({ "language": "it" }));

    let stored: String = sqlx::query_scalar("SELECT language FROM users WHERE username = 'Anna'").fetch_one(&app.pool).await.unwrap();
    assert_eq!(stored, "de");
}

#[tokio::test]
async fn unknown_languages_and_bad_bodies_are_refused() {
    let app = TestApp::new("lang-invalid").await;
    let anna = user(&app, "anna", "Viewer").await;
    for bad in [r#"{"language": "klingon"}"#, r#"{"language": ""}"#, r#"{"language": "it-IT"}"#] {
        let response = send(&app, Some(&anna), "PUT", bad).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{bad}");
        assert_eq!(json_body(response).await, json!({ "detail": "unsupported_language" }));
    }
    assert_eq!(send(&app, Some(&anna), "PUT", "{}").await.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(send(&app, Some(&anna), "PUT", "not json").await.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(json_body(send(&app, Some(&anna), "GET", "").await).await, json!({ "language": "it" }));
}

#[tokio::test]
async fn language_needs_a_session() {
    let app = TestApp::new("lang-session").await;
    assert_eq!(send(&app, None, "GET", "").await.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(send(&app, None, "PUT", r#"{"language": "en"}"#).await.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(send(&app, Some("forged"), "GET", "").await.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn column_is_added_once_and_keeps_existing_rows() {
    let app = TestApp::new("lang-column").await;
    sqlx::query("INSERT INTO users (username, password, role, allowed_areas) VALUES ('old', 'x', 'Worker', '[\"settings\"]')").execute(&app.pool).await.unwrap();
    omnia_backend_rust::user_language::ensure_column(&app.pool).await.unwrap();
    omnia_backend_rust::user_language::ensure_column(&app.pool).await.unwrap();
    let row: (String, String) = sqlx::query_as("SELECT allowed_areas, language FROM users WHERE username = 'old'").fetch_one(&app.pool).await.unwrap();
    assert_eq!(row, ("[\"settings\"]".to_string(), "it".to_string()));
}
