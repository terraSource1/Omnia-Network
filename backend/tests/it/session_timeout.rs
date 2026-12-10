// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Idle session expiry: the setting, the session status routes and the expired 401.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::sessions;
use serde_json::json;
use tower::ServiceExt;

async fn send(app: &TestApp, token: &str, method: &str, uri: &str, body: &str, background: bool) -> Response {
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .header("cookie", format!("omnia_session={token}"))
        .header("content-type", "application/json");
    if background {
        request = request.header("x-omnia-background", "1");
    }
    app.from(LAN_CLIENT).oneshot(request.body(Body::from(body.to_string())).unwrap()).await.unwrap()
}

async fn idle_for(app: &TestApp, token: &str, secs: i64) {
    sqlx::query("UPDATE user_sessions SET last_active = ? - ? WHERE token_hash = ?")
        .bind(chrono::Utc::now().timestamp() as f64)
        .bind(secs as f64)
        .bind(sessions::token_hash(token))
        .execute(&app.pool)
        .await
        .unwrap();
}

async fn idle_secs(app: &TestApp, token: &str) -> f64 {
    let last: f64 = sqlx::query_scalar("SELECT last_active FROM user_sessions WHERE token_hash = ?")
        .bind(sessions::token_hash(token))
        .fetch_one(&app.pool)
        .await
        .unwrap();
    chrono::Utc::now().timestamp() as f64 - last
}

#[tokio::test]
async fn timeout_defaults_to_an_hour_and_only_admins_change_it() {
    let app = TestApp::new("timeout-setting").await;
    let admin = sessions::create(&app.pool, "boss", "Administrator", "10.99.0.7").await.unwrap();
    let viewer = sessions::create(&app.pool, "eye", "Viewer", "10.99.0.7").await.unwrap();

    let response = send(&app, &viewer, "GET", "/api/settings/session-timeout", "", false).await;
    assert_eq!(response.status(), StatusCode::OK);
    // no value written by the setup wizard or an admin: one hour (security test 2026-11-16, M1)
    assert_eq!(json_body(response).await, json!({ "idle_minutes": 60 }));

    let manager = sessions::create(&app.pool, "m", "Manager", "10.99.0.7").await.unwrap();
    let response = send(&app, &manager, "PUT", "/api/settings/session-timeout", r#"{"idle_minutes": 30}"#, false).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    let response = send(&app, &admin, "PUT", "/api/settings/session-timeout", r#"{"idle_minutes": 30}"#, false).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json_body(response).await, json!({ "idle_minutes": 30 }));
    let response = send(&app, &viewer, "GET", "/api/settings/session-timeout", "", false).await;
    assert_eq!(json_body(response).await, json!({ "idle_minutes": 30 }));
}

#[tokio::test]
async fn timeout_outside_the_allowed_values_is_refused() {
    let app = TestApp::new("timeout-validation").await;
    let admin = sessions::create(&app.pool, "boss", "Administrator", "10.99.0.7").await.unwrap();
    for body in [r#"{"idle_minutes": 4}"#, r#"{"idle_minutes": 1}"#, r#"{"idle_minutes": -1}"#, r#"{"idle_minutes": 1441}"#, r#"{"idle_minutes": "x"}"#, "{}", ""] {
        let response = send(&app, &admin, "PUT", "/api/settings/session-timeout", body, false).await;
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    }
    for minutes in [0, 5, 1440] {
        let response = send(&app, &admin, "PUT", "/api/settings/session-timeout", &format!(r#"{{"idle_minutes": {minutes}}}"#), false).await;
        assert_eq!(response.status(), StatusCode::OK, "{minutes}");
    }
}

#[tokio::test]
async fn idle_session_gets_the_expired_401() {
    let app = TestApp::new("timeout-expired").await;
    sessions::set_idle_minutes(&app.pool, 10).await.unwrap();
    let token = sessions::create(&app.pool, "u", "Worker", "10.99.0.7").await.unwrap();
    idle_for(&app, &token, 11 * 60).await;

    let response = send(&app, &token, "GET", "/api/settings/session-timeout", "", false).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(response.headers()["x-omnia-session"], "expired");
    assert_eq!(json_body(response).await, json!({ "detail": "Session expired" }));

    // the session is gone: the next request is an ordinary 401
    let response = send(&app, &token, "GET", "/api/settings/session-timeout", "", false).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(response.headers().get("x-omnia-session").is_none());
    let response = send(&app, "never-issued", "GET", "/api/settings/session-timeout", "", false).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(response.headers().get("x-omnia-session").is_none());
}

#[tokio::test]
async fn background_and_status_requests_do_not_count_as_activity() {
    let app = TestApp::new("timeout-background").await;
    sessions::set_idle_minutes(&app.pool, 10).await.unwrap();
    let token = sessions::create(&app.pool, "u", "Viewer", "10.99.0.7").await.unwrap();
    idle_for(&app, &token, 300).await;

    let response = send(&app, &token, "GET", "/api/settings/session-timeout", "", true).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(idle_secs(&app, &token).await >= 299.0, "background polling keeps the idle time");

    let response = send(&app, &token, "GET", "/api/auth/session", "", false).await;
    assert_eq!(response.status(), StatusCode::OK);
    let left = json_body(response).await;
    assert_eq!(left["idle_minutes"], 10);
    assert!((295..=300).contains(&left["expires_in_seconds"].as_i64().unwrap()), "{left}");
    assert!(idle_secs(&app, &token).await >= 299.0, "reading the status keeps the idle time");

    let response = send(&app, &token, "POST", "/api/auth/session/keepalive", "", true).await;
    assert_eq!(response.status(), StatusCode::OK);
    let touched = json_body(response).await;
    assert_eq!((touched["idle_minutes"].as_i64(), touched["expires_in_seconds"].as_i64()), (Some(10), Some(600)), "{touched}");
    assert!((43190..=43200).contains(&touched["absolute_seconds_left"].as_i64().unwrap()), "{touched}");
    assert!(idle_secs(&app, &token).await < 5.0, "keepalive restarts the clock");

    idle_for(&app, &token, 300).await;
    let response = send(&app, &token, "GET", "/api/settings/session-timeout", "", false).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(idle_secs(&app, &token).await < 5.0, "an ordinary request is activity");
}

#[tokio::test]
async fn session_status_without_idle_timeout_ends_at_the_lifetime() {
    let app = TestApp::new("timeout-never").await;
    sessions::set_idle_minutes(&app.pool, 0).await.unwrap();
    let token = sessions::create(&app.pool, "u", "Worker", "10.99.0.7").await.unwrap();
    let response = send(&app, &token, "GET", "/api/auth/session", "", false).await;
    let left = json_body(response).await;
    assert_eq!(left["idle_minutes"], 0, "{left}");
    let (end, lifetime) = (left["expires_in_seconds"].as_i64().unwrap(), left["absolute_seconds_left"].as_i64().unwrap());
    assert!(end == lifetime && (43190..=43200).contains(&end), "an explicit never still ends 12 h after the login: {left}");
    let response = send(&app, "never-issued", "POST", "/api/auth/session/keepalive", "", false).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}
