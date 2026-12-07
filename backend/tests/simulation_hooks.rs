// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The simulation/test hooks exist only in test runs (`threats::is_test_env()`): outside them
//! they answer like an unknown route (see docs/API_ROUTES_WITHOUT_UI.md).
//! This binary never calls `common::fake_iptables`, which would set `OMNIA_TESTING`.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::sessions;
use serde_json::json;
use tower::ServiceExt;

const HOOKS: [&str; 3] = [
    "/api/security/simulate-threat",
    "/api/security/simulate-scheduled-scan-complete",
    "/api/ai/test-proactive-alert?title=t&spoken=s&level=info",
];

async fn post(app: &TestApp, token: &str, uri: &str) -> (StatusCode, serde_json::Value) {
    let request = Request::post(uri)
        .header("cookie", format!("omnia_session={token}"))
        .header("content-type", "application/json")
        .body(Body::from(json!({ "source_ip": "203.0.113.7" }).to_string()))
        .unwrap();
    let response = app.from(LAN_CLIENT).oneshot(request).await.unwrap();
    (response.status(), json_body(response).await)
}

// one test: the environment switch is process-wide
#[tokio::test]
async fn test_hooks_are_404_outside_test_runs_and_answer_inside() {
    std::env::remove_var("OMNIA_TESTING");
    std::env::remove_var("PYTEST_CURRENT_TEST");
    let app = TestApp::new("test-hooks").await;
    sqlx::query("INSERT INTO users (username, password, role) VALUES ('boss', 'x', 'Administrator')").execute(&app.pool).await.unwrap();
    let admin = sessions::create(&app.pool, "boss", "Administrator", "10.99.0.7").await.unwrap();

    for uri in HOOKS {
        assert_eq!(post(&app, &admin, uri).await, (StatusCode::NOT_FOUND, json!({ "detail": "Not Found" })), "{uri}");
    }

    std::env::set_var("OMNIA_TESTING", "1");
    for uri in HOOKS {
        let (status, body) = post(&app, &admin, uri).await;
        assert_ne!(status, StatusCode::NOT_FOUND, "{uri}: {body}");
    }
}
