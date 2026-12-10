// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! "My menu": the left-menu entries each user hides, `GET/PUT /api/auth/me/menu` (session 19b).

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::sessions;
use serde_json::json;
use tower::ServiceExt;

async fn send(app: &TestApp, token: Option<&str>, method: &str, body: &str) -> Response {
    let mut request = Request::builder().method(method).uri("/api/auth/me/menu").header("content-type", "application/json");
    if let Some(token) = token {
        request = request.header("cookie", format!("omnia_session={token}"));
    }
    app.from(LAN_CLIENT).oneshot(request.body(Body::from(body.to_string())).unwrap()).await.unwrap()
}

async fn user(app: &TestApp, name: &str, role: &str, areas: &str) -> String {
    sqlx::query("INSERT INTO users (username, password, role, allowed_areas) VALUES (?, 'x', ?, ?)").bind(name).bind(role).bind(areas).execute(&app.pool).await.unwrap();
    sessions::create(&app.pool, name, role, "10.99.0.7").await.unwrap()
}

#[tokio::test]
async fn menu_is_empty_at_first_and_saved_per_user() {
    let app = TestApp::new("menu-per-user").await;
    let anna = user(&app, "anna", "Worker", "[]").await;
    let boss = user(&app, "boss", "Administrator", "[]").await;

    let response = send(&app, Some(&anna), "GET", "").await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json_body(response).await, json!({ "hidden": [], "install_kind": "company" }));

    // duplicates collapse and the list comes back in menu order
    let response = send(&app, Some(&anna), "PUT", r#"{"hidden": ["snmp", "cloud", "snmp"]}"#).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json_body(response).await, json!({ "hidden": ["cloud", "snmp"], "install_kind": "company" }));
    assert_eq!(json_body(send(&app, Some(&anna), "GET", "").await).await, json!({ "hidden": ["cloud", "snmp"], "install_kind": "company" }));

    // the other user keeps their own menu
    assert_eq!(json_body(send(&app, Some(&boss), "GET", "").await).await, json!({ "hidden": [], "install_kind": "company" }));
    send(&app, Some(&boss), "PUT", r#"{"hidden": ["metriche"]}"#).await;
    assert_eq!(json_body(send(&app, Some(&anna), "GET", "").await).await, json!({ "hidden": ["cloud", "snmp"], "install_kind": "company" }));

    // "Restore all" is an empty list
    let response = send(&app, Some(&anna), "PUT", r#"{"hidden": []}"#).await;
    assert_eq!(json_body(response).await, json!({ "hidden": [], "install_kind": "company" }));
    assert_eq!(json_body(send(&app, Some(&boss), "GET", "").await).await, json!({ "hidden": ["metriche"], "install_kind": "company" }));

    let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM user_menu_prefs").fetch_one(&app.pool).await.unwrap();
    assert_eq!(rows, 2);
}

#[tokio::test]
async fn unknown_keys_locked_entries_and_bad_bodies_are_refused() {
    let app = TestApp::new("menu-invalid").await;
    let anna = user(&app, "anna", "Worker", "[]").await;
    send(&app, Some(&anna), "PUT", r#"{"hidden": ["riepiloghi"]}"#).await;

    let too_many = serde_json::to_string(&json!({ "hidden": vec!["snmp"; 41] })).unwrap();
    let cases = [
        (r#"{"hidden": ["settings"]}"#.to_string(), "menu_entry_locked"),
        (r#"{"hidden": ["monitor-struttura"]}"#.to_string(), "menu_entry_locked"),
        (r#"{"hidden": ["users-admin"]}"#.to_string(), "unknown_menu_entry"),
        (r#"{"hidden": ["SNMP"]}"#.to_string(), "unknown_menu_entry"),
        (r#"{"hidden": [7]}"#.to_string(), "invalid_menu"),
        (r#"{"hidden": "snmp"}"#.to_string(), "invalid_menu"),
        (r#"{}"#.to_string(), "invalid_menu"),
        (too_many, "too_many_menu_entries"),
    ];
    for (body, code) in cases {
        let response = send(&app, Some(&anna), "PUT", &body).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(json_body(response).await, json!({ "detail": code }), "{body}");
    }
    assert_eq!(send(&app, Some(&anna), "PUT", "not json").await.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(send(&app, Some(&anna), "PUT", "").await.status(), StatusCode::UNPROCESSABLE_ENTITY);
    // a refused request changes nothing
    assert_eq!(json_body(send(&app, Some(&anna), "GET", "").await).await, json!({ "hidden": ["riepiloghi"], "install_kind": "company" }));
}

#[tokio::test]
async fn a_viewer_with_one_area_saves_their_own_menu() {
    let app = TestApp::new("menu-viewer").await;
    let viewer = user(&app, "vera", "Viewer", r#"["scanner-lan"]"#).await;
    let response = send(&app, Some(&viewer), "PUT", r#"{"hidden": ["directory-scan"]}"#).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json_body(send(&app, Some(&viewer), "GET", "").await).await, json!({ "hidden": ["directory-scan"], "install_kind": "company" }));
}

#[tokio::test]
async fn hiding_never_widens_access() {
    let app = TestApp::new("menu-no-unlock").await;
    let worker = user(&app, "w", "Worker", r#"["scanner-lan"]"#).await;
    send(&app, Some(&worker), "PUT", r#"{"hidden": ["scanner-lan"]}"#).await;
    // the settings area stays refused whatever the menu says
    let request = Request::builder().uri("/api/settings/session-timeout").header("cookie", format!("omnia_session={worker}"));
    let response = app.from(LAN_CLIENT).oneshot(request.body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn menu_needs_a_session() {
    let app = TestApp::new("menu-session").await;
    assert_eq!(send(&app, None, "GET", "").await.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(send(&app, None, "PUT", r#"{"hidden": []}"#).await.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(send(&app, Some("forged"), "GET", "").await.status(), StatusCode::UNAUTHORIZED);
}
