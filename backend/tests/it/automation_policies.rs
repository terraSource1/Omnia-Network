// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Automation levels per activity: defaults, changes, validation and who may change them.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::automation::{self, AutomationLevel};
use omnia_backend_rust::sessions;
use serde_json::{json, Value};
use tower::ServiceExt;

async fn send(app: &TestApp, token: &str, method: &str, uri: &str, body: &str) -> Response {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("cookie", format!("omnia_session={token}"))
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    app.from(LAN_CLIENT).oneshot(request).await.unwrap()
}

async fn activities(app: &TestApp, token: &str) -> Vec<Value> {
    let response = send(app, token, "GET", "/api/automations", "").await;
    assert_eq!(response.status(), StatusCode::OK);
    json_body(response).await["activities"].as_array().unwrap().clone()
}

#[tokio::test]
async fn every_activity_starts_at_its_default_level() {
    let app = TestApp::new("automation-defaults").await;
    let viewer = common::session_with_user(&app.pool, "eye", "Viewer").await;
    let list = activities(&app, &viewer).await;
    assert_eq!(list.len(), automation::CATALOGUE.len());
    assert_eq!(
        list[0],
        json!({ "id": "nightly_scan", "group": "reports", "level": "off", "max_level": "auto",
                "default_level": "off", "updated_at": null, "updated_by": null })
    );
    assert_eq!(list[3]["id"], "new_device_triage");
    assert_eq!(list[3]["level"], "suggest");
    assert_eq!(list[8]["id"], "network_config_change");
    assert_eq!(list[8]["max_level"], "suggest");

    let ctx = &app.ctx;
    assert_eq!(automation::level(ctx, "new_device_triage").await, AutomationLevel::Suggest);
    assert_eq!(automation::level(ctx, "nightly_scan").await, AutomationLevel::Off);
    assert_eq!(automation::level(ctx, "self_destruct").await, AutomationLevel::Off);
}

#[tokio::test]
async fn admin_changes_a_level_and_it_persists() {
    let app = TestApp::new("automation-put").await;
    let admin = sessions::create(&app.pool, "boss", "Administrator", "10.99.0.7").await.unwrap();
    let response = send(&app, &admin, "PUT", "/api/automations/wake_on_lan", r#"{"level": "confirm"}"#).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body(response).await;
    assert_eq!(body["id"], "wake_on_lan");
    assert_eq!(body["level"], "confirm");
    assert_eq!(body["updated_by"], "boss");
    assert!(body["updated_at"].as_str().unwrap().ends_with('Z'), "{body}");

    let viewer = common::session_with_user(&app.pool, "eye", "Viewer").await;
    let list = activities(&app, &viewer).await;
    let wol = list.iter().find(|a| a["id"] == "wake_on_lan").unwrap();
    assert_eq!(wol, &body);
    assert_eq!(automation::level(&app.ctx, "wake_on_lan").await, AutomationLevel::Confirm);

    let response = send(&app, &admin, "PUT", "/api/automations/wake_on_lan", r#"{"level": "off"}"#).await;
    assert_eq!(json_body(response).await["level"], "off");
    let list = activities(&app, &viewer).await;
    assert_eq!(list.iter().find(|a| a["id"] == "wake_on_lan").unwrap()["level"], "off");
}

#[tokio::test]
async fn invalid_levels_and_unknown_activities_are_refused() {
    let app = TestApp::new("automation-validation").await;
    let admin = sessions::create(&app.pool, "boss", "Administrator", "10.99.0.7").await.unwrap();
    let response = send(&app, &admin, "PUT", "/api/automations/network_config_change", r#"{"level": "confirm"}"#).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let response = send(&app, &admin, "PUT", "/api/automations/device_quarantine", r#"{"level": "auto"}"#).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    for body in [r#"{"level": "AUTO"}"#, r#"{"level": "on"}"#, r#"{"level": 3}"#, r#"{"level": null}"#, "{}", "not json", ""] {
        let response = send(&app, &admin, "PUT", "/api/automations/nightly_scan", body).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{body}");
    }
    let response = send(&app, &admin, "PUT", "/api/automations/self_destruct", r#"{"level": "auto"}"#).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(json_body(response).await, json!({ "detail": "Unknown activity" }));

    let viewer = common::session_with_user(&app.pool, "eye", "Viewer").await;
    assert!(activities(&app, &viewer).await.iter().all(|a| a["updated_at"].is_null()));
}

#[tokio::test]
async fn only_admins_change_levels() {
    let app = TestApp::new("automation-access").await;
    for role in ["Viewer", "Worker", "Manager"] {
        let token = common::session_with_user(&app.pool, "u", role).await;
        let response = send(&app, &token, "PUT", "/api/automations/nightly_scan", r#"{"level": "auto"}"#).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{role}");
    }
    let viewer = common::session_with_user(&app.pool, "eye", "Viewer").await;
    assert_eq!(activities(&app, &viewer).await[0]["level"], "off");
}

#[tokio::test]
async fn a_level_change_is_recorded_in_the_action_log() {
    let app = TestApp::new("automation-logged").await;
    let admin = sessions::create(&app.pool, "boss", "Administrator", "10.99.0.7").await.unwrap();
    let response = send(&app, &admin, "PUT", "/api/automations/device_quarantine", r#"{"level": "confirm"}"#).await;
    assert_eq!(response.status(), StatusCode::OK);
    // a refused change and an unchanged level leave no entry
    let response = send(&app, &admin, "PUT", "/api/automations/device_quarantine", r#"{"level": "auto"}"#).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let response = send(&app, &admin, "PUT", "/api/automations/device_quarantine", r#"{"level": "confirm"}"#).await;
    assert_eq!(response.status(), StatusCode::OK);

    let viewer = common::session_with_user(&app.pool, "eye", "Viewer").await;
    let response = send(&app, &viewer, "GET", "/api/automations/log", "").await;
    assert_eq!(response.status(), StatusCode::OK);
    let entries = json_body(response).await["entries"].as_array().unwrap().clone();
    assert_eq!(entries.len(), 1, "{entries:?}");
    let entry = &entries[0];
    assert_eq!(entry["activity"], "device_quarantine");
    assert_eq!(entry["action"], "policy_changed");
    assert_eq!(entry["status"], "done");
    assert_eq!(entry["level"], "confirm");
    assert_eq!(entry["actor"], "boss");
    assert_eq!(entry["details"], json!({ "from": "off", "to": "confirm" }));
    assert_eq!(entry["undo_available"], false);
}

#[tokio::test]
async fn setting_the_current_level_changes_nothing() {
    let app = TestApp::new("automation-same-level").await;
    let admin = sessions::create(&app.pool, "boss", "Administrator", "10.99.0.7").await.unwrap();
    let response = send(&app, &admin, "PUT", "/api/automations/new_device_triage", r#"{"level": "suggest"}"#).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body(response).await;
    assert_eq!(body["level"], "suggest");
    assert!(body["updated_at"].is_null() && body["updated_by"].is_null(), "{body}");

    let first = json_body(send(&app, &admin, "PUT", "/api/automations/nightly_scan", r#"{"level": "auto"}"#).await).await;
    let other = sessions::create(&app.pool, "other", "Administrator", "10.99.0.7").await.unwrap();
    let again = json_body(send(&app, &other, "PUT", "/api/automations/nightly_scan", r#"{"level": "auto"}"#).await).await;
    assert_eq!(again, first, "the stored change keeps its author and time");
}
