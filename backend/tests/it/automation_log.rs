// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Autopilot action log: record, list (order, pages, filters), confirm / reject / undo, retention, expiry.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::automation_log::{self, NewEntry};
use omnia_backend_rust::sessions;
use serde_json::{json, Value};
use tower::ServiceExt;

async fn send(app: &TestApp, token: &str, method: &str, uri: &str) -> Response {
    let request = Request::builder().method(method).uri(uri).header("cookie", format!("omnia_session={token}"));
    app.from(LAN_CLIENT).oneshot(request.body(Body::empty()).unwrap()).await.unwrap()
}

async fn get(app: &TestApp, token: &str, uri: &str) -> Value {
    let response = send(app, token, "GET", uri).await;
    assert_eq!(response.status(), StatusCode::OK, "{uri}");
    json_body(response).await
}

fn entry(activity: &str, status: &str, undo: Option<Value>) -> NewEntry {
    NewEntry {
        activity: activity.into(),
        action: "noop".into(),
        target: "10.0.0.5".into(),
        level: "confirm".into(),
        status: status.into(),
        reason: "because".into(),
        actor: "omnia".into(),
        details: json!({ "from": "off", "to": "confirm" }),
        undo,
    }
}

async fn automation_at(app: &TestApp, admin: &str, activity: &str, level: &str) {
    let request = Request::put(format!("/api/automations/{activity}"))
        .header("cookie", format!("omnia_session={admin}"))
        .header("content-type", "application/json")
        .body(Body::from(format!(r#"{{"level": "{level}"}}"#)))
        .unwrap();
    assert_eq!(app.from(LAN_CLIENT).oneshot(request).await.unwrap().status(), StatusCode::OK);
}

async fn record(app: &TestApp, e: NewEntry) -> i64 {
    automation_log::record(&app.ctx, e).await.unwrap()
}

async fn age(app: &TestApp, id: i64, days: i64) {
    let at = (chrono::Utc::now() - chrono::Duration::days(days)).format("%Y-%m-%dT%H:%M:%SZ").to_string();
    sqlx::query("UPDATE automation_log SET created_at = ? WHERE id = ?").bind(at).bind(id).execute(&app.pool).await.unwrap();
}

fn ids(page: &Value) -> Vec<i64> {
    page["entries"].as_array().unwrap().iter().map(|e| e["id"].as_i64().unwrap()).collect()
}

#[tokio::test]
async fn entries_are_listed_newest_first_without_the_undo_payload() {
    let app = TestApp::new("autolog-list").await;
    let viewer = common::session_with_user(&app.pool, "eye", "Viewer").await;
    let empty = get(&app, &viewer, "/api/automations/log").await;
    assert_eq!(empty, json!({ "entries": [], "next_before_id": null }));

    let first = record(&app, entry("nightly_scan", "proposed", None)).await;
    let second = record(&app, entry("wake_on_lan", "done", Some(json!({ "secret": "x" })))).await;
    let page = get(&app, &viewer, "/api/automations/log").await;
    assert_eq!(ids(&page), [second, first]);
    assert_eq!(page["next_before_id"], Value::Null);
    let newest = &page["entries"][0];
    assert_eq!(newest["details"], json!({ "from": "off", "to": "confirm" }));
    assert_eq!(newest["undo_available"], true);
    assert_eq!(page["entries"][1]["undo_available"], false);
    assert!(newest.get("undo_json").is_none() && newest.get("details_json").is_none());
    assert!(!page.to_string().contains("secret"));
    for key in ["created_at", "activity", "action", "target", "level", "status", "reason", "actor", "decided_at", "decided_by", "undone_at", "undone_by"] {
        assert!(newest.get(key).is_some(), "{key}");
    }
}

#[tokio::test]
async fn pages_and_filters() {
    let app = TestApp::new("autolog-pages").await;
    let viewer = common::session_with_user(&app.pool, "eye", "Viewer").await;
    let mut all = Vec::new();
    for i in 0..5 {
        let activity = if i % 2 == 0 { "nightly_scan" } else { "wake_on_lan" };
        let status = if i < 2 { "done" } else { "proposed" };
        all.push(record(&app, entry(activity, status, None)).await);
    }
    all.reverse();

    let page = get(&app, &viewer, "/api/automations/log?limit=2").await;
    assert_eq!(ids(&page), all[..2]);
    assert_eq!(page["next_before_id"], all[1]);
    let page = get(&app, &viewer, &format!("/api/automations/log?limit=2&before_id={}", all[1])).await;
    assert_eq!(ids(&page), all[2..4]);
    let page = get(&app, &viewer, &format!("/api/automations/log?limit=2&before_id={}", all[3])).await;
    assert_eq!(ids(&page), all[4..]);
    assert_eq!(page["next_before_id"], Value::Null);

    let page = get(&app, &viewer, "/api/automations/log?activity=nightly_scan").await;
    assert_eq!(ids(&page).len(), 3);
    let page = get(&app, &viewer, "/api/automations/log?activity=wake_on_lan&status=done").await;
    assert_eq!(ids(&page).len(), 1);

    for bad in ["limit=0", "limit=201", "limit=x", "before_id=x", "status=finished"] {
        let response = send(&app, &viewer, "GET", &format!("/api/automations/log?{bad}")).await;
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY, "{bad}");
    }
}

#[tokio::test]
async fn confirm_and_reject_only_from_awaiting_confirmation() {
    let app = TestApp::new("autolog-decide").await;
    let admin = sessions::create(&app.pool, "boss", "Administrator", "10.99.0.7").await.unwrap();
    let to_confirm = record(&app, entry("device_assignment", "awaiting_confirmation", None)).await;
    let to_reject = record(&app, entry("device_assignment", "awaiting_confirmation", None)).await;
    let proposed = record(&app, entry("device_assignment", "proposed", None)).await;
    automation_at(&app, &admin, "device_assignment", "confirm").await;

    let response = send(&app, &admin, "POST", &format!("/api/automations/log/{to_confirm}/confirm")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body(response).await;
    assert_eq!((body["status"].as_str(), body["decided_by"].as_str()), (Some("confirmed"), Some("boss")));
    assert!(body["decided_at"].as_str().unwrap().ends_with('Z'));

    let response = send(&app, &admin, "POST", &format!("/api/automations/log/{to_reject}/reject")).await;
    assert_eq!(json_body(response).await["status"], "rejected");

    for (id, verb) in [(to_confirm, "confirm"), (to_confirm, "reject"), (to_reject, "confirm"), (proposed, "confirm")] {
        let response = send(&app, &admin, "POST", &format!("/api/automations/log/{id}/{verb}")).await;
        assert_eq!(response.status(), StatusCode::CONFLICT, "{id} {verb}");
        assert!(json_body(response).await["detail"].is_string());
    }
    for verb in ["confirm", "reject", "undo"] {
        let response = send(&app, &admin, "POST", &format!("/api/automations/log/999/{verb}")).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{verb}");
    }
    let response = send(&app, &admin, "POST", "/api/automations/log/abc/confirm").await;
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn undo_only_when_available() {
    let app = TestApp::new("autolog-undo").await;
    let admin = sessions::create(&app.pool, "boss", "Administrator", "10.99.0.7").await.unwrap();
    let undoable = record(&app, entry("wake_on_lan", "done", Some(json!({ "mac": "AA" })))).await;
    let no_undo = record(&app, entry("wake_on_lan", "done", None)).await;
    let failed = record(&app, entry("wake_on_lan", "failed", Some(json!({})))).await;

    let response = send(&app, &admin, "POST", &format!("/api/automations/log/{undoable}/undo")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body(response).await;
    assert_eq!((body["status"].as_str(), body["undone_by"].as_str(), body["undo_available"].as_bool()), (Some("undone"), Some("boss"), Some(false)));

    for id in [undoable, no_undo, failed] {
        let response = send(&app, &admin, "POST", &format!("/api/automations/log/{id}/undo")).await;
        assert_eq!(response.status(), StatusCode::CONFLICT, "{id}");
    }
}

#[tokio::test]
async fn read_users_cannot_decide() {
    let app = TestApp::new("autolog-roles").await;
    let id = record(&app, entry("device_assignment", "awaiting_confirmation", Some(json!({})))).await;
    for role in ["Viewer", "Manager"] {
        let token = common::session_with_user(&app.pool, "u", role).await;
        for verb in ["confirm", "reject", "undo"] {
            let response = send(&app, &token, "POST", &format!("/api/automations/log/{id}/{verb}")).await;
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "{role} {verb}");
        }
    }
    let admin = sessions::create(&app.pool, "boss", "Administrator", "10.99.0.7").await.unwrap();
    assert_eq!(get(&app, &admin, "/api/automations/log").await["entries"][0]["status"], "awaiting_confirmation");
}

#[tokio::test]
async fn unconfirmed_entries_expire_after_seven_days() {
    let app = TestApp::new("autolog-expiry").await;
    let admin = sessions::create(&app.pool, "boss", "Administrator", "10.99.0.7").await.unwrap();
    let old = record(&app, entry("device_quarantine", "awaiting_confirmation", None)).await;
    let fresh = record(&app, entry("device_quarantine", "awaiting_confirmation", None)).await;
    let old_done = record(&app, entry("device_quarantine", "done", None)).await;
    age(&app, old, 8).await;
    age(&app, fresh, 6).await;
    age(&app, old_done, 8).await;

    let response = send(&app, &admin, "POST", &format!("/api/automations/log/{old}/confirm")).await;
    assert_eq!(response.status(), StatusCode::CONFLICT, "an expired entry cannot be confirmed");
    let page = get(&app, &admin, "/api/automations/log").await;
    let status = |id: i64| page["entries"].as_array().unwrap().iter().find(|e| e["id"] == id).unwrap()["status"].clone();
    assert_eq!((status(old), status(fresh), status(old_done)), (json!("expired"), json!("awaiting_confirmation"), json!("done")));
}

#[tokio::test]
async fn retention_drops_old_entries_and_caps_the_row_count() {
    let app = TestApp::new("autolog-retention").await;
    let ancient = record(&app, entry("nightly_scan", "done", None)).await;
    let kept = record(&app, entry("nightly_scan", "done", None)).await;
    age(&app, ancient, 181).await;
    age(&app, kept, 179).await;
    record(&app, entry("nightly_scan", "done", None)).await;
    let left: Vec<i64> = sqlx::query_scalar("SELECT id FROM automation_log ORDER BY id").fetch_all(&app.pool).await.unwrap();
    assert!(!left.contains(&ancient) && left.contains(&kept));

    // fill past the cap in one statement, then one more insert trims the oldest rows
    sqlx::query(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 20005) \
         INSERT INTO automation_log (created_at, activity, action, level, status, actor) \
         SELECT strftime('%Y-%m-%dT%H:%M:%SZ', 'now'), 'nightly_scan', 'noop', 'auto', 'done', 'omnia' FROM n",
    )
    .execute(&app.pool)
    .await
    .unwrap();
    let newest = record(&app, entry("nightly_scan", "done", None)).await;
    let (count, max): (i64, i64) = sqlx::query_as("SELECT COUNT(*), MAX(id) FROM automation_log").fetch_one(&app.pool).await.unwrap();
    assert_eq!((count, max), (20_000, newest));
}

#[tokio::test]
async fn confirm_is_refused_once_the_activity_level_was_lowered() {
    let app = TestApp::new("autolog-level-lowered").await;
    let admin = sessions::create(&app.pool, "boss", "Administrator", "10.99.0.7").await.unwrap();
    automation_at(&app, &admin, "wake_on_lan", "confirm").await;
    let waiting = record(&app, entry("wake_on_lan", "awaiting_confirmation", None)).await;
    let rejectable = record(&app, entry("wake_on_lan", "awaiting_confirmation", None)).await;
    automation_at(&app, &admin, "wake_on_lan", "suggest").await;

    let response = send(&app, &admin, "POST", &format!("/api/automations/log/{waiting}/confirm")).await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    assert_eq!(json_body(response).await, json!({ "detail": "Activity no longer allows this action" }));
    let entries = get(&app, &admin, "/api/automations/log?activity=wake_on_lan&status=expired").await["entries"].clone();
    assert_eq!(entries.as_array().unwrap().len(), 1);
    assert_eq!(entries[0]["id"], waiting);
    assert!(entries[0]["decided_by"].is_null(), "nobody decided it");

    // rejecting stays possible: it runs nothing
    let response = send(&app, &admin, "POST", &format!("/api/automations/log/{rejectable}/reject")).await;
    assert_eq!(response.status(), StatusCode::OK);
}
