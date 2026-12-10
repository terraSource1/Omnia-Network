// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Watching the watcher: the public heartbeat (shape, no data leak, rate limit) and the
//! human-approved anomaly baseline through its routes and the feed (learning → proposed →
//! approved by an Admin only → drift raises BASELINE_DRIFT → re-learn keeps the approved one).

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::anomaly_baseline_routes::{self, DRIFT_THREAT};
use omnia_backend_rust::{anomaly_baseline, heartbeat, sessions};
use serde_json::Value;
use tower::ServiceExt;

async fn call(app: &TestApp, peer: &str, method: &str, uri: &str, token: Option<&str>) -> (StatusCode, Value, axum::http::HeaderMap) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(token) = token {
        builder = builder.header("cookie", format!("omnia_session={token}"));
    }
    let response = app.from(peer).oneshot(builder.body(Body::empty()).unwrap()).await.unwrap();
    let (status, headers) = (response.status(), response.headers().clone());
    (status, json_body(response).await, headers)
}

#[tokio::test]
async fn heartbeat_answers_only_ok_and_time_without_a_session() {
    let app = TestApp::new("dw-heartbeat").await;
    let peer = "10.55.0.1:40000";
    let before = chrono::Utc::now().timestamp();
    let (status, body, headers) = call(&app, peer, "GET", "/api/heartbeat", None).await;
    assert_eq!(status, StatusCode::OK);
    let keys: Vec<&String> = body.as_object().unwrap().keys().collect();
    assert_eq!(keys, ["ok", "ts"], "nothing else leaks: {body}");
    assert_eq!(body["ok"], true);
    assert!(body["ts"].as_i64().unwrap() >= before);
    assert_eq!(headers["cache-control"], "no-store");
    assert!(heartbeat::last_seen().unwrap() >= before);
    // a session or not, the answer is the same
    let token = sessions::create(&app.pool, "boss", "Administrator", "10.55.0.1").await.unwrap();
    let (_, with_session, _) = call(&app, peer, "GET", "/api/heartbeat", Some(&token)).await;
    assert_eq!(with_session.as_object().unwrap().len(), 2);
}

#[tokio::test]
async fn heartbeat_is_rate_limited_per_client() {
    let app = TestApp::new("dw-heartbeat-limit").await;
    let peer = "10.55.0.12:40000";
    let mut statuses = Vec::new();
    for _ in 0..(heartbeat::PER_CLIENT_PER_MINUTE + 3) {
        statuses.push(call(&app, peer, "GET", "/api/heartbeat", None).await.0);
    }
    // the limit is per minute: the run may cross a minute boundary once
    let refused = statuses.iter().filter(|s| **s == StatusCode::TOO_MANY_REQUESTS).count();
    assert!((1..=3).contains(&refused), "{statuses:?}");
    let (status, body, _) = call(&app, peer, "GET", "/api/heartbeat", None).await;
    if status == StatusCode::TOO_MANY_REQUESTS {
        assert_eq!(body["ok"], false);
        assert_eq!(body.as_object().unwrap().len(), 2);
    }
    // another client is not affected
    assert_eq!(call(&app, "10.55.0.3:40000", "GET", "/api/heartbeat", None).await.0, StatusCode::OK);
}

fn observations(latency: f64) -> Vec<(String, f64, f64, f64)> {
    (1..=3).map(|i| (format!("<b>Pump {i}</b> (10.0.5.{i})"), latency + i as f64, 1.0, 0.0)).collect()
}

async fn drift_threats(app: &TestApp) -> Vec<(String, String)> {
    sqlx::query_as("SELECT severity, details FROM Network_Threats WHERE threat_type = ?").bind(DRIFT_THREAT).fetch_all(&app.pool).await.unwrap()
}

#[tokio::test]
async fn baseline_learns_waits_for_an_admin_and_watches_for_drift() {
    let app = TestApp::new("dw-baseline").await;
    let admin = sessions::create(&app.pool, "boss", "Administrator", "10.99.0.7").await.unwrap();
    let worker = common::session_with_user(&app.pool, "op", "Worker").await;
    let manager = common::session_with_user(&app.pool, "mgr", "Manager").await;
    let get = |token: String| {
        let app = &app;
        async move { call(app, LAN_CLIENT, "GET", "/api/anomaly/baseline", Some(&token)).await }
    };

    // no session: refused; any role reads it
    assert_eq!(call(&app, LAN_CLIENT, "GET", "/api/anomaly/baseline", None).await.0, StatusCode::UNAUTHORIZED);
    let (status, body, _) = get(worker.clone()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["state"], "learning");
    assert!(body["proposed"].is_null() && body["approved"].is_null());
    // nothing to approve yet
    assert_eq!(call(&app, LAN_CLIENT, "POST", "/api/anomaly/baseline/approve", Some(&admin)).await.0, StatusCode::CONFLICT);

    // learning: enough samples, but the 24 h window is still open
    let t0 = chrono::Utc::now().timestamp() - 3 * 86_400;
    for i in 0..10 {
        anomaly_baseline_routes::on_cycle_at(&app.ctx, &observations(10.0), t0 + i * 60).await;
    }
    let (_, body, _) = get(worker.clone()).await;
    assert_eq!(body["state"], "learning");
    assert_eq!(body["learning"]["samples"], 30);
    assert_eq!(body["learning"]["devices"], 3);
    // window over: proposed and frozen
    let t1 = t0 + anomaly_baseline::DEFAULT_WINDOW_SECS + 60;
    anomaly_baseline_routes::on_cycle_at(&app.ctx, &observations(10.0), t1).await;
    let (_, body, _) = get(worker.clone()).await;
    assert_eq!(body["state"], "proposed", "{body}");
    // the first observation past the window closes it; the rest of that cycle is not learned
    assert_eq!(body["proposed"]["metrics"]["samples"], 31);
    assert_eq!(body["proposed"]["metrics"]["latency_ms"], 12.0);
    assert_eq!(body["proposed"]["devices"][0]["device"], "<b>Pump 1</b> (10.0.5.1)", "raw data: the UI escapes it");
    let stored: String = sqlx::query_scalar("SELECT state FROM anomaly_baseline WHERE id = 1").fetch_one(&app.pool).await.unwrap();
    assert_eq!(stored, "proposed");

    // only an Admin approves
    for token in [&worker, &manager] {
        assert_eq!(call(&app, LAN_CLIENT, "POST", "/api/anomaly/baseline/approve", Some(token)).await.0, StatusCode::FORBIDDEN);
        assert_eq!(call(&app, LAN_CLIENT, "POST", "/api/anomaly/baseline/relearn", Some(token)).await.0, StatusCode::FORBIDDEN);
    }
    assert_eq!(get(worker.clone()).await.1["state"], "proposed");
    let (status, body, _) = call(&app, LAN_CLIENT, "POST", "/api/anomaly/baseline/approve", Some(&admin)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["state"], "approved");
    assert_eq!(body["approved"]["approved_by"], "boss");
    assert_eq!(body["approved"]["metrics"]["latency_ms"], 12.0);
    assert!(body["proposed"].is_null());
    assert_eq!(call(&app, LAN_CLIENT, "POST", "/api/anomaly/baseline/approve", Some(&admin)).await.0, StatusCode::CONFLICT);
    let stored: String = sqlx::query_scalar("SELECT state FROM anomaly_baseline WHERE id = 1").fetch_one(&app.pool).await.unwrap();
    assert_eq!(stored, "approved");

    // live values in line: no drift
    let t2 = t1 + 3600;
    for i in 0..10 {
        anomaly_baseline_routes::on_cycle_at(&app.ctx, &observations(11.0), t2 + i * 30).await;
    }
    assert!(drift_threats(&app).await.is_empty());
    assert_eq!(get(worker.clone()).await.1["live"]["latency_ms"], 13.0);
    // the live latency climbs far above the approved one: one BASELINE_DRIFT
    for i in 0..40 {
        anomaly_baseline_routes::on_cycle_at(&app.ctx, &observations(60.0), t2 + 600 + i * 30).await;
    }
    let threats = drift_threats(&app).await;
    assert_eq!(threats.len(), 1, "{threats:?}");
    assert_eq!(threats[0].0, "HIGH");
    assert!(threats[0].1.contains("latency_ms 12.0 ->"), "{}", threats[0].1);
    let (_, body, _) = get(worker.clone()).await;
    assert_eq!(body["drift"]["items"][0]["metric"], "latency_ms");

    // re-learning needs an Admin and keeps the approved baseline in force
    let (status, body, _) = call(&app, LAN_CLIENT, "POST", "/api/anomaly/baseline/relearn", Some(&admin)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["state"], "learning");
    assert_eq!(body["approved"]["approved_by"], "boss");
    assert_eq!(body["learning"]["samples"], 0);
}
