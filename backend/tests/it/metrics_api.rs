// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Metric history, triggers and service checks through the API: read levels, Admin-only writes,
//! fixed-field validation, trigger evaluation into the action log, anti-SSRF on service checks.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::metrics_store::{self, Sample};
use omnia_backend_rust::{sessions, triggers};
use serde_json::{json, Value};
use tower::ServiceExt;

async fn send(app: &TestApp, token: &str, method: &str, uri: &str, body: Option<Value>) -> Response {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("cookie", format!("omnia_session={token}"))
        .header("content-type", "application/json");
    let body = body.map_or_else(Body::empty, |b| Body::from(b.to_string()));
    app.from(LAN_CLIENT).oneshot(request.body(body).unwrap()).await.unwrap()
}

async fn tokens(app: &TestApp) -> (String, String) {
    let admin = sessions::create(&app.pool, "boss", "Administrator", "10.99.0.7").await.unwrap();
    let viewer = common::session_with_user(&app.pool, "eye", "Viewer").await;
    (admin, viewer)
}

fn sample(value: f64, ts: f64) -> Sample {
    Sample { source: "agent", device_id: Some(4), target: "dev:4".into(), metric: "cpu.percent".into(), value, ts }
}

#[tokio::test]
async fn series_and_lists_are_readable_by_a_viewer() {
    let app = TestApp::new("metrics-read").await;
    let (_, viewer) = tokens(&app).await;
    let now = omnia_backend_rust::util_time::now_secs();
    metrics_store::record_samples(&app.pool, &[sample(10.0, now - 120.0), sample(30.0, now - 60.0)]).await.unwrap();

    let targets = json_body(send(&app, &viewer, "GET", "/api/metrics/targets", None).await).await;
    assert_eq!(targets["targets"][0]["target"], "dev:4");
    let list = json_body(send(&app, &viewer, "GET", "/api/metrics/list?target=dev:4", None).await).await;
    assert_eq!(list["metrics"], json!(["cpu.percent"]));
    let series = json_body(send(&app, &viewer, "GET", "/api/metrics/series?target=dev:4&metric=cpu.percent", None).await).await;
    assert_eq!(series["points"].as_array().unwrap().len(), 2);
    let bad = send(&app, &viewer, "GET", "/api/metrics/series?target=dev:4&metric=cpu.percent&from=10&to=5", None).await;
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(bad).await["code"], "invalid_range");
}

#[tokio::test]
async fn triggers_are_admin_only_and_fixed_fields_only() {
    let app = TestApp::new("metrics-triggers").await;
    let (admin, viewer) = tokens(&app).await;
    let now = omnia_backend_rust::util_time::now_secs();
    metrics_store::record_samples(&app.pool, &[sample(95.0, now - 30.0)]).await.unwrap();
    let body = json!({"name": "CPU high", "target": "dev:4", "metric": "cpu.percent", "operator": ">", "threshold": 90, "for_minutes": 0, "severity": "HIGH", "channels": []});

    assert_eq!(send(&app, &viewer, "POST", "/api/triggers", Some(body.clone())).await.status(), StatusCode::FORBIDDEN);
    let mut unknown = body.clone();
    unknown["metric"] = json!("cpu.temperature");
    let refused = send(&app, &admin, "POST", "/api/triggers", Some(unknown)).await;
    assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(refused).await["code"], "unknown_metric");
    let mut expression = body.clone();
    expression["operator"] = json!("> 90 || 1");
    assert_eq!(json_body(send(&app, &admin, "POST", "/api/triggers", Some(expression)).await).await["code"], "invalid_operator");

    let created = send(&app, &admin, "POST", "/api/triggers", Some(body)).await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let id = json_body(created).await["trigger"]["id"].as_i64().unwrap();

    // the job fires once, then deduplicates; the firing is in the action log
    let events = triggers::evaluate_all(&app.ctx, now).await.unwrap();
    assert_eq!(events, vec![(id, triggers::Event::Firing)]);
    assert!(triggers::evaluate_all(&app.ctx, now + 60.0).await.unwrap().is_empty());
    let list = json_body(send(&app, &viewer, "GET", "/api/triggers", None).await).await;
    assert_eq!(list["triggers"][0]["status"], "firing");
    let log: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM automation_log WHERE activity = 'metric_trigger' AND action = 'trigger_firing'")
        .fetch_one(&app.pool)
        .await
        .unwrap();
    assert_eq!(log, 1);

    // back under the threshold: resolved
    metrics_store::record_samples(&app.pool, &[sample(10.0, now + 120.0)]).await.unwrap();
    assert_eq!(triggers::evaluate_all(&app.ctx, now + 130.0).await.unwrap(), vec![(id, triggers::Event::Resolved)]);

    assert_eq!(send(&app, &viewer, "DELETE", &format!("/api/triggers/{id}"), None).await.status(), StatusCode::FORBIDDEN);
    assert_eq!(send(&app, &admin, "DELETE", &format!("/api/triggers/{id}"), None).await.status(), StatusCode::OK);
    assert_eq!(send(&app, &admin, "DELETE", &format!("/api/triggers/{id}"), None).await.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn service_checks_refuse_loopback_and_metadata_targets() {
    let app = TestApp::new("metrics-checks").await;
    let (admin, viewer) = tokens(&app).await;
    let bad = send(&app, &admin, "POST", "/api/service-checks", Some(json!({"name": "x", "kind": "http", "host": "http://169.254.169.254/latest"}))).await;
    assert_eq!(json_body(bad).await["code"], "invalid_host");
    assert_eq!(
        send(&app, &viewer, "POST", "/api/service-checks", Some(json!({"name": "x", "kind": "tcp", "host": "10.0.0.1", "port": 22}))).await.status(),
        StatusCode::FORBIDDEN
    );

    for host in ["169.254.169.254", "127.0.0.1"] {
        let created = send(&app, &admin, "POST", "/api/service-checks", Some(json!({"name": "meta", "kind": "http", "host": host}))).await;
        assert_eq!(created.status(), StatusCode::CREATED);
        let id = json_body(created).await["check"]["id"].as_i64().unwrap();
        let run = json_body(send(&app, &admin, "POST", &format!("/api/service-checks/{id}/run"), None).await).await;
        assert_eq!(run["result"]["error"], "target_not_allowed", "{host}");
        assert_eq!(run["result"]["up"], false);
        // the result is a metric like any other
        let metrics = metrics_store::metrics_of(&app.pool, &format!("check:{id}")).await;
        assert_eq!(metrics, vec!["check.up".to_string()]);
    }
    let list = json_body(send(&app, &viewer, "GET", "/api/service-checks", None).await).await;
    assert_eq!(list["checks"].as_array().unwrap().len(), 2);
    assert_eq!(list["checks"][0]["last"]["error"], "target_not_allowed");
}
