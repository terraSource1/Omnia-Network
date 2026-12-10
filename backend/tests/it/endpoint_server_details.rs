// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Server details of an Omnia agent (endpoint_server_details.rs, session 20b-srv C): the status
//! message's load, throughput, interfaces and partition file systems are cleaned, kept per agent
//! (the newest wins), shown at Read level with the disk-full forecast from the server history, and
//! removed with the agent.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::endpoint_agents::{self, TOKEN_HEADER};
use omnia_backend_rust::endpoint_server_details::MAX_INTERFACES;
use omnia_backend_rust::metrics_store::{record_samples, Sample};
use omnia_backend_rust::util_time::now_secs;
use serde_json::{json, Value};
use tower::ServiceExt;

async fn app(name: &str) -> TestApp {
    let app = TestApp::new(name).await;
    endpoint_agents::ensure_tables(&app.pool).await.unwrap();
    // the per-agent rate limiter is process-wide: each test's agents get their own ids
    static NEXT: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(1);
    let first = 500_000 + NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed) * 1000;
    sqlx::query("INSERT INTO sqlite_sequence (name, seq) VALUES ('endpoint_agents', ?)").bind(first).execute(&app.pool).await.unwrap();
    app
}

async fn call(app: &TestApp, role: &str, method: &str, uri: &str) -> (StatusCode, Value) {
    let token = common::session_with_user(&app.pool, &format!("user-{role}"), role).await;
    let request = Request::builder().method(method).uri(uri).header("cookie", format!("omnia_session={token}")).body(Body::empty()).unwrap();
    let response = app.from(LAN_CLIENT).oneshot(request).await.unwrap();
    let status = response.status();
    (status, json_body(response).await)
}

async fn admin_json(app: &TestApp, method: &str, uri: &str, body: Value) -> (StatusCode, Value) {
    let token = common::session_with_user(&app.pool, "user-Administrator", "Administrator").await;
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("cookie", format!("omnia_session={token}"))
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = app.from(LAN_CLIENT).oneshot(request).await.unwrap();
    let status = response.status();
    (status, json_body(response).await)
}

async fn agent(app: &TestApp, uri: &str, token: &str, body: Value) -> (StatusCode, Value) {
    let request = Request::builder().method("POST").uri(uri).header("content-type", "application/json").header(TOKEN_HEADER, token);
    let response = app.from("10.99.0.50:50000").oneshot(request.body(Body::from(body.to_string())).unwrap()).await.unwrap();
    let status = response.status();
    (status, json_body(response).await)
}

async fn enrolled(app: &TestApp, hostname: &str) -> (i64, String) {
    let (status, _) = admin_json(app, "PUT", "/api/endpoint/settings", json!({ "enabled": true })).await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = admin_json(app, "POST", "/api/endpoint/agents/enrolment-codes", json!({ "os": "linux" })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let code = body["code"].as_str().unwrap().to_string();
    let request = Request::builder().method("POST").uri("/api/endpoint/enrol").header("content-type", "application/json");
    let enrol = json!({ "code": code, "hostname": hostname, "os": "linux", "version": "0.2.0" });
    let response = app.from("10.99.0.50:50000").oneshot(request.body(Body::from(enrol.to_string())).unwrap()).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body(response).await;
    (body["agent_id"].as_i64().unwrap(), body["token"].as_str().unwrap().to_string())
}

/// A status of a Linux server agent of session 20b-srv.
fn status(at: f64, load_one: f64) -> Value {
    json!({
        "cpu_percent": 7.5, "ram_used_mb": 1024, "ram_total_mb": 4096, "uptime_secs": 7200, "collected_at": at,
        "disks": [{ "mount": "/", "used_gb": 64.0, "total_gb": 100.0, "fs": "ext4", "used_percent": 64.2 },
                  { "mount": "/srv<b>", "used_gb": 1.0, "total_gb": 4.0, "fs": "xfs" }],
        "services": [{ "name": "ssh", "state": "running" }, { "name": "nginx", "state": "failed" }],
        "load": { "one": load_one, "five": 0.4, "fifteen": 0.3 },
        "disk_io": { "read_bps": 1500.0, "write_bps": 2500.0 },
        "net": { "rx_bps": 1000.0, "tx_bps": 200.0, "interfaces": [{ "name": "eth0", "rx_bps": 1000.0, "tx_bps": 200.0 }] },
    })
}

#[tokio::test]
async fn the_details_show_the_newest_extras_and_the_forecast() {
    let app = app("srv-details").await;
    let (id, token) = enrolled(&app, "web-1").await;
    let now = now_secs();
    // seven days of a root partition growing 2 points a day (as the server history keeps it)
    let target = format!("srv:agent:{id}");
    let samples: Vec<Sample> = (0..=28)
        .map(|i| Sample {
            source: "agent",
            device_id: None,
            target: target.clone(),
            metric: "disk./.percent".into(),
            value: 50.0 + 2.0 * i as f64 / 4.0,
            ts: now - 7.0 * 86_400.0 + i as f64 * 21_600.0,
        })
        .collect();
    record_samples(&app.pool, &samples).await.unwrap();

    let (code, body) = agent(&app, "/api/endpoint/status", &token, status(now - 60.0, 0.5)).await;
    assert_eq!((code, body["stored"].as_bool()), (StatusCode::OK, Some(true)), "{body}");
    // a queued older status is stored as a sample but does not replace the newest extras
    let (code, body) = agent(&app, "/api/endpoint/status", &token, status(now - 3600.0, 9.0)).await;
    assert_eq!((code, body["stored"].as_bool()), (StatusCode::OK, Some(true)), "{body}");

    let (code, d) = call(&app, "Viewer", "GET", &format!("/api/endpoint/agents/{id}/details")).await;
    assert_eq!(code, StatusCode::OK, "{d}");
    assert_eq!(d["load"], json!({ "one": 0.5, "five": 0.4, "fifteen": 0.3 }));
    assert_eq!(d["disk_io"], json!({ "read_bps": 1500.0, "write_bps": 2500.0 }));
    assert_eq!(d["net"]["interfaces"], json!([{ "name": "eth0", "rx_bps": 1000.0, "tx_bps": 200.0 }]));
    assert_eq!(d["uptime_secs"], json!(7200.0));
    assert_eq!(d["disks"][0], json!({ "mount": "/", "used_gb": 64.0, "total_gb": 100.0, "fs": "ext4", "used_percent": 64.2 }));
    assert_eq!(d["disks"][1]["used_percent"], json!(25.0), "from the GB values when the agent sends no percent");
    assert_eq!(d["disks"][1]["mount"], json!("/srv<b>"), "kept as text, escaped by the UI");
    assert_eq!(d["services"], json!([{ "name": "ssh", "state": "running" }, { "name": "nginx", "state": "failed" }]));
    // every partition the history knows: "/" with its week, "/srv<b>" only from this status
    let forecast = d["forecast"].as_array().unwrap();
    assert_eq!(forecast.len(), 2, "{d}");
    let root = forecast.iter().find(|f| f["mount"] == "/").expect("root partition");
    let per_day = root["per_day"].as_f64().unwrap();
    assert!((1.9..=2.1).contains(&per_day), "{per_day}");
    let srv = forecast.iter().find(|f| f["mount"] == "/srv<b>").expect("second partition");
    assert_eq!(srv["days_to_full"], Value::Null, "one reading is not a trend");
    let days = root["days_to_full"].as_f64().unwrap();
    assert!((17.0..=19.0).contains(&days), "{days}");

    // unknown agent, wrong token
    let (code, _) = call(&app, "Viewer", "GET", "/api/endpoint/agents/999999/details").await;
    assert_eq!(code, StatusCode::NOT_FOUND);
    let request = Request::builder().uri(format!("/api/endpoint/agents/{id}/details")).header(TOKEN_HEADER, &token).body(Body::empty()).unwrap();
    assert_eq!(app.from("10.99.0.50:50000").oneshot(request).await.unwrap().status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn an_agent_without_server_data_has_empty_details() {
    let app = app("srv-empty").await;
    let (id, token) = enrolled(&app, "pc-2").await;
    let (code, d) = call(&app, "Viewer", "GET", &format!("/api/endpoint/agents/{id}/details")).await;
    assert_eq!(code, StatusCode::OK, "{d}");
    assert_eq!((d["sample_ts"].clone(), d["extras_ts"].clone(), d["forecast"].clone()), (Value::Null, Value::Null, json!([])));
    // an older agent's status (no extras) gives a sample and null extras
    let old = json!({ "cpu_percent": 3, "ram_used_mb": 1, "ram_total_mb": 2, "uptime_secs": 5, "collected_at": now_secs(),
                      "disks": [{ "mount": "C:\\", "used_gb": 10.0, "total_gb": 40.0 }], "services": [] });
    let (code, _) = agent(&app, "/api/endpoint/status", &token, old).await;
    assert_eq!(code, StatusCode::OK);
    let (_, d) = call(&app, "Viewer", "GET", &format!("/api/endpoint/agents/{id}/details")).await;
    assert_eq!((d["load"].clone(), d["net"].clone(), d["disk_io"].clone()), (Value::Null, Value::Null, Value::Null));
    assert_eq!(d["disks"][0]["used_percent"], json!(25.0));
}

#[tokio::test]
async fn hostile_extras_are_refused_or_dropped_and_deleting_removes_them() {
    let app = app("srv-hostile").await;
    let (id, token) = enrolled(&app, "srv-3").await;
    let mut many = status(now_secs(), 0.1);
    many["net"]["interfaces"] = json!(vec![json!({ "name": "e", "rx_bps": 1, "tx_bps": 1 }); MAX_INTERFACES + 1]);
    let (code, body) = agent(&app, "/api/endpoint/status", &token, many).await;
    assert_eq!((code, body["detail"].as_str()), (StatusCode::UNPROCESSABLE_ENTITY, Some("too many interfaces")));
    let mut odd = status(now_secs(), -5.0);
    odd["disk_io"] = json!({ "read_bps": "lots", "write_bps": 1 });
    odd["net"]["rx_bps"] = json!(1e30);
    let (code, _) = agent(&app, "/api/endpoint/status", &token, odd).await;
    assert_eq!(code, StatusCode::OK);
    let (_, d) = call(&app, "Viewer", "GET", &format!("/api/endpoint/agents/{id}/details")).await;
    assert_eq!((d["load"].clone(), d["disk_io"].clone()), (Value::Null, Value::Null), "{d}");
    assert_eq!(d["net"]["rx_bps"], json!(1e12), "clamped");

    // an agent is revoked before it can be deleted
    let (code, _) = call(&app, "Administrator", "POST", &format!("/api/endpoint/agents/{id}/revoke")).await;
    assert_eq!(code, StatusCode::OK);
    let (code, _) = call(&app, "Administrator", "DELETE", &format!("/api/endpoint/agents/{id}")).await;
    assert_eq!(code, StatusCode::OK);
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM endpoint_server_latest").fetch_one(&app.pool).await.unwrap();
    assert_eq!(n, 0);
}
