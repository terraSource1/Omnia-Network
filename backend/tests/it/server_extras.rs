// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 20b-srv, part D: the new open port alert between two reports of an Omnia agent
//! (`host_inventory::port_watch`) and `GET /api/host-inventory/hosts/:kind/:id/extras` (the TLS
//! checks naming the server, the port changes, the log terms), with its access level.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::endpoint_agents::{self, TOKEN_HEADER};
use omnia_backend_rust::service_checks::{self, CheckInput, Kind};
use serde_json::{json, Value};
use tower::ServiceExt;

async fn call(app: &TestApp, role: &str, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let token = common::session_with_user(&app.pool, &format!("user-{role}"), role).await;
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("cookie", format!("omnia_session={token}"))
        .header("content-type", "application/json")
        .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
        .unwrap();
    let response = app.from(LAN_CLIENT).oneshot(request).await.unwrap();
    let status = response.status();
    (status, json_body(response).await)
}

async fn enrolled(app: &TestApp, hostname: &str) -> (i64, String) {
    let (status, _) = call(app, "Administrator", "PUT", "/api/endpoint/settings", Some(json!({ "enabled": true }))).await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = call(app, "Administrator", "POST", "/api/endpoint/agents/enrolment-codes", Some(json!({ "os": "linux" }))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let enrol = json!({ "code": body["code"], "hostname": hostname, "os": "linux", "version": "0.2.0" });
    let request = Request::builder().method("POST").uri("/api/endpoint/enrol").header("content-type", "application/json");
    let response = app.from("10.99.0.60:50000").oneshot(request.body(Body::from(enrol.to_string())).unwrap()).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body(response).await;
    (body["agent_id"].as_i64().unwrap(), body["token"].as_str().unwrap().to_string())
}

async fn report(app: &TestApp, token: &str, ports: Value) {
    let request = Request::builder().method("POST").uri("/api/endpoint/network").header("content-type", "application/json").header(TOKEN_HEADER, token);
    let body = json!({ "ports": ports, "connections": [] });
    let response = app.from("10.99.0.60:50000").oneshot(request.body(Body::from(body.to_string())).unwrap()).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

async fn new_port_threats(app: &TestApp) -> Vec<(String, String)> {
    sqlx::query_as("SELECT details, severity FROM Network_Threats WHERE threat_type = 'SERVER_NEW_OPEN_PORT' ORDER BY id").fetch_all(&app.pool).await.unwrap()
}

#[tokio::test]
async fn a_new_open_port_of_an_agent_is_an_alert_and_shows_on_the_server_page() {
    let app = TestApp::new("server-extras-ports").await;
    endpoint_agents::ensure_tables(&app.pool).await.unwrap();
    let (id, token) = enrolled(&app, "web-1").await;

    report(&app, &token, json!([{ "proto": "tcp", "addr": "0.0.0.0", "port": 22, "process": "sshd" }, { "proto": "tcp6", "addr": "::", "port": 443 }])).await;
    assert!(new_port_threats(&app).await.is_empty(), "the first report is the baseline");

    // 3306 opens on every address, 6379 on loopback only, 443 closes
    let second = json!([
        { "proto": "tcp", "addr": "0.0.0.0", "port": 22, "process": "sshd" },
        { "proto": "tcp", "addr": "0.0.0.0", "port": 3306, "process": "mysqld" },
        { "proto": "tcp", "addr": "127.0.0.1", "port": 6379, "process": "redis" },
    ]);
    report(&app, &token, second.clone()).await;
    let threats = new_port_threats(&app).await;
    assert_eq!(threats, vec![("New open port on server web-1: tcp/3306 (mysqld)".to_string(), "MEDIUM".to_string())]);
    // the same report again: nothing new
    report(&app, &token, second).await;
    assert_eq!(new_port_threats(&app).await.len(), 1);
    // a report without a port list is not compared
    let request = Request::builder().method("POST").uri("/api/endpoint/network").header("content-type", "application/json").header(TOKEN_HEADER, &token);
    let response = app.from("10.99.0.60:50000").oneshot(request.body(Body::from(json!({ "connections": [] }).to_string())).unwrap()).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let stored: String = sqlx::query_scalar("SELECT ports FROM host_port_watch WHERE source_kind = 'agent' AND source_id = ?").bind(id).fetch_one(&app.pool).await.unwrap();
    assert_eq!(stored, r#"["tcp/22","tcp/3306"]"#);

    // a TLS check naming the server by its FQDN, one naming another host, an HTTPS check
    for (name, kind, host) in [("site", Kind::Tls, "web-1.example.org"), ("other", Kind::Tls, "mail.example.org"), ("https", Kind::Https, "web-1")] {
        let input = CheckInput { name: name.into(), kind, host: host.into(), port: 443, path: String::new(), keyword: String::new(), expect_status: 0, interval_minutes: 60, enabled: true };
        service_checks::insert(&app.pool, &input, "admin").await.unwrap();
    }

    let uri = format!("/api/host-inventory/hosts/agent/{id}/extras");
    let (status, body) = call(&app, "IT Manager", "GET", &uri, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["name"], "web-1");
    assert!(body["log_terms"].as_array().unwrap().iter().any(|t| t == "web-1"));
    let certs = body["certificates"].as_array().unwrap();
    assert_eq!(certs.len(), 1);
    assert_eq!((certs[0]["name"].as_str(), certs[0]["days_left"].is_null()), (Some("site"), true));
    let events: Vec<(String, i64, bool)> = body["port_events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| (e["event"].as_str().unwrap().to_string(), e["port"].as_i64().unwrap(), e["alerted"].as_bool().unwrap()))
        .collect();
    assert_eq!(events, vec![("closed".into(), 443, false), ("opened".into(), 3306, true)], "newest first");
    assert!(body["perf"].is_null(), "the performance reading is for SSH hosts");

    // Admin like the inventory detail; unknown kind and server refused
    for role in ["Viewer", "Worker", "Manager"] {
        let (status, _) = call(&app, role, "GET", &uri, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{role}");
    }
    let (status, _) = call(&app, "IT Manager", "GET", "/api/host-inventory/hosts/node/1/extras", None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = call(&app, "IT Manager", "GET", "/api/host-inventory/hosts/ssh/999/extras", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn the_ssh_settings_carry_the_performance_reading() {
    let app = TestApp::new("server-extras-perf-settings").await;
    let (status, body) = call(&app, "Administrator", "GET", "/api/host-inventory/ssh-settings", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!((body["perf_enabled"].as_bool(), body["perf_interval_minutes"].as_i64()), (Some(true), Some(5)));
    let (status, body) = call(&app, "Administrator", "PUT", "/api/host-inventory/ssh-settings", Some(json!({ "perf_enabled": false, "perf_interval_minutes": 15 }))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!((body["perf_enabled"].as_bool(), body["perf_interval_minutes"].as_i64()), (Some(false), Some(15)));
    for bad in [json!({ "perf_interval_minutes": 0 }), json!({ "perf_interval_minutes": 61 }), json!({ "perf_enabled": "yes" })] {
        let (status, _) = call(&app, "Administrator", "PUT", "/api/host-inventory/ssh-settings", Some(bad.clone())).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
    }
}
