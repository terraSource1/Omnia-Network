// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! `POST /api/endpoint/network` (host_inventory/agent.rs, session 19f part B): an agent's listening
//! ports, connections and security updates, stored as its latest snapshot with
//! `source_kind = "agent"`. Agent-token auth and switch, caps, untrusted strings, deletion.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::endpoint_agents::{self, TOKEN_HEADER};
use omnia_backend_rust::util_time::now_secs;
use serde_json::{json, Value};
use tower::ServiceExt;

const NETWORK: &str = "/api/endpoint/network";

async fn app(name: &str) -> TestApp {
    let app = TestApp::new(name).await;
    endpoint_agents::ensure_tables(&app.pool).await.unwrap();
    // the per-agent rate limiter is process-wide: each test's agents get their own ids
    static NEXT: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(1);
    let first = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed) * 1000;
    sqlx::query("INSERT INTO sqlite_sequence (name, seq) VALUES ('endpoint_agents', ?)").bind(first).execute(&app.pool).await.unwrap();
    app
}

async fn admin(app: &TestApp, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let token = common::session_with_user(&app.pool, "user-admin", "Administrator").await;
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

async fn send(app: &TestApp, token: Option<&str>, body: String) -> (StatusCode, Value) {
    let mut request = Request::builder().method("POST").uri(NETWORK).header("content-type", "application/json");
    if let Some(token) = token {
        request = request.header(TOKEN_HEADER, token);
    }
    let response = app.from("10.99.0.50:50000").oneshot(request.body(Body::from(body)).unwrap()).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

/// Agents on, one enrolled: (id, token).
async fn enrolled(app: &TestApp, hostname: &str) -> (i64, String) {
    let (status, _) = admin(app, "PUT", "/api/endpoint/settings", Some(json!({ "enabled": true }))).await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = admin(app, "POST", "/api/endpoint/agents/enrolment-codes", Some(json!({ "os": "linux" }))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let enrol = json!({ "code": body["code"], "hostname": hostname, "os": "linux", "version": "0.2.0" });
    let request = Request::builder().method("POST").uri("/api/endpoint/enrol").header("content-type", "application/json");
    let response = app.from("10.99.0.50:50000").oneshot(request.body(Body::from(enrol.to_string())).unwrap()).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body(response).await;
    (body["agent_id"].as_i64().unwrap(), body["token"].as_str().unwrap().to_string())
}

fn report() -> Value {
    json!({
        "os": { "id": "ubuntu", "version_id": "24.04", "name": "Ubuntu 24.04.1 LTS" },
        "ports": [
            { "proto": "tcp", "addr": "0.0.0.0", "port": 22, "process": "sshd", "pid": 812 },
            { "proto": "tcp6", "addr": "::", "port": 443, "process": null, "pid": null },
        ],
        "connections": [
            { "proto": "tcp", "local_addr": "10.0.0.5", "local_port": 22, "remote_addr": "10.0.0.9", "remote_port": 50123,
              "state": "ESTABLISHED", "process": "<img src=x onerror=alert(1)>\u{1b}[31m", "pid": 4242 },
        ],
        "security_updates": [
            { "package": "openssl", "installed": "3.0.13-0ubuntu3.4", "available": "3.0.13-0ubuntu3.5", "origin": "Ubuntu:24.04/noble-security" },
        ],
        "collected_at": now_secs(),
    })
}

async fn count(app: &TestApp, table: &str, id: i64) -> i64 {
    sqlx::query_scalar(&format!("SELECT COUNT(*) FROM {table} WHERE source_kind = 'agent' AND source_id = ?")).bind(id).fetch_one(&app.pool).await.unwrap()
}

#[tokio::test]
async fn a_report_replaces_the_agents_snapshot() {
    let app = app("net-flow").await;
    let (id, token) = enrolled(&app, "srv-<b>01</b>").await;
    let (status, body) = send(&app, Some(&token), report().to_string()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!((body["ports"].as_u64(), body["connections"].as_u64(), body["security_updates"].as_u64()), (Some(2), Some(1), Some(1)));
    assert_eq!((count(&app, "host_ports", id).await, count(&app, "host_connections", id).await, count(&app, "host_security_updates", id).await), (2, 1, 1));
    let (process, pid): (Option<String>, Option<i64>) =
        sqlx::query_as("SELECT process, pid FROM host_ports WHERE source_id = ? AND port = 443").bind(id).fetch_one(&app.pool).await.unwrap();
    assert_eq!((process, pid), (None, None), "a process the agent could not see stays missing");
    let process: String = sqlx::query_scalar("SELECT process FROM host_connections WHERE source_id = ?").bind(id).fetch_one(&app.pool).await.unwrap();
    assert_eq!(process, "<img src=x onerror=alert(1)>[31m", "stored as text without control characters, escaped by the pages");
    let meta: (String, String, String) =
        sqlx::query_as("SELECT hostname, os_id, os_version FROM host_inventory_meta WHERE source_kind = 'agent' AND source_id = ?").bind(id).fetch_one(&app.pool).await.unwrap();
    assert_eq!(meta, ("srv-<b>01</b>".into(), "ubuntu".into(), "24.04".into()));

    // a new report replaces ports and connections; without a list the security updates stay
    let mut second = report();
    second["ports"] = json!([{ "proto": "udp", "addr": "0.0.0.0", "port": 53 }]);
    second["connections"] = json!([]);
    second["security_updates"] = Value::Null;
    let (status, _) = send(&app, Some(&token), second.to_string()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!((count(&app, "host_ports", id).await, count(&app, "host_connections", id).await, count(&app, "host_security_updates", id).await), (1, 0, 1));
    // an empty list clears them
    second["security_updates"] = json!([]);
    send(&app, Some(&token), second.to_string()).await;
    assert_eq!(count(&app, "host_security_updates", id).await, 0);
}

#[tokio::test]
async fn only_an_enrolled_agent_may_send() {
    let app = app("net-auth").await;
    // agents off: the path needs a session like any other
    let (status, _) = send(&app, Some("oat_whatever"), report().to_string()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (id, token) = enrolled(&app, "srv-2").await;
    let (status, _) = send(&app, None, report().to_string()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "no token");
    let (status, body) = send(&app, Some("oat_wrong"), report().to_string()).await;
    assert_eq!((status, body["detail"].as_str()), (StatusCode::UNAUTHORIZED, Some("agent_token_invalid")));
    // a user session is no agent: another method or no token never reaches the handler as an agent
    let (status, _) = admin(&app, "POST", NETWORK, Some(report())).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "the handler needs the agent token even behind an Admin session");
    let (status, _) = admin(&app, "POST", &format!("/api/endpoint/agents/{id}/revoke"), None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = send(&app, Some(&token), report().to_string()).await;
    assert_eq!((status, body["detail"].as_str()), (StatusCode::FORBIDDEN, Some("agent_revoked")));
    omnia_backend_rust::host_inventory::db::ensure_schema(&app.pool).await.unwrap();
    assert_eq!(count(&app, "host_ports", id).await, 0);
}

#[tokio::test]
async fn caps_and_bad_bodies() {
    let app = app("net-caps").await;
    let (id, token) = enrolled(&app, "srv-3").await;
    let mut big = report();
    big["ports"] = Value::Array((0..600).map(|i| json!({ "proto": "tcp", "addr": "0.0.0.0", "port": i, "process": "p".repeat(300) })).collect());
    big["connections"] = Value::Array(
        (0..2100)
            .map(|i| json!({ "proto": "tcp", "local_addr": "10.0.0.5", "local_port": 22, "remote_addr": "10.0.0.9", "remote_port": i, "state": "ESTABLISHED" }))
            .collect(),
    );
    let (status, body) = send(&app, Some(&token), big.to_string()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["truncated"], json!(true));
    assert_eq!((count(&app, "host_ports", id).await, count(&app, "host_connections", id).await), (500, 2000));
    let flags: (i64, i64) = sqlx::query_as("SELECT ports_truncated, connections_truncated FROM host_inventory_meta WHERE source_id = ?").bind(id).fetch_one(&app.pool).await.unwrap();
    assert_eq!(flags, (1, 1));
    let longest: i64 = sqlx::query_scalar("SELECT MAX(LENGTH(process)) FROM host_ports").fetch_one(&app.pool).await.unwrap();
    assert_eq!(longest, 256);

    let (status, _) = send(&app, Some(&token), "not json".into()).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let (status, _) = send(&app, Some(&token), json!({ "ports": "22" }).to_string()).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let (status, _) = send(&app, Some(&token), format!("{{\"ports\":[],\"pad\":\"{}\"}}", "x".repeat(1 << 20))).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(count(&app, "host_ports", id).await, 500, "a refused report changes nothing");
}

#[tokio::test]
async fn deleting_the_agent_removes_its_snapshot() {
    let app = app("net-delete").await;
    let (id, token) = enrolled(&app, "srv-4").await;
    let (status, _) = send(&app, Some(&token), report().to_string()).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = admin(&app, "POST", &format!("/api/endpoint/agents/{id}/revoke"), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(count(&app, "host_ports", id).await, 2, "a revoked agent's snapshot stays readable");
    let (status, _) = admin(&app, "DELETE", &format!("/api/endpoint/agents/{id}"), None).await;
    assert_eq!(status, StatusCode::OK);
    for table in ["host_inventory_meta", "host_ports", "host_connections", "host_security_updates"] {
        assert_eq!(count(&app, table, id).await, 0, "{table}");
    }
}

#[tokio::test]
async fn the_vulnerability_view_counts_the_security_updates() {
    let app = app("net-vuln").await;
    let (id, token) = enrolled(&app, "srv-5").await;
    // the agent's row in the vulnerability view (written by its software check)
    omnia_backend_rust::vuln::store::ensure_tables(&app.pool).await.unwrap();
    sqlx::query("INSERT INTO vuln_assets (asset_kind, asset_id, name, checked_at) VALUES ('agent', ?, 'srv-5', 0)").bind(id).execute(&app.pool).await.unwrap();
    let counted = || async {
        sqlx::query_scalar::<_, i64>("SELECT security_updates FROM vuln_assets WHERE asset_kind = 'agent' AND asset_id = ?").bind(id).fetch_one(&app.pool).await.unwrap()
    };
    let mut body = report();
    body["security_updates"] = json!([{ "package": "openssl" }, { "package": "sudo" }]);
    let (status, _) = send(&app, Some(&token), body.to_string()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(counted().await, 2);
    body["security_updates"] = Value::Null;
    body["collected_at"] = json!(now_secs());
    send(&app, Some(&token), body.to_string()).await;
    assert_eq!(counted().await, 2, "no list: the count stays");
    body["security_updates"] = json!([]);
    body["collected_at"] = json!(now_secs());
    send(&app, Some(&token), body.to_string()).await;
    assert_eq!(counted().await, 0);
}

/// A server agent's telemetry push from this machine with the token of its server, with or
/// without the endpoint token of `--report-network`.
async fn push_telemetry(app: &TestApp, server_id: &str, token: Option<&str>) {
    let body = json!({ "server_id": server_id, "server_name": "Test server", "hardware": { "cpu_overall_pct": 12.5 } });
    let server_token = common::server_token(&app.pool, server_id).await;
    let mut request = Request::builder()
        .method("POST")
        .uri("/api/server/telemetry-push")
        .header("content-type", "application/json")
        .header("x-server-token", server_token);
    if let Some(token) = token {
        request = request.header(TOKEN_HEADER, token);
    }
    let response = app.from("127.0.0.1:50000").oneshot(request.body(Body::from(body.to_string())).unwrap()).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

async fn server_node(app: &TestApp, server_id: &str) -> Value {
    let (status, body) = admin(app, "GET", &format!("/api/server/metrics?server_id={server_id}"), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["cpu_history"].as_array().map(Vec::len), Some(1), "the pushed CPU sample is in the history");
    body["server_node"].clone()
}

#[tokio::test]
async fn a_server_agent_push_with_the_endpoint_token_links_its_inventory() {
    let app = app("server-link").await;
    let (id, token) = enrolled(&app, "srv-link").await;
    push_telemetry(&app, "link-node-a", Some(&token)).await;
    assert_eq!(server_node(&app, "link-node-a").await["inventory"], json!({ "kind": "agent", "id": id }));

    // no token, a wrong one or a revoked agent: no link
    push_telemetry(&app, "link-node-b", None).await;
    assert!(server_node(&app, "link-node-b").await.get("inventory").is_none());
    push_telemetry(&app, "link-node-c", Some("not-a-token")).await;
    assert!(server_node(&app, "link-node-c").await.get("inventory").is_none());
    let (status, _) = admin(&app, "POST", &format!("/api/endpoint/agents/{id}/revoke"), Some(json!({}))).await;
    assert_eq!(status, StatusCode::OK);
    push_telemetry(&app, "link-node-d", Some(&token)).await;
    assert!(server_node(&app, "link-node-d").await.get("inventory").is_none());
}
