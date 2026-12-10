// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! "Server on the internet" (server_tunnel, session 20a-net A): Admin only, reads included; the
//! POST answers once with both configs and the commands (no-store), the private keys are never
//! stored in the database nor written to the logs, only public data is listed; bad input and an
//! overlapping subnet are refused with a code; creation and removal reach the audit chain.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::sessions;
use serde_json::{json, Value};
use tower::ServiceExt;

const BASE: &str = "/api/endpoint/server-tunnel";

async fn call(app: &TestApp, role: &str, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Option<String>, Value) {
    let token = sessions::create(&app.pool, "netadmin", role, "10.99.0.7").await.unwrap();
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("cookie", format!("omnia_session={token}"))
        .header("content-type", "application/json")
        .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
        .unwrap();
    let response = app.from(LAN_CLIENT).oneshot(request).await.unwrap();
    let status = response.status();
    let cache = response.headers().get("cache-control").and_then(|v| v.to_str().ok()).map(str::to_string);
    (status, cache, json_body(response).await)
}

fn private_keys(config: &str) -> Vec<String> {
    config.lines().filter_map(|l| l.strip_prefix("PrivateKey = ")).map(str::to_string).collect()
}

/// Everything Omnia wrote to disk under the throwaway project (database, WAL, logs).
fn files_text(dir: &std::path::Path) -> String {
    let mut out = String::new();
    for entry in std::fs::read_dir(dir).unwrap().flatten() {
        let path = entry.path();
        if path.is_dir() {
            out.push_str(&files_text(&path));
        } else if let Ok(bytes) = std::fs::read(&path) {
            out.push_str(&String::from_utf8_lossy(&bytes));
        }
    }
    out
}

#[tokio::test]
async fn admin_only_reads_included() {
    let app = TestApp::new("server-tunnel-roles").await;
    for role in ["Manager", "Worker", "Viewer"] {
        assert_eq!(call(&app, role, "GET", BASE, None).await.0, StatusCode::FORBIDDEN, "{role} GET");
        let (status, _, _) = call(&app, role, "POST", BASE, Some(json!({ "name": "w", "endpoint": "web.example.org" }))).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{role} POST");
        assert_eq!(call(&app, role, "DELETE", &format!("{BASE}/1"), None).await.0, StatusCode::FORBIDDEN, "{role} DELETE");
    }
    let (status, _, body) = call(&app, "IT Manager", "GET", BASE, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["defaults"], json!({ "subnet": "10.66.0.0/24", "port": 51820 }));
    assert_eq!(body["tunnels"], json!([]));
}

#[tokio::test]
async fn private_keys_are_shown_once_and_never_kept() {
    let app = TestApp::new("server-tunnel-create").await;
    let (status, cache, body) = call(&app, "Administrator", "POST", BASE, Some(json!({ "name": "Website", "endpoint": "web.example.org" }))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(cache.as_deref(), Some("no-store"));
    let tunnel = &body["tunnel"];
    let id = tunnel["id"].as_i64().unwrap();
    assert_eq!((tunnel["omnia_ip"].as_str(), tunnel["server_ip"].as_str(), tunnel["port"].as_i64()), (Some("10.66.0.1"), Some("10.66.0.2"), Some(51820)));
    assert_eq!(tunnel["omnia_interface"], json!(format!("wg-omnia-{id}")));
    let (server_config, omnia_config) = (body["server_config"].as_str().unwrap(), body["omnia_config"].as_str().unwrap());
    let secrets: Vec<String> = private_keys(server_config).into_iter().chain(private_keys(omnia_config)).collect();
    assert_eq!(secrets.len(), 2);
    assert!(server_config.contains(&format!("PublicKey = {}", tunnel["omnia_public_key"].as_str().unwrap())));
    assert!(omnia_config.contains(&format!("PublicKey = {}", tunnel["server_public_key"].as_str().unwrap())));
    assert!(body["server_commands"].as_str().unwrap().contains(server_config));
    assert!(body["omnia_commands"].as_str().unwrap().contains(omnia_config));

    // the list carries the public data only
    let (_, _, listed) = call(&app, "Administrator", "GET", BASE, None).await;
    let text = listed.to_string();
    assert_eq!(listed["tunnels"].as_array().unwrap().len(), 1);
    assert_eq!(listed["tunnels"][0]["omnia_public_key"], tunnel["omnia_public_key"]);
    for secret in &secrets {
        assert!(!text.contains(secret.as_str()), "a private key in the list");
    }
    // the audit chain has the event, nothing on disk has a private key
    let events: Vec<(String, String)> = sqlx::query_as("SELECT actor, event FROM security_audit_chain WHERE event LIKE 'server_tunnel%'").fetch_all(&app.pool).await.unwrap();
    assert_eq!(events, vec![("netadmin".to_string(), "server_tunnel_created".to_string())]);
    sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)").execute(&app.pool).await.unwrap();
    let disk = files_text(&app.root);
    assert!(disk.contains(tunnel["omnia_public_key"].as_str().unwrap()), "the public data is stored");
    for secret in &secrets {
        assert!(!disk.contains(secret.as_str()), "a private key reached the disk");
    }

    // the same subnet again is refused; another one gets its own interface
    let (status, _, body) = call(&app, "Administrator", "POST", BASE, Some(json!({ "name": "Other", "endpoint": "203.0.113.9", "subnet": "10.66.0.0/16" }))).await;
    assert_eq!((status, body["detail"].as_str()), (StatusCode::CONFLICT, Some("subnet_in_use")));
    let (status, _, body) = call(&app, "Administrator", "POST", BASE, Some(json!({ "name": "Other", "endpoint": "203.0.113.9", "subnet": "192.168.77.0/24", "port": 41000 }))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["omnia_config"].as_str().unwrap().contains("Endpoint = 203.0.113.9:41000\nAllowedIPs = 192.168.77.2/32\n"));

    // removal: gone from the list, in the audit chain; a second time is a 404
    let (status, _, _) = call(&app, "Administrator", "DELETE", &format!("{BASE}/{id}"), None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, body) = call(&app, "Administrator", "DELETE", &format!("{BASE}/{id}"), None).await;
    assert_eq!((status, body["detail"].as_str()), (StatusCode::NOT_FOUND, Some("tunnel_not_found")));
    let (_, _, listed) = call(&app, "Administrator", "GET", BASE, None).await;
    assert_eq!(listed["tunnels"].as_array().unwrap().len(), 1);
    let deleted: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM security_audit_chain WHERE event = 'server_tunnel_deleted'").fetch_one(&app.pool).await.unwrap();
    assert_eq!(deleted, 1);
}

#[tokio::test]
async fn bad_input_is_refused_with_a_code() {
    let app = TestApp::new("server-tunnel-input").await;
    for (body, code) in [
        (json!({ "name": "", "endpoint": "web.example.org" }), "invalid_name"),
        (json!({ "name": "w", "endpoint": "web.example.org'; id" }), "invalid_endpoint"),
        (json!({ "name": "w", "endpoint": "web.example.org\nPostUp = id" }), "invalid_endpoint"),
        (json!({ "name": "w", "endpoint": "web.example.org", "port": 0 }), "invalid_port"),
        (json!({ "name": "w", "endpoint": "web.example.org", "subnet": "10.66.0.5/24" }), "invalid_subnet"),
        (json!({ "name": "w", "endpoint": "web.example.org", "subnet": "8.8.8.0/24" }), "subnet_not_private"),
    ] {
        let (status, _, answer) = call(&app, "Administrator", "POST", BASE, Some(body.clone())).await;
        assert_eq!((status, answer["detail"].as_str()), (StatusCode::BAD_REQUEST, Some(code)), "{body}");
    }
    let (status, _, _) = call(&app, "Administrator", "POST", BASE, Some(json!([1]))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (_, _, listed) = call(&app, "Administrator", "GET", BASE, None).await;
    assert_eq!(listed["tunnels"], json!([]));
}
