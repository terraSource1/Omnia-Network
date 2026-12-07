// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Central agent configuration, token renewal and uninstall at next contact
//! (endpoint_agent_config.rs, session 20b-conn B).

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine;
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::endpoint_agents::{self, hash_token, TOKEN_HEADER};
use omnia_backend_rust::{endpoint_agent_config, endpoint_signing, sessions};
use serde_json::{json, Value};
use tower::ServiceExt;

/// Agent ids start at `first_id` so the shared per-agent rate limiter never mixes two tests.
async fn app(name: &str, first_id: i64) -> TestApp {
    let app = TestApp::new(name).await;
    endpoint_agents::ensure_tables(&app.pool).await.unwrap();
    sqlx::query("INSERT INTO endpoint_agents (id, hostname, os, token_hash, enrolled_at, revoked) VALUES (?, 'pad', 'linux', ?, 0, 1)")
        .bind(first_id - 1)
        .bind(format!("pad-{name}"))
        .execute(&app.pool)
        .await
        .unwrap();
    let (status, body) = call(&app, "Administrator", "PUT", "/api/endpoint/settings", Some(json!({ "enabled": true }))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    app
}

async fn call(app: &TestApp, role: &str, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let token = sessions::create(&app.pool, "someone", role, "10.99.0.7").await.unwrap();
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

async fn agent(app: &TestApp, method: &str, uri: &str, token: &str, body: Value) -> (StatusCode, Value) {
    let request = Request::builder().method(method).uri(uri).header("content-type", "application/json").header(TOKEN_HEADER, token);
    let response = app.from("10.99.0.50:50000").oneshot(request.body(Body::from(body.to_string())).unwrap()).await.unwrap();
    let status = response.status();
    (status, json_body(response).await)
}

async fn enrolled(app: &TestApp, hostname: &str) -> (i64, String) {
    let (status, body) = call(app, "Administrator", "POST", "/api/endpoint/agents/enrolment-codes", Some(json!({ "os": "linux" }))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let code = body["code"].as_str().unwrap().to_string();
    let request = Request::builder().method("POST").uri("/api/endpoint/enrol").header("content-type", "application/json");
    let body = json!({ "code": code, "hostname": hostname, "os": "linux", "version": "0.2.0" });
    let response = app.from("10.99.0.50:50000").oneshot(request.body(Body::from(body.to_string())).unwrap()).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body(response).await;
    (body["agent_id"].as_i64().unwrap(), body["token"].as_str().unwrap().to_string())
}

/// Fetches the agent's configuration and checks it as the agent does: signature with the
/// server's public key, then the document.
async fn fetch(app: &TestApp, token: &str) -> Value {
    let (status, body) = agent(app, "GET", endpoint_agent_config::CONFIG_PATH, token, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let key = endpoint_signing::load_or_create(&app.root).unwrap();
    let b64 = base64::engine::general_purpose::STANDARD;
    let bytes = b64.decode(body["config"].as_str().unwrap()).unwrap();
    let signature = b64.decode(body["signature"].as_str().unwrap()).unwrap();
    assert!(endpoint_signing::verify(&endpoint_signing::public_key_hex(&key), &bytes, &signature), "signed with Omnia's key");
    serde_json::from_slice(&bytes).unwrap()
}

async fn audit_events(app: &TestApp) -> Vec<String> {
    sqlx::query_scalar("SELECT event FROM security_audit_chain ORDER BY id").fetch_all(&app.pool).await.unwrap_or_default()
}

#[tokio::test]
async fn the_admin_sets_a_global_profile_and_overrides_and_the_agent_gets_them_signed() {
    let app = app("agent-config-profile", 1000).await;
    let (id, token) = enrolled(&app, "srv-web").await;
    let first = fetch(&app, &token).await;
    assert_eq!(first["kind"], json!("agent_config"));
    assert_eq!(first["token_sha256"], json!(hash_token(&token)), "bound to the token that fetched it");
    assert_eq!(first["uninstall"], json!(false));
    assert_eq!(first["new_token"], Value::Null);
    assert_eq!(first["settings"], endpoint_agent_config::defaults());

    // Admin only, strict values
    let (status, _) = call(&app, "Manager", "PUT", "/api/endpoint/agents/config", Some(json!({ "modules": { "fim": false } }))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = call(&app, "Manager", "GET", &format!("/api/endpoint/agents/{id}/config"), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = call(&app, "Administrator", "PUT", "/api/endpoint/agents/config", Some(json!({ "intervals": { "heartbeat_seconds": 1 } }))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, body) = call(&app, "Administrator", "PUT", "/api/endpoint/agents/config", Some(json!({ "modules": { "yara_scan": false }, "intervals": { "fim_interval_minutes": 60 } }))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["effective"]["modules"]["yara_scan"], json!(false));
    let (status, body) = call(&app, "Administrator", "PUT", &format!("/api/endpoint/agents/{id}/config"), Some(json!({ "modules": { "logs": false } }))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["override"], json!({ "modules": { "logs": false } }));
    assert_eq!(body["effective"]["modules"]["yara_scan"], json!(false));
    assert_eq!(body["effective"]["modules"]["logs"], json!(false));

    let second = fetch(&app, &token).await;
    assert!(second["serial"].as_f64().unwrap() > first["serial"].as_f64().unwrap(), "every change raises the serial");
    assert_eq!(second["settings"]["modules"]["logs"], json!(false));
    assert_eq!(second["settings"]["modules"]["inventory"], json!(true));
    assert_eq!(second["settings"]["intervals"]["fim_interval_minutes"], json!(60));
    let (_, body) = call(&app, "Administrator", "GET", &format!("/api/endpoint/agents/{id}/config"), None).await;
    assert_eq!(body["delivered_serial"], second["serial"], "the panel shows what the agent fetched");

    // `{}` inherits again
    let (status, body) = call(&app, "Administrator", "PUT", &format!("/api/endpoint/agents/{id}/config"), Some(json!({}))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["override"], json!({}));
    let (status, _) = call(&app, "Administrator", "GET", "/api/endpoint/agents/999999/config", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let events = audit_events(&app).await;
    assert!(events.iter().any(|e| e == "endpoint_agent_config_global") && events.iter().any(|e| e == "endpoint_agent_config_agent"), "{events:?}");
    let (status, _) = agent(&app, "GET", endpoint_agent_config::CONFIG_PATH, "oat_bogus", json!({})).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_renewed_token_reaches_the_agent_and_the_old_one_lasts_a_grace_window() {
    let app = app("agent-config-renew", 2000).await;
    let (id, old) = enrolled(&app, "pc-renew").await;
    let (status, body) = call(&app, "Administrator", "POST", &format!("/api/endpoint/agents/{id}/renew-token"), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.get("token").is_none(), "the Admin never sees the token");
    let (_, state) = call(&app, "Administrator", "GET", &format!("/api/endpoint/agents/{id}/config"), None).await;
    assert_eq!(state["renewal"]["pending"], json!(true));

    // the old token keeps working until the new one is used; the new one arrives signed
    let doc = fetch(&app, &old).await;
    let new = doc["new_token"].as_str().expect("the new token in the signed document").to_string();
    assert!(new.starts_with("oat_") && new != old);
    let (status, _) = agent(&app, "POST", "/api/endpoint/heartbeat", &old, json!({})).await;
    assert_eq!(status, StatusCode::OK, "old token still the agent's");

    // first use of the new token switches over
    let (status, body) = agent(&app, "POST", "/api/endpoint/heartbeat", &new, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["agent_id"], json!(id));
    let stored: String = sqlx::query_scalar("SELECT token_hash FROM endpoint_agents WHERE id = ?").bind(id).fetch_one(&app.pool).await.unwrap();
    assert_eq!(stored, hash_token(&new), "only the hash is stored");
    let sealed: Option<String> = sqlx::query_scalar("SELECT new_token_sealed FROM endpoint_agent_actions WHERE agent_id = ?").bind(id).fetch_one(&app.pool).await.unwrap();
    assert_eq!(sealed, None, "the sealed copy goes once the agent uses it");
    let doc = fetch(&app, &new).await;
    assert_eq!(doc["new_token"], Value::Null);
    assert_eq!(doc["token_sha256"], json!(hash_token(&new)));

    // the old one works inside the grace window, not after it
    let (status, _) = agent(&app, "POST", "/api/endpoint/heartbeat", &old, json!({})).await;
    assert_eq!(status, StatusCode::OK, "grace window");
    sqlx::query("UPDATE endpoint_agent_actions SET old_valid_until = 1 WHERE agent_id = ?").bind(id).execute(&app.pool).await.unwrap();
    let (status, body) = agent(&app, "POST", "/api/endpoint/heartbeat", &old, json!({})).await;
    assert_eq!((status, body["detail"].as_str()), (StatusCode::UNAUTHORIZED, Some("agent_token_invalid")));
    let (status, _) = agent(&app, "POST", "/api/endpoint/heartbeat", &new, json!({})).await;
    assert_eq!(status, StatusCode::OK);

    // a revoked agent gets no new token, and a pending one stops with the revocation
    let (status, _) = call(&app, "Administrator", "POST", &format!("/api/endpoint/agents/{id}/renew-token"), None).await;
    assert_eq!(status, StatusCode::OK);
    let pending = fetch(&app, &new).await["new_token"].as_str().unwrap().to_string();
    let (status, _) = call(&app, "Administrator", "POST", &format!("/api/endpoint/agents/{id}/revoke"), None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = agent(&app, "POST", "/api/endpoint/heartbeat", &pending, json!({})).await;
    assert_eq!((status, body["detail"].as_str()), (StatusCode::FORBIDDEN, Some("agent_revoked")));
    let (status, _) = call(&app, "Administrator", "POST", &format!("/api/endpoint/agents/{id}/renew-token"), None).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(audit_events(&app).await.iter().any(|e| e == "endpoint_agent_token_renewal"));
}

#[tokio::test]
async fn an_uninstall_is_signed_confirmed_by_the_agent_and_revokes_it() {
    let app = app("agent-config-uninstall", 3000).await;
    let (id, token) = enrolled(&app, "pc-leaving").await;
    let (_, other) = enrolled(&app, "pc-staying").await;
    let (status, body) = agent(&app, "POST", endpoint_agent_config::UNINSTALLED_PATH, &token, json!({})).await;
    assert_eq!((status, body["detail"].as_str()), (StatusCode::CONFLICT, Some("uninstall_not_requested")), "never without an Admin's request");

    let (status, _) = call(&app, "Manager", "POST", &format!("/api/endpoint/agents/{id}/uninstall"), Some(json!({}))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, body) = call(&app, "Administrator", "POST", &format!("/api/endpoint/agents/{id}/uninstall"), Some(json!({}))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(fetch(&app, &token).await["uninstall"], json!(true));
    assert_eq!(fetch(&app, &other).await["uninstall"], json!(false), "only the agent it was asked for");

    // withdrawn, then asked again
    let (status, _) = call(&app, "Administrator", "POST", &format!("/api/endpoint/agents/{id}/uninstall"), Some(json!({ "cancel": true }))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(fetch(&app, &token).await["uninstall"], json!(false));
    let (status, _) = call(&app, "Administrator", "POST", &format!("/api/endpoint/agents/{id}/uninstall"), Some(json!({}))).await;
    assert_eq!(status, StatusCode::OK);

    let (status, body) = agent(&app, "POST", endpoint_agent_config::UNINSTALLED_PATH, &token, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = agent(&app, "POST", "/api/endpoint/heartbeat", &token, json!({})).await;
    assert_eq!((status, body["detail"].as_str()), (StatusCode::FORBIDDEN, Some("agent_revoked")));
    let revoked_by: Option<String> = sqlx::query_scalar("SELECT revoked_by FROM endpoint_agents WHERE id = ?").bind(id).fetch_one(&app.pool).await.unwrap();
    assert_eq!(revoked_by.as_deref(), Some(endpoint_agent_config::UNINSTALLED_BY));
    let (_, state) = call(&app, "Administrator", "GET", &format!("/api/endpoint/agents/{id}/config"), None).await;
    assert!(state["uninstall"]["confirmed_at"].as_f64().is_some(), "{state}");
    let events = audit_events(&app).await;
    for event in ["endpoint_agent_uninstall_requested", "endpoint_agent_uninstall_cancelled", "endpoint_agent_uninstalled"] {
        assert!(events.iter().any(|e| e == event), "{event} in {events:?}");
    }
    // deleting the revoked agent drops its configuration rows too
    let (status, _) = call(&app, "Administrator", "DELETE", &format!("/api/endpoint/agents/{id}"), None).await;
    assert_eq!(status, StatusCode::OK);
    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM endpoint_agent_actions WHERE agent_id = ?").bind(id).fetch_one(&app.pool).await.unwrap();
    assert_eq!(left, 0);
}

// --- heartbeat hints (session 20m) ---

/// (config_pending, update_pending) of a heartbeat answer.
async fn hints(app: &TestApp, token: &str) -> (bool, bool) {
    let (status, body) = agent(app, "POST", "/api/endpoint/heartbeat", token, json!({ "version": "0.2.0", "health": {} })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    (body["config_pending"].as_bool().expect("config_pending"), body["update_pending"].as_bool().expect("update_pending"))
}

#[tokio::test]
async fn the_heartbeat_tells_the_agent_when_something_waits_for_it() {
    let app = app("agent-config-hints", 4000).await;
    let (id, token) = enrolled(&app, "pc-hint").await;
    let (other_id, other) = enrolled(&app, "pc-other").await;
    assert_eq!(hints(&app, &token).await, (false, false), "nothing set, nothing waits");
    fetch(&app, &token).await;
    fetch(&app, &other).await;

    // another agent's override is not this agent's business; the global profile is everyone's
    let (status, _) = call(&app, "Administrator", "PUT", &format!("/api/endpoint/agents/{other_id}/config"), Some(json!({ "modules": { "fim": false } }))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(hints(&app, &token).await, (false, false));
    assert_eq!(hints(&app, &other).await, (true, false));
    let (status, _) = call(&app, "Administrator", "PUT", "/api/endpoint/agents/config", Some(json!({ "modules": { "yara_scan": false } }))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(hints(&app, &token).await, (true, false));
    fetch(&app, &token).await;
    assert_eq!(hints(&app, &token).await, (false, false), "fetched: the hint goes");

    // token renewal and uninstall wait for the next fetch, then the hint goes
    let (status, _) = call(&app, "Administrator", "POST", &format!("/api/endpoint/agents/{id}/renew-token"), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(hints(&app, &token).await, (true, false));
    assert!(fetch(&app, &token).await["new_token"].is_string());
    assert_eq!(hints(&app, &token).await, (false, false), "handed out, not yet used: nothing new to fetch");
    let (status, _) = call(&app, "Administrator", "POST", &format!("/api/endpoint/agents/{id}/uninstall"), Some(json!({}))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(hints(&app, &token).await.0, true);
    assert_eq!(fetch(&app, &token).await["uninstall"], json!(true));
    assert_eq!(hints(&app, &token).await, (false, false));

    // "update now" (its row; asking for it needs a published release, see tests/agent_update.rs)
    omnia_backend_rust::agent_update::ensure_tables(&app.pool).await.unwrap();
    sqlx::query("INSERT INTO endpoint_agent_update_requests (agent_id, requested_at, requested_by) VALUES (?, 1, 'admin')").bind(other_id).execute(&app.pool).await.unwrap();
    assert_eq!(hints(&app, &other).await.1, true);
    assert_eq!(hints(&app, &token).await.1, false, "only the agent it was asked for");
}
