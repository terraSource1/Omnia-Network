// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Threat model 2026-12-10, T-013: per-server tokens of the Python server agent. A token is bound
//! to the server the Admin names when creating it; the shared AGENT_TOKEN writes only servers
//! already known and never one bound to a token of its own.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{json_body, session_with_user, TestApp, LAN_CLIENT};
use serde_json::{json, Value};
use tower::ServiceExt;

const AGENT: &str = "192.0.2.40:5000";

async fn app(name: &str) -> TestApp {
    TestApp::with_settings(name, None, |s| s.agent_token = "k".repeat(40)).await
}

fn shared() -> String {
    "k".repeat(40)
}

/// A server agent's push of `server_id` with `token` (no session cookie, no Origin).
async fn push(app: &TestApp, token: &str, server_id: &str) -> (StatusCode, Value) {
    let request = Request::post("/api/server/telemetry-push")
        .header("content-type", "application/json")
        .header("x-server-token", token)
        .body(Body::from(json!({ "server_id": server_id, "server_name": server_id }).to_string()))
        .unwrap();
    let response = app.script_from(AGENT).oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

async fn as_role(app: &TestApp, role: &str, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let session = session_with_user(&app.pool, &format!("user-{}", role.replace(' ', "-")), role).await;
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json")
        .header("cookie", format!("omnia_session={session}"))
        .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
        .unwrap();
    let response = app.from(LAN_CLIENT).oneshot(request).await.unwrap();
    let status = response.status();
    (status, json_body(response).await)
}

async fn new_token(app: &TestApp, label: &str, server_id: &str) -> (i64, String) {
    let (status, body) = as_role(app, "Administrator", "POST", "/api/server/agent-tokens", Some(json!({ "label": label, "server_id": server_id }))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["server_id"], json!(server_id));
    (body["id"].as_i64().unwrap(), body["token"].as_str().unwrap().to_string())
}

/// A server an earlier version already knew (it reported with the shared token before 0.3.0).
async fn known_server(app: &TestApp, id: &str) {
    let node = omnia_backend_rust::server_nodes::StoredNode {
        id: id.into(),
        name: id.into(),
        site: String::new(),
        ip: "192.0.2.50".into(),
        os: String::new(),
        inventory_agent: None,
        first_seen: 0.0,
        last_seen: 0.0,
    };
    omnia_backend_rust::server_nodes::upsert(&app.pool, &node, 1.0, 200).await.unwrap();
}

#[tokio::test]
async fn a_server_token_writes_only_the_server_named_when_it_was_created() {
    let app = app("srv-tokens-bind").await;
    // the Admin must name the server
    for body in [json!({ "label": "web" }), json!({ "label": "web", "server_id": "" }), json!({ "label": "web", "server_id": "local" })] {
        let (status, answer) = as_role(&app, "Administrator", "POST", "/api/server/agent-tokens", Some(body.clone())).await;
        assert_eq!((status, answer["code"].as_str()), (StatusCode::UNPROCESSABLE_ENTITY, Some("server_id_required")), "{body}");
    }
    let (_, token) = new_token(&app, "web", "web-1").await;
    assert!(token.starts_with("omnia-srv-"));
    // the value is stored only as a hash
    let stored: String = sqlx::query_scalar("SELECT token_hash FROM server_agent_tokens").fetch_one(&app.pool).await.unwrap();
    assert!(!stored.contains(&token[10..]));

    // the first push of another server does not take the token over
    let (status, body) = push(&app, &token, "web-2").await;
    assert_eq!((status, body["code"].as_str()), (StatusCode::FORBIDDEN, Some("server_token_other_server")));
    assert_eq!(push(&app, &token, "web-1").await.0, StatusCode::OK);
    assert_eq!(push(&app, &token, "web-1").await.0, StatusCode::OK);
    // a second live token cannot be created for the same server
    let (status, body) = as_role(&app, "Administrator", "POST", "/api/server/agent-tokens", Some(json!({ "label": "again", "server_id": "web-1" }))).await;
    assert_eq!((status, body["code"].as_str()), (StatusCode::CONFLICT, Some("server_bound_to_other_token")));
    // a token of another server cannot write this one
    let (_, other) = new_token(&app, "other", "web-3").await;
    let (status, body) = push(&app, &other, "web-1").await;
    assert_eq!((status, body["code"].as_str()), (StatusCode::FORBIDDEN, Some("server_token_other_server")));
    // this machine is never written by a push
    assert_eq!(push(&app, &other, "local").await.0, StatusCode::FORBIDDEN);
    // an unknown token is not a token
    assert_eq!(push(&app, "omnia-srv-0000", "web-3").await.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_token_from_an_earlier_build_without_a_server_writes_nothing() {
    let app = app("srv-tokens-unbound").await;
    known_server(&app, "old-1").await;
    // an earlier build of 0.3.0 created tokens without a server (bound on the first push)
    new_token(&app, "make the table", "x-1").await;
    let old = format!("omnia-srv-{}", "ab".repeat(32));
    let hash = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(old.as_bytes()));
    sqlx::query("INSERT INTO server_agent_tokens (token_hash, label, created_at) VALUES (?, 'old', 1.0)").bind(&hash).execute(&app.pool).await.unwrap();
    for server in ["old-1", "brand-new"] {
        let (status, body) = push(&app, &old, server).await;
        assert_eq!((status, body["code"].as_str()), (StatusCode::FORBIDDEN, Some("server_token_unbound")), "{server}");
    }
    let bound: Option<String> = sqlx::query_scalar("SELECT server_id FROM server_agent_tokens WHERE token_hash = ?").bind(&hash).fetch_one(&app.pool).await.unwrap();
    assert_eq!(bound, None, "never bound by a push");
}

#[tokio::test]
async fn the_shared_token_writes_only_known_servers_without_a_token_of_their_own() {
    let app = app("srv-tokens-shared").await;
    known_server(&app, "old-1").await;
    known_server(&app, "old-2").await;
    // transition: a known server still reports with the shared token
    assert_eq!(push(&app, &shared(), "old-1").await.0, StatusCode::OK);
    // a server Omnia has never seen needs a token of its own
    let (status, body) = push(&app, &shared(), "brand-new").await;
    assert_eq!((status, body["code"].as_str()), (StatusCode::FORBIDDEN, Some("server_token_required")));
    // once a server has its own token, the shared one is refused for it
    let (_, token) = new_token(&app, "old-2", "old-2").await;
    assert_eq!(push(&app, &token, "old-2").await.0, StatusCode::OK);
    let (status, body) = push(&app, &shared(), "old-2").await;
    assert_eq!((status, body["code"].as_str()), (StatusCode::FORBIDDEN, Some("server_token_required")));

    // the UI lists the servers still on the shared token ("legacy token")
    let (status, list) = as_role(&app, "Administrator", "GET", "/api/server/agent-tokens", None).await;
    assert_eq!(status, StatusCode::OK, "{list}");
    assert_eq!(list["legacy_servers"], json!(["old-1"]));
    assert_eq!(list["tokens"][0]["server_id"], "old-2");
    assert!(list.to_string().find("omnia-srv-").is_none(), "never a token value: {list}");
    assert_eq!(list["shared_token_configured"], true);
}

#[tokio::test]
async fn a_revoked_token_stops_and_its_server_still_refuses_the_shared_token() {
    let app = app("srv-tokens-revoke").await;
    known_server(&app, "db-1").await;
    let (id, token) = new_token(&app, "db", "db-1").await;
    assert_eq!(push(&app, &token, "db-1").await.0, StatusCode::OK);
    let (status, _) = as_role(&app, "Administrator", "DELETE", &format!("/api/server/agent-tokens/{id}"), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(push(&app, &token, "db-1").await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(push(&app, &shared(), "db-1").await.0, StatusCode::FORBIDDEN, "still not legacy after a revocation");
    // a new token takes the server over
    let (_, fresh) = new_token(&app, "db again", "db-1").await;
    assert_eq!(push(&app, &fresh, "db-1").await.0, StatusCode::OK);
    let (status, _) = as_role(&app, "Administrator", "DELETE", &format!("/api/server/agent-tokens/{id}"), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn only_an_admin_manages_server_tokens() {
    let app = app("srv-tokens-admin").await;
    for role in ["Viewer", "Manager"] {
        assert_eq!(as_role(&app, role, "GET", "/api/server/agent-tokens", None).await.0, StatusCode::FORBIDDEN, "{role}");
        assert_eq!(as_role(&app, role, "POST", "/api/server/agent-tokens", Some(json!({}))).await.0, StatusCode::FORBIDDEN, "{role}");
    }
}
