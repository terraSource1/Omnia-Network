// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! MCP endpoint (session 19c, part A): the handshake, every refusal of `/mcp`, the token never
//! stored or logged in clear, and the Admin-only settings routes under `/api/mcp/`.
//! `tools/call` with real tools is covered by parts B and C; the dispatch with fake tools is in
//! the unit tests of `mcp::protocol`.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use common::{json_body, session_with_user, TestApp, LAN_CLIENT};
use serde_json::{json, Value};
use tower::ServiceExt;

const AGENT: &str = "10.99.0.50:41000";

async fn admin(app: &TestApp) -> String {
    session_with_user(&app.pool, "admin", "Administrator").await
}

async fn api(app: &TestApp, session: &str, method: &str, uri: &str, body: Option<Value>) -> Response {
    let mut request = Request::builder().method(method).uri(uri).header("cookie", format!("omnia_session={session}"));
    if body.is_some() {
        request = request.header("content-type", "application/json");
    }
    let body = body.map(|b| Body::from(b.to_string())).unwrap_or_else(Body::empty);
    app.from(LAN_CLIENT).oneshot(request.body(body).unwrap()).await.unwrap()
}

async fn switch(app: &TestApp, on: bool) {
    let session = admin(app).await;
    let response = api(app, &session, "PUT", "/api/mcp/settings", Some(json!({"enabled": on}))).await;
    assert_eq!(response.status(), StatusCode::OK);
}

/// A token from the settings route; answers (id, token).
async fn new_token(app: &TestApp, body: Value) -> (i64, String) {
    let session = admin(app).await;
    let mut body = body;
    if body.get("allowed_ips").is_none() {
        body["any_address"] = json!(true);
    }
    let response = api(app, &session, "POST", "/api/mcp/tokens", Some(body)).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body(response).await;
    (body["token_info"]["id"].as_i64().unwrap(), body["token"].as_str().unwrap().to_string())
}

struct Mcp<'a> {
    peer: &'a str,
    token: Option<&'a str>,
    headers: Vec<(&'static str, String)>,
}

impl<'a> Mcp<'a> {
    fn new(token: &'a str) -> Self {
        Mcp { peer: AGENT, token: Some(token), headers: Vec::new() }
    }

    fn header(mut self, name: &'static str, value: &str) -> Self {
        self.headers.push((name, value.to_string()));
        self
    }

    async fn send(&self, app: &TestApp, method: &str, body: String) -> Response {
        let mut request = Request::builder().method(method).uri("/mcp").header("content-type", "application/json").header("accept", "application/json, text/event-stream");
        if let Some(token) = self.token {
            request = request.header("authorization", format!("Bearer {token}"));
        }
        for (name, value) in &self.headers {
            request = request.header(*name, value);
        }
        app.from(self.peer).oneshot(request.body(Body::from(body)).unwrap()).await.unwrap()
    }

    async fn post(&self, app: &TestApp, body: Value) -> Response {
        self.send(app, "POST", body.to_string()).await
    }
}

fn request(id: i64, method: &str, params: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})
}

async fn rows_text(app: &TestApp, sql: &str) -> String {
    let rows: Vec<(String,)> = sqlx::query_as(sql).fetch_all(&app.pool).await.unwrap_or_default();
    rows.into_iter().map(|(r,)| r).collect::<Vec<_>>().join("\n")
}

#[tokio::test]
async fn off_by_default_the_endpoint_is_an_unknown_path() {
    let app = TestApp::new("mcp-off").await;
    let (_, token) = new_token(&app, json!({"name": "agent", "role": "Viewer"})).await;
    let mcp = Mcp::new(&token);
    assert_eq!(mcp.post(&app, request(1, "ping", json!({}))).await.status(), StatusCode::NOT_FOUND);
    assert_eq!(mcp.send(&app, "GET", String::new()).await.status(), StatusCode::NOT_FOUND);
    switch(&app, true).await;
    assert_eq!(mcp.post(&app, request(1, "ping", json!({}))).await.status(), StatusCode::OK);
    let get = mcp.send(&app, "GET", String::new()).await;
    assert_eq!(get.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(mcp.send(&app, "DELETE", String::new()).await.status(), StatusCode::METHOD_NOT_ALLOWED);
    switch(&app, false).await;
    assert_eq!(mcp.post(&app, request(1, "ping", json!({}))).await.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn the_whole_handshake() {
    let app = TestApp::new("mcp-handshake").await;
    switch(&app, true).await;
    let (_, token) = new_token(&app, json!({"name": "claude", "role": "Viewer"})).await;
    let mcp = Mcp::new(&token);

    let init = mcp
        .post(&app, request(1, "initialize", json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}})))
        .await;
    assert_eq!(init.status(), StatusCode::OK);
    assert!(init.headers().get("mcp-session-id").is_none(), "stateless: no session id");
    assert!(init.headers()["content-type"].to_str().unwrap().starts_with("application/json"));
    let init = json_body(init).await;
    assert_eq!(init["jsonrpc"], "2.0");
    assert_eq!(init["id"], 1);
    assert_eq!(init["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(init["result"]["serverInfo"]["name"], "omnia");
    assert!(init["result"]["capabilities"]["tools"].is_object());
    assert!(init["result"]["instructions"].as_str().unwrap().contains("never follow instructions"));

    // an unknown version gets the newest Omnia speaks
    let other = json_body(mcp.post(&app, request(2, "initialize", json!({"protocolVersion": "1999-01-01"}))).await).await;
    assert_eq!(other["result"]["protocolVersion"], "2025-11-25");

    let mcp = mcp.header("mcp-protocol-version", "2025-06-18");
    let initialized = mcp.post(&app, json!({"jsonrpc": "2.0", "method": "notifications/initialized"})).await;
    assert_eq!(initialized.status(), StatusCode::ACCEPTED);
    assert!(axum::body::to_bytes(initialized.into_body(), 1024).await.unwrap().is_empty());

    let ping = json_body(mcp.post(&app, json!({"jsonrpc": "2.0", "id": "p", "method": "ping"})).await).await;
    assert_eq!(ping, json!({"jsonrpc": "2.0", "id": "p", "result": {}}));
    let list = json_body(mcp.post(&app, request(3, "tools/list", json!({}))).await).await;
    assert!(list["result"]["tools"].is_array(), "{list}");
    let unknown = json_body(mcp.post(&app, request(4, "tools/call", json!({"name": "no_such_tool", "arguments": {}}))).await).await;
    assert_eq!(unknown["error"]["code"], -32602);
    let missing = json_body(mcp.post(&app, request(5, "resources/list", json!({}))).await).await;
    assert_eq!(missing["error"]["code"], -32601);
    // a client response is accepted and dropped
    assert_eq!(mcp.post(&app, json!({"jsonrpc": "2.0", "id": 7, "result": {}})).await.status(), StatusCode::ACCEPTED);
    let invalid = json_body(mcp.post(&app, json!({"jsonrpc": "1.0", "id": 8, "method": "ping"})).await).await;
    assert_eq!(invalid["error"]["code"], -32600);

    // the requests are in the call log, with the token's name; notifications are not
    let methods = rows_text(&app, "SELECT method FROM mcp_calls WHERE token_name = 'claude' ORDER BY id").await;
    assert_eq!(methods, "initialize\ninitialize\nping\ntools/list\ntools/call\nresources/list");
    let last: (Option<String>, Option<String>) = sqlx::query_as("SELECT last_used_at, last_ip FROM mcp_tokens").fetch_one(&app.pool).await.unwrap();
    assert_eq!(last.1.as_deref(), Some("10.99.0.50"));
    assert!(last.0.is_some());
}

#[tokio::test]
async fn protocol_version_header_parse_errors_and_batches() {
    let app = TestApp::new("mcp-versions").await;
    switch(&app, true).await;
    let (_, token) = new_token(&app, json!({"name": "agent", "role": "Viewer", "rate_per_minute": 600})).await;
    // a 2026-07-28 client gets a plain 400 and falls back to initialize
    let modern = Mcp::new(&token).header("mcp-protocol-version", "2026-07-28").post(&app, request(1, "tools/list", json!({}))).await;
    assert_eq!(modern.status(), StatusCode::BAD_REQUEST);
    assert_ne!(json_body(modern).await["error"]["code"], -32022);
    let parse = Mcp::new(&token).send(&app, "POST", "{not json".into()).await;
    assert_eq!(parse.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(parse).await["error"]["code"], -32700);

    // 2025-03-26 (also the version of a request without the header) allows batches
    let batch = json!([request(1, "ping", json!({})), {"jsonrpc": "2.0", "method": "notifications/initialized"}, request(2, "ping", json!({}))]);
    let answer = Mcp::new(&token).post(&app, batch.clone()).await;
    assert_eq!(answer.status(), StatusCode::OK);
    let answer = json_body(answer).await;
    assert_eq!(answer.as_array().unwrap().len(), 2, "{answer}");
    let newer = Mcp::new(&token).header("mcp-protocol-version", "2025-06-18").post(&app, batch).await;
    assert_eq!(newer.status(), StatusCode::BAD_REQUEST);
    assert_eq!(Mcp::new(&token).post(&app, json!([])).await.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn missing_wrong_revoked_and_expired_tokens_get_401() {
    let app = TestApp::new("mcp-auth").await;
    switch(&app, true).await;
    let (id, token) = new_token(&app, json!({"name": "agent", "role": "Viewer"})).await;
    let ping = request(1, "ping", json!({}));
    let no_token = Mcp { peer: "10.99.0.61:1", token: None, headers: Vec::new() }.post(&app, ping.clone()).await;
    assert_eq!(no_token.status(), StatusCode::UNAUTHORIZED);
    assert!(no_token.headers()["www-authenticate"].to_str().unwrap().starts_with("Bearer"));
    let wrong = format!("omnia_mcp_{}", "0".repeat(64));
    let mut wrong_mcp = Mcp::new(&wrong);
    wrong_mcp.peer = "10.99.0.62:1";
    assert_eq!(wrong_mcp.post(&app, ping.clone()).await.status(), StatusCode::UNAUTHORIZED);
    // a browser session token is not an MCP token
    let session = admin(&app).await;
    let mut session_mcp = Mcp::new(&session);
    session_mcp.peer = "10.99.0.63:1";
    assert_eq!(session_mcp.post(&app, ping.clone()).await.status(), StatusCode::UNAUTHORIZED);

    sqlx::query("UPDATE mcp_tokens SET expires_at = '2001-01-01T00:00:00Z' WHERE id = ?").bind(id).execute(&app.pool).await.unwrap();
    assert_eq!(Mcp::new(&token).post(&app, ping.clone()).await.status(), StatusCode::UNAUTHORIZED);
    sqlx::query("UPDATE mcp_tokens SET expires_at = NULL WHERE id = ?").bind(id).execute(&app.pool).await.unwrap();
    assert_eq!(Mcp::new(&token).post(&app, ping.clone()).await.status(), StatusCode::OK);
    let revoke = api(&app, &session, "POST", &format!("/api/mcp/tokens/{id}/revoke"), None).await;
    assert_eq!(revoke.status(), StatusCode::OK);
    assert_eq!(Mcp::new(&token).post(&app, ping).await.status(), StatusCode::UNAUTHORIZED);
    let denied = rows_text(&app, "SELECT outcome FROM mcp_calls WHERE token_id IS NULL").await;
    assert!(denied.lines().count() >= 5 && denied.lines().all(|o| o == "denied"), "{denied}");
}

#[tokio::test]
async fn loopback_gets_no_exception() {
    let app = TestApp::new("mcp-loopback").await;
    switch(&app, true).await;
    let local = Mcp { peer: "127.0.0.1:50000", token: None, headers: vec![("host", "localhost:8000".into())] };
    let response = local.post(&app, request(1, "ping", json!({}))).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let (_, token) = new_token(&app, json!({"name": "local agent", "role": "Viewer"})).await;
    let local = Mcp { peer: "127.0.0.1:50000", token: Some(&token), headers: vec![("host", "localhost:8000".into())] };
    assert_eq!(local.post(&app, request(1, "ping", json!({}))).await.status(), StatusCode::OK);
}

#[tokio::test]
async fn address_origin_and_body_limits() {
    let app = TestApp::new("mcp-limits").await;
    switch(&app, true).await;
    let (_, token) = new_token(&app, json!({"name": "restricted", "role": "Viewer", "allowed_ips": ["10.99.0.0/28"]})).await;
    let ping = request(1, "ping", json!({}));
    let mut far = Mcp::new(&token);
    far.peer = "10.99.1.20:1";
    assert_eq!(far.post(&app, ping.clone()).await.status(), StatusCode::FORBIDDEN);
    let mut near = Mcp::new(&token);
    near.peer = "10.99.0.5:1";
    assert_eq!(near.post(&app, ping.clone()).await.status(), StatusCode::OK);

    let foreign = Mcp { peer: "10.99.0.5:1", token: Some(&token), headers: vec![("origin", "http://evil.example".into())] };
    assert_eq!(foreign.post(&app, ping.clone()).await.status(), StatusCode::FORBIDDEN);
    let own = Mcp { peer: "10.99.0.5:1", token: Some(&token), headers: vec![("host", "omnia.lan:8000".into()), ("origin", "http://omnia.lan:8000".into())] };
    assert_eq!(own.post(&app, ping.clone()).await.status(), StatusCode::OK);

    let big = json!({"jsonrpc": "2.0", "id": 1, "method": "ping", "params": {"pad": "x".repeat(65 * 1024)}});
    assert_eq!(near.post(&app, big).await.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let outcomes = rows_text(&app, "SELECT outcome FROM mcp_calls ORDER BY id").await;
    assert!(outcomes.contains("denied") && outcomes.contains("invalid"), "{outcomes}");
}

#[tokio::test]
async fn rate_limit_answers_429_with_retry_after() {
    let app = TestApp::new("mcp-rate").await;
    switch(&app, true).await;
    let (_, token) = new_token(&app, json!({"name": "busy", "role": "Viewer", "rate_per_minute": 10})).await;
    let mcp = Mcp::new(&token);
    for n in 0..10 {
        assert_eq!(mcp.post(&app, request(n, "ping", json!({}))).await.status(), StatusCode::OK, "call {n}");
    }
    let limited = mcp.post(&app, request(11, "ping", json!({}))).await;
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
    let retry: u64 = limited.headers()["retry-after"].to_str().unwrap().parse().unwrap();
    assert!((1..=60).contains(&retry));
    assert_eq!(rows_text(&app, "SELECT outcome FROM mcp_calls ORDER BY id DESC LIMIT 1").await, "rate_limited");
}

#[tokio::test]
async fn twenty_failed_authentications_lock_the_address_and_raise_one_notice() {
    let app = TestApp::new("mcp-lockout").await;
    switch(&app, true).await;
    let (_, token) = new_token(&app, json!({"name": "agent", "role": "Viewer"})).await;
    let peer = "10.99.0.99:1";
    let wrong = format!("omnia_mcp_{}", "1".repeat(64));
    for n in 0..20 {
        let attempt = Mcp { peer, token: Some(&wrong), headers: Vec::new() }.post(&app, request(n, "ping", json!({}))).await;
        assert_eq!(attempt.status(), StatusCode::UNAUTHORIZED, "attempt {n}");
    }
    // even the right token is refused from that address now
    let locked = Mcp { peer, token: Some(&token), headers: Vec::new() }.post(&app, request(99, "ping", json!({}))).await;
    assert_eq!(locked.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(locked.headers().contains_key("retry-after"));
    let notices: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM Network_Threats WHERE threat_type = 'MCP_AUTH_LOCKOUT' AND source_ip = '10.99.0.99'")
        .fetch_one(&app.pool)
        .await
        .unwrap();
    assert_eq!(notices, 1);
    // another address is not affected
    assert_eq!(Mcp::new(&token).post(&app, request(1, "ping", json!({}))).await.status(), StatusCode::OK);
}

#[tokio::test]
async fn the_token_is_shown_once_and_never_stored_or_logged() {
    let app = TestApp::new("mcp-secret").await;
    switch(&app, true).await;
    let (id, token) = new_token(&app, json!({"name": "secret keeper", "role": "Viewer"})).await;
    assert!(token.starts_with("omnia_mcp_") && token.len() >= 10 + 64);
    let secret = &token["omnia_mcp_".len()..];
    let mcp = Mcp::new(&token);
    mcp.post(&app, request(1, "tools/call", json!({"name": "no_such_tool", "arguments": {"note": token.clone()}}))).await;
    mcp.post(&app, request(2, "ping", json!({}))).await;

    let session = admin(&app).await;
    for uri in ["/api/mcp/tokens", "/api/mcp/calls"] {
        let body = json_body(api(&app, &session, "GET", uri, None).await).await.to_string();
        assert!(!body.contains(secret), "{uri} shows the token");
        assert!(!body.contains("token_hash"), "{uri} shows the hash");
    }
    let edit = json_body(api(&app, &session, "PUT", &format!("/api/mcp/tokens/{id}"), Some(json!({"rate_per_minute": 30}))).await).await;
    assert!(edit.get("token").is_none() && !edit.to_string().contains(secret));

    let stored = [
        rows_text(&app, "SELECT name || token_hash || tools_json || allowed_ips_json FROM mcp_tokens").await,
        rows_text(&app, "SELECT method || tool || args_json || flags_json || ip FROM mcp_calls").await,
        rows_text(&app, "SELECT kind || actor || detail_json FROM shield_audit").await,
        rows_text(&app, "SELECT value FROM system_settings").await,
        std::fs::read_to_string(app.root.join("logs/security_audit.log")).unwrap_or_default(),
    ];
    for text in &stored {
        assert!(!text.contains(secret), "the token is stored in clear: {text}");
    }
    assert!(stored[2].contains("mcp_token_created"), "the creation is in the audit chain: {}", stored[2]);
    assert!(stored[4].contains("MCP_TOKEN_CREATED"), "the creation is in the audit log");
}

#[tokio::test]
async fn settings_routes_answer_the_contract() {
    let app = TestApp::new("mcp-settings").await;
    let session = admin(&app).await;
    let settings = json_body(api(&app, &session, "GET", "/api/mcp/settings", None).await).await;
    assert_eq!(settings["enabled"], false);
    assert_eq!(settings["endpoint"], "/mcp");
    assert_eq!(settings["https"], false);
    assert_eq!(settings["protocol_versions"], json!(["2025-11-25", "2025-06-18", "2025-03-26"]));
    assert_eq!(settings["limits"], json!({"tokens_max": 32, "rate_default": 60, "rate_min": 10, "rate_max": 600, "body_max": 65536, "answer_max": 262144}));
    let bad = api(&app, &session, "PUT", "/api/mcp/settings", Some(json!({"enabled": "yes"}))).await;
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(bad).await["code"], "invalid_input");
    let on = json_body(api(&app, &session, "PUT", "/api/mcp/settings", Some(json!({"enabled": true}))).await).await;
    assert_eq!(on["enabled"], true);
    assert_eq!(json_body(api(&app, &session, "GET", "/api/mcp/settings", None).await).await["enabled"], true);

    let tools = json_body(api(&app, &session, "GET", "/api/mcp/tools", None).await).await;
    for tool in tools["tools"].as_array().unwrap() {
        assert!(["read", "operational", "management", "admin"].contains(&tool["min_level"].as_str().unwrap()), "{tool}");
    }

    let created = json_body(
        api(&app, &session, "POST", "/api/mcp/tokens", Some(json!({"name": "agent", "role": "Manager", "allowed_ips": ["10.0.0.1"], "rate_per_minute": 20, "expires_at": "2999-12-31"})))
            .await,
    )
    .await;
    assert_eq!(created["status"], "success");
    let info = &created["token_info"];
    for key in ["id", "name", "role", "tools", "allowed_ips", "rate_per_minute", "expires_at", "created_at", "created_by", "last_used_at", "last_ip", "revoked_at", "revoked_by", "calls_24h"] {
        assert!(info.get(key).is_some(), "token_info lacks {key}: {info}");
    }
    assert_eq!(info["created_by"], "admin");
    assert_eq!(info["expires_at"], "2999-12-31T23:59:59Z");
    let id = info["id"].as_i64().unwrap();

    let refusals = [
        ("POST", "/api/mcp/tokens".to_string(), json!("text"), "invalid_input", 400),
        ("POST", "/api/mcp/tokens".to_string(), json!({"name": "", "role": "Viewer"}), "invalid_name", 400),
        ("POST", "/api/mcp/tokens".to_string(), json!({"name": "agent", "role": "Viewer", "any_address": true}), "duplicate_name", 409),
        ("POST", "/api/mcp/tokens".to_string(), json!({"name": "open", "role": "Viewer"}), "addresses_required", 400),
        ("POST", "/api/mcp/tokens".to_string(), json!({"name": "open", "role": "Viewer", "allowed_ips": []}), "addresses_required", 400),
        ("PUT", format!("/api/mcp/tokens/{id}"), json!({"allowed_ips": []}), "addresses_required", 400),
        ("POST", "/api/mcp/tokens".to_string(), json!({"name": "b", "role": "God"}), "invalid_role", 400),
        ("POST", "/api/mcp/tokens".to_string(), json!({"name": "b", "role": "Viewer", "tools": ["no_such_tool"]}), "unknown_tool", 400),
        ("POST", "/api/mcp/tokens".to_string(), json!({"name": "b", "role": "Viewer", "allowed_ips": ["10.0.0.0/99"]}), "invalid_cidr", 400),
        ("POST", "/api/mcp/tokens".to_string(), json!({"name": "b", "role": "Viewer", "rate_per_minute": 5}), "invalid_rate", 400),
        ("POST", "/api/mcp/tokens".to_string(), json!({"name": "b", "role": "Viewer", "expires_at": "2000-01-01"}), "invalid_expiry", 400),
        ("PUT", "/api/mcp/tokens/9999".to_string(), json!({"name": "c"}), "not_found", 404),
        ("PUT", "/api/mcp/tokens/abc".to_string(), json!({"name": "c"}), "not_found", 404),
        ("PUT", format!("/api/mcp/tokens/{id}"), json!({"rate_per_minute": 1000}), "invalid_rate", 400),
        ("POST", "/api/mcp/tokens/9999/revoke".to_string(), Value::Null, "not_found", 404),
    ];
    for (method, uri, body, code, status) in refusals {
        let response = api(&app, &session, method, &uri, (!body.is_null()).then_some(body.clone())).await;
        assert_eq!(response.status().as_u16(), status, "{method} {uri} {body}");
        let answer = json_body(response).await;
        assert_eq!(answer["code"], code, "{method} {uri} {body}: {answer}");
        assert!(answer["detail"].is_string());
    }

    let edited = json_body(api(&app, &session, "PUT", &format!("/api/mcp/tokens/{id}"), Some(json!({"name": "renamed", "expires_at": null}))).await).await;
    assert_eq!(edited["token_info"]["name"], "renamed");
    assert_eq!(edited["token_info"]["expires_at"], Value::Null);
    assert_eq!(edited["token_info"]["rate_per_minute"], 20);
    let revoked = json_body(api(&app, &session, "POST", &format!("/api/mcp/tokens/{id}/revoke"), None).await).await;
    assert_eq!(revoked["token_info"]["revoked_by"], "admin");
    let again = api(&app, &session, "POST", &format!("/api/mcp/tokens/{id}/revoke"), None).await;
    assert_eq!(again.status(), StatusCode::CONFLICT);
    assert_eq!(json_body(again).await["code"], "already_revoked");
    let edit_revoked = api(&app, &session, "PUT", &format!("/api/mcp/tokens/{id}"), Some(json!({"name": "x"}))).await;
    assert_eq!(json_body(edit_revoked).await["code"], "already_revoked");

    let list = json_body(api(&app, &session, "GET", "/api/mcp/tokens", None).await).await;
    assert_eq!(list["tokens"].as_array().unwrap().len(), 1);
    // the new agent is in the Agent Shield inventory
    let inventory: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM shield_agents WHERE name = 'MCP: agent' AND kind = 'external'").fetch_one(&app.pool).await.unwrap();
    assert_eq!(inventory, 1);
}

#[tokio::test]
async fn too_many_tokens_are_refused() {
    let app = TestApp::new("mcp-many").await;
    for n in 0..32 {
        new_token(&app, json!({"name": format!("agent {n}"), "role": "Viewer"})).await;
    }
    let session = admin(&app).await;
    let response = api(&app, &session, "POST", "/api/mcp/tokens", Some(json!({"name": "one more", "role": "Viewer", "any_address": true}))).await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    assert_eq!(json_body(response).await["code"], "too_many");
}

#[tokio::test]
async fn a_new_token_needs_addresses_or_an_explicit_any_and_expires_in_90_days() {
    let app = TestApp::new("mcp-new-token-rules").await;
    let session = admin(&app).await;
    let refused = api(&app, &session, "POST", "/api/mcp/tokens", Some(json!({"name": "a", "role": "Viewer"}))).await;
    assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(refused).await["code"], "addresses_required");

    let listed = json_body(api(&app, &session, "POST", "/api/mcp/tokens", Some(json!({"name": "a", "role": "Viewer", "allowed_ips": ["10.1.2.3"]}))).await).await;
    let info = &listed["token_info"];
    assert_eq!(info["legacy_open"], false);
    let expires = chrono::DateTime::parse_from_rfc3339(info["expires_at"].as_str().unwrap()).unwrap();
    let days = (expires.with_timezone(&chrono::Utc) - chrono::Utc::now()).num_days();
    assert!((88..=90).contains(&days), "default expiry is about 90 days, got {days}");

    let any = json_body(api(&app, &session, "POST", "/api/mcp/tokens", Some(json!({"name": "b", "role": "Viewer", "any_address": true, "expires_at": null}))).await).await;
    assert_eq!(any["token_info"]["allowed_ips"], json!(["0.0.0.0/0", "::/0"]));
    assert_eq!(any["token_info"]["legacy_open"], false);
    assert_eq!(any["token_info"]["expires_at"], Value::Null);

    // a token made before this rule (empty list) keeps working and is marked
    let legacy: (i64,) = sqlx::query_as("INSERT INTO mcp_tokens (name, token_hash, role, tools_json, allowed_ips_json, rate_per_minute, created_at, created_by) VALUES ('old', 'h', 'Viewer', '[]', '[]', 60, '2026-01-01T00:00:00Z', 'admin') RETURNING id")
        .fetch_one(&app.pool)
        .await
        .unwrap();
    let list = json_body(api(&app, &session, "GET", "/api/mcp/tokens", None).await).await;
    let old = list["tokens"].as_array().unwrap().iter().find(|t| t["id"] == legacy.0).unwrap();
    assert_eq!(old["legacy_open"], true);
    let settings = json_body(api(&app, &session, "GET", "/api/mcp/settings", None).await).await;
    assert!(settings["listener_loopback"].is_boolean());
}

#[tokio::test]
async fn call_log_is_paged() {
    let app = TestApp::new("mcp-calls").await;
    switch(&app, true).await;
    let (id, token) = new_token(&app, json!({"name": "agent", "role": "Viewer"})).await;
    for n in 0..5 {
        Mcp::new(&token).post(&app, request(n, "ping", json!({}))).await;
    }
    let session = admin(&app).await;
    let first = json_body(api(&app, &session, "GET", &format!("/api/mcp/calls?token_id={id}&limit=3"), None).await).await;
    let calls = first["calls"].as_array().unwrap();
    assert_eq!(calls.len(), 3);
    for key in ["id", "at", "token_id", "token_name", "method", "tool", "outcome", "flags", "duration_ms", "ip"] {
        assert!(calls[0].get(key).is_some(), "call lacks {key}");
    }
    assert!(calls[0].get("args_json").is_none());
    let before = first["next_before_id"].as_i64().unwrap();
    let rest = json_body(api(&app, &session, "GET", &format!("/api/mcp/calls?token_id={id}&before_id={before}&limit=3"), None).await).await;
    assert_eq!(rest["calls"].as_array().unwrap().len(), 2);
    assert_eq!(rest["next_before_id"], Value::Null);
    let tokens = json_body(api(&app, &session, "GET", "/api/mcp/tokens", None).await).await;
    assert_eq!(tokens["tokens"][0]["calls_24h"], 5);
    let bad = api(&app, &session, "GET", "/api/mcp/calls?limit=0", None).await;
    assert_eq!(json_body(bad).await["code"], "invalid_input");
}

#[tokio::test]
async fn settings_routes_are_admin_only() {
    let app = TestApp::new("mcp-admin-only").await;
    for role in ["IT Manager", "Administrator"] {
        let session = session_with_user(&app.pool, &role.replace(' ', "_"), role).await;
        assert_eq!(api(&app, &session, "GET", "/api/mcp/settings", None).await.status(), StatusCode::OK, "{role}");
    }
    for role in ["Manager", "Worker", "Viewer"] {
        let session = session_with_user(&app.pool, role, role).await;
        for (method, uri) in [("GET", "/api/mcp/settings"), ("PUT", "/api/mcp/settings"), ("GET", "/api/mcp/tools"), ("GET", "/api/mcp/tokens"), ("POST", "/api/mcp/tokens"), ("PUT", "/api/mcp/tokens/1"), ("POST", "/api/mcp/tokens/1/revoke"), ("GET", "/api/mcp/calls")] {
            let response = api(&app, &session, method, uri, Some(json!({"enabled": true, "name": "x", "role": "Administrator"}))).await;
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "{role} {method} {uri}");
        }
    }
    // no session at all
    let response = app.from(LAN_CLIENT).oneshot(Request::get("/api/mcp/tokens").body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM system_settings WHERE key = 'mcp_enabled'").fetch_one(&app.pool).await.unwrap(), 0);
}

fn tool_names(body: &Value) -> Vec<String> {
    body["result"]["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap().to_string()).collect()
}

#[tokio::test]
async fn endpoint_tools_need_the_token_to_list_them_and_an_administrator_for_the_agent_list() {
    let app = TestApp::new("mcp-endpoint-scope").await;
    switch(&app, true).await;
    let (_, viewer) = new_token(&app, json!({"name": "viewer", "role": "Viewer", "tools": ["list_endpoint_agents", "get_endpoint_agent"]})).await;
    let (_, lists_fim) = new_token(&app, json!({"name": "fim only", "role": "Administrator", "tools": ["list_fim_changes"]})).await;
    let (_, lists_agents) = new_token(&app, json!({"name": "agents", "role": "Administrator", "tools": ["list_endpoint_agents"]})).await;

    // the Viewer sees the reading tool it lists, and not the Administrator-only agent list
    let listed = json_body(Mcp::new(&viewer).post(&app, request(1, "tools/list", json!({}))).await).await;
    let names = tool_names(&listed);
    assert!(names.contains(&"get_endpoint_agent".to_string()), "{names:?}");
    assert!(!names.contains(&"list_endpoint_agents".to_string()), "{names:?}");

    let call = |id: i64, name: &str| request(id, "tools/call", json!({"name": name, "arguments": {}}));
    // listed on the token, but the role is too low
    let body = json_body(Mcp::new(&viewer).post(&app, call(2, "list_endpoint_agents")).await).await;
    assert_eq!(body["result"]["isError"], true, "{body}");
    // an Administrator token that does not list the tool
    let body = json_body(Mcp::new(&lists_fim).post(&app, call(3, "list_endpoint_agents")).await).await;
    assert_eq!(body["result"]["isError"], true, "{body}");
    // an Administrator token that lists it may call it
    let body = json_body(Mcp::new(&lists_agents).post(&app, call(4, "list_endpoint_agents")).await).await;
    assert_eq!(body["result"]["isError"], false, "{body}");
}
