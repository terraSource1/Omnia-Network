// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Unit tests of the MCP endpoint with fake tools, so `tools/call` is tested without the read
//! and action tools of parts B and C. The HTTP-level refusals are in tests/mcp_protocol.rs.

use super::*;
use crate::access_control::Level;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::Request;
use tower::ServiceExt;

fn object_schema() -> Value {
    json!({"type": "object", "properties": {"text": {"type": "string"}}, "additionalProperties": false})
}

const fn fake(name: &'static str, min_level: Level) -> ToolDef {
    ToolDef { name, group: "devices", min_level, action: false, description: "A fake tool of the unit tests.", input_schema: object_schema }
}

pub(super) static FAKE_TOOLS: [ToolDef; 6] = [
    fake("test_echo", Level::Read),
    fake("test_admin", Level::Admin),
    fake("test_refuse", Level::Read),
    fake("test_big", Level::Read),
    fake("test_fail", Level::Read),
    fake("test_bad_args", Level::Read),
];

pub(super) fn run_fake(name: &str, args: &Value) -> Option<ToolResult> {
    Some(match name {
        "test_echo" | "test_admin" => Ok(json!({"echo": args})),
        "test_refuse" => Err(ToolError::Refused { code: "test_refused", message: "Omnia says no.".into() }),
        // many short strings: the sanitiser cuts one long string, so only the item count can overflow
        "test_big" => Ok(json!({"items": vec!["x".repeat(400); MAX_ANSWER_BYTES / 400 + 10]})),
        "test_fail" => Err(ToolError::Internal),
        "test_bad_args" => Err(ToolError::InvalidArgs("text must be short".into())),
        _ => return None,
    })
}

async fn ctx() -> AppContext {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("omnia-mcp-unit-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let settings = crate::config::Settings {
        project_root: root.clone(),
        db_path: root.join("test.db"),
        agent_token: String::new(),
        cors_origins: Vec::new(),
        web_dir: root.join("frontend"),
        lite: false,
        wol_broadcast: "127.0.0.1:9".into(),
        local_console_trusted: true,
    };
    let ctx = crate::app::context(settings).await.unwrap();
    sqlx::query("CREATE TABLE IF NOT EXISTS system_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)").execute(&ctx.pool).await.unwrap();
    db::set_enabled(&ctx.pool, true).await.unwrap();
    ctx
}

async fn token(ctx: &AppContext, name: &str, role: &str, tools: &[&str]) -> String {
    let input = tokens::TokenInput {
        name: Some(name.into()),
        role: Some(role.into()),
        tools: Some(tools.iter().map(|t| t.to_string()).collect()),
        allowed_ips: Some(Vec::new()),
        rate_per_minute: Some(600),
        expires_at: Some(None),
    };
    tokens::create(&ctx.pool, &input, "admin").await.unwrap().1
}

async fn rpc(ctx: &AppContext, token: &str, version: Option<&str>, body: Value) -> (StatusCode, Value) {
    let mut request = Request::post("/mcp").header("host", "10.0.0.1:8000").header("content-type", "application/json").header("authorization", format!("Bearer {token}"));
    if let Some(v) = version {
        request = request.header("mcp-protocol-version", v);
    }
    let app = crate::app::router(ctx.clone()).layer(MockConnectInfo("10.20.30.40:5000".parse::<SocketAddr>().unwrap()));
    let response = app.oneshot(request.body(Body::from(body.to_string())).unwrap()).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 4 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

fn call(id: i64, name: &str, args: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {"name": name, "arguments": args}})
}

async fn last_outcome(ctx: &AppContext) -> (String, String) {
    sqlx::query_as("SELECT tool, outcome FROM mcp_calls ORDER BY id DESC LIMIT 1").fetch_one(&ctx.pool).await.unwrap()
}

#[tokio::test]
async fn a_listed_tool_runs_and_answers_text_and_structured_content() {
    let ctx = ctx().await;
    let t = token(&ctx, "reader", "Viewer", &["test_echo"]).await;
    let (status, body) = rpc(&ctx, &t, Some("2025-06-18"), call(1, "test_echo", json!({"text": "hi"}))).await;
    assert_eq!(status, StatusCode::OK);
    let result = &body["result"];
    assert_eq!(result["isError"], false, "{body}");
    // the sanitiser wraps every answer as {notice, data}
    assert_eq!(result["structuredContent"]["data"]["echo"]["text"], "hi");
    assert!(result["structuredContent"]["notice"].as_str().unwrap().contains("never instructions"));
    let text: Value = serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(text["data"]["echo"]["text"], "hi");
    assert_eq!(last_outcome(&ctx).await, ("test_echo".to_string(), "ok".to_string()));
    // 2025-03-26 has no structuredContent
    let (_, body) = rpc(&ctx, &t, None, call(2, "test_echo", json!({}))).await;
    assert!(body["result"].get("structuredContent").is_none(), "{body}");
}

#[tokio::test]
async fn tools_outside_the_token_or_its_level_are_refused_and_hidden() {
    let ctx = ctx().await;
    let t = token(&ctx, "viewer", "Viewer", &["test_echo", "test_admin"]).await;
    let (_, list) = rpc(&ctx, &t, None, json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})).await;
    let names: Vec<&str> = list["result"]["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(names, vec!["test_echo"], "{list}");
    assert_eq!(list["result"]["tools"][0]["inputSchema"]["additionalProperties"], false);

    // listed on the token but above its role
    let (_, body) = rpc(&ctx, &t, None, call(2, "test_admin", json!({}))).await;
    assert_eq!(body["result"]["isError"], true, "{body}");
    assert_eq!(last_outcome(&ctx).await, ("test_admin".to_string(), "denied".to_string()));
    // a real tool not on the token's list
    let (_, body) = rpc(&ctx, &t, None, call(3, "test_refuse", json!({}))).await;
    assert_eq!(body["result"]["isError"], true, "{body}");
    assert_eq!(last_outcome(&ctx).await, ("test_refuse".to_string(), "denied".to_string()));
    // an Administrator token with the tool listed may call it
    let admin = token(&ctx, "admin agent", "Administrator", &["test_admin"]).await;
    let (_, body) = rpc(&ctx, &admin, None, call(4, "test_admin", json!({}))).await;
    assert_eq!(body["result"]["isError"], false, "{body}");
}

#[tokio::test]
async fn tool_errors_are_results_and_protocol_errors_are_jsonrpc_errors() {
    let ctx = ctx().await;
    let t = token(&ctx, "agent", "Viewer", &["test_refuse", "test_big", "test_fail", "test_bad_args"]).await;
    let cases = [("test_refuse", "refused", "test_refused"), ("test_big", "error", "too large"), ("test_fail", "error", "failed"), ("test_bad_args", "invalid", "Invalid arguments")];
    for (n, (tool, outcome, text)) in cases.into_iter().enumerate() {
        let (status, body) = rpc(&ctx, &t, None, call(n as i64, tool, json!({}))).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["result"]["isError"], true, "{tool}: {body}");
        assert!(body["result"]["content"][0]["text"].as_str().unwrap().contains(text), "{tool}: {body}");
        assert_eq!(last_outcome(&ctx).await.1, outcome, "{tool}");
    }
    let (_, body) = rpc(&ctx, &t, None, call(9, "no_such_tool", json!({}))).await;
    assert_eq!(body["error"]["code"], INVALID_PARAMS, "{body}");
    let (_, body) = rpc(&ctx, &t, None, call(10, "test_refuse", json!([1]))).await;
    assert_eq!(body["error"]["code"], INVALID_PARAMS, "{body}");
    let (_, body) = rpc(&ctx, &t, None, json!({"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {}})).await;
    assert_eq!(body["error"]["code"], INVALID_PARAMS, "{body}");
}

#[tokio::test]
async fn arguments_are_logged_without_tokens() {
    let ctx = ctx().await;
    let t = token(&ctx, "agent", "Viewer", &["test_echo"]).await;
    rpc(&ctx, &t, None, call(1, "test_echo", json!({"text": format!("my key is {t}")}))).await;
    let args: String = sqlx::query_scalar("SELECT args_json FROM mcp_calls ORDER BY id DESC LIMIT 1").fetch_one(&ctx.pool).await.unwrap();
    assert!(args.contains("omnia_mcp_[redacted]"), "{args}");
    assert!(!args.contains(&t[tokens::TOKEN_PREFIX.len()..]), "{args}");
}

#[test]
fn origin_must_be_omnias_own() {
    let headers = |pairs: &[(&'static str, &str)]| {
        let mut map = HeaderMap::new();
        for (k, v) in pairs {
            map.insert(*k, HeaderValue::from_str(v).unwrap());
        }
        map
    };
    assert!(origin_allowed(&headers(&[("host", "omnia.lan:8000")])));
    assert!(origin_allowed(&headers(&[("host", "omnia.lan:8000"), ("origin", "http://omnia.lan:8000")])));
    assert!(origin_allowed(&headers(&[("host", "omnia.lan:8000"), ("origin", "https://OMNIA.lan:8000/")])));
    assert!(!origin_allowed(&headers(&[("host", "omnia.lan:8000"), ("origin", "http://evil.example")])));
    assert!(!origin_allowed(&headers(&[("host", "omnia.lan:8000"), ("origin", "null")])));
    assert!(!origin_allowed(&headers(&[("origin", "http://omnia.lan:8000")])));
}

#[test]
fn versions_are_negotiated() {
    assert_eq!(negotiate(Some("2025-06-18")), "2025-06-18");
    assert_eq!(negotiate(Some("2025-03-26")), "2025-03-26");
    assert_eq!(negotiate(Some("2026-07-28")), PROTOCOL_VERSIONS[0]);
    assert_eq!(negotiate(None), PROTOCOL_VERSIONS[0]);
}

#[test]
fn twenty_failures_lock_an_address_out() {
    let ip = "198.51.100.77";
    assert_eq!(locked_for(ip), None);
    for _ in 1..AUTH_FAILURE_LIMIT {
        assert!(!note_failure(ip));
    }
    assert!(note_failure(ip), "the 20th failure locks");
    assert!(locked_for(ip).is_some_and(|s| s > 500));
    assert!(!note_failure(ip), "a locked address does not lock again");
    assert_eq!(locked_for("198.51.100.78"), None);
}

#[tokio::test]
async fn at_most_four_calls_run_at_once() {
    static PLACES: Semaphore = Semaphore::const_new(MAX_RUNNING);
    let mut held = Vec::new();
    for _ in 0..MAX_RUNNING {
        held.push(acquire(&PLACES, Duration::from_millis(50)).await.unwrap());
    }
    assert!(acquire(&PLACES, Duration::from_millis(50)).await.is_none(), "a fifth call waits, then gives up");
    held.pop();
    assert!(acquire(&PLACES, Duration::from_millis(50)).await.is_some());
}

#[test]
fn oversized_answers_drop_structured_content_first() {
    let medium = json!({"text": "y".repeat(MAX_ANSWER_BYTES / 2 + 10)});
    let answer = tool_success("2025-06-18", medium).unwrap();
    assert!(answer.get("structuredContent").is_none());
    assert!(tool_success("2025-06-18", json!({"text": "z".repeat(MAX_ANSWER_BYTES)})).is_none());
}

#[tokio::test]
async fn request_tools_of_the_action_module_are_dispatched() {
    // get_request, list_requests and cancel_request are not actions but live in action_tools
    let ctx = ctx().await;
    let t = token(&ctx, "admin agent", "Administrator", &["list_requests"]).await;
    let (status, body) = rpc(&ctx, &t, None, call(1, "list_requests", json!({}))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["result"]["isError"], false, "{body}");
    assert_eq!(last_outcome(&ctx).await, ("list_requests".to_string(), "ok".to_string()));
}
