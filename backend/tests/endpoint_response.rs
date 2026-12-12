// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Agent active response (endpoint_response.rs) over HTTP: a brute-force proposal is filed only when
//! every guard holds (agent reports response on, no successful login from the address on that agent
//! in 24 h, not protected, no duplicate, no rejection in 7 days, Autopilot level confirm); a person
//! confirms it and the signed document carries the block until it is undone; manual blocks and
//! unblocks are Admin only and audited; expired blocks leave the document; the agent's state report
//! is checked strictly; the document always has `response`.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine;
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::endpoint_agents::{self, TOKEN_HEADER};
use omnia_backend_rust::endpoint_response;
use omnia_backend_rust::log_collector::store;
use omnia_backend_rust::sessions;
use omnia_backend_rust::util_time::now_secs;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicI64, Ordering};
use tower::ServiceExt;

async fn app(name: &str) -> TestApp {
    let app = TestApp::new(name).await;
    endpoint_agents::ensure_tables(&app.pool).await.unwrap();
    endpoint_response::ensure_tables(&app.pool).await.unwrap();
    store::ensure_tables(&app.pool).await.unwrap();
    sqlx::query("INSERT INTO system_settings (key, value) VALUES (?, 'true') ON CONFLICT(key) DO UPDATE SET value = excluded.value")
        .bind(endpoint_agents::ENABLED_KEY)
        .execute(&app.pool)
        .await
        .unwrap();
    // the per-agent rate limiter is process-wide: each test's agents get their own ids
    static NEXT: AtomicI64 = AtomicI64::new(1);
    let first = NEXT.fetch_add(1, Ordering::Relaxed) * 1000;
    sqlx::query("INSERT INTO sqlite_sequence (name, seq) VALUES ('endpoint_agents', ?)").bind(first).execute(&app.pool).await.unwrap();
    app
}

/// An enrolled Linux agent (its token is stored as a hash only): its id.
async fn agent(app: &TestApp, hostname: &str, token: &str) -> i64 {
    sqlx::query("INSERT INTO endpoint_agents (hostname, os, token_hash, enrolled_at) VALUES (?, 'linux', ?, 0)")
        .bind(hostname)
        .bind(endpoint_agents::hash_token(token))
        .execute(&app.pool)
        .await
        .unwrap()
        .last_insert_rowid()
}

async fn admin_call(app: &TestApp, role: &str, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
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

async fn admin(app: &TestApp, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    admin_call(app, "Administrator", method, uri, body).await
}

async fn agent_call(app: &TestApp, method: &str, uri: &str, token: &str, body: Option<Value>) -> (StatusCode, Value) {
    let mut request = Request::builder().method(method).uri(uri).header(TOKEN_HEADER, token);
    let body = match body {
        Some(json) => {
            request = request.header("content-type", "application/json");
            Body::from(json.to_string())
        }
        None => Body::empty(),
    };
    let response = app.from("10.99.0.50:50000").oneshot(request.body(body).unwrap()).await.unwrap();
    let status = response.status();
    (status, json_body(response).await)
}

/// The signed document the agent fetches, decoded (its signature is checked by the unit tests).
async fn document(app: &TestApp, token: &str) -> Value {
    let (status, signed) = agent_call(app, "GET", "/api/endpoint/config", token, None).await;
    assert_eq!(status, StatusCode::OK, "{signed}");
    let bytes = base64::engine::general_purpose::STANDARD.decode(signed["config"].as_str().unwrap()).unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

fn state_report(enabled: bool) -> Value {
    json!({ "enabled": enabled, "method": "nftables", "detected": ["fail2ban"], "applied": [], "refused": [], "error": "", "checked_at": now_secs() as i64 })
}

/// Failed sshd logins from `ip`, `n` of them, as the agent's log collector sends them.
fn failures(ip: &str, n: usize) -> Value {
    let line = json!({ "source": "sshd", "message": format!("Failed password for root from {ip} port 22 ssh2") });
    json!({ "events": vec![line; n] })
}

fn accepted(ip: &str) -> Value {
    let line = json!({ "source": "sshd", "message": format!("Accepted publickey for admin from {ip} port 51022 ssh2: RSA SHA256:abcdEFGH") });
    json!({ "events": [line] })
}

async fn send_logs(app: &TestApp, token: &str, batch: Value) {
    let (status, body) = agent_call(app, "POST", "/api/endpoint/logs", token, Some(batch)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

async fn set_level(app: &TestApp, level: &str) {
    let (status, body) = admin(app, "PUT", "/api/automations/endpoint_response", Some(json!({ "level": level }))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// The block proposals of the Autopilot log (a level change also writes a `policy_changed` entry).
async fn proposals(app: &TestApp) -> Vec<Value> {
    let (status, body) = admin(app, "GET", "/api/automations/log?activity=endpoint_response&limit=200", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["entries"].as_array().unwrap().iter().filter(|e| e["action"] == "block_ip_on_agent").cloned().collect()
}

async fn response_view(app: &TestApp, id: i64) -> Value {
    let (status, body) = admin(app, "GET", &format!("/api/endpoint/agents/{id}/response"), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body
}

fn blocked_ips(doc: &Value) -> Vec<String> {
    doc["response"]["blocks"].as_array().unwrap().iter().map(|b| b["ip"].as_str().unwrap().to_string()).collect()
}

#[tokio::test]
async fn endpoint_response_proposal_is_filed_only_when_every_guard_holds() {
    let app = app("endpoint-response-guards").await;
    let token = "tok-response-a";
    let a = agent(&app, "web01", token).await;
    let other = agent(&app, "web02", "tok-response-b").await;
    // Autopilot off (the default): five failures from a public address file nothing
    send_logs(&app, token, failures("198.51.100.15", 5)).await;
    assert!(proposals(&app).await.is_empty(), "off by default");
    set_level(&app, "confirm").await;
    // no state report yet: the agent's response is not known to be on
    send_logs(&app, token, failures("198.51.100.11", 5)).await;
    assert!(proposals(&app).await.is_empty(), "no report");
    // the agent reports response off
    assert_eq!(agent_call(&app, "POST", "/api/endpoint/response-state", token, Some(state_report(false))).await.0, StatusCode::OK);
    send_logs(&app, token, failures("198.51.100.11", 5)).await;
    assert!(proposals(&app).await.is_empty(), "response off on the agent");
    assert_eq!(agent_call(&app, "POST", "/api/endpoint/response-state", token, Some(state_report(true))).await.0, StatusCode::OK);
    // protected addresses: a LAN address is never proposed
    send_logs(&app, token, failures("10.1.2.3", 5)).await;
    send_logs(&app, token, failures("192.168.7.9", 5)).await;
    assert!(proposals(&app).await.is_empty(), "LAN addresses are protected");
    // a successful login from the address on this agent in the last 24 h: no proposal
    send_logs(&app, token, accepted("198.51.100.12")).await;
    send_logs(&app, token, failures("198.51.100.12", 5)).await;
    assert!(proposals(&app).await.is_empty(), "the address logged in");
    // a successful login on ANOTHER agent does not count for this one
    send_logs(&app, "tok-response-b", accepted("198.51.100.13")).await;
    send_logs(&app, token, failures("198.51.100.13", 5)).await;
    let filed = proposals(&app).await;
    assert_eq!(filed.len(), 1, "{filed:?}");
    let first = &filed[0];
    assert_eq!((first["activity"].as_str(), first["action"].as_str()), (Some("endpoint_response"), Some("block_ip_on_agent")));
    assert_eq!((first["target"].as_str(), first["status"].as_str()), (Some(format!("{a}:198.51.100.13").as_str()), Some("awaiting_confirmation")));
    assert_eq!(first["details"]["agent_id"], json!(a));
    assert_eq!(first["details"]["ip"], "198.51.100.13");
    assert_eq!((first["details"]["count"].clone(), first["details"]["minutes"].clone()), (json!(5), json!(5)));
    assert_eq!(first["details"]["rule_id"], "linux.ssh_failed_password");
    assert_eq!(first["details"]["duration_minutes"], json!(1440));
    assert_eq!(first["details"]["hostname"], "web01");
    // no duplicate while the proposal is open
    send_logs(&app, token, failures("198.51.100.13", 5)).await;
    assert_eq!(proposals(&app).await.len(), 1, "no duplicate");
    // a rejection holds for seven days: no new proposal for the same agent and address
    let id = first["id"].as_i64().unwrap();
    let (status, body) = admin(&app, "POST", &format!("/api/automations/log/{id}/reject"), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    send_logs(&app, token, failures("198.51.100.13", 5)).await;
    assert_eq!(proposals(&app).await.len(), 1, "rejected within 7 days");
    // Autopilot switched off: nothing new
    set_level(&app, "off").await;
    send_logs(&app, token, failures("198.51.100.14", 5)).await;
    assert_eq!(proposals(&app).await.len(), 1, "switched off");
    set_level(&app, "confirm").await;
    send_logs(&app, token, failures("198.51.100.14", 5)).await;
    assert_eq!(proposals(&app).await.len(), 2, "back on");
    let _ = other;
}

#[tokio::test]
async fn endpoint_response_confirm_blocks_and_unblock_drops_it_from_the_document() {
    let app = app("endpoint-response-confirm").await;
    let token = "tok-response-confirm";
    let id = agent(&app, "web03", token).await;
    set_level(&app, "confirm").await;
    assert_eq!(agent_call(&app, "POST", "/api/endpoint/response-state", token, Some(state_report(true))).await.0, StatusCode::OK);
    send_logs(&app, token, failures("203.0.113.40", 5)).await;
    let entry = proposals(&app).await.remove(0);
    let entry_id = entry["id"].as_i64().unwrap();

    let (status, body) = admin(&app, "POST", &format!("/api/automations/log/{entry_id}/confirm"), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "done", "{body}");
    assert_eq!(body["undo_available"], true);
    let view = response_view(&app, id).await;
    let block = &view["blocks"][0];
    assert_eq!((block["ip"].as_str(), block["reason"].as_str()), (Some("203.0.113.40"), Some("brute_force")));
    let remaining = block["until"].as_f64().unwrap() - now_secs();
    assert!((86_300.0..=86_400.0).contains(&remaining), "24 h from the confirmation: {remaining}");
    assert_eq!(blocked_ips(&document(&app, token).await), ["203.0.113.40"]);

    // undo: the entry is undone, the block is gone from the agent's next document
    let (status, body) = admin(&app, "POST", &format!("/api/automations/log/{entry_id}/undo"), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "undone");
    assert!(response_view(&app, id).await["blocks"].as_array().unwrap().is_empty());
    let doc = document(&app, token).await;
    assert_eq!(doc["response"], json!({ "blocks": [] }), "an empty list still carries response");
}

#[tokio::test]
async fn endpoint_response_a_proposal_is_not_applied_once_the_address_has_logged_in() {
    let app = app("endpoint-response-late-login").await;
    let token = "tok-response-late-login";
    let id = agent(&app, "web04", token).await;
    set_level(&app, "confirm").await;
    assert_eq!(agent_call(&app, "POST", "/api/endpoint/response-state", token, Some(state_report(true))).await.0, StatusCode::OK);
    send_logs(&app, token, failures("203.0.113.41", 5)).await;
    let entry_id = proposals(&app).await.remove(0)["id"].as_i64().unwrap();
    // the person behind the failures logs in before the Admin confirms
    send_logs(&app, token, accepted("203.0.113.41")).await;
    let (status, body) = admin(&app, "POST", &format!("/api/automations/log/{entry_id}/confirm"), None).await;
    assert_ne!(body["status"], "done", "{status} {body}");
    assert!(response_view(&app, id).await["blocks"].as_array().unwrap().is_empty());
    assert!(blocked_ips(&document(&app, token).await).is_empty());
}

#[tokio::test]
async fn endpoint_response_manual_blocks_are_checked_audited_and_limited() {
    let app = app("endpoint-response-manual").await;
    let token = "tok-response-manual";
    let id = agent(&app, "pc-ufficio", token).await;
    let path = format!("/api/endpoint/agents/{id}/response/blocks");
    let cases = [
        ("protected_lan", StatusCode::UNPROCESSABLE_ENTITY, "10.1.1.1", 60),
        ("protected_lan", StatusCode::UNPROCESSABLE_ENTITY, "fd00::5", 60),
        ("protected_server", StatusCode::UNPROCESSABLE_ENTITY, "127.0.0.1", 60),
        ("invalid", StatusCode::UNPROCESSABLE_ENTITY, "not-an-ip", 60),
        ("invalid", StatusCode::UNPROCESSABLE_ENTITY, "198.51.100.0/24", 60),
        ("bad_duration", StatusCode::BAD_REQUEST, "198.51.100.30", 4),
        ("bad_duration", StatusCode::BAD_REQUEST, "198.51.100.30", 43_201),
    ];
    for (code, status, ip, minutes) in cases {
        expect_refused(&app, &path, code, status, ip, minutes).await;
    }
    let (status, body) = admin(&app, "POST", &path, Some(json!({ "ip": "198.51.100.30" }))).await;
    assert_eq!((status, body["code"].as_str()), (StatusCode::BAD_REQUEST, Some("bad_duration")), "{body}");

    // a valid block: one hour, with a reason
    let (status, body) = admin(&app, "POST", &path, Some(json!({ "ip": " 198.51.100.30 ", "duration_minutes": 60, "reason": "scanner" }))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let block_id = body["block"]["id"].as_i64().unwrap();
    assert_eq!(body["block"]["reason"], "scanner");
    expect_refused(&app, &path, "already_blocked", StatusCode::CONFLICT, "198.51.100.30", 60).await;
    assert_eq!(blocked_ips(&document(&app, token).await), ["198.51.100.30"]);

    // the limit: 256 active blocks per agent
    for n in 0..255u32 {
        let ip = std::net::Ipv4Addr::from(0x2d00_0000 + n).to_string();
        sqlx::query("INSERT INTO endpoint_response_blocks (agent_id, ip, until, reason, created_by, created_at) VALUES (?, ?, ?, 'test', 'test', 0)")
            .bind(id)
            .bind(ip)
            .bind(now_secs() + 3600.0)
            .execute(&app.pool)
            .await
            .unwrap();
    }
    expect_refused(&app, &path, "too_many_blocks", StatusCode::CONFLICT, "198.51.100.31", 60).await;

    // an Admin's unblock: audited; a second one finds nothing
    let (status, body) = admin(&app, "DELETE", &format!("{path}/{block_id}"), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = admin(&app, "DELETE", &format!("{path}/{block_id}"), None).await;
    assert_eq!((status, body["code"].as_str()), (StatusCode::NOT_FOUND, Some("block_not_found")), "{body}");
    let (status, _) = admin(&app, "DELETE", &format!("{path}/abc"), None).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let audited: Vec<(String,)> = sqlx::query_as("SELECT event FROM security_audit_chain WHERE event IN ('endpoint_response_block', 'endpoint_response_unblock') ORDER BY id")
        .fetch_all(&app.pool)
        .await
        .unwrap();
    assert_eq!(audited, [("endpoint_response_block".to_string(),), ("endpoint_response_unblock".to_string(),)]);

    // a revoked agent takes no block
    sqlx::query("UPDATE endpoint_agents SET revoked = 1 WHERE id = ?").bind(id).execute(&app.pool).await.unwrap();
    expect_refused(&app, &path, "agent_revoked", StatusCode::CONFLICT, "198.51.100.40", 60).await;
}

/// A manual block the server must refuse with `code`.
async fn expect_refused(app: &TestApp, path: &str, code: &str, status: StatusCode, ip: &str, minutes: i64) {
    let (got, body) = admin(app, "POST", path, Some(json!({ "ip": ip, "duration_minutes": minutes }))).await;
    assert_eq!((got, body["code"].as_str()), (status, Some(code)), "{ip} {minutes}: {body}");
}

#[tokio::test]
async fn endpoint_response_expired_blocks_leave_the_document() {
    let app = app("endpoint-response-expiry").await;
    let token = "tok-response-expiry";
    let id = agent(&app, "srv-old", token).await;
    let path = format!("/api/endpoint/agents/{id}/response/blocks");
    let (status, _) = admin(&app, "POST", &path, Some(json!({ "ip": "198.51.100.50", "duration_minutes": 5 }))).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = admin(&app, "POST", &path, Some(json!({ "ip": "198.51.100.51", "duration_minutes": 30 }))).await;
    assert_eq!(status, StatusCode::OK);
    // the first one lapsed a minute ago
    sqlx::query("UPDATE endpoint_response_blocks SET until = ? WHERE ip = '198.51.100.50'").bind(now_secs() - 60.0).execute(&app.pool).await.unwrap();
    assert_eq!(blocked_ips(&document(&app, token).await), ["198.51.100.51"]);
    assert_eq!(response_view(&app, id).await["blocks"].as_array().unwrap().len(), 1);
    let expired: Option<String> = sqlx::query_scalar("SELECT removed_by FROM endpoint_response_blocks WHERE ip = '198.51.100.50'").fetch_optional(&app.pool).await.unwrap();
    assert_eq!(expired.as_deref(), Some("expired"), "marked on the next read");
}

#[tokio::test]
async fn endpoint_response_state_report_is_checked_strictly() {
    let app = app("endpoint-response-state").await;
    let token = "tok-response-state";
    let id = agent(&app, "pc-state", token).await;
    let report = |edit: fn(&mut Value)| {
        let mut value = state_report(true);
        edit(&mut value);
        value
    };
    let mut bad = vec![
        report(|v| v["enabled"] = json!("yes")),
        report(|v| v["method"] = json!("ufw")),
        report(|v| v["detected"] = json!(["nope"])),
        report(|v| v["refused"] = json!([{ "ip": "192.168.1.5", "reason": "bogus" }])),
        report(|v| v["refused"] = json!([{ "ip": "300.1.1.1", "reason": "protected_lan" }])),
        report(|v| v["applied"] = json!([{ "ip": "not-an-ip", "until": 1797000000 }])),
        report(|v| v["applied"] = json!([{ "ip": "198.51.100.9", "until": "soon" }])),
        report(|v| v["error"] = json!("boom")),
        report(|v| v["checked_at"] = json!("now")),
        report(|v| v["applied"] = json!((0..301).map(|n| json!({ "ip": format!("198.51.100.{}", n % 250), "until": 1 })).collect::<Vec<_>>())),
    ];
    let mut without_enabled = state_report(true);
    without_enabled.as_object_mut().unwrap().remove("enabled");
    bad.push(without_enabled);
    for body in bad {
        let (status, answer) = agent_call(&app, "POST", "/api/endpoint/response-state", token, Some(body.clone())).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body} -> {answer}");
    }
    let (status, _) = agent_call(&app, "POST", "/api/endpoint/response-state", token, Some(json!([1]))).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let (status, _) = agent_call(&app, "POST", "/api/endpoint/response-state", "oat_bogus", Some(state_report(true))).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // a valid report is stored and shown; unknown extra keys are ignored
    let mut good = report(|_| {});
    good["applied"] = json!([{ "ip": "198.51.100.9", "until": 1797000000 }]);
    good["refused"] = json!([{ "ip": "10.0.0.7", "reason": "gateway" }]);
    good["detected"] = json!(["ufw", "docker"]);
    good["error"] = json!("nft_missing");
    good["extra"] = json!("ignored");
    let (status, body) = agent_call(&app, "POST", "/api/endpoint/response-state", token, Some(good)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let view = response_view(&app, id).await;
    let state = &view["state"];
    assert_eq!((state["enabled"].clone(), state["method"].clone(), state["error"].clone()), (json!(true), json!("nftables"), json!("nft_missing")));
    assert_eq!(state["applied"], json!([{ "ip": "198.51.100.9", "until": 1797000000 }]));
    assert_eq!(state["refused"], json!([{ "ip": "10.0.0.7", "reason": "gateway" }]));
    assert_eq!(state["detected"], json!(["ufw", "docker"]));
    assert!(state.get("extra").is_none());
}

#[tokio::test]
async fn endpoint_response_changes_are_admin_only() {
    let app = app("endpoint-response-admin").await;
    let token = "tok-response-admin";
    let id = agent(&app, "pc-admin", token).await;
    let (status, body) = admin(&app, "POST", &format!("/api/endpoint/agents/{id}/response/blocks"), Some(json!({ "ip": "198.51.100.60", "duration_minutes": 60 }))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let block_id = body["block"]["id"].as_i64().unwrap();
    for role in ["Worker", "Manager", "Viewer"] {
        let writes = [
            ("GET", format!("/api/endpoint/agents/{id}/response"), None),
            ("POST", format!("/api/endpoint/agents/{id}/response/blocks"), Some(json!({ "ip": "198.51.100.61", "duration_minutes": 60 }))),
            ("DELETE", format!("/api/endpoint/agents/{id}/response/blocks/{block_id}"), None),
        ];
        for (method, uri, body) in writes {
            let (status, answer) = admin_call(&app, role, method, &uri, body).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{role} {method} {uri}: {answer}");
        }
    }
    // the block is still there
    assert_eq!(response_view(&app, id).await["blocks"].as_array().unwrap().len(), 1);
    // an agent's token opens none of the Admin routes
    let (status, _) = agent_call(&app, "GET", &format!("/api/endpoint/agents/{id}/response"), token, None).await;
    assert_ne!(status, StatusCode::OK);
}
