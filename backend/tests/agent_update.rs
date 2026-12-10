// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Agent updates from Omnia (agent_update.rs): `agent_dist.sh --sign` publishes a release the
//! server accepts; the agent's check gets an offer only for a newer signed release of its own
//! platform and only with automatic updates on or "update now"; reports land in the history and
//! end a request; a failed version is not offered again automatically; the Admin routes are Admin
//! only and audited; a deleted agent takes its history with it; a release signature placed with
//! `--release-sig` (threat T-014) is checked with the release key and rides with the offer.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::{agent_install, agent_update, endpoint_agents, endpoint_signing, sessions};
use serde_json::{json, Value};
use tower::ServiceExt;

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

async fn agent(app: &TestApp, token: &str, body: Value) -> (StatusCode, Value) {
    let request = Request::builder()
        .method("POST")
        .uri(agent_update::CHECK_PATH)
        .header("content-type", "application/json")
        .header(endpoint_agents::TOKEN_HEADER, token)
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = app.from("10.99.0.50:50000").oneshot(request).await.unwrap();
    let status = response.status();
    (status, json_body(response).await)
}

async fn enrolled(app: &TestApp, os: &str, hostname: &str, version: &str) -> (i64, String) {
    let (status, body) = call(app, "Administrator", "POST", "/api/endpoint/agents/enrolment-codes", Some(json!({ "os": os }))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let code = body["code"].as_str().unwrap().to_string();
    let request = Request::builder()
        .method("POST")
        .uri("/api/endpoint/enrol")
        .header("content-type", "application/json")
        .body(Body::from(json!({ "code": code, "hostname": hostname, "os": os, "version": version }).to_string()))
        .unwrap();
    let response = app.from("10.99.0.50:50000").oneshot(request).await.unwrap();
    let body = json_body(response).await;
    (body["agent_id"].as_i64().unwrap(), body["token"].as_str().unwrap().to_string())
}

/// `first_id`: the tests run in parallel and the per-agent rate limit is process-wide, keyed by
/// agent id: each test enrols its agents from its own id range.
async fn app(name: &str, first_id: i64) -> TestApp {
    let app = TestApp::new(name).await;
    endpoint_agents::ensure_tables(&app.pool).await.unwrap();
    sqlx::query("INSERT INTO sqlite_sequence (name, seq) VALUES ('endpoint_agents', ?)").bind(first_id - 1).execute(&app.pool).await.unwrap();
    let (status, body) = call(&app, "Administrator", "PUT", "/api/endpoint/settings", Some(json!({ "enabled": true }))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    app
}

/// Publishes `bytes` as release `version` of `platform` with the real script and the real `sign` subcommand.
fn publish(app: &TestApp, platform: &str, bytes: &[u8], version: &str) {
    publish_with(app, platform, bytes, version, None);
}

/// [`publish`], with `release_sig` placed through `--release-sig` when given.
fn publish_with(app: &TestApp, platform: &str, bytes: &[u8], version: &str, release_sig: Option<&str>) {
    let source = app.root.join(format!("built-{platform}"));
    std::fs::write(&source, bytes).unwrap();
    let flag = if platform.starts_with("linux") { "--linux" } else { "--windows" };
    let other = if platform.starts_with("linux") { "--windows" } else { "--linux" };
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/deploy/agent_dist.sh");
    let mut command = std::process::Command::new("sh");
    command.args([script, "--root"]).arg(&app.root).arg(flag).arg(&source);
    if let Some(sig) = release_sig {
        let sig_file = app.root.join(format!("built-{platform}.release-sig"));
        std::fs::write(&sig_file, format!("{sig}\n")).unwrap();
        command.arg("--release-sig").arg(&sig_file);
    }
    let out = command
        .args([other, "/nonexistent", "--sign", "--version", version, "--signer", env!("CARGO_BIN_EXE_omnia_backend_rust")])
        .env("OMNIA_TESTING", "1")
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{text}");
    assert!(text.contains(&format!("version {version}, signed")), "{text}");
    assert!(!text.to_ascii_lowercase().contains("private"), "the key is never printed: {text}");
}

fn linux_body(version: &str) -> Value {
    json!({ "version": version, "platform": "linux-x86_64" })
}

#[tokio::test]
async fn a_signed_release_is_offered_only_when_the_admin_allows_it() {
    let app = app("update-offer", 9100).await;
    let (id, token) = enrolled(&app, "linux", "srv-1", "0.2.0").await;
    // no release yet
    let (status, body) = agent(&app, &token, linux_body("0.2.0")).await;
    assert_eq!((status, &body["update"]), (StatusCode::OK, &Value::Null), "{body}");

    publish(&app, "linux-x86_64", b"\x7fELF agent 0.3.0", "0.3.0");
    let p = agent_install::platform("linux-x86_64").unwrap();
    let key = endpoint_signing::public_key_hex(&endpoint_signing::load_or_create(&app.root).unwrap());
    assert_eq!(agent_update::load_release(&app.root, p, &key).unwrap().version, "0.3.0", "agent_dist.sh --sign makes a release the server accepts");

    // automatic updates are off by default: nothing offered
    let (_, body) = agent(&app, &token, linux_body("0.2.0")).await;
    assert_eq!(body["update"], Value::Null);
    let (_, overview) = call(&app, "Administrator", "GET", "/api/endpoint/agents/updates", None).await;
    assert_eq!(overview["auto"], json!(false));
    let row = overview["agents"].as_array().unwrap().iter().find(|a| a["id"] == json!(id)).unwrap().clone();
    assert_eq!((row["latest"].as_str(), row["update_available"].as_bool()), (Some("0.3.0"), Some(true)));
    let windows = overview["releases"].as_array().unwrap().iter().find(|r| r["platform"] == json!("windows-x86_64")).unwrap().clone();
    assert_eq!((windows["package"].as_bool(), windows["signed"].as_bool()), (Some(false), Some(false)));

    // "update now" for this agent: the offer, from the fixed route, with both signatures
    let (status, body) = call(&app, "Administrator", "POST", &format!("/api/endpoint/agents/{id}/update"), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (_, body) = agent(&app, &token, linux_body("0.2.0")).await;
    let offer = &body["update"];
    assert_eq!((offer["version"].as_str(), offer["path"].as_str()), (Some("0.3.0"), Some("/api/endpoint/install/package/linux-x86_64")));
    assert!(endpoint_signing::verify_sig_file(&key, offer["manifest"].as_str().unwrap().as_bytes(), offer["manifest_sig"].as_str().unwrap()));
    assert!(endpoint_signing::verify_sig_file(&key, b"\x7fELF agent 0.3.0", offer["package_sig"].as_str().unwrap()));
    // a Windows platform claim from a Linux agent gets nothing; the new version gets nothing
    let (_, body) = agent(&app, &token, json!({ "version": "0.2.0", "platform": "windows-x86_64" })).await;
    assert_eq!(body["update"], Value::Null);

    // the new binary reports "done": history, request cleared, nothing more offered
    let report = json!({ "version": "0.3.0", "platform": "linux-x86_64", "report": { "result": "done", "from": "0.2.0", "to": "0.3.0", "detail": "" } });
    let (_, body) = agent(&app, &token, report).await;
    assert_eq!(body["update"], Value::Null);
    let (_, history) = call(&app, "Administrator", "GET", &format!("/api/endpoint/agents/{id}/update-history"), None).await;
    let events: Vec<&str> = history["events"].as_array().unwrap().iter().map(|e| e["event"].as_str().unwrap()).collect();
    assert_eq!(events, ["done", "offered", "requested"]);
    // the check keeps the agent's version current: it is up to date now
    let (status, body) = call(&app, "Administrator", "POST", &format!("/api/endpoint/agents/{id}/update"), None).await;
    assert_eq!((status, body["detail"].as_str()), (StatusCode::CONFLICT, Some("agent_up_to_date")));
}

#[tokio::test]
async fn a_release_signature_is_checked_shown_and_passed_on_with_the_offer() {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    use ed25519_dalek::Signer;
    use omnia_backend_rust::updates::signing;
    let release_key = ed25519_dalek::SigningKey::from_bytes(&[42u8; 32]);
    // the test release key is honoured only in the test environment (as in tests/rules_bundle.rs)
    std::env::set_var("OMNIA_TESTING", "1");
    signing::use_test_public_key(&STANDARD.encode(release_key.verifying_key().to_bytes()));
    let app = app("update-release-sig", 9400).await;
    let (id, token) = enrolled(&app, "linux", "srv-rs", "0.2.0").await;
    let bytes = b"\x7fELF agent 0.3.0 release";
    let sig = STANDARD.encode(release_key.sign(&signing::agent_binary_signed_message("0.3.0", "linux-x86_64", bytes)).to_bytes());
    publish_with(&app, "linux-x86_64", bytes, "0.3.0", Some(&sig));
    let release_of = |overview: &Value| overview["releases"].as_array().unwrap().iter().find(|r| r["platform"] == json!("linux-x86_64")).unwrap()["release_signature"].clone();
    let (_, overview) = call(&app, "Administrator", "GET", "/api/endpoint/agents/updates", None).await;
    assert_eq!(release_of(&overview), json!("valid"));
    let (status, _) = call(&app, "Administrator", "POST", &format!("/api/endpoint/agents/{id}/update"), None).await;
    assert_eq!(status, StatusCode::OK);
    let (_, body) = agent(&app, &token, linux_body("0.2.0")).await;
    assert_eq!(body["update"]["release_sig"], json!(sig), "the agent gets the release signature with the offer");

    // signed by another key (say this server's): shown as not valid and never passed on
    let foreign = STANDARD.encode(ed25519_dalek::SigningKey::from_bytes(&[6u8; 32]).sign(&signing::agent_binary_signed_message("0.3.0", "linux-x86_64", bytes)).to_bytes());
    publish_with(&app, "linux-x86_64", bytes, "0.3.0", Some(&foreign));
    let (_, overview) = call(&app, "Administrator", "GET", "/api/endpoint/agents/updates", None).await;
    assert_eq!(release_of(&overview), json!("invalid"));
    let (_, body) = agent(&app, &token, linux_body("0.2.0")).await;
    assert_eq!(body["update"]["release_sig"], json!(""));

    // published again without --release-sig: the old one is removed, the agent decides (warning or refusal)
    publish(&app, "linux-x86_64", bytes, "0.3.0");
    assert!(!app.root.join("agent_dist/linux-x86_64/omnia-agent.release-sig").exists());
    let (_, overview) = call(&app, "Administrator", "GET", "/api/endpoint/agents/updates", None).await;
    assert_eq!(release_of(&overview), json!("missing"));
    let (_, body) = agent(&app, &token, linux_body("0.2.0")).await;
    assert_eq!((body["update"]["version"].as_str(), body["update"]["release_sig"].as_str()), (Some("0.3.0"), Some("")));

    // the agent's warning lands in the history as sent
    let report = json!({ "version": "0.3.0", "platform": "linux-x86_64", "report": { "result": "done", "from": "0.2.0", "to": "0.3.0", "detail": "not_release_signed" } });
    agent(&app, &token, report).await;
    let (_, history) = call(&app, "Administrator", "GET", &format!("/api/endpoint/agents/{id}/update-history"), None).await;
    assert_eq!(history["events"][0]["detail"], json!("not_release_signed"));
}

#[tokio::test]
async fn automatic_updates_skip_a_version_that_failed_here() {
    let app = app("update-auto", 9200).await;
    let (_, token) = enrolled(&app, "linux", "srv-2", "0.2.0").await;
    publish(&app, "linux-x86_64", b"\x7fELF agent 0.3.0", "0.3.0");
    let (status, body) = call(&app, "Administrator", "PUT", "/api/endpoint/agents/updates/settings", Some(json!({ "auto": true }))).await;
    assert_eq!((status, body["auto"].as_bool()), (StatusCode::OK, Some(true)));
    let (_, body) = agent(&app, &token, linux_body("0.2.0")).await;
    assert_eq!(body["update"]["version"], json!("0.3.0"));
    let rolled_back = json!({ "version": "0.2.0", "platform": "linux-x86_64", "report": { "result": "rolled_back", "from": "0.2.0", "to": "0.3.0", "detail": "new_binary_did_not_report" } });
    let (_, body) = agent(&app, &token, rolled_back).await;
    assert_eq!(body["update"], Value::Null, "not tried again automatically");
    // a newer release is offered again
    publish(&app, "linux-x86_64", b"\x7fELF agent 0.3.1", "0.3.1");
    let (_, body) = agent(&app, &token, linux_body("0.2.0")).await;
    assert_eq!(body["update"]["version"], json!("0.3.1"));
    // an unsigned copy replacing the package hides the release at once
    std::fs::write(app.root.join("agent_dist/linux-x86_64/omnia-agent"), b"\x7fELF swapped by hand").unwrap();
    let (_, body) = agent(&app, &token, linux_body("0.2.0")).await;
    assert_eq!(body["update"], Value::Null);
    // the switch change is in the audit chain
    let audited: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM security_audit_chain WHERE event = 'settings_changed:agent_auto_update'").fetch_one(&app.pool).await.unwrap_or(0);
    assert!(audited >= 1);
}

#[tokio::test]
async fn admin_routes_are_admin_only_and_checked() {
    let app = app("update-admin", 9300).await;
    let (id, token) = enrolled(&app, "windows", "pc-1", "0.2.0").await;
    for (method, uri) in [
        ("GET", "/api/endpoint/agents/updates".to_string()),
        ("PUT", "/api/endpoint/agents/updates/settings".to_string()),
        ("POST", format!("/api/endpoint/agents/{id}/update")),
        ("GET", format!("/api/endpoint/agents/{id}/update-history")),
    ] {
        let (status, _) = call(&app, "Manager", method, &uri, Some(json!({ "auto": true }))).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {uri}");
    }
    let (status, body) = call(&app, "Administrator", "POST", &format!("/api/endpoint/agents/{id}/update"), None).await;
    assert_eq!((status, body["detail"].as_str()), (StatusCode::CONFLICT, Some("agent_update_not_available")));
    let (status, _) = call(&app, "Administrator", "POST", "/api/endpoint/agents/999/update", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = call(&app, "Administrator", "PUT", "/api/endpoint/agents/updates/settings", Some(json!({ "auto": "yes" }))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // the agent route needs a valid token; a bogus one is refused
    let (status, _) = agent(&app, "oat_bogus", json!({})).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // a hostile report is reduced to fixed values
    let hostile = json!({ "version": "0.2.0", "platform": "windows-x86_64", "report": { "result": "failed", "from": "<b>", "to": "0.3.0", "detail": "<img src=x>" } });
    let (status, _) = agent(&app, &token, hostile).await;
    assert_eq!(status, StatusCode::OK);
    let (_, history) = call(&app, "Administrator", "GET", &format!("/api/endpoint/agents/{id}/update-history"), None).await;
    assert_eq!(history["events"][0]["detail"], json!("other"));
    // revoke and delete: the history goes with the agent
    call(&app, "Administrator", "POST", &format!("/api/endpoint/agents/{id}/revoke"), None).await;
    let (status, _) = call(&app, "Administrator", "DELETE", &format!("/api/endpoint/agents/{id}"), None).await;
    assert_eq!(status, StatusCode::OK);
    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM endpoint_agent_updates WHERE agent_id = ?").bind(id).fetch_one(&app.pool).await.unwrap();
    assert_eq!(left, 0);
}
