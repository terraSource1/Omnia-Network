// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Endpoint agent registry (endpoint_agents.rs): off by default, one-time enrolment codes, hashed
//! tokens, revocation, and the session-free agent routes.

use crate::common;

use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode};
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::endpoint_agents::{self, TOKEN_HEADER};
use omnia_backend_rust::sessions;
use serde_json::{json, Value};
use tower::ServiceExt;

async fn app(name: &str) -> TestApp {
    let app = TestApp::new(name).await;
    endpoint_agents::ensure_tables(&app.pool).await.unwrap();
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

/// A request from a PC on the LAN with no user session, only the agent token (when given).
async fn agent(app: &TestApp, method: &str, uri: &str, token: Option<&str>, body: Value) -> (StatusCode, Value) {
    agent_from(app, "10.99.0.50:50000", method, uri, token, body).await
}

/// [`agent`] from another PC (enrolment failures, malformed requests included, count per address).
async fn agent_from(app: &TestApp, peer: &str, method: &str, uri: &str, token: Option<&str>, body: Value) -> (StatusCode, Value) {
    let mut request = Request::builder().method(method).uri(uri).header("content-type", "application/json");
    if let Some(token) = token {
        request = request.header(TOKEN_HEADER, token);
    }
    let response = app.from(peer).oneshot(request.body(Body::from(body.to_string())).unwrap()).await.unwrap();
    let status = response.status();
    (status, json_body(response).await)
}

async fn enable(app: &TestApp) {
    let (status, body) = call(app, "Administrator", "PUT", "/api/endpoint/settings", Some(json!({ "enabled": true }))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["active"], json!(true));
}

async fn code(app: &TestApp, os: &str) -> String {
    let (status, body) = call(app, "Administrator", "POST", "/api/endpoint/agents/enrolment-codes", Some(json!({ "os": os }))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["code"].as_str().unwrap().to_string()
}

/// Session 4c (Windows test PC): the code answer also says Omnia's LAN IPv4 address, for install commands
/// built on a page opened with a `.local` name; null when this machine cannot tell it.
#[tokio::test]
async fn the_enrolment_code_answer_carries_the_lan_address() {
    let app = app("endpoint-code-ip").await;
    enable(&app).await;
    let (status, body) = call(&app, "Administrator", "POST", "/api/endpoint/agents/enrolment-codes", Some(json!({ "os": "linux" }))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    match &body["server_ip"] {
        Value::Null => {}
        Value::String(ip) => {
            let ip: std::net::Ipv4Addr = ip.parse().unwrap();
            assert!(!ip.is_loopback() && !ip.is_unspecified() && !ip.is_link_local(), "{ip}");
        }
        other => panic!("server_ip {other}"),
    }
    assert_eq!(body["server_ip"], json!(endpoint_agents::lan_ipv4()));
}

async fn enrolled(app: &TestApp, hostname: &str) -> (i64, String) {
    let code = code(app, "windows").await;
    let (status, body) = agent(app, "POST", "/api/endpoint/enrol", None, json!({ "code": code, "hostname": hostname, "os": "windows", "version": "0.1.0" })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    (body["agent_id"].as_i64().unwrap(), body["token"].as_str().unwrap().to_string())
}

#[tokio::test]
async fn agents_are_off_until_an_admin_switches_them_on() {
    let app = app("endpoint-off").await;
    let (status, body) = call(&app, "Viewer", "GET", "/api/endpoint/settings", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["enabled"], json!(false));
    // switched off: no agent bypass at all, the agent paths need a session like any other route
    let (status, _) = agent(&app, "POST", "/api/endpoint/enrol", None, json!({ "code": "X", "hostname": "pc", "os": "windows" })).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, body) = call(&app, "Administrator", "POST", "/api/endpoint/enrol", Some(json!({ "code": "X", "hostname": "pc", "os": "windows" }))).await;
    assert_eq!((status, body["detail"].as_str()), (StatusCode::SERVICE_UNAVAILABLE, Some("endpoint_agents_disabled")), "the handler refuses too");
    let (status, _) = call(&app, "Manager", "PUT", "/api/endpoint/settings", Some(json!({ "enabled": true }))).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "only an Admin switches them on");
    let (status, _) = call(&app, "Manager", "POST", "/api/endpoint/agents/enrolment-codes", Some(json!({ "os": "windows" }))).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "only an Admin creates codes");
}

/// The agent routes this branch serves (logs, fim and software come from other parts of session 8).
const MINE: [&str; 3] = ["/api/endpoint/heartbeat", "/api/endpoint/rules", "/api/endpoint/scan-results"];

#[tokio::test]
async fn every_agent_route_refuses_a_bogus_token_and_other_methods_need_a_session() {
    let app = app("endpoint-routes").await;
    let ingest = endpoint_agents::AGENT_ROUTES.iter().filter(|(_, p)| *p != endpoint_agents::ENROL_PATH);
    // off (the default): no bypass, a token without a session is simply unauthenticated
    // (404 for a route another part of session 8 adds: not in this build)
    for (method, path) in ingest.clone() {
        let (status, body) = agent(&app, method, path, Some("oat_bogus"), json!({})).await;
        if MINE.contains(path) {
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {path}: {body}");
        } else {
            assert!(matches!(status.as_u16(), 401 | 404), "{method} {path}: {status} {body}");
        }
    }
    enable(&app).await;
    for (method, path) in ingest {
        let (status, body) = agent(&app, method, path, Some("oat_bogus"), json!({})).await;
        assert!(matches!(status.as_u16(), 401 | 404), "{method} {path}: {status} {body}");
        let (status, _) = agent(&app, method, path, Some(" "), json!({})).await;
        assert!(status == StatusCode::UNAUTHORIZED || (!MINE.contains(path) && status == StatusCode::NOT_FOUND), "{method} {path} with an empty token: {status}");
        // the same path with another method is a normal session route
        let other = if *method == "GET" { "DELETE" } else { "PUT" };
        let (status, _) = agent(&app, other, path, Some("oat_bogus"), json!({})).await;
        if MINE.contains(path) {
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{other} {path} must need a session");
        } else {
            assert!(!status.is_success(), "{other} {path}: {status}");
        }
    }
    let (status, _) = agent(&app, "GET", endpoint_agents::ENROL_PATH, None, json!({})).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "GET enrol needs a session");
    // the registry itself is Admin only
    let (status, _) = call(&app, "Manager", "GET", "/api/endpoint/agents", None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_code_enrols_once_and_the_token_is_stored_as_a_hash() {
    let app = app("endpoint-enrol").await;
    enable(&app).await;
    let code = code(&app, "windows").await;
    let sealed: String = sqlx::query_scalar("SELECT code_sealed FROM endpoint_enrol_codes").fetch_one(&app.pool).await.unwrap();
    assert!(!sealed.contains(&code.replace('-', "")), "codes are sealed at rest");

    let hostile = "<img src=x onerror=alert(1)>\u{1b}[31m".to_string() + &"A".repeat(300);
    let request = json!({ "code": code.to_lowercase(), "hostname": hostile, "os": "windows" });
    let (status, body) = agent(&app, "POST", "/api/endpoint/enrol", None, request.clone()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let token = body["token"].as_str().unwrap().to_string();
    let (status, body) = agent(&app, "POST", "/api/endpoint/enrol", None, request).await;
    assert_eq!((status, body["detail"].as_str()), (StatusCode::UNAUTHORIZED, Some("enrolment_code_invalid")), "one-time code");

    let (hostname, hash): (String, String) = sqlx::query_as("SELECT hostname, token_hash FROM endpoint_agents").fetch_one(&app.pool).await.unwrap();
    assert!(hostname.chars().count() <= 64 && !hostname.chars().any(char::is_control));
    assert_eq!(hash, endpoint_agents::hash_token(&token));

    let (status, _) = call(&app, "Viewer", "GET", "/api/endpoint/agents", None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "the registry is Admin only");
    let (status, body) = call(&app, "Administrator", "GET", "/api/endpoint/agents", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["count"], json!(1));
    let text = body.to_string();
    assert!(!text.contains(&token) && !text.contains(&hash), "never a token or its hash");
}

#[tokio::test]
async fn a_code_for_linux_does_not_enrol_windows_and_bad_codes_fail() {
    let app = app("endpoint-os").await;
    enable(&app).await;
    let linux = code(&app, "linux").await;
    // failures of their own address: the other tests of this binary enrol from 10.99.0.50
    let peer = "10.99.0.51:50000";
    let (status, body) = agent_from(&app, peer, "POST", "/api/endpoint/enrol", None, json!({ "code": linux, "hostname": "pc", "os": "windows" })).await;
    assert_eq!((status, body["detail"].as_str()), (StatusCode::BAD_REQUEST, Some("enrolment_code_other_os")));
    let (status, _) = agent_from(&app, peer, "POST", "/api/endpoint/enrol", None, json!({ "code": "AAAA-BBBB", "hostname": "pc", "os": "windows" })).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = agent_from(&app, peer, "POST", "/api/endpoint/enrol", None, json!({ "code": "AAAA", "hostname": "pc", "os": "plan9" })).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn authenticate_accepts_the_token_until_it_is_revoked() {
    let app = app("endpoint-auth").await;
    enable(&app).await;
    let (id, token) = enrolled(&app, "PC-UFFICIO-01").await;

    let mut headers = HeaderMap::new();
    headers.insert(TOKEN_HEADER, token.parse().unwrap());
    let identity = endpoint_agents::authenticate(&app.pool, &headers).await.unwrap();
    assert_eq!(identity, endpoint_agents::AgentIdentity { agent_id: id, hostname: "PC-UFFICIO-01".into(), os: "windows" });

    let (status, body) = agent(&app, "POST", "/api/endpoint/heartbeat", Some(&token), json!({ "version": "0.2.0" })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["agent_id"], json!(id));
    let (status, _) = agent(&app, "POST", "/api/endpoint/heartbeat", None, json!({})).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "no token, no session");
    let (status, body) = agent(&app, "POST", "/api/endpoint/heartbeat", Some("oat_wrong"), json!({})).await;
    assert_eq!((status, body["detail"].as_str()), (StatusCode::UNAUTHORIZED, Some("agent_token_invalid")));
    let (status, _) = agent(&app, "GET", "/api/endpoint/agents", Some(&token), json!({})).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "an agent token opens only the agent routes");

    let (status, _) = call(&app, "Manager", "POST", &format!("/api/endpoint/agents/{id}/revoke"), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = call(&app, "Administrator", "DELETE", &format!("/api/endpoint/agents/{id}"), None).await;
    assert_eq!(status, StatusCode::CONFLICT, "revoke first");
    let (status, _) = call(&app, "Administrator", "POST", &format!("/api/endpoint/agents/{id}/revoke"), None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = agent(&app, "POST", "/api/endpoint/heartbeat", Some(&token), json!({})).await;
    assert_eq!((status, body["detail"].as_str()), (StatusCode::FORBIDDEN, Some("agent_revoked")));
    let (status, _) = call(&app, "Administrator", "DELETE", &format!("/api/endpoint/agents/{id}"), None).await;
    assert_eq!(status, StatusCode::OK);

    // switched off again: even a valid token is refused
    let (_, token) = enrolled(&app, "PC-2").await;
    let (status, _) = call(&app, "Administrator", "PUT", "/api/endpoint/settings", Some(json!({ "enabled": false }))).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = agent(&app, "POST", "/api/endpoint/heartbeat", Some(&token), json!({})).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "off: no agent bypass, a session is needed");
    let mut headers = HeaderMap::new();
    headers.insert(TOKEN_HEADER, token.parse().unwrap());
    assert_eq!(endpoint_agents::authenticate(&app.pool, &headers).await.unwrap_err().status(), StatusCode::SERVICE_UNAVAILABLE);
}

// The client address behind a proxy (X-Forwarded-For, OMNIA_TRUSTED_PROXY): tests/s20o_g3_client_ip.rs.

async fn enrol_os(app: &TestApp, hostname: &str, os: &str) -> (i64, String) {
    let code = code(app, os).await;
    let (status, body) = agent(app, "POST", "/api/endpoint/enrol", None, json!({ "code": code, "hostname": hostname, "os": os })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    (body["agent_id"].as_i64().unwrap(), body["token"].as_str().unwrap().to_string())
}

async fn age(app: &TestApp, id: i64, last_seen_ago: Option<f64>, enrolled_ago: f64) {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs_f64();
    sqlx::query("UPDATE endpoint_agents SET last_seen = ?, enrolled_at = ? WHERE id = ?")
        .bind(last_seen_ago.map(|a| now - a))
        .bind(now - enrolled_ago)
        .bind(id)
        .execute(&app.pool)
        .await
        .unwrap();
}

async fn revoked_by(app: &TestApp, id: i64) -> Option<String> {
    let (revoked, by): (i64, Option<String>) = sqlx::query_as("SELECT revoked, revoked_by FROM endpoint_agents WHERE id = ?").bind(id).fetch_one(&app.pool).await.unwrap();
    assert_eq!(revoked != 0, by.is_some(), "agent {id}");
    by
}

#[tokio::test]
async fn a_reenrolment_without_proof_revokes_no_agent_of_the_same_pc() {
    // before the security test of 2026-11-16 (M2) a silent agent with the same name was revoked
    // here without proof; now only the earlier token retires an agent (tests/s20o_g3_agents.rs)
    let app = app("endpoint-replace").await;
    enable(&app).await;
    let (old, old_token) = enrol_os(&app, "PC-DESK01", "windows").await;
    let (never_seen, _) = enrol_os(&app, "pc-desk01", "windows").await;
    let (manual, _) = enrol_os(&app, "PC-DESK01", "windows").await;
    age(&app, old, Some(7_200.0), 86_400.0).await;
    age(&app, never_seen, None, 7_200.0).await;
    let (status, _) = call(&app, "Administrator", "POST", &format!("/api/endpoint/agents/{manual}/revoke"), None).await;
    assert_eq!(status, StatusCode::OK);
    let manual_by = revoked_by(&app, manual).await;

    let (new, _) = enrol_os(&app, "pc-DESK01", "windows").await;
    assert_eq!(revoked_by(&app, old).await, None, "silent for two hours, still never revoked without proof");
    assert_eq!(revoked_by(&app, never_seen).await, None);
    assert_eq!(revoked_by(&app, manual).await, manual_by, "an agent revoked by hand keeps its reason");
    let (status, _) = agent(&app, "POST", "/api/endpoint/heartbeat", Some(&old_token), json!({})).await;
    assert_eq!(status, StatusCode::OK);

    let (status, body) = call(&app, "Administrator", "GET", "/api/endpoint/agents", None).await;
    assert_eq!(status, StatusCode::OK);
    let by_id = |id: i64| body["agents"].as_array().unwrap().iter().find(|a| a["id"] == json!(id)).unwrap().clone();
    assert_eq!(by_id(new)["possible_duplicates"], json!([old, never_seen]));
    assert_eq!(by_id(manual)["replaced_by"], Value::Null, "revoked by hand: no replacement");
    assert_eq!(by_id(manual)["possible_duplicates"], json!([]));
}

async fn enrol_with_previous(app: &TestApp, hostname: &str, previous: Value) -> (StatusCode, Value) {
    let code = code(app, "windows").await;
    agent(app, "POST", "/api/endpoint/enrol", None, json!({ "code": code, "hostname": hostname, "os": "windows", "previous_token": previous })).await
}

async fn active_ids(app: &TestApp, hostname: &str) -> Vec<i64> {
    sqlx::query_scalar("SELECT id FROM endpoint_agents WHERE hostname = ? AND revoked = 0 ORDER BY id").bind(hostname).fetch_all(&app.pool).await.unwrap()
}

#[tokio::test]
async fn a_reinstall_with_the_old_token_replaces_that_agent_at_once() {
    let app = app("endpoint-replace-proved").await;
    enable(&app).await;
    let (old, old_token) = enrol_os(&app, "PC-DESK01", "windows").await;
    let (status, body) = call(&app, "Administrator", "PUT", &format!("/api/endpoint/agents/{old}/config"), Some(json!({ "modules": { "logs": false } }))).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // the token proves nothing without a valid code
    let (status, _) = agent(&app, "POST", "/api/endpoint/enrol", None, json!({ "code": "AAAA-BBBB-CCCC", "hostname": "PC-DESK01", "os": "windows", "previous_token": old_token })).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(revoked_by(&app, old).await, None);

    // re-run of the install command at once (the old agent was seen seconds ago): replaced by proof
    let (status, body) = enrol_with_previous(&app, "PC-DESK01", json!(old_token)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let new = body["agent_id"].as_i64().unwrap();
    assert_eq!((body["replaced_agent"].as_i64(), body["previous_token_matched"].as_bool()), (Some(old), Some(true)), "the installer prints which agent was retired");
    assert_eq!(revoked_by(&app, old).await, Some(format!("replaced by agent {new}")));
    assert_eq!(active_ids(&app, "PC-DESK01").await, vec![new], "one active row for the PC");
    let (status, body) = call(&app, "Administrator", "GET", &format!("/api/endpoint/agents/{new}/config"), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["override"], json!({ "modules": { "logs": false } }), "the PC's own configuration goes with it");
    let (status, body) = agent(&app, "POST", "/api/endpoint/heartbeat", Some(&old_token), json!({})).await;
    assert_eq!((status, body["detail"].as_str()), (StatusCode::FORBIDDEN, Some("agent_revoked")));
    let events: Vec<String> = sqlx::query_scalar("SELECT event FROM security_audit_chain ORDER BY id").fetch_all(&app.pool).await.unwrap();
    assert!(events.iter().any(|e| e == "endpoint_agent_replaced"), "{events:?}");

    // an unknown, revoked or malformed token is ignored: the code still enrols, nothing is revoked
    // the answer says when a token was presented but matched no active agent (null: none usable)
    for (previous, matched) in [(json!("oat_not-a-token"), json!(false)), (json!(old_token), json!(false)), (json!(42), Value::Null), (json!("x".repeat(500)), Value::Null)] {
        let (status, body) = enrol_with_previous(&app, "PC-DESK01", previous.clone()).await;
        assert_eq!(status, StatusCode::OK, "{previous}: {body}");
        assert_eq!((&body["replaced_agent"], &body["previous_token_matched"]), (&Value::Null, &matched), "{previous}: {body}");
        assert_eq!(revoked_by(&app, new).await, None, "{previous}");
    }
    assert_eq!(active_ids(&app, "PC-DESK01").await.len(), 5, "without proof every enrolment stays");
}

#[tokio::test]
async fn a_code_typed_with_zero_one_and_eight_enrols() {
    let app = app("endpoint-code-digits").await;
    enable(&app).await;
    // codes are random: try until one contains a letter that can be mistyped
    let (code, typed) = loop {
        let code = code(&app, "windows").await;
        if code.contains(['O', 'I', 'B']) {
            let typed = code.replace('O', "0").replace('I', "1").replace('B', "8").to_lowercase();
            break (code, typed);
        }
    };
    assert_ne!(code.to_lowercase(), typed);
    let (status, body) = agent(&app, "POST", "/api/endpoint/enrol", None, json!({ "code": typed, "hostname": "pc-digits", "os": "windows" })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[test]
fn per_user_software_entries_keep_their_kind_and_match_like_apps() {
    // session 13c: the Windows agent marks programs from HKEY_USERS with `kind: "user"`
    let body = json!({ "os": { "id": "windows", "version_id": "10.0.26200" }, "software": [
        { "name": "Mozilla Firefox (x64 en-US)", "version": "118.0.1", "publisher": "Mozilla", "kind": "user" },
        { "name": "7-Zip", "version": "23.01", "publisher": "Igor Pavlov", "kind": "app" },
        { "name": "x", "version": "1", "kind": "<b>bogus</b>" },
    ] });
    let list = omnia_backend_rust::vuln::routes::parse_software(body.to_string().as_bytes(), 2000).unwrap();
    let kinds: Vec<_> = list.items.iter().map(|i| i.kind).collect();
    assert_eq!(kinds, ["user", "app", "app"], "unknown kinds still fall back to app");
    use omnia_backend_rust::vuln::identify::software;
    let as_user = software("Mozilla Firefox (x64 en-US)", "118.0.1", "Mozilla", "user", "", "");
    let as_app = software("Mozilla Firefox (x64 en-US)", "118.0.1", "Mozilla", "app", "", "");
    assert!(as_app.is_ok());
    assert_eq!(format!("{as_user:?}"), format!("{as_app:?}"), "a per-user program is identified like an app");
}
