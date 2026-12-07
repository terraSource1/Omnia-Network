// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Security test 2026-11-16, B1 and I1: `X-Forwarded-For` counts only from a configured trusted
//! proxy (`OMNIA_TRUSTED_PROXY`), its last entry and only when it is an IP address; the CSP stops
//! forms posting elsewhere (`form-action 'self'`).
//!
//! This binary trusts only 127.0.0.9: a request from 127.0.0.1 is a local process, not the proxy.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::endpoint_agents::{self, TOKEN_HEADER};
use omnia_backend_rust::{firewall, sessions};
use serde_json::{json, Value};
use tower::ServiceExt;

const PROXY: &str = "127.0.0.9";

async fn app(name: &str) -> TestApp {
    firewall::set_trusted_proxies(PROXY);
    let app = TestApp::new(name).await;
    endpoint_agents::ensure_tables(&app.pool).await.unwrap();
    let token = sessions::create(&app.pool, "admin", "Administrator", "10.99.0.7").await.unwrap();
    let request = Request::put("/api/endpoint/settings")
        .header("cookie", format!("omnia_session={token}"))
        .header("content-type", "application/json")
        .body(Body::from(json!({ "enabled": true }).to_string()))
        .unwrap();
    assert_eq!(app.from(LAN_CLIENT).oneshot(request).await.unwrap().status(), StatusCode::OK);
    app
}

async fn code(app: &TestApp) -> String {
    let token = sessions::create(&app.pool, "admin", "Administrator", "10.99.0.7").await.unwrap();
    let request = Request::post("/api/endpoint/agents/enrolment-codes")
        .header("cookie", format!("omnia_session={token}"))
        .header("content-type", "application/json")
        .body(Body::from(json!({ "os": "windows" }).to_string()))
        .unwrap();
    json_body(app.from(LAN_CLIENT).oneshot(request).await.unwrap()).await["code"].as_str().unwrap().to_string()
}

/// An agent request from `peer` ("ip:port") with one `X-Forwarded-For` header line per entry of `forwarded`.
async fn agent_via(app: &TestApp, peer: &str, forwarded: &[&str], uri: &str, token: Option<&str>, body: Value) -> (StatusCode, Value) {
    let mut request = Request::post(uri).header("content-type", "application/json");
    if let Some(token) = token {
        request = request.header(TOKEN_HEADER, token);
    }
    for line in forwarded {
        request = request.header("x-forwarded-for", *line);
    }
    let response = app.from(peer).oneshot(request.body(Body::from(body.to_string())).unwrap()).await.unwrap();
    let status = response.status();
    (status, json_body(response).await)
}

async fn last_ip(app: &TestApp, id: i64) -> String {
    sqlx::query_scalar("SELECT last_ip FROM endpoint_agents WHERE id = ?").bind(id).fetch_one(&app.pool).await.unwrap()
}

#[tokio::test]
async fn forwarded_for_counts_only_from_the_trusted_proxy_and_only_its_last_valid_entry() {
    let app = app("s20o-g3-xff").await;
    let enrol = json!({ "code": code(&app).await, "hostname": "PC-PROXY", "os": "windows" });
    let (status, body) = agent_via(&app, "127.0.0.9:40000", &["192.168.50.40"], "/api/endpoint/enrol", None, enrol).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let id = body["agent_id"].as_i64().unwrap();
    let token = body["token"].as_str().unwrap().to_string();
    assert_eq!(last_ip(&app, id).await, "192.168.50.40", "behind the trusted proxy: the real PC address");

    let beat = |peer: &'static str, forwarded: &'static [&'static str]| {
        let (app, token) = (&app, token.clone());
        async move {
            let (status, _) = agent_via(app, peer, forwarded, "/api/endpoint/heartbeat", Some(&token), json!({})).await;
            assert_eq!(status, StatusCode::OK);
            last_ip(app, id).await
        }
    };
    // the proxy appends the address it saw: the last entry, never the client's own first one
    assert_eq!(beat("127.0.0.9:40001", &["203.0.113.66, 192.168.50.41"]).await, "192.168.50.41");
    assert_eq!(beat("127.0.0.9:40002", &["203.0.113.66", "192.168.50.42"]).await, "192.168.50.42", "several header lines: the last one");
    // a last entry that is not an IP address is an unknown client: no fall back to an earlier,
    // client-chosen one, nor to the proxy's own (ban-exempt) address (security test 2026-11-17)
    let unknown = firewall::UNKNOWN_CLIENT.to_string();
    assert_eq!(beat("127.0.0.9:40003", &["192.168.50.43, <b>x</b>"]).await, unknown);
    assert_eq!(beat("127.0.0.9:40004", &["unknown"]).await, unknown);
    assert_eq!(beat("127.0.0.9:40007", &["127.0.0.1"]).await, unknown, "loopback is never taken from the header");
    // a local process on loopback is not the trusted proxy: its header is ignored
    assert_eq!(beat("127.0.0.1:40005", &["192.168.50.44"]).await, "127.0.0.1");
    assert_eq!(beat("[::1]:40006", &["192.168.50.45"]).await, "::1");
    // a LAN peer cannot claim another address
    assert_eq!(beat("10.99.0.60:50000", &["192.168.50.46"]).await, "10.99.0.60");
}

#[tokio::test]
async fn enrolment_failures_are_counted_per_real_client_only_behind_the_trusted_proxy() {
    let app = app("s20o-g3-xff-limit").await;
    let bad = json!({ "code": "AAAA-AAAA", "hostname": "pc", "os": "windows" });
    for _ in 0..5 {
        let (status, _) = agent_via(&app, "127.0.0.9:40010", &["192.168.77.1"], "/api/endpoint/enrol", None, bad.clone()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let (status, _) = agent_via(&app, "127.0.0.9:40010", &["192.168.77.1"], "/api/endpoint/enrol", None, bad.clone()).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "the noisy client is blocked");
    // another PC behind the same proxy still enrols
    let good = json!({ "code": code(&app).await, "hostname": "pc-ok", "os": "windows" });
    let (status, body) = agent_via(&app, "127.0.0.9:40011", &["192.168.77.2"], "/api/endpoint/enrol", None, good).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // from an untrusted loopback peer a rotating header changes nothing: the peer is counted
    for (n, forwarded) in ["198.51.100.1", "198.51.100.2", "198.51.100.3", "198.51.100.4", "198.51.100.5"].iter().enumerate() {
        let (status, _) = agent_via(&app, "127.0.0.1:40020", &[forwarded], "/api/endpoint/enrol", None, bad.clone()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "attempt {n}");
    }
    let (status, _) = agent_via(&app, "127.0.0.1:40020", &["198.51.100.6"], "/api/endpoint/enrol", None, bad).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "a spoofed header does not reset the count");
}

#[tokio::test]
async fn the_content_security_policy_keeps_forms_on_omnia() {
    let app = app("s20o-g3-csp").await;
    for uri in ["/login.html", "/api/endpoint/settings"] {
        let response = app.from(LAN_CLIENT).oneshot(Request::get(uri).body(Body::empty()).unwrap()).await.unwrap();
        let csp = response.headers()["content-security-policy"].to_str().unwrap().to_string();
        assert!(csp.contains("form-action 'self'"), "{uri}: {csp}");
    }
}
