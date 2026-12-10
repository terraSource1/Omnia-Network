// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 2c, group 3 (security test 2026-11-17): the network edge and the agents.
//! M5 no trusted browser origins by default and no cookie write from a CORS origin; B11 one source
//! cannot use up the enrolment quota of everyone; B12 lookalike hostnames are flagged as probable
//! duplicates; B13 the shared agent token is limited per address; B16 a planted session cookie is
//! never used; the server security summary reads its threats; the proactive alert stream ends with
//! its session; the Wazuh settings are Admin only.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::{config, endpoint_agents, sessions};
use serde_json::{json, Value};
use std::time::Duration;
use tower::ServiceExt;

const AGENT_TOKEN: &str = "s20t-g3-shared-agent-token-0123456789abcdef";

async fn app(name: &str) -> TestApp {
    TestApp::with_settings(name, None, |s| s.agent_token = AGENT_TOKEN.into()).await
}

fn with_cookie(method: &str, uri: &str, cookie: &str, body: Option<Value>) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json")
        .header("cookie", cookie)
        .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
        .unwrap()
}

#[tokio::test]
async fn m5_no_other_origin_is_trusted_by_default() {
    let origins = config::parse_cors_origins("");
    assert!(origins.is_empty(), "the default is the same origin only");
    let app = TestApp::with_settings("s20t-g3-cors-default", None, |s| s.cors_origins = origins).await;
    let token = common::session_with_user(&app.pool, "anna", "Administrator").await;
    for page in ["http://127.0.0.1:8080", "http://localhost:8080", "http://evil.example"] {
        let mut request = with_cookie("GET", "/api/auth/session", &format!("omnia_session={token}"), None);
        request.headers_mut().insert("origin", page.parse().unwrap());
        let response = app.from(LAN_CLIENT).oneshot(request).await.unwrap();
        assert_eq!(response.headers().get("access-control-allow-origin"), None, "{page} may not read with credentials");
        assert_eq!(response.headers().get("access-control-allow-credentials"), None, "{page}");
        assert_eq!(response.headers()["vary"], "Origin", "{page}");
        let mut request = with_cookie("PUT", "/api/auth/me/language", &format!("omnia_session={token}"), Some(json!({ "language": "de" })));
        request.headers_mut().insert("origin", page.parse().unwrap());
        assert_eq!(app.from(LAN_CLIENT).oneshot(request).await.unwrap().status(), StatusCode::FORBIDDEN, "{page}");
    }
}

#[tokio::test]
async fn m5_a_configured_cors_origin_reads_but_never_writes_with_the_cookie() {
    // the fixture lists http://localhost:8000; the server is reached as 10.99.0.7:51000
    let app = app("s20t-g3-cors-configured").await;
    let token = common::session_with_user(&app.pool, "anna", "Administrator").await;
    let cookie = format!("omnia_session={token}");
    let mut request = with_cookie("GET", "/api/auth/session", &cookie, None);
    request.headers_mut().insert("origin", "http://localhost:8000".parse().unwrap());
    let response = app.from(LAN_CLIENT).oneshot(request).await.unwrap();
    assert_eq!(response.headers()["access-control-allow-origin"], "http://localhost:8000");

    let mut request = with_cookie("PUT", "/api/auth/me/language", &cookie, Some(json!({ "language": "de" })));
    request.headers_mut().insert("origin", "http://localhost:8000".parse().unwrap());
    assert_eq!(app.from(LAN_CLIENT).oneshot(request).await.unwrap().status(), StatusCode::FORBIDDEN);
    // the page Omnia serves itself still writes
    let mut request = with_cookie("PUT", "/api/auth/me/language", &cookie, Some(json!({ "language": "de" })));
    request.headers_mut().insert("origin", format!("http://{LAN_CLIENT}").parse().unwrap());
    assert_eq!(app.from(LAN_CLIENT).oneshot(request).await.unwrap().status(), StatusCode::OK);
}

async fn enable_agents(app: &TestApp) -> String {
    endpoint_agents::ensure_tables(&app.pool).await.unwrap();
    let token = common::session_with_user(&app.pool, "admin", "Administrator").await;
    let request = with_cookie("PUT", "/api/endpoint/settings", &format!("omnia_session={token}"), Some(json!({ "enabled": true })));
    assert_eq!(app.from(LAN_CLIENT).oneshot(request).await.unwrap().status(), StatusCode::OK);
    token
}

async fn code(app: &TestApp, admin: &str) -> String {
    let request = with_cookie("POST", "/api/endpoint/agents/enrolment-codes", &format!("omnia_session={admin}"), Some(json!({ "os": "windows" })));
    json_body(app.from(LAN_CLIENT).oneshot(request).await.unwrap()).await["code"].as_str().unwrap().to_string()
}

async fn enrol(app: &TestApp, peer: &str, body: &str) -> (StatusCode, Value) {
    let request = Request::post("/api/endpoint/enrol").header("content-type", "application/json").body(Body::from(body.to_string())).unwrap();
    let response = app.from(peer).oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

#[tokio::test]
async fn b11_b12_one_source_cannot_block_enrolments_and_lookalikes_are_flagged() {
    let app = app("s20t-g3-enrol").await;
    let admin = enable_agents(&app).await;
    // B11: 130 malformed requests from one source: it is stopped, the global quota is not used up
    let mut refused = 0;
    for n in 0..130 {
        let body = if n % 2 == 0 { "not json".to_string() } else { json!({ "os": "plan9" }).to_string() };
        let (status, _) = enrol(&app, "192.0.2.10:40000", &body).await;
        assert!(matches!(status, StatusCode::BAD_REQUEST | StatusCode::TOO_MANY_REQUESTS), "{status}");
        refused += usize::from(status == StatusCode::TOO_MANY_REQUESTS);
    }
    // 125 within one minute (fewer only if the minute turns during the loop)
    assert!(refused >= 115, "after 5 malformed requests the source is refused ({refused})");
    let first = json!({ "code": code(&app, &admin).await, "hostname": "PC-01", "os": "windows" }).to_string();
    let (status, body) = enrol(&app, "192.0.2.11:40000", &first).await;
    assert_eq!(status, StatusCode::OK, "another PC still enrols: {body}");
    let first_id = body["agent_id"].as_i64().unwrap();

    // B12: the reproductions of the report are probable duplicates of PC-01
    for (n, lookalike) in ["PC-01\u{200B}", "\u{FEFF}PC-01", "P\u{0421}-01", "PC\u{2011}01", "PC\u{202E}-01"].iter().enumerate() {
        let body = json!({ "code": code(&app, &admin).await, "hostname": lookalike, "os": "windows" }).to_string();
        let (status, answer) = enrol(&app, &format!("192.0.2.{}:40000", 20 + n), &body).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert!(answer["possible_duplicate_of"].as_array().unwrap().contains(&json!(first_id)), "{lookalike:?}: {answer}");
    }
    // the stored name has no invisible characters
    let names: Vec<String> = sqlx::query_scalar("SELECT hostname FROM endpoint_agents ORDER BY id").fetch_all(&app.pool).await.unwrap();
    assert_eq!(names[1], "PC-01");
    assert_eq!(names[5], "PC-01");
}

async fn push(app: &TestApp, peer: &str, token: &str) -> StatusCode {
    let request = Request::post("/api/server/telemetry-push")
        .header("content-type", "application/json")
        .header("x-server-token", token)
        .body(Body::from(json!({ "server_id": "srv-g3", "server_name": "srv" }).to_string()))
        .unwrap();
    app.from(peer).oneshot(request).await.unwrap().status()
}

#[tokio::test]
async fn b13_wrong_shared_tokens_are_limited_per_address() {
    let app = app("s20t-g3-agent-token").await;
    // a server known before the per-server tokens (T-013): the shared token still writes it
    let known = omnia_backend_rust::server_nodes::StoredNode {
        id: "srv-g3".into(), name: "srv".into(), site: String::new(), ip: String::new(), os: String::new(),
        inventory_agent: None, first_seen: 0.0, last_seen: 0.0,
    };
    omnia_backend_rust::server_nodes::upsert(&app.pool, &known, 1.0, 200).await.unwrap();
    assert_eq!(push(&app, "192.0.2.40:5000", AGENT_TOKEN).await, StatusCode::OK);
    for n in 0..10 {
        assert_eq!(push(&app, "192.0.2.41:5000", &format!("guess-{n}")).await, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(push(&app, "192.0.2.41:5000", AGENT_TOKEN).await, StatusCode::UNAUTHORIZED, "the guessing address is refused for the minute");
    assert_eq!(push(&app, "192.0.2.40:5000", AGENT_TOKEN).await, StatusCode::OK, "the others are not");
    // a token shorter than 32 characters is not used at all
    assert_eq!(config::usable_agent_token("short-token".into()), "");
}

#[tokio::test]
async fn b16_a_planted_session_cookie_is_never_used() {
    let app = app("s20t-g3-cookies").await;
    let mine = common::session_with_user(&app.pool, "anna", "Administrator").await;
    let planted = common::session_with_user(&app.pool, "mallory", "Viewer").await;
    // the Administrator's own session lists the users; the planted Viewer session is refused
    let users = |cookie: String| {
        let app = &app;
        async move { app.from(LAN_CLIENT).oneshot(with_cookie("GET", "/api/users", &cookie, None)).await.unwrap().status() }
    };
    assert_eq!(users(format!("omnia_session={planted}")).await, StatusCode::FORBIDDEN);
    // before: the first cookie won, so a planted one (sent first) logged the user in as the attacker
    assert_eq!(users(format!("omnia_session={planted}; omnia_session={mine}")).await, StatusCode::UNAUTHORIZED);
    assert_eq!(users(format!("omnia_session={planted}; __Host-omnia_session={mine}")).await, StatusCode::OK);
    assert_eq!(users(format!("omnia_session={mine}")).await, StatusCode::OK, "the plain cookie still works");
}

#[tokio::test]
async fn the_server_security_summary_lists_the_latest_threats() {
    let app = app("s20t-g3-metrics").await;
    let admin = common::session_with_user(&app.pool, "anna", "Administrator").await;
    sqlx::query("INSERT INTO Network_Threats (threat_type, source_ip, details, severity) VALUES ('PORT_SCAN', '192.0.2.50', 'scan', 'HIGH')")
        .execute(&app.pool)
        .await
        .unwrap();
    // the open alarms count too (Allarmi_Rete has `Risolto`, not `rientrato`)
    sqlx::query("CREATE TABLE Allarmi_Rete (ID INTEGER PRIMARY KEY AUTOINCREMENT, MAC_Address TEXT, Asset_Nome TEXT NOT NULL, Reparto TEXT, Tipo_Allarme TEXT NOT NULL, Severita TEXT, Messaggio TEXT NOT NULL, Dettagli TEXT, Timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP, Risolto INTEGER DEFAULT 0)")
        .execute(&app.pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO Allarmi_Rete (Asset_Nome, Tipo_Allarme, Messaggio, Risolto) VALUES ('a', 'X', 'open', 0), ('b', 'X', 'closed', 1)").execute(&app.pool).await.unwrap();
    let response = app.from(LAN_CLIENT).oneshot(with_cookie("GET", "/api/server/metrics", &format!("omnia_session={admin}"), None)).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let security = json_body(response).await["security"].clone();
    let events = security["recent_security_events"].as_array().unwrap().clone();
    assert_eq!(events.len(), 1, "{security}");
    assert_eq!(events[0]["source_ip"], "192.0.2.50");
    assert!(events[0]["timestamp"].as_str().is_some_and(|t| !t.is_empty()), "{security}");
    assert_eq!(security["critical_threats_count"], 2, "one HIGH threat and one open alarm: {security}");
}

/// The security card of the Server page counts what is true now (2026-11-18: it showed 18 "critical
/// threats" that were mostly resolved, and "brute-force detected" only because more than 5 threats
/// were stored).
#[tokio::test]
async fn the_server_security_card_counts_active_threats_and_real_failed_logins() {
    let app = app("s20w-security-card").await;
    let admin = common::session_with_user(&app.pool, "anna", "Administrator").await;
    let security = || async {
        let response = app.from(LAN_CLIENT).oneshot(with_cookie("GET", "/api/server/metrics", &format!("omnia_session={admin}"), None)).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        json_body(response).await["security"].clone()
    };
    // six active HIGH threats that are not a brute force, plus resolved and dismissed ones
    for _ in 0..6 {
        sqlx::query("INSERT INTO Network_Threats (threat_type, severity, status) VALUES ('SERVER_OFFLINE', 'HIGH', 'active')").execute(&app.pool).await.unwrap();
    }
    for status in ["resolved", "dismissed"] {
        sqlx::query("INSERT INTO Network_Threats (threat_type, severity, status) VALUES ('SERVER_OFFLINE', 'HIGH', ?)").bind(status).execute(&app.pool).await.unwrap();
    }
    sqlx::query("INSERT INTO Network_Threats (threat_type, severity, status) VALUES ('BRUTE_FORCE_ATTACK', 'HIGH', 'resolved')").execute(&app.pool).await.unwrap();
    omnia_backend_rust::audit_chain::ensure_schema(&app.pool).await.unwrap();
    let recent = (chrono::Utc::now() - chrono::Duration::hours(2)).to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let old = (chrono::Utc::now() - chrono::Duration::hours(30)).to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    for at in [&recent, &recent, &old] {
        sqlx::query("INSERT INTO security_audit_chain (at, actor, ip, event, details, prev_hash, hash) VALUES (?, 'x', '192.0.2.9', 'login_failed', 'd', '', '')")
            .bind(at)
            .execute(&app.pool)
            .await
            .unwrap();
    }
    let card = security().await;
    assert_eq!(card["critical_threats_count"], 6, "resolved and dismissed threats no longer count: {card}");
    assert_eq!(card["brute_force_detected"], false, "many threats are not a brute force: {card}");
    assert_eq!(card["failed_logins_last_24h"], 2, "only the last 24 hours: {card}");

    // an active brute-force threat is
    sqlx::query("INSERT INTO Network_Threats (threat_type, severity, status) VALUES ('BRUTE_FORCE_ATTACK', 'HIGH', 'active')").execute(&app.pool).await.unwrap();
    let card = security().await;
    assert_eq!((card["brute_force_detected"].as_bool(), card["critical_threats_count"].as_i64()), (Some(true), Some(7)), "{card}");
}

/// The next frame of a streamed body (None at its end).
async fn next_frame(body: &mut Body) -> Option<Result<http_body::Frame<axum::body::Bytes>, axum::Error>> {
    std::future::poll_fn(|cx| http_body::Body::poll_frame(std::pin::Pin::new(&mut *body), cx)).await
}

#[tokio::test]
async fn the_proactive_alert_stream_ends_with_its_session() {
    let app = app("s20t-g3-sse").await;
    let token = common::session_with_user(&app.pool, "anna", "Worker").await;
    let response = app.from(LAN_CLIENT).oneshot(with_cookie("GET", "/api/ai/proactive-alerts", &format!("omnia_session={token}"), None)).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let mut body = response.into_body();
    let first = next_frame(&mut body).await.unwrap().unwrap().into_data().unwrap();
    assert_eq!(&first[..], b": keepalive\n\n");
    sessions::revoke(&app.pool, &token).await.unwrap();
    let ended = tokio::time::timeout(Duration::from_secs(25), async {
        while let Some(frame) = next_frame(&mut body).await {
            if frame.is_err() {
                break;
            }
        }
    })
    .await;
    assert!(ended.is_ok(), "the stream is still open after the logout");
}

#[tokio::test]
async fn the_wazuh_settings_are_admin_only() {
    let app = app("s20t-g3-wazuh").await;
    for (role, expected) in [("Viewer", StatusCode::FORBIDDEN), ("Manager", StatusCode::FORBIDDEN), ("Administrator", StatusCode::OK)] {
        let token = common::session_with_user(&app.pool, &format!("u-{role}"), role).await;
        let response = app.from(LAN_CLIENT).oneshot(with_cookie("GET", "/api/logs/wazuh", &format!("omnia_session={token}"), None)).await.unwrap();
        assert_eq!(response.status(), expected, "{role}");
    }
}
