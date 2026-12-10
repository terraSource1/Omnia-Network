// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 8, part A: agent log and FIM pushes (agent token, never a session), the brute-force
//! threat, the search, Admin-only settings, the Wazuh password never returned, and the syslog
//! receiver's source allow-list.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::log_collector::{store, syslog};
use omnia_backend_rust::{endpoint_agents, sessions, threat_intel};
use serde_json::{json, Value};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tower::ServiceExt;

async fn user(app: &TestApp, name: &str, role: &str, allowed_areas: Option<&str>) -> String {
    sqlx::query("INSERT INTO users (username, password, role, allowed_areas) VALUES (?, 'x', ?, ?)")
        .bind(name)
        .bind(role)
        .bind(allowed_areas)
        .execute(&app.pool)
        .await
        .unwrap();
    sessions::create(&app.pool, name, role, "10.99.0.7").await.unwrap()
}

/// An enrolled agent (the token is stored as its hash only), with the agents switched on.
async fn agent(app: &TestApp, hostname: &str, os: &str, token: &str) -> i64 {
    endpoint_agents::ensure_tables(&app.pool).await.unwrap();
    sqlx::query("INSERT INTO system_settings (key, value) VALUES (?, 'true') ON CONFLICT(key) DO UPDATE SET value = excluded.value")
        .bind(endpoint_agents::ENABLED_KEY)
        .execute(&app.pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO endpoint_agents (hostname, os, token_hash, enrolled_at) VALUES (?, ?, ?, 0)")
        .bind(hostname)
        .bind(os)
        .bind(endpoint_agents::hash_token(token))
        .execute(&app.pool)
        .await
        .unwrap()
        .last_insert_rowid()
}

async fn send(app: &TestApp, auth: (&str, &str), method: &str, uri: &str, body: Option<Value>) -> Response {
    let mut request = Request::builder().method(method).uri(uri);
    if !auth.1.is_empty() {
        request = request.header(auth.0, auth.1);
    }
    let body = match body {
        Some(json) => {
            request = request.header("content-type", "application/json");
            Body::from(json.to_string())
        }
        None => Body::empty(),
    };
    app.from(LAN_CLIENT).oneshot(request.body(body).unwrap()).await.unwrap()
}

fn session_cookie(token: &str) -> String {
    format!("omnia_session={token}")
}

#[tokio::test]
async fn agent_logs_need_the_agent_token_and_raise_a_brute_force_threat() {
    let app = TestApp::new("logs-s8-ingest").await;
    agent(&app, "PC-07", "windows", "tok-windows-1").await;
    let admin = session_cookie(&user(&app, "admin", "Administrator", None).await);
    let other = session_cookie(&user(&app, "maint", "Viewer", Some(r#"["manutenzione"]"#)).await);

    let failure = json!({
        "source": "Microsoft-Windows-Security-Auditing", "event_id": 4625, "time": "2026-11-05T09:00:00Z",
        "message": "An account failed to log on.<script>", "fields": { "IpAddress": "203.0.113.50", "TargetUserName": "administrator" }
    });
    let batch = json!({ "events": [failure.clone(), failure.clone(), failure.clone(), failure.clone(), failure, { "event_id": 1102, "message": "The audit log was cleared." }] });
    // no token, a wrong token, a user session: refused
    assert_eq!(send(&app, ("x-omnia-agent-token", ""), "POST", "/api/endpoint/logs", Some(batch.clone())).await.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(send(&app, ("x-omnia-agent-token", "wrong"), "POST", "/api/endpoint/logs", Some(batch.clone())).await.status(), StatusCode::UNAUTHORIZED);
    assert_ne!(send(&app, ("cookie", &admin), "POST", "/api/endpoint/logs", Some(batch.clone())).await.status(), StatusCode::OK);

    let ok = send(&app, ("x-omnia-agent-token", "tok-windows-1"), "POST", "/api/endpoint/logs", Some(batch)).await;
    assert_eq!(ok.status(), StatusCode::OK);
    let body = json_body(ok).await;
    assert_eq!((body["accepted"].as_i64(), body["matched"].as_i64()), (Some(6), Some(6)));

    let threat: (String, String, String) = sqlx::query_as("SELECT threat_type, source_ip, severity FROM Network_Threats").fetch_one(&app.pool).await.unwrap();
    assert_eq!(threat, ("LOG_BRUTE_FORCE".into(), "203.0.113.50".into(), "HIGH".into()));

    // the search: network area, Read level; text comes back as stored (the UI escapes it)
    let found = json_body(send(&app, ("cookie", &admin), "GET", "/api/logs/events?rule=win.log_cleared", None).await).await;
    assert_eq!(found["events"].as_array().unwrap().len(), 1);
    assert_eq!(found["events"][0]["host"], "PC-07");
    let all = json_body(send(&app, ("cookie", &admin), "GET", "/api/logs/events?q=failed%20to%20log", None).await).await;
    assert_eq!(all["events"].as_array().map(Vec::len), Some(5), "{all}");
    assert_eq!(all["events"][0]["message"], "An account failed to log on.<script>");
    assert_eq!(all["events"][0]["user_name"], "administrator");
    assert_eq!(send(&app, ("cookie", &other), "GET", "/api/logs/events", None).await.status(), StatusCode::FORBIDDEN);
    // the stored lines are configuration-area data (typed passwords end up as user names), and
    // since session 19l the whole Log page is: the network area sees none of it
    let network = session_cookie(&user(&app, "net", "Viewer", Some(r#"["infrastruttura-rete"]"#)).await);
    assert_eq!(send(&app, ("cookie", &network), "GET", "/api/logs/events", None).await.status(), StatusCode::FORBIDDEN);
    assert_eq!(send(&app, ("cookie", &network), "GET", "/api/logs/status", None).await.status(), StatusCode::FORBIDDEN);
    let config = session_cookie(&user(&app, "conf", "Viewer", Some(r#"["settings"]"#)).await);
    assert_eq!(send(&app, ("cookie", &config), "GET", "/api/logs/status", None).await.status(), StatusCode::OK);
    assert_eq!(send(&app, ("cookie", &admin), "GET", "/api/logs/events?origin=nope", None).await.status(), StatusCode::BAD_REQUEST);

    // too many events in one batch
    let many: Vec<Value> = (0..501).map(|_| json!({ "message": "x" })).collect();
    let refused = send(&app, ("x-omnia-agent-token", "tok-windows-1"), "POST", "/api/endpoint/logs", Some(json!({ "events": many }))).await;
    assert_eq!(refused.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn a_cti_listed_address_in_a_log_line_stays_high() {
    let app = TestApp::new("logs-s8-cti").await;
    agent(&app, "web02", "linux", "tok-linux-cti").await;
    // a CRITICAL CTI entry (the offline fallback list): any other threat from it becomes CRITICAL
    let listed = "185.156.73.54";
    assert_eq!(threat_intel::check_ip(listed).map(|hit| hit.severity), Some("CRITICAL".to_string()));
    let line = json!({ "source": "sshd", "message": format!("Failed password for root from {listed} port 4022 ssh2") });
    let batch = json!({ "events": vec![line; 5] });
    let ok = send(&app, ("x-omnia-agent-token", "tok-linux-cti"), "POST", "/api/endpoint/logs", Some(batch)).await;
    assert_eq!(ok.status(), StatusCode::OK);
    let (severity, details): (String, String) =
        sqlx::query_as("SELECT severity, details FROM Network_Threats WHERE threat_type = 'LOG_BRUTE_FORCE'").fetch_one(&app.pool).await.unwrap();
    // the match is shown, but a forgeable log line never reaches CRITICAL (a quarantine proposal)
    assert_eq!(severity, "HIGH");
    assert!(details.contains("CTI"), "{details}");
}

#[tokio::test]
async fn fim_reports_become_change_events_inside_the_watched_list() {
    let app = TestApp::new("logs-s8-fim").await;
    let id = agent(&app, "web01", "linux", "tok-linux-1").await;
    let admin = session_cookie(&user(&app, "admin", "Administrator", None).await);
    let viewer = session_cookie(&user(&app, "viewer", "Viewer", None).await);
    let token = ("x-omnia-agent-token", "tok-linux-1");

    let view = json_body(send(&app, token, "GET", "/api/endpoint/fim-paths", None).await).await;
    assert!(view["paths"].as_array().unwrap().iter().any(|p| p == "/etc/passwd"));
    assert!(view["metadata_only"].as_array().unwrap().iter().any(|p| p == "/etc/shadow"));

    let hash = |c: &str| c.repeat(64);
    let first = json!({ "complete": true, "entries": [
        { "path": "/etc/passwd", "sha256": hash("a"), "size": 10, "mtime": 1.0 },
        { "path": "/etc/shadow", "sha256": hash("b"), "size": 20, "mtime": 1.0 },
        { "path": "/home/bob/notes", "sha256": hash("c"), "size": 1, "mtime": 1.0 }
    ] });
    let body = json_body(send(&app, token, "POST", "/api/endpoint/fim", Some(first)).await).await;
    assert_eq!((body["accepted"].as_i64(), body["skipped"].as_i64(), body["baseline_created"].as_bool()), (Some(2), Some(1), Some(true)));
    let shadow: Option<String> = sqlx::query_scalar("SELECT sha256 FROM fim_baseline WHERE path = '/etc/shadow'").fetch_one(&app.pool).await.unwrap();
    assert_eq!(shadow, None, "a secret file never keeps a hash");

    let second = json!({ "complete": true, "entries": [{ "path": "/etc/passwd", "sha256": hash("d"), "size": 11, "mtime": 2.0 }] });
    let body = json_body(send(&app, token, "POST", "/api/endpoint/fim", Some(second)).await).await;
    assert_eq!(body["changes"], 2);
    let events = json_body(send(&app, ("cookie", &admin), "GET", "/api/logs/events?origin=fim", None).await).await;
    let rules: Vec<&str> = events["events"].as_array().unwrap().iter().map(|e| e["rule_id"].as_str().unwrap()).collect();
    assert_eq!(rules, ["fim.removed", "fim.changed", "fim.baseline"]);

    // the Admin's list: validated, Admin only
    let uri = format!("/api/logs/fim/agents/{id}/paths");
    assert_eq!(send(&app, ("cookie", &viewer), "PUT", &uri, Some(json!({ "paths": ["/etc/hosts"] }))).await.status(), StatusCode::FORBIDDEN);
    let bad = json_body(send(&app, ("cookie", &admin), "PUT", &uri, Some(json!({ "paths": ["../etc"] }))).await).await;
    assert_eq!(bad["code"], "bad_path");
    let saved = json_body(send(&app, ("cookie", &admin), "PUT", &uri, Some(json!({ "paths": ["/etc/hosts"] }))).await).await;
    assert_eq!(saved["paths"], json!(["/etc/hosts"]));
    let listed = json_body(send(&app, ("cookie", &admin), "GET", "/api/logs/fim/agents", None).await).await;
    assert_eq!(listed["agents"][0]["custom"], true);
    assert_eq!(send(&app, ("cookie", &admin), "PUT", "/api/logs/fim/agents/999/paths", Some(json!({ "defaults": true }))).await.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn settings_are_admin_only_and_the_wazuh_password_is_never_returned() {
    let app = TestApp::new("logs-s8-settings").await;
    let admin = session_cookie(&user(&app, "admin", "Administrator", None).await);
    let viewer = session_cookie(&user(&app, "viewer", "Viewer", None).await);

    let defaults = json_body(send(&app, ("cookie", &admin), "GET", "/api/logs/settings", None).await).await;
    assert_eq!((defaults["syslog_enabled"].clone(), defaults["syslog_allow"].clone()), (json!(false), json!([])));
    assert_eq!(send(&app, ("cookie", &viewer), "PUT", "/api/logs/settings", Some(json!({ "syslog_enabled": true }))).await.status(), StatusCode::FORBIDDEN);
    let bad = json_body(send(&app, ("cookie", &admin), "PUT", "/api/logs/settings", Some(json!({ "syslog_allow": ["switch.lan"] }))).await).await;
    assert_eq!(bad["code"], "bad_allow_list");
    let saved = json_body(send(&app, ("cookie", &admin), "PUT", "/api/logs/settings", Some(json!({ "syslog_enabled": true, "syslog_allow": ["10.0.0.5"] }))).await).await;
    assert_eq!(saved["syslog_allow"], json!(["10.0.0.5"]));

    let wazuh = json!({ "enabled": true, "url": "https://192.0.2.30:9200", "username": "omnia-reader", "password": "Wz-pa55-secret" });
    assert_eq!(send(&app, ("cookie", &viewer), "PUT", "/api/logs/wazuh", Some(wazuh.clone())).await.status(), StatusCode::FORBIDDEN);
    let saved = json_body(send(&app, ("cookie", &admin), "PUT", "/api/logs/wazuh", Some(wazuh)).await).await;
    assert_eq!(saved["password"], json!({ "set": true }));
    assert!(!saved.to_string().contains("Wz-pa55"));
    let read = json_body(send(&app, ("cookie", &viewer), "GET", "/api/logs/wazuh", None).await).await;
    assert!(!read.to_string().contains("Wz-pa55") && !read.to_string().contains("sb1:"));
    let stored: String = sqlx::query_scalar("SELECT value FROM system_settings WHERE key = 'wazuh_connector'").fetch_one(&app.pool).await.unwrap();
    assert!(!stored.contains("Wz-pa55") && stored.contains("sb1:"));
    let bad = json_body(send(&app, ("cookie", &admin), "PUT", "/api/logs/wazuh", Some(json!({ "url": "http://192.0.2.30:9200" }))).await).await;
    assert_eq!(bad["code"], "bad_url");
    let status = json_body(send(&app, ("cookie", &admin), "GET", "/api/logs/status", None).await).await;
    assert_eq!(status["caps"]["rows"], 100_000);
}

#[tokio::test]
async fn syslog_receiver_reads_only_allowed_sources() {
    let app = TestApp::new("logs-s8-syslog").await;
    let run = |allow: &str| {
        let ctx = app.ctx.clone();
        let allow = syslog::parse_allow_list(&[allow.to_string()]).unwrap();
        async move {
            let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = socket.local_addr().unwrap();
            let stats = Arc::new(syslog::Stats::default());
            let stop = Arc::new(tokio::sync::Notify::new());
            let task = tokio::spawn(syslog::serve(socket, allow, ctx, stats.clone(), stop.clone()));
            let sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            for i in 0..3 {
                let line = format!("<38>Nov  5 10:00:0{i} gw sshd[1]: Failed password for root from 198.51.100.9 port 22 ssh2");
                sender.send_to(line.as_bytes(), addr).await.unwrap();
            }
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            stop.notify_one();
            task.await.unwrap();
            stats
        }
    };
    let refused = run("10.9.9.9").await;
    assert_eq!((refused.dropped_source.load(Ordering::Relaxed), refused.accepted.load(Ordering::Relaxed)), (3, 0));
    let accepted = run("127.0.0.0/8").await;
    assert_eq!(accepted.accepted.load(Ordering::Relaxed), 3);
    let rows = store::search(&app.pool, &store::Search { rule_id: Some("linux.ssh_failed_password".into()), limit: 10, ..Default::default() }).await.unwrap();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0]["src_ip"], "198.51.100.9");
}
