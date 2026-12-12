// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Server history (session 20b-srv A) through the API and the entry point: the Python agent's push
//! lands in the history, Read users read and Admins write the thresholds, a threshold held for
//! its minutes fires one threat and resolves it, a silent server goes offline and back with an
//! outage in the uptime (JSON and CSV), and deleting a server forgets everything.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use chrono::{Datelike, TimeZone};
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::server_history::{self, ServerSource};
use omnia_backend_rust::{sessions, util_time::now_secs};
use serde_json::{json, Value};
use tower::ServiceExt;

async fn send(app: &TestApp, token: &str, method: &str, uri: &str, body: Option<Value>) -> Response {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("cookie", format!("omnia_session={token}"))
        .header("content-type", "application/json");
    let body = body.map_or_else(Body::empty, |b| Body::from(b.to_string()));
    app.from(LAN_CLIENT).oneshot(request.body(body).unwrap()).await.unwrap()
}

async fn tokens(app: &TestApp) -> (String, String) {
    let admin = sessions::create(&app.pool, "boss", "Administrator", "10.99.0.7").await.unwrap();
    let viewer = common::session_with_user(&app.pool, "eye", "Viewer").await;
    (admin, viewer)
}

async fn threats(app: &TestApp, kind: &str) -> Vec<(String, String)> {
    sqlx::query_as("SELECT status, hostname FROM Network_Threats WHERE threat_type = ? ORDER BY id").bind(kind).fetch_all(&app.pool).await.unwrap()
}

#[tokio::test]
async fn a_python_agent_push_lands_in_the_history() {
    let app = TestApp::new("srvhist-push").await;
    let (_, viewer) = tokens(&app).await;
    let body = json!({
        "server_id": "web-1", "server_name": "Web", "server_info": {"uptime_seconds": 7200},
        "hardware": {"cpu_overall_pct": 12.5, "memory": {"percent": 40.0}, "disk": {"percent": 55.0}},
        "metrics": {"load.1": 0.75, "invented": 3}
    });
    let token = common::server_token(&app.pool, "web-1").await;
    let request = Request::builder().method("POST").uri("/api/server/telemetry-push").header("content-type", "application/json").header("x-server-token", token);
    let response = app.from("127.0.0.1:50000").oneshot(request.body(Body::from(body.to_string())).unwrap()).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let answer = json_body(send(&app, &viewer, "GET", "/api/servers/node/web-1/history?metric=cpu.percent,mem.percent&range=24h", None).await).await;
    assert_eq!(answer["success"], true, "{answer}");
    assert_eq!(answer["series"][0]["metric"], "cpu.percent");
    assert_eq!(answer["series"][0]["points"][0][1], 12.5);
    assert_eq!(answer["series"][1]["points"][0][1], 40.0);
    assert_eq!(answer["metrics"], json!(["cpu.percent", "disk.percent", "load.1", "mem.percent", "uptime.seconds"]));
    assert_eq!(answer["status"]["online"], true);

    for (uri, status, code) in [
        ("/api/servers/vm/web-1/history?metric=cpu.percent", StatusCode::NOT_FOUND, "unknown_source"),
        ("/api/servers/node/web-1/history?metric=cpu.percent&range=2h", StatusCode::BAD_REQUEST, "invalid_range"),
        ("/api/servers/node/web-1/history?metric=cpu.temperature", StatusCode::BAD_REQUEST, "invalid_metric"),
    ] {
        let response = send(&app, &viewer, "GET", uri, None).await;
        assert_eq!(response.status(), status, "{uri}");
        assert_eq!(json_body(response).await["code"], code, "{uri}");
    }
}

#[tokio::test]
async fn thresholds_are_read_by_all_and_written_by_admins() {
    let app = TestApp::new("srvhist-thresholds").await;
    let (admin, viewer) = tokens(&app).await;
    let default = json_body(send(&app, &viewer, "GET", "/api/servers/thresholds", None).await).await;
    assert_eq!(default["thresholds"]["cpu"], json!({"enabled": true, "percent": 90.0, "minutes": 5}));
    assert_eq!(default["overrides"], json!([]));

    let mut changed = default["thresholds"].clone();
    changed["cpu"]["percent"] = json!(80);
    assert_eq!(send(&app, &viewer, "PUT", "/api/servers/thresholds", Some(changed.clone())).await.status(), StatusCode::FORBIDDEN);
    let mut bad = changed.clone();
    bad["disk"]["minutes"] = json!(-1);
    let refused = send(&app, &admin, "PUT", "/api/servers/thresholds", Some(bad)).await;
    assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(refused).await["code"], "invalid_minutes");
    assert_eq!(send(&app, &admin, "PUT", "/api/servers/thresholds", Some(changed.clone())).await.status(), StatusCode::OK);

    // a server follows the default until it gets its own
    let own = json_body(send(&app, &viewer, "GET", "/api/servers/ssh/3/thresholds", None).await).await;
    assert_eq!((own["custom"].clone(), own["thresholds"]["cpu"]["percent"].clone()), (json!(false), json!(80.0)));
    let mut special = changed;
    special["offline"]["enabled"] = json!(false);
    assert_eq!(send(&app, &viewer, "PUT", "/api/servers/ssh/3/thresholds", Some(special.clone())).await.status(), StatusCode::FORBIDDEN);
    assert_eq!(send(&app, &admin, "PUT", "/api/servers/ssh/3/thresholds", Some(special)).await.status(), StatusCode::OK);
    let own = json_body(send(&app, &viewer, "GET", "/api/servers/ssh/3/thresholds", None).await).await;
    assert_eq!((own["custom"].clone(), own["thresholds"]["offline"]["enabled"].clone()), (json!(true), json!(false)));
    let listed = json_body(send(&app, &viewer, "GET", "/api/servers/thresholds", None).await).await;
    assert_eq!(listed["overrides"][0]["target"], "srv:ssh:3");

    assert_eq!(send(&app, &viewer, "DELETE", "/api/servers/ssh/3/thresholds", None).await.status(), StatusCode::FORBIDDEN);
    let removed = json_body(send(&app, &admin, "DELETE", "/api/servers/ssh/3/thresholds", None).await).await;
    assert_eq!(removed["removed"], true);
    let own = json_body(send(&app, &viewer, "GET", "/api/servers/ssh/3/thresholds", None).await).await;
    assert_eq!(own["custom"], false);
}

#[tokio::test]
async fn a_server_threat_names_the_server_by_its_hostname() {
    let app = TestApp::new("srvhist-name").await;
    let ctx = &app.ctx;
    omnia_backend_rust::endpoint_agents::ensure_tables(&app.pool).await.unwrap();
    sqlx::query("INSERT INTO endpoint_agents (id, hostname, os, token_hash, enrolled_at, last_seen, revoked) VALUES (8, 'vps-example', 'linux', 'hash-8', 1, 1, 0)")
        .execute(&app.pool).await.unwrap();
    let t = now_secs() - 1000.0;
    for (i, cpu) in [95.0, 97.0, 96.0, 99.0].into_iter().enumerate() {
        server_history::record_at(ctx, ServerSource::Agent, "8", &[("cpu.percent", cpu)], t + [0.0, 120.0, 300.0, 360.0][i]).await;
    }
    assert_eq!(threats(&app, "SERVER_CPU_HIGH").await, vec![("active".to_string(), "vps-example".to_string())], "not srv:agent:8");
}

#[tokio::test]
async fn a_held_threshold_fires_once_and_resolves() {
    let app = TestApp::new("srvhist-alerts").await;
    let ctx = &app.ctx;
    let t = now_secs() - 1000.0;
    // CPU 90 % for 5 minutes (the default)
    server_history::record_at(ctx, ServerSource::Agent, "7", &[("cpu.percent", 95.0)], t).await;
    server_history::record_at(ctx, ServerSource::Agent, "7", &[("cpu.percent", 97.0)], t + 120.0).await;
    assert!(threats(&app, "SERVER_CPU_HIGH").await.is_empty(), "not held for 5 minutes yet");
    server_history::record_at(ctx, ServerSource::Agent, "7", &[("cpu.percent", 96.0)], t + 300.0).await;
    server_history::record_at(ctx, ServerSource::Agent, "7", &[("cpu.percent", 99.0)], t + 360.0).await;
    assert_eq!(threats(&app, "SERVER_CPU_HIGH").await, vec![("active".to_string(), "srv:agent:7".to_string())], "one threat, deduplicated");
    assert_eq!(server_history::open_alerts(&app.pool, ServerSource::Agent, "7").await, 1);
    // a reading without CPU keeps the state
    server_history::record_at(ctx, ServerSource::Agent, "7", &[("mem.percent", 10.0)], t + 400.0).await;
    assert_eq!(server_history::open_alerts(&app.pool, ServerSource::Agent, "7").await, 1);
    server_history::record_at(ctx, ServerSource::Agent, "7", &[("cpu.percent", 20.0)], t + 420.0).await;
    assert_eq!(threats(&app, "SERVER_CPU_HIGH").await[0].0, "resolved");
    assert_eq!(server_history::open_alerts(&app.pool, ServerSource::Agent, "7").await, 0);

    // disk fires at the first reading (0 minutes); switching the rule off closes it silently
    server_history::record_at(ctx, ServerSource::Agent, "7", &[("disk./data.percent", 93.0)], t + 480.0).await;
    assert_eq!(threats(&app, "SERVER_DISK_FULL").await.len(), 1);
    let admin = sessions::create(&app.pool, "boss", "Administrator", "10.99.0.7").await.unwrap();
    let body = json!({
        "cpu": {"enabled": true, "percent": 90, "minutes": 5}, "mem": {"enabled": true, "percent": 92, "minutes": 5},
        "disk": {"enabled": false, "percent": 90, "minutes": 0}, "offline": {"enabled": true}
    });
    assert_eq!(send(&app, &admin, "PUT", "/api/servers/agent/7/thresholds", Some(body)).await.status(), StatusCode::OK);
    server_history::record_at(ctx, ServerSource::Agent, "7", &[("disk./data.percent", 94.0)], t + 540.0).await;
    assert_eq!(threats(&app, "SERVER_DISK_FULL").await[0].0, "resolved");
    assert_eq!(server_history::open_alerts(&app.pool, ServerSource::Agent, "7").await, 0);
}

fn month_of(ts: f64) -> String {
    let date = chrono::Local.timestamp_opt(ts as i64, 0).unwrap();
    format!("{:04}-{:02}", date.year(), date.month())
}

#[tokio::test]
async fn a_silent_server_goes_offline_and_its_outage_is_in_the_uptime() {
    let app = TestApp::new("srvhist-offline").await;
    let (_, viewer) = tokens(&app).await;
    let ctx = &app.ctx;
    let t = now_secs() - 700.0;
    server_history::record_at(ctx, ServerSource::Ssh, "3", &[("cpu.percent", 5.0)], t).await;
    server_history::record_at(ctx, ServerSource::Ssh, "3", &[("cpu.percent", 6.0)], t + 60.0).await;
    // the usual interval is 60 s: offline after 180 s without a reading, not before
    assert_eq!(server_history::check_offline(ctx, t + 200.0).await.unwrap(), 0);
    assert_eq!(server_history::check_offline(ctx, t + 250.0).await.unwrap(), 1);
    assert_eq!(server_history::check_offline(ctx, t + 300.0).await.unwrap(), 0, "marked once");
    assert!(!server_history::status(&app.pool, ServerSource::Ssh, "3").await.unwrap().online);
    assert_eq!(threats(&app, "SERVER_OFFLINE").await, vec![("active".to_string(), "srv:ssh:3".to_string())]);

    server_history::record_at(ctx, ServerSource::Ssh, "3", &[("cpu.percent", 7.0)], t + 600.0).await;
    let status = server_history::status(&app.pool, ServerSource::Ssh, "3").await.unwrap();
    assert!(status.online);
    assert_eq!(status.interval_secs, Some(60.0), "a silence does not change the usual interval");
    assert_eq!(threats(&app, "SERVER_OFFLINE").await[0].0, "resolved");

    let month = month_of(t + 60.0);
    if month == month_of(t + 600.0) {
        let answer = json_body(send(&app, &viewer, "GET", &format!("/api/servers/ssh/3/uptime?month={month}"), None).await).await;
        assert_eq!(answer["offline_secs"], 540.0, "{answer}");
        let pct = answer["availability"].as_f64().unwrap();
        assert!(pct > 0.0 && pct < 100.0, "{pct}");
        assert_eq!(answer["outages"][0]["secs"], 540.0);
        assert_eq!(answer["months"][0]["month"], month);
        assert!(answer["days"].as_array().unwrap().len() >= 28);
        let csv = send(&app, &viewer, "GET", &format!("/api/servers/ssh/3/uptime?month={month}&format=csv"), None).await;
        assert_eq!(csv.status(), StatusCode::OK);
        assert!(csv.headers()["content-type"].to_str().unwrap().starts_with("text/csv"));
        let bytes = axum::body::to_bytes(csv.into_body(), 1 << 20).await.unwrap();
        assert!(String::from_utf8_lossy(&bytes).starts_with("date,availability_percent,online_seconds,offline_seconds\n"));
    }
    let bad = send(&app, &viewer, "GET", "/api/servers/ssh/3/uptime?month=2026-13", None).await;
    assert_eq!(json_body(bad).await["code"], "invalid_month");

    // a server that never sent anything has no availability, not 100 %
    let never = json_body(send(&app, &viewer, "GET", "/api/servers/ssh/99/uptime", None).await).await;
    assert_eq!((never["availability"].clone(), never["status"].clone()), (Value::Null, Value::Null));
}

#[tokio::test]
async fn deleting_a_server_forgets_everything() {
    let app = TestApp::new("srvhist-delete").await;
    let ctx = &app.ctx;
    let t = now_secs() - 100.0;
    server_history::record_at(ctx, ServerSource::Node, "gone", &[("cpu.percent", 99.0), ("disk.percent", 99.0)], t).await;
    server_history::record_at(ctx, ServerSource::Node, "kept", &[("cpu.percent", 1.0)], t).await;
    assert_eq!(server_history::statuses(&app.pool).await.len(), 2);
    let removed = server_history::delete_server(&app.pool, ServerSource::Node, "gone").await.unwrap();
    assert_eq!(removed, 2);
    assert!(server_history::status(&app.pool, ServerSource::Node, "gone").await.is_none());
    assert_eq!(server_history::open_alerts(&app.pool, ServerSource::Node, "gone").await, 0);
    assert_eq!(threats(&app, "SERVER_DISK_FULL").await[0].0, "resolved");
    assert_eq!(server_history::statuses(&app.pool).await.len(), 1);
}

/// Session 4f D8: a Windows Server with the Omnia agent that stops calling in raises one
/// SERVER_AGENT_SILENT after 3 missed heartbeats (not the offline alert as well), shows offline on
/// the overview, and is resolved when it calls in again. PCs and revoked agents never alert.
#[tokio::test]
async fn a_silent_server_agent_raises_one_alert_and_comes_back() {
    let app = TestApp::new("srvhist-silent").await;
    let (_, viewer) = tokens(&app).await;
    let ctx = &app.ctx;
    let pool = &app.pool;
    omnia_backend_rust::endpoint_agents::ensure_tables(pool).await.unwrap();
    omnia_backend_rust::endpoint_inventory::ensure_tables(pool).await.unwrap();
    sqlx::query("INSERT OR REPLACE INTO system_settings (key, value) VALUES (?, 'true')").bind(omnia_backend_rust::endpoint_agents::ENABLED_KEY).execute(pool).await.unwrap();
    let now = now_secs();
    let server = r#"{"os":{"family":"windows","name":"Windows Server 2025 Standard Evaluation"}}"#;
    let agents = [
        (17, "WIN-EXAMPLE0001", "windows", now - 1000.0, 0, server),
        (18, "LAPTOP-1", "windows", now - 1000.0, 0, r#"{"os":{"family":"windows","name":"Microsoft Windows 11 Pro"}}"#),
        (19, "old-linux", "linux", now - 1000.0, 1, r#"{"os":{"family":"linux","name":"Debian"}}"#),
        (20, "web-1", "linux", now - 30.0, 0, r#"{"os":{"family":"linux","name":"Ubuntu 24.04 LTS"}}"#),
    ];
    for (id, host, os, seen, revoked, inventory) in agents {
        sqlx::query("INSERT INTO endpoint_agents (id, hostname, os, token_hash, enrolled_at, last_seen, revoked, last_ip, health_at) VALUES (?, ?, ?, ?, 1, ?, ?, '192.168.50.253', ?)")
            .bind(id).bind(host).bind(os).bind(format!("hash-{id}")).bind(seen).bind(revoked).bind(seen)
            .execute(pool).await.unwrap();
        sqlx::query("INSERT INTO endpoint_inventory (agent_id, data_json, updated_at) VALUES (?, ?, 1)").bind(id).bind(inventory).execute(pool).await.unwrap();
    }
    // its status readings stopped as well: the history would mark it offline in the same pass
    server_history::record_at(ctx, ServerSource::Agent, "17", &[("cpu.percent", 5.0)], now - 1300.0).await;
    server_history::record_at(ctx, ServerSource::Agent, "17", &[("cpu.percent", 6.0)], now - 1000.0).await;
    // the admin's own login from the laptop behind the same NAT address (4f D2)
    sqlx::query("INSERT INTO Network_Threats (threat_type, source_ip, severity, status) VALUES ('ADMIN_LOGIN_NEW_IP', '192.168.50.253', 'MEDIUM', 'active')").execute(pool).await.unwrap();

    assert_eq!(server_history::check_offline(ctx, now).await.unwrap(), 1, "the history marks it offline");
    server_history::check_offline(ctx, now + 30.0).await.unwrap();
    let silent: Vec<(String, String, String, String)> = sqlx::query_as("SELECT status, hostname, severity, details FROM Network_Threats WHERE threat_type = ?")
        .bind(server_history::SILENT_THREAT)
        .fetch_all(pool)
        .await
        .unwrap();
    assert_eq!(silent.len(), 1, "one alert, for the server only, not repeated: {silent:?}");
    assert_eq!((silent[0].0.as_str(), silent[0].1.as_str(), silent[0].2.as_str()), ("active", "WIN-EXAMPLE0001", "MEDIUM"));
    assert_eq!(silent[0].3, "Server WIN-EXAMPLE0001 has not contacted Omnia for 16 min.");
    assert!(threats(&app, "SERVER_OFFLINE").await.is_empty(), "the silence alert stands for the outage");

    let answer = json_body(send(&app, &viewer, "GET", "/api/servers/overview", None).await).await;
    let rows = answer["servers"].as_array().unwrap();
    let row = |id: &str| rows.iter().find(|r| r["source"] == "agent" && r["id"] == id).cloned().unwrap_or(Value::Null);
    assert_eq!((row("17")["status"].as_str(), row("17")["alerts"].as_i64()), (Some("offline"), Some(1)), "its own alert, not the admin's login");
    assert_eq!((row("20")["status"].as_str(), row("20")["alerts"].as_i64()), (Some("online"), Some(0)));

    // it calls in again: resolved, and the next status reading brings no second message
    sqlx::query("UPDATE endpoint_agents SET last_seen = ? WHERE id = 17").bind(now + 50.0).execute(pool).await.unwrap();
    server_history::check_offline(ctx, now + 60.0).await.unwrap();
    server_history::record_at(ctx, ServerSource::Agent, "17", &[("cpu.percent", 7.0)], now + 70.0).await;
    let status: String = sqlx::query_scalar("SELECT status FROM Network_Threats WHERE threat_type = ?").bind(server_history::SILENT_THREAT).fetch_one(pool).await.unwrap();
    assert_eq!(status, "resolved");
    assert!(threats(&app, "SERVER_OFFLINE").await.is_empty());
    assert_eq!(server_history::open_alerts(pool, ServerSource::Agent, "17").await, 0);
}
