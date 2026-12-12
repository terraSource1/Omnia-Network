// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Retired endpoint agents and the server history (session 4c, collaudo 2026-11-17): deleting a
//! revoked agent forgets its samples, presence, uptime and alerts; a revoked, replaced or
//! uninstalled agent never goes offline and its open alerts are closed; the history left by an
//! agent deleted earlier is swept; the agents list says which uninstall still waits for its agent.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::endpoint_agents::{self, TOKEN_HEADER};
use omnia_backend_rust::metrics_store::LEVELS;
use omnia_backend_rust::server_history::{self, ServerSource};
use omnia_backend_rust::{sessions, util_time::now_secs};
use serde_json::{json, Value};
use tower::ServiceExt;

async fn app(name: &str) -> TestApp {
    let app = TestApp::new(name).await;
    endpoint_agents::ensure_tables(&app.pool).await.unwrap();
    app
}

async fn admin(app: &TestApp, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let token = sessions::create(&app.pool, "boss", "Administrator", "10.99.0.7").await.unwrap();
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

/// A request of the agent holding `token`, from a PC on the LAN without a session.
async fn agent(app: &TestApp, uri: &str, token: &str) -> (StatusCode, Value) {
    let request = Request::builder().method("POST").uri(uri).header("content-type", "application/json").header(TOKEN_HEADER, token);
    let response = app.from("10.99.0.50:50000").oneshot(request.body(Body::from("{}")).unwrap()).await.unwrap();
    let status = response.status();
    (status, json_body(response).await)
}

async fn enrolled(app: &TestApp, hostname: &str) -> (i64, String) {
    let (status, body) = admin(app, "POST", "/api/endpoint/agents/enrolment-codes", Some(json!({ "os": "linux" }))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let code = body["code"].as_str().unwrap().to_string();
    let request = Request::builder().method("POST").uri("/api/endpoint/enrol").header("content-type", "application/json");
    let payload = json!({ "code": code, "hostname": hostname, "os": "linux", "version": "0.2.2" });
    let response = app.from("10.99.0.50:50000").oneshot(request.body(Body::from(payload.to_string())).unwrap()).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body(response).await;
    (body["agent_id"].as_i64().unwrap(), body["token"].as_str().unwrap().to_string())
}

async fn setup(name: &str) -> TestApp {
    let app = app(name).await;
    let (status, body) = admin(&app, "PUT", "/api/endpoint/settings", Some(json!({ "enabled": true }))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    app
}

/// Two readings of agent `id` 5 minutes apart, ending `ago` seconds before now.
async fn two_readings(app: &TestApp, id: i64, ago: f64) {
    let t = now_secs() - ago - 300.0;
    for (i, at) in [t, t + 300.0].into_iter().enumerate() {
        server_history::record_at(&app.ctx, ServerSource::Agent, &id.to_string(), &[("cpu.percent", 10.0 + i as f64), ("disk.percent", 40.0)], at).await;
    }
}

async fn metric_rows(app: &TestApp, id: i64) -> i64 {
    let target = server_history::target(ServerSource::Agent, &id.to_string());
    let mut total = 0;
    for level in LEVELS {
        total += sqlx::query_scalar::<_, i64>(&format!("SELECT COUNT(*) FROM {} WHERE target = ?", level.table)).bind(&target).fetch_one(&app.pool).await.unwrap();
    }
    total
}

async fn rows_of(app: &TestApp, table: &str, id: i64) -> i64 {
    sqlx::query_scalar(&format!("SELECT COUNT(*) FROM {table} WHERE source = 'agent' AND server_id = ?")).bind(id.to_string()).fetch_one(&app.pool).await.unwrap()
}

/// Status of the SERVER_OFFLINE threat of agent `id`, if any.
async fn offline_threat(app: &TestApp, id: i64) -> Option<String> {
    // server threats name the agent by its hostname (the internal target only when it has none)
    sqlx::query_scalar(
        "SELECT status FROM Network_Threats WHERE threat_type = 'SERVER_OFFLINE' \
         AND hostname IN (?, (SELECT hostname FROM endpoint_agents WHERE id = ?)) ORDER BY id DESC LIMIT 1",
    )
        .bind(server_history::target(ServerSource::Agent, &id.to_string()))
        .bind(id)
        .fetch_optional(&app.pool)
        .await
        .unwrap()
}

async fn listed(app: &TestApp, id: i64) -> Value {
    let (status, body) = admin(app, "GET", "/api/endpoint/agents", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["agents"].as_array().unwrap().iter().find(|a| a["id"] == json!(id)).cloned().unwrap_or(Value::Null)
}

#[tokio::test]
async fn deleting_a_revoked_agent_forgets_its_server_history() {
    let app = setup("agent-retire-delete").await;
    let (gone, _) = enrolled(&app, "srv-old").await;
    let (kept, _) = enrolled(&app, "srv-new").await;
    two_readings(&app, gone, 60.0).await;
    two_readings(&app, kept, 60.0).await;
    assert!(metric_rows(&app, gone).await > 0);
    assert_eq!(rows_of(&app, "server_history_state", gone).await, 1);
    assert!(rows_of(&app, "server_uptime", gone).await > 0);

    // only a revoked agent is deleted; revoking keeps the history
    let (status, body) = admin(&app, "DELETE", &format!("/api/endpoint/agents/{gone}"), None).await;
    assert_eq!((status, body["detail"].as_str()), (StatusCode::CONFLICT, Some("agent_not_revoked")));
    let (status, _) = admin(&app, "POST", &format!("/api/endpoint/agents/{gone}/revoke"), Some(json!({}))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(rows_of(&app, "server_history_state", gone).await, 1, "revoked: the history stays");

    let (status, body) = admin(&app, "DELETE", &format!("/api/endpoint/agents/{gone}"), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(metric_rows(&app, gone).await, 0, "samples of every resolution");
    assert_eq!(rows_of(&app, "server_history_state", gone).await, 0, "presence");
    assert_eq!(rows_of(&app, "server_uptime", gone).await, 0, "uptime intervals");
    assert_eq!(rows_of(&app, "server_alert_state", gone).await, 0, "alert states");
    assert!(server_history::status(&app.pool, ServerSource::Agent, &gone.to_string()).await.is_none());

    // the other agent keeps everything
    assert!(metric_rows(&app, kept).await > 0);
    assert!(server_history::status(&app.pool, ServerSource::Agent, &kept.to_string()).await.unwrap().online);
}

#[tokio::test]
async fn a_revoked_agent_never_goes_offline_and_its_alerts_close() {
    let app = setup("agent-retire-offline").await;
    let (retired, _) = enrolled(&app, "pc-retired").await;
    let (silent, _) = enrolled(&app, "pc-silent").await;
    let (live, _) = enrolled(&app, "pc-live").await;
    for id in [retired, silent, live] {
        two_readings(&app, id, 4000.0).await;
    }

    // revoked before going silent: never marked offline, no alert at all
    let (status, _) = admin(&app, "POST", &format!("/api/endpoint/agents/{retired}/revoke"), Some(json!({}))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(server_history::check_offline(&app.ctx, now_secs()).await.unwrap(), 2, "the two active agents only");
    assert_eq!(offline_threat(&app, retired).await, None);
    assert!(server_history::status(&app.pool, ServerSource::Agent, &retired.to_string()).await.unwrap().online, "left as it was");
    assert_eq!(offline_threat(&app, silent).await.as_deref(), Some("active"));

    // revoked while its offline alert is open: the alert is closed and forgotten
    let (status, _) = admin(&app, "POST", &format!("/api/endpoint/agents/{silent}/revoke"), Some(json!({}))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(offline_threat(&app, silent).await.as_deref(), Some("resolved"));
    assert_eq!(server_history::open_alerts(&app.pool, ServerSource::Agent, &silent.to_string()).await, 0);
    assert_eq!(server_history::check_offline(&app.ctx, now_secs() + 86_400.0).await.unwrap(), 0, "nothing raised again");
    assert_eq!(offline_threat(&app, silent).await.as_deref(), Some("resolved"));

    // an active agent's alert stays
    assert_eq!(offline_threat(&app, live).await.as_deref(), Some("active"));
    assert_eq!(server_history::open_alerts(&app.pool, ServerSource::Agent, &live.to_string()).await, 1);
}

#[tokio::test]
async fn an_uninstalled_agent_closes_its_alerts_and_the_list_shows_the_wait() {
    let app = setup("agent-retire-uninstall").await;
    let (id, token) = enrolled(&app, "srv-rocky").await;
    two_readings(&app, id, 4000.0).await;
    assert_eq!(server_history::check_offline(&app.ctx, now_secs()).await.unwrap(), 1);
    assert_eq!(offline_threat(&app, id).await.as_deref(), Some("active"));
    assert_eq!(listed(&app, id).await["uninstall_requested_at"], Value::Null);

    let (status, body) = admin(&app, "POST", &format!("/api/endpoint/agents/{id}/uninstall"), Some(json!({ "cancel": false }))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(listed(&app, id).await["uninstall_requested_at"].as_f64().is_some(), "waiting for the agent's next contact");
    let (status, _) = admin(&app, "POST", &format!("/api/endpoint/agents/{id}/uninstall"), Some(json!({ "cancel": true }))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(listed(&app, id).await["uninstall_requested_at"], Value::Null, "withdrawn");

    admin(&app, "POST", &format!("/api/endpoint/agents/{id}/uninstall"), Some(json!({ "cancel": false }))).await;
    let (status, body) = agent(&app, "/api/endpoint/config/uninstalled", &token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let row = listed(&app, id).await;
    assert_eq!((&row["revoked"], &row["revoked_by"], &row["uninstall_requested_at"]), (&json!(true), &json!("uninstalled"), &Value::Null), "{row}");
    assert_eq!(offline_threat(&app, id).await.as_deref(), Some("resolved"));
    assert_eq!(server_history::open_alerts(&app.pool, ServerSource::Agent, &id.to_string()).await, 0);
}

#[tokio::test]
async fn the_history_of_an_agent_deleted_earlier_is_swept() {
    let app = setup("agent-retire-sweep").await;
    let (live, _) = enrolled(&app, "srv-live").await;
    two_readings(&app, live, 60.0).await;
    // history of agent 77, whose row is gone (deleted before its history went with it)
    two_readings(&app, 77, 60.0).await;
    server_history::record_at(&app.ctx, ServerSource::Node, "77", &[("cpu.percent", 5.0)], now_secs()).await;

    assert_eq!(server_history::forget_deleted_agents(&app.pool).await.unwrap(), 1);
    assert!(server_history::status(&app.pool, ServerSource::Agent, "77").await.is_none());
    assert_eq!(metric_rows(&app, 77).await, 0);
    assert_eq!(rows_of(&app, "server_uptime", 77).await, 0);
    assert!(server_history::status(&app.pool, ServerSource::Agent, &live.to_string()).await.is_some(), "a live agent keeps its history");
    assert!(server_history::status(&app.pool, ServerSource::Node, "77").await.is_some(), "another source with the same id is untouched");
    assert_eq!(server_history::forget_deleted_agents(&app.pool).await.unwrap(), 0, "nothing left");
}
