// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Security test 2026-11-16, M2: an enrolment never revokes another agent without proof. Only the
//! earlier agent's token (`previous_token`) retires an agent; a second active agent with the same
//! hostname and OS is only flagged as a probable duplicate, for an Admin to revoke by hand.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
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

async fn admin(app: &TestApp, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let token = sessions::create(&app.pool, "admin", "Administrator", "10.99.0.7").await.unwrap();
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

async fn agent(app: &TestApp, uri: &str, token: Option<&str>, body: Value) -> (StatusCode, Value) {
    let mut request = Request::builder().method("POST").uri(uri).header("content-type", "application/json");
    if let Some(token) = token {
        request = request.header(TOKEN_HEADER, token);
    }
    let response = app.from("10.99.0.50:50000").oneshot(request.body(Body::from(body.to_string())).unwrap()).await.unwrap();
    let status = response.status();
    (status, json_body(response).await)
}

async fn enable(app: &TestApp) {
    let (status, body) = admin(app, "PUT", "/api/endpoint/settings", Some(json!({ "enabled": true }))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// Enrols with a fresh code; the whole answer.
async fn enrol(app: &TestApp, hostname: &str, os: &str, previous_token: Option<&str>) -> Value {
    let (status, body) = admin(app, "POST", "/api/endpoint/agents/enrolment-codes", Some(json!({ "os": os }))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let mut input = json!({ "code": body["code"], "hostname": hostname, "os": os });
    if let Some(previous) = previous_token {
        input["previous_token"] = json!(previous);
    }
    let (status, body) = agent(app, "/api/endpoint/enrol", None, input).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body
}

fn id_token(body: &Value) -> (i64, String) {
    (body["agent_id"].as_i64().unwrap(), body["token"].as_str().unwrap().to_string())
}

/// Makes the agent look silent for `secs` (and enrolled a day ago).
async fn silent_for(app: &TestApp, id: i64, secs: f64) {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs_f64();
    sqlx::query("UPDATE endpoint_agents SET last_seen = ?, enrolled_at = ? WHERE id = ?")
        .bind(now - secs)
        .bind(now - 86_400.0)
        .bind(id)
        .execute(&app.pool)
        .await
        .unwrap();
}

async fn heartbeat(app: &TestApp, token: &str) -> StatusCode {
    agent(app, "/api/endpoint/heartbeat", Some(token), json!({})).await.0
}

/// `possible_duplicates` of the listed agent `id`.
async fn duplicates(app: &TestApp, id: i64) -> Value {
    let (status, body) = admin(app, "GET", "/api/endpoint/agents", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["agents"].as_array().unwrap().iter().find(|a| a["id"] == json!(id)).unwrap()["possible_duplicates"].clone()
}

#[tokio::test]
async fn an_enrolment_without_proof_revokes_nothing_and_flags_the_duplicate() {
    let app = app("s20o-g3-dup").await;
    enable(&app).await;
    let (victim, victim_token) = id_token(&enrol(&app, "VERIFY-VICTIM2", "windows", None).await);
    assert_eq!(heartbeat(&app, &victim_token).await, StatusCode::OK);
    // the victim PC is switched off: silent for 11 minutes
    silent_for(&app, victim, 660.0).await;

    let body = enrol(&app, "verify-victim2", "windows", None).await;
    let (intruder, _) = id_token(&body);
    assert_eq!(body["replaced_agent"], Value::Null);
    assert_eq!(body["possible_duplicate_of"], json!([victim]), "the answer says an active agent already has this name: {body}");

    assert_eq!(heartbeat(&app, &victim_token).await, StatusCode::OK, "the victim is never revoked without proof");
    let revoked: i64 = sqlx::query_scalar("SELECT revoked FROM endpoint_agents WHERE id = ?").bind(victim).fetch_one(&app.pool).await.unwrap();
    assert_eq!(revoked, 0);
    assert_eq!(duplicates(&app, victim).await, json!([intruder]));
    assert_eq!(duplicates(&app, intruder).await, json!([victim]));

    // another OS or another name is another PC
    let (other_os, _) = id_token(&enrol(&app, "VERIFY-VICTIM2", "linux", None).await);
    let other_host = enrol(&app, "VERIFY-VICTIM3", "windows", None).await;
    assert_eq!(other_host["possible_duplicate_of"], json!([]));
    assert_eq!(duplicates(&app, other_os).await, json!([]));

    // the Admin retires the wrong one with the usual revoke: the flag goes away
    let (status, _) = admin(&app, "POST", &format!("/api/endpoint/agents/{intruder}/revoke"), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(duplicates(&app, victim).await, json!([]));
    assert_eq!(duplicates(&app, intruder).await, json!([]), "a revoked agent is no duplicate");
}

#[tokio::test]
async fn the_earlier_token_still_retires_the_old_agent() {
    let app = app("s20o-g3-proved").await;
    enable(&app).await;
    let (old, old_token) = id_token(&enrol(&app, "PC-DESK01", "windows", None).await);
    silent_for(&app, old, 660.0).await;
    let body = enrol(&app, "PC-DESK01", "windows", Some(&old_token)).await;
    let (new, new_token) = id_token(&body);
    assert_eq!(body["replaced_agent"], json!(old));
    assert_eq!(body["previous_token_matched"], json!(true));
    assert_eq!(body["possible_duplicate_of"], json!([]), "the replaced agent is no duplicate");
    assert_eq!(heartbeat(&app, &old_token).await, StatusCode::FORBIDDEN);
    assert_eq!(heartbeat(&app, &new_token).await, StatusCode::OK);
    assert_eq!(duplicates(&app, new).await, json!([]));
}
