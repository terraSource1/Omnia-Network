// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 9 A: the Admin's subnet list (settings API, validation, caps, who may write) and the
//! run/status/cancel routes that need no real sweep. Chunk order and cancel are unit tests of
//! `scan_subnets_routes::run_chunks`, which does not touch the network.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::scan_subnets::{DEFAULT_MAX_HOSTS, HARD_MAX_HOSTS, MIN_HOSTS};
use omnia_backend_rust::sessions;
use serde_json::{json, Value};
use tower::ServiceExt;

const BASE: &str = "/api/it-assets/scan-subnets";

async fn send(app: &TestApp, token: &str, method: &str, uri: &str, body: Option<Value>) -> Response {
    let request = Request::builder().method(method).uri(uri).header("cookie", format!("omnia_session={token}"));
    let request = match body {
        Some(body) => request.header("content-type", "application/json").body(Body::from(body.to_string())),
        None => request.body(Body::empty()),
    };
    app.from(LAN_CLIENT).oneshot(request.unwrap()).await.unwrap()
}

async fn setup(name: &str) -> (TestApp, String, String) {
    let app = TestApp::new(name).await;
    let admin = sessions::create(&app.pool, "boss", "Administrator", "10.99.0.7").await.unwrap();
    let viewer = common::session_with_user(&app.pool, "eye", "Viewer").await;
    (app, admin, viewer)
}

fn codes(body: &Value) -> Vec<String> {
    body["errors"].as_array().unwrap().iter().map(|e| e["code"].as_str().unwrap().to_string()).collect()
}

#[tokio::test]
async fn empty_list_by_default_and_saved_normalised() {
    let (app, admin, viewer) = setup("subnets-save").await;
    let empty = json_body(send(&app, &viewer, "GET", BASE, None).await).await;
    assert_eq!(empty["subnets"], json!([]));
    assert_eq!(empty["max_hosts"], DEFAULT_MAX_HOSTS);
    assert_eq!(empty["max_hosts_cap"], HARD_MAX_HOSTS);
    assert_eq!(empty["hosts"], 0);

    let response = send(&app, &admin, "PUT", BASE, Some(json!({ "subnets": ["192.168.20.77/24", "10.4.0.0/23"], "max_hosts": 2000 }))).await;
    assert_eq!(response.status(), StatusCode::OK);
    let saved = json_body(response).await;
    assert_eq!(saved["subnets"], json!(["192.168.20.0/24", "10.4.0.0/23"]));
    assert_eq!((saved["max_hosts"].as_u64(), saved["hosts"].as_u64(), saved["chunks"].as_u64()), (Some(2000), Some(3 * 254), Some(3)));
    // a viewer reads it, cannot write it
    assert_eq!(json_body(send(&app, &viewer, "GET", BASE, None).await).await["subnets"], saved["subnets"]);
    assert_eq!(send(&app, &viewer, "PUT", BASE, Some(json!({ "subnets": [] }))).await.status(), StatusCode::FORBIDDEN);
    // no max_hosts keeps the saved one
    let kept = json_body(send(&app, &admin, "PUT", BASE, Some(json!({ "subnets": ["10.4.0.0/24"] }))).await).await;
    assert_eq!(kept["max_hosts"], 2000);
}

#[tokio::test]
async fn invalid_lists_are_refused_with_codes() {
    let (app, admin, _) = setup("subnets-invalid").await;
    let response = send(&app, &admin, "PUT", BASE, Some(json!({ "subnets": ["10.0.0.0/8", "x", "127.0.0.0/24", "8.8.8.0/24", "192.168.1.0/24", "192.168.1.128/25"] }))).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(codes(&json_body(response).await), ["prefix_too_wide", "not_cidr", "reserved", "public_needs_confirm", "overlap"]);

    // a public range only with the Admin's confirmation
    let response = send(&app, &admin, "PUT", BASE, Some(json!({ "subnets": ["8.8.8.0/24"], "confirm_public": true }))).await;
    assert_eq!(response.status(), StatusCode::OK);

    // over the per-run cap: a /16 is 65,024 hosts
    let response = send(&app, &admin, "PUT", BASE, Some(json!({ "subnets": ["10.1.0.0/16"] }))).await;
    assert_eq!(codes(&json_body(response).await), ["over_cap"]);
    for max in [MIN_HOSTS - 1, HARD_MAX_HOSTS + 1] {
        let response = send(&app, &admin, "PUT", BASE, Some(json!({ "subnets": [], "max_hosts": max }))).await;
        assert_eq!(codes(&json_body(response).await), ["max_hosts_out_of_range"], "{max}");
    }
    for bad in [json!({ "subnets": "10.0.0.0/24" }), json!({}), json!({ "subnets": [], "extra": 1 }), json!([])] {
        assert_eq!(send(&app, &admin, "PUT", BASE, Some(bad.clone())).await.status(), StatusCode::BAD_REQUEST, "{bad}");
    }
    // the refused bodies changed nothing
    assert_eq!(json_body(send(&app, &admin, "GET", BASE, None).await).await["subnets"], json!(["8.8.8.0/24"]));
}

#[tokio::test]
async fn run_needs_a_list_and_cancel_when_idle_is_harmless() {
    let (app, admin, viewer) = setup("subnets-run").await;
    let response = send(&app, &admin, "POST", &format!("{BASE}/run"), Some(json!({ "mode": "standard" }))).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(send(&app, &admin, "POST", &format!("{BASE}/run"), Some(json!({ "mode": "loud" }))).await.status(), StatusCode::BAD_REQUEST);
    assert_eq!(send(&app, &viewer, "POST", &format!("{BASE}/run"), None).await.status(), StatusCode::FORBIDDEN);
    assert_eq!(send(&app, &viewer, "POST", &format!("{BASE}/cancel"), None).await.status(), StatusCode::FORBIDDEN);

    let status = json_body(send(&app, &viewer, "GET", &format!("{BASE}/status"), None).await).await;
    assert_eq!(status["running"], false);
    let cancel = json_body(send(&app, &admin, "POST", &format!("{BASE}/cancel"), None).await).await;
    assert_eq!(cancel["status"], "idle");
}
