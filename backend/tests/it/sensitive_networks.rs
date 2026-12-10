// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 19e, part D: sensitive networks (medical and industrial ranges, the 19b medical list
//! migrated) and their gates, through the HTTP routes.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{session_with_user, TestApp, LAN_CLIENT};
use omnia_backend_rust::sensitive_networks;
use serde_json::{json, Value};
use tower::ServiceExt;

const PATH: &str = "/api/it-assets/scan-config/sensitive-networks";

async fn call(app: &TestApp, token: &str, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let builder = Request::builder().method(method).uri(uri).header("cookie", format!("omnia_session={token}"));
    let request = match body {
        Some(b) => builder.header("content-type", "application/json").body(Body::from(b.to_string())).unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    };
    let response = app.from(LAN_CLIENT).oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 22).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

#[tokio::test]
async fn one_list_with_a_kind_per_row_only_admins_set_it() {
    let app = TestApp::new("sensitive-setting").await;
    let admin = session_with_user(&app.pool, "boss", "Administrator").await;
    let manager = session_with_user(&app.pool, "head", "Manager").await;

    let (status, body) = call(&app, &admin, "GET", PATH, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!((body["max"].as_i64(), body["min_gap_ms"].as_i64()), (Some(64), Some(200)));
    assert_eq!(body["networks"], json!([]));
    assert_eq!(body["kinds"], json!(["medical", "industrial"]));
    assert_eq!(body["gentle"]["ports"], json!([104, 11112]));

    let rows = json!({ "networks": [
        { "network": "192.0.2.77/24", "kind": "medical", "gentle_identification": true },
        { "network": "198.51.100.0/28", "kind": "industrial", "gentle_identification": false },
    ] });
    let (status, _) = call(&app, &manager, "PUT", PATH, Some(rows.clone())).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "only Administrators set the sensitive networks");
    for (bad, code) in [
        (json!({ "networks": [{ "network": "10.0.0.0/7", "kind": "medical" }] }), "invalid_cidr"),
        (json!({ "networks": [{ "network": "10.0.0.0/8", "kind": "office" }] }), "invalid_kind"),
        (json!({ "networks": [{ "network": "10.0.0.0/8", "kind": "industrial", "gentle_identification": true }] }), "gentle_not_allowed"),
        (json!({ "networks": [{ "network": "10.0.0.0/8", "kind": "industrial" }, { "network": "10.0.0.0/8", "kind": "medical" }] }), "duplicate_network"),
        (json!({ "networks": "10.0.0.0/8" }), "invalid_input"),
    ] {
        let (status, body) = call(&app, &admin, "PUT", PATH, Some(bad)).await;
        assert_eq!((status, body["code"].as_str()), (StatusCode::BAD_REQUEST, Some(code)));
    }
    let many: Vec<Value> = (0..65).map(|i| json!({ "network": format!("10.{i}.0.0/16"), "kind": "industrial" })).collect();
    let (status, body) = call(&app, &admin, "PUT", PATH, Some(json!({ "networks": many }))).await;
    assert_eq!((status, body["code"].as_str()), (StatusCode::BAD_REQUEST, Some("too_many")));
    assert!(sensitive_networks::load(&app.pool).await.is_empty(), "refused lists are not stored");

    let (status, body) = call(&app, &admin, "PUT", PATH, Some(rows)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["networks"][0], json!({ "network": "192.0.2.0/24", "kind": "medical", "gentle_identification": true }));
    assert_eq!(body["networks"][1], json!({ "network": "198.51.100.0/28", "kind": "industrial", "gentle_identification": false }));
    let (_, body) = call(&app, &admin, "GET", PATH, None).await;
    assert_eq!(body["networks"].as_array().map(Vec::len), Some(2));

    // the public questions other parts ask
    assert!(sensitive_networks::is_industrial_ip(&app.pool, "198.51.100.3").await);
    assert!(!sensitive_networks::is_industrial_ip(&app.pool, "192.0.2.3").await);
    assert!(sensitive_networks::is_sensitive_ip(&app.pool, "192.0.2.3").await && sensitive_networks::is_sensitive_ip(&app.pool, "198.51.100.3").await);
    assert!(!sensitive_networks::is_sensitive_ip(&app.pool, "203.0.113.5").await);
}

#[tokio::test]
async fn the_medical_list_of_19b_is_kept() {
    let app = TestApp::new("sensitive-migrate").await;
    let admin = session_with_user(&app.pool, "boss", "Administrator").await;
    sqlx::query("INSERT INTO system_settings (key, value) VALUES ('scan_medical_networks', '[\"10.20.0.0/16\",\"192.0.2.9/32\"]')")
        .execute(&app.pool)
        .await
        .unwrap();
    let (_, body) = call(&app, &admin, "GET", PATH, None).await;
    assert_eq!(body["networks"][0], json!({ "network": "10.20.0.0/16", "kind": "medical", "gentle_identification": false }), "read before the migration");
    assert_eq!(sensitive_networks::migrate(&app.pool).await, 2);
    let (_, after) = call(&app, &admin, "GET", PATH, None).await;
    assert_eq!(after["networks"], body["networks"]);
    let legacy: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM system_settings WHERE key = 'scan_medical_networks'").fetch_one(&app.pool).await.unwrap();
    assert_eq!(legacy, 0);
}

#[tokio::test]
async fn the_gates_hold_for_both_kinds() {
    let app = TestApp::new("sensitive-gates").await;
    let admin = session_with_user(&app.pool, "boss", "Administrator").await;
    let rows = json!({ "networks": [
        { "network": "192.0.2.0/24", "kind": "medical" },
        { "network": "198.51.100.0/24", "kind": "industrial" },
    ] });
    assert_eq!(call(&app, &admin, "PUT", PATH, Some(rows)).await.0, StatusCode::OK);
    for ip in ["192.0.2.10", "198.51.100.10"] {
        // the port fingerprint is refused before any connection
        let (status, body) = call(&app, &admin, "POST", "/api/fleet/assets/fingerprint-ip", Some(json!({ "ip": ip }))).await;
        assert_eq!((status, body["code"].as_str()), (StatusCode::CONFLICT, Some("sensitive_network")), "{ip}");
    }
    for subnet in ["192.0.2.0/28", "198.51.100.0/28"] {
        // never crawled
        let (status, body) = call(&app, &admin, "POST", "/api/crawler/spider-subnet", Some(json!({ "subnet": subnet }))).await;
        assert_eq!((status, body["code"].as_str()), (StatusCode::BAD_REQUEST, Some("crawler_subnet_sensitive")), "{subnet}");
    }
}
