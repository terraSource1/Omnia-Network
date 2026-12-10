// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Omnia Shield without the firewall permission (the usual unprivileged service): applying a
//! protection records it as `recorded_only`, says no traffic is filtered and never claims
//! protection. iptables is a fake that fails as an unprivileged process does.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::sessions;
use omnia_backend_rust::shield::protections::{self as store, NewProposal};
use serde_json::json;
use tower::ServiceExt;

#[tokio::test]
async fn apply_without_permission_is_recorded_only_and_says_so() {
    common::fake_iptables(false);
    let app = TestApp::new("shield-recorded-only").await;
    // Omnia may write its own chain (0.3.0 `own_chain`); the fake iptables refuses as without permission
    sqlx::query("INSERT OR REPLACE INTO system_settings (key, value) VALUES ('host_firewall_mode', 'own_chain')").execute(&app.pool).await.unwrap();
    let admin = sessions::create(&app.pool, "boss", "Administrator", "10.99.0.7").await.unwrap();
    let ports = vec![("tcp".to_string(), 3389)];
    let now = omnia_backend_rust::util_time::now_secs();
    let new = NewProposal {
        asset_kind: "agent",
        asset_id: 9,
        cve: "CVE-2019-0708",
        measure_id: "rdp_block",
        measure_kind: "block_port",
        ip: "10.66.0.8",
        ports: &ports,
        allowed_sources: &[],
        rule_text: &json!({}),
        created_by: "boss",
        created_at: now,
        expires_at: now + 14.0 * store::DAY_SECS,
    };
    let id = store::insert(&app.pool, &new).await.unwrap();
    let request = Request::post(format!("/api/shield/protections/{id}/apply"))
        .header("cookie", format!("omnia_session={admin}"))
        .header("content-type", "application/json")
        .body(Body::from(json!({ "confirm": true }).to_string()))
        .unwrap();
    let response = app.from(LAN_CLIENT).oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body(response).await;
    assert_eq!(body["protection"]["state"], "recorded_only");
    assert_eq!(body["enforcement"], "recorded_only");
    assert_eq!(body["traffic_filtered"], false);
    assert_eq!(body["reason"], "no_permission");
    assert_eq!(body["protection"]["host_chain"], "");
    let row = store::get(&app.pool, id).await.unwrap().unwrap();
    assert!(row.is_active() && row.enforcement == store::ENFORCEMENT_RECORDED_ONLY);

    let request = Request::delete(format!("/api/shield/protections/{id}")).header("cookie", format!("omnia_session={admin}")).body(Body::empty()).unwrap();
    let response = app.from(LAN_CLIENT).oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(store::get(&app.pool, id).await.unwrap().unwrap().state, "removed");
}
