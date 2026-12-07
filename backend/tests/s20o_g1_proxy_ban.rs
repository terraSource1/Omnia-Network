// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 20b-sec-fix, group 1, security test 2026-11-16 B1: behind a trusted reverse proxy the
//! client address may come from `X-Forwarded-For`, so a login ban never goes into the host
//! firewall (anyone could get any address dropped); Omnia's own refusal (403 `ip_banned`) still
//! applies. Own test binary: the trusted proxy is process-wide.

mod common;

use axum::http::StatusCode;
use common::{json_body, post_json, TestApp};
use omnia_backend_rust::login_defense;
use serde_json::json;
use tower::ServiceExt;

const PROXY_PEER: &str = "127.0.0.9:4000";
const CLIENT: &str = "198.51.100.7";

async fn login(app: &TestApp) -> StatusCode {
    let body = json!({ "username": "nobody", "password": "wrong" }).to_string();
    let mut request = post_json("/api/login", "s20o-g1-proxy", &body);
    request.headers_mut().insert("x-forwarded-for", CLIENT.parse().unwrap());
    app.from(PROXY_PEER).oneshot(request).await.unwrap().status()
}

#[tokio::test]
async fn behind_a_trusted_proxy_a_ban_stays_out_of_the_host_firewall() {
    common::fake_iptables(true);
    omnia_backend_rust::firewall::set_trusted_proxies("127.0.0.9");
    std::env::set_var("OMNIA_TRUSTED_PROXY", "127.0.0.9");
    let app = TestApp::new("g1-proxy-ban").await;
    let token = common::session_with_user(&app.pool, "chief", "Administrator").await;
    let request = axum::http::Request::put("/api/security/self-defense/login")
        .header("cookie", format!("omnia_session={token}"))
        .header("content-type", "application/json")
        .body(axum::body::Body::from(json!({ "ban_after_failures": 3 }).to_string()))
        .unwrap();
    assert_eq!(app.from(common::LAN_CLIENT).oneshot(request).await.unwrap().status(), StatusCode::OK);

    assert_eq!(login(&app).await, StatusCode::UNAUTHORIZED);
    assert_eq!(login(&app).await, StatusCode::UNAUTHORIZED);
    assert_eq!(login(&app).await, StatusCode::FORBIDDEN, "the third failure bans the client");

    let firewall: Vec<(String, bool)> = sqlx::query_as("SELECT ip, firewall FROM login_bans").fetch_all(&app.pool).await.unwrap();
    assert_eq!(firewall, vec![(CLIENT.to_string(), false)], "Omnia's own ban only, never the host firewall");

    // after a restart the startup job does not put it into the firewall either
    login_defense::restore_firewall(&app.ctx, omnia_backend_rust::util_time::now_secs()).await;
    let firewall: bool = sqlx::query_scalar("SELECT firewall FROM login_bans WHERE ip = ?").bind(CLIENT).fetch_one(&app.pool).await.unwrap();
    assert!(!firewall);

    let mut request = post_json("/api/login", "s20o-g1-proxy", "{}");
    request.headers_mut().insert("x-forwarded-for", CLIENT.parse().unwrap());
    let response = app.from(PROXY_PEER).oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(json_body(response).await["code"], "ip_banned");
}
