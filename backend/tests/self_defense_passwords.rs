// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Self-defence part C (session 19k): every path that sets a password refuses a weak one with its
//! reasons and takes a strong one; the rule's switches; the per-IP request limit (429, loopback
//! exempt, switch off).

mod common;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use axum::response::Response;
use common::{json_body, session_with_user, TestApp, LAN_CLIENT};
use serde_json::{json, Value};
use tower::ServiceExt;

const BROWSER: &str = "Mozilla/5.0";
const CONSOLE: &str = "127.0.0.1:51000";
const STRONG: &str = "Tram-Verde-Lago-42";
const RESCUE_KEY: &str = "OMNIA-RESCUE-AAAA-BBBB-CCCC-DDDD";
const SETUP_CODE: &str = "0123456789ABCDEF";

async fn call(app: &TestApp, peer: &str, token: Option<&str>, method: Method, uri: &str, body: Value) -> Response {
    let mut request = Request::builder().method(method).uri(uri).header("content-type", "application/json").header("user-agent", BROWSER);
    if let Some(token) = token {
        request = request.header("cookie", format!("omnia_session={token}"));
    }
    app.from(peer).oneshot(request.body(Body::from(body.to_string())).unwrap()).await.unwrap()
}

async fn status_and_body(response: Response) -> (StatusCode, Value) {
    let status = response.status();
    (status, json_body(response).await)
}

/// `body` with the installation code of `data/setup_code.txt`: the loopback is not trusted on its
/// own (ADR 0001, section 8), so the console's setup needs the code like any other computer's.
fn coded(app: &TestApp, mut body: Value) -> Value {
    std::fs::write(app.root.join("data/setup_code.txt"), SETUP_CODE).unwrap();
    body["setup_code"] = json!(SETUP_CODE);
    body
}

/// `body` with the wizard's two-step verification (session 4j): a fresh enrolment and its code now.
async fn with_totp(app: &TestApp, body: Value) -> Value {
    let mut body = coded(app, body);
    let ask = json!({ "username": body["username"], "setup_code": SETUP_CODE });
    let data = json_body(call(app, CONSOLE, None, Method::POST, "/api/setup/two-factor", ask).await).await;
    let secret = omnia_backend_rust::totp::from_base32(data["secret"].as_str().unwrap()).unwrap();
    body["totp_enrolment"] = data["enrolment"].clone();
    body["totp_code"] = json!(omnia_backend_rust::totp::hotp(&secret, omnia_backend_rust::totp::step_at(omnia_backend_rust::totp::now_secs()), 6));
    body
}

fn weak(reasons: &[&str]) -> (StatusCode, Value) {
    (StatusCode::BAD_REQUEST, json!({ "detail": "weak_password", "code": "weak_password", "error": "weak_password", "reasons": reasons }))
}

async fn admin(app: &TestApp) -> String {
    session_with_user(&app.pool, "boss", "Administrator").await
}

async fn set_rule(app: &TestApp, token: &str, body: Value) -> (StatusCode, Value) {
    status_and_body(call(app, LAN_CLIENT, Some(token), Method::PUT, "/api/security/self-defense/passwords", body).await).await
}

#[tokio::test]
async fn setup_refuses_a_weak_password_and_a_new_installation_logs_out_after_an_hour() {
    let app = TestApp::new("pw-setup").await;
    let init = |password: &str| json!({ "language": "it", "install_kind": "company", "first_name": "Anna", "last_name": "Rossi", "organization_name": "Acme", "username": "admin", "password": password });
    // the old field rule (8+) still lets "admin2026" through to the password rule
    let (status, body) = status_and_body(call(&app, CONSOLE, None, Method::POST, "/api/setup/initialize", coded(&app, init("admin2026"))).await).await;
    assert_eq!((status, body), weak(&["too_short", "few_classes", "common", "contains_username"]));
    let (status, body) = status_and_body(call(&app, CONSOLE, None, Method::POST, "/api/setup/initialize", coded(&app, init("Password2026!"))).await).await;
    assert_eq!((status, body), weak(&["common"]));
    let initialized: Option<String> = sqlx::query_scalar("SELECT value FROM system_settings WHERE key = 'system_initialized'").fetch_optional(&app.pool).await.unwrap();
    assert_eq!(initialized, None, "a refused setup seals nothing");

    let response = call(&app, CONSOLE, None, Method::POST, "/api/setup/initialize", with_totp(&app, init(STRONG)).await).await;
    assert_eq!(response.status(), StatusCode::OK);
    let idle: String = sqlx::query_scalar("SELECT value FROM system_settings WHERE key = 'session_idle_timeout_minutes'").fetch_one(&app.pool).await.unwrap();
    assert_eq!(idle, "60");
}

#[tokio::test]
async fn an_installation_without_an_idle_timeout_gets_the_default_hour() {
    let app = TestApp::new("pw-idle-kept").await;
    let token = admin(&app).await;
    let (status, body) = status_and_body(call(&app, LAN_CLIENT, Some(&token), Method::GET, "/api/settings/session-timeout", Value::Null).await).await;
    // never written (an installation from before the wizard set one): one hour, not never (M1)
    assert_eq!((status, body), (StatusCode::OK, json!({ "idle_minutes": 60 })));
}

#[tokio::test]
async fn the_rescue_reset_refuses_a_weak_password_without_using_up_the_key() {
    let app = TestApp::new("pw-rescue").await;
    sqlx::query("INSERT INTO users (username, password, role) VALUES ('admin', 'x', 'Administrator')").execute(&app.pool).await.unwrap();
    sqlx::query("INSERT INTO system_settings (key, value) VALUES ('recovery_key_hash', ?)")
        .bind(omnia_backend_rust::passwords::hash_password(RESCUE_KEY))
        .execute(&app.pool)
        .await
        .unwrap();
    let reset = |password: &str| json!({ "username": "admin", "rescue_key": RESCUE_KEY, "new_password": password });
    let (status, body) = status_and_body(call(&app, LAN_CLIENT, None, Method::POST, "/api/setup/rescue-reset", reset("Admin-Rescue-2026")).await).await;
    assert_eq!((status, body), weak(&["contains_username"]));
    let response = call(&app, LAN_CLIENT, None, Method::POST, "/api/setup/rescue-reset", reset(STRONG)).await;
    assert_eq!(response.status(), StatusCode::OK, "the key still works after a refused password");
}

fn user(username: &str, password: &str) -> Value {
    json!({ "username": username, "password": password, "role": "Worker", "scope": "Local", "assigned_location": "Hannover",
            "assigned_department": "IT", "allowed_areas": ["scanner-lan"] })
}

#[tokio::test]
async fn user_create_and_edit_refuse_a_weak_password_and_take_a_strong_one() {
    let app = TestApp::new("pw-users").await;
    let token = admin(&app).await;
    let (status, body) = status_and_body(call(&app, LAN_CLIENT, Some(&token), Method::POST, "/api/users", user("marco", "Short-1")).await).await;
    assert_eq!((status, body), weak(&["too_short"]));
    let too_long = format!("Aa1-{}", "x".repeat(130));
    let (status, body) = status_and_body(call(&app, LAN_CLIENT, Some(&token), Method::POST, "/api/users", user("marco", &too_long)).await).await;
    assert_eq!((status, body), weak(&["too_long"]));
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE username = 'marco'").fetch_one(&app.pool).await.unwrap();
    assert_eq!(count, 0);
    assert_eq!(call(&app, LAN_CLIENT, Some(&token), Method::POST, "/api/users", user("marco", STRONG)).await.status(), StatusCode::OK);
    // an account without a password (it cannot log in) stays possible
    assert_eq!(call(&app, LAN_CLIENT, Some(&token), Method::POST, "/api/users", user("kiosk", "")).await.status(), StatusCode::OK);

    let before: String = sqlx::query_scalar("SELECT password FROM users WHERE username = 'marco'").fetch_one(&app.pool).await.unwrap();
    let (status, body) = status_and_body(call(&app, LAN_CLIENT, Some(&token), Method::PUT, "/api/users/marco", user("marco", "Marco-Verde-2026")).await).await;
    assert_eq!((status, body), weak(&["contains_username"]));
    let after: String = sqlx::query_scalar("SELECT password FROM users WHERE username = 'marco'").fetch_one(&app.pool).await.unwrap();
    assert_eq!(before, after, "a refused edit changes nothing");
    // a blank password keeps the old one, whatever the rule
    assert_eq!(call(&app, LAN_CLIENT, Some(&token), Method::PUT, "/api/users/marco", user("marco", "")).await.status(), StatusCode::OK);
    assert_eq!(call(&app, LAN_CLIENT, Some(&token), Method::PUT, "/api/users/marco", user("marco", "Lantern-Quiet-77")).await.status(), StatusCode::OK);
}

#[tokio::test]
async fn the_rule_is_public_to_read_and_admin_only_to_change() {
    let app = TestApp::new("pw-routes").await;
    let defaults = json!({ "enabled": true, "min_length": 12, "min_classes": 3, "block_common": true, "block_username": true });
    let (status, body) = status_and_body(call(&app, LAN_CLIENT, None, Method::GET, "/api/security/password-policy", Value::Null).await).await;
    assert_eq!((status, body), (StatusCode::OK, defaults.clone()));
    assert_eq!(call(&app, LAN_CLIENT, None, Method::GET, "/api/security/self-defense/passwords", Value::Null).await.status(), StatusCode::UNAUTHORIZED);
    let worker = session_with_user(&app.pool, "worker", "Worker").await;
    for method in [Method::GET, Method::PUT] {
        let response = call(&app, LAN_CLIENT, Some(&worker), method, "/api/security/self-defense/passwords", json!({ "enabled": false })).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }
    let token = admin(&app).await;
    let (status, body) = status_and_body(call(&app, LAN_CLIENT, Some(&token), Method::GET, "/api/security/self-defense/passwords", Value::Null).await).await;
    assert_eq!((status, body), (StatusCode::OK, defaults.clone()));
    let invalid = (StatusCode::BAD_REQUEST, json!({ "detail": "invalid_request", "code": "invalid_request", "error": "invalid_request" }));
    for bad in [json!({ "min_length": 7 }), json!({ "min_classes": 5 }), json!({ "enabled": "no" }), json!([])] {
        assert_eq!(set_rule(&app, &token, bad).await, invalid);
    }
    let (status, body) = set_rule(&app, &token, json!({ "min_length": 20, "block_username": false })).await;
    let changed = json!({ "enabled": true, "min_length": 20, "min_classes": 3, "block_common": true, "block_username": false });
    assert_eq!((status, body), (StatusCode::OK, changed.clone()));
    assert_eq!(json_body(call(&app, LAN_CLIENT, None, Method::GET, "/api/security/password-policy", Value::Null).await).await, changed);
    let (status, body) = status_and_body(call(&app, LAN_CLIENT, Some(&token), Method::POST, "/api/users", user("anna", STRONG)).await).await;
    assert_eq!((status, body), weak(&["too_short"]), "the raised minimum applies at once");
}

#[tokio::test]
async fn with_the_switch_off_only_the_old_field_checks_apply() {
    let off = json!({ "enabled": false });
    let app = TestApp::new("pw-off").await;
    // stored directly: an Admin account would count as an installation already set up
    omnia_backend_rust::self_defense_store::save(&app.pool, "passwords", &off).await.unwrap();
    let init = json!({ "language": "it", "install_kind": "private", "first_name": "Anna", "last_name": "Rossi", "username": "admin", "password": "admin123" });
    let init = with_totp(&app, init).await;
    assert_eq!(call(&app, CONSOLE, None, Method::POST, "/api/setup/initialize", coded(&app, init)).await.status(), StatusCode::OK);
    let token = admin(&app).await;
    assert_eq!(call(&app, LAN_CLIENT, Some(&token), Method::POST, "/api/users", user("anna", "anna")).await.status(), StatusCode::OK);
    // the setup form's own minimum (8) is unchanged
    let app = TestApp::new("pw-off-field").await;
    omnia_backend_rust::self_defense_store::save(&app.pool, "passwords", &off).await.unwrap();
    let init = json!({ "language": "it", "install_kind": "private", "first_name": "Anna", "last_name": "Rossi", "username": "admin", "password": "short" });
    assert_eq!(call(&app, CONSOLE, None, Method::POST, "/api/setup/initialize", coded(&app, init)).await.status(), StatusCode::UNPROCESSABLE_ENTITY);
}

// ---------- per-IP request limit ----------

async fn set_limit(app: &TestApp, token: &str, body: Value) -> (StatusCode, Value) {
    status_and_body(call(app, LAN_CLIENT, Some(token), Method::PUT, "/api/security/self-defense/rate-limit", body).await).await
}

/// Requests from `peer` until the first 429 (at most `max`): how many passed, and the refusal.
async fn hammer(app: &TestApp, peer: &str, forwarded: Option<&str>, max: usize) -> (usize, Option<Response>) {
    for passed in 0..max {
        let mut request = Request::get("/api/status").header("user-agent", BROWSER);
        if let Some(ip) = forwarded {
            request = request.header("x-forwarded-for", ip);
        }
        let response = app.from(peer).oneshot(request.body(Body::empty()).unwrap()).await.unwrap();
        if response.status() == StatusCode::TOO_MANY_REQUESTS {
            return (passed, Some(response));
        }
    }
    (max, None)
}

#[tokio::test]
async fn an_address_over_the_limit_gets_429_until_the_next_minute() {
    let app = TestApp::new("rate-limit").await;
    let token = admin(&app).await;
    let (status, body) = status_and_body(call(&app, LAN_CLIENT, Some(&token), Method::GET, "/api/security/self-defense/rate-limit", Value::Null).await).await;
    assert_eq!((status, body), (StatusCode::OK, json!({ "enabled": true, "per_minute": 600 })));
    assert_eq!(set_limit(&app, &token, json!({ "per_minute": 60 })).await, (StatusCode::OK, json!({ "enabled": true, "per_minute": 60 })));

    // 60 per minute; a minute boundary during the loop can let up to 120 through
    let (passed, refusal) = hammer(&app, "10.99.0.50:4000", None, 200).await;
    assert!((60..=120).contains(&passed), "{passed} passed");
    let refusal = refusal.expect("refused over the limit");
    let retry_after: u64 = refusal.headers()["retry-after"].to_str().unwrap().parse().unwrap();
    assert!((1..=60).contains(&retry_after), "{retry_after}");
    assert_eq!(json_body(refusal).await, json!({ "detail": "rate_limited", "code": "rate_limited", "error": "rate_limited" }));
    // other addresses keep their own count; static files are not counted
    assert_eq!(call(&app, LAN_CLIENT, Some(&token), Method::GET, "/api/security/self-defense/rate-limit", Value::Null).await.status(), StatusCode::OK);
    let page = app.from("10.99.0.50:4000").oneshot(Request::get("/login.html").body(Body::empty()).unwrap()).await.unwrap();
    assert_ne!(page.status(), StatusCode::TOO_MANY_REQUESTS);

    // the loopback is never limited, but a client forwarded by a trusted local proxy is; a local
    // process that is not the proxy cannot name another client (OMNIA_TRUSTED_PROXY, security test B1)
    omnia_backend_rust::firewall::set_trusted_proxies("127.0.0.9");
    assert_eq!(hammer(&app, CONSOLE, None, 150).await.0, 150);
    assert_eq!(hammer(&app, CONSOLE, Some("10.99.0.61"), 150).await.0, 150);
    assert!(hammer(&app, "127.0.0.9:4000", Some("10.99.0.60"), 150).await.1.is_some());

    // switched off: nobody is refused
    assert_eq!(set_limit(&app, &token, json!({ "enabled": false })).await, (StatusCode::OK, json!({ "enabled": false, "per_minute": 60 })));
    assert_eq!(hammer(&app, "10.99.0.50:4000", None, 150).await.0, 150);
}

#[tokio::test]
async fn the_limit_settings_are_admin_only_and_validated() {
    let app = TestApp::new("rate-limit-routes").await;
    let worker = session_with_user(&app.pool, "worker", "Worker").await;
    let response = call(&app, LAN_CLIENT, Some(&worker), Method::GET, "/api/security/self-defense/rate-limit", Value::Null).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let token = admin(&app).await;
    let invalid = (StatusCode::BAD_REQUEST, json!({ "detail": "invalid_request", "code": "invalid_request", "error": "invalid_request" }));
    for bad in [json!({ "per_minute": 59 }), json!({ "per_minute": 100_001 }), json!({ "enabled": "off" }), json!(null)] {
        assert_eq!(set_limit(&app, &token, bad).await, invalid);
    }
    // stored: a new app on the same database starts with the saved values
    assert_eq!(set_limit(&app, &token, json!({ "per_minute": 1000 })).await.0, StatusCode::OK);
    let stored: String = sqlx::query_scalar("SELECT value FROM system_settings WHERE key = 'self_defense.rate-limit'").fetch_one(&app.pool).await.unwrap();
    assert_eq!(serde_json::from_str::<Value>(&stored).unwrap(), json!({ "enabled": true, "per_minute": 1000 }));
    let fresh = omnia_backend_rust::app::router(app.ctx.clone());
    let request = Request::get("/api/security/self-defense/rate-limit").header("cookie", format!("omnia_session={token}")).body(Body::empty()).unwrap();
    let response = fresh.layer(axum::extract::connect_info::MockConnectInfo("127.0.0.1:5000".parse::<std::net::SocketAddr>().unwrap())).oneshot(request).await.unwrap();
    assert_eq!(json_body(response).await, json!({ "enabled": true, "per_minute": 1000 }));
}
