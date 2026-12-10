// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Two-factor authentication through the API: enrolment, the second login step, replay and
//! recovery codes, the Admin enrolment requirement, challenge expiry / IP binding, the lockout,
//! disable and the Admin reset.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::{passwords, sessions, totp, two_factor};
use serde_json::{json, Value};
use tower::ServiceExt;

const PASSWORD: &str = "Corr3ct-horse";

async fn call(app: &TestApp, peer: &str, token: Option<&str>, method: &str, uri: &str, body: Value) -> Response {
    let mut request = Request::builder().method(method).uri(uri).header("content-type", "application/json");
    if let Some(token) = token {
        request = request.header("cookie", format!("omnia_session={token}"));
    }
    let body = if body.is_null() { Body::empty() } else { Body::from(body.to_string()) };
    app.from(peer).oneshot(request.body(body).unwrap()).await.unwrap()
}

async fn add_user(app: &TestApp, username: &str, role: &str) {
    sqlx::query("INSERT INTO users (username, password, role) VALUES (?, ?, ?)")
        .bind(username)
        .bind(passwords::hash_password(PASSWORD))
        .bind(role)
        .execute(&app.pool)
        .await
        .unwrap();
}

fn code_now(secret_b32: &str, offset_steps: i64) -> String {
    let secret = totp::from_base32(secret_b32).unwrap();
    let step = totp::step_at(totp::now_secs()) as i64 + offset_steps;
    totp::hotp(&secret, step as u64, totp::DIGITS)
}

/// Enrols `username` through the API; returns (base32 secret, recovery codes).
async fn enrol(app: &TestApp, username: &str, role: &str) -> (String, Vec<String>) {
    let token = sessions::create(&app.pool, username, role, "10.99.0.7").await.unwrap();
    let response = call(app, LAN_CLIENT, Some(&token), "POST", "/api/auth/2fa/setup", Value::Null).await;
    assert_eq!(response.status(), StatusCode::OK);
    let setup = json_body(response).await;
    let secret = setup["secret"].as_str().unwrap().to_string();
    assert!(setup["otpauth_uri"].as_str().unwrap().starts_with("otpauth://totp/"));
    assert!(setup["qr_svg"].as_str().unwrap().starts_with("<?xml") || setup["qr_svg"].as_str().unwrap().contains("<svg"));

    let wrong = code_now(&secret, 5);
    let response = call(app, LAN_CLIENT, Some(&token), "POST", "/api/auth/2fa/enable", json!({ "code": wrong })).await;
    assert_eq!(json_body(response).await, json!({ "detail": "invalid_code" }));
    // the previous step: the current one stays unused for the login tests
    let response = call(app, LAN_CLIENT, Some(&token), "POST", "/api/auth/2fa/enable", json!({ "code": code_now(&secret, -1) })).await;
    assert_eq!(response.status(), StatusCode::OK);
    let enabled = json_body(response).await;
    let codes: Vec<String> = enabled["recovery_codes"].as_array().unwrap().iter().map(|c| c.as_str().unwrap().to_string()).collect();
    assert_eq!(codes.len(), 10);
    sessions::revoke(&app.pool, &token).await.unwrap();
    (secret, codes)
}

async fn password_step(app: &TestApp, peer: &str, username: &str) -> Value {
    password_step_with_cookie(app, peer, username).await.0
}

/// The session token of a `Set-Cookie: omnia_session=...` (the login JSON never carries it).
fn session_cookie(response: &Response) -> Option<String> {
    let cookie = response.headers().get("set-cookie")?.to_str().ok()?;
    cookie.strip_prefix("omnia_session=").and_then(|rest| rest.split(';').next()).map(str::to_string)
}

/// The login answer and the session cookie it set, if any.
async fn password_step_with_cookie(app: &TestApp, peer: &str, username: &str) -> (Value, Option<String>) {
    let response = call(app, peer, None, "POST", "/api/login", json!({ "username": username, "password": PASSWORD })).await;
    assert_eq!(response.status(), StatusCode::OK);
    let token = session_cookie(&response);
    let body = json_body(response).await;
    assert!(body.get("token").is_none(), "the session token is only in the HttpOnly cookie: {body}");
    (body, token)
}

async fn challenge(app: &TestApp, username: &str) -> String {
    let body = password_step(app, LAN_CLIENT, username).await;
    assert_eq!(body["two_factor_required"], json!(true), "{body}");
    assert!(body.get("token").is_none(), "no session before the code");
    body["challenge"].as_str().unwrap().to_string()
}

async fn second_step(app: &TestApp, peer: &str, challenge: &str, code: &str) -> Response {
    call(app, peer, None, "POST", "/api/login/2fa", json!({ "challenge": challenge, "code": code })).await
}

#[test]
fn rfc6238_test_vectors() {
    let secret = b"12345678901234567890";
    for (time, expected) in [(59u64, "94287082"), (1111111109, "07081804"), (1111111111, "14050471"), (1234567890, "89005924"), (2000000000, "69279037")] {
        assert_eq!(totp::hotp(secret, totp::step_at(time), 8), expected);
    }
    assert_eq!(totp::matching_step(secret, "287082", 59), Some(1));
}

#[tokio::test]
async fn login_needs_the_code_and_a_code_cannot_be_replayed() {
    let app = TestApp::new("2fa-login").await;
    add_user(&app, "anna", "Worker").await;
    let (secret, _) = enrol(&app, "anna", "Worker").await;

    let first = challenge(&app, "anna").await;
    let code = code_now(&secret, 0);
    let response = second_step(&app, LAN_CLIENT, &first, &code).await;
    assert_eq!(response.status(), StatusCode::OK);
    let token = session_cookie(&response).expect("session cookie");
    let profile = json_body(response).await;
    assert_eq!(profile["username"], "anna");
    assert!(profile.get("token").is_none(), "{profile}");
    assert_eq!(call(&app, LAN_CLIENT, Some(&token), "GET", "/api/auth/2fa/status", Value::Null).await.status(), StatusCode::OK);

    // the challenge is single-use
    let response = second_step(&app, LAN_CLIENT, &first, &code).await;
    assert_eq!(json_body(response).await, json!({ "detail": "challenge_invalid" }));
    // the same code on a new challenge is a replay
    let second = challenge(&app, "anna").await;
    let response = second_step(&app, LAN_CLIENT, &second, &code).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(json_body(response).await, json!({ "detail": "invalid_code" }));
    // and an older step than the last accepted one too
    let response = second_step(&app, LAN_CLIENT, &second, &code_now(&secret, -1)).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn recovery_codes_work_once() {
    let app = TestApp::new("2fa-recovery").await;
    add_user(&app, "bruno", "Manager").await;
    let (_, codes) = enrol(&app, "bruno", "Manager").await;

    let c = challenge(&app, "bruno").await;
    let response = second_step(&app, LAN_CLIENT, &c, &codes[3].to_lowercase()).await;
    assert_eq!(response.status(), StatusCode::OK);

    let c = challenge(&app, "bruno").await;
    let response = second_step(&app, LAN_CLIENT, &c, &codes[3]).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "a used recovery code");
    let token = sessions::create(&app.pool, "bruno", "Manager", "10.99.0.7").await.unwrap();
    let status = json_body(call(&app, LAN_CLIENT, Some(&token), "GET", "/api/auth/2fa/status", Value::Null).await).await;
    assert_eq!(status["enabled"], json!(true));
    assert_eq!(status["recovery_codes_left"], json!(9));
}

#[tokio::test]
async fn challenge_is_bound_to_the_ip_and_expires() {
    let app = TestApp::new("2fa-challenge").await;
    add_user(&app, "carla", "Worker").await;
    let (secret, _) = enrol(&app, "carla", "Worker").await;

    let c = challenge(&app, "carla").await;
    let response = second_step(&app, "10.99.0.8:40000", &c, &code_now(&secret, 0)).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(json_body(response).await, json!({ "detail": "challenge_invalid" }));

    let old = two_factor::new_challenge("carla", "Worker", "10.99.0.7", totp::now_secs() - two_factor::CHALLENGE_TTL_SECS - 1);
    let response = second_step(&app, LAN_CLIENT, &old, &code_now(&secret, 0)).await;
    assert_eq!(json_body(response).await, json!({ "detail": "challenge_invalid" }));

    // the original challenge still works from its own address
    assert_eq!(second_step(&app, LAN_CLIENT, &c, &code_now(&secret, 0)).await.status(), StatusCode::OK);
}

#[tokio::test]
async fn wrong_codes_hit_the_lockout() {
    let app = TestApp::new("2fa-lockout").await;
    add_user(&app, "dario", "Worker").await;
    let (secret, _) = enrol(&app, "dario", "Worker").await;
    let c = challenge(&app, "dario").await;
    let good = code_now(&secret, 0);
    let wrong = if good == "123456" { "654321" } else { "123456" };
    // the wrong code of the enrolment is the address's first failure: enabling 2FA releases only
    // its own attempt and no longer wipes the address's history (security test 2026-11-17, A2)
    for _ in 0..3 {
        assert_eq!(second_step(&app, LAN_CLIENT, &c, wrong).await.status(), StatusCode::UNAUTHORIZED);
    }
    assert_eq!(second_step(&app, LAN_CLIENT, &c, wrong).await.status(), StatusCode::TOO_MANY_REQUESTS);
    // locked: neither the right code nor the password get through
    assert_eq!(second_step(&app, LAN_CLIENT, &c, &good).await.status(), StatusCode::TOO_MANY_REQUESTS);
    let response = call(&app, LAN_CLIENT, None, "POST", "/api/login", json!({ "username": "dario", "password": PASSWORD })).await;
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn admins_without_2fa_are_blocked_until_they_enrol() {
    let app = TestApp::new("2fa-admin").await;
    two_factor::set_admin_required(&app.pool, true).await.unwrap();
    add_user(&app, "boss", "Administrator").await;
    add_user(&app, "worker", "Worker").await;

    let (profile, admin) = password_step_with_cookie(&app, LAN_CLIENT, "boss").await;
    assert_eq!(profile["two_factor_setup_required"], json!(true));
    let admin = admin.expect("session cookie");
    for (method, uri, body) in [
        ("GET", "/api/settings/session-timeout", Value::Null),
        ("GET", "/api/users", Value::Null),
        ("PUT", "/api/auth/2fa/policy", json!({ "admin_required": false })),
        ("POST", "/api/auth/2fa/reset", json!({ "username": "worker" })),
    ] {
        let response = call(&app, LAN_CLIENT, Some(&admin), method, uri, body).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{method} {uri}");
        assert_eq!(json_body(response).await, json!({ "detail": "two_factor_required" }));
    }
    let status = json_body(call(&app, LAN_CLIENT, Some(&admin), "GET", "/api/auth/2fa/status", Value::Null).await).await;
    assert_eq!(status, json!({ "enabled": false, "recovery_codes_left": 0, "required": true, "admin_required": true }));
    assert_eq!(call(&app, LAN_CLIENT, Some(&admin), "GET", "/api/auth/session", Value::Null).await.status(), StatusCode::OK);

    // other roles are not affected
    let (worker, worker_token) = password_step_with_cookie(&app, LAN_CLIENT, "worker").await;
    assert!(worker.get("two_factor_setup_required").is_none());
    let response = call(&app, LAN_CLIENT, worker_token.as_deref(), "GET", "/api/settings/session-timeout", Value::Null).await;
    assert_eq!(response.status(), StatusCode::OK);

    // enrolling from the same session opens everything
    let setup = json_body(call(&app, LAN_CLIENT, Some(&admin), "POST", "/api/auth/2fa/setup", Value::Null).await).await;
    let secret = setup["secret"].as_str().unwrap();
    let response = call(&app, LAN_CLIENT, Some(&admin), "POST", "/api/auth/2fa/enable", json!({ "code": code_now(secret, 0) })).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(call(&app, LAN_CLIENT, Some(&admin), "GET", "/api/settings/session-timeout", Value::Null).await.status(), StatusCode::OK);
    // a second setup while enabled is refused
    let response = call(&app, LAN_CLIENT, Some(&admin), "POST", "/api/auth/2fa/setup", Value::Null).await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    // while the policy holds, an Admin cannot switch 2FA off for themselves
    let response = call(&app, LAN_CLIENT, Some(&admin), "POST", "/api/auth/2fa/disable", json!({ "password": PASSWORD, "code": code_now(secret, 1) })).await;
    assert_eq!(json_body(response).await, json!({ "detail": "two_factor_required_for_admins" }));
}

#[tokio::test]
async fn policy_switch_and_admin_reset() {
    let app = TestApp::new("2fa-policy").await;
    add_user(&app, "boss", "Administrator").await;
    add_user(&app, "eva", "Worker").await;
    let (_, _) = enrol(&app, "eva", "Worker").await;
    let admin = sessions::create(&app.pool, "boss", "Administrator", "10.99.0.7").await.unwrap();
    let worker = sessions::create(&app.pool, "eva", "Worker", "10.99.0.7").await.unwrap();

    assert_eq!(json_body(call(&app, LAN_CLIENT, Some(&worker), "GET", "/api/auth/2fa/policy", Value::Null).await).await, json!({ "admin_required": false }));
    let response = call(&app, LAN_CLIENT, Some(&worker), "PUT", "/api/auth/2fa/policy", json!({ "admin_required": true })).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let response = call(&app, LAN_CLIENT, Some(&admin), "PUT", "/api/auth/2fa/policy", json!({ "admin_required": "x" })).await;
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let response = call(&app, LAN_CLIENT, Some(&admin), "PUT", "/api/auth/2fa/policy", json!({ "admin_required": true })).await;
    assert_eq!(json_body(response).await, json!({ "admin_required": true }));
    assert!(two_factor::admin_required(&app.pool).await.unwrap());
    two_factor::set_admin_required(&app.pool, false).await.unwrap();

    // reset: Admin only, never one's own, unknown users are 404
    let response = call(&app, LAN_CLIENT, Some(&worker), "POST", "/api/auth/2fa/reset", json!({ "username": "eva" })).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let response = call(&app, LAN_CLIENT, Some(&admin), "POST", "/api/auth/2fa/reset", json!({ "username": "BOSS" })).await;
    assert_eq!(json_body(response).await, json!({ "detail": "use_disable_for_own_account" }));
    let response = call(&app, LAN_CLIENT, Some(&admin), "POST", "/api/auth/2fa/reset", json!({ "username": "nobody" })).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let response = call(&app, LAN_CLIENT, Some(&admin), "POST", "/api/auth/2fa/reset", json!({ "username": "eva" })).await;
    assert_eq!(json_body(response).await, json!({ "reset": true, "username": "eva" }));
    assert!(!two_factor::is_enabled(&app.pool, "eva").await.unwrap());
    // without 2FA the password is enough again
    assert!(password_step_with_cookie(&app, LAN_CLIENT, "eva").await.1.is_some());
}

#[tokio::test]
async fn disable_needs_password_and_code() {
    let app = TestApp::new("2fa-disable").await;
    add_user(&app, "fabio", "Worker").await;
    let (secret, codes) = enrol(&app, "fabio", "Worker").await;
    let token = sessions::create(&app.pool, "fabio", "Worker", "10.99.0.7").await.unwrap();

    let response = call(&app, LAN_CLIENT, Some(&token), "POST", "/api/auth/2fa/disable", json!({ "password": "wrong", "code": code_now(&secret, 0) })).await;
    assert_eq!(json_body(response).await, json!({ "detail": "invalid_credentials" }));
    let response = call(&app, LAN_CLIENT, Some(&token), "POST", "/api/auth/2fa/disable", json!({ "password": PASSWORD, "code": "111111" })).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(two_factor::is_enabled(&app.pool, "fabio").await.unwrap());
    let response = call(&app, LAN_CLIENT, Some(&token), "POST", "/api/auth/2fa/disable", json!({ "password": PASSWORD, "code": codes[0] })).await;
    assert_eq!(json_body(response).await, json!({ "enabled": false }));
    assert!(!two_factor::is_enabled(&app.pool, "fabio").await.unwrap());
    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM user_totp_recovery WHERE username = 'fabio'").fetch_one(&app.pool).await.unwrap();
    assert_eq!(left, 0);
}
