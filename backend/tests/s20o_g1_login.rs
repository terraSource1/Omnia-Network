// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 20b-sec-fix, group 1 (security test 2026-11-16): the session token lives only in the
//! HttpOnly cookie (M1: never in the login JSON, never accepted as a Bearer, `Secure` behind an
//! HTTPS proxy, 12 h absolute lifetime, 60 min idle timeout by default), a Bearer user token is
//! refused (B6), verify-password gives one answer for "wrong" and "not an admin" (B5), parallel
//! wrong logins cannot pass the per-address limit (B9) and wrong passwords never lock an account
//! (I6: only an administrator locks one, by hand).

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use common::{json_body, post_json, TestApp};
use omnia_backend_rust::{passwords, sessions};
use serde_json::{json, Value};
use tower::ServiceExt;

const PEER: &str = "[2001:db8::7]:4000";

async fn app(name: &str) -> TestApp {
    common::fake_iptables(true);
    TestApp::new(name).await
}

async fn add_user(app: &TestApp, username: &str, password: &str, role: &str) {
    sqlx::query("INSERT INTO users (username, password, role) VALUES (?, ?, ?)")
        .bind(username)
        .bind(passwords::hash_password(password))
        .bind(role)
        .execute(&app.pool)
        .await
        .unwrap();
}

async fn login_from(app: &TestApp, peer: &str, username: &str, password: &str, proto: Option<&str>) -> Response {
    let mut request = post_json("/api/login", "s20o-g1", &json!({ "username": username, "password": password }).to_string());
    if let Some(proto) = proto {
        request.headers_mut().insert("x-forwarded-proto", proto.parse().unwrap());
    }
    app.from(peer).oneshot(request).await.unwrap()
}

fn set_cookie(response: &Response) -> String {
    response.headers().get("set-cookie").map(|v| v.to_str().unwrap().to_string()).unwrap_or_default()
}

fn session_cookie(response: &Response) -> String {
    let cookie = set_cookie(response);
    let value = cookie.strip_prefix("omnia_session=").and_then(|rest| rest.split(';').next()).unwrap_or_default();
    assert!(!value.is_empty(), "no session cookie in {cookie:?}");
    value.to_string()
}

/// A request with the session in the cookie or as a Bearer.
async fn call(app: &TestApp, method: &str, uri: &str, cookie: Option<&str>, bearer: Option<&str>, body: Option<Value>) -> Response {
    let mut request = Request::builder().method(method).uri(uri).header("content-type", "application/json");
    if let Some(token) = cookie {
        request = request.header("cookie", format!("omnia_session={token}"));
    }
    if let Some(token) = bearer {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let request = request.body(body.map_or_else(Body::empty, |b| Body::from(b.to_string()))).unwrap();
    app.from(PEER).oneshot(request).await.unwrap()
}

#[tokio::test]
async fn the_login_answer_has_no_token_and_the_cookie_is_short_lived() {
    let app = app("g1-no-token").await;
    add_user(&app, "walt", "Walt-Right-Pass-1", "Worker").await;
    let response = login_from(&app, PEER, "walt", "Walt-Right-Pass-1", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let cookie = set_cookie(&response);
    assert!(cookie.contains("; HttpOnly") && cookie.contains("Max-Age=43200") && cookie.contains("SameSite=lax"), "{cookie}");
    assert!(!cookie.contains("Secure"), "plain HTTP: no Secure flag ({cookie})");
    let token = session_cookie(&response);
    let profile = json_body(response).await;
    assert!(profile.get("token").is_none(), "the session token is not readable by scripts: {profile}");
    assert!(!profile.to_string().contains(&token), "{profile}");
    assert_eq!(profile["username"], "walt");

    // the cookie alone opens the session
    assert_eq!(call(&app, "GET", "/api/auth/session", Some(&token), None, None).await.status(), StatusCode::OK);
}

#[tokio::test]
async fn behind_an_https_proxy_the_cookie_is_secure() {
    let app = app("g1-secure").await;
    add_user(&app, "walt", "Walt-Right-Pass-1", "Worker").await;
    let response = login_from(&app, PEER, "walt", "Walt-Right-Pass-1", Some("https")).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(set_cookie(&response).contains("; Secure"), "{}", set_cookie(&response));
    // over HTTPS the cookie has the __Host- prefix (security test 2026-11-17, B16)
    let token = set_cookie(&response).strip_prefix("__Host-omnia_session=").and_then(|rest| rest.split(';').next()).unwrap_or_default().to_string();
    assert!(!token.is_empty(), "{}", set_cookie(&response));
    let logout = Request::post("/api/logout").header("cookie", format!("__Host-omnia_session={token}")).header("x-forwarded-proto", "https").body(Body::empty()).unwrap();
    let response = app.from(PEER).oneshot(logout).await.unwrap();
    assert!(set_cookie(&response).contains("; Secure") && set_cookie(&response).contains("Max-Age=0"), "{}", set_cookie(&response));
}

#[tokio::test]
async fn a_bearer_user_token_is_refused_and_logout_closes_the_cookie_session() {
    let app = app("g1-bearer").await;
    add_user(&app, "walt", "Walt-Right-Pass-1", "Worker").await;
    let token = session_cookie(&login_from(&app, PEER, "walt", "Walt-Right-Pass-1", None).await);

    assert_eq!(call(&app, "GET", "/api/auth/session", None, Some(&token), None).await.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(call(&app, "GET", "/api/it-assets/devices", None, Some(&token), None).await.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(call(&app, "GET", "/api/auth/session", Some(&token), None, None).await.status(), StatusCode::OK);

    assert_eq!(call(&app, "POST", "/api/logout", Some(&token), None, None).await.status(), StatusCode::OK);
    assert_eq!(call(&app, "GET", "/api/auth/session", Some(&token), None, None).await.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_session_older_than_twelve_hours_is_refused_even_when_active() {
    let app = app("g1-absolute").await;
    add_user(&app, "walt", "Walt-Right-Pass-1", "Worker").await;
    let token = session_cookie(&login_from(&app, PEER, "walt", "Walt-Right-Pass-1", None).await);
    sessions::set_idle_minutes(&app.pool, 0).await.unwrap();
    sqlx::query("UPDATE user_sessions SET created_at = created_at - 12 * 3600 + 120").execute(&app.pool).await.unwrap();
    let status = json_body(call(&app, "GET", "/api/auth/session", Some(&token), None, None).await).await;
    let left = status["expires_in_seconds"].as_i64().unwrap();
    assert!((100..=120).contains(&left), "the absolute end is near even without an idle timeout: {status}");

    sqlx::query("UPDATE user_sessions SET created_at = created_at - 130").execute(&app.pool).await.unwrap();
    let response = call(&app, "GET", "/api/it-assets/devices", Some(&token), None, None).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(response.headers().get("x-omnia-session").map(|v| v.to_str().unwrap()), Some("expired"));
    let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM user_sessions").fetch_one(&app.pool).await.unwrap();
    assert_eq!(rows, 0, "the expired session is deleted");
}

#[tokio::test]
async fn sessions_end_after_an_hour_idle_unless_an_admin_chose_otherwise() {
    let app = app("g1-idle").await;
    add_user(&app, "walt", "Walt-Right-Pass-1", "Worker").await;
    let token = session_cookie(&login_from(&app, PEER, "walt", "Walt-Right-Pass-1", None).await);
    let status = json_body(call(&app, "GET", "/api/auth/session", Some(&token), None, None).await).await;
    assert_eq!(status["idle_minutes"], 60, "{status}");
    assert!((3590..=3600).contains(&status["expires_in_seconds"].as_i64().unwrap()), "{status}");

    // an explicit "never" of the administrator is kept; the 12 h limit still holds
    sessions::set_idle_minutes(&app.pool, 0).await.unwrap();
    sqlx::query("UPDATE user_sessions SET last_active = last_active - 3 * 3600").execute(&app.pool).await.unwrap();
    let status = json_body(call(&app, "GET", "/api/auth/session", Some(&token), None, None).await).await;
    assert_eq!(status["idle_minutes"], 0, "{status}");
    assert!((43000..=43200).contains(&status["expires_in_seconds"].as_i64().unwrap()), "{status}");

    // back to the default: three hours idle is too long
    sqlx::query("DELETE FROM system_settings WHERE key = ?").bind(sessions::IDLE_TIMEOUT_KEY).execute(&app.pool).await.unwrap();
    assert_eq!(call(&app, "GET", "/api/it-assets/devices", Some(&token), None, None).await.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn verify_password_gives_one_answer_for_wrong_and_not_admin() {
    let app = app("g1-verify").await;
    add_user(&app, "mara", "Mara-Right-Pass-1", "Manager").await;
    add_user(&app, "walt", "Walt-Right-Pass-1", "Worker").await;
    let worker = session_cookie(&login_from(&app, PEER, "walt", "Walt-Right-Pass-1", None).await);

    let right = call(&app, "POST", "/api/auth/verify-password", Some(&worker), None, Some(json!({ "username": "mara", "password": "Mara-Right-Pass-1" }))).await;
    let (right_status, right_body) = (right.status(), json_body(right).await);
    let wrong = call(&app, "POST", "/api/auth/verify-password", Some(&worker), None, Some(json!({ "username": "mara", "password": "wrong" }))).await;
    let (wrong_status, wrong_body) = (wrong.status(), json_body(wrong).await);
    assert_eq!((right_status, &right_body), (StatusCode::UNAUTHORIZED, &wrong_body), "the right password of a non-admin is not revealed");
    assert_eq!(wrong_status, StatusCode::UNAUTHORIZED);

    // both count against the address: the fifth try is refused
    for _ in 0..2 {
        call(&app, "POST", "/api/auth/verify-password", Some(&worker), None, Some(json!({ "username": "mara", "password": "Mara-Right-Pass-1" }))).await;
    }
    let fifth = call(&app, "POST", "/api/auth/verify-password", Some(&worker), None, Some(json!({ "username": "mara", "password": "Mara-Right-Pass-1" }))).await;
    assert_eq!(fifth.status(), StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_wrong_logins_cannot_pass_the_address_limit() {
    let app = app("g1-parallel").await;
    let peer = "[2001:db8::40]:4000";
    let tries: Vec<_> = (0..40)
        .map(|n| {
            let router = app.from(peer);
            let body = json!({ "username": "nobody", "password": format!("wrong-{n}") }).to_string();
            tokio::spawn(async move { router.oneshot(post_json("/api/login", "s20o-g1", &body)).await.unwrap().status() })
        })
        .collect();
    let mut statuses = Vec::new();
    for task in tries {
        statuses.push(task.await.unwrap());
    }
    let wrong = statuses.iter().filter(|s| **s == StatusCode::UNAUTHORIZED).count();
    let limited = statuses.iter().filter(|s| **s == StatusCode::TOO_MANY_REQUESTS).count();
    assert!(wrong <= 5, "{wrong} passwords checked: {statuses:?}");
    assert_eq!(wrong + limited, 40, "{statuses:?}");
}

#[tokio::test]
async fn a_good_login_gives_its_reserved_attempt_back() {
    let app = app("g1-giveback").await;
    add_user(&app, "walt", "Walt-Right-Pass-1", "Worker").await;
    let peer = "[2001:db8::50]:4000";
    for _ in 0..4 {
        assert_eq!(login_from(&app, peer, "walt", "wrong", None).await.status(), StatusCode::UNAUTHORIZED);
    }
    assert_eq!(login_from(&app, peer, "walt", "Walt-Right-Pass-1", None).await.status(), StatusCode::OK);
    assert_eq!(login_from(&app, peer, "walt", "wrong", None).await.status(), StatusCode::UNAUTHORIZED, "the count started again");
}

#[tokio::test]
async fn wrong_passwords_lock_the_address_never_the_account() {
    let app = app("g1-no-account-lock").await;
    add_user(&app, "alice", "Alice-Right-Pass-1", "Worker").await;
    // twenty wrong passwords from twenty addresses: the account is not locked
    for n in 0..20 {
        let status = login_from(&app, &format!("[2001:db8::1:{n}]:4000"), "alice", "wrong", None).await.status();
        assert_eq!(status, StatusCode::UNAUTHORIZED, "try {n}");
    }
    assert_eq!(login_from(&app, "[2001:db8::2:1]:4000", "alice", "Alice-Right-Pass-1", None).await.status(), StatusCode::OK);
    let locks: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM login_account_locks").fetch_one(&app.pool).await.unwrap();
    assert_eq!(locks, 0);

    // from one address the fifth wrong password locks that address only
    let peer = "[2001:db8::3:1]:4000";
    let mut statuses = Vec::new();
    for _ in 0..6 {
        statuses.push(login_from(&app, peer, "alice", "wrong", None).await.status());
    }
    assert_eq!(statuses[..4], [StatusCode::UNAUTHORIZED; 4]);
    assert_eq!(statuses[4..], [StatusCode::TOO_MANY_REQUESTS; 2]);
    assert_eq!(login_from(&app, "[2001:db8::3:2]:4000", "alice", "Alice-Right-Pass-1", None).await.status(), StatusCode::OK);
}
