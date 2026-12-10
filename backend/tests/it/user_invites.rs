// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Invitations of colleagues (session 4j, `user_invites.rs` and `user_invite_routes.rs`): only an
//! Administrator creates them; the token is stored only as a hash; a link works once and for 48 h;
//! revoked and renewed links are refused (a renewed one without counting as a guess); accepting enforces the password rules and enrols the
//! second factor; every step is in the security audit chain.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use common::{session_with_user, TestApp, LAN_CLIENT};
use omnia_backend_rust::{passwords, totp, two_factor, user_invites};
use serde_json::{json, Value};
use tower::ServiceExt;

const STRONG: &str = "Lanterna-Verde-42";
/// Each test sends its public requests from its own address: the attempt limit is per address.
const GUESSER: &str = "10.99.0.66:51000";

async fn call(app: &TestApp, peer: &str, token: Option<&str>, method: &str, uri: &str, body: Value) -> Response {
    let mut request = Request::builder().method(method).uri(uri).header("content-type", "application/json");
    if let Some(token) = token {
        request = request.header("cookie", format!("omnia_session={token}"));
    }
    let body = if body.is_null() { Body::empty() } else { Body::from(body.to_string()) };
    app.from(peer).oneshot(request.body(body).unwrap()).await.unwrap()
}

async fn status_and_body(response: Response) -> (StatusCode, Value) {
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

async fn admin(app: &TestApp) -> String {
    session_with_user(&app.pool, "boss", "Administrator").await
}

/// Creates an invite as `boss`; returns (id, token).
async fn invite(app: &TestApp, admin: &str, username: &str) -> (i64, String) {
    let body = json!({ "username": username, "origin": "http://omnia.lan:8000" });
    let (status, created) = status_and_body(call(app, LAN_CLIENT, Some(admin), "POST", "/api/user-invites", body).await).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let path = created["link_path"].as_str().unwrap();
    let token = path.strip_prefix("/invite.html#").unwrap().to_string();
    (created["id"].as_i64().unwrap(), token)
}

async fn public(app: &TestApp, peer: &str, what: &str, body: Value) -> (StatusCode, Value) {
    status_and_body(call(app, peer, None, "POST", &format!("/api/invite/{what}"), body).await).await
}

fn code_now(secret_b32: &str) -> String {
    let secret = totp::from_base32(secret_b32).unwrap();
    totp::hotp(&secret, totp::step_at(totp::now_secs()), totp::DIGITS)
}

async fn audit_events(app: &TestApp) -> Vec<String> {
    sqlx::query_scalar("SELECT event FROM security_audit_chain WHERE event LIKE 'user_invite_%' ORDER BY id").fetch_all(&app.pool).await.unwrap()
}

#[tokio::test]
async fn only_an_administrator_creates_lists_and_revokes_invites() {
    let app = TestApp::new("invite-admin-only").await;
    for role in ["Worker", "Manager", "Viewer"] {
        let session = session_with_user(&app.pool, &format!("u-{role}"), role).await;
        for (method, uri) in [("GET", "/api/user-invites"), ("POST", "/api/user-invites"), ("DELETE", "/api/user-invites/1"), ("POST", "/api/user-invites/1/renew")] {
            let response = call(&app, LAN_CLIENT, Some(&session), method, uri, json!({ "username": "x" })).await;
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "{role} {method} {uri}");
        }
    }
    let response = call(&app, LAN_CLIENT, None, "POST", "/api/user-invites", json!({ "username": "x" })).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    let boss = admin(&app).await;
    let (id, _) = invite(&app, &boss, "giulia").await;
    let (status, list) = status_and_body(call(&app, LAN_CLIENT, Some(&boss), "GET", "/api/user-invites", Value::Null).await).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list["ttl_hours"], 48);
    let item = &list["items"][0];
    assert_eq!((item["id"].as_i64(), item["username"].as_str(), item["role"].as_str()), (Some(id), Some("giulia"), Some("Worker")), "the proposed role is Operator (Worker)");
    assert!(item.get("token").is_none() && item.get("token_hash").is_none());
    assert_eq!(item["created_by"], "boss");
    assert_eq!(audit_events(&app).await, ["user_invite_created"]);
}

#[tokio::test]
async fn the_token_is_never_stored_in_clear_and_lasts_48_hours() {
    let app = TestApp::new("invite-hash-only").await;
    let boss = admin(&app).await;
    let (status, created) = status_and_body(call(&app, LAN_CLIENT, Some(&boss), "POST", "/api/user-invites", json!({ "username": "anna", "origin": "http://omnia.lan:8000" })).await).await;
    assert_eq!(status, StatusCode::CREATED);
    let token = created["link_path"].as_str().unwrap().strip_prefix("/invite.html#").unwrap().to_string();
    assert_eq!(created["link"], format!("http://omnia.lan:8000/invite.html#{token}"));
    assert!(created["qr_svg"].as_str().unwrap().contains("<svg"));

    let rows: Vec<(String, String, i64, i64)> =
        sqlx::query_as("SELECT token_hash, username || role || scope || assigned_location || assigned_department || created_by, created_at, expires_at FROM user_invites")
            .fetch_all(&app.pool)
            .await
            .unwrap();
    assert_eq!(rows.len(), 1);
    let (hash, rest, created_at, expires_at) = &rows[0];
    assert_eq!(*hash, user_invites::token_hash(&token));
    assert!(!hash.contains(&token) && !rest.contains(&token));
    assert_eq!(expires_at - created_at, 48 * 3600);
    // nothing in the whole database file holds the token
    let dump: Vec<String> = sqlx::query_scalar("SELECT quote(token_hash) || quote(totp_secret_enc) FROM user_invites").fetch_all(&app.pool).await.unwrap();
    assert!(dump.iter().all(|d| !d.contains(&token)));
}

#[tokio::test]
async fn an_invite_is_accepted_once_with_a_strong_password_and_the_second_factor() {
    let app = TestApp::new("invite-accept").await;
    let boss = admin(&app).await;
    let (_, token) = invite(&app, &boss, "giulia").await;
    let peer = "10.99.0.21:51000";

    let (status, seen) = public(&app, peer, "check", json!({ "token": token })).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!((seen["username"].as_str(), seen["role"].as_str()), (Some("giulia"), Some("Worker")));

    // accepting before the second factor is enrolled
    let (status, refused) = public(&app, peer, "accept", json!({ "token": token, "password": STRONG, "code": "123456" })).await;
    assert_eq!((status, refused["detail"].as_str()), (StatusCode::CONFLICT, Some("no_pending_setup")));

    let (status, setup) = public(&app, peer, "two-factor", json!({ "token": token })).await;
    assert_eq!(status, StatusCode::OK);
    let secret = setup["secret"].as_str().unwrap().to_string();
    let uri = setup["otpauth_uri"].as_str().unwrap();
    assert!(uri.starts_with("otpauth://totp/") && uri.contains("%3Agiulia?"), "{uri}");
    assert!(setup["qr_svg"].as_str().unwrap().contains("<svg"));
    let sealed: String = sqlx::query_scalar("SELECT totp_secret_enc FROM user_invites").fetch_one(&app.pool).await.unwrap();
    assert!(!sealed.contains(&secret), "the enrolling secret is sealed");
    // a reload or a second tab shows the same secret: the QR code already scanned keeps working
    for _ in 0..2 {
        let (status, again) = public(&app, peer, "two-factor", json!({ "token": token })).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(again["secret"].as_str(), Some(secret.as_str()));
    }

    // the password rules of the users form apply
    for weak in ["short", "giulia2024!", "password"] {
        let (status, refused) = public(&app, peer, "accept", json!({ "token": token, "password": weak, "code": code_now(&secret) })).await;
        assert_eq!((status, refused["detail"].as_str()), (StatusCode::BAD_REQUEST, Some("weak_password")), "{weak}");
    }
    let (status, refused) = public(&app, peer, "accept", json!({ "token": token, "password": STRONG, "code": "000000" })).await;
    assert_eq!((status, refused["detail"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_code")));
    let none: Option<String> = sqlx::query_scalar("SELECT username FROM users WHERE username = 'giulia'").fetch_optional(&app.pool).await.unwrap();
    assert!(none.is_none());

    let (status, done) = public(&app, peer, "accept", json!({ "token": token, "password": STRONG, "code": code_now(&secret) })).await;
    assert_eq!(status, StatusCode::OK, "{done}");
    assert_eq!(done["recovery_codes"].as_array().unwrap().len(), totp::RECOVERY_CODES);
    let (stored, role, scope): (String, String, String) =
        sqlx::query_as("SELECT password, role, scope FROM users WHERE username = 'giulia'").fetch_one(&app.pool).await.unwrap();
    assert!(passwords::verify_password(STRONG, &stored));
    assert_eq!((role.as_str(), scope.as_str()), ("Worker", "Global"));
    assert!(two_factor::is_enabled(&app.pool, "giulia").await.unwrap());

    // single use: the same link is refused afterwards, also for a second account
    for what in ["check", "two-factor"] {
        let (status, refused) = public(&app, peer, what, json!({ "token": token })).await;
        assert_eq!((status, refused["detail"].as_str()), (StatusCode::GONE, Some("invite_used")), "{what}");
    }
    let (status, _) = public(&app, peer, "accept", json!({ "token": token, "password": STRONG, "code": code_now(&secret) })).await;
    assert_eq!(status, StatusCode::GONE);
    let accounts: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE LOWER(username) = 'giulia'").fetch_one(&app.pool).await.unwrap();
    assert_eq!(accounts, 1);

    // the new account signs in with its password, then the second factor
    let (status, login) = status_and_body(call(&app, peer, None, "POST", "/api/login", json!({ "username": "giulia", "password": STRONG })).await).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(login["two_factor_required"], true);
    assert_eq!(audit_events(&app).await, ["user_invite_created", "user_invite_accepted"]);
    let (actor, ip, details): (String, String, String) =
        sqlx::query_as("SELECT actor, ip, details FROM security_audit_chain WHERE event = 'user_invite_accepted'").fetch_one(&app.pool).await.unwrap();
    assert_eq!((actor.as_str(), ip.as_str()), ("giulia", "10.99.0.21"));
    assert!(details.contains("from 10.99.0.21"), "{details}");

    // the Administrator sees when and from where the link was used
    let (_, list) = status_and_body(call(&app, LAN_CLIENT, Some(&boss), "GET", "/api/user-invites", Value::Null).await).await;
    let item = &list["items"][0];
    assert_eq!((item["username"].as_str(), item["used_ip"].as_str(), item["expired"].as_bool()), (Some("giulia"), Some("10.99.0.21"), Some(false)));
    assert!(item["used_at"].as_i64().is_some());
}

#[tokio::test]
async fn the_password_is_hashed_only_after_the_code_was_right() {
    let app = TestApp::new("invite-code-first").await;
    let boss = admin(&app).await;
    let (_, token) = invite(&app, &boss, "nina").await;
    let peer = "10.99.0.23:51000";
    let (_, setup) = public(&app, peer, "two-factor", json!({ "token": token })).await;
    let secret = setup["secret"].as_str().unwrap().to_string();
    let Ok(user_invites::Lookup::Valid(found)) = user_invites::lookup(&app.pool, &token, totp::now_secs() as i64).await else {
        panic!("the invite is valid");
    };
    let now = totp::now_secs() as i64;
    // a wrong code is refused before any password hash exists: `accept` needs a verified code
    assert!(matches!(user_invites::verify_code(&app.pool, &found, "000000", now).await.unwrap(), Err(user_invites::AcceptOutcome::WrongCode)));
    let (status, refused) = public(&app, peer, "accept", json!({ "token": token, "password": STRONG, "code": "000000" })).await;
    assert_eq!((status, refused["detail"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_code")));
    let used: Option<i64> = sqlx::query_scalar("SELECT used_at FROM user_invites").fetch_one(&app.pool).await.unwrap();
    assert!(used.is_none(), "a wrong code leaves the invite waiting");

    let Ok(Ok(verified)) = user_invites::verify_code(&app.pool, &found, &code_now(&secret), now).await else {
        panic!("the right code matches");
    };
    let hash = passwords::hash_password(STRONG);
    let outcome = user_invites::accept(&app.pool, &found, &token, &verified, &hash, "10.99.0.23", now).await.unwrap();
    assert!(matches!(outcome, user_invites::AcceptOutcome::Accepted(_)));
    let ip: Option<String> = sqlx::query_scalar("SELECT used_ip FROM user_invites").fetch_one(&app.pool).await.unwrap();
    assert_eq!(ip.as_deref(), Some("10.99.0.23"));
}

#[tokio::test]
async fn an_expired_invite_is_refused_and_can_be_renewed() {
    let app = TestApp::new("invite-expired").await;
    let boss = admin(&app).await;
    let (id, token) = invite(&app, &boss, "marco").await;
    // 48 hours and one second later
    sqlx::query("UPDATE user_invites SET created_at = created_at - 172801, expires_at = expires_at - 172801").execute(&app.pool).await.unwrap();
    for what in ["check", "two-factor"] {
        let (status, refused) = public(&app, GUESSER, what, json!({ "token": token })).await;
        assert_eq!((status, refused["detail"].as_str()), (StatusCode::GONE, Some("invite_expired")), "{what}");
    }
    let (status, _) = public(&app, GUESSER, "accept", json!({ "token": token, "password": STRONG, "code": "123456" })).await;
    assert_eq!(status, StatusCode::GONE);
    let (_, list) = status_and_body(call(&app, LAN_CLIENT, Some(&boss), "GET", "/api/user-invites", Value::Null).await).await;
    assert_eq!(list["items"][0]["expired"], true);

    // renewing hands out a new link; the old one is unknown from then on
    let (status, renewed) = status_and_body(call(&app, LAN_CLIENT, Some(&boss), "POST", &format!("/api/user-invites/{id}/renew"), json!({ "origin": "https://omnia.lan" })).await).await;
    assert_eq!(status, StatusCode::OK);
    let fresh = renewed["link_path"].as_str().unwrap().strip_prefix("/invite.html#").unwrap().to_string();
    let sealed: Option<String> = sqlx::query_scalar("SELECT totp_secret_enc FROM user_invites").fetch_one(&app.pool).await.unwrap();
    assert!(sealed.is_none(), "a renewed invite starts its two-step enrolment again");
    assert_ne!(fresh, token);
    assert_eq!(renewed["link"], format!("https://omnia.lan/invite.html#{fresh}"));
    // the old link says it was replaced and is not a guess: opened again and again, it never locks the address
    for _ in 0..12 {
        let (status, refused) = public(&app, GUESSER, "check", json!({ "token": token })).await;
        assert_eq!((status, refused["detail"].as_str()), (StatusCode::GONE, Some("invite_replaced")));
    }
    let (status, _) = public(&app, GUESSER, "check", json!({ "token": fresh })).await;
    assert_eq!(status, StatusCode::OK);
    let stored: Vec<String> = sqlx::query_scalar("SELECT quote(token_hash) || quote(old_token_hash) FROM user_invites").fetch_all(&app.pool).await.unwrap();
    assert!(stored.iter().all(|row| !row.contains(&token) && !row.contains(&fresh)), "old and new links are stored as hashes only");
    assert_eq!(audit_events(&app).await, ["user_invite_created", "user_invite_renewed"]);
}

#[tokio::test]
async fn a_revoked_invite_is_refused() {
    let app = TestApp::new("invite-revoked").await;
    let boss = admin(&app).await;
    let (id, token) = invite(&app, &boss, "luca").await;
    let (status, _) = status_and_body(call(&app, LAN_CLIENT, Some(&boss), "DELETE", &format!("/api/user-invites/{id}"), Value::Null).await).await;
    assert_eq!(status, StatusCode::OK);
    for what in ["check", "two-factor"] {
        let (status, refused) = public(&app, GUESSER, what, json!({ "token": token })).await;
        assert_eq!((status, refused["detail"].as_str()), (StatusCode::GONE, Some("invite_revoked")), "{what}");
    }
    let (status, _) = public(&app, GUESSER, "accept", json!({ "token": token, "password": STRONG, "code": "123456" })).await;
    assert_eq!(status, StatusCode::GONE);
    // revoked twice, or renewed after the revocation: nothing to act on
    let response = call(&app, LAN_CLIENT, Some(&boss), "DELETE", &format!("/api/user-invites/{id}"), Value::Null).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let response = call(&app, LAN_CLIENT, Some(&boss), "POST", &format!("/api/user-invites/{id}/renew"), Value::Null).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let (_, list) = status_and_body(call(&app, LAN_CLIENT, Some(&boss), "GET", "/api/user-invites", Value::Null).await).await;
    assert_eq!(list["items"], json!([]));
    assert_eq!(audit_events(&app).await, ["user_invite_created", "user_invite_revoked"]);
}

#[tokio::test]
async fn guessing_tokens_is_rate_limited_like_the_login() {
    let app = TestApp::new("invite-guessing").await;
    let mut statuses = Vec::new();
    for n in 0..8 {
        let (status, _) = public(&app, GUESSER, "check", json!({ "token": format!("guess-{n}") })).await;
        statuses.push(status);
    }
    assert_eq!(statuses[0], StatusCode::NOT_FOUND);
    assert!(statuses.iter().any(|s| *s == StatusCode::TOO_MANY_REQUESTS || *s == StatusCode::FORBIDDEN), "{statuses:?}");
    // once locked, even a real link waits
    let boss = admin(&app).await;
    let (_, token) = invite(&app, &boss, "eva").await;
    let (status, _) = public(&app, GUESSER, "check", json!({ "token": token })).await;
    assert!(status == StatusCode::TOO_MANY_REQUESTS || status == StatusCode::FORBIDDEN, "{status}");
}

#[tokio::test]
async fn invites_are_checked_like_the_users_form() {
    let app = TestApp::new("invite-checks").await;
    let boss = admin(&app).await;
    let cases = [
        (json!({ "username": "a b" }), "invalid_username"),
        (json!({ "username": "<b>x</b>" }), "invalid_username"),
        // ASCII only, like the setup: no accents, no look-alike Cyrillic letters
        (json!({ "username": "Jürgen" }), "invalid_username"),
        (json!({ "username": "\u{0430}dmin" }), "invalid_username"),
        (json!({ "username": "pia", "role": "Root" }), "invalid_role"),
        (json!({ "username": "pia", "scope": "Planet" }), "invalid_scope"),
        // a Local user below the admin level needs a site
        (json!({ "username": "pia", "scope": "Local", "assigned_location": "" }), "site_required"),
        // an Administrator only with the caller's own password
        (json!({ "username": "pia", "role": "Administrator" }), "current_password_required"),
    ];
    for (body, id) in cases {
        let (status, refused) = status_and_body(call(&app, LAN_CLIENT, Some(&boss), "POST", "/api/user-invites", body.clone()).await).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(refused["detail"], id, "{body}");
    }
    let (status, _) = status_and_body(call(&app, LAN_CLIENT, Some(&boss), "POST", "/api/user-invites", json!({ "username": "pia", "scope": "Local", "assigned_location": "Hannover" })).await).await;
    assert_eq!(status, StatusCode::CREATED);
    // one waiting invite per name, never for an existing account
    let (status, refused) = status_and_body(call(&app, LAN_CLIENT, Some(&boss), "POST", "/api/user-invites", json!({ "username": "PIA" })).await).await;
    assert_eq!((status, refused["detail"].as_str()), (StatusCode::CONFLICT, Some("invite_pending")));
    let (status, refused) = status_and_body(call(&app, LAN_CLIENT, Some(&boss), "POST", "/api/user-invites", json!({ "username": "Boss" })).await).await;
    assert_eq!((status, refused["detail"].as_str()), (StatusCode::CONFLICT, Some("user_exists")));
}
