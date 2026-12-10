// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 2c, group 1 (security test 2026-11-17): a good login of one account never clears the
//! failed attempts of another from the same address (A2), every password or code check takes its
//! attempt before it runs, so parallel bursts cannot pass the limits (M4: own password change,
//! 2FA login step, 2FA disable, rescue key), only one first-run setup can win (B14), acting on an
//! Administrator needs the actor's own password and the last unlocked Administrator cannot be
//! locked (B15), the rescue reset unlocks the account it resets, and a ban born behind a trusted
//! proxy never reaches the host firewall after a restart (B10).

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use common::{json_body, post_json, TestApp, LAN_CLIENT};
use omnia_backend_rust::{login_defense, passwords, sessions, totp, two_factor};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::OnceLock;
use tower::ServiceExt;

const PASSWORD: &str = "Corr3ct-Horse-Battery";

/// A fake iptables that logs its calls (never the real firewall), for the whole binary.
fn fake_iptables() -> PathBuf {
    static LOG: OnceLock<PathBuf> = OnceLock::new();
    LOG.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("omnia-s20t-g1-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("calls.log");
        let script = dir.join("iptables");
        std::fs::write(&script, format!("#!/bin/sh\n[ \"$1\" = -w ] && shift\necho \"$*\" >> '{}'\ncase \"$1\" in -C) exit 1;; esac\nexit 0\n", log.display())).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::env::set_var(omnia_backend_rust::host_firewall::IPTABLES_ENV, &script);
        std::env::set_var("OMNIA_TESTING", "1");
        log
    })
    .clone()
}

fn firewall_calls(ip: &str) -> Vec<String> {
    std::fs::read_to_string(fake_iptables()).unwrap_or_default().lines().filter(|l| l.contains(&format!(" {ip} "))).map(str::to_string).collect()
}

async fn app(name: &str) -> TestApp {
    fake_iptables();
    let app = TestApp::new(name).await;
    sqlx::query("CREATE TABLE Quarantined_Devices (mac_address TEXT, ip_address TEXT)").execute(&app.pool).await.unwrap();
    // Omnia may write its own chain (0.3.0 `own_chain`)
    sqlx::query("INSERT OR REPLACE INTO system_settings (key, value) VALUES ('host_firewall_mode', 'own_chain')").execute(&app.pool).await.unwrap();
    app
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

async fn call(app: &TestApp, peer: &str, token: Option<&str>, method: &str, uri: &str, body: Value) -> Response {
    let mut request = Request::builder().method(method).uri(uri).header("content-type", "application/json");
    if let Some(token) = token {
        request = request.header("cookie", format!("omnia_session={token}"));
    }
    let body = if body.is_null() { Body::empty() } else { Body::from(body.to_string()) };
    app.from(peer).oneshot(request.body(body).unwrap()).await.unwrap()
}

async fn login(app: &TestApp, peer: &str, username: &str, password: &str) -> StatusCode {
    call(app, peer, None, "POST", "/api/login", json!({ "username": username, "password": password })).await.status()
}

/// Sends `count` copies of one request at once; the statuses.
async fn burst(app: &TestApp, peer: &str, token: Option<&str>, uri: &str, body: Value, count: usize) -> Vec<StatusCode> {
    let tasks: Vec<_> = (0..count)
        .map(|_| {
            let router = app.from(peer);
            let mut request = Request::post(uri).header("content-type", "application/json");
            if let Some(token) = token {
                request = request.header("cookie", format!("omnia_session={token}"));
            }
            let request = request.body(Body::from(body.to_string())).unwrap();
            tokio::spawn(async move { router.oneshot(request).await.unwrap().status() })
        })
        .collect();
    let mut statuses = Vec::new();
    for task in tasks {
        statuses.push(task.await.unwrap());
    }
    statuses
}

fn count(statuses: &[StatusCode], status: StatusCode) -> usize {
    statuses.iter().filter(|s| **s == status).count()
}

// ------------------------------------------------------------------------------------- A2

#[tokio::test]
async fn a_good_login_of_another_account_never_clears_the_guesses() {
    let app = app("s20t-a2").await;
    add_user(&app, "boss", "Administrator").await;
    add_user(&app, "vera", "Viewer").await;
    let peer = "203.0.113.80:4000";
    // the reproduction of the report: guesses at the administrator, a good login of one's own in between
    let mut statuses = Vec::new();
    for _ in 0..3 {
        for _ in 0..2 {
            statuses.push(login(&app, peer, "boss", "guess").await);
        }
        statuses.push(login(&app, peer, "vera", PASSWORD).await);
    }
    assert_eq!(&statuses[..2], [StatusCode::UNAUTHORIZED; 2]);
    assert_eq!(statuses[2], StatusCode::OK);
    assert_eq!(&statuses[3..5], [StatusCode::UNAUTHORIZED, StatusCode::UNAUTHORIZED]);
    assert_eq!(statuses[5], StatusCode::OK, "four guesses so far, the address is not locked yet");
    assert_eq!(statuses[6], StatusCode::TOO_MANY_REQUESTS, "the fifth guess locks the address: {statuses:?}");
    assert_eq!(login(&app, peer, "vera", PASSWORD).await, StatusCode::TOO_MANY_REQUESTS, "and no good login lifts the lock");
}

#[tokio::test]
async fn the_ban_counter_is_not_cleared_by_another_account() {
    let app = app("s20t-a2-ban").await;
    add_user(&app, "vera", "Viewer").await;
    let token = common::session_with_user(&app.pool, "chief", "Administrator").await;
    let saved = call(&app, LAN_CLIENT, Some(&token), "PUT", "/api/security/self-defense/login", json!({ "ban_after_failures": 3 })).await;
    assert_eq!(saved.status(), StatusCode::OK);
    let peer = "203.0.113.81:4000";
    assert_eq!(login(&app, peer, "boss", "guess").await, StatusCode::UNAUTHORIZED);
    assert_eq!(login(&app, peer, "boss", "guess").await, StatusCode::UNAUTHORIZED);
    assert_eq!(login(&app, peer, "vera", PASSWORD).await, StatusCode::OK);
    assert_eq!(login(&app, peer, "boss", "guess").await, StatusCode::FORBIDDEN, "the third failure bans, the viewer's login cleared nothing");
}

#[tokio::test]
async fn a_good_login_still_forgets_its_own_typos() {
    let app = app("s20t-a2-own").await;
    add_user(&app, "vera", "Viewer").await;
    let peer = "203.0.113.82:4000";
    for _ in 0..4 {
        assert_eq!(login(&app, peer, "Vera", "typo").await, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(login(&app, peer, "vera", PASSWORD).await, StatusCode::OK);
    for _ in 0..4 {
        assert_eq!(login(&app, peer, "vera", "typo").await, StatusCode::UNAUTHORIZED, "the count started again for vera");
    }
}

// ------------------------------------------------------------------------------------- M4, M6

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_burst_of_own_password_changes_checks_at_most_five() {
    let app = app("s20t-m4-pw").await;
    add_user(&app, "vera", "Viewer").await;
    let token = sessions::create(&app.pool, "vera", "Viewer", "203.0.113.83").await.unwrap();
    let body = json!({ "current_password": "guess", "new_password": "Brand-New-Pass-77" });
    let statuses = burst(&app, "203.0.113.83:4000", Some(&token), "/api/auth/me/password", body, 40).await;
    let checked = count(&statuses, StatusCode::BAD_REQUEST);
    assert!(checked <= 5, "{checked} passwords checked: {statuses:?}");
    assert_eq!(checked + count(&statuses, StatusCode::TOO_MANY_REQUESTS), 40, "{statuses:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_burst_of_2fa_disables_checks_at_most_five() {
    let app = app("s20t-m4-disable").await;
    add_user(&app, "vera", "Viewer").await;
    let token = sessions::create(&app.pool, "vera", "Viewer", "203.0.113.84").await.unwrap();
    let statuses = burst(&app, "203.0.113.84:4000", Some(&token), "/api/auth/2fa/disable", json!({ "password": "guess", "code": "123456" }), 40).await;
    let checked = count(&statuses, StatusCode::UNAUTHORIZED);
    assert!(checked <= 5, "{checked} passwords checked: {statuses:?}");
    assert_eq!(checked + count(&statuses, StatusCode::TOO_MANY_REQUESTS), 40, "{statuses:?}");
}

fn code_now(secret_b32: &str, offset_steps: i64) -> String {
    let secret = totp::from_base32(secret_b32).unwrap();
    let step = totp::step_at(totp::now_secs()) as i64 + offset_steps;
    totp::hotp(&secret, step as u64, totp::DIGITS)
}

async fn enrol(app: &TestApp, username: &str, role: &str) -> String {
    let token = sessions::create(&app.pool, username, role, "10.99.0.7").await.unwrap();
    let setup = json_body(call(app, LAN_CLIENT, Some(&token), "POST", "/api/auth/2fa/setup", Value::Null).await).await;
    let secret = setup["secret"].as_str().unwrap().to_string();
    let enabled = call(app, LAN_CLIENT, Some(&token), "POST", "/api/auth/2fa/enable", json!({ "code": code_now(&secret, -1) })).await;
    assert_eq!(enabled.status(), StatusCode::OK);
    sessions::revoke(&app.pool, &token).await.unwrap();
    secret
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_burst_of_codes_on_one_challenge_checks_at_most_five() {
    let app = app("s20t-m4-2fa").await;
    add_user(&app, "anna", "Worker").await;
    let secret = enrol(&app, "anna", "Worker").await;
    let peer = "203.0.113.85:4000";
    let answer = json_body(call(&app, peer, None, "POST", "/api/login", json!({ "username": "anna", "password": PASSWORD })).await).await;
    let challenge = answer["challenge"].as_str().unwrap().to_string();
    let tasks: Vec<_> = (0..100)
        .map(|n| {
            let router = app.from(peer);
            let body = json!({ "challenge": challenge, "code": format!("{:06}", n) }).to_string();
            tokio::spawn(async move {
                let response = router.oneshot(post_json("/api/login/2fa", "s20t-g1", &body)).await.unwrap();
                json_body(response).await["detail"].as_str().unwrap_or_default().to_string()
            })
        })
        .collect();
    let mut details = Vec::new();
    for task in tasks {
        details.push(task.await.unwrap());
    }
    // "invalid_code" is a code that was checked; the rest were refused before any check
    let checked = details.iter().filter(|d| *d == "invalid_code").count();
    assert!(checked <= 5, "{checked} codes checked on one challenge: {details:?}");
    // the right code no longer opens the challenge
    let late = call(&app, peer, None, "POST", "/api/login/2fa", json!({ "challenge": challenge, "code": code_now(&secret, 0) })).await;
    assert_ne!(late.status(), StatusCode::OK);
    assert_eq!(two_factor::CHALLENGE_MAX_ATTEMPTS, 5);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_burst_of_rescue_keys_checks_at_most_five() {
    let app = app("s20t-m4-rescue").await;
    add_user(&app, "boss", "Administrator").await;
    sqlx::query("INSERT INTO system_settings (key, value) VALUES ('recovery_key_hash', ?)")
        .bind(passwords::hash_password("OMNIA-RESCUE-AAAA-BBBB-CCCC-DDDD"))
        .execute(&app.pool)
        .await
        .unwrap();
    let body = json!({ "username": "boss", "rescue_key": "OMNIA-RESCUE-0000-0000-0000-0000", "new_password": "Whatever-New-123" });
    let statuses = burst(&app, "203.0.113.87:4000", None, "/api/setup/rescue-reset", body, 40).await;
    let checked = count(&statuses, StatusCode::UNAUTHORIZED);
    assert!(checked <= 5, "{checked} keys checked: {statuses:?}");
    assert_eq!(checked + count(&statuses, StatusCode::TOO_MANY_REQUESTS), 40, "{statuses:?}");
}

// ------------------------------------------------------------------------------------- B14

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_setups_create_one_administrator() {
    let app = app("s20t-b14").await;
    // the console needs the installation code like any computer (ADR 0001, section 8)
    const SETUP_CODE: &str = "0123456789ABCDEF";
    std::fs::write(app.root.join("data/setup_code.txt"), SETUP_CODE).unwrap();
    // each setup with its own two-step verification (session 4j), asked before the race
    let mut codes = Vec::new();
    for n in 0..6 {
        let ask = Request::post("/api/setup/two-factor").header("content-type", "application/json").header("host", "127.0.0.1:8000");
        let ask = ask.body(Body::from(json!({ "username": format!("admin{n}"), "setup_code": SETUP_CODE }).to_string())).unwrap();
        let data = json_body(app.from("127.0.0.1:4000").oneshot(ask).await.unwrap()).await;
        let secret = omnia_backend_rust::totp::from_base32(data["secret"].as_str().unwrap()).unwrap();
        let code = omnia_backend_rust::totp::hotp(&secret, omnia_backend_rust::totp::step_at(omnia_backend_rust::totp::now_secs()), 6);
        codes.push((data["enrolment"].as_str().unwrap().to_string(), code));
    }
    let tasks: Vec<_> = (0..6)
        .map(|n| {
            let router = app.from("127.0.0.1:4000");
            let body = json!({ "language": "en", "install_kind": "private", "first_name": "Anna", "last_name": "Rossi",
                               "username": format!("admin{n}"), "password": "First-Pass-Long-1",
                               "totp_enrolment": codes[n].0, "totp_code": codes[n].1, "setup_code": SETUP_CODE });
            tokio::spawn(async move {
                let request = Request::post("/api/setup/initialize").header("content-type", "application/json").header("host", "127.0.0.1:8000");
                router.oneshot(request.body(Body::from(body.to_string())).unwrap()).await.unwrap().status()
            })
        })
        .collect();
    let mut statuses = Vec::new();
    for task in tasks {
        statuses.push(task.await.unwrap());
    }
    assert_eq!(count(&statuses, StatusCode::OK), 1, "{statuses:?}");
    assert_eq!(count(&statuses, StatusCode::FORBIDDEN), 5, "the others find the system sealed: {statuses:?}");
    let admins: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE role = 'Administrator'").fetch_one(&app.pool).await.unwrap();
    assert_eq!(admins, 1);
}

// ------------------------------------------------------------------------------------- B15

async fn session_of(app: &TestApp, username: &str, role: &str) -> String {
    sessions::create(&app.pool, username, role, "10.99.0.7").await.unwrap()
}

#[tokio::test]
async fn locking_an_administrator_needs_the_actors_own_password() {
    let app = app("s20t-b15-lock").await;
    add_user(&app, "boss", "Administrator").await;
    add_user(&app, "second", "Administrator").await;
    add_user(&app, "itm", "IT Manager").await;
    add_user(&app, "walt", "Worker").await;
    let itm = session_of(&app, "itm", "IT Manager").await;
    let uri = "/api/security/self-defense/locked-accounts/second";

    let refused = call(&app, LAN_CLIENT, Some(&itm), "POST", uri, Value::Null).await;
    assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(refused).await["code"], "current_password_required");
    let wrong = call(&app, LAN_CLIENT, Some(&itm), "POST", uri, json!({ "current_password": "guess" })).await;
    assert_eq!(json_body(wrong).await["code"], "current_password_wrong");
    assert!(app.ctx.login_defense.locked_for("second").is_none());
    let done = call(&app, LAN_CLIENT, Some(&itm), "POST", uri, json!({ "current_password": PASSWORD })).await;
    assert_eq!(json_body(done).await, json!({ "status": "locked" }));

    // a Worker is locked as before, without a password
    let worker = call(&app, LAN_CLIENT, Some(&itm), "POST", "/api/security/self-defense/locked-accounts/walt", Value::Null).await;
    assert_eq!(worker.status(), StatusCode::OK);

    // the last unlocked Administrator is never locked, even with the right password
    let last = call(&app, LAN_CLIENT, Some(&itm), "POST", "/api/security/self-defense/locked-accounts/BOSS", json!({ "current_password": PASSWORD })).await;
    assert_eq!(last.status(), StatusCode::CONFLICT);
    assert_eq!(json_body(last).await["code"], "last_admin");
    assert!(app.ctx.login_defense.locked_for("boss").is_none());

    // unlocking an Administrator needs the password too
    let refused = call(&app, LAN_CLIENT, Some(&itm), "DELETE", uri, Value::Null).await;
    assert_eq!(json_body(refused).await["code"], "current_password_required");
    let done = call(&app, LAN_CLIENT, Some(&itm), "DELETE", uri, json!({ "current_password": PASSWORD })).await;
    assert_eq!(json_body(done).await, json!({ "status": "removed" }));

    // the local console is not trusted on its own: it must log in
    let console = call(&app, "127.0.0.1:4000", None, "POST", uri, json!({ "current_password": PASSWORD })).await;
    assert_eq!(console.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_administrators_cannot_lock_each_other_at_once() {
    let app = app("s20t-b15-mutual").await;
    add_user(&app, "anna", "Administrator").await;
    add_user(&app, "bruno", "Administrator").await;
    let anna = session_of(&app, "anna", "Administrator").await;
    let bruno = session_of(&app, "bruno", "Administrator").await;
    let one = {
        let router = app.from(LAN_CLIENT);
        let request = Request::post("/api/security/self-defense/locked-accounts/bruno")
            .header("content-type", "application/json")
            .header("cookie", format!("omnia_session={anna}"))
            .body(Body::from(json!({ "current_password": PASSWORD }).to_string()))
            .unwrap();
        tokio::spawn(async move { router.oneshot(request).await.unwrap().status() })
    };
    let two = {
        let router = app.from("10.99.0.8:5000");
        let request = Request::post("/api/security/self-defense/locked-accounts/anna")
            .header("content-type", "application/json")
            .header("cookie", format!("omnia_session={bruno}"))
            .body(Body::from(json!({ "current_password": PASSWORD }).to_string()))
            .unwrap();
        tokio::spawn(async move { router.oneshot(request).await.unwrap().status() })
    };
    let statuses = [one.await.unwrap(), two.await.unwrap()];
    let locked = ["anna", "bruno"].iter().filter(|u| app.ctx.login_defense.locked_for(u).is_some()).count();
    assert_eq!(locked, 1, "one Administrator stays able to log in: {statuses:?}");
}

#[tokio::test]
async fn resetting_an_administrators_second_factor_needs_the_actors_password() {
    let app = app("s20t-b15-2fa").await;
    add_user(&app, "boss", "Administrator").await;
    add_user(&app, "second", "Administrator").await;
    add_user(&app, "eva", "Worker").await;
    add_user(&app, "itm", "IT Manager").await;
    enrol(&app, "second", "Administrator").await;
    enrol(&app, "eva", "Worker").await;
    let itm = session_of(&app, "itm", "IT Manager").await;

    let refused = call(&app, LAN_CLIENT, Some(&itm), "POST", "/api/auth/2fa/reset", json!({ "username": "second" })).await;
    assert_eq!(json_body(refused).await["code"], "current_password_required");
    let wrong = call(&app, LAN_CLIENT, Some(&itm), "POST", "/api/auth/2fa/reset", json!({ "username": "second", "current_password": "guess" })).await;
    assert_eq!(json_body(wrong).await["code"], "current_password_wrong");
    assert!(two_factor::is_enabled(&app.pool, "second").await.unwrap());
    let done = call(&app, LAN_CLIENT, Some(&itm), "POST", "/api/auth/2fa/reset", json!({ "username": "second", "current_password": PASSWORD })).await;
    assert_eq!(json_body(done).await, json!({ "reset": true, "username": "second" }));
    // a Worker's needs no password, as before
    let worker = call(&app, LAN_CLIENT, Some(&itm), "POST", "/api/auth/2fa/reset", json!({ "username": "eva" })).await;
    assert_eq!(json_body(worker).await, json!({ "reset": true, "username": "eva" }));
}

#[tokio::test]
async fn wrong_own_passwords_count_against_the_address() {
    let app = app("s20t-b15-count").await;
    add_user(&app, "boss", "Administrator").await;
    add_user(&app, "second", "Administrator").await;
    let boss = session_of(&app, "boss", "Administrator").await;
    let uri = "/api/security/self-defense/locked-accounts/second";
    let mut statuses = Vec::new();
    for _ in 0..6 {
        statuses.push(call(&app, LAN_CLIENT, Some(&boss), "POST", uri, json!({ "current_password": "guess" })).await.status());
    }
    assert_eq!(&statuses[..4], [StatusCode::BAD_REQUEST; 4]);
    assert_eq!(&statuses[4..], [StatusCode::TOO_MANY_REQUESTS; 2], "{statuses:?}");
}

#[tokio::test]
async fn the_rescue_reset_unlocks_the_account_it_resets() {
    let app = app("s20t-b15-rescue").await;
    add_user(&app, "boss", "Administrator").await;
    add_user(&app, "second", "Administrator").await;
    sqlx::query("INSERT INTO system_settings (key, value) VALUES ('recovery_key_hash', ?)")
        .bind(passwords::hash_password("OMNIA-RESCUE-AAAA-BBBB-CCCC-DDDD"))
        .execute(&app.pool)
        .await
        .unwrap();
    let second = session_of(&app, "second", "Administrator").await;
    let locked = call(&app, LAN_CLIENT, Some(&second), "POST", "/api/security/self-defense/locked-accounts/boss", json!({ "current_password": PASSWORD })).await;
    assert_eq!(locked.status(), StatusCode::OK);
    assert_eq!(login(&app, "203.0.113.88:4000", "boss", PASSWORD).await, StatusCode::TOO_MANY_REQUESTS);

    let body = json!({ "username": "boss", "rescue_key": "OMNIA-RESCUE-AAAA-BBBB-CCCC-DDDD", "new_password": "Recovered-Pass-99" });
    let reset = call(&app, "203.0.113.88:4000", None, "POST", "/api/setup/rescue-reset", body).await;
    assert_eq!(reset.status(), StatusCode::OK);
    assert!(app.ctx.login_defense.locked_for("boss").is_none());
    assert_eq!(login(&app, "203.0.113.88:4000", "boss", "Recovered-Pass-99").await, StatusCode::OK);
}

#[tokio::test]
async fn reset_admin_unlocks_and_a_running_server_forgets_the_lock() {
    let app = app("s20t-b15-cli").await;
    add_user(&app, "boss", "Administrator").await;
    add_user(&app, "second", "Administrator").await;
    login_defense::lock_account_by_admin(&app.ctx, "boss", "second", "").await.unwrap();
    assert!(app.ctx.login_defense.locked_for("boss").is_some());
    omnia_backend_rust::reset_admin::reset_or_create_admin(&app.pool, "boss", "Recovered-Pass-99", false).await.unwrap();
    login_defense::sweep(&app.ctx, omnia_backend_rust::util_time::now_secs()).await;
    assert!(app.ctx.login_defense.locked_for("boss").is_none());
}

// ------------------------------------------------------------------------------------- B10

// drives the Linux iptables backend through a fake script (macOS uses pf, Windows netsh)
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_ban_born_behind_a_proxy_stays_out_of_the_firewall_after_a_restart() {
    let app = app("s20t-b10").await;
    // as the ban code stores them: one from the header (a trusted proxy was configured), one not
    let until = omnia_backend_rust::util_time::now_secs() + 3600.0;
    for (ip, from_header) in [("198.51.100.91", true), ("198.51.100.92", false)] {
        sqlx::query("INSERT INTO login_bans (ip, reason, since, until, firewall, from_header) VALUES (?, 'failed_logins', 0, ?, 0, ?)")
            .bind(ip)
            .bind(until)
            .bind(from_header)
            .execute(&app.pool)
            .await
            .unwrap();
    }
    login_defense::restore_firewall(&app.ctx, omnia_backend_rust::util_time::now_secs()).await;
    assert!(firewall_calls("198.51.100.91").is_empty(), "{:?}", firewall_calls("198.51.100.91"));
    assert!(firewall_calls("198.51.100.92").iter().any(|c| c == "-I OMNIA-INPUT -s 198.51.100.92 -j DROP"));
}

// drives the Linux iptables backend through a fake script (macOS uses pf, Windows netsh)
#[cfg(target_os = "linux")]
#[tokio::test]
async fn bans_stored_before_the_flag_are_kept_out_of_the_firewall() {
    let app = app("s20t-b10-old").await;
    // a table of an older version, with a ban whose origin is unknown
    sqlx::query("DROP TABLE login_bans").execute(&app.pool).await.unwrap();
    sqlx::query("CREATE TABLE login_bans (ip TEXT PRIMARY KEY, reason TEXT NOT NULL, since REAL NOT NULL, until REAL NOT NULL, firewall INTEGER NOT NULL DEFAULT 0)")
        .execute(&app.pool)
        .await
        .unwrap();
    let until = omnia_backend_rust::util_time::now_secs() + 3600.0;
    sqlx::query("INSERT INTO login_bans (ip, reason, since, until, firewall) VALUES ('198.51.100.93', 'failed_logins', 0, ?, 1)").bind(until).execute(&app.pool).await.unwrap();
    login_defense::restore_firewall(&app.ctx, omnia_backend_rust::util_time::now_secs()).await;
    assert!(firewall_calls("198.51.100.93").is_empty());
    // new bans made without a proxy go into the firewall as before
    let token = common::session_with_user(&app.pool, "chief", "Administrator").await;
    call(&app, LAN_CLIENT, Some(&token), "PUT", "/api/security/self-defense/login", json!({ "ban_after_failures": 2 })).await;
    let peer = "198.51.100.94:4000";
    login(&app, peer, "nobody", "x").await;
    assert_eq!(login(&app, peer, "nobody", "x").await, StatusCode::FORBIDDEN);
    let stored: (bool, bool) = sqlx::query_as("SELECT firewall, from_header FROM login_bans WHERE ip = '198.51.100.94'").fetch_one(&app.pool).await.unwrap();
    assert_eq!(stored, (true, false));
}
