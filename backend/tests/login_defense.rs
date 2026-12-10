// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 19k, part A: login defence. Firewall bans after repeated failures (a fake iptables
//! that records its calls, never the real firewall), no ban for loopback and trusted networks,
//! bans that survive a restart and expire, account locks by an admin only (never by wrong
//! passwords, I6) without user enumeration, the
//! new-address alert, the switches and the route levels.

mod common;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use common::{json_body, post_json, TestApp, LAN_CLIENT};
use omnia_backend_rust::{app, login_defense, passwords};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::OnceLock;
use tower::ServiceExt;

/// This address is refused by the fake iptables, as on a host without the permission.
const NO_FIREWALL_IP: &str = "198.51.100.66";

/// The fake iptables of this binary: logs every call, fails for `NO_FIREWALL_IP`.
fn fake_iptables() -> PathBuf {
    static LOG: OnceLock<PathBuf> = OnceLock::new();
    LOG.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("omnia-login-defense-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("calls.log");
        let script = dir.join("iptables");
        let body = format!(
            "#!/bin/sh\n[ \"$1\" = -w ] && shift\necho \"$*\" >> '{}'\ncase \"$*\" in *{NO_FIREWALL_IP}*) echo 'Permission denied (you must be root)' >&2; exit 4;; esac\n\
             case \"$1\" in -C) exit 1;; esac\nexit 0\n",
            log.display()
        );
        std::fs::write(&script, body).unwrap();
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

async fn add_user(app: &TestApp, username: &str, password: &str, role: &str) {
    sqlx::query("INSERT INTO users (username, password, role) VALUES (?, ?, ?)")
        .bind(username)
        .bind(passwords::hash_password(password))
        .bind(role)
        .execute(&app.pool)
        .await
        .unwrap();
}

async fn login(app: &TestApp, peer: &str, username: &str, password: &str) -> (StatusCode, Value) {
    let body = json!({ "username": username, "password": password }).to_string();
    let response = app.from(peer).oneshot(post_json("/api/login", "login-defense-test", &body)).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

async fn send(app: &TestApp, token: &str, method: Method, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("cookie", format!("omnia_session={token}"))
        .header("content-type", "application/json")
        .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
        .unwrap();
    let response = app.from(LAN_CLIENT).oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

async fn admin(app: &TestApp) -> String {
    common::session_with_user(&app.pool, "chief", "Administrator").await
}

async fn configure(app: &TestApp, token: &str, body: Value) -> Value {
    let (status, saved) = send(app, token, Method::PUT, "/api/security/self-defense/login", Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    saved
}

fn refused(code: &str) -> Value {
    json!({ "detail": code, "code": code, "error": code })
}

// drives the Linux iptables backend through a fake script (macOS uses pf, Windows netsh)
#[cfg(target_os = "linux")]
#[tokio::test]
async fn failures_ban_the_address_in_the_firewall_and_in_omnia_until_an_admin_lifts_it() {
    let app = app("ld-ban").await;
    let token = admin(&app).await;
    configure(&app, &token, json!({ "ban_after_failures": 3 })).await;
    let peer = "203.0.113.5:4000";

    assert_eq!(login(&app, peer, "nobody", "wrong").await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(login(&app, peer, "nobody", "wrong").await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(login(&app, peer, "nobody", "wrong").await, (StatusCode::FORBIDDEN, refused("ip_banned")));
    assert!(firewall_calls("203.0.113.5").iter().any(|c| c == "-I OMNIA-INPUT -s 203.0.113.5 -j DROP"), "{:?}", firewall_calls("203.0.113.5"));

    // every request of the address is refused, pages included; others are not
    for uri in ["/api/status", "/", "/index.html"] {
        let response = app.from(peer).oneshot(Request::get(uri).body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{uri}");
        assert_eq!(json_body(response).await, refused("ip_banned"));
    }
    let other = app.from("203.0.113.6:4000").oneshot(Request::get("/api/status").body(Body::empty()).unwrap()).await.unwrap();
    assert_ne!(other.status(), StatusCode::FORBIDDEN);

    let (status, list) = send(&app, &token, Method::GET, "/api/security/self-defense/bans", None).await;
    assert_eq!(status, StatusCode::OK);
    let bans = list["bans"].as_array().unwrap();
    assert_eq!(bans.len(), 1, "{list}");
    assert_eq!((bans[0]["ip"].clone(), bans[0]["reason"].clone(), bans[0]["firewall"].clone()), (json!("203.0.113.5"), json!("failed_logins"), json!(true)));
    let (since, until) = (bans[0]["since"].as_str().unwrap(), bans[0]["until"].as_str().unwrap());
    let span = chrono::DateTime::parse_from_rfc3339(until).unwrap() - chrono::DateTime::parse_from_rfc3339(since).unwrap();
    assert_eq!(span.num_minutes(), 1440, "default ban length");

    let (status, body) = send(&app, &token, Method::DELETE, "/api/security/self-defense/bans/203.0.113.5", None).await;
    assert_eq!((status, body), (StatusCode::OK, json!({ "status": "removed" })));
    assert!(firewall_calls("203.0.113.5").iter().any(|c| c == "-D OMNIA-INPUT -s 203.0.113.5 -j DROP"));
    assert_eq!(login(&app, peer, "nobody", "wrong").await.0, StatusCode::UNAUTHORIZED, "lifted, and the count starts again");
    let (status, body) = send(&app, &token, Method::DELETE, "/api/security/self-defense/bans/203.0.113.5", None).await;
    assert_eq!((status, body), (StatusCode::NOT_FOUND, refused("not_found")));
}

#[tokio::test]
async fn without_the_firewall_the_ban_is_kept_by_omnia_and_says_so() {
    let app = app("ld-nofw").await;
    let token = admin(&app).await;
    configure(&app, &token, json!({ "ban_after_failures": 3 })).await;
    let peer = format!("{NO_FIREWALL_IP}:4000");
    for _ in 0..3 {
        login(&app, &peer, "nobody", "wrong").await;
    }
    let response = app.from(&peer).oneshot(Request::get("/api/status").body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let (_, list) = send(&app, &token, Method::GET, "/api/security/self-defense/bans", None).await;
    assert_eq!(list["bans"][0]["ip"], NO_FIREWALL_IP);
    assert_eq!(list["bans"][0]["firewall"], false);
}

#[tokio::test]
async fn loopback_and_trusted_networks_are_never_banned() {
    let app = app("ld-trusted").await;
    let token = admin(&app).await;
    let saved = configure(&app, &token, json!({ "ban_after_failures": 3, "trusted_networks": ["192.0.2.0/24"] })).await;
    assert_eq!(saved["trusted_networks"], json!(["192.0.2.0/24"]));
    for peer in ["192.0.2.9:4000", "127.0.0.1:4000"] {
        for _ in 0..4 {
            assert_eq!(login(&app, peer, "nobody", "wrong").await.0, StatusCode::UNAUTHORIZED, "{peer}");
        }
    }
    let (_, list) = send(&app, &token, Method::GET, "/api/security/self-defense/bans", None).await;
    assert_eq!(list, json!({ "bans": [] }));
    assert!(firewall_calls("192.0.2.9").is_empty() && firewall_calls("127.0.0.1").is_empty());
}

// drives the Linux iptables backend through a fake script (macOS uses pf, Windows netsh)
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_ban_survives_a_restart_and_is_lifted_when_it_expires() {
    let app = app("ld-restart").await;
    let token = admin(&app).await;
    configure(&app, &token, json!({ "ban_after_failures": 3, "ban_minutes": 30 })).await;
    let peer = "203.0.113.20:4000";
    for _ in 0..3 {
        login(&app, peer, "nobody", "wrong").await;
    }

    // a new process on the same database: settings and ban come back
    let restarted = app::context((*app.ctx.settings).clone()).await.unwrap();
    assert!(restarted.login_defense.is_banned("203.0.113.20"));
    assert_eq!(restarted.login_defense.settings().ban_minutes, 30);
    let router = app::router(restarted.clone()).layer(axum::extract::connect_info::MockConnectInfo(peer.parse::<std::net::SocketAddr>().unwrap()));
    let response = router.clone().oneshot(Request::get("/api/status").header("host", "omnia.lan").body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    // the startup job puts the firewall rule back
    let before = firewall_calls("203.0.113.20").len();
    login_defense::restore_firewall(&restarted, omnia_backend_rust::util_time::now_secs()).await;
    assert!(firewall_calls("203.0.113.20")[before..].iter().any(|c| c == "-I OMNIA-INPUT -s 203.0.113.20 -j DROP"));

    // not yet expired: the sweep keeps it; after 30 minutes it is lifted with its rule
    let now = omnia_backend_rust::util_time::now_secs();
    login_defense::sweep(&restarted, now).await;
    assert!(restarted.login_defense.is_banned("203.0.113.20"));
    login_defense::sweep(&restarted, now + 31.0 * 60.0).await;
    assert!(!restarted.login_defense.is_banned("203.0.113.20"));
    assert!(firewall_calls("203.0.113.20").iter().any(|c| c == "-D OMNIA-INPUT -s 203.0.113.20 -j DROP"));
    let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM login_bans").fetch_one(&app.pool).await.unwrap();
    assert_eq!(rows, 0);
    let response = router.oneshot(Request::get("/api/status").header("host", "omnia.lan").body(Body::empty()).unwrap()).await.unwrap();
    assert_ne!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_lifted_ban_keeps_the_rule_of_a_quarantine_of_the_same_address() {
    let app = app("ld-quarantine").await;
    let token = admin(&app).await;
    configure(&app, &token, json!({ "ban_after_failures": 3 })).await;
    sqlx::query("INSERT INTO Quarantined_Devices (mac_address, ip_address) VALUES ('', '203.0.113.30')").execute(&app.pool).await.unwrap();
    for _ in 0..3 {
        login(&app, "203.0.113.30:4000", "nobody", "wrong").await;
    }
    let (status, _) = send(&app, &token, Method::DELETE, "/api/security/self-defense/bans/203.0.113.30", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!firewall_calls("203.0.113.30").iter().any(|c| c.starts_with("-D ")), "the isolation still needs the rule");
}

#[tokio::test]
async fn only_an_admin_locks_an_account_and_the_answer_never_tells_whether_it_exists() {
    let app = app("ld-lock").await;
    let token = admin(&app).await;
    add_user(&app, "alice", "Alice-Right-Pass-1", "Worker").await;
    let alice_session = common::session_with_user(&app.pool, "alice", "Worker").await;

    // wrong passwords never lock an account (I6), from one address or many
    for n in 0..12 {
        login(&app, &format!("203.0.113.{}:4000", 40 + n), "alice", "wrong").await;
    }
    assert_eq!(login(&app, "203.0.113.60:4000", "alice", "Alice-Right-Pass-1").await.0, StatusCode::OK);

    // an administrator locks by hand, existing account or not; the open sessions end
    for name in ["Alice", "ghost"] {
        let (status, body) = send(&app, &token, Method::POST, &format!("/api/security/self-defense/locked-accounts/{name}"), None).await;
        assert_eq!((status, body), (StatusCode::OK, json!({ "status": "locked" })), "{name}");
    }
    let (status, body) = send(&app, &token, Method::POST, "/api/security/self-defense/locked-accounts/alice", None).await;
    assert_eq!((status, body), (StatusCode::CONFLICT, refused("already_locked")));
    let (status, body) = send(&app, &token, Method::POST, "/api/security/self-defense/locked-accounts/chief", None).await;
    assert_eq!((status, body), (StatusCode::BAD_REQUEST, refused("invalid_request")), "an admin cannot lock themselves out");
    assert_eq!(send(&app, &alice_session, Method::GET, "/api/auth/session", None).await.0, StatusCode::UNAUTHORIZED);

    let real = login(&app, "203.0.113.70:4000", "alice", "Alice-Right-Pass-1").await;
    let ghost = login(&app, "203.0.113.71:4000", "ghost", "whatever").await;
    assert_eq!(real, (StatusCode::TOO_MANY_REQUESTS, refused("account_locked")));
    assert_eq!(ghost, real, "same answer for an account that does not exist");

    let (status, list) = send(&app, &token, Method::GET, "/api/security/self-defense/locked-accounts", None).await;
    assert_eq!(status, StatusCode::OK);
    let mut names: Vec<&str> = list["accounts"].as_array().unwrap().iter().map(|a| a["username"].as_str().unwrap()).collect();
    names.sort();
    assert_eq!(names, ["alice", "ghost"]);
    assert_eq!(list["accounts"][0]["until"], Value::Null, "a lock made by hand has no end");

    let (status, body) = send(&app, &token, Method::DELETE, "/api/security/self-defense/locked-accounts/Alice", None).await;
    assert_eq!((status, body), (StatusCode::OK, json!({ "status": "removed" })));
    assert_eq!(login(&app, "203.0.113.70:4000", "alice", "Alice-Right-Pass-1").await.0, StatusCode::OK);
    let (status, body) = send(&app, &token, Method::DELETE, "/api/security/self-defense/locked-accounts/alice", None).await;
    assert_eq!((status, body), (StatusCode::NOT_FOUND, refused("not_found")));

    // the lock is stored: a restart keeps it, and time never lifts it
    let restarted = app::context((*app.ctx.settings).clone()).await.unwrap();
    assert!(restarted.login_defense.locked_for("ghost").is_some());
    login_defense::sweep(&restarted, omnia_backend_rust::util_time::now_secs() + 365.0 * 86400.0).await;
    assert!(restarted.login_defense.locked_for("ghost").is_some());
}

async fn new_ip_notices(app: &TestApp) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM Network_Threats WHERE threat_type = 'ADMIN_LOGIN_NEW_IP'").fetch_one(&app.pool).await.unwrap()
}

#[tokio::test]
async fn an_admin_login_from_a_new_address_is_notified_once() {
    let app = app("ld-newip").await;
    add_user(&app, "boss", "Boss-Right-Pass-1", "Administrator").await;
    add_user(&app, "bob", "Bob-Right-Pass-1", "Worker").await;

    assert_eq!(login(&app, "10.20.0.1:4000", "boss", "Boss-Right-Pass-1").await.0, StatusCode::OK);
    assert_eq!(new_ip_notices(&app).await, 0, "the first login only records the address");
    assert_eq!(login(&app, "10.20.0.1:4000", "boss", "Boss-Right-Pass-1").await.0, StatusCode::OK);
    assert_eq!(new_ip_notices(&app).await, 0);
    assert_eq!(login(&app, "10.20.0.2:4000", "boss", "Boss-Right-Pass-1").await.0, StatusCode::OK);
    assert_eq!(new_ip_notices(&app).await, 1);
    let (ip, details): (String, String) =
        sqlx::query_as("SELECT source_ip, details FROM Network_Threats WHERE threat_type = 'ADMIN_LOGIN_NEW_IP'").fetch_one(&app.pool).await.unwrap();
    assert_eq!(ip, "10.20.0.2");
    assert!(details.contains("boss"), "{details}");
    assert_eq!(login(&app, "10.20.0.2:4000", "boss", "Boss-Right-Pass-1").await.0, StatusCode::OK);
    assert_eq!(new_ip_notices(&app).await, 1, "a known address is not notified again");

    // a Worker is never notified
    login(&app, "10.20.0.1:4000", "bob", "Bob-Right-Pass-1").await;
    login(&app, "10.20.0.3:4000", "bob", "Bob-Right-Pass-1").await;
    assert_eq!(new_ip_notices(&app).await, 1);

    // the last 20 addresses are kept
    for n in 0..25 {
        sqlx::query("INSERT INTO login_known_ips (username, ip, last_seen) VALUES ('boss', ?, ?)").bind(format!("10.21.0.{n}")).bind(n as f64).execute(&app.pool).await.unwrap();
    }
    login(&app, "10.20.0.2:4000", "boss", "Boss-Right-Pass-1").await;
    let kept: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM login_known_ips WHERE username = 'boss'").fetch_one(&app.pool).await.unwrap();
    assert_eq!(kept, 20);
}

#[tokio::test]
async fn every_switch_off_disables_its_defence() {
    let app = app("ld-off").await;
    let token = admin(&app).await;
    add_user(&app, "boss", "Boss-Right-Pass-1", "Administrator").await;
    login(&app, "10.30.0.1:4000", "boss", "Boss-Right-Pass-1").await;
    let saved = configure(
        &app,
        &token,
        json!({ "ban_enabled": false, "ban_after_failures": 3, "new_ip_alert_enabled": false }),
    )
    .await;
    assert_eq!((saved["ban_enabled"].clone(), saved["new_ip_alert_enabled"].clone()), (json!(false), json!(false)));

    for _ in 0..4 {
        assert_eq!(login(&app, "203.0.113.70:4000", "boss", "wrong").await.0, StatusCode::UNAUTHORIZED);
    }
    assert!(firewall_calls("203.0.113.70").is_empty());
    assert_eq!(login(&app, "203.0.113.71:4000", "boss", "Boss-Right-Pass-1").await.0, StatusCode::OK, "not locked, not banned");
    assert_eq!(new_ip_notices(&app).await, 0, "no new-address notice");
    let (_, bans) = send(&app, &token, Method::GET, "/api/security/self-defense/bans", None).await;
    let (_, locked) = send(&app, &token, Method::GET, "/api/security/self-defense/locked-accounts", None).await;
    assert_eq!((bans, locked), (json!({ "bans": [] }), json!({ "accounts": [] })));
}

#[tokio::test]
async fn settings_are_admin_only_validated_and_stored() {
    let app = app("ld-levels").await;
    let token = admin(&app).await;
    let (status, current) = send(&app, &token, Method::GET, "/api/security/self-defense/login", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        current,
        json!({ "ban_enabled": true, "ban_after_failures": 20, "ban_window_minutes": 60, "ban_minutes": 1440, "trusted_networks": [],
                "new_ip_alert_enabled": true })
    );

    let manager = common::session_with_user(&app.pool, "mara", "Manager").await;
    for (method, uri, body) in [
        (Method::GET, "/api/security/self-defense/login", None),
        (Method::PUT, "/api/security/self-defense/login", Some(json!({ "ban_enabled": false }))),
        (Method::GET, "/api/security/self-defense/bans", None),
        (Method::DELETE, "/api/security/self-defense/bans/203.0.113.5", None),
        (Method::GET, "/api/security/self-defense/locked-accounts", None),
        (Method::POST, "/api/security/self-defense/locked-accounts/alice", None),
        (Method::DELETE, "/api/security/self-defense/locked-accounts/alice", None),
    ] {
        assert_eq!(send(&app, &manager, method.clone(), uri, body).await.0, StatusCode::FORBIDDEN, "{method} {uri}");
    }

    for bad in [json!({ "ban_minutes": 0 }), json!({ "trusted_networks": ["nope"] }), json!({ "surprise": 1 }), json!([1])] {
        let (status, body) = send(&app, &token, Method::PUT, "/api/security/self-defense/login", Some(bad.clone())).await;
        assert_eq!((status, body), (StatusCode::BAD_REQUEST, refused("invalid_request")), "{bad}");
    }
    let saved = configure(&app, &token, json!({ "ban_minutes": 60, "trusted_networks": ["10.0.0.0/8"] })).await;
    assert_eq!(saved["ban_minutes"], 60);
    let stored: String = sqlx::query_scalar("SELECT value FROM system_settings WHERE key = 'self_defense.login'").fetch_one(&app.pool).await.unwrap();
    assert_eq!(serde_json::from_str::<Value>(&stored).unwrap(), saved);
    assert_eq!(send(&app, &token, Method::GET, "/api/security/self-defense/login", None).await.1, saved);
}
