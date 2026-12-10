// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 19l, security and accounts: the last administrator cannot be deleted or demoted and
//! nobody deletes themselves, a user changes their own password (other sessions closed, this one
//! kept), the quarantined-devices list says whether the firewall was applied and "Unblock" is
//! audited, and the register of files quarantined by Omnia Scan (list, restore only to a free
//! original path, delete for good, Admin only). iptables is a fake that always succeeds.

mod common;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use common::{TestApp, LAN_CLIENT};
use omnia_backend_rust::malware_engine::RULES_DIR;
use omnia_backend_rust::passwords;
use omnia_backend_rust::sessions::{self, Validation};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use tower::ServiceExt;

const OLD_PASSWORD: &str = "Old-Pass-4821!";
const NEW_PASSWORD: &str = "Fresh-Route-9917?";

async fn app(name: &str) -> TestApp {
    common::fake_iptables(true);
    let app = TestApp::new(name).await;
    sqlx::query("DROP TABLE Asset_Hardware").execute(&app.pool).await.unwrap();
    omnia_backend_rust::schema::init_db(&app.pool).await.unwrap();
    // a host where the administrator let Omnia write its own chain (0.3.0 `own_chain`)
    sqlx::query("INSERT OR REPLACE INTO system_settings (key, value) VALUES ('host_firewall_mode', 'own_chain')").execute(&app.pool).await.unwrap();
    app
}

async fn add_user(app: &TestApp, username: &str, role: &str, password: &str) {
    let hash = if password.is_empty() { String::new() } else { passwords::hash_password(password) };
    sqlx::query("INSERT INTO users (username, password, role, scope, assigned_location, allowed_areas) VALUES (?, ?, ?, 'Global', 'Hannover', '[]')")
        .bind(username)
        .bind(hash)
        .bind(role)
        .execute(&app.pool)
        .await
        .unwrap();
}

async fn session(app: &TestApp, username: &str, role: &str) -> String {
    sessions::create(&app.pool, username, role, "10.99.0.7").await.unwrap()
}

async fn call(app: &TestApp, token: Option<&str>, method: Method, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let mut request = Request::builder().method(method).uri(uri);
    if let Some(token) = token {
        request = request.header("cookie", format!("omnia_session={token}"));
    }
    let request = match body {
        Some(body) => request.header("content-type", "application/json").body(Body::from(body.to_string())),
        None => request.body(Body::empty()),
    };
    let response = app.from(LAN_CLIENT).oneshot(request.unwrap()).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

async fn audit_events(app: &TestApp) -> Vec<(String, String)> {
    sqlx::query_as("SELECT event, details FROM security_audit_chain ORDER BY id").fetch_all(&app.pool).await.unwrap_or_default()
}

async fn has_event(app: &TestApp, event: &str) -> bool {
    audit_events(app).await.iter().any(|(e, _)| e == event)
}

fn demoted(username: &str) -> Value {
    json!({ "username": username, "password": "", "role": "Worker", "scope": "Local", "assigned_location": "Hannover",
            "assigned_department": "IT", "allowed_areas": ["scanner-lan"] })
}

// ---------------------------------------------------------------- 3. last administrator

#[tokio::test]
async fn nobody_deletes_themselves() {
    let app = app("19l-self").await;
    add_user(&app, "chief", "Administrator", OLD_PASSWORD).await;
    add_user(&app, "deputy", "Administrator", OLD_PASSWORD).await;
    let chief = session(&app, "chief", "Administrator").await;
    for target in ["chief", "CHIEF"] {
        let (status, body) = call(&app, Some(&chief), Method::DELETE, &format!("/api/users/{target}"), None).await;
        assert_eq!((status, body["detail"].as_str()), (StatusCode::CONFLICT, Some("cannot_delete_self")), "{target}");
    }
    let users: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users").fetch_one(&app.pool).await.unwrap();
    assert_eq!(users, 2);
}

#[tokio::test]
async fn the_last_active_administrator_is_neither_deleted_nor_demoted() {
    let app = app("19l-last-admin").await;
    add_user(&app, "chief", "Administrator", OLD_PASSWORD).await;
    // an Administrator without a password cannot log in: not an active one
    add_user(&app, "ghost", "Administrator", "").await;
    add_user(&app, "worker", "Worker", OLD_PASSWORD).await;
    // the caller re-types their own password to act on an Administrator (s20t B15); a locked
    // account cannot log in, so it is no active administrator either
    add_user(&app, "helper", "IT Manager", OLD_PASSWORD).await;
    sqlx::query("INSERT INTO login_account_locks (username, since, until) VALUES ('helper', 0, 1e18)").execute(&app.pool).await.unwrap();
    let helper = session(&app, "helper", "IT Manager").await;
    let own = |mut body: Value| {
        body["current_password"] = json!(OLD_PASSWORD);
        body
    };

    let (status, body) = call(&app, Some(&helper), Method::DELETE, "/api/users/chief", Some(own(json!({})))).await;
    assert_eq!((status, body["detail"].as_str()), (StatusCode::CONFLICT, Some("last_admin")));
    let (status, body) = call(&app, Some(&helper), Method::PUT, "/api/users/chief", Some(own(demoted("chief")))).await;
    assert_eq!((status, body["detail"].as_str()), (StatusCode::CONFLICT, Some("last_admin")));
    let role: String = sqlx::query_scalar("SELECT role FROM users WHERE username = 'chief'").fetch_one(&app.pool).await.unwrap();
    assert_eq!(role, "Administrator");

    // other users stay editable and deletable
    let (status, _) = call(&app, Some(&helper), Method::DELETE, "/api/users/worker", None).await;
    assert_eq!(status, StatusCode::OK);

    // an IT Manager with a password is an administrator too: now chief may go
    add_user(&app, "manager", "IT Manager", OLD_PASSWORD).await;
    let (status, _) = call(&app, Some(&helper), Method::PUT, "/api/users/chief", Some(own(demoted("chief")))).await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = call(&app, Some(&helper), Method::DELETE, "/api/users/manager", None).await;
    assert_eq!((status, body["detail"].as_str()), (StatusCode::CONFLICT, Some("last_admin")));
    let (status, _) = call(&app, Some(&helper), Method::DELETE, "/api/users/chief", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(has_event(&app, "user_deleted").await);
}

// ---------------------------------------------------------------- 8. own password

async fn change(app: &TestApp, token: Option<&str>, current: &str, new: &str) -> (StatusCode, Value) {
    call(app, token, Method::POST, "/api/auth/me/password", Some(json!({ "current_password": current, "new_password": new }))).await
}

async fn is_active(app: &TestApp, token: &str) -> bool {
    matches!(sessions::validate(&app.pool, token, false).await.unwrap(), Validation::Active(_))
}

#[tokio::test]
async fn a_user_changes_their_own_password_and_keeps_only_this_session() {
    let app = app("19l-own-password").await;
    add_user(&app, "anna", "Worker", OLD_PASSWORD).await;
    let here = session(&app, "anna", "Worker").await;
    let elsewhere = session(&app, "anna", "Worker").await;

    let (status, _) = change(&app, None, OLD_PASSWORD, NEW_PASSWORD).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, body) = change(&app, Some(&here), "Not-The-Pass-1!", NEW_PASSWORD).await;
    assert_eq!((status, body["detail"].as_str()), (StatusCode::BAD_REQUEST, Some("current_password_wrong")));
    assert!(has_event(&app, "password_change_failed").await);

    let (status, body) = change(&app, Some(&here), OLD_PASSWORD, "short").await;
    assert_eq!((status, body["detail"].as_str()), (StatusCode::BAD_REQUEST, Some("weak_password")), "{body}");
    assert!(body["reasons"].as_array().is_some_and(|r| !r.is_empty()), "{body}");
    let (status, body) = change(&app, Some(&here), OLD_PASSWORD, "Anna-Pass-1234").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "contains the user name: {body}");
    assert!(is_active(&app, &elsewhere).await, "a refused change closes nothing");

    let (status, body) = change(&app, Some(&here), OLD_PASSWORD, NEW_PASSWORD).await;
    assert_eq!((status, body["success"].as_bool()), (StatusCode::OK, Some(true)), "{body}");
    let stored: String = sqlx::query_scalar("SELECT password FROM users WHERE username = 'anna'").fetch_one(&app.pool).await.unwrap();
    assert!(passwords::verify_password_async(NEW_PASSWORD.into(), Some(stored.clone())).await);
    assert!(!passwords::verify_password_async(OLD_PASSWORD.into(), Some(stored)).await);
    assert!(is_active(&app, &here).await, "the current session stays");
    assert!(!is_active(&app, &elsewhere).await, "the other sessions are closed");
    let events = audit_events(&app).await;
    let changed = events.iter().find(|(e, _)| e == "password_changed").expect("password_changed audited");
    assert!(changed.1.contains("anna") && !changed.1.contains(NEW_PASSWORD), "{changed:?}");
}

#[tokio::test]
async fn wrong_current_passwords_count_as_failed_logins() {
    let app = app("19l-own-password-lock").await;
    add_user(&app, "bruno", "Viewer", OLD_PASSWORD).await;
    let token = session(&app, "bruno", "Viewer").await;
    let mut locked = false;
    for _ in 0..12 {
        let (status, _) = change(&app, Some(&token), "Guess-Pass-0001!", NEW_PASSWORD).await;
        if status == StatusCode::TOO_MANY_REQUESTS {
            locked = true;
            break;
        }
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    assert!(locked, "the address is locked after repeated wrong current passwords");
    let (status, _) = change(&app, Some(&token), OLD_PASSWORD, NEW_PASSWORD).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "even the right password waits for the lock");
}

// ---------------------------------------------------------------- 1. quarantined devices

#[test]
fn the_firewall_is_claimed_only_when_it_was_applied_and_is_still_there() {
    use omnia_backend_rust::security_routes::shown_enforcement;
    assert_eq!(shown_enforcement(Some("firewall"), true), "firewall");
    assert_eq!(shown_enforcement(Some("firewall"), false), "recorded_only");
    assert_eq!(shown_enforcement(Some("recorded_only"), true), "recorded_only");
    assert_eq!(shown_enforcement(None, true), "unknown");
    assert_eq!(shown_enforcement(Some("other"), true), "unknown");
}

// drives the Linux iptables backend through a fake script (macOS uses pf, Windows netsh)
#[cfg(target_os = "linux")]
#[tokio::test]
async fn quarantined_devices_show_the_enforcement_and_unblock_is_audited() {
    let app = app("19l-devices").await;
    let admin = session(&app, "boss", "Administrator").await;
    let (status, body) = call(&app, Some(&admin), Method::POST, "/api/security/threats/isolate", Some(json!({ "ip": "10.78.0.5" }))).await;
    assert_eq!((status, body["enforcement"].as_str()), (StatusCode::OK, Some("firewall")), "{body}");
    // an isolation recorded before Omnia stored the enforcement
    sqlx::query("INSERT INTO Quarantined_Devices (mac_address, ip_address, reason) VALUES ('AA:BB:CC:00:00:01', '10.78.0.6', 'old')")
        .execute(&app.pool)
        .await
        .unwrap();

    let (status, body) = call(&app, Some(&admin), Method::GET, "/api/security/quarantined", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let devices = body["devices"].as_array().unwrap();
    let shown = |ip: &str| devices.iter().find(|d| d["ip_address"] == ip).map(|d| d["enforcement"].clone());
    assert_eq!(shown("10.78.0.5"), Some(json!("firewall")), "{body}");
    assert_eq!(shown("10.78.0.6"), Some(json!("unknown")), "{body}");

    // every logged-in user reads the list; only an Admin lifts a quarantine
    let viewer = common::session_with_user(&app.pool, "eve", "Viewer").await;
    assert_eq!(call(&app, Some(&viewer), Method::GET, "/api/security/quarantined", None).await.0, StatusCode::OK);
    let (status, _) = call(&app, Some(&viewer), Method::POST, "/api/security/threats/unblock", Some(json!({ "ip": "10.78.0.5" }))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _) = call(&app, Some(&admin), Method::POST, "/api/security/threats/unblock", Some(json!({ "ip": "10.78.0.5" }))).await;
    assert_eq!(status, StatusCode::OK);
    let left: Vec<String> = sqlx::query_scalar("SELECT ip_address FROM Quarantined_Devices").fetch_all(&app.pool).await.unwrap();
    assert_eq!(left, vec!["10.78.0.6".to_string()]);
    let events = audit_events(&app).await;
    let unblocked = events.iter().find(|(e, _)| e == "device_unblocked").expect("device_unblocked audited");
    assert!(unblocked.1.contains("10.78.0.5"), "{unblocked:?}");
}

// ---------------------------------------------------------------- 2. quarantined files

/// Built at runtime, so no file in the repository ever matches the test rule.
fn marker() -> String {
    ["OMNIA", "QUARANTINE", "TEST", "MARKER", "19l"].join("-")
}

/// A folder outside the project root (files inside it are protected from quarantine).
struct Fixture(PathBuf);

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn quarantined_file(name: &str) -> (TestApp, String, Fixture, PathBuf, Vec<u8>) {
    let app = app(name).await;
    let rules = app.root.join(RULES_DIR).join("omnia");
    std::fs::create_dir_all(&rules).unwrap();
    std::fs::write(rules.join("quarantine_test.yara"), format!("rule Omnia_Quarantine_Test {{ strings: $m = \"{}\" condition: $m }}", marker())).unwrap();
    let dir = std::env::temp_dir().join(format!("omnia-19l-files-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    // macOS reports the temp folder through the /private symlink; the app returns the real path
    #[cfg(target_os = "macos")]
    let dir = dir.canonicalize().unwrap();
    let fixture = Fixture(dir.clone());
    let file = dir.join("invoice.bin");
    let content = format!("header {} trailer", marker()).into_bytes();
    std::fs::write(&file, &content).unwrap();
    let admin = session(&app, "boss", "Administrator").await;

    let scan = json!({ "target_type": "directory", "target_path": dir.to_string_lossy(), "lang": "en" });
    let (status, body) = call(&app, Some(&admin), Method::POST, "/api/security/scan-directory", Some(scan)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) =
        call(&app, Some(&admin), Method::POST, "/api/security/quarantine-file", Some(json!({ "file_path": file.to_string_lossy(), "reason": "test" }))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(!file.exists(), "the file left its folder");
    (app, admin, fixture, file, content)
}

async fn listed(app: &TestApp, token: &str) -> Vec<Value> {
    let (status, body) = call(app, Some(token), Method::GET, "/api/security/quarantined-files", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["items"].as_array().cloned().unwrap_or_default()
}

#[tokio::test]
async fn a_quarantined_file_is_listed_and_restored_only_to_a_free_path() {
    let (app, admin, _fixture, file, content) = quarantined_file("19l-files-restore").await;
    let items = listed(&app, &admin).await;
    assert_eq!(items.len(), 1, "{items:?}");
    let item = &items[0];
    assert_eq!(item["original_path"], json!(file.to_string_lossy()));
    assert_eq!(item["size"], json!(content.len()));
    assert_eq!(item["sha256"], json!(format!("{:x}", Sha256::digest(&content))));
    assert!(item["detection"].as_str().is_some_and(|d| d.contains("Omnia_Quarantine_Test")), "{item}");
    assert_eq!(item["present"], json!(true));
    assert!(has_event(&app, "file_quarantined").await);
    let id = item["id"].as_i64().unwrap();
    let restore = format!("/api/security/quarantined-files/{id}/restore");

    // below Admin nobody reads or touches the register
    let operator = common::session_with_user(&app.pool, "olga", "Operator").await;
    assert_eq!(call(&app, Some(&operator), Method::GET, "/api/security/quarantined-files", None).await.0, StatusCode::FORBIDDEN);
    assert_eq!(call(&app, Some(&operator), Method::POST, &restore, None).await.0, StatusCode::FORBIDDEN);

    // the original path is taken: refused, nothing overwritten
    std::fs::write(&file, b"a new file").unwrap();
    let (status, body) = call(&app, Some(&admin), Method::POST, &restore, None).await;
    assert_eq!((status, body["code"].as_str()), (StatusCode::CONFLICT, Some("restore_target_exists")));
    assert_eq!(std::fs::read(&file).unwrap(), b"a new file");

    std::fs::remove_file(&file).unwrap();
    let (status, body) = call(&app, Some(&admin), Method::POST, &restore, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(std::fs::read(&file).unwrap(), content);
    assert!(listed(&app, &admin).await.is_empty());
    assert!(has_event(&app, "file_restored").await);
    let (status, body) = call(&app, Some(&admin), Method::POST, &restore, None).await;
    assert_eq!((status, body["code"].as_str()), (StatusCode::NOT_FOUND, Some("quarantined_file_not_found")));
}

#[tokio::test]
async fn a_quarantined_file_is_deleted_for_good() {
    let (app, admin, _fixture, file, _) = quarantined_file("19l-files-delete").await;
    let items = listed(&app, &admin).await;
    let id = items[0]["id"].as_i64().unwrap();
    let stored: String = sqlx::query_scalar("SELECT stored_path FROM quarantined_files WHERE id = ?").bind(id).fetch_one(&app.pool).await.unwrap();
    assert!(PathBuf::from(&stored).starts_with(app.root.join(".omnia_quarantine")), "{stored}");

    let (status, body) = call(&app, Some(&admin), Method::DELETE, &format!("/api/security/quarantined-files/{id}"), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(!PathBuf::from(&stored).exists() && !file.exists());
    assert!(listed(&app, &admin).await.is_empty());
    assert!(has_event(&app, "file_deleted").await);
}

#[tokio::test]
async fn the_server_target_of_omnia_scan_is_gone() {
    let app = app("19l-server-target").await;
    let admin = session(&app, "boss", "Administrator").await;
    let body = json!({ "target_type": "server", "server_host": "10.0.0.9", "server_user": "root", "server_password": "x", "target_path": "/srv" });
    let (status, body) = call(&app, Some(&admin), Method::POST, "/api/security/scan-directory", Some(body)).await;
    assert_eq!((status, body["code"].as_str()), (StatusCode::GONE, Some("scan_server_target_removed")), "{body}");
}
