// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 20a part A, licence and lawful use:
//! - "About Omnia" (`/api/system/about`, `/license`, `/notices`) for every logged-in user; the
//!   source link from the Admin field (validated, audited) or `OMNIA_SOURCE_URL`, which wins.
//! - The scan routes answer 409 `scan_terms_not_accepted` until an Admin confirms the lawful-use
//!   sentence once for the installation (stored with user and time, audited); an installation
//!   with scan history counts as accepted (seeded), so nothing that runs today stops.
//!
//! This binary does not set OMNIA_TESTING: the refusal is the production default.

mod common;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use common::{TestApp, LAN_CLIENT};
use omnia_backend_rust::scan_terms;
use serde_json::{json, Value};
use tower::ServiceExt;

async fn call(app: &TestApp, token: &str, method: Method, uri: &str, body: Option<Value>) -> (StatusCode, Value, String) {
    let request = Request::builder().method(method).uri(uri).header("cookie", format!("omnia_session={token}"));
    let request = match body {
        Some(body) => request.header("content-type", "application/json").body(Body::from(body.to_string())),
        None => request.body(Body::empty()),
    };
    let response = app.from(LAN_CLIENT).oneshot(request.unwrap()).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
    let text = String::from_utf8_lossy(&bytes).to_string();
    (status, serde_json::from_str(&text).unwrap_or(Value::Null), text)
}

/// The app without the fixture's confirmation: a fresh installation.
async fn fresh(name: &str) -> TestApp {
    let app = TestApp::new(name).await;
    sqlx::query("DELETE FROM system_settings WHERE key = ?").bind(scan_terms::KEY).execute(&app.pool).await.unwrap();
    app
}

async fn audit_rows(app: &TestApp, event: &str) -> Vec<(String, String)> {
    sqlx::query_as("SELECT actor, details FROM security_audit_chain WHERE event = ? ORDER BY id")
        .bind(event)
        .fetch_all(&app.pool)
        .await
        .unwrap_or_default()
}

#[tokio::test]
async fn a_fresh_installation_refuses_scans_until_an_admin_confirms() {
    let app = fresh("scan-terms-refuse").await;
    let admin = common::session_with_user(&app.pool, "admin", "Administrator").await;
    let viewer = common::session_with_user(&app.pool, "vera", "Viewer").await;

    let (status, body, _) = call(&app, &viewer, Method::GET, "/api/system/scan-terms", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["accepted"], json!(false));

    for uri in ["/api/it-assets/scan-network", "/api/snmp/devices", "/api/host-inventory/ssh-hosts", "/api/security/scan-url", "/api/calendar/items/4/run-now"] {
        let (status, body, _) = call(&app, &admin, Method::POST, uri, Some(json!({}))).await;
        assert_eq!(status, StatusCode::CONFLICT, "{uri}");
        assert_eq!(body["detail"], json!(scan_terms::REFUSAL), "{uri}");
    }
    // the role is checked first: a Viewer gets 403, not the terms
    let (status, _, _) = call(&app, &viewer, Method::POST, "/api/it-assets/scan-network", Some(json!({}))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // reading is never gated
    let (status, _, _) = call(&app, &admin, Method::GET, "/api/snmp/devices", None).await;
    assert_ne!(status, StatusCode::CONFLICT);

    // only an Admin confirms
    let (status, _, _) = call(&app, &viewer, Method::POST, "/api/system/scan-terms/accept", None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(audit_rows(&app, scan_terms::AUDIT_EVENT).await.is_empty());

    let (status, body, _) = call(&app, &admin, Method::POST, "/api/system/scan-terms/accept", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["accepted"], json!(true));
    assert_eq!(body["by"], json!("admin"));
    assert_eq!(body["how"], json!(scan_terms::HOW_DIALOG));
    assert!(body["at"].as_str().is_some_and(|at| !at.is_empty()));
    let rows = audit_rows(&app, scan_terms::AUDIT_EVENT).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0, "admin");

    // once per installation: a second confirmation keeps the first and is not audited again
    let other = common::session_with_user(&app.pool, "root2", "IT Manager").await;
    let (_, body, _) = call(&app, &other, Method::POST, "/api/system/scan-terms/accept", None).await;
    assert_eq!(body["by"], json!("admin"));
    assert_eq!(audit_rows(&app, scan_terms::AUDIT_EVENT).await.len(), 1);

    let (_, body, _) = call(&app, &viewer, Method::GET, "/api/system/scan-terms", None).await;
    assert_eq!(body["accepted"], json!(true));
    assert_eq!(body["by"], json!("admin"));
    // the route now reaches its handler (an empty SNMP device is refused by its own validation)
    let (status, body, _) = call(&app, &admin, Method::POST, "/api/snmp/devices", Some(json!({}))).await;
    assert_ne!(status, StatusCode::CONFLICT, "{body}");
}

#[tokio::test]
async fn an_installation_with_scan_history_counts_as_accepted() {
    let app = fresh("scan-terms-seed").await;
    let admin = common::session_with_user(&app.pool, "admin", "Administrator").await;
    sqlx::query("CREATE TABLE lan_scan_history (id INTEGER PRIMARY KEY, scanned_at TEXT)").execute(&app.pool).await.unwrap();
    sqlx::query("INSERT INTO lan_scan_history (scanned_at) VALUES ('2026-10-01')").execute(&app.pool).await.unwrap();
    // reading the status never writes it: the seed is a startup step (s20t B17)
    let (_, body, _) = call(&app, &admin, Method::GET, "/api/system/scan-terms", None).await;
    assert_eq!(body["accepted"], json!(false), "{body}");
    assert!(audit_rows(&app, scan_terms::AUDIT_EVENT).await.is_empty());
    scan_terms::seed_existing_installation(&app.pool).await;
    scan_terms::seed_existing_installation(&app.pool).await;

    let (status, body, _) = call(&app, &admin, Method::POST, "/api/snmp/devices", Some(json!({}))).await;
    assert_ne!(status, StatusCode::CONFLICT, "{body}");
    let (_, body, _) = call(&app, &admin, Method::GET, "/api/system/scan-terms", None).await;
    assert_eq!(body["accepted"], json!(true));
    assert_eq!(body["how"], json!(scan_terms::HOW_EXISTING));
    assert_eq!(body["by"], json!("system"));
    let rows = audit_rows(&app, scan_terms::AUDIT_EVENT).await;
    assert_eq!(rows.len(), 1, "seeded once: {rows:?}");
    assert!(rows[0].1.contains("existing_installation"));
}

#[tokio::test]
async fn a_stored_value_that_is_not_a_confirmation_refuses() {
    let app = fresh("scan-terms-damaged").await;
    let admin = common::session_with_user(&app.pool, "admin", "Administrator").await;
    sqlx::query("CREATE TABLE ssh_hosts (id INTEGER PRIMARY KEY)").execute(&app.pool).await.unwrap();
    sqlx::query("INSERT INTO ssh_hosts DEFAULT VALUES").execute(&app.pool).await.unwrap();
    for stored in [r#"{"accepted": false}"#, "not json"] {
        sqlx::query("INSERT INTO system_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
            .bind(scan_terms::KEY)
            .bind(stored)
            .execute(&app.pool)
            .await
            .unwrap();
        let (status, _, _) = call(&app, &admin, Method::POST, "/api/host-inventory/ssh-hosts/1/collect", None).await;
        assert_eq!(status, StatusCode::CONFLICT, "{stored}");
    }
}

#[test]
fn every_gated_pattern_is_a_route_of_the_app() {
    let sources = [include_str!("../src/app.rs"), include_str!("../src/host_inventory/routes.rs")].concat();
    for (method, pattern) in scan_terms::GATED {
        assert_eq!(method, "POST");
        assert!(sources.contains(&format!(".route(\"{pattern}\"")), "{pattern} is not a route");
    }
}

#[tokio::test]
async fn about_is_open_to_every_user_and_the_source_link_is_checked() {
    let app = TestApp::new("about-page").await;
    let admin = common::session_with_user(&app.pool, "admin", "Administrator").await;
    let viewer = common::session_with_user(&app.pool, "vera", "Viewer").await;
    std::env::remove_var(omnia_backend_rust::about::SOURCE_URL_ENV);

    let (status, body, _) = call(&app, &viewer, Method::GET, "/api/system/about", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["license"], json!("AGPL-3.0-only"));
    assert_eq!(body["copyright"], json!("Copyright (C) 2026 Salvatore Lombardo (TerraSource)"));
    assert_eq!(body["source_url"], json!(""));
    assert_eq!(body["source_url_from_env"], json!(false));
    assert_eq!(body["version"], json!(env!("CARGO_PKG_VERSION")));

    // the licence and the notices are built into the binary (an updated installation shows the
    // texts of the build it runs, whatever is on disk); both plain text
    let (status, _, text) = call(&app, &viewer, Method::GET, "/api/system/about/license", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(text.contains("GNU AFFERO GENERAL PUBLIC LICENSE") && text.contains("Version 3, 19 November 2007"));
    std::fs::write(app.root.join("THIRD_PARTY_NOTICES.md"), "# Notices <script>\n").unwrap();
    let (status, _, text) = call(&app, &viewer, Method::GET, "/api/system/about/notices", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(text, omnia_backend_rust::about::NOTICES_TEXT);
    assert!(text.contains("Third-party") || text.contains("third-party") || text.contains("Third party"));

    // the Admin field: Admin only, http(s) links only, audited
    let (status, _, _) = call(&app, &viewer, Method::PUT, "/api/settings/source-url", Some(json!({ "source_url": "https://example.org/omnia" }))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    for bad in ["javascript:alert(1)", "https://x/\"><img src=x>", "ftp://example.org"] {
        let (status, body, _) = call(&app, &admin, Method::PUT, "/api/settings/source-url", Some(json!({ "source_url": bad }))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
        assert_eq!(body["detail"], json!("invalid_source_url"));
    }
    let (status, body, _) = call(&app, &admin, Method::PUT, "/api/settings/source-url", Some(json!({ "source_url": " https://example.org/omnia " }))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["source_url"], json!("https://example.org/omnia"));
    let (_, body, _) = call(&app, &viewer, Method::GET, "/api/system/about", None).await;
    assert_eq!(body["source_url"], json!("https://example.org/omnia"));
    assert_eq!(audit_rows(&app, "settings_changed:source_url").await.len(), 1);

    // the environment wins and locks the field
    std::env::set_var(omnia_backend_rust::about::SOURCE_URL_ENV, "https://git.example.net/omnia");
    let (_, body, _) = call(&app, &viewer, Method::GET, "/api/system/about", None).await;
    assert_eq!(body["source_url"], json!("https://git.example.net/omnia"));
    assert_eq!(body["source_url_from_env"], json!(true));
    let (status, body, _) = call(&app, &admin, Method::PUT, "/api/settings/source-url", Some(json!({ "source_url": "" }))).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["detail"], json!("source_url_set_by_environment"));
    std::env::remove_var(omnia_backend_rust::about::SOURCE_URL_ENV);
}

// Session 20b-lic: the Terms of Use are built in like the licence, open to every logged-in user
// (Read level) as plain text, and "About Omnia" carries the SHA-256 of the running program.
#[tokio::test]
async fn the_terms_of_use_and_the_program_hash_are_open_to_every_user() {
    let app = TestApp::new("about-terms").await;
    let viewer = common::session_with_user(&app.pool, "vera", "Viewer").await;

    let on_disk = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../docs/TERMS_OF_USE.md")).unwrap();
    let request = Request::get("/api/system/about/terms").header("cookie", format!("omnia_session={viewer}")).body(Body::empty()).unwrap();
    let response = app.from(LAN_CLIENT).oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["content-type"], "text/plain; charset=utf-8");
    let text = String::from_utf8(axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap().to_vec()).unwrap();
    assert_eq!(text, on_disk, "the built-in text is docs/TERMS_OF_USE.md");
    assert_eq!(text, omnia_backend_rust::about::TERMS_TEXT);
    assert!(text.starts_with("# Terms of use"));

    // no session, no text
    let (status, _, _) = call(&app, "not-a-session", Method::GET, "/api/system/about/terms", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(omnia_backend_rust::access_control::required_level(&Method::GET, "/api/system/about/terms"), omnia_backend_rust::access_control::required_level(&Method::GET, "/api/system/about/license"));

    // the hash of the program that answers: this test binary here, hex, the same on every call
    use sha2::{Digest, Sha256};
    let expected = hex::encode(Sha256::digest(std::fs::read(std::env::current_exe().unwrap()).unwrap()));
    let (status, body, _) = call(&app, &viewer, Method::GET, "/api/system/about", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["program_sha256"], json!(expected));
    let (_, again, _) = call(&app, &viewer, Method::GET, "/api/system/about", None).await;
    assert_eq!(again["program_sha256"], body["program_sha256"]);
    assert_eq!(omnia_backend_rust::about::program_sha256().await.as_deref(), Some(expected.as_str()));
}
