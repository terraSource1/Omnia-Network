// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 20c: what the backend writes by itself names nobody and no example site. The author
//! of a calendar item is the caller, a sector without a type stays without one, and the rescue
//! key resets only the user it names.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use common::{json_body, session_with_user, TestApp, LAN_CLIENT};
use tower::ServiceExt;

const RESCUE_KEY: &str = "OMNIA-RESCUE-AAAA-BBBB-CCCC-DDDD";

async fn send(app: &TestApp, token: Option<&str>, method: &str, uri: &str, body: &str) -> Response {
    let mut request = Request::builder().method(method).uri(uri).header("content-type", "application/json");
    if let Some(token) = token {
        request = request.header("cookie", format!("omnia_session={token}"));
    }
    app.from(LAN_CLIENT).oneshot(request.body(Body::from(body.to_string())).unwrap()).await.unwrap()
}

async fn exec(app: &TestApp, sql: &str) {
    sqlx::query(sql).execute(&app.pool).await.unwrap_or_else(|e| panic!("{sql}: {e}"));
}

#[tokio::test]
async fn an_unconfigured_rescue_key_is_refused_with_a_code() {
    let app = TestApp::new("neutral-rescue-off").await;
    let body = format!(r#"{{"username":"boss","rescue_key":"{RESCUE_KEY}","new_password":"Tram-Verde-Lago-42"}}"#);
    let response = send(&app, None, "POST", "/api/setup/rescue-reset", &body).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(response).await["code"], "rescue_not_configured");
}

#[tokio::test]
async fn a_calendar_item_is_signed_by_the_caller_not_by_the_body() {
    let app = TestApp::new("neutral-calendar").await;
    exec(
        &app,
        "CREATE TABLE scheduled_scans (id INTEGER PRIMARY KEY, title TEXT, item_type TEXT DEFAULT 'scan', scan_type TEXT, target TEXT, \
         department TEXT DEFAULT '', scheduled_date TEXT, scheduled_time TEXT, location TEXT, status TEXT, notes TEXT, recurrence TEXT, \
         created_at TEXT, updated_at TEXT, device_filter TEXT, send_email INTEGER, recipient_email TEXT, created_by TEXT DEFAULT '', \
         priority TEXT, last_run_timestamp TEXT)",
    )
    .await;
    let token = session_with_user(&app.pool, "mara", "Manager").await;
    for (title, extra) in [("plain", ""), ("claimed", r#","created_by":"someone-else""#)] {
        // a note: network scans are the Admin's since s20o M3
        let body = format!(r#"{{"title":"{title}","item_type":"agenda_note","scheduled_date":"2026-12-01","scheduled_time":"09:00"{extra}}}"#);
        let response = send(&app, Some(&token), "POST", "/api/calendar/schedule", &body).await;
        assert_eq!(response.status(), StatusCode::OK, "{title}");
    }
    let authors: Vec<String> = sqlx::query_scalar("SELECT created_by FROM scheduled_scans ORDER BY id").fetch_all(&app.pool).await.unwrap();
    assert_eq!(authors, ["mara", "mara"]);
}

#[tokio::test]
async fn a_sector_without_type_or_icon_gets_none() {
    let app = TestApp::new("neutral-sector").await;
    exec(
        &app,
        "CREATE TABLE Settori_Aziendali (ID INTEGER PRIMARY KEY AUTOINCREMENT, Nome TEXT NOT NULL UNIQUE, Codice TEXT, Tipo TEXT DEFAULT '', \
         Descrizione TEXT, Icona TEXT DEFAULT '', tenant_id TEXT DEFAULT 'default', facility_type TEXT DEFAULT 'universal', \
         created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)",
    )
    .await;
    let token = session_with_user(&app.pool, "mara", "Manager").await;
    let response = send(&app, Some(&token), "POST", "/api/fleet/sectors", r#"{"Nome":"Area 1"}"#).await;
    assert_eq!(response.status(), StatusCode::OK);
    let stored: (String, String) = sqlx::query_as("SELECT Tipo, Icona FROM Settori_Aziendali WHERE Nome = 'Area 1'").fetch_one(&app.pool).await.unwrap();
    assert_eq!(stored, (String::new(), String::new()));
}

#[tokio::test]
async fn the_rescue_key_never_resets_the_first_admin_for_an_unknown_name() {
    let app = TestApp::new("neutral-rescue").await;
    let first_hash = omnia_backend_rust::passwords::hash_password("First-Admin-Pass-1");
    sqlx::query("INSERT INTO users (username, password, role) VALUES ('boss', ?, 'Administrator')").bind(&first_hash).execute(&app.pool).await.unwrap();
    sqlx::query("INSERT INTO users (username, password, role) VALUES ('mara', 'x', 'Worker')").execute(&app.pool).await.unwrap();
    sqlx::query("INSERT INTO system_settings (key, value) VALUES ('recovery_key_hash', ?)")
        .bind(omnia_backend_rust::passwords::hash_password(RESCUE_KEY))
        .execute(&app.pool)
        .await
        .unwrap();
    let reset = |username: &str| format!(r#"{{"username":"{username}","rescue_key":"{RESCUE_KEY}","new_password":"Tram-Verde-Lago-42"}}"#);

    let refused = send(&app, None, "POST", "/api/setup/rescue-reset", &reset("bosss")).await;
    assert_eq!(refused.status(), StatusCode::NOT_FOUND);
    assert_eq!(json_body(refused).await["code"], "rescue_user_unknown");
    let password: String = sqlx::query_scalar("SELECT password FROM users WHERE username = 'boss'").fetch_one(&app.pool).await.unwrap();
    assert_eq!(password, first_hash, "a typo in the name changes nobody's password");

    // the key was not used up: the right name still works, and only that user changes; a
    // non-administrator is refused since the security test 2026-11-16 (B4)
    let not_admin = send(&app, None, "POST", "/api/setup/rescue-reset", &reset("mara")).await;
    assert_eq!(not_admin.status(), StatusCode::FORBIDDEN);
    sqlx::query("UPDATE users SET role = 'IT Manager' WHERE username = 'mara'").execute(&app.pool).await.unwrap();
    let done = send(&app, None, "POST", "/api/setup/rescue-reset", &reset("mara")).await;
    assert_eq!(done.status(), StatusCode::OK);
    assert_eq!(json_body(done).await["username"], "mara");
    let password: String = sqlx::query_scalar("SELECT password FROM users WHERE username = 'boss'").fetch_one(&app.pool).await.unwrap();
    assert_eq!(password, first_hash);
}
