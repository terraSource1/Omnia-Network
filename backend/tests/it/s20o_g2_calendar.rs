// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 20b-sec-fix (s20o), group 2: the calendar's admin password counts as a login attempt
//! of the caller's address (A1); network scans in the calendar are planned by an Admin only,
//! inside the Admin's subnet list, and checked again when they run (M3).

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{json_body, post_json, session_with_user, TestApp};
use omnia_backend_rust::passwords;
use serde_json::{json, Value};
use tower::ServiceExt;

/// An IPv6 documentation address: never a real firewall rule (bans touch IPv4 only).
const GUESSER: &str = "[2001:db8::a1]:40000";
const ADMIN_PASSWORD: &str = "Tram-Verde-Lago-42";

async fn exec(app: &TestApp, sql: &str) {
    sqlx::query(sql).execute(&app.pool).await.unwrap_or_else(|e| panic!("{sql}: {e}"));
}

async fn calendar_app(name: &str) -> TestApp {
    common::fake_iptables(false);
    let app = TestApp::new(name).await;
    exec(
        &app,
        "CREATE TABLE scheduled_scans (id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, item_type TEXT DEFAULT 'scan', \
         scan_type TEXT DEFAULT 'globale', target TEXT DEFAULT '', department TEXT DEFAULT '', device_filter TEXT DEFAULT '', \
         scheduled_date TEXT NOT NULL, scheduled_time TEXT NOT NULL, send_email INTEGER DEFAULT 1, recipient_email TEXT DEFAULT '', \
         notes TEXT DEFAULT '', location TEXT DEFAULT 'Tutte', created_by TEXT DEFAULT '', priority TEXT DEFAULT 'Media', \
         status TEXT DEFAULT 'Pianificata', recurrence TEXT DEFAULT 'none', last_run_timestamp TIMESTAMP, \
         created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)",
    )
    .await;
    sqlx::query("INSERT INTO users (username, password, role) VALUES ('chief', ?, 'Administrator')")
        .bind(passwords::hash_password(ADMIN_PASSWORD))
        .execute(&app.pool)
        .await
        .unwrap();
    exec(&app, "INSERT INTO scheduled_scans (id, title, item_type, scheduled_date, scheduled_time, created_by) VALUES (1, 'note', 'agenda_note', '2030-01-01', '09:00', 'mara')").await;
    app
}

async fn send(app: &TestApp, peer: &str, token: &str, method: &str, uri: &str, body: Value) -> (StatusCode, Value) {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("cookie", format!("omnia_session={token}"))
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = app.from(peer).oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

fn reschedule(password: &str) -> Value {
    json!({ "new_date": "2030-01-03", "new_time": "04:00", "admin_password": password })
}

#[tokio::test]
async fn wrong_admin_passwords_on_the_calendar_lock_the_address_like_failed_logins() {
    let app = calendar_app("s20o-g2-a1").await;
    let manager = session_with_user(&app.pool, "mara", "Manager").await;
    let uri = "/api/calendar/items/1/reschedule";

    for attempt in 1..=5 {
        let (status, body) = send(&app, GUESSER, &manager, "POST", uri, reschedule(&format!("wrong{attempt}"))).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "attempt {attempt}: {body}");
    }
    let (status, body) = send(&app, GUESSER, &manager, "POST", uri, reschedule("wrong6")).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    // locked: even the right password is not checked any more
    let (status, _) = send(&app, GUESSER, &manager, "POST", uri, reschedule(ADMIN_PASSWORD)).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    let date: String = sqlx::query_scalar("SELECT scheduled_date FROM scheduled_scans WHERE id = 1").fetch_one(&app.pool).await.unwrap();
    assert_eq!(date, "2030-01-01", "nothing moved");

    // the address is locked for logins too
    let login = json!({ "username": "chief", "password": ADMIN_PASSWORD }).to_string();
    let response = app.from(GUESSER).oneshot(post_json("/api/login", "s20o-g2", &login)).await.unwrap();
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS, "{}", json_body(response).await);

    // another address is not affected, and the right password still works there
    let (status, body) = send(&app, "[2001:db8::a2]:40000", &manager, "POST", uri, reschedule(ADMIN_PASSWORD)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn every_calendar_admin_password_check_counts() {
    let app = calendar_app("s20o-g2-a1-all").await;
    let manager = session_with_user(&app.pool, "mara", "Manager").await;
    exec(&app, "INSERT INTO scheduled_scans (id, title, item_type, scheduled_date, scheduled_time) VALUES (2, 'scan', 'scan', '2030-01-01', '09:00')").await;
    exec(&app, "CREATE TABLE scheduled_scan_results (id INTEGER PRIMARY KEY, schedule_id INTEGER, location TEXT, department TEXT)").await;
    exec(&app, "INSERT INTO scheduled_scan_results (id, schedule_id) VALUES (1, 2)").await;
    let peer = "[2001:db8::b1]:40000";
    let wrong = json!({ "admin_password": "nope" });
    let tries = [
        ("PUT", "/api/calendar/items/2", json!({ "title": "renamed", "admin_password": "nope" })),
        ("POST", "/api/calendar/items/2/reschedule", reschedule("nope")),
        ("DELETE", "/api/calendar/items/2", wrong.clone()),
        // no password at all is not a guess: refused, not counted
        ("DELETE", "/api/calendar/items/2", json!({})),
        ("DELETE", "/api/calendar/results/1", wrong.clone()),
        ("DELETE", "/api/calendar/results/1", wrong.clone()),
    ];
    for (method, uri, body) in tries {
        let (status, answer) = send(&app, peer, &manager, method, uri, body).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {uri}: {answer}");
    }
    let (status, _) = send(&app, peer, &manager, "DELETE", "/api/calendar/results/1", wrong).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "five failures over four routes lock the address");
    let kept: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM scheduled_scans").fetch_one(&app.pool).await.unwrap();
    assert_eq!(kept, 2);
}

// ---------- M3: network scans in the calendar are the Admin's, inside the Admin's subnet list ----------

/// A private block for the Admin's list (never scanned here: only the checks run).
const LISTED: &str = "10.55.0.0/20";

async fn save_subnet_list(app: &TestApp, admin: &str) {
    let (status, body) = send(app, "[2001:db8::c1]:40000", admin, "PUT", "/api/it-assets/scan-subnets", json!({ "subnets": [LISTED] })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

fn plan(fields: Value) -> Value {
    let mut body = json!({ "title": "rete", "scheduled_date": "2031-01-01", "scheduled_time": "03:00", "send_email": false });
    body.as_object_mut().unwrap().extend(fields.as_object().unwrap().clone());
    body
}

async fn results_table(app: &TestApp) {
    exec(
        app,
        "CREATE TABLE scheduled_scan_results (id INTEGER PRIMARY KEY AUTOINCREMENT, schedule_id INTEGER, execution_timestamp TEXT, \
         scan_title TEXT, scan_type TEXT, target TEXT, department TEXT, location TEXT, total_devices INTEGER, new_devices INTEGER, \
         registered_devices INTEGER, duration_seconds REAL, status TEXT, email_sent INTEGER, email_recipient TEXT, summary TEXT, devices_json TEXT)",
    )
    .await;
}

#[tokio::test]
async fn a_manager_cannot_plan_a_network_scan() {
    let app = calendar_app("s20o-g2-m3-manager").await;
    let manager = session_with_user(&app.pool, "mara", "Manager").await;
    let peer = "[2001:db8::c2]:40000";
    for body in [plan(json!({ "item_type": "scan", "scan_type": "globale", "target": "127.0.0.1/32" })), plan(json!({}))] {
        let (status, answer) = send(&app, peer, &manager, "POST", "/api/calendar/schedule", body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
        assert_eq!(answer["code"], "scan_admin_only");
    }
    // notes stay the Manager's
    let (status, answer) = send(&app, peer, &manager, "POST", "/api/calendar/schedule", plan(json!({ "item_type": "agenda_note" }))).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let scans: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM scheduled_scans WHERE item_type = 'scan'").fetch_one(&app.pool).await.unwrap();
    assert_eq!(scans, 0);
}

#[tokio::test]
async fn an_admin_plans_network_scans_only_inside_the_subnet_list() {
    let app = calendar_app("s20o-g2-m3-admin").await;
    let admin = session_with_user(&app.pool, "boss", "Administrator").await;
    let peer = "[2001:db8::c3]:40000";
    // no list saved yet: an explicit target is refused, no target (the detected LAN) is not
    let (status, answer) = send(&app, peer, &admin, "POST", "/api/calendar/schedule", plan(json!({ "target": "10.55.3.9" }))).await;
    assert_eq!((status, answer["code"].as_str()), (StatusCode::BAD_REQUEST, Some("scan_target_outside_list")), "{answer}");
    save_subnet_list(&app, &admin).await;
    for target in ["10.56.0.1", "203.0.113.5", "10.55.16.1", "10.54.255.0/24", "printer-room", "10.55.3"] {
        let (status, answer) = send(&app, peer, &admin, "POST", "/api/calendar/schedule", plan(json!({ "target": target }))).await;
        assert_eq!((status, answer["code"].as_str()), (StatusCode::BAD_REQUEST, Some("scan_target_outside_list")), "{target}: {answer}");
    }
    for target in ["10.55.3.9", "10.55.12.0/24", "", "127.0.0.0/24"] {
        let (status, answer) = send(&app, peer, &admin, "POST", "/api/calendar/schedule", plan(json!({ "target": target }))).await;
        assert_eq!(status, StatusCode::OK, "{target}: {answer}");
    }
    // an edit cannot move a scan outside the list either
    let (status, answer) =
        send(&app, peer, &admin, "PUT", "/api/calendar/items/2", json!({ "target": "203.0.113.5", "admin_password": ADMIN_PASSWORD })).await;
    assert_eq!((status, answer["code"].as_str()), (StatusCode::BAD_REQUEST, Some("scan_target_outside_list")), "{answer}");
}

#[tokio::test]
async fn the_runner_refuses_scans_planned_before_the_rules() {
    let app = calendar_app("s20o-g2-m3-runner").await;
    results_table(&app).await;
    let admin = session_with_user(&app.pool, "boss", "Administrator").await;
    session_with_user(&app.pool, "mara", "Manager").await;
    save_subnet_list(&app, &admin).await;
    // 0.0.0.x is never in a list and goes nowhere; loopback is allowed, so the Manager's item names it
    exec(
        &app,
        "INSERT INTO scheduled_scans (id, title, item_type, target, scheduled_date, scheduled_time, created_by) VALUES \
         (10, 'outside', 'scan', '0.0.0.5', '2030-01-01', '09:00', 'boss'), \
         (11, 'by-manager', 'scan', '127.0.0.1/32', '2030-01-01', '09:00', 'mara')",
    )
    .await;
    for id in [10, 11] {
        let (status, run) = send(&app, "[2001:db8::c4]:40000", &admin, "POST", &format!("/api/calendar/items/{id}/run-now"), Value::Null).await;
        assert_eq!(status, StatusCode::OK, "{run}");
        assert_eq!((run["status"].as_str(), run["code"].as_str()), (Some("error"), Some("scan_not_allowed")), "{id}: {run}");
        let status: String = sqlx::query_scalar("SELECT status FROM scheduled_scans WHERE id = ?").bind(id).fetch_one(&app.pool).await.unwrap();
        assert_eq!(status, "Fallita");
        let (result, devices): (String, i64) =
            sqlx::query_as("SELECT status, total_devices FROM scheduled_scan_results WHERE schedule_id = ?").bind(id).fetch_one(&app.pool).await.unwrap();
        assert_eq!((result.as_str(), devices), ("Fallita", 0));
    }
}
