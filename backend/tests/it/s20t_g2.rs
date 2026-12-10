// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 2c (s20t), group 2, fixes of the security test of 2026-11-17: the calendar's admin
//! password takes its attempt before Argon2 (M4); a Local Manager writes only devices of their own
//! site and department through the CSV import, batch onboarding and device creation (M7); calendar
//! items are not scan history and reading the scan terms never writes them (B17); a Manager cannot
//! turn an item into a malware scan and the runner checks who planned one (B18); user names are
//! unique without case and a DELETE of no account is a 404 (B19); an Administrator account is
//! changed only with the caller's own password and never loses its last unlocked Administrator
//! (B15); a deleted user takes its known login addresses along.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{session_with_user, TestApp};
use omnia_backend_rust::{passwords, scan_terms, sessions};
use serde_json::{json, Value};
use tower::ServiceExt;

const ADMIN_PASSWORD: &str = "Tram-Verde-Lago-42";
const DEPUTY_PASSWORD: &str = "Fiume-Nero-Ponte-77";
const ITM_PASSWORD: &str = "Monte-Alto-Vento-19";
const NEW_PASSWORD: &str = "Nuova-Strada-Sole-58";

async fn exec(app: &TestApp, sql: &str) {
    sqlx::query(sql).execute(&app.pool).await.unwrap_or_else(|e| panic!("{sql}: {e}"));
}

async fn count(app: &TestApp, sql: &str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(&app.pool).await.unwrap_or_else(|e| panic!("{sql}: {e}"))
}

fn request(peer_token: Option<&str>, method: &str, uri: &str, body: &Value) -> Request<Body> {
    let mut builder = Request::builder().method(method).uri(uri).header("content-type", "application/json");
    if let Some(token) = peer_token {
        builder = builder.header("cookie", format!("omnia_session={token}"));
    }
    let body = if body.is_null() { Body::empty() } else { Body::from(body.to_string()) };
    builder.body(body).unwrap()
}

async fn send(app: &TestApp, peer: &str, token: Option<&str>, method: &str, uri: &str, body: Value) -> (StatusCode, Value) {
    let response = app.from(peer).oneshot(request(token, method, uri, &body)).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

/// `count` requests sent at once from `peer`: their statuses.
async fn burst(app: &TestApp, peer: &str, token: &str, method: &str, uri: &str, body: Value, count: usize) -> Vec<StatusCode> {
    let mut set = tokio::task::JoinSet::new();
    for _ in 0..count {
        let router = app.from(peer);
        let request = request(Some(token), method, uri, &body);
        set.spawn(async move { router.oneshot(request).await.unwrap().status() });
    }
    let mut statuses = Vec::new();
    while let Some(status) = set.join_next().await {
        statuses.push(status.unwrap());
    }
    statuses
}

async fn add_user(app: &TestApp, username: &str, role: &str, password: &str) {
    sqlx::query("INSERT INTO users (username, password, role, scope, assigned_location, allowed_areas) VALUES (?, ?, ?, 'Global', '', '[]')")
        .bind(username)
        .bind(passwords::hash_password(password))
        .bind(role)
        .execute(&app.pool)
        .await
        .unwrap();
}

// ---------- M4: the calendar's admin password takes its attempt before Argon2 ----------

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
    exec(
        &app,
        "CREATE TABLE scheduled_scan_results (id INTEGER PRIMARY KEY AUTOINCREMENT, schedule_id INTEGER, execution_timestamp TEXT, \
         scan_title TEXT, scan_type TEXT, target TEXT, department TEXT, location TEXT, total_devices INTEGER, new_devices INTEGER, \
         registered_devices INTEGER, duration_seconds REAL, status TEXT, email_sent INTEGER, email_recipient TEXT, summary TEXT, devices_json TEXT)",
    )
    .await;
    add_user(&app, "chief", "Administrator", ADMIN_PASSWORD).await;
    exec(&app, "INSERT INTO scheduled_scans (id, title, item_type, scheduled_date, scheduled_time, created_by) VALUES (1, 'note', 'agenda_note', '2030-01-01', '09:00', 'mara')").await;
    app
}

fn reschedule(password: &str) -> Value {
    json!({ "new_date": "2030-01-03", "new_time": "04:00", "admin_password": password })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_wrong_admin_passwords_on_the_calendar_stop_at_the_limit() {
    let app = calendar_app("s20t-g2-m4").await;
    let manager = session_with_user(&app.pool, "mara", "Manager").await;
    let peer = "[2001:db8::d1]:40000";
    let statuses = burst(&app, peer, &manager, "POST", "/api/calendar/items/1/reschedule", reschedule("wrong-guess"), 40).await;
    let checked = statuses.iter().filter(|s| **s == StatusCode::UNAUTHORIZED).count();
    let refused = statuses.iter().filter(|s| **s == StatusCode::TOO_MANY_REQUESTS).count();
    assert!(checked <= 5, "at most the limit is verified: {statuses:?}");
    assert_eq!(checked + refused, 40, "{statuses:?}");
    assert_eq!(count(&app, "SELECT COUNT(*) FROM scheduled_scans WHERE scheduled_date = '2030-01-01'").await, 1, "nothing moved");

    // a right password gives its attempt back: many in a row never lock the address
    let other = "[2001:db8::d2]:40000";
    for round in 0..7 {
        let (status, body) = send(&app, other, Some(&manager), "POST", "/api/calendar/items/1/reschedule", reschedule(ADMIN_PASSWORD)).await;
        assert_eq!(status, StatusCode::OK, "round {round}: {body}");
    }
}

// ---------- B18: malware scans in the calendar are the Admin's ----------

#[tokio::test]
async fn a_manager_cannot_turn_an_item_into_a_malware_scan() {
    let app = calendar_app("s20t-g2-b18-update").await;
    let manager = session_with_user(&app.pool, "mara", "Manager").await;
    let peer = "[2001:db8::d3]:40000";
    let folder = app.root.join("data");
    let change = json!({ "item_type": "malware_scan", "target": folder.to_string_lossy(), "admin_password": ADMIN_PASSWORD });
    let (status, body) = send(&app, peer, Some(&manager), "PUT", "/api/calendar/items/1", change.clone()).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let kind: String = sqlx::query_scalar("SELECT item_type FROM scheduled_scans WHERE id = 1").fetch_one(&app.pool).await.unwrap();
    assert_eq!(kind, "agenda_note");
    // the Admin may
    let admin = session_with_user(&app.pool, "boss", "Administrator").await;
    let (status, body) = send(&app, peer, Some(&admin), "PUT", "/api/calendar/items/1", change).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn the_runner_refuses_a_malware_scan_not_planned_by_an_admin() {
    let app = calendar_app("s20t-g2-b18-runner").await;
    let admin = session_with_user(&app.pool, "boss", "Administrator").await;
    session_with_user(&app.pool, "mara", "Manager").await;
    let folder = app.root.join("data").to_string_lossy().into_owned();
    sqlx::query("INSERT INTO scheduled_scans (id, title, item_type, target, scheduled_date, scheduled_time, created_by) VALUES (20, 'm', 'malware_scan', ?, '2030-01-01', '09:00', 'mara')")
        .bind(&folder)
        .execute(&app.pool)
        .await
        .unwrap();
    let (status, run) = send(&app, "[2001:db8::d4]:40000", Some(&admin), "POST", "/api/calendar/items/20/run-now", Value::Null).await;
    assert_eq!(status, StatusCode::OK, "{run}");
    assert_eq!((run["status"].as_str(), run["code"].as_str()), (Some("error"), Some("scan_not_allowed")), "{run}");
    let status: String = sqlx::query_scalar("SELECT status FROM scheduled_scans WHERE id = 20").fetch_one(&app.pool).await.unwrap();
    assert_eq!(status, "Fallita");
}

// ---------- B17: calendar items are not scan history; reading never writes ----------

async fn stored_terms(app: &TestApp) -> Option<String> {
    sqlx::query_scalar("SELECT value FROM system_settings WHERE key = ?").bind(scan_terms::KEY).fetch_optional(&app.pool).await.unwrap()
}

#[tokio::test]
async fn only_scans_that_ran_count_as_history_and_only_at_startup() {
    let app = calendar_app("s20t-g2-b17").await;
    exec(&app, "DELETE FROM system_settings WHERE key = 'scan_terms_accepted'").await;
    let manager = session_with_user(&app.pool, "mara", "Manager").await;
    // a Manager's planned item, a refused run and a malware scan of a folder are no network scan
    exec(&app, "INSERT INTO scheduled_scan_results (schedule_id, scan_type, status) VALUES (1, 'globale', 'Fallita'), (1, 'malware', 'Completata')").await;
    let (status, body) = send(&app, "[2001:db8::d5]:40000", Some(&manager), "GET", "/api/system/scan-terms", Value::Null).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(stored_terms(&app).await, None, "a GET writes nothing");
    scan_terms::seed_existing_installation(&app.pool).await;
    assert_eq!(stored_terms(&app).await, None, "no history: nothing seeded");

    exec(&app, "INSERT INTO scheduled_scan_results (schedule_id, scan_type, status) VALUES (1, 'globale', 'Completata')").await;
    let _ = send(&app, "[2001:db8::d5]:40000", Some(&manager), "GET", "/api/system/scan-terms", Value::Null).await;
    assert_eq!(stored_terms(&app).await, None, "still nothing from a GET");
    scan_terms::seed_existing_installation(&app.pool).await;
    let stored: Value = serde_json::from_str(&stored_terms(&app).await.expect("seeded at startup")).unwrap();
    assert_eq!((stored["accepted"].as_bool(), stored["how"].as_str()), (Some(true), Some(scan_terms::HOW_EXISTING)));
}

// ---------- B19, B15 and known addresses: user management ----------

async fn users_app(name: &str) -> TestApp {
    common::fake_iptables(false);
    let app = TestApp::new(name).await;
    // the login defence tables (locks, known addresses) are created with the context
    omnia_backend_rust::two_factor::ensure_tables(&app.pool).await.unwrap();
    add_user(&app, "chief", "Administrator", ADMIN_PASSWORD).await;
    add_user(&app, "deputy", "Administrator", DEPUTY_PASSWORD).await;
    add_user(&app, "itm", "IT Manager", ITM_PASSWORD).await;
    add_user(&app, "anna", "Worker", "Worker-Pass-Lago-11").await;
    app
}

fn user_body(username: &str, role: &str, password: &str) -> Value {
    json!({ "username": username, "password": password, "role": role, "scope": "Global", "assigned_location": "",
            "assigned_department": "Tutti", "allowed_areas": [] })
}

fn with_current(mut body: Value, current: &str) -> Value {
    body["current_password"] = json!(current);
    body
}

async fn session(app: &TestApp, username: &str, role: &str) -> String {
    sessions::create(&app.pool, username, role, "10.99.0.7").await.unwrap()
}

async fn sessions_of(app: &TestApp, username: &str) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM user_sessions WHERE username = ?").bind(username).fetch_one(&app.pool).await.unwrap()
}

#[tokio::test]
async fn user_names_are_unique_without_case_and_a_delete_of_nobody_is_a_404() {
    let app = users_app("s20t-g2-b19").await;
    let admin = session(&app, "chief", "Administrator").await;
    let peer = "[2001:db8::e1]:40000";
    let (status, body) = send(&app, peer, Some(&admin), "POST", "/api/users", user_body("ANNA", "Viewer", "Viewer-Pass-Lago-22")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(count(&app, "SELECT COUNT(*) FROM users WHERE LOWER(username) = 'anna'").await, 1);

    // a name nobody has: 404, and nobody's sessions end
    let anna = session(&app, "anna", "Worker").await;
    let (status, body) = send(&app, peer, Some(&admin), "DELETE", "/api/users/nobody", Value::Null).await;
    assert_eq!((status, body["detail"].as_str()), (StatusCode::NOT_FOUND, Some("user_not_found")));
    let (status, _) = send(&app, peer, Some(&admin), "PUT", "/api/users/nobody", user_body("nobody", "Worker", "")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(sessions_of(&app, "anna").await, 1);
    assert!(!anna.is_empty());

    // another case names the same account; its known addresses go with it
    exec(&app, "INSERT INTO login_known_ips (username, ip, last_seen) VALUES ('anna', '10.0.0.9', 1)").await;
    let (status, body) = send(&app, peer, Some(&admin), "DELETE", "/api/users/ANNA", Value::Null).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(count(&app, "SELECT COUNT(*) FROM users WHERE LOWER(username) = 'anna'").await, 0);
    assert_eq!(sessions_of(&app, "anna").await, 0);
    assert_eq!(count(&app, "SELECT COUNT(*) FROM login_known_ips WHERE username = 'anna'").await, 0);

    // an old database with two accounts differing only by case: the exact name, never both
    exec(&app, "INSERT INTO users (username, password, role) VALUES ('Bob', 'x', 'Worker'), ('bob', 'x', 'Worker')").await;
    let (status, body) = send(&app, peer, Some(&admin), "DELETE", "/api/users/BOB", Value::Null).await;
    assert_eq!((status, body["detail"].as_str()), (StatusCode::CONFLICT, Some("ambiguous_name")));
    let (status, _) = send(&app, peer, Some(&admin), "DELETE", "/api/users/bob", Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    let left: Vec<String> = sqlx::query_scalar("SELECT username FROM users WHERE LOWER(username) = 'bob'").fetch_all(&app.pool).await.unwrap();
    assert_eq!(left, ["Bob"]);
}

#[tokio::test]
async fn an_administrator_is_changed_only_with_the_callers_own_password() {
    let app = users_app("s20t-g2-b15").await;
    let itm = session(&app, "itm", "IT Manager").await;
    let peer = "[2001:db8::e2]:40000";
    let new_password = user_body("deputy", "Administrator", NEW_PASSWORD);
    let demoted = user_body("deputy", "Worker", "");

    for body in [new_password.clone(), demoted.clone()] {
        let (status, answer) = send(&app, peer, Some(&itm), "PUT", "/api/users/deputy", body.clone()).await;
        assert_eq!((status, answer["detail"].as_str()), (StatusCode::BAD_REQUEST, Some("current_password_required")), "{answer}");
        let (status, answer) = send(&app, peer, Some(&itm), "PUT", "/api/users/deputy", with_current(body, DEPUTY_PASSWORD)).await;
        assert_eq!((status, answer["detail"].as_str()), (StatusCode::BAD_REQUEST, Some("current_password_wrong")), "{answer}");
    }
    let (status, answer) = send(&app, peer, Some(&itm), "DELETE", "/api/users/deputy", Value::Null).await;
    assert_eq!((status, answer["detail"].as_str()), (StatusCode::BAD_REQUEST, Some("current_password_required")), "{answer}");
    let stored: String = sqlx::query_scalar("SELECT password FROM users WHERE username = 'deputy'").fetch_one(&app.pool).await.unwrap();
    assert!(passwords::verify_password(DEPUTY_PASSWORD, &stored), "nothing changed");

    // other accounts and other fields of an Administrator need nothing more
    let (status, _) = send(&app, peer, Some(&itm), "PUT", "/api/users/anna", user_body("anna", "Manager", "")).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = send(&app, peer, Some(&itm), "PUT", "/api/users/deputy", user_body("deputy", "Administrator", "")).await;
    assert_eq!(status, StatusCode::OK);

    // with the caller's own password (another address: the wrong ones above count on this one)
    let peer = "[2001:db8::e3]:40000";
    let (status, answer) = send(&app, peer, Some(&itm), "PUT", "/api/users/deputy", with_current(new_password, ITM_PASSWORD)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let stored: String = sqlx::query_scalar("SELECT password FROM users WHERE username = 'deputy'").fetch_one(&app.pool).await.unwrap();
    assert!(passwords::verify_password(NEW_PASSWORD, &stored));
    let (status, answer) = send(&app, peer, Some(&itm), "DELETE", "/api/users/deputy", json!({ "current_password": ITM_PASSWORD })).await;
    assert_eq!(status, StatusCode::OK, "{answer}");

    // the local console is not trusted on its own (ADR 0001, section 8): without a session it changes nothing
    let (status, answer) = send(&app, "127.0.0.1:41000", None, "PUT", "/api/users/chief", with_current(user_body("chief", "Worker", ""), ITM_PASSWORD)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{answer}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wrong_own_passwords_count_as_failed_logins() {
    let app = users_app("s20t-g2-b15-limit").await;
    let itm = session(&app, "itm", "IT Manager").await;
    let peer = "[2001:db8::e4]:40000";
    let body = with_current(user_body("deputy", "Administrator", NEW_PASSWORD), "wrong-guess");
    let statuses = burst(&app, peer, &itm, "PUT", "/api/users/deputy", body, 30).await;
    let checked = statuses.iter().filter(|s| **s == StatusCode::BAD_REQUEST).count();
    assert!(checked <= 5, "at most the limit is verified: {statuses:?}");
    assert_eq!(statuses.iter().filter(|s| **s == StatusCode::TOO_MANY_REQUESTS).count(), 30 - checked, "{statuses:?}");
    // the address is locked for the right password too
    let (status, _) = send(&app, peer, Some(&itm), "PUT", "/api/users/deputy", with_current(user_body("deputy", "Administrator", NEW_PASSWORD), ITM_PASSWORD)).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn the_last_unlocked_administrator_is_neither_demoted_nor_deleted() {
    let app = users_app("s20t-g2-b15-last").await;
    exec(&app, "DELETE FROM users WHERE username = 'itm'").await;
    let chief = session(&app, "chief", "Administrator").await;
    let peer = "[2001:db8::e5]:40000";
    // deputy is locked by hand: chief is the last Administrator who can log in
    assert!(matches!(omnia_backend_rust::login_defense::lock_account_by_admin(&app.ctx, "deputy", "chief", "").await.unwrap(), omnia_backend_rust::login_defense::LockOutcome::Locked));
    let (status, answer) = send(&app, peer, Some(&chief), "PUT", "/api/users/chief", with_current(user_body("chief", "Worker", ""), ADMIN_PASSWORD)).await;
    assert_eq!((status, answer["detail"].as_str()), (StatusCode::CONFLICT, Some("last_admin")), "{answer}");
    let role: String = sqlx::query_scalar("SELECT role FROM users WHERE username = 'chief'").fetch_one(&app.pool).await.unwrap();
    assert_eq!(role, "Administrator");
    // unlocked again, deputy counts
    assert!(omnia_backend_rust::login_defense::unlock_account(&app.ctx, "deputy", "chief", "", "test").await.unwrap());
    let (status, answer) = send(&app, peer, Some(&chief), "PUT", "/api/users/chief", with_current(user_body("chief", "Worker", ""), ADMIN_PASSWORD)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
}

// ---------- M7: a Local Manager writes only devices of their own site and department ----------

const HANNOVER_MAC: &str = "AA:AA:AA:AA:AA:01";
const BERLIN_MAC: &str = "BB:BB:BB:BB:BB:02";

/// Two sites: device 1 in Hannover (department Logistica), device 2 in Berlin (Amministrazione);
/// each site's zone carries its department, so unplaced devices of that department belong to it.
async fn two_sites(name: &str) -> TestApp {
    common::fake_iptables(false);
    let app = TestApp::new(name).await;
    omnia_backend_rust::structure::store::ensure_tables(&app.pool).await.unwrap();
    exec(&app, "DROP TABLE Asset_Hardware").await;
    exec(
        &app,
        "CREATE TABLE Asset_Hardware (ID INTEGER PRIMARY KEY, Nome TEXT, Tipo_Dispositivo TEXT, Reparto TEXT, MAC_Address TEXT UNIQUE, \
         IP_Address TEXT, Stato_Manutenzione TEXT, Stato_Connessione TEXT, Ultimo_MAC_AP TEXT, Ultimo_RSSI INTEGER, Stampante_Associata TEXT, \
         Stampante_IP TEXT, Stampante_Porta INTEGER, Note TEXT, tenant_id TEXT)",
    )
    .await;
    exec(&app, "CREATE TABLE IF NOT EXISTS departments (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE)").await;
    exec(
        &app,
        &format!(
            "INSERT INTO Asset_Hardware (ID, Nome, Reparto, MAC_Address, IP_Address) VALUES \
             (1, 'scanner-hannover', 'Logistica', '{HANNOVER_MAC}', '10.1.0.1'), (2, 'pc-berlin', 'Amministrazione', '{BERLIN_MAC}', '10.2.0.2')"
        ),
    )
    .await;
    for (site, n, department) in [("Hannover", 1, "Logistica"), ("Berlin", 2, "Amministrazione")] {
        for sql in [
            format!("INSERT INTO structure_sites (id, name, legacy_location, created_at, updated_at) VALUES ({n}, 'Sede {n}', '{site}', 0, 0)"),
            format!("INSERT INTO structure_buildings (id, site_id, name, created_at, updated_at) VALUES ({n}, {n}, 'B', 0, 0)"),
            format!("INSERT INTO structure_floors (id, building_id, name, created_at, updated_at) VALUES ({n}, {n}, 'F', 0, 0)"),
            format!("INSERT INTO structure_zones (id, site_id, floor_id, name, department, created_at, updated_at) VALUES ({n}, {n}, {n}, 'Z', '{department}', 0, 0)"),
            format!("INSERT INTO structure_device_zones (kind, device_id, zone_id, assigned_at) VALUES ('hardware', {n}, {n}, 0)"),
        ] {
            exec(&app, &sql).await;
        }
    }
    exec(&app, "INSERT INTO users (username, password, role, scope, assigned_location) VALUES ('hans', 'x', 'Manager', 'Local', 'Hannover')").await;
    app
}

async fn local_manager(app: &TestApp) -> String {
    sessions::create(&app.pool, "hans", "Manager", "10.99.0.7").await.unwrap()
}

async fn import(app: &TestApp, token: &str, csv: &str) -> (StatusCode, Value) {
    let boundary = "s20tg2boundary";
    let body = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"devices.csv\"\r\nContent-Type: text/csv\r\n\r\n{csv}\r\n--{boundary}--\r\n"
    );
    let request = Request::post("/api/fleet/assets/import-csv")
        .header("cookie", format!("omnia_session={token}"))
        .header("content-type", format!("multipart/form-data; boundary={boundary}"))
        .body(Body::from(body))
        .unwrap();
    let response = app.from(common::LAN_CLIENT).oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

async fn device(app: &TestApp, id: i64) -> (String, String, String) {
    sqlx::query_as("SELECT Nome, Reparto, IP_Address FROM Asset_Hardware WHERE ID = ?").bind(id).fetch_one(&app.pool).await.unwrap()
}

const CSV_HEADER: &str = "Nome,Tipo_Dispositivo,Reparto,IP_Address,MAC_Address,Note\n";

#[tokio::test]
async fn the_csv_import_of_a_local_manager_stays_in_their_site() {
    let app = two_sites("s20t-g2-m7-import").await;
    let hans = local_manager(&app).await;
    let berlin = device(&app, 2).await;
    let rows = [
        format!("renamed,PC,Logistica,10.2.0.2,{BERLIN_MAC},taken"),     // another site's device by MAC
        "by-ip,PC,Logistica,10.2.0.2,,taken".to_string(),                 // another site's device by IP
        // the own device placed in a Hannover zone stays there whatever department it names
        format!("relabelled,PC,Amministrazione,10.1.0.1,{HANNOVER_MAC},"),
        "elsewhere,PC,Amministrazione,10.1.0.50,CC:CC:CC:CC:CC:50,".to_string(), // a new device of another site
        "bad-ip,PC,Logistica,999.1.1.1,CC:CC:CC:CC:CC:51,".to_string(),   // checked as a new device is
        "bad-mac,PC,Logistica,10.1.0.52,not-a-mac,".to_string(),
        "fresh,PC,Logistica,10.1.0.53,CC:CC:CC:CC:CC:53,".to_string(),    // a new device of the own site
        format!("renamed-own,PC,Logistica,10.1.0.1,{HANNOVER_MAC},"),     // the own device
    ];
    let (status, body) = import(&app, &hans, &format!("{CSV_HEADER}{}\n", rows.join("\n"))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!((body["imported_count"].as_i64(), body["skipped_count"].as_i64()), (Some(3), Some(5)), "{body}");
    assert_eq!(device(&app, 2).await, berlin, "the Berlin device is untouched");
    assert_eq!(device(&app, 1).await, ("renamed-own".to_string(), "Logistica".to_string(), "10.1.0.1".to_string()));
    assert_eq!(count(&app, "SELECT COUNT(*) FROM Asset_Hardware").await, 3);
    assert_eq!(count(&app, "SELECT COUNT(*) FROM Asset_Hardware WHERE Nome = 'fresh'").await, 1);
    // an unplaced device belongs to the site by its department: moving it to another site's is refused
    let (status, body) = import(&app, &hans, &format!("{CSV_HEADER}fresh,PC,Amministrazione,10.1.0.53,CC:CC:CC:CC:CC:53,\n")).await;
    assert_eq!((status, body["imported_count"].as_i64(), body["skipped_count"].as_i64()), (StatusCode::OK, Some(0), Some(1)), "{body}");
    assert_eq!(count(&app, "SELECT COUNT(*) FROM Asset_Hardware WHERE Nome = 'fresh' AND Reparto = 'Logistica'").await, 1);

    // an Admin reaches every site
    let admin = session_with_user(&app.pool, "chief", "Administrator").await;
    let (status, body) = import(&app, &admin, &format!("{CSV_HEADER}renamed,PC,Amministrazione,10.2.0.2,{BERLIN_MAC},\n")).await;
    assert_eq!((status, body["imported_count"].as_i64()), (StatusCode::OK, Some(1)), "{body}");
    assert_eq!(device(&app, 2).await.0, "renamed");
}

#[tokio::test]
async fn an_import_has_a_row_limit() {
    let app = two_sites("s20t-g2-m7-limit").await;
    let admin = session_with_user(&app.pool, "chief", "Administrator").await;
    let rows: String = (0..5001).map(|i| format!("d{i},PC,Logistica,10.9.{}.{},,\n", i / 250, i % 250 + 1)).collect();
    let (status, body) = import(&app, &admin, &format!("{CSV_HEADER}{rows}")).await;
    assert_eq!((status, body["detail"].as_str()), (StatusCode::BAD_REQUEST, Some("too_many_rows")), "{body}");
    assert_eq!(count(&app, "SELECT COUNT(*) FROM Asset_Hardware").await, 2, "nothing written");
}

#[tokio::test]
async fn a_local_manager_creates_devices_only_in_their_site() {
    let app = two_sites("s20t-g2-m7-create").await;
    let hans = local_manager(&app).await;
    let peer = common::LAN_CLIENT;
    let new = |department: &str, mac: &str, ip: &str| {
        json!({ "Nome": "new-pc", "Tipo_Dispositivo": "PC", "Reparto": department, "MAC_Address": mac, "IP_Address": ip })
    };
    let (status, body) = send(&app, peer, Some(&hans), "POST", "/api/it-assets/devices", new("Amministrazione", "CC:CC:CC:CC:CC:60", "10.2.0.60")).await;
    assert_eq!((status, body["code"].as_str()), (StatusCode::FORBIDDEN, Some("device_out_of_scope")), "{body}");
    assert_eq!(count(&app, "SELECT COUNT(*) FROM Asset_Hardware").await, 2);
    let (status, body) = send(&app, peer, Some(&hans), "POST", "/api/it-assets/devices", new("Logistica", "CC:CC:CC:CC:CC:61", "10.1.0.61")).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let batch = |department: &str, prefix: &str| {
        json!({ "ip_start": format!("{prefix}.10"), "ip_end": format!("{prefix}.14"), "name_prefix": "b", "device_type": "PC", "reparto": department })
    };
    let (status, body) = send(&app, peer, Some(&hans), "POST", "/api/fleet/assets/batch-create", batch("Amministrazione", "10.2.5")).await;
    assert_eq!((status, body["code"].as_str()), (StatusCode::FORBIDDEN, Some("device_out_of_scope")), "{body}");
    assert_eq!(count(&app, "SELECT COUNT(*) FROM Asset_Hardware").await, 3, "nothing of the batch kept");
    let (status, body) = send(&app, peer, Some(&hans), "POST", "/api/fleet/assets/batch-create", batch("Logistica", "10.1.5")).await;
    assert_eq!((status, body["created_count"].as_i64()), (StatusCode::OK, Some(5)), "{body}");
}
