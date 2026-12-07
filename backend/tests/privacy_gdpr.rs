// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 20a part D (GDPR): retention deletes only what is older than its rule, honours its switch
//! and the test environment, never touches backups and keeps the audit chain verifiable; one
//! person's export holds their data and no secrets; erasure deletes the account and private rows,
//! pseudonymises the records and the audit trails (the chain still verifies), records itself and
//! refuses the last administrator, oneself, Omnia's own names and a mismatched confirmation; the
//! monitoring notice is stored and audited; every route is Admin only.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{TestApp, LAN_CLIENT};
use omnia_backend_rust::privacy::retention;
use omnia_backend_rust::{audit_chain, housekeeping};
use serde_json::{json, Value};
use tower::ServiceExt;

/// The retention switch for tests and the housekeeping guard are process wide.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

const ROUTES: [(&str, &str); 6] = [
    ("GET", "/api/privacy/retention"),
    ("PUT", "/api/privacy/retention"),
    ("POST", "/api/privacy/person/export"),
    ("POST", "/api/privacy/person/erase"),
    ("GET", "/api/privacy/monitoring-notice"),
    ("POST", "/api/privacy/monitoring-notice"),
];

/// As `login_defense` creates it on first use.
const KNOWN_IPS: &str = "CREATE TABLE IF NOT EXISTS login_known_ips (username TEXT NOT NULL, ip TEXT NOT NULL, last_seen REAL NOT NULL, PRIMARY KEY (username, ip))";

async fn app(name: &str) -> TestApp {
    std::env::set_var("OMNIA_TESTING", "1");
    let app = TestApp::new(name).await;
    sqlx::query("DROP TABLE Asset_Hardware").execute(&app.pool).await.unwrap();
    omnia_backend_rust::schema::init_db(&app.pool).await.unwrap();
    app
}

async fn call_as(app: &TestApp, user: &str, role: &str, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let token = common::session_with_user(&app.pool, user, role).await;
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("cookie", format!("omnia_session={token}"))
        .header("content-type", "application/json")
        .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
        .unwrap();
    let response = app.from(LAN_CLIENT).oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 22).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

async fn admin(app: &TestApp, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    call_as(app, "boss", "Administrator", method, uri, body).await
}

async fn exec(app: &TestApp, sql: &str) {
    sqlx::query(sql).execute(&app.pool).await.unwrap();
}

async fn count(app: &TestApp, sql: &str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(&app.pool).await.unwrap()
}

async fn names(app: &TestApp, sql: &str) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar(sql).fetch_all(&app.pool).await
}

fn days_ago(days: f64) -> f64 {
    omnia_backend_rust::util_time::now_secs() - days * 86_400.0
}

/// Rows of every kind, one old (400 days or 4,000 for the 10-year kinds) and one recent.
async fn seed_retention(app: &TestApp) {
    for (who, age) in [("old", 400.0), ("new", 10.0)] {
        sqlx::query("INSERT INTO user_sessions (token_hash, username, role, ip, created_at, last_active) VALUES (?, ?, 'Worker', '10.0.0.1', ?, ?)")
            .bind(format!("hash-{who}"))
            .bind(who)
            .bind(days_ago(age))
            .bind(days_ago(age))
            .execute(&app.pool)
            .await
            .unwrap();
    }
    exec(app, KNOWN_IPS).await;
    exec(app, &format!("INSERT INTO login_known_ips (username, ip, last_seen) VALUES ('old', '10.0.0.1', {}), ('new', '10.0.0.2', {})", days_ago(400.0), days_ago(10.0))).await;
    exec(app, "INSERT INTO Valutazioni_Operative_Hardware (Nome_Asset, Operatore, Data_Valutazione) VALUES ('A', 'old', datetime('now', '-4000 days')), ('B', 'new', datetime('now', '-400 days'))").await;
    exec(app, "INSERT INTO scheduled_scan_results (execution_timestamp, scan_title, scan_type) VALUES (datetime('now', '-4000 days'), 'old', 'x'), (datetime('now', '-400 days'), 'new', 'x')").await;
    exec(
        app,
        "INSERT INTO scheduled_scans (title, scheduled_date, scheduled_time, status, recurrence) VALUES \
         ('old done', date('now', '-4000 days'), '09:00', 'Completata', 'none'), \
         ('old recurring', date('now', '-4000 days'), '09:00', 'Completata', 'weekly'), \
         ('old planned', date('now', '-4000 days'), '09:00', 'Pianificata', 'none'), \
         ('new done', date('now', '-400 days'), '09:00', 'Completata', 'none')",
    )
    .await;
    exec(app, "INSERT INTO Log_Stampe_Rete (Stampante_Nome, Stampante_IP, Timestamp) VALUES ('old', '1', datetime('now', '-400 days')), ('new', '1', datetime('now', '-10 days'))").await;
    // a Python-style local ISO time with microseconds, as the scanner writes it
    exec(
        app,
        "INSERT INTO lan_scan_history (timestamp, subnet, devices_json) VALUES \
         (strftime('%Y-%m-%dT%H:%M:%f', 'now', '-800 days') || '123', 'old', '[]'), (strftime('%Y-%m-%dT%H:%M:%f', 'now', '-10 days'), 'new', '[]')",
    )
    .await;
    omnia_backend_rust::endpoint_agents::ensure_tables(&app.pool).await.unwrap();
    exec(
        app,
        &format!(
            "INSERT INTO endpoint_agents (hostname, os, token_hash, enrolled_at, revoked, revoked_at) VALUES \
             ('old-revoked', 'windows', 't1', 0, 1, {}), ('new-revoked', 'windows', 't2', 0, 1, {}), ('old-active', 'windows', 't3', 0, 0, NULL)",
            days_ago(400.0),
            days_ago(10.0)
        ),
    )
    .await;
}

fn backups(app: &TestApp) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(app.root.join("data/backups")).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    names.sort();
    names
}

#[tokio::test]
async fn retention_deletes_only_older_rows_honours_its_switches_and_keeps_backups_and_the_chain() {
    let _serial = SERIAL.lock().await;
    let app = app("privacy-retention").await;
    seed_retention(&app).await;
    let log = app.root.join("logs/security_audit.log");
    std::fs::create_dir_all(log.parent().unwrap()).unwrap();
    std::fs::write(&log, "[2020-01-01 10:00:00] [LOGIN_OK] IP=1 | very old\n").unwrap();
    audit_chain::record(&app.pool, "boss", "10.0.0.1", "login_ok", "recent").await;
    // a manual backup and an automatic one, both old
    std::fs::create_dir_all(app.root.join("data/backups")).unwrap();
    for name in ["omnia_backup_manual.zip", "omnia_auto_20200101_0230.zip"] {
        std::fs::write(app.root.join("data/backups").join(name), b"zip").unwrap();
    }
    let before = backups(&app);

    // under the test environment the step does nothing unless a test turns it on
    retention::allow_in_tests(false);
    assert!(retention::run_step(&app.ctx).await.is_none());
    retention::allow_in_tests(true);
    // the switch off: nothing either
    retention::Settings { enabled: false, ..retention::Settings::default() }.save(&app.pool).await.unwrap();
    assert!(retention::run_step(&app.ctx).await.is_none());
    assert_eq!(count(&app, "SELECT COUNT(*) FROM user_sessions").await, 2);

    // the defaults, through the weekly housekeeping run
    retention::Settings::default().save(&app.pool).await.unwrap();
    let hk = housekeeping::run_now(&app.ctx).await.unwrap();
    retention::allow_in_tests(false);
    assert_eq!(hk["result"], "ok", "{hk}");
    let summary = retention::summary(&app.pool).await;
    let last = &summary["last_run"];
    assert_eq!(last["result"], "ok", "{summary}");
    assert_eq!(
        last["deleted"],
        json!({"sessions": 1, "login_addresses": 1, "evaluations": 1, "calendar": 2, "print_log": 1, "scan_history": 1, "revoked_agents": 1, "audit_text_log": 1})
    );
    assert_eq!(names(&app, "SELECT username FROM user_sessions").await.unwrap(), ["new"]);
    assert_eq!(names(&app, "SELECT username FROM login_known_ips").await.unwrap(), ["new"]);
    assert_eq!(names(&app, "SELECT Operatore FROM Valutazioni_Operative_Hardware").await.unwrap(), ["new"]);
    assert_eq!(names(&app, "SELECT scan_title FROM scheduled_scan_results").await.unwrap(), ["new"]);
    assert_eq!(names(&app, "SELECT title FROM scheduled_scans ORDER BY id").await.unwrap(), ["old recurring", "old planned", "new done"]);
    assert_eq!(names(&app, "SELECT Stampante_Nome FROM Log_Stampe_Rete").await.unwrap(), ["new"]);
    assert_eq!(names(&app, "SELECT subnet FROM lan_scan_history").await.unwrap(), ["new"]);
    assert_eq!(names(&app, "SELECT hostname FROM endpoint_agents ORDER BY id").await.unwrap(), ["new-revoked", "old-active"]);
    assert!(!std::fs::read_to_string(&log).unwrap().contains("very old"));
    assert_eq!(backups(&app), before, "backups are never touched");
    // the chain kept its rows (no age set by default) and verifies
    assert_eq!(count(&app, "SELECT COUNT(*) FROM security_audit_chain").await, 1);
    assert!(audit_chain::verify(&app.pool).await.unwrap().ok);
}

#[tokio::test]
async fn retention_routes_validate_and_audit() {
    let app = app("privacy-retention-routes").await;
    let (status, body) = admin(&app, "GET", "/api/privacy/retention", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["enabled"], true);
    assert_eq!(body["kinds"].as_array().unwrap().len(), retention::KINDS.len());
    assert_eq!(body["kinds"][0], json!({"id": "sessions", "days": 365, "default_days": 365, "min_days": 30}));
    assert!(body["last_run"].is_null());
    for bad in [json!({"days": {"sessions": 29}}), json!({"days": {"nope": 400}}), json!({"enabled": "no"}), json!({})] {
        let (status, answer) = admin(&app, "PUT", "/api/privacy/retention", Some(bad.clone())).await;
        assert_eq!((status, answer["detail"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_input")), "{bad}");
    }
    let (status, answer) = admin(&app, "PUT", "/api/privacy/retention", Some(json!({"enabled": false, "days": {"evaluations": 0, "audit_chain": 730}}))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(answer["enabled"], false);
    let days = |id: &str| answer["kinds"].as_array().unwrap().iter().find(|k| k["id"] == id).unwrap()["days"].clone();
    assert_eq!((days("evaluations"), days("audit_chain"), days("sessions")), (json!(0), json!(730), json!(365)));
    let (items, _) = audit_chain::list(&app.pool, Some("privacy_retention_changed"), 10, 0).await.unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["actor"], "boss");
}

/// A user with a little of everything, and an audit trail about them.
async fn seed_person(app: &TestApp, name: &str) {
    common::session_with_user(&app.pool, name, "Worker").await;
    omnia_backend_rust::setup_routes::ensure_name_columns(&app.pool).await.unwrap();
    exec(app, &format!("UPDATE users SET first_name = 'Mario', last_name = 'Bianchi' WHERE username = '{name}'")).await;
    exec(app, KNOWN_IPS).await;
    exec(app, &format!("INSERT INTO login_known_ips (username, ip, last_seen) VALUES ('{name}', '10.1.1.1', 1)")).await;
    exec(app, &format!("INSERT INTO Valutazioni_Operative_Hardware (Nome_Asset, Operatore, Note_Problema) VALUES ('Forklift', '{}', 'noisy')", name.to_uppercase())).await;
    exec(app, &format!("INSERT INTO scheduled_scans (title, scheduled_date, scheduled_time, created_by) VALUES ('scan', '2026-01-01', '09:00', '{name}')")).await;
    exec(app, "INSERT INTO scheduled_scans (title, scheduled_date, scheduled_time, created_by) VALUES ('other', '2026-01-01', '09:00', 'eve')").await;
    omnia_backend_rust::mcp::db::ensure_schema(&app.pool).await.unwrap();
    exec(app, &format!("INSERT INTO mcp_tokens (name, token_hash, role, created_at, created_by) VALUES ('t', 'secret-hash', 'Viewer', '2026-01-01', '{name}')")).await;
    audit_chain::record(&app.pool, name, "10.1.1.1", "login_ok", &format!("User '{name}' logged in")).await;
    audit_chain::record(&app.pool, "boss", "10.0.0.1", "user_changed", &format!("User '{name}' saved with role 'Worker'")).await;
    audit_chain::record(&app.pool, "eve", "10.0.0.2", "login_ok", "User 'eve' logged in").await;
}

#[tokio::test]
async fn export_holds_the_persons_data_and_no_secrets() {
    let app = app("privacy-export").await;
    seed_person(&app, "mario").await;
    let (status, doc) = admin(&app, "POST", "/api/privacy/person/export", Some(json!({"username": "MARIO"}))).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(doc["username"], "mario", "the account's own spelling");
    assert_eq!(doc["account"]["role"], "Worker");
    assert_eq!((doc["account"]["first_name"].as_str(), doc["account"]["last_name"].as_str()), (Some("Mario"), Some("Bianchi")));
    assert_eq!(doc["account"]["has_password"], true);
    assert!(doc["account"].get("password").is_none());
    assert_eq!(doc["private"]["user_sessions"]["rows"].as_array().unwrap().len(), 1);
    assert!(doc["private"]["user_sessions"]["rows"][0].get("token_hash").is_none());
    assert_eq!(doc["private"]["login_known_ips"]["rows"][0]["ip"], "10.1.1.1");
    let tables: Vec<&str> = doc["records"].as_array().unwrap().iter().map(|r| r["table"].as_str().unwrap()).collect();
    assert_eq!(tables, ["mcp_tokens", "scheduled_scans", "Valutazioni_Operative_Hardware"]);
    let mcp = &doc["records"][0]["rows"]["rows"][0];
    assert!(mcp.get("token_hash").is_none() && mcp["created_by"] == "mario", "{mcp}");
    let audit: Vec<&str> = doc["security_audit"]["rows"].as_array().unwrap().iter().map(|r| r["event"].as_str().unwrap()).collect();
    assert_eq!(audit, ["login_ok", "user_changed"], "eve's login is not mario's data");
    assert_eq!(doc["security_audit_text_log"]["rows"].as_array().unwrap().len(), 2);
    let text = doc.to_string();
    assert!(!text.contains("secret-hash") && !text.contains("\"x\""), "no secret or password");
    // the export itself is audited; a name nobody knows is refused
    assert_eq!(audit_chain::list(&app.pool, Some("personal_data_exported"), 10, 0).await.unwrap().1, 1);
    let (status, answer) = admin(&app, "POST", "/api/privacy/person/export", Some(json!({"username": "nobody"}))).await;
    assert_eq!((status, answer["detail"].as_str()), (StatusCode::NOT_FOUND, Some("person_not_found")));
    let (status, answer) = admin(&app, "POST", "/api/privacy/person/export", Some(json!({"username": "system"}))).await;
    assert_eq!((status, answer["detail"].as_str()), (StatusCode::CONFLICT, Some("reserved_name")));
}

#[tokio::test]
async fn erasure_pseudonymises_records_and_trails_and_the_chain_still_verifies() {
    let app = app("privacy-erase").await;
    seed_person(&app, "mario").await;
    omnia_backend_rust::user_menu::ensure_schema(&app.pool).await.unwrap();
    exec(&app, "INSERT INTO user_menu_prefs (user_id, hidden_json, updated_at) SELECT id, '[]', 'x' FROM users WHERE username = 'mario'").await;
    exec(&app, "INSERT INTO user_menu_prefs_private (user_id, hidden_json, updated_at) SELECT id, '[]', 'x' FROM users WHERE username = 'mario'").await;
    let chain_rows = count(&app, "SELECT COUNT(*) FROM security_audit_chain").await;

    let (status, answer) = admin(&app, "POST", "/api/privacy/person/erase", Some(json!({"username": "mario", "confirm": "Mario"}))).await;
    assert_eq!((status, answer["detail"].as_str()), (StatusCode::BAD_REQUEST, Some("confirm_mismatch")));
    let (status, report) = admin(&app, "POST", "/api/privacy/person/erase", Some(json!({"username": "mario", "confirm": "mario"}))).await;
    assert_eq!(status, StatusCode::OK, "{report}");
    let pseudonym = report["pseudonym"].as_str().unwrap().to_string();
    assert!(pseudonym.starts_with("erased-") && pseudonym.len() == 15, "{pseudonym}");
    assert_eq!(report["status"], "erased");
    assert_eq!(report["audit_chain_verified"], true);
    assert_eq!(report["account_deleted"], true);
    assert_eq!(report["audit_rows_pseudonymised"], 2);
    assert_eq!(report["text_log_lines_pseudonymised"], 2);

    // the account and private rows are gone
    assert_eq!(count(&app, "SELECT COUNT(*) FROM users WHERE username = 'mario'").await, 0);
    assert_eq!(count(&app, "SELECT (SELECT COUNT(*) FROM user_menu_prefs) + (SELECT COUNT(*) FROM user_menu_prefs_private)").await, 0, "both menu choices go");
    assert_eq!(count(&app, "SELECT COUNT(*) FROM users WHERE first_name = 'Mario' OR last_name = 'Bianchi'").await, 0, "the names go with the account");
    for table in ["user_sessions", "login_known_ips"] {
        assert_eq!(count(&app, &format!("SELECT COUNT(*) FROM {table} WHERE LOWER(username) = 'mario'")).await, 0, "{table}");
    }
    // records stay, with the pseudonym; other people's records are untouched
    let creators: Vec<String> = sqlx::query_scalar("SELECT created_by FROM scheduled_scans ORDER BY id").fetch_all(&app.pool).await.unwrap();
    assert_eq!(creators, [pseudonym.clone(), "eve".to_string()]);
    let operator: String = sqlx::query_scalar("SELECT Operatore FROM Valutazioni_Operative_Hardware").fetch_one(&app.pool).await.unwrap();
    assert_eq!(operator, pseudonym, "matched in any case");
    // the chain kept every row, names only the pseudonym and verifies; the erasure is recorded
    assert_eq!(count(&app, "SELECT COUNT(*) FROM security_audit_chain").await, chain_rows + 1);
    assert_eq!(count(&app, "SELECT COUNT(*) FROM security_audit_chain WHERE instr(LOWER(actor || details), 'mario') > 0").await, 0);
    assert_eq!(count(&app, "SELECT COUNT(*) FROM security_audit_chain WHERE details = 'User ''eve'' logged in'").await, 1);
    assert!(audit_chain::verify(&app.pool).await.unwrap().ok);
    let (erased, _) = audit_chain::list(&app.pool, Some("personal_data_erased"), 10, 0).await.unwrap();
    assert_eq!(erased.len(), 1);
    assert_eq!(erased[0]["actor"], "boss");
    assert!(erased[0]["details"].as_str().unwrap().contains(&pseudonym));
    let text = std::fs::read_to_string(app.root.join("logs/security_audit.log")).unwrap();
    assert!(!text.to_lowercase().contains("mario") && text.contains(&format!("'{pseudonym}'")), "{text}");
    // nothing left to export
    let (status, _) = admin(&app, "POST", "/api/privacy/person/export", Some(json!({"username": "mario"}))).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn erasure_refuses_the_last_admin_oneself_reserved_names_and_a_broken_chain() {
    let app = app("privacy-erase-refusals").await;
    common::session_with_user(&app.pool, "root", "Administrator").await;
    // the acting admin cannot log in (no password): root is the last active Administrator
    common::session_with_user(&app.pool, "boss", "Administrator").await;
    exec(&app, "UPDATE users SET password = '' WHERE username = 'boss'").await;
    let erase = |name: &str| json!({"username": name, "confirm": name});
    let (status, answer) = admin(&app, "POST", "/api/privacy/person/erase", Some(erase("root"))).await;
    assert_eq!((status, answer["detail"].as_str()), (StatusCode::CONFLICT, Some("last_admin")));
    assert_eq!(count(&app, "SELECT COUNT(*) FROM users WHERE username = 'root'").await, 1, "nothing changed");
    let (status, answer) = admin(&app, "POST", "/api/privacy/person/erase", Some(erase("boss"))).await;
    assert_eq!((status, answer["detail"].as_str()), (StatusCode::CONFLICT, Some("cannot_erase_self")));
    for name in ["system", "local console", "erased-00000000", "agent:3"] {
        let (status, answer) = admin(&app, "POST", "/api/privacy/person/erase", Some(erase(name))).await;
        assert_eq!((status, answer["detail"].as_str()), (StatusCode::CONFLICT, Some("reserved_name")), "{name}");
    }
    for bad in [json!({"username": "root"}), json!({"username": "", "confirm": ""}), json!({"username": "a", "confirm": "a", "x": 1})] {
        let (status, answer) = admin(&app, "POST", "/api/privacy/person/erase", Some(bad.clone())).await;
        assert_eq!((status, answer["detail"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_input")), "{bad}");
    }
    // two accounts that differ only in case
    common::session_with_user(&app.pool, "Ann", "Worker").await;
    common::session_with_user(&app.pool, "ann", "Worker").await;
    let (status, answer) = admin(&app, "POST", "/api/privacy/person/erase", Some(erase("ann"))).await;
    assert_eq!((status, answer["detail"].as_str()), (StatusCode::CONFLICT, Some("ambiguous_name")));
    // a chain already broken is never rewritten
    common::session_with_user(&app.pool, "carl", "Worker").await;
    audit_chain::record(&app.pool, "carl", "", "login_ok", "User 'carl' logged in").await;
    audit_chain::record(&app.pool, "boss", "", "x", "y").await;
    exec(&app, "UPDATE security_audit_chain SET details = 'tampered' WHERE event = 'x'").await;
    let (status, answer) = admin(&app, "POST", "/api/privacy/person/erase", Some(erase("carl"))).await;
    assert_eq!((status, answer["detail"].as_str()), (StatusCode::CONFLICT, Some("audit_chain_broken")));
    assert_eq!(count(&app, "SELECT COUNT(*) FROM users WHERE username = 'carl'").await, 1, "nothing changed");
}

#[tokio::test]
async fn the_monitoring_notice_is_stored_once_and_audited() {
    let app = app("privacy-notice").await;
    let (status, state) = admin(&app, "GET", "/api/privacy/monitoring-notice", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(state["endpoint"], json!({"confirmed": false, "at": null, "by": null}));
    for bad in [json!({"kind": "pc"}), json!({}), json!({"kind": "server", "x": 1})] {
        let (status, _) = admin(&app, "POST", "/api/privacy/monitoring-notice", Some(bad)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    let (status, state) = admin(&app, "POST", "/api/privacy/monitoring-notice", Some(json!({"kind": "server"}))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!((state["server"]["confirmed"].as_bool(), state["server"]["by"].as_str()), (Some(true), Some("boss")));
    assert_eq!(state["endpoint"]["confirmed"], false);
    let (items, _) = audit_chain::list(&app.pool, Some("employee_monitoring_notice_confirmed"), 10, 0).await.unwrap();
    assert_eq!((items.len(), items[0]["actor"].as_str()), (1, Some("boss")));
}

#[tokio::test]
async fn every_privacy_route_is_admin_only() {
    let app = app("privacy-levels").await;
    for role in ["Manager", "Worker", "Viewer"] {
        for (method, uri) in ROUTES {
            let (status, _) = call_as(&app, &format!("user-{role}"), role, method, uri, Some(json!({}))).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{role} {method} {uri}");
        }
    }
}
