// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 19 part C: weekly housekeeping. Only closed threats past their retention go (never open
//! ones, never those linked to a NIS2 incident), old log rows through the existing retention plus
//! the telemetry log, leftover update files; VACUUM only behind its guard; the report is stored
//! (settings + `update_history`); the Admin-only routes with exact shapes and validation.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{TestApp, LAN_CLIENT};
use omnia_backend_rust::housekeeping;
use omnia_backend_rust::updates::UPDATES_DIR;
use serde_json::{json, Value};
use std::time::{Duration, SystemTime};
use tower::ServiceExt;

/// The run guard is process wide: tests that run housekeeping go one after the other.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn app(name: &str) -> TestApp {
    std::env::set_var("OMNIA_TESTING", "1");
    let app = TestApp::new(name).await;
    sqlx::query("DROP TABLE Asset_Hardware").execute(&app.pool).await.unwrap();
    omnia_backend_rust::schema::init_db(&app.pool).await.unwrap();
    app
}

async fn threat(app: &TestApp, status: &str, days_ago: i64) -> i64 {
    sqlx::query("INSERT INTO Network_Threats (threat_type, status, created_at, updated_at) VALUES ('TEST', ?, datetime('now', ?), datetime('now', ?))")
        .bind(status)
        .bind(format!("-{days_ago} days"))
        .bind(format!("-{days_ago} days"))
        .execute(&app.pool)
        .await
        .unwrap()
        .last_insert_rowid()
}

async fn call(app: &TestApp, role: &str, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let token = common::session_with_user(&app.pool, &format!("user-{role}"), role).await;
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

fn keys(v: &Value) -> Vec<String> {
    let mut k: Vec<String> = v.as_object().unwrap().keys().cloned().collect();
    k.sort();
    k
}

fn old_file(path: &std::path::Path, bytes: usize) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, vec![0u8; bytes]).unwrap();
    let file = std::fs::File::options().write(true).open(path).unwrap();
    file.set_modified(SystemTime::now() - Duration::from_secs(3 * 24 * 3600)).unwrap();
}

#[tokio::test]
async fn retention_deletes_only_closed_and_old_rows() {
    let _serial = SERIAL.lock().await;
    let app = app("hk-retention").await;
    let old_resolved = threat(&app, "resolved", 400).await;
    let old_dismissed = threat(&app, "dismissed", 400).await;
    let recent_resolved = threat(&app, "resolved", 30).await;
    let old_active = threat(&app, "active", 400).await;
    let old_isolated = threat(&app, "isolated", 400).await;
    let linked = threat(&app, "dismissed", 500).await;
    sqlx::query("CREATE TABLE nis2_incidents (id INTEGER PRIMARY KEY, threat_ids TEXT NOT NULL DEFAULT '[]')").execute(&app.pool).await.unwrap();
    sqlx::query("INSERT INTO nis2_incidents (threat_ids) VALUES (?)").bind(format!("[{linked}]")).execute(&app.pool).await.unwrap();

    // telemetry: housekeeping's own retention (hk_log_days); log events: the collector's (30 days)
    for days in [100, 10] {
        sqlx::query("INSERT INTO Log_Rete_Terminali (MAC_Address, Stato, Timestamp) VALUES ('aa:bb', 'Connesso', datetime('now', ?))")
            .bind(format!("-{days} days"))
            .execute(&app.pool)
            .await
            .unwrap();
    }
    omnia_backend_rust::log_collector::store::ensure_tables(&app.pool).await.unwrap();
    let now = omnia_backend_rust::util_time::now_secs();
    for age in [40.0, 1.0] {
        sqlx::query("INSERT INTO log_events (received_at, origin, host, severity, message) VALUES (?, 'syslog', 'h', 6, 'm')")
            .bind(now - age * 86_400.0)
            .execute(&app.pool)
            .await
            .unwrap();
    }

    // leftovers: an old package of another version, an old staging folder, a temp file
    let updates = app.root.join(UPDATES_DIR);
    old_file(&updates.join("downloads/omnia-0.0.1-linux-x86_64.zip"), 1000);
    old_file(&updates.join("staging/0.0.1/frontend/app.js"), 500);
    let staging_dir = std::fs::File::open(updates.join("staging/0.0.1")).unwrap();
    staging_dir.set_modified(SystemTime::now() - Duration::from_secs(3 * 24 * 3600)).unwrap();
    old_file(&updates.join("state.tmp"), 10);
    old_file(&app.root.join("data/updates/previous/0.0.1/omnia_backend_rust"), 10);
    let running = format!("omnia-{}-linux-x86_64.zip", omnia_backend_rust::updates::manifest::VERSION);
    old_file(&updates.join("downloads").join(&running), 20);

    let report = housekeeping::run_now(&app.ctx).await.unwrap();
    assert_eq!(report["result"], "ok", "{report}");
    assert_eq!((report["threats_deleted"].as_u64(), report["log_rows_deleted"].as_u64(), report["files_removed"].as_u64()), (Some(2), Some(2), Some(3)), "{report}");
    assert!(report["bytes_freed"].as_u64().unwrap() >= 1510, "{report}");
    assert!(report["vacuum"].is_boolean());

    let left: Vec<(i64,)> = sqlx::query_as("SELECT id FROM Network_Threats ORDER BY id").fetch_all(&app.pool).await.unwrap();
    let left: Vec<i64> = left.into_iter().map(|r| r.0).collect();
    assert_eq!(left, vec![recent_resolved, old_active, old_isolated, linked]);
    assert!(!left.contains(&old_resolved) && !left.contains(&old_dismissed));
    let telemetry: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM Log_Rete_Terminali").fetch_one(&app.pool).await.unwrap();
    let events: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM log_events").fetch_one(&app.pool).await.unwrap();
    assert_eq!((telemetry, events), (1, 1));
    assert!(!updates.join("downloads/omnia-0.0.1-linux-x86_64.zip").exists() && !updates.join("staging/0.0.1").exists());
    assert!(updates.join("downloads").join(&running).exists(), "the running version's package stays");
    assert!(app.root.join("data/updates/previous/0.0.1/omnia_backend_rust").exists(), "previous versions are A's");

    // stored: summary and one history row
    let summary = housekeeping::summary(&app.ctx).await;
    assert_eq!(summary["last_report"], report);
    assert_eq!(summary["last_run_at"], report["finished_at"]);
    let rows: Vec<(String, String, String, String)> =
        sqlx::query_as("SELECT kind, result, code, detail_json FROM update_history").fetch_all(&app.pool).await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!((rows[0].0.as_str(), rows[0].1.as_str(), rows[0].2.as_str()), ("housekeeping", "ok", ""));
    assert_eq!(serde_json::from_str::<Value>(&rows[0].3).unwrap(), report);

    // shorter retention set by the Admin: the 30-day resolved threat is still above the minimum of 90
    sqlx::query("UPDATE update_settings SET value = '10' WHERE key = 'hk_threat_days'").execute(&app.pool).await.unwrap();
    let report = housekeeping::run_now(&app.ctx).await.unwrap();
    assert_eq!(report["threats_deleted"], 0);
}

#[tokio::test]
async fn vacuum_runs_only_with_many_free_pages() {
    let _serial = SERIAL.lock().await;
    let app = app("hk-vacuum").await;
    let first = housekeeping::run_now(&app.ctx).await.unwrap();
    assert_eq!((first["vacuum"].as_bool(), first["vacuum_note"].as_str()), (Some(false), Some("not_needed")), "{first}");

    sqlx::query("CREATE TABLE filler (data BLOB)").execute(&app.pool).await.unwrap();
    for _ in 0..400 {
        sqlx::query("INSERT INTO filler (data) VALUES (randomblob(8192))").execute(&app.pool).await.unwrap();
    }
    sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)").execute(&app.pool).await.unwrap();
    sqlx::query("DELETE FROM filler").execute(&app.pool).await.unwrap();
    sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)").execute(&app.pool).await.unwrap();
    let report = housekeeping::run_now(&app.ctx).await.unwrap();
    assert_eq!((report["vacuum"].as_bool(), report["result"].as_str()), (Some(true), Some("ok")), "{report}");
    let (before, after) = (report["db_bytes_before"].as_u64().unwrap(), report["db_bytes_after"].as_u64().unwrap());
    assert!(after < before / 2, "{before} -> {after}");
    let free: i64 = sqlx::query_scalar("PRAGMA freelist_count").fetch_one(&app.pool).await.unwrap();
    assert_eq!(free, 0);
}

#[tokio::test]
async fn routes_are_admin_only_validated_and_exact() {
    let _serial = SERIAL.lock().await;
    let app = app("hk-routes").await;
    for (method, uri) in [("GET", "/api/updates/housekeeping"), ("PUT", "/api/updates/housekeeping"), ("POST", "/api/updates/housekeeping/run")] {
        let (status, _) = call(&app, "Worker", method, uri, Some(json!({}))).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {uri}");
    }
    let (status, body) = call(&app, "Administrator", "GET", "/api/updates/housekeeping", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(keys(&body), vec!["enabled", "last_report", "last_run_at", "log_days", "next_run_at", "threat_days"]);
    assert_eq!((body["enabled"].as_bool(), body["threat_days"].as_i64(), body["log_days"].as_i64()), (Some(true), Some(365), Some(90)));
    assert!(body["last_report"].is_null() && body["last_run_at"].is_null());
    assert!(body["next_run_at"].as_str().is_some(), "{body}");

    for bad in [json!({"enabled": true, "threat_days": 89, "log_days": 90}), json!({"enabled": true, "threat_days": 365, "log_days": 29}),
                json!({"enabled": true, "threat_days": 365}), json!({"enabled": 1, "threat_days": 365, "log_days": 90}),
                json!({"enabled": true, "threat_days": 365, "log_days": 90, "vacuum": true})] {
        let (status, answer) = call(&app, "Administrator", "PUT", "/api/updates/housekeeping", Some(bad.clone())).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
        assert_eq!(answer["detail"], "invalid_input");
        assert_eq!(answer["msg"]["code"], "updates.error.invalid_input");
    }
    let (status, answer) = call(&app, "Administrator", "PUT", "/api/updates/housekeeping", Some(json!({"enabled": false, "threat_days": 120, "log_days": 45}))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!((answer["enabled"].as_bool(), answer["threat_days"].as_i64(), answer["log_days"].as_i64()), (Some(false), Some(120), Some(45)));
    assert!(answer["next_run_at"].is_null(), "switched off: no next run");

    // one run at a time
    let guard = housekeeping::try_begin().unwrap();
    let (status, answer) = call(&app, "Administrator", "POST", "/api/updates/housekeeping/run", None).await;
    assert_eq!((status, answer["detail"].as_str()), (StatusCode::CONFLICT, Some("busy")));
    drop(guard);
    let (status, answer) = call(&app, "Administrator", "POST", "/api/updates/housekeeping/run", None).await;
    assert_eq!((status, answer), (StatusCode::ACCEPTED, json!({"started": true})));
    let mut done = Value::Null;
    for _ in 0..100 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        done = housekeeping::summary(&app.ctx).await;
        if done["last_run_at"].is_string() {
            break;
        }
    }
    assert_eq!(done["last_report"]["result"], "ok", "{done}");
}
