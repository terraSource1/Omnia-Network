// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Autopilot `nightly_scan` (settings API, the daily job at each level) and `wake_on_lan`
//! (proposals before a planned scan, dedup, the `wake_device` handler).
//!
//! The `auto` level of `nightly_scan` runs a real LAN sweep, so it is covered by the unit test
//! of `nightly_scan::plan`, not here.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use chrono::{Duration, Local, NaiveDate, NaiveDateTime};
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::automation_log::HandlerOutcome;
use omnia_backend_rust::digest_schedule::{self, Schedule};
use omnia_backend_rust::{nightly_scan, sessions, wol_proposal};
use serde_json::{json, Value};
use tower::ServiceExt;

const SETTINGS: &str = "/api/automations/nightly-scan";

async fn send(app: &TestApp, token: &str, method: &str, uri: &str, body: Option<Value>) -> Response {
    let request = Request::builder().method(method).uri(uri).header("cookie", format!("omnia_session={token}"));
    let request = match body {
        Some(body) => request.header("content-type", "application/json").body(Body::from(body.to_string())),
        None => request.body(Body::empty()),
    };
    app.from(LAN_CLIENT).oneshot(request.unwrap()).await.unwrap()
}

async fn setup(name: &str) -> (TestApp, String, String) {
    let app = TestApp::new(name).await;
    sqlx::query("ALTER TABLE Asset_Hardware ADD COLUMN Stato_Connessione TEXT DEFAULT 'Connesso'").execute(&app.pool).await.unwrap();
    sqlx::query(
        "CREATE TABLE scheduled_scans (id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, item_type TEXT DEFAULT 'scan', \
         scan_type TEXT DEFAULT 'globale', target TEXT DEFAULT '', department TEXT DEFAULT '', device_filter TEXT DEFAULT '', \
         scheduled_date TEXT NOT NULL, scheduled_time TEXT NOT NULL, status TEXT DEFAULT 'Pianificata', recurrence TEXT DEFAULT 'none', \
         updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)",
    )
    .execute(&app.pool)
    .await
    .unwrap();
    let admin = sessions::create(&app.pool, "boss", "Administrator", "10.99.0.7").await.unwrap();
    let viewer = common::session_with_user(&app.pool, "eye", "Viewer").await;
    (app, admin, viewer)
}

async fn set_level(app: &TestApp, admin: &str, activity: &str, level: &str) -> StatusCode {
    send(app, admin, "PUT", &format!("/api/automations/{activity}"), Some(json!({ "level": level }))).await.status()
}

async fn entries(app: &TestApp, token: &str, activity: &str, action: &str) -> Vec<Value> {
    let response = send(app, token, "GET", &format!("/api/automations/log?activity={activity}"), None).await;
    json_body(response).await["entries"].as_array().unwrap().iter().filter(|e| e["action"] == action).cloned().collect()
}

fn at(day: &str, hour: u32) -> NaiveDateTime {
    NaiveDate::parse_from_str(day, "%Y-%m-%d").unwrap().and_hms_opt(hour, 0, 0).unwrap()
}

// ---------------------------------------------------------------- nightly_scan

#[tokio::test]
async fn settings_api_validates_and_only_admins_write() {
    let (app, admin, viewer) = setup("nightly-api").await;
    assert_eq!(json_body(send(&app, &viewer, "GET", SETTINGS, None).await).await, json!({ "hour": 2 }));

    let response = send(&app, &admin, "PUT", SETTINGS, Some(json!({ "hour": 23 }))).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json_body(response).await, json!({ "hour": 23 }));
    assert_eq!(json_body(send(&app, &viewer, "GET", SETTINGS, None).await).await, json!({ "hour": 23 }));

    for body in [json!({ "hour": 24 }), json!({ "hour": -1 }), json!({ "hour": "3" }), json!({ "hour": 1.5 }), json!({}), json!({ "hour": 3, "minute": 0 }), json!([3])] {
        assert_eq!(send(&app, &admin, "PUT", SETTINGS, Some(body.clone())).await.status(), StatusCode::BAD_REQUEST, "{body}");
    }
    assert_eq!(send(&app, &viewer, "PUT", SETTINGS, Some(json!({ "hour": 4 }))).await.status(), StatusCode::FORBIDDEN);
    assert_eq!(json_body(send(&app, &viewer, "GET", SETTINGS, None).await).await, json!({ "hour": 23 }));
    assert_eq!(digest_schedule::schedule_of(&app.ctx, &nightly_scan::JOB).await, Schedule::Daily { hour: 23 });
}

#[tokio::test]
async fn the_job_is_due_at_the_configured_hour_once_a_night() {
    let (app, admin, viewer) = setup("nightly-due").await;
    assert_eq!(set_level(&app, &admin, "nightly_scan", "suggest").await, StatusCode::OK);
    send(&app, &admin, "PUT", SETTINGS, Some(json!({ "hour": 3 }))).await;

    digest_schedule::tick(&app.ctx, &nightly_scan::JOB, at("2026-11-02", 2)).await;
    assert!(entries(&app, &viewer, "nightly_scan", "run_nightly_scan").await.is_empty(), "before the hour");

    digest_schedule::tick(&app.ctx, &nightly_scan::JOB, at("2026-11-02", 3)).await;
    digest_schedule::tick(&app.ctx, &nightly_scan::JOB, at("2026-11-02", 4)).await;
    let found = entries(&app, &viewer, "nightly_scan", "run_nightly_scan").await;
    assert_eq!(found.len(), 1, "{found:?}");
    let today = Local::now().date_naive().format("%Y-%m-%d").to_string();
    assert_eq!(found[0]["target"], format!("nightly:{today}"));
    assert_eq!((found[0]["status"].as_str(), found[0]["reason"].as_str(), found[0]["level"].as_str()), (Some("proposed"), Some("scheduled"), Some("suggest")));
    assert_eq!(found[0]["details"]["date"], today);
}

#[tokio::test]
async fn off_does_nothing_and_leaves_the_night_open() {
    let (app, admin, viewer) = setup("nightly-off").await;
    let day = Local::now().date_naive();
    assert_eq!(nightly_scan::run(&app.ctx, day).await, Ok(None), "off by default");
    assert!(entries(&app, &viewer, "nightly_scan", "run_nightly_scan").await.is_empty());

    assert_eq!(set_level(&app, &admin, "nightly_scan", "confirm").await, StatusCode::OK);
    let id = nightly_scan::run(&app.ctx, day).await.unwrap().unwrap();
    assert!(id > 0);
    assert_eq!(nightly_scan::run(&app.ctx, day).await, Ok(Some(0)), "one open entry per night");
    let found = entries(&app, &viewer, "nightly_scan", "run_nightly_scan").await;
    assert_eq!(found.len(), 1);
    assert_eq!(found[0]["status"], "awaiting_confirmation");

    // rejecting does not scan
    let response = send(&app, &admin, "POST", &format!("/api/automations/log/{id}/reject"), None).await;
    assert_eq!(json_body(response).await["status"], "rejected");
}

#[tokio::test]
async fn the_handler_refuses_bad_payloads_and_a_switched_off_activity() {
    let (app, _, _) = setup("nightly-handler").await;
    assert_eq!(nightly_scan::run_nightly_scan(&app.ctx, &json!({ "date": "../../etc" })).await, HandlerOutcome::Failed("invalid payload".into()));
    assert_eq!(nightly_scan::run_nightly_scan(&app.ctx, &json!({})).await, HandlerOutcome::Failed("invalid payload".into()));
    // the activity is off (default): no scan
    assert_eq!(nightly_scan::run_nightly_scan(&app.ctx, &json!({ "date": "2026-11-02" })).await, HandlerOutcome::Failed("activity switched off".into()));
}

// ---------------------------------------------------------------- wake_on_lan

/// Assets: 1 offline PC with a MAC, 2 online PC, 3 offline without a valid MAC, 4 offline printer
/// (filtered out by a PC scan), 5 offline with a hostile name. One PC scan starting in 10 minutes.
async fn seed_wol(app: &TestApp, now: NaiveDateTime) {
    for (id, name, kind, ip, mac, state) in [
        (1, "pc-01", "PC", "10.1.2.3", "aa:bb:cc:00:00:01", "Disconnesso"),
        (2, "pc-02", "PC", "10.1.2.4", "AA:BB:CC:00:00:02", "Connesso"),
        (3, "pc-03", "PC", "10.1.2.5", "nope", "Disconnesso"),
        (4, "zebra", "Stampante", "10.1.2.6", "AA:BB:CC:00:00:04", "Disconnesso"),
        (5, "pc <img src=x onerror=alert(1)>\u{1b}[2J", "PC", "10.1.2.7", "AA:BB:CC:00:00:05", "Disconnesso"),
    ] {
        sqlx::query("INSERT INTO Asset_Hardware (ID, Nome, Reparto, Tipo_Dispositivo, IP_Address, MAC_Address, Stato_Connessione) VALUES (?, ?, 'Ufficio', ?, ?, ?, ?)")
            .bind(id)
            .bind(name)
            .bind(kind)
            .bind(ip)
            .bind(mac)
            .bind(state)
            .execute(&app.pool)
            .await
            .unwrap();
    }
    let start = now + Duration::minutes(10);
    let later = now + Duration::hours(3);
    for (title, when, status) in [("soon", start, "Pianificata"), ("later", later, "Pianificata"), ("done", start, "Completata")] {
        sqlx::query("INSERT INTO scheduled_scans (title, scan_type, scheduled_date, scheduled_time, status) VALUES (?, 'pc', ?, ?, ?)")
            .bind(title)
            .bind(when.format("%Y-%m-%d").to_string())
            .bind(when.format("%H:%M").to_string())
            .bind(status)
            .execute(&app.pool)
            .await
            .unwrap();
    }
}

fn now_minute() -> NaiveDateTime {
    NaiveDateTime::parse_from_str(&Local::now().format("%Y-%m-%d %H:%M").to_string(), "%Y-%m-%d %H:%M").unwrap()
}

#[tokio::test]
async fn proposes_waking_only_offline_targets_with_a_mac() {
    let (app, admin, viewer) = setup("wol-propose").await;
    let now = now_minute();
    seed_wol(&app, now).await;
    wol_proposal::check(&app.ctx, now).await;
    assert!(entries(&app, &viewer, "wake_on_lan", "wake_device").await.is_empty(), "off by default");

    assert_ne!(set_level(&app, &admin, "wake_on_lan", "auto").await, StatusCode::OK, "the maximum is confirm");
    assert_eq!(set_level(&app, &admin, "wake_on_lan", "suggest").await, StatusCode::OK);
    wol_proposal::check(&app.ctx, now).await;
    wol_proposal::check(&app.ctx, now).await;
    let found = entries(&app, &viewer, "wake_on_lan", "wake_device").await;
    let mut targets: Vec<&str> = found.iter().map(|e| e["target"].as_str().unwrap()).collect();
    targets.sort();
    assert_eq!(targets, ["AA:BB:CC:00:00:01", "AA:BB:CC:00:00:05"], "online, MAC-less, printer and later scans skipped; deduplicated");
    let one = found.iter().find(|e| e["target"] == "AA:BB:CC:00:00:01").unwrap();
    assert_eq!((one["status"].as_str(), one["reason"].as_str()), (Some("proposed"), Some("scheduled_scan_soon")));
    let details = &one["details"];
    assert_eq!((details["asset_id"].as_i64(), details["ip"].as_str(), details["mac"].as_str(), details["name"].as_str()), (Some(1), Some("10.1.2.3"), Some("AA:BB:CC:00:00:01"), Some("pc-01")));
    assert_eq!(details["starts_at"], (now + Duration::minutes(10)).format("%Y-%m-%dT%H:%M").to_string());
    assert!(details["event_id"].as_i64().is_some());
    let hostile = found.iter().find(|e| e["target"] == "AA:BB:CC:00:00:05").unwrap();
    assert_eq!(hostile["details"]["name"], "pc <img src=x onerror=alert(1)>[2J");
}

#[tokio::test]
async fn a_rejected_proposal_is_not_made_again() {
    let (app, admin, viewer) = setup("wol-reject").await;
    let now = now_minute();
    seed_wol(&app, now).await;
    assert_eq!(set_level(&app, &admin, "wake_on_lan", "confirm").await, StatusCode::OK);
    wol_proposal::check(&app.ctx, now).await;
    let found = entries(&app, &viewer, "wake_on_lan", "wake_device").await;
    assert!(found.iter().all(|e| e["status"] == "awaiting_confirmation" && e["level"] == "confirm"));
    for entry in &found {
        let id = entry["id"].as_i64().unwrap();
        assert_eq!(send(&app, &admin, "POST", &format!("/api/automations/log/{id}/reject"), None).await.status(), StatusCode::OK);
    }
    wol_proposal::check(&app.ctx, now).await;
    assert_eq!(entries(&app, &viewer, "wake_on_lan", "wake_device").await.len(), found.len());
}

#[tokio::test]
async fn confirm_sends_the_packet_or_fails_with_the_fixed_reason() {
    let (app, admin, viewer) = setup("wol-confirm").await;
    let now = now_minute();
    seed_wol(&app, now).await;
    assert_eq!(set_level(&app, &admin, "wake_on_lan", "confirm").await, StatusCode::OK);
    wol_proposal::check(&app.ctx, now).await;
    let id = entries(&app, &viewer, "wake_on_lan", "wake_device").await.iter().find(|e| e["target"] == "AA:BB:CC:00:00:01").unwrap()["id"].as_i64().unwrap();

    let response = send(&app, &admin, "POST", &format!("/api/automations/log/{id}/confirm"), None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body(response).await;
    // a handler without undo leaves the entry `confirmed`; a send error makes it `failed`
    assert!(["confirmed", "failed"].contains(&body["status"].as_str().unwrap()), "{body}");
    assert_eq!(body["undo_available"], false);
    let outcome = wol_proposal::wake_device(&app.ctx, &json!({ "asset_id": 1, "mac": "AA:BB:CC:00:00:01" })).await;
    assert!(outcome == HandlerOutcome::Done || outcome == HandlerOutcome::Failed("magic packet not sent".into()), "{outcome:?}");
}

#[tokio::test]
async fn the_handler_rereads_the_asset() {
    let (app, _, _) = setup("wol-handler").await;
    seed_wol(&app, now_minute()).await;
    let failed = |r: &str| HandlerOutcome::Failed(r.into());
    let wake = |payload: Value| {
        let ctx = app.ctx.clone();
        async move { wol_proposal::wake_device(&ctx, &payload).await }
    };
    assert_eq!(wake(json!({ "asset_id": 1, "mac": "not a mac" })).await, failed("invalid payload"));
    assert_eq!(wake(json!({ "asset_id": "1", "mac": "AA:BB:CC:00:00:01" })).await, failed("invalid payload"));
    assert_eq!(wake(json!({ "asset_id": 99, "mac": "AA:BB:CC:00:00:01" })).await, failed("asset not found"));
    assert_eq!(wake(json!({ "asset_id": 2, "mac": "AA:BB:CC:00:00:01" })).await, failed("changed since"));

    // the IP now belongs first to another device: the packet would wake that one
    sqlx::query("UPDATE Asset_Hardware SET IP_Address = '10.1.2.3' WHERE ID = 2").execute(&app.pool).await.unwrap();
    sqlx::query("UPDATE Asset_Hardware SET ID = 10 WHERE ID = 1").execute(&app.pool).await.unwrap();
    assert_eq!(wake(json!({ "asset_id": 10, "mac": "AA:BB:CC:00:00:01" })).await, failed("changed since"));

    sqlx::query("UPDATE Asset_Hardware SET IP_Address = 'garbage' WHERE ID = 10").execute(&app.pool).await.unwrap();
    assert_eq!(wake(json!({ "asset_id": 10, "mac": "AA:BB:CC:00:00:01" })).await, failed("changed since"));
}
