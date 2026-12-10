// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Stored digests: `/api/digests*` (list, one, PDF, settings, run), storage and retention, and the
//! `send_digest_email` action of the Autopilot log.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use common::{json_body, TestApp, LAN_CLIENT};
use omnia_backend_rust::ai_writer::{DigestKind, Written};
use omnia_backend_rust::automation_log::{self, NewEntry};
use omnia_backend_rust::digests::{self, NewDigest};
use omnia_backend_rust::sessions;
use serde_json::{json, Value};
use tower::ServiceExt;

async fn send(app: &TestApp, token: &str, method: &str, uri: &str, body: Option<&str>) -> Response {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("cookie", format!("omnia_session={token}"))
        .header("content-type", "application/json")
        .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
        .unwrap();
    app.from(LAN_CLIENT).oneshot(request).await.unwrap()
}

async fn get(app: &TestApp, token: &str, uri: &str) -> Value {
    let response = send(app, token, "GET", uri, None).await;
    assert_eq!(response.status(), StatusCode::OK, "{uri}");
    json_body(response).await
}

fn digest(kind: DigestKind, period_start: &str, text: &str, pdf: Option<Vec<u8>>) -> NewDigest {
    NewDigest {
        kind,
        period_start: period_start.into(),
        period_end: "2026-11-02T00:00:00Z".into(),
        language: "en".into(),
        written: Written { text: text.into(), source: "template", model: None },
        facts: json!({ "numbers": { "devices_new": 3 }, "tables": { "new_devices": [{ "name": "<b>pc</b>" }] } }),
        pdf,
    }
}

async fn tokens(app: &TestApp) -> (String, String) {
    let viewer = common::session_with_user(&app.pool, "eye", "Viewer").await;
    let admin = sessions::create(&app.pool, "boss", "Administrator", "10.99.0.7").await.unwrap();
    (viewer, admin)
}

fn ids(page: &Value) -> Vec<i64> {
    page["digests"].as_array().unwrap().iter().map(|d| d["id"].as_i64().unwrap()).collect()
}

#[tokio::test]
async fn digests_are_listed_newest_first_and_filtered() {
    let app = TestApp::new("digest-list").await;
    let (viewer, _) = tokens(&app).await;
    assert_eq!(get(&app, &viewer, "/api/digests").await, json!({ "digests": [] }));

    let m1 = digests::store(&app.ctx, digest(DigestKind::Morning, "2026-10-30T06:00:00Z", "first", None)).await.unwrap();
    let w1 = digests::store(&app.ctx, digest(DigestKind::Weekly, "2026-10-26T00:00:00Z", "week", Some(b"%PDF-1.7".to_vec()))).await.unwrap();
    let m2 = digests::store(&app.ctx, digest(DigestKind::Morning, "2026-10-31T06:00:00Z", "second", None)).await.unwrap();

    let page = get(&app, &viewer, "/api/digests").await;
    assert_eq!(ids(&page), [m2, m1, w1]);
    let newest = &page["digests"][0];
    for key in ["id", "kind", "period_start", "period_end", "created_at", "language", "source", "model", "text", "has_pdf"] {
        assert!(newest.get(key).is_some(), "{key}");
    }
    assert!(newest.get("facts").is_none() && newest.get("pdf").is_none());
    assert_eq!((newest["kind"].as_str(), newest["source"].as_str(), newest["has_pdf"].as_bool()), (Some("morning"), Some("template"), Some(false)));

    assert_eq!(ids(&get(&app, &viewer, "/api/digests?kind=weekly").await), [w1]);
    assert_eq!(get(&app, &viewer, "/api/digests?kind=weekly").await["digests"][0]["has_pdf"], true);
    assert_eq!(ids(&get(&app, &viewer, "/api/digests?kind=morning&limit=1").await), [m2]);
    for bad in ["kind=daily", "limit=0", "limit=51", "limit=x"] {
        let response = send(&app, &viewer, "GET", &format!("/api/digests?{bad}"), None).await;
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY, "{bad}");
    }
}

#[tokio::test]
async fn one_digest_and_its_pdf() {
    let app = TestApp::new("digest-one").await;
    let (viewer, _) = tokens(&app).await;
    let morning = digests::store(&app.ctx, digest(DigestKind::Morning, "2026-10-31T06:00:00Z", "3 new", None)).await.unwrap();
    let weekly = digests::store(&app.ctx, digest(DigestKind::Weekly, "2026-10-26T00:00:00Z", "week", Some(b"%PDF-1.7 x".to_vec()))).await.unwrap();

    let one = get(&app, &viewer, &format!("/api/digests/{morning}")).await;
    assert_eq!(one["text"], "3 new");
    assert_eq!(one["facts"]["tables"]["new_devices"][0]["name"], "<b>pc</b>", "facts are data; the UI escapes them");

    let response = send(&app, &viewer, "GET", &format!("/api/digests/{weekly}/pdf"), None).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["content-type"], "application/pdf");
    assert!(response.headers()["content-disposition"].to_str().unwrap().contains("omnia-weekly-report-2026-10-26.pdf"));
    assert_eq!(&axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap()[..], b"%PDF-1.7 x");

    for uri in [format!("/api/digests/{morning}/pdf"), "/api/digests/999".into(), "/api/digests/999/pdf".into()] {
        assert_eq!(send(&app, &viewer, "GET", &uri, None).await.status(), StatusCode::NOT_FOUND, "{uri}");
    }
    assert_eq!(send(&app, &viewer, "GET", "/api/digests/abc", None).await.status(), StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn a_period_is_stored_once_and_old_rows_are_dropped() {
    let app = TestApp::new("digest-store").await;
    let first = digests::store(&app.ctx, digest(DigestKind::Morning, "2026-10-31T06:00:00Z", "old", None)).await.unwrap();
    let again = digests::store(&app.ctx, digest(DigestKind::Morning, "2026-10-31T06:00:00Z", "new", None)).await.unwrap();
    assert_eq!(first, again, "regenerating a period replaces its row");
    let text: String = sqlx::query_scalar("SELECT text FROM ai_digests WHERE id = ?").bind(first).fetch_one(&app.pool).await.unwrap();
    assert_eq!(text, "new");

    let weekly = digests::store(&app.ctx, digest(DigestKind::Weekly, "2020-01-06T00:00:00Z", "kept", None)).await.unwrap();
    for day in 0..125 {
        let start = (chrono::NaiveDate::from_ymd_opt(2026, 1, 1).unwrap() + chrono::Duration::days(day)).format("%Y-%m-%dT06:00:00Z").to_string();
        digests::store(&app.ctx, digest(DigestKind::Morning, &start, "x", None)).await.unwrap();
    }
    let count = |kind: &'static str| {
        let pool = app.pool.clone();
        async move { sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM ai_digests WHERE kind = ?").bind(kind).fetch_one(&pool).await.unwrap() }
    };
    assert_eq!(count("morning").await, 120);
    assert_eq!(count("weekly").await, 1, "retention is per kind");
    let oldest: String = sqlx::query_scalar("SELECT MIN(period_start) FROM ai_digests WHERE kind = 'morning'").fetch_one(&app.pool).await.unwrap();
    assert_eq!(oldest, "2026-01-07T06:00:00Z", "the 2026-10-31 row and the 119 newest generated ones");
    assert!(sqlx::query("SELECT 1 FROM ai_digests WHERE id = ?").bind(weekly).fetch_optional(&app.pool).await.unwrap().is_some());

    let bad = NewDigest { written: Written { text: "x".into(), source: "other", model: None }, ..digest(DigestKind::Morning, "2026-12-31T06:00:00Z", "x", None) };
    assert!(digests::store(&app.ctx, bad).await.is_err());
}

#[tokio::test]
async fn settings_have_defaults_and_only_admins_change_them() {
    let app = TestApp::new("digest-settings").await;
    let (viewer, admin) = tokens(&app).await;
    let defaults = json!({ "digest_language": "it", "morning_summary_hour": 7, "weekly_report_day": 1, "weekly_report_hour": 8 });
    assert_eq!(get(&app, &viewer, "/api/digests/settings").await, defaults);
    assert_eq!(digests::language(&app.ctx).await, "it");

    let body = r#"{"digest_language": "fr", "morning_summary_hour": "6", "weekly_report_day": 7}"#;
    assert_eq!(send(&app, &viewer, "PUT", "/api/digests/settings", Some(body)).await.status(), StatusCode::FORBIDDEN);
    let response = send(&app, &admin, "PUT", "/api/digests/settings", Some(body)).await;
    assert_eq!(response.status(), StatusCode::OK);
    let saved = json!({ "digest_language": "fr", "morning_summary_hour": 6, "weekly_report_day": 7, "weekly_report_hour": 8 });
    assert_eq!(json_body(response).await, saved);
    assert_eq!(digests::language(&app.ctx).await, "fr");

    for bad in [
        r#"{"digest_language": "pt"}"#,
        r#"{"morning_summary_hour": 24}"#,
        r#"{"weekly_report_day": 0}"#,
        r#"{"weekly_report_hour": "8pm"}"#,
        r#"{"weekly_report_hour": 1, "smtp_server": "x"}"#,
        r#"[1]"#,
        "not json",
    ] {
        let response = send(&app, &admin, "PUT", "/api/digests/settings", Some(bad)).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{bad}");
    }
    assert_eq!(get(&app, &viewer, "/api/digests/settings").await, saved, "a refused body saves nothing");

    sqlx::query("UPDATE system_settings SET value = 'nonsense' WHERE key = 'weekly_report_day'").execute(&app.pool).await.unwrap();
    assert_eq!(digests::settings(&app.ctx).await.weekly_report_day, 1, "a broken stored value counts as the default");
}

#[tokio::test]
async fn run_now_needs_an_admin_and_the_activity_on() {
    let app = TestApp::new("digest-run").await;
    let (viewer, admin) = tokens(&app).await;
    for kind in ["morning", "weekly"] {
        let uri = format!("/api/digests/{kind}/run");
        assert_eq!(send(&app, &viewer, "POST", &uri, None).await.status(), StatusCode::FORBIDDEN, "{kind}");
        let response = send(&app, &admin, "POST", &uri, None).await;
        assert_eq!(response.status(), StatusCode::CONFLICT, "{kind}");
        assert_eq!(json_body(response).await["detail"], "activity is off");
    }
    assert_eq!(send(&app, &admin, "POST", "/api/digests/daily/run", None).await.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn confirming_a_digest_email_without_smtp_fails_with_a_fixed_reason() {
    let app = TestApp::new("digest-email").await;
    let (_, admin) = tokens(&app).await;
    let id = digests::store(&app.ctx, digest(DigestKind::Morning, "2026-10-31T06:00:00Z", "3 new", None)).await.unwrap();
    assert!(digests::send_email(&app.ctx, id).await.unwrap_err().contains("no e-mail recipients"));
    assert!(digests::send_email(&app.ctx, id + 100).await.is_err());

    let put = Request::put("/api/automations/morning_summary")
        .header("cookie", format!("omnia_session={admin}"))
        .header("content-type", "application/json")
        .body(Body::from(r#"{"level": "confirm"}"#))
        .unwrap();
    assert_eq!(app.from(LAN_CLIENT).oneshot(put).await.unwrap().status(), StatusCode::OK);
    let entry = NewEntry {
        activity: "morning_summary".into(),
        action: "send_digest_email".into(),
        target: "morning:2026-10-31T06:00:00Z".into(),
        level: "confirm".into(),
        status: "awaiting_confirmation".into(),
        reason: String::new(),
        actor: "omnia".into(),
        details: json!({ "digest_id": id, "source": "template" }),
        undo: None,
    };
    let entry_id = automation_log::record(&app.ctx, entry).await.unwrap();
    let response = send(&app, &admin, "POST", &format!("/api/automations/log/{entry_id}/confirm"), None).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json_body(response).await["status"], "failed");
}
