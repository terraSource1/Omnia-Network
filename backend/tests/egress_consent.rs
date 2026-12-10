// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Outbound consent (release 0.3.0, `egress.rs`): `GET/PUT /api/egress/consent` (Admin) and the
//! downloaders that never run before consent. One test, because the policy in force is global to
//! the process.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{json_body, session_with_user, TestApp, LAN_CLIENT};
use omnia_backend_rust::egress::{self, Consent, Group, Policy};
use omnia_backend_rust::threat_feeds;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicUsize, Ordering};
use tower::ServiceExt;

const URI: &str = "/api/egress/consent";

async fn call(app: &TestApp, token: &str, method: &str, body: Option<&str>) -> (StatusCode, Value) {
    let mut request = Request::builder().method(method).uri(URI).header("cookie", format!("omnia_session={token}"));
    if body.is_some() {
        request = request.header("content-type", "application/json");
    }
    let body = body.map_or_else(Body::empty, |b| Body::from(b.to_string()));
    let res = app.from(LAN_CLIENT).oneshot(request.body(body).unwrap()).await.unwrap();
    (res.status(), json_body(res).await)
}

fn group<'a>(answer: &'a Value, id: &str) -> &'a Value {
    answer["groups"].as_array().unwrap().iter().find(|g| g["id"] == id).unwrap()
}

/// How many times the downloader of the threat feeds is called in one pass.
async fn feed_calls(dir: &std::path::Path) -> usize {
    static CALLS: AtomicUsize = AtomicUsize::new(0);
    CALLS.store(0, Ordering::SeqCst);
    threat_feeds::refresh_due(dir, |_| async {
        CALLS.fetch_add(1, Ordering::SeqCst);
        Err("mock: no network in tests".to_string())
    })
    .await;
    CALLS.load(Ordering::SeqCst)
}

/// How many times the news and KEV downloaders are called in one pass of the news job.
async fn news_calls(app: &TestApp) -> usize {
    static CALLS: AtomicUsize = AtomicUsize::new(0);
    CALLS.store(0, Ordering::SeqCst);
    let dir = app.root.join("news");
    std::fs::create_dir_all(&dir).unwrap();
    omnia_backend_rust::threat_news::job::refresh_due(
        &app.pool,
        false,
        &dir,
        true,
        |_, _| async {
            CALLS.fetch_add(1, Ordering::SeqCst);
            Err::<Vec<u8>, String>("mock".into())
        },
        |_, _, _| async {
            CALLS.fetch_add(1, Ordering::SeqCst);
            Err::<(), String>("mock".into())
        },
    )
    .await;
    CALLS.load(Ordering::SeqCst)
}

#[tokio::test]
async fn nothing_is_downloaded_before_consent_and_the_routes_follow_the_contract() {
    let app = TestApp::new("egress-consent").await;
    let admin = session_with_user(&app.pool, "admin", "Administrator").await;
    let manager = session_with_user(&app.pool, "manager", "Manager").await;
    let dir = app.root.join("feeds");
    std::fs::create_dir_all(&dir).unwrap();

    // a database without the keys is passive; the route lists every group with its hosts
    let (status, _) = call(&app, &manager, "GET", None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "Admin only");
    let (status, answer) = call(&app, &admin, "GET", None).await;
    assert_eq!((status, answer["consent"].clone()), (StatusCode::OK, json!("unset")));
    let ids: Vec<&str> = answer["groups"].as_array().unwrap().iter().map(|g| g["id"].as_str().unwrap()).collect();
    assert_eq!(ids, ["threat_feeds", "threat_news", "vuln_lists", "update_check", "rules_auto"]);
    assert!(answer["groups"].as_array().unwrap().iter().all(|g| g["enabled"] == json!(false) && !g["hosts"].as_array().unwrap().is_empty()));
    assert!(group(&answer, "threat_feeds")["hosts"].as_array().unwrap().contains(&json!("www.spamhaus.org")));

    // before consent: not one call, whatever the switches say
    egress::set_policy(Policy::PASSIVE.with_group(Group::ThreatFeeds, true));
    assert_eq!(feed_calls(&dir).await, 0, "consent unset");
    egress::set_policy(Policy::PASSIVE.with_consent(Consent::Denied).with_group(Group::ThreatFeeds, true));
    assert_eq!(feed_calls(&dir).await, 0, "consent denied");
    egress::set_policy(Policy::PASSIVE.with_consent(Consent::Granted));
    assert_eq!(feed_calls(&dir).await, 0, "consent granted but the group is off");

    egress::set_policy(Policy::PASSIVE.with_group(Group::ThreatNews, true).with_group(Group::VulnLists, true));
    assert_eq!(news_calls(&app).await, 0, "news and KEV: no call before consent");
    egress::set_policy(Policy::PASSIVE.with_consent(Consent::Granted).with_group(Group::ThreatNews, true));
    assert!(news_calls(&app).await > 0, "news group on: its sources are fetched");

    // the PUT writes the settings and puts the policy in force
    for bad in [r#"{"consent":"maybe"}"#, r#"{"groups":[{"id":"x","enabled":true}]}"#, "[]"] {
        assert_eq!(call(&app, &admin, "PUT", Some(bad)).await.0, StatusCode::BAD_REQUEST, "{bad}");
    }
    assert_eq!(call(&app, &manager, "PUT", Some(r#"{"consent":"granted"}"#)).await.0, StatusCode::FORBIDDEN);
    let body = r#"{"consent":"granted","groups":[{"id":"threat_feeds","enabled":true}]}"#;
    let (status, answer) = call(&app, &admin, "PUT", Some(body)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(answer["consent"], json!("granted"));
    assert_eq!(group(&answer, "threat_feeds")["enabled"], json!(true));
    assert_eq!(group(&answer, "threat_news")["enabled"], json!(false));
    let (_, again) = call(&app, &admin, "GET", None).await;
    assert_eq!(again, answer);
    let stored: String = sqlx::query_scalar("SELECT value FROM system_settings WHERE key = 'egress_consent'").fetch_one(&app.pool).await.unwrap();
    assert_eq!(stored, "granted");
    assert!(feed_calls(&dir).await > 0, "consent granted and the group on: the downloader runs");

    // withdrawing the consent stops it again
    assert_eq!(call(&app, &admin, "PUT", Some(r#"{"consent":"denied"}"#)).await.0, StatusCode::OK);
    assert_eq!(feed_calls(&dir).await, 0);
}
