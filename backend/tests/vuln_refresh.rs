// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 4c G1: the CVE lists really arrive once an Admin switched the downloads on, and never
//! silently fail. The live install had the CISA KEV catalogue (fetched by the Threat centre) but no
//! NVD list at all, so a server with outdated packages showed 0 vulnerabilities.
//!
//! - downloads off: the scheduled tick fetches nothing, `POST /api/vuln/refresh` is refused, and the
//!   status says no CVE list is stored even though KEV is (`cve_lists_downloaded` false, the asset
//!   list's `lists_downloaded` false);
//! - downloads on: the scheduled tick fetches the NVD "modified" and year feeds (not the fresh KEV),
//!   stores them, and the matcher finds the vulnerable program on an enrolled PC;
//! - every failed source has `last_attempt` and `last_error` in `vuln_sources`, and the status
//!   shows the latest error; a failed source waits before the next attempt;
//! - `PUT /api/vuln/settings` switching the downloads on starts a refresh at once, and
//!   `POST /api/vuln/refresh` starts one too, both through the real downloader, which in a test run
//!   serves the test's files and reaches no network.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{json_body, session_with_user, TestApp, LAN_CLIENT};
use omnia_backend_rust::vuln::{self, feeds, store, Caps};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

/// The refresh flag and the test files are process-wide: these tests run one at a time.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn app(name: &str) -> TestApp {
    // a test run: `feeds::fetch_https` serves installed files and never reaches the network
    std::env::set_var("OMNIA_TESTING", "1");
    let app = TestApp::new(name).await;
    store::ensure_tables(&app.pool).await.unwrap();
    app
}

async fn set(app: &TestApp, key: &str, value: &str) {
    sqlx::query("INSERT OR REPLACE INTO system_settings (key, value) VALUES (?, ?)").bind(key).bind(value).execute(&app.pool).await.unwrap();
}

/// The KEV catalogue as the Threat centre leaves it: downloaded today, nothing else.
async fn kev_from_threat_centre(app: &TestApp) {
    store::record_attempt(&app.pool, feeds::KEV_ID, &Ok((1781, false))).await.unwrap();
}

/// A one-CVE NVD 2.0 feed (gzip): Firefox before 119.0.
fn nvd_feed() -> Vec<u8> {
    let doc = json!({ "format": "NVD_CVE", "version": "2.0", "vulnerabilities": [{ "cve": {
        "id": "CVE-2024-0001", "published": "2024-03-01T00:00:00.000", "vulnStatus": "Analyzed",
        "descriptions": [{ "lang": "en", "value": "Test vulnerability" }],
        "metrics": { "cvssMetricV31": [{ "cvssData": { "baseScore": 9.8, "baseSeverity": "CRITICAL" } }] },
        "configurations": [{ "nodes": [{ "operator": "OR", "cpeMatch": [{ "vulnerable": true,
            "criteria": "cpe:2.3:a:mozilla:firefox:*:*:*:*:*:*:*:*", "versionEndExcluding": "119.0" }] }] }] } }] });
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gz.write_all(doc.to_string().as_bytes()).unwrap();
    gz.finish().unwrap()
}

/// The sources of the full profile without the Linux lists, as the job builds them this year.
fn profile() -> Vec<feeds::Source> {
    feeds::sources(&Caps::new(false), chrono::Datelike::year(&chrono::Utc::now()), false, false)
}

fn url_of(id: &str) -> String {
    profile().into_iter().find(|s| s.id == id).unwrap().url
}

fn newest_year_id() -> String {
    profile().into_iter().find(|s| matches!(s.kind, feeds::Kind::NvdYear(_))).unwrap().id
}

/// A downloader serving fixed files by URL, recording what it was asked for (never the network).
fn fake_fetcher(files: HashMap<String, Vec<u8>>, asked: Arc<Mutex<Vec<String>>>) -> impl Fn(String, PathBuf, u64) -> std::future::Ready<Result<(), String>> {
    move |url: String, dest: PathBuf, _max: u64| {
        asked.lock().unwrap().push(url.clone());
        std::future::ready(match files.get(&url) {
            Some(bytes) => std::fs::write(&dest, bytes).map_err(|e| e.to_string()),
            None => Err("HTTP 503".into()),
        })
    }
}

/// A PC with Firefox 118 sent through the agent route (no lists yet: no finding).
async fn pc_with_old_firefox(app: &TestApp, id: i64) -> i64 {
    use omnia_backend_rust::endpoint_agents;
    endpoint_agents::ensure_tables(&app.pool).await.unwrap();
    set(app, endpoint_agents::ENABLED_KEY, "true").await;
    let agent = sqlx::query("INSERT INTO endpoint_agents (id, hostname, os, token_hash, enrolled_at) VALUES (?, 'debian-13', 'windows', ?, 0)")
        .bind(id)
        .bind(endpoint_agents::hash_token("tok-g1"))
        .execute(&app.pool)
        .await
        .unwrap()
        .last_insert_rowid();
    let list = json!({ "software": [{ "name": "Mozilla Firefox (x64 en-US)", "version": "118.0.1", "publisher": "Mozilla" }] });
    let request = Request::post("/api/endpoint/software")
        .header("content-type", "application/json")
        .header("x-omnia-agent-token", "tok-g1")
        .body(Body::from(list.to_string()))
        .unwrap();
    let response = app.from(LAN_CLIENT).oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    // the route's own check runs after the answer: waited for, so it cannot land after a refresh
    for _ in 0..200 {
        let checked: Option<i64> = sqlx::query_scalar("SELECT 1 FROM vuln_assets WHERE asset_kind = 'agent' AND asset_id = ?").bind(agent).fetch_optional(&app.pool).await.unwrap();
        if checked.is_some() {
            return agent;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    panic!("the software list of the PC was never checked");
}

async fn findings(app: &TestApp, agent: i64) -> Vec<String> {
    sqlx::query_scalar("SELECT cve_id FROM vuln_findings WHERE asset_kind = 'agent' AND asset_id = ? ORDER BY cve_id").bind(agent).fetch_all(&app.pool).await.unwrap()
}

async fn call(app: &TestApp, token: &str, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("cookie", format!("omnia_session={token}"))
        .header("content-type", "application/json")
        .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
        .unwrap();
    let response = app.from(LAN_CLIENT).oneshot(request).await.unwrap();
    let status = response.status();
    (status, json_body(response).await)
}

/// Waits until a background refresh stored `id` and finished.
async fn wait_for_source(app: &TestApp, id: &str) {
    for _ in 0..200 {
        let stored = store::sources(&app.pool).await.iter().any(|r| r.id == id && r.updated_at.is_some());
        if stored && !vuln::is_running() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("{id} never stored: {:?}", store::sources(&app.pool).await);
}

#[tokio::test]
async fn with_the_downloads_off_nothing_is_fetched_and_kev_alone_is_not_a_cve_list() {
    let _serial = SERIAL.lock().await;
    let app = app("vuln-refresh-off").await;
    kev_from_threat_centre(&app).await;
    let asked = Arc::new(Mutex::new(Vec::new()));
    assert!(!vuln::scheduled_refresh(&app.ctx, fake_fetcher(HashMap::new(), asked.clone())).await, "switch off: no refresh");
    assert!(asked.lock().unwrap().is_empty());

    let admin = session_with_user(&app.pool, "g1_admin", "Administrator").await;
    let (status, body) = call(&app, &admin, "POST", "/api/vuln/refresh", None).await;
    assert_eq!((status, body["code"].as_str()), (StatusCode::CONFLICT, Some("disabled")), "{body}");

    let (status, body) = call(&app, &admin, "GET", "/api/vuln/status", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!((body["enabled"].as_bool(), body["cve_lists_downloaded"].as_bool()), (Some(false), Some(false)));
    assert_eq!(body["cve_list_error"], Value::Null);
    assert_eq!(body["totals"]["vulnerabilities"], 0);
    let (status, body) = call(&app, &admin, "GET", "/api/vuln/assets", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["lists_downloaded"], false, "the KEV catalogue alone checks no device");
}

#[tokio::test]
async fn the_scheduled_tick_fetches_the_nvd_lists_records_every_failure_and_runs_the_matcher() {
    let _serial = SERIAL.lock().await;
    let app = app("vuln-refresh-tick").await;
    kev_from_threat_centre(&app).await;
    set(&app, vuln::ENABLED_KEY, "1").await;
    set(&app, vuln::OSV_KEY, "0").await;
    let agent = pc_with_old_firefox(&app, 41).await;
    assert!(findings(&app, agent).await.is_empty(), "no list yet");

    let modified = url_of(feeds::NVD_MODIFIED_ID);
    let newest = newest_year_id();
    let files = HashMap::from([(modified.clone(), nvd_feed()), (url_of(&newest), nvd_feed())]);
    let asked = Arc::new(Mutex::new(Vec::new()));
    assert!(vuln::scheduled_refresh(&app.ctx, fake_fetcher(files.clone(), asked.clone())).await);

    // every NVD feed of the profile was asked for; the KEV catalogue of today was not
    let urls = asked.lock().unwrap().clone();
    let expected: Vec<String> = profile().into_iter().filter(|s| s.id != feeds::KEV_ID).map(|s| s.url).collect();
    assert_eq!(urls, expected);
    // the matcher ran after the lists: the old Firefox is found
    assert_eq!(findings(&app, agent).await, ["CVE-2024-0001"]);

    // every attempt is recorded: the two served feeds stored, every other one with its error
    let rows = store::sources(&app.pool).await;
    for source in profile() {
        let row = rows.iter().find(|r| r.id == source.id).unwrap_or_else(|| panic!("{} not recorded", source.id));
        if source.id == feeds::NVD_MODIFIED_ID || source.id == newest || source.id == feeds::KEV_ID {
            assert!(row.updated_at.is_some() && row.last_error.is_none(), "{row:?}");
        } else {
            assert!(row.last_attempt.is_some(), "{row:?}");
            assert_eq!(row.last_error.as_deref(), Some("HTTP 503"), "{row:?}");
        }
    }
    let admin = session_with_user(&app.pool, "g1_admin", "Administrator").await;
    let (_, body) = call(&app, &admin, "GET", "/api/vuln/status", None).await;
    assert_eq!((body["cve_lists_downloaded"].as_bool(), body["cve_list_error"].as_str()), (Some(true), Some("HTTP 503")), "{body}");
    let (_, body) = call(&app, &admin, "GET", "/api/vuln/assets", None).await;
    assert_eq!(body["lists_downloaded"], true);

    // the next tick: the stored feeds are fresh and the failed ones wait (`feeds::RETRY_AFTER`)
    asked.lock().unwrap().clear();
    assert!(vuln::scheduled_refresh(&app.ctx, fake_fetcher(files, asked.clone())).await);
    assert!(asked.lock().unwrap().is_empty(), "{:?}", asked.lock().unwrap());
}

#[tokio::test]
async fn switching_the_downloads_on_and_the_refresh_button_fetch_at_once() {
    let _serial = SERIAL.lock().await;
    let app = app("vuln-refresh-route").await;
    kev_from_threat_centre(&app).await;
    let agent = pc_with_old_firefox(&app, 42).await;
    let modified = url_of(feeds::NVD_MODIFIED_ID);
    feeds::set_test_files(Some(HashMap::from([(modified, nvd_feed())])));

    // the Admin switches the downloads on (Linux lists off): the refresh starts with the answer
    let admin = session_with_user(&app.pool, "g1_admin", "Administrator").await;
    let (status, body) = call(&app, &admin, "PUT", "/api/vuln/settings", Some(json!({ "enabled": true, "osv_enabled": false }))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    wait_for_source(&app, feeds::NVD_MODIFIED_ID).await;
    assert_eq!(findings(&app, agent).await, ["CVE-2024-0001"], "the matcher ran after the download");
    let rows = store::sources(&app.pool).await;
    let year = rows.iter().find(|r| r.id == newest_year_id()).expect("the year feed was tried");
    assert!(year.last_error.as_deref().is_some_and(|e| e.contains("nothing is downloaded")), "{year:?}");

    // the refresh button: the feed is fetched again once due
    sqlx::query("DELETE FROM vuln_sources WHERE id = ?").bind(feeds::NVD_MODIFIED_ID).execute(&app.pool).await.unwrap();
    let (status, body) = call(&app, &admin, "POST", "/api/vuln/refresh", None).await;
    assert_eq!((status, body["status"].as_str()), (StatusCode::ACCEPTED, Some("started")), "{body}");
    wait_for_source(&app, feeds::NVD_MODIFIED_ID).await;

    // switching on again (already on) starts nothing; a test run without files downloads nothing
    sqlx::query("DELETE FROM vuln_sources WHERE id = ?").bind(feeds::NVD_MODIFIED_ID).execute(&app.pool).await.unwrap();
    let (status, _) = call(&app, &admin, "PUT", "/api/vuln/settings", Some(json!({ "enabled": true }))).await;
    assert_eq!(status, StatusCode::OK);
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(!store::sources(&app.pool).await.iter().any(|r| r.id == feeds::NVD_MODIFIED_ID), "no refresh started");
    feeds::set_test_files(None);
    let out = feeds::fetch_https(url_of(feeds::NVD_MODIFIED_ID), app.root.join("x.download"), 1 << 20).await;
    assert!(out.is_err_and(|e| e.contains("nothing is downloaded")));
}
