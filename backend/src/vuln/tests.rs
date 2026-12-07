// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The whole path on small fixture feeds built here (never the network): download through a fake
//! fetcher, streamed import, row caps, a PC's software list through the ingest route, SNMP
//! firmware, KEV first, and honest "not identified" items.

use super::feeds::{self, Kind, Source};
use super::{matcher, routes, store, Caps};
use crate::context::AppContext;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use tower::ServiceExt;

async fn ctx(name: &str) -> AppContext {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("omnia-vuln-{name}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let settings = crate::config::Settings {
        project_root: root.clone(),
        db_path: root.join("test.db"),
        agent_token: String::new(),
        cors_origins: Vec::new(),
        web_dir: root.join("frontend"),
        lite: false,
        wol_broadcast: "127.0.0.1:9".into(),
        local_console_trusted: true,
    };
    let ctx = crate::app::context(settings).await.unwrap();
    sqlx::query("CREATE TABLE IF NOT EXISTS system_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)").execute(&ctx.pool).await.unwrap();
    store::ensure_tables(&ctx.pool).await.unwrap();
    ctx
}

fn nvd_item(id: &str, severity: &str, score: f64, status: &str, matches: Value) -> Value {
    json!({ "cve": { "id": id, "published": "2024-03-01T00:00:00.000", "vulnStatus": status,
        "descriptions": [{ "lang": "en", "value": format!("Test vulnerability {id} <script>alert(1)</script>") }],
        "metrics": { "cvssMetricV31": [{ "cvssData": { "baseScore": score, "baseSeverity": severity } }] },
        "configurations": [{ "nodes": [{ "operator": "OR", "cpeMatch": matches }] }] } })
}

fn nvd_feed() -> Vec<u8> {
    let doc = json!({
        "resultsPerPage": 4, "format": "NVD_CVE", "version": "2.0",
        "vulnerabilities": [
            nvd_item("CVE-2024-0001", "CRITICAL", 9.8, "Analyzed", json!([{ "vulnerable": true, "criteria": "cpe:2.3:a:mozilla:firefox:*:*:*:*:*:*:*:*", "versionEndExcluding": "119.0" }])),
            nvd_item("CVE-2024-0002", "HIGH", 7.5, "Analyzed", json!([{ "vulnerable": true, "criteria": "cpe:2.3:o:cisco:ios:15.2\\(4\\)e10:*:*:*:*:*:*:*" }])),
            nvd_item("CVE-2024-0003", "LOW", 2.0, "Rejected", json!([{ "vulnerable": true, "criteria": "cpe:2.3:a:mozilla:firefox:*:*:*:*:*:*:*:*" }])),
            nvd_item("CVE-2024-0004", "HIGH", 8.1, "Analyzed", json!([{ "vulnerable": true, "criteria": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*", "versionEndExcluding": "2.4.60" }])),
        ],
        "timestamp": "2024-03-02T00:00:00.000"
    });
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gz.write_all(doc.to_string().as_bytes()).unwrap();
    gz.finish().unwrap()
}

fn kev_feed() -> Vec<u8> {
    json!({ "title": "CISA Catalog of Known Exploited Vulnerabilities", "count": 1,
            "vulnerabilities": [{ "cveID": "CVE-2024-0002", "vendorProject": "Cisco", "product": "IOS", "vulnerabilityName": "Cisco IOS test",
                                  "dateAdded": "2024-03-05", "dueDate": "2024-03-26", "knownRansomwareCampaignUse": "Unknown" }] })
    .to_string()
    .into_bytes()
}

fn osv_zip() -> Vec<u8> {
    let record = json!({ "id": "ALSA-2024:0101", "summary": "httpd update", "published": "2024-03-03T00:00:00Z", "upstream": ["CVE-2024-0004"],
        "affected": [{ "package": { "ecosystem": "AlmaLinux:8", "name": "httpd" },
                       "ranges": [{ "type": "ECOSYSTEM", "events": [{ "introduced": "0" }, { "fixed": "2.4.37-60.el8" }] }] }] });
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let options = zip::write::SimpleFileOptions::default();
    zip.start_file("ALSA-2024:0101.json", options).unwrap();
    zip.write_all(record.to_string().as_bytes()).unwrap();
    zip.start_file("README.txt", options).unwrap();
    zip.write_all(b"not a record").unwrap();
    zip.finish().unwrap().into_inner()
}

fn test_sources() -> Vec<Source> {
    vec![
        Source { id: feeds::KEV_ID.into(), url: "https://test/kev".into(), kind: Kind::Kev, max_bytes: 1 << 20 },
        Source { id: "nvd_2024".into(), url: "https://test/nvd2024".into(), kind: Kind::NvdYear(2024), max_bytes: 1 << 20 },
        Source { id: "osv_almalinux".into(), url: "https://test/alma".into(), kind: Kind::Osv(0), max_bytes: 1 << 20 },
    ]
}

/// A fetcher serving fixed bytes per URL; it records which URLs were asked for.
fn fake_fetcher(files: HashMap<&'static str, Vec<u8>>, asked: Arc<std::sync::Mutex<Vec<String>>>) -> impl Fn(String, PathBuf, u64) -> std::future::Ready<Result<(), String>> {
    move |url: String, dest: PathBuf, max: u64| {
        asked.lock().unwrap().push(url.clone());
        let out = match files.get(url.as_str()) {
            Some(bytes) if bytes.len() as u64 <= max => std::fs::write(&dest, bytes).map_err(|e| e.to_string()),
            Some(_) => Err("too large".into()),
            None => Err("HTTP 404".into()),
        };
        std::future::ready(out)
    }
}

fn fixtures() -> HashMap<&'static str, Vec<u8>> {
    HashMap::from([("https://test/kev", kev_feed()), ("https://test/nvd2024", nvd_feed()), ("https://test/alma", osv_zip())])
}

async fn import(ctx: &AppContext, caps: &Caps) -> Vec<(String, Result<(usize, bool), String>)> {
    let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
    let dir = feeds::download_dir(&ctx.settings.project_root);
    feeds::refresh_due(&ctx.pool, caps, &dir, &test_sources(), fake_fetcher(fixtures(), asked)).await
}

async fn count(ctx: &AppContext, sql: &str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(&ctx.pool).await.unwrap()
}

#[tokio::test]
async fn feeds_import_streamed_and_are_not_fetched_again_while_fresh() {
    let ctx = ctx("import").await;
    let caps = Caps::new(false);
    let tried = import(&ctx, &caps).await;
    assert_eq!(tried.len(), 3);
    for (id, outcome) in &tried {
        assert!(outcome.is_ok(), "{id}: {outcome:?}");
    }
    assert_eq!(count(&ctx, "SELECT COUNT(*) FROM vuln_kev").await, 1);
    assert_eq!(count(&ctx, "SELECT COUNT(*) FROM vuln_cves WHERE id = 'CVE-2024-0003'").await, 0, "rejected ids are not stored");
    assert_eq!(count(&ctx, "SELECT COUNT(*) FROM vuln_cves").await, 4, "three NVD records and one OSV advisory");
    assert_eq!(count(&ctx, "SELECT COUNT(*) FROM vuln_affected WHERE source = 'osv' AND vendor = 'AlmaLinux:8'").await, 1);
    // the temporary downloads are gone
    let dir = feeds::download_dir(&ctx.settings.project_root);
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
    // a second pass finds nothing due
    assert!(import(&ctx, &caps).await.is_empty());
    // re-importing the same year replaces instead of adding rows
    let before = store::affected_rows(&ctx.pool).await;
    sqlx::query("UPDATE vuln_sources SET updated_at = 0 WHERE id = 'nvd_2024'").execute(&ctx.pool).await.unwrap();
    import(&ctx, &caps).await;
    assert_eq!(store::affected_rows(&ctx.pool).await, before);
}

#[tokio::test]
async fn bad_downloads_keep_the_previous_data_and_record_the_error() {
    let ctx = ctx("bad").await;
    let caps = Caps::new(false);
    import(&ctx, &caps).await;
    sqlx::query("UPDATE vuln_sources SET updated_at = 0").execute(&ctx.pool).await.unwrap();
    let html = HashMap::from([("https://test/kev", b"<html>Service unavailable</html>".to_vec()), ("https://test/nvd2024", b"\x1f\x8bnot really gzip".to_vec())]);
    let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
    let dir = feeds::download_dir(&ctx.settings.project_root);
    let tried = feeds::refresh_due(&ctx.pool, &caps, &dir, &test_sources(), fake_fetcher(html, asked)).await;
    assert!(tried.iter().all(|(_, o)| o.is_err()), "{tried:?}");
    assert_eq!(count(&ctx, "SELECT COUNT(*) FROM vuln_kev").await, 1, "the last good KEV list stays");
    assert!(count(&ctx, "SELECT COUNT(*) FROM vuln_affected").await > 0);
    let errors = count(&ctx, "SELECT COUNT(*) FROM vuln_sources WHERE last_error IS NOT NULL").await;
    assert_eq!(errors, 3);
    // a failed source waits before the next attempt
    let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
    feeds::refresh_due(&ctx.pool, &caps, &dir, &test_sources(), fake_fetcher(fixtures(), asked.clone())).await;
    assert!(asked.lock().unwrap().is_empty());
}

#[tokio::test]
async fn the_row_cap_stops_the_import() {
    let ctx = ctx("cap").await;
    let caps = Caps { affected_rows: 2, ..Caps::new(true) };
    let tried = import(&ctx, &caps).await;
    let nvd = tried.iter().find(|(id, _)| id == "nvd_2024").unwrap();
    assert_eq!(nvd.1, Ok((4, true)));
    assert_eq!(store::affected_rows(&ctx.pool).await, 2);
    assert_eq!(count(&ctx, "SELECT truncated FROM vuln_sources WHERE id = 'nvd_2024'").await, 1);
    assert_eq!(count(&ctx, "SELECT COUNT(*) FROM vuln_cves WHERE summary != ''").await, 0, "Lite keeps no summaries");
}

async fn enrol(ctx: &AppContext, token: &str, hostname: &str) -> i64 {
    crate::endpoint_agents::ensure_tables(&ctx.pool).await.unwrap();
    sqlx::query("INSERT OR REPLACE INTO system_settings (key, value) VALUES (?, 'true')").bind(crate::endpoint_agents::ENABLED_KEY).execute(&ctx.pool).await.unwrap();
    sqlx::query("INSERT INTO endpoint_agents (hostname, os, token_hash, enrolled_at) VALUES (?, 'windows', ?, 0)")
        .bind(hostname)
        .bind(crate::endpoint_agents::hash_token(token))
        .execute(&ctx.pool)
        .await
        .unwrap()
        .last_insert_rowid()
}

fn post(token: Option<&str>, body: &Value) -> Request<Body> {
    let mut r = Request::post("/api/endpoint/software").header("content-type", "application/json");
    if let Some(t) = token {
        r = r.header("x-omnia-agent-token", t);
    }
    r.body(Body::from(body.to_string())).unwrap()
}

async fn body_json(r: axum::response::Response) -> Value {
    serde_json::from_slice(&axum::body::to_bytes(r.into_body(), 1 << 20).await.unwrap()).unwrap()
}

#[tokio::test]
async fn a_pc_software_list_is_matched_locally_with_honest_unknowns() {
    let ctx = ctx("agent").await;
    import(&ctx, &Caps::new(false)).await;
    let agent = enrol(&ctx, "tok-pc-1", "PC-<b>Office</b>").await;
    let app = axum::Router::new().route("/api/endpoint/software", axum::routing::post(routes::ingest_software)).with_state(ctx.clone());
    let list = json!({ "os": { "id": "almalinux", "version_id": "8.9" }, "software": [
        { "name": "Mozilla Firefox (x64 en-US)", "version": "118.0.1", "publisher": "Mozilla" },
        { "name": "httpd", "version": "2.4.37-56.el8", "kind": "rpm" },
        { "name": "Acme Widget", "version": "1.0", "publisher": "Acme Inc." },
        { "name": "Mystery Tool", "version": "latest", "publisher": "X" },
        { "name": "", "version": "1.0" }
    ] });
    let r = app.clone().oneshot(post(Some("wrong"), &list)).await.unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    let r = app.clone().oneshot(post(None, &list)).await.unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    let r = app.clone().oneshot(post(Some("tok-pc-1"), &list)).await.unwrap();
    assert_eq!(r.status(), StatusCode::ACCEPTED, "stored; the matching runs after the answer");
    assert_eq!(body_json(r).await["items"], 4, "the item without a name is dropped");
    // the same check the route started in the background, awaited here
    matcher::check_agent(&ctx.pool, &Caps::new(false), agent).await.unwrap();
    // one list per minute (a fixed window: of the next two, one at least falls in a used minute)
    let mut statuses = Vec::new();
    for _ in 0..2 {
        statuses.push(app.clone().oneshot(post(Some("tok-pc-1"), &list)).await.unwrap().status());
    }
    assert!(statuses.contains(&StatusCode::TOO_MANY_REQUESTS), "{statuses:?}");

    let detail = routes::asset_detail(axum::extract::State(ctx.clone()), axum::extract::Path(("agent".into(), agent.to_string()))).await;
    let detail = body_json(detail).await;
    let ids: Vec<&str> = detail["findings"].as_array().unwrap().iter().map(|f| f["cve_id"].as_str().unwrap()).collect();
    assert_eq!(ids, vec!["CVE-2024-0001", "ALSA-2024:0101"], "critical first; the advisory takes its CVE's severity");
    assert_eq!(detail["findings"][1]["severity"], "HIGH");
    assert_eq!(detail["findings"][1]["fixed"], "2.4.37-60.el8");
    assert_eq!(detail["findings"][0]["fixed"], "119.0");
    let reasons: Vec<(String, String)> = detail["not_identified"].as_array().unwrap().iter().map(|u| (u["item"].as_str().unwrap().into(), u["reason"].as_str().unwrap().into())).collect();
    assert!(reasons.contains(&("Acme Widget".into(), "unknown_product".into())));
    assert!(reasons.contains(&("Mystery Tool".into(), "no_version".into())));
    let (name, not_identified): (String, i64) = sqlx::query_as("SELECT name, not_identified FROM vuln_assets WHERE asset_kind = 'agent' AND asset_id = ?").bind(agent).fetch_one(&ctx.pool).await.unwrap();
    assert_eq!((name.as_str(), not_identified), ("PC-<b>Office</b>", 2), "stored as text; the UI escapes it");
}

#[tokio::test]
async fn snmp_firmware_is_matched_and_exploited_ones_come_first() {
    let ctx = ctx("snmp").await;
    import(&ctx, &Caps::new(false)).await;
    crate::snmp::store::ensure_tables(&ctx.pool).await.unwrap();
    for (name, descr, oid) in [
        ("core-switch", "Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(4)E10, RELEASE SOFTWARE (fc2)", "1.3.6.1.4.1.9.1.1208"),
        ("mikrotik", "RouterOS CRS326-24G-2S+", "1.3.6.1.4.1.14988.1"),
        ("liar", "Cisco IOS Software, Version 15.2(4)E10", "1.3.6.1.4.1.2636.1"),
    ] {
        sqlx::query("INSERT INTO snmp_devices (name, ip, version, created_at, sys_descr, sys_object_id) VALUES (?, '10.0.0.1', 'v2c', '', ?, ?)")
            .bind(name)
            .bind(descr)
            .bind(oid)
            .execute(&ctx.pool)
            .await
            .unwrap();
    }
    assert_eq!(matcher::check_snmp_devices(&ctx.pool, &Caps::new(false)).await.unwrap(), 3);
    let rows: Vec<(String, i64, i64, i64)> = sqlx::query_as("SELECT name, findings, kev, not_identified FROM vuln_assets WHERE asset_kind = 'snmp' ORDER BY asset_id").fetch_all(&ctx.pool).await.unwrap();
    assert_eq!(rows[0], ("core-switch".into(), 1, 1, 0));
    assert_eq!(rows[1], ("mikrotik".into(), 0, 0, 1));
    assert_eq!(rows[2], ("liar".into(), 0, 0, 1), "a sysObjectID of another vendor is not trusted");
    let reason: String = sqlx::query_scalar("SELECT reason FROM vuln_unidentified WHERE asset_kind = 'snmp' AND asset_id = 3").fetch_one(&ctx.pool).await.unwrap();
    assert_eq!(reason, "vendor_mismatch");
    let list = body_json(routes::list_assets(axum::extract::State(ctx.clone())).await).await;
    assert_eq!(list["assets"][0]["name"], "core-switch", "KEV first");
    assert_eq!(list["lists_downloaded"], true);
    // a device removed from monitoring leaves no results
    sqlx::query("UPDATE snmp_devices SET enabled = 0 WHERE name = 'core-switch'").execute(&ctx.pool).await.unwrap();
    matcher::check_snmp_devices(&ctx.pool, &Caps::new(false)).await.unwrap();
    assert_eq!(count(&ctx, "SELECT COUNT(*) FROM vuln_findings WHERE asset_kind = 'snmp'").await, 0);
}

/// V2-5 (session 4h): a revoked or deleted agent leaves its rows behind, the list shows only
/// the live machines (and every other kind of asset).
#[tokio::test]
async fn asset_list_leaves_out_revoked_and_deleted_agents() {
    let ctx = ctx("live-agents").await;
    crate::endpoint_agents::ensure_tables(&ctx.pool).await.unwrap();
    for (id, revoked) in [(1, 0), (2, 1)] {
        sqlx::query("INSERT INTO endpoint_agents (id, hostname, os, token_hash, enrolled_at, revoked) VALUES (?, 'PC', 'windows', ?, 0, ?)")
            .bind(id)
            .bind(format!("hash-{id}"))
            .bind(revoked)
            .execute(&ctx.pool)
            .await
            .unwrap();
    }
    for (kind, id, name) in [("agent", 1, "live"), ("agent", 2, "revoked"), ("agent", 3, "deleted"), ("snmp", 2, "switch")] {
        sqlx::query("INSERT INTO vuln_assets (asset_kind, asset_id, name, checked_at) VALUES (?, ?, ?, 0)").bind(kind).bind(id).bind(name).execute(&ctx.pool).await.unwrap();
    }
    let list = body_json(routes::list_assets(axum::extract::State(ctx.clone())).await).await;
    let mut names: Vec<&str> = list["assets"].as_array().unwrap().iter().map(|a| a["name"].as_str().unwrap()).collect();
    names.sort_unstable();
    assert_eq!(names, vec!["live", "switch"]);
}

#[test]
fn software_lists_are_validated() {
    assert_eq!(routes::parse_software(b"[]", 10), Err("bad_json"));
    assert_eq!(routes::parse_software(br#"{"software": "x"}"#, 10), Err("bad_list"));
    assert_eq!(routes::parse_software(br#"{"software": [1]}"#, 10), Err("bad_list"));
    let many = json!({ "software": vec![json!({"name": "a", "version": "1"}); 11] });
    let kept = routes::parse_software(many.to_string().as_bytes(), 10).unwrap();
    assert_eq!((kept.items.len(), kept.truncated), (10, true), "a list over the cap keeps its first items");
    let long = json!({ "packages": [{ "name": "x".repeat(201), "version": "1" }, { "name": "ok", "version": "1\u{7}", "kind": "bogus" }] });
    let list = routes::parse_software(long.to_string().as_bytes(), 10).unwrap();
    assert_eq!((list.items.len(), list.truncated), (2, false));
    assert_eq!(list.items[0].name.chars().count(), 200, "a long name is cut, not dropped");
    assert_eq!((list.items[1].version.as_str(), list.items[1].kind), ("", "app"), "control characters drop the field, unknown kinds are apps");
    // session 19b: Windows Store (MSIX) apps keep their kind and are matched like programs
    let store = json!({ "software": [{ "name": "Spotify Music", "version": "1.226.1153.0", "publisher": "SpotifyAB", "kind": "store" }] });
    assert_eq!(routes::parse_software(store.to_string().as_bytes(), 10).unwrap().items[0].kind, "store");
    assert!(super::identify::software("Spotify Music", "1.226.1153.0", "SpotifyAB", "store", "", "").is_ok_and(|c| c.part == "a"));
    assert_eq!(routes::parse_settings(br#"{"enabled": true}"#), Ok(routes::SettingsChange { enabled: Some(true), osv: None, cisa_ics: None }));
    assert_eq!(routes::parse_settings(br#"{"cisa_ics_enabled": false}"#).unwrap().cisa_ics, Some(false));
    assert!(routes::parse_settings(br#"{"enabled": "yes"}"#).is_err());
    assert!(routes::parse_settings(br#"{"cisa_ics_enabled": 1}"#).is_err());
}

#[tokio::test]
async fn software_reports_pass_the_session_check_only_with_an_agent_token() {
    use crate::access_control::{check, Access};
    use axum::http::{HeaderMap, HeaderValue, Method};
    let ctx = ctx("access").await;
    let peer: std::net::IpAddr = "192.0.2.10".parse().unwrap();
    let mut headers = HeaderMap::new();
    let path = "/api/endpoint/software";
    assert!(!matches!(check(&ctx.pool, &ctx.settings, &Method::POST, path, peer, &headers).await, Access::Allowed(_)));
    headers.insert(crate::endpoint_agents::TOKEN_HEADER, HeaderValue::from_static("anything"));
    assert!(!matches!(check(&ctx.pool, &ctx.settings, &Method::POST, path, peer, &headers).await, Access::Allowed(_)), "agents off: no bypass");
    sqlx::query("INSERT OR REPLACE INTO system_settings (key, value) VALUES (?, 'true')")
        .bind(crate::endpoint_agents::ENABLED_KEY)
        .execute(&ctx.pool)
        .await
        .unwrap();
    assert!(matches!(check(&ctx.pool, &ctx.settings, &Method::POST, path, peer, &headers).await, Access::Allowed(None)), "the handler checks the token");
    assert!(!matches!(check(&ctx.pool, &ctx.settings, &Method::GET, "/api/vuln/assets", peer, &headers).await, Access::Allowed(_)), "the header opens nothing else");
}

fn dated(id: &str, published: &str, products: &[&str]) -> super::CveRecord {
    let affected = products
        .iter()
        .map(|p| super::Affected { source: super::nvd::SOURCE, part: "a".into(), vendor: "acme".into(), product: (*p).into(), range: super::version::Range::default() })
        .collect();
    super::CveRecord { id: id.into(), severity: "HIGH", cvss: None, published: published.into(), summary: String::new(), aliases: String::new(), affected, rejected: false }
}

#[tokio::test]
async fn at_the_row_cap_the_oldest_cves_make_room_for_newer_ones() {
    let ctx = ctx("evict").await;
    store::ensure_tables(&ctx.pool).await.unwrap();
    sqlx::query("INSERT INTO vuln_sources (id, updated_at, entries) VALUES ('nvd_2015', 1, 1)").execute(&ctx.pool).await.unwrap();
    let caps = Caps { affected_rows: 3, ..Caps::new(false) };
    let mut rows = 0;
    let old = [dated("CVE-2015-0001", "2015-01-01", &["a", "b"]), dated("CVE-2016-0001", "2016-01-01", &["c"])];
    assert!(!store::import_batch(&ctx.pool, &old, &caps, &mut rows).await.unwrap());
    // a newer CVE evicts older ones (oldest first, only as many as needed); their year is marked incomplete
    let new = [dated("CVE-2024-0009", "2024-05-01", &["d", "e"])];
    assert!(!store::import_batch(&ctx.pool, &new, &caps, &mut rows).await.unwrap());
    assert_eq!(count(&ctx, "SELECT COUNT(*) FROM vuln_cves WHERE id = 'CVE-2015-0001'").await, 0);
    assert_eq!(count(&ctx, "SELECT COUNT(*) FROM vuln_affected WHERE cve_id = 'CVE-2024-0009'").await, 2);
    assert_eq!(count(&ctx, "SELECT truncated FROM vuln_sources WHERE id = 'nvd_2015'").await, 1);
    assert_eq!(rows, store::affected_rows(&ctx.pool).await);
    // an older one finds nothing older to evict: what does not fit is left out
    let older = [dated("CVE-2010-0001", "2010-01-01", &["f", "g", "h"])];
    assert!(store::import_batch(&ctx.pool, &older, &caps, &mut rows).await.unwrap());
    assert_eq!(store::affected_rows(&ctx.pool).await, 3);
    assert_eq!(count(&ctx, "SELECT COUNT(*) FROM vuln_affected WHERE cve_id = 'CVE-2024-0009'").await, 2, "the newest stay");
}

#[tokio::test]
async fn a_long_list_marks_the_pc_truncated() {
    let ctx = ctx("trunc").await;
    store::ensure_tables(&ctx.pool).await.unwrap();
    sqlx::query("INSERT INTO endpoint_software_hosts (agent_id, hostname, truncated, received_at) VALUES (5, 'pc', 1, 1)").execute(&ctx.pool).await.unwrap();
    sqlx::query("INSERT INTO endpoint_software (agent_id, name, version) VALUES (5, 'Thing', '1.0')").execute(&ctx.pool).await.unwrap();
    matcher::check_agent(&ctx.pool, &Caps::new(false), 5).await.unwrap();
    assert_eq!(count(&ctx, "SELECT truncated FROM vuln_assets WHERE asset_kind = 'agent' AND asset_id = 5").await, 1);
}

#[test]
fn red_hat_important_is_high() {
    assert_eq!(super::nvd::severity_word("Important"), "HIGH");
    assert_eq!(super::nvd::severity_word("Moderate"), "MEDIUM");
}

/// 4f M1: a Windows Server listed "Microsoft Edge 157" (desktop) and the stale Store stub
/// "Microsoft.MicrosoftEdge.Stable 143" (kind `store`).
#[test]
fn a_store_package_name_is_never_mapped_to_a_listed_product() {
    let stub = super::identify::software("Microsoft.MicrosoftEdge.Stable", "143.0.3650.139", "Microsoft Corporation", "store", "", "").unwrap();
    assert!(!stub.pairs.iter().any(|(_, p)| p == "edge_chromium" || p == "edge"), "{:?}", stub.pairs);
    let desktop = super::identify::software("Microsoft Edge", "157.0.4341.60", "Microsoft Corporation", "app", "", "").unwrap();
    assert_eq!(desktop.pairs, vec![("microsoft".to_string(), "edge_chromium".to_string())]);
}

fn listed(kind: &str, name: &str, version: &str) -> (String, matcher::Item) {
    let candidate = super::identify::software(name, version, "Mozilla", kind, "", "");
    (kind.to_string(), matcher::Item { label: name.into(), version: version.into(), candidate })
}

#[test]
fn a_store_stub_older_than_the_desktop_program_is_not_checked() {
    let kept = |items: Vec<(String, matcher::Item)>| matcher::without_superseded_store_items(items).into_iter().map(|(k, i)| format!("{k} {}", i.version)).collect::<Vec<_>>();
    // a Store copy with a readable name, older than the desktop one: left out
    assert_eq!(kept(vec![listed("app", "Mozilla Firefox", "120.0"), listed("store", "Mozilla Firefox", "100.0")]), vec!["app 120.0"]);
    assert_eq!(kept(vec![listed("store", "Mozilla Firefox", "120.0"), listed("user", "Mozilla Firefox", "120.0")]), vec!["user 120.0"]);
    // newer than the desktop one, alone, or another product: checked
    assert_eq!(kept(vec![listed("app", "Mozilla Firefox", "100.0"), listed("store", "Mozilla Firefox", "120.0")]), vec!["app 100.0", "store 120.0"]);
    assert_eq!(kept(vec![listed("store", "Mozilla Firefox", "100.0")]), vec!["store 100.0"]);
    assert_eq!(kept(vec![listed("app", "Mozilla Thunderbird", "120.0"), listed("store", "Mozilla Firefox", "100.0")]), vec!["app 120.0", "store 100.0"]);
}

#[tokio::test]
async fn a_stale_store_stub_raises_no_finding() {
    let ctx = ctx("store-stub").await;
    import(&ctx, &Caps::new(false)).await;
    sqlx::query("INSERT INTO endpoint_software_hosts (agent_id, hostname, truncated, received_at) VALUES (7, 'srv', 0, 1)").execute(&ctx.pool).await.unwrap();
    for (name, version, kind) in [("Mozilla Firefox", "120.0", "app"), ("Mozilla Firefox", "118.0", "store")] {
        sqlx::query("INSERT INTO endpoint_software (agent_id, name, version, publisher, kind) VALUES (7, ?, ?, 'Mozilla', ?)")
            .bind(name)
            .bind(version)
            .bind(kind)
            .execute(&ctx.pool)
            .await
            .unwrap();
    }
    matcher::check_agent(&ctx.pool, &Caps::new(false), 7).await.unwrap();
    assert_eq!(count(&ctx, "SELECT COUNT(*) FROM vuln_findings WHERE asset_kind = 'agent' AND asset_id = 7").await, 0, "118.0 < 119.0 is vulnerable, but it does not run");
    // without the desktop program the Store copy is checked
    sqlx::query("DELETE FROM endpoint_software WHERE agent_id = 7 AND kind = 'app'").execute(&ctx.pool).await.unwrap();
    matcher::check_agent(&ctx.pool, &Caps::new(false), 7).await.unwrap();
    assert_eq!(count(&ctx, "SELECT COUNT(*) FROM vuln_findings WHERE asset_kind = 'agent' AND asset_id = 7").await, 1);
}
