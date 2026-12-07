// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 16b part C: Hetzner read through a loopback mock (pages, errors, read-only calls, official
//! host only), the sync (resources, deletions on a complete read, "not checked", findings that
//! resolve and reopen, one threat per opening, links to known devices and agents with their KEV
//! findings), and the Admin-only `/api/cloud/...` routes with their exact shapes. No real cloud API
//! is ever called; credentials never appear in an answer or in the audit log.

mod common;

use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode, Uri};
use common::{TestApp, LAN_CLIENT};
use omnia_backend_rust::cloud::http::{Client, TEST_HOST_HEADER};
use omnia_backend_rust::cloud::model::{Caps, CollectError, Credentials};
use omnia_backend_rust::cloud::{hetzner, sync};
use serde_json::{json, Value};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;
use tower::ServiceExt;

/// (method, path and query, real host, bearer token) of every call the mock answered.
static CALLS: Mutex<Vec<(String, String, String, String)>> = Mutex::new(Vec::new());
/// Tests that use the process-wide "one sync at a time" guard run one after the other.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

const FIXTURES: &str = "fixturetoken0001";
const BAD: &str = "badtoken0001";
const PARTIAL: &str = "partialtoken0001";
const EMPTY: &str = "emptytoken0001";
const RESTRICTED: &str = "restrictedtoken0001";

fn fixture(name: &str) -> String {
    let path = format!("{}/tests/fixtures/cloud/hetzner/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(path).unwrap()
}

fn empty_list(list: &str) -> String {
    json!({ list: [], "meta": { "pagination": { "page": 1, "per_page": 50, "previous_page": null, "next_page": null, "last_page": 1, "total_entries": 0 } } }).to_string()
}

/// The Hetzner answer of the mock: the token picks the scenario.
fn answer(path: &str, query: &str, token: &str) -> (StatusCode, String) {
    if token == BAD {
        return (StatusCode::UNAUTHORIZED, r#"{"error":{"code":"unauthorized","message":"unable to authenticate"}}"#.into());
    }
    let Some(list) = path.strip_prefix("/v1/") else { return (StatusCode::NOT_FOUND, "{}".into()) };
    if token == PARTIAL && list == "volumes" {
        return (StatusCode::FORBIDDEN, r#"{"error":{"code":"forbidden","message":"insufficient permissions"}}"#.into());
    }
    if token == EMPTY {
        return (StatusCode::OK, empty_list(list));
    }
    let body = match list {
        "servers" if query.contains("page=2") => fixture("servers_page2.json"),
        "servers" => fixture("servers_page1.json"),
        "firewalls" if token == RESTRICTED => fixture("firewalls.json").replace("\"0.0.0.0/0\"", "\"198.51.100.0/24\"").replace("\"::/0\"", "\"2001:db8::/32\""),
        "firewalls" | "primary_ips" | "floating_ips" | "volumes" => fixture(&format!("{list}.json")),
        _ => return (StatusCode::NOT_FOUND, "{}".into()),
    };
    (StatusCode::OK, body)
}

async fn mock(method: Method, uri: Uri, headers: HeaderMap) -> (StatusCode, String) {
    let token = headers.get("authorization").and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer ")).unwrap_or_default().to_string();
    let host = headers.get(TEST_HOST_HEADER).and_then(|v| v.to_str().ok()).unwrap_or_default().to_string();
    let query = uri.query().unwrap_or_default().to_string();
    CALLS.lock().unwrap().push((method.to_string(), format!("{}?{query}", uri.path()), host.clone(), token.clone()));
    if host != "api.hetzner.cloud" {
        return (StatusCode::MISDIRECTED_REQUEST, "{}".into());
    }
    answer(uri.path(), &query, &token)
}

/// The loopback mock (one per test binary, on its own thread and runtime) and the test switches.
fn base() -> &'static str {
    static BASE: OnceLock<String> = OnceLock::new();
    BASE.get_or_init(|| {
        std::env::set_var("OMNIA_TESTING", "1");
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                tx.send(format!("http://{}", listener.local_addr().unwrap())).unwrap();
                axum::serve(listener, axum::Router::new().fallback(mock)).await.unwrap();
            });
        });
        let base = rx.recv().unwrap();
        sync::use_loopback_mock(&base);
        base
    })
}

fn creds(token: &str) -> Credentials {
    serde_json::from_value(json!({ "token": token })).unwrap()
}

fn calls_with(token: &str) -> Vec<(String, String, String, String)> {
    CALLS.lock().unwrap().iter().filter(|c| c.3 == token).cloned().collect()
}

async fn app(name: &str) -> TestApp {
    base();
    TestApp::new(name).await
}

async fn call(app: &TestApp, role: &str, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value, String) {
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
    let bytes = axum::body::to_bytes(response.into_body(), 4 << 20).await.unwrap();
    let text = String::from_utf8_lossy(&bytes).to_string();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null), text)
}

fn keys(v: &Value) -> Vec<String> {
    let mut k: Vec<String> = v.as_object().unwrap().keys().cloned().collect();
    k.sort();
    k
}

fn sorted(list: &[&str]) -> Vec<String> {
    let mut k: Vec<String> = list.iter().map(|s| s.to_string()).collect();
    k.sort();
    k
}

/// An account stored directly (as the route does after its test).
async fn account(app: &TestApp, token: &str) -> i64 {
    sync::ensure_store(&app.pool).await.unwrap();
    let sealed = omnia_backend_rust::secret_box::seal(&json!({ "token": token }).to_string());
    sqlx::query("INSERT INTO cloud_accounts (provider, name, credentials_sealed, config_json, created_at) VALUES ('hetzner', 'Prod', ?, '{}', '2026-11-09T00:00:00Z')")
        .bind(sealed)
        .execute(&app.pool)
        .await
        .unwrap()
        .last_insert_rowid()
}

async fn use_token(app: &TestApp, id: i64, token: &str) {
    let sealed = omnia_backend_rust::secret_box::seal(&json!({ "token": token }).to_string());
    sqlx::query("UPDATE cloud_accounts SET credentials_sealed = ? WHERE id = ?").bind(sealed).bind(id).execute(&app.pool).await.unwrap();
}

async fn open_findings(app: &TestApp, id: i64) -> Vec<(i64, String, String)> {
    sqlx::query_as("SELECT resource_id, rule_id, severity FROM cloud_findings WHERE account_id = ? AND resolved_at IS NULL ORDER BY resource_id, rule_id")
        .bind(id)
        .fetch_all(&app.pool)
        .await
        .unwrap()
}

async fn cloud_threats(app: &TestApp) -> Vec<(String, String, String)> {
    sqlx::query_as("SELECT threat_type, severity, COALESCE(details_msg, '') FROM Network_Threats WHERE threat_type LIKE 'CLOUD_%' ORDER BY id").fetch_all(&app.pool).await.unwrap()
}

async fn resource_id(app: &TestApp, kind: &str, provider_id: &str) -> Option<i64> {
    sqlx::query_scalar("SELECT id FROM cloud_resources WHERE kind = ? AND provider_id = ?").bind(kind).bind(provider_id).fetch_optional(&app.pool).await.unwrap()
}

// ---- Hetzner through the mock ---------------------------------------------------------------

#[tokio::test]
async fn hetzner_reads_every_page_with_get_calls_to_the_official_host_only() {
    let client = Client::for_tests(base());
    assert_eq!(hetzner::test(&client, &creds(FIXTURES), &json!({})).await, Ok(()));
    let c = hetzner::collect(&client, &creds(FIXTURES), &json!({}), &Caps::for_profile(false)).await;
    assert!(c.not_checked.is_empty(), "{:?}", c.not_checked);
    let count = |kind: &str| c.resources.iter().filter(|r| r.kind == kind).count();
    assert_eq!((count("vm"), count("firewall"), count("public_ip"), count("disk")), (2, 2, 3, 2));
    let web = c.resources.iter().find(|r| r.kind == "vm" && r.provider_id == "42").unwrap();
    assert_eq!(web.data["public_ips"], json!(["203.0.113.10", "2001:db8:1234::/64", "198.51.100.7"]), "the floating IP routes to the server");
    let db = c.resources.iter().find(|r| r.kind == "vm" && r.provider_id == "43").unwrap();
    assert_eq!(db.data["firewall_ids"], json!(["38"]), "applied through a label selector");
    let calls = calls_with(FIXTURES);
    assert!(calls.iter().any(|c| c.1.starts_with("/v1/servers?") && c.1.contains("page=2")), "the second page is read");
    for (method, path, host, _) in &calls {
        assert_eq!(method, "GET", "{path}: only read calls");
        assert_eq!(host, "api.hetzner.cloud");
        assert!(path.starts_with("/v1/"));
    }
}

#[tokio::test]
async fn hetzner_errors_become_codes_and_not_checked_entries() {
    let client = Client::for_tests(base());
    assert_eq!(hetzner::test(&client, &creds(BAD), &json!({})).await, Err(CollectError::AuthFailed));
    let before = calls_with(BAD).len();
    let c = hetzner::collect(&client, &creds(BAD), &json!({}), &Caps::for_profile(false)).await;
    assert!(c.resources.is_empty());
    assert_eq!(c.not_checked.len(), hetzner::APIS.len());
    assert!(c.not_checked.iter().all(|(_, e)| *e == CollectError::AuthFailed));
    assert_eq!(calls_with(BAD).len(), before + 1, "a refused token ends the read after one call");

    let c = hetzner::collect(&client, &creds(PARTIAL), &json!({}), &Caps::for_profile(false)).await;
    assert_eq!(c.not_checked, vec![("volumes".to_string(), CollectError::PermissionDenied)]);
    assert!(c.resources.iter().any(|r| r.kind == "vm") && !c.resources.iter().any(|r| r.kind == "disk"));

    // a bad token never leaves the process
    let before = CALLS.lock().unwrap().len();
    assert_eq!(hetzner::test(&client, &creds("bad token\r\nX-Evil: 1"), &json!({})).await, Err(CollectError::InvalidInput));
    assert_eq!(CALLS.lock().unwrap().len(), before);
}

#[tokio::test]
async fn other_hosts_are_refused_before_connecting() {
    let mock = Client::for_tests(base());
    let before = CALLS.lock().unwrap().len();
    for url in ["https://evil.example/v1/servers", "https://api.hetzner.cloud.evil.example/v1/servers", "http://api.hetzner.cloud/v1/servers", "https://127.0.0.1/v1/servers"] {
        assert_eq!(mock.get(url, &[]).await.unwrap_err(), CollectError::NotAllowedHost, "{url}");
        assert_eq!(Client::new().get(url, &[]).await.unwrap_err(), CollectError::NotAllowedHost, "{url}");
    }
    assert_eq!(CALLS.lock().unwrap().len(), before, "nothing reached the network");
}

#[tokio::test]
async fn the_cap_cuts_the_read() {
    let c = hetzner::collect(&Client::for_tests(base()), &creds(FIXTURES), &json!({}), &Caps { max_resources: 3 }).await;
    assert_eq!(c.resources.len(), 3);
}

// ---- sync and store -----------------------------------------------------------------------------

#[tokio::test]
async fn sync_stores_findings_resolves_reopens_and_raises_one_threat_per_opening() {
    let app = app("cloud-sync").await;
    let id = account(&app, FIXTURES).await;
    let report = sync::sync_account(&app.ctx, id).await.unwrap();
    assert_eq!((report.status.as_str(), report.resources), ("ok", 9));
    let fw_web = resource_id(&app, "firewall", "38").await.unwrap();
    let fw_spare = resource_id(&app, "firewall", "39").await.unwrap();
    let open = open_findings(&app, id).await;
    assert_eq!(open, vec![(fw_web, "mgmt_port_open".into(), "HIGH".into()), (fw_spare, "mgmt_port_open".into(), "MEDIUM".into())]);
    let nc: Vec<(String, String)> = sqlx::query_as("SELECT api, code FROM cloud_not_checked WHERE account_id = ?").bind(id).fetch_all(&app.pool).await.unwrap();
    assert_eq!(nc, vec![("rule:disk_unencrypted".to_string(), sync::NOT_REPORTED.to_string())], "Hetzner volume encryption: not checked, never fine");
    let threats = cloud_threats(&app).await;
    assert_eq!(threats.len(), 1, "only the HIGH finding raises a threat");
    assert_eq!(threats[0].0, "CLOUD_MGMT_PORT_OPEN");
    let msg: Value = serde_json::from_str(&threats[0].2).unwrap();
    assert_eq!(msg, json!({ "code": "cloud.threat.mgmt_port_open", "params": { "account": "Prod", "resource": "web" } }));

    // the same state again: nothing new
    sync::sync_account(&app.ctx, id).await.unwrap();
    assert_eq!(cloud_threats(&app).await.len(), 1, "once per finding");
    let (first, last): (String, String) = sqlx::query_as("SELECT first_seen, last_seen FROM cloud_resources WHERE id = ?").bind(fw_web).fetch_one(&app.pool).await.unwrap();
    assert!(first <= last);

    // fixed: the rule no longer fires, the firewall stays, the finding is resolved
    use_token(&app, id, RESTRICTED).await;
    let report = sync::sync_account(&app.ctx, id).await.unwrap();
    assert_eq!(report.resolved, 2);
    assert!(open_findings(&app, id).await.is_empty());
    assert_eq!(resource_id(&app, "firewall", "38").await, Some(fw_web));

    // back again: the same rows reopen and the HIGH one alerts once more
    use_token(&app, id, FIXTURES).await;
    sync::sync_account(&app.ctx, id).await.unwrap();
    assert_eq!(open_findings(&app, id).await.len(), 2);
    let ids: Vec<i64> = sqlx::query_scalar("SELECT id FROM cloud_findings WHERE account_id = ? ORDER BY id").bind(id).fetch_all(&app.pool).await.unwrap();
    assert_eq!(ids.len(), 2, "reopened, not duplicated");
    assert_eq!(cloud_threats(&app).await.len(), 2, "re-armed by the reopening");
    sync::sync_account(&app.ctx, id).await.unwrap();
    assert_eq!(cloud_threats(&app).await.len(), 2);
}

#[tokio::test]
async fn deletions_only_after_a_complete_read() {
    let app = app("cloud-delete").await;
    let id = account(&app, FIXTURES).await;
    sync::sync_account(&app.ctx, id).await.unwrap();
    // volumes not readable: the disks stay, the rest is current
    use_token(&app, id, PARTIAL).await;
    let report = sync::sync_account(&app.ctx, id).await.unwrap();
    assert_eq!((report.status.as_str(), report.error.as_str(), report.deleted), ("partial", "permission_denied", 0));
    assert!(resource_id(&app, "disk", "901").await.is_some());
    let nc: Vec<String> = sqlx::query_scalar("SELECT api FROM cloud_not_checked WHERE account_id = ? ORDER BY api").bind(id).fetch_all(&app.pool).await.unwrap();
    assert!(nc.contains(&"volumes".to_string()));
    // a refused token reads nothing: nothing is deleted or resolved
    use_token(&app, id, BAD).await;
    let report = sync::sync_account(&app.ctx, id).await.unwrap();
    assert_eq!((report.status.as_str(), report.error.as_str(), report.deleted, report.resolved), ("error", "auth_failed", 0, 0));
    assert_eq!(open_findings(&app, id).await.len(), 2);
    // everything gone in a complete read: deleted, findings resolved
    use_token(&app, id, EMPTY).await;
    let report = sync::sync_account(&app.ctx, id).await.unwrap();
    assert_eq!((report.status.as_str(), report.deleted, report.resolved), ("ok", 9, 2));
    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM cloud_resources WHERE account_id = ?").bind(id).fetch_one(&app.pool).await.unwrap();
    assert_eq!(left, 0);
    let (status, error): (String, String) = sqlx::query_as("SELECT last_status, last_error FROM cloud_accounts WHERE id = ?").bind(id).fetch_one(&app.pool).await.unwrap();
    assert_eq!((status.as_str(), error.as_str()), ("ok", ""));
}

#[tokio::test]
async fn a_read_cut_at_the_cap_deletes_and_resolves_nothing() {
    let app = app("cloud-cap").await;
    let id = account(&app, FIXTURES).await;
    sync::sync_account(&app.ctx, id).await.unwrap();
    // fixed meanwhile, but the read stops after 3 resources: nothing is deleted or resolved
    use_token(&app, id, RESTRICTED).await;
    let report = sync::sync_account_with_caps(&app.ctx, id, Caps { max_resources: 3 }).await.unwrap();
    assert_eq!((report.status.as_str(), report.error.as_str(), report.resources, report.deleted, report.resolved), ("partial", sync::TOO_MANY, 3, 0, 0));
    assert_eq!(open_findings(&app, id).await.len(), 2);
    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM cloud_resources WHERE account_id = ?").bind(id).fetch_one(&app.pool).await.unwrap();
    assert_eq!(left, 9);
    let code: String = sqlx::query_scalar("SELECT code FROM cloud_not_checked WHERE account_id = ? AND api = ?").bind(id).bind(sync::CAP_API).fetch_one(&app.pool).await.unwrap();
    assert_eq!(code, sync::TOO_MANY);
    // the next complete read resolves them
    let report = sync::sync_account(&app.ctx, id).await.unwrap();
    assert_eq!((report.status.as_str(), report.resolved), ("ok", 2));
}

#[tokio::test]
async fn vms_link_to_known_devices_and_agents_and_their_kev_findings_alert() {
    let app = app("cloud-link").await;
    sqlx::query("INSERT INTO Asset_Hardware (ID, Nome, IP_Address) VALUES (5, 'nas-office', '203.0.113.11')").execute(&app.pool).await.unwrap();
    omnia_backend_rust::endpoint_agents::ensure_tables(&app.pool).await.unwrap();
    sqlx::query("INSERT INTO endpoint_agents (id, hostname, os, token_hash, enrolled_at) VALUES (7, 'web-01.example.com', 'linux', 'h', 0)").execute(&app.pool).await.unwrap();
    omnia_backend_rust::vuln::store::ensure_tables(&app.pool).await.unwrap();
    for (cve, kev) in [("CVE-2024-1111", true), ("CVE-2024-2222", false)] {
        sqlx::query("INSERT INTO vuln_findings (asset_kind, asset_id, cve_id, product, version, severity, kev, source, found_at) VALUES ('agent', 7, ?, 'openssh', '1', 'HIGH', ?, 'nvd', 0)")
            .bind(cve)
            .bind(kev)
            .execute(&app.pool)
            .await
            .unwrap();
    }
    let id = account(&app, FIXTURES).await;
    sync::sync_account(&app.ctx, id).await.unwrap();
    let web = resource_id(&app, "vm", "42").await.unwrap();
    let detail: String = sqlx::query_scalar("SELECT detail_json FROM cloud_findings WHERE resource_id = ? AND rule_id = 'vm_exploited_vuln' AND resolved_at IS NULL")
        .bind(web)
        .fetch_one(&app.pool)
        .await
        .unwrap();
    let detail: Value = serde_json::from_str(&detail).unwrap();
    assert_eq!(detail["cves"], json!(["CVE-2024-1111"]), "only exploited (KEV) vulnerabilities");
    assert!(cloud_threats(&app).await.iter().any(|t| t.0 == "CLOUD_VM_EXPLOITED_VULN"));

    let (status, body, _) = call(&app, "Administrator", "GET", &format!("/api/cloud/resources?account={id}&kind=vm"), None).await;
    assert_eq!(status, StatusCode::OK);
    let linked: Vec<(String, Value)> = body["resources"].as_array().unwrap().iter().map(|r| (r["provider_id"].as_str().unwrap().to_string(), r["linked"].clone())).collect();
    assert!(linked.contains(&("42".into(), json!({ "asset_id": null, "agent_id": 7 }))), "{linked:?}");
    assert!(linked.contains(&("43".into(), json!({ "asset_id": 5, "agent_id": null }))), "by public address: {linked:?}");
}

// ---- routes ---------------------------------------------------------------------------------------

#[tokio::test]
async fn every_cloud_route_is_admin_only() {
    let app = app("cloud-roles").await;
    let id = account(&app, FIXTURES).await;
    let routes = [
        ("GET", "/api/cloud/accounts".to_string()),
        ("POST", "/api/cloud/accounts".to_string()),
        ("PUT", format!("/api/cloud/accounts/{id}")),
        ("DELETE", format!("/api/cloud/accounts/{id}")),
        ("POST", format!("/api/cloud/accounts/{id}/test")),
        ("POST", format!("/api/cloud/accounts/{id}/sync")),
        ("GET", "/api/cloud/resources".to_string()),
        ("GET", "/api/cloud/findings".to_string()),
        ("GET", "/api/cloud/summary".to_string()),
    ];
    for role in ["Worker", "Viewer"] {
        for (method, uri) in &routes {
            let (status, _, _) = call(&app, role, method, uri, Some(json!({ "name": "x" }))).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{role} {method} {uri}");
        }
    }
    let present: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM cloud_accounts").fetch_one(&app.pool).await.unwrap();
    assert_eq!(present, 1, "nothing changed");
}

#[tokio::test]
async fn account_lifecycle_with_exact_shapes_and_no_credentials_anywhere() {
    let _serial = SERIAL.lock().await;
    let app = app("cloud-routes").await;
    let admin = "Administrator";
    // empty install: reads answer without creating anything
    let (status, body, _) = call(&app, admin, "GET", "/api/cloud/accounts", None).await;
    assert_eq!((status, body), (StatusCode::OK, json!({ "accounts": [] })));
    assert!(!omnia_backend_rust::cloud::db::schema_present(&app.pool).await.unwrap());

    // refusals: bad input, then a token the provider refuses (nothing saved)
    let (status, body, _) = call(&app, admin, "POST", "/api/cloud/accounts", Some(json!({ "provider": "ftp", "name": "x", "config": {}, "credentials": {} }))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body, json!({ "detail": "invalid_input", "msg": { "code": "cloud.error.invalid_input", "params": {} } }));
    let (status, body, text) = call(&app, admin, "POST", "/api/cloud/accounts", Some(json!({ "provider": "hetzner", "name": "Prod", "config": {}, "credentials": { "token": BAD } }))).await;
    assert_eq!((status, body["detail"].as_str()), (StatusCode::UNPROCESSABLE_ENTITY, Some("auth_failed")));
    assert_eq!(body["msg"]["code"], "cloud.error.auth_failed");
    assert!(!text.contains(BAD));

    // added: tested first, sealed, never sent back
    let (status, body, text) = call(&app, admin, "POST", "/api/cloud/accounts", Some(json!({ "provider": "hetzner", "name": "Prod <b>", "config": {}, "credentials": { "token": FIXTURES } }))).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert!(!text.contains(FIXTURES));
    let account = &body["account"];
    let id = account["id"].as_i64().unwrap();
    assert_eq!(keys(account), sorted(&["id", "provider", "name", "enabled", "config", "credentials_set", "last_sync_at", "last_status", "last_error", "counts"]));
    assert_eq!(keys(&account["counts"]), sorted(&["resources", "findings_open", "not_checked"]));
    assert_eq!((account["credentials_set"].clone(), account["config"].clone(), account["provider"].clone()), (json!(true), json!({}), json!("hetzner")));
    assert_eq!((account["last_status"].clone(), account["last_sync_at"].clone()), (Value::Null, Value::Null), "never synced");
    let sealed: String = sqlx::query_scalar("SELECT credentials_sealed FROM cloud_accounts WHERE id = ?").bind(id).fetch_one(&app.pool).await.unwrap();
    assert!(sealed.starts_with("sb1:") && !sealed.contains(FIXTURES));
    let (_, list, text) = call(&app, admin, "GET", "/api/cloud/accounts", None).await;
    assert_eq!(list["accounts"].as_array().unwrap().len(), 1);
    assert!(!text.contains(FIXTURES) && !text.contains("sb1:"));

    // test and sync now
    let (status, body, _) = call(&app, admin, "POST", &format!("/api/cloud/accounts/{id}/test"), None).await;
    assert_eq!((status, body), (StatusCode::OK, json!({ "ok": true })));
    let guard = sync::try_begin().unwrap();
    let (status, body, _) = call(&app, admin, "POST", &format!("/api/cloud/accounts/{id}/sync"), None).await;
    assert_eq!((status, body["detail"].as_str()), (StatusCode::CONFLICT, Some("sync_running")));
    drop(guard);
    let (status, body, _) = call(&app, admin, "POST", &format!("/api/cloud/accounts/{id}/sync"), None).await;
    assert_eq!((status, body), (StatusCode::ACCEPTED, json!({ "started": true })));
    let mut waited = 0;
    loop {
        let done: Option<String> = sqlx::query_scalar("SELECT last_sync_at FROM cloud_accounts WHERE id = ?").bind(id).fetch_one(&app.pool).await.unwrap();
        if done.is_some() {
            if let Some(g) = sync::try_begin() {
                drop(g);
                break;
            }
        }
        waited += 1;
        assert!(waited < 400, "the sync did not finish");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let (status, body, _) = call(&app, admin, "GET", &format!("/api/cloud/resources?account={id}"), None).await;
    assert_eq!(status, StatusCode::OK);
    let resources = body["resources"].as_array().unwrap();
    assert_eq!(resources.len(), 9);
    for r in resources {
        assert_eq!(keys(r), sorted(&["id", "account_id", "kind", "provider_id", "region", "name", "data", "first_seen", "last_seen", "linked"]));
    }
    let (status, body, _) = call(&app, admin, "GET", "/api/cloud/findings?state=open", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(keys(&body), sorted(&["findings", "not_checked"]));
    let findings = body["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 2);
    assert_eq!(findings[0]["severity"], "HIGH", "most severe first");
    assert_eq!(findings[0]["resource_name"], "web");
    for f in findings {
        assert_eq!(keys(f), sorted(&["id", "account_id", "resource_id", "resource_name", "rule_id", "severity", "detail", "first_seen", "last_seen", "resolved_at"]));
    }
    assert_eq!(body["not_checked"], json!([{ "account_id": id, "api": "rule:disk_unencrypted", "code": "not_reported" }]));
    let (_, resolved, _) = call(&app, admin, "GET", "/api/cloud/findings?state=resolved", None).await;
    assert_eq!(resolved["findings"], json!([]));
    let (status, body, _) = call(&app, admin, "GET", "/api/cloud/findings?state=maybe", None).await;
    assert_eq!((status, body["detail"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_input")));
    let (status, body, _) = call(&app, admin, "GET", "/api/cloud/resources?kind=router", None).await;
    assert_eq!((status, body["detail"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_input")));

    let (_, summary, _) = call(&app, admin, "GET", "/api/cloud/summary", None).await;
    assert_eq!(keys(&summary), sorted(&["providers", "totals"]));
    assert_eq!(keys(&summary["providers"]), sorted(&["aws", "azure", "gcp", "hetzner"]));
    assert_eq!(summary["providers"]["hetzner"], json!({ "accounts": 1, "resources": 9, "not_checked": 1, "findings": { "CRITICAL": 0, "HIGH": 1, "MEDIUM": 1, "LOW": 0 } }));
    assert_eq!(summary["providers"]["aws"]["accounts"], 0);
    assert_eq!(summary["totals"]["findings"]["HIGH"], 1);

    // changes: a name alone is not tested; new credentials are, and a refused one is not saved
    let (status, body, _) = call(&app, admin, "PUT", &format!("/api/cloud/accounts/{id}"), Some(json!({ "name": "Production", "enabled": false }))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!((body["account"]["name"].clone(), body["account"]["enabled"].clone()), (json!("Production"), json!(false)));
    let (status, body, _) = call(&app, admin, "POST", &format!("/api/cloud/accounts/{id}/sync"), None).await;
    assert_eq!((status, body["detail"].as_str()), (StatusCode::CONFLICT, Some("account_disabled")));
    let (status, body, _) = call(&app, admin, "PUT", &format!("/api/cloud/accounts/{id}"), Some(json!({ "credentials": { "token": BAD } }))).await;
    assert_eq!((status, body["detail"].as_str()), (StatusCode::UNPROCESSABLE_ENTITY, Some("auth_failed")));
    let still: String = sqlx::query_scalar("SELECT credentials_sealed FROM cloud_accounts WHERE id = ?").bind(id).fetch_one(&app.pool).await.unwrap();
    assert_eq!(still, sealed, "a refused token is not saved");
    let (status, _, text) = call(&app, admin, "PUT", &format!("/api/cloud/accounts/{id}"), Some(json!({ "credentials": { "token": EMPTY }, "enabled": true }))).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!text.contains(EMPTY));
    let (status, _, _) = call(&app, admin, "PUT", &format!("/api/cloud/accounts/{id}"), Some(json!({ "provider": "aws" }))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "the provider cannot change");
    let (status, body, _) = call(&app, admin, "PUT", "/api/cloud/accounts/999", Some(json!({ "name": "x" }))).await;
    assert_eq!((status, body["detail"].as_str()), (StatusCode::NOT_FOUND, Some("not_found")));

    // deleted with everything it had
    let (status, body, _) = call(&app, admin, "DELETE", &format!("/api/cloud/accounts/{id}"), None).await;
    assert_eq!((status, body), (StatusCode::OK, json!({ "deleted": id })));
    for table in ["cloud_accounts", "cloud_resources", "cloud_findings", "cloud_not_checked"] {
        let n: i64 = sqlx::query_scalar(&format!("SELECT COUNT(*) FROM {table}")).fetch_one(&app.pool).await.unwrap();
        assert_eq!(n, 0, "{table}");
    }

    // the audit trail has every write, by id, and never a credential
    let audit = std::fs::read_to_string(app.root.join("logs/security_audit.log")).unwrap();
    for action in ["CLOUD_ACCOUNT_ADDED", "CLOUD_ACCOUNT_TESTED", "CLOUD_SYNC_STARTED", "CLOUD_ACCOUNT_CHANGED", "CLOUD_ACCOUNT_DELETED"] {
        assert!(audit.contains(action), "{action}");
    }
    for secret in [FIXTURES, BAD, EMPTY, "sb1:"] {
        assert!(!audit.contains(secret), "{secret} in the audit log");
    }
}

#[tokio::test]
async fn a_sync_of_an_account_deleted_meanwhile_keeps_nothing() {
    let app = app("cloud-gone").await;
    let id = account(&app, FIXTURES).await;
    sqlx::query("DELETE FROM cloud_accounts WHERE id = ?").bind(id).execute(&app.pool).await.unwrap();
    assert_eq!(sync::sync_account(&app.ctx, id).await.unwrap().status, "skipped");
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM cloud_resources").fetch_one(&app.pool).await.unwrap();
    assert_eq!(n, 0);
}

#[tokio::test]
async fn the_job_waits_for_an_account() {
    let app = app("cloud-job").await;
    assert!(!sync::job_enabled(), "off in the test environment");
    assert!(sync::due_accounts(&app.pool).await.unwrap().is_empty());
    assert!(!omnia_backend_rust::cloud::db::schema_present(&app.pool).await.unwrap(), "the job never creates the tables");
    let id = account(&app, FIXTURES).await;
    assert_eq!(sync::due_accounts(&app.pool).await.unwrap(), vec![id]);
    sync::sync_account(&app.ctx, id).await.unwrap();
    assert!(sync::due_accounts(&app.pool).await.unwrap().is_empty(), "synced just now");
}

#[tokio::test]
async fn the_evidence_pack_has_a_cloud_section() {
    let app = app("cloud-evidence").await;
    use omnia_backend_rust::compliance::{evidence, frameworks, report};
    let none = evidence::gather(&app.ctx).await;
    let cloud = none.iter().find(|e| e.id == evidence::CLOUD).unwrap();
    assert_eq!(cloud.facts["accounts"], 0);
    let text = serde_json::to_string(&report::build("Omnia", "en", &frameworks::NIS2, &none, None)).unwrap();
    assert!(!text.contains("Cloud accounts (Omnia Cloud)"), "no section without accounts");

    let id = account(&app, RESTRICTED).await;
    sync::sync_account(&app.ctx, id).await.unwrap();
    let items = evidence::gather(&app.ctx).await;
    let cloud = items.iter().find(|e| e.id == evidence::CLOUD).unwrap();
    assert_eq!(cloud.state, evidence::State::Found);
    assert_eq!((cloud.facts["accounts"].clone(), cloud.facts["open_high"].clone(), cloud.facts["not_checked"].clone()), (json!(1), json!(0), json!(1)));
    let built = serde_json::to_string(&report::build("Omnia", "en", &frameworks::NIS2, &items, None)).unwrap();
    assert!(built.contains("Cloud accounts (Omnia Cloud)") && built.contains("No problems found by these rules"));
    assert!(built.contains("hetzner — Unencrypted disk or snapshot: value not reported by the provider"), "not checked, never fine");
    assert!(!built.to_lowercase().contains("compliant"));

    use_token(&app, id, FIXTURES).await;
    sync::sync_account(&app.ctx, id).await.unwrap();
    let items = evidence::gather(&app.ctx).await;
    let built = serde_json::to_string(&report::build("Omnia", "en", &frameworks::ACN, &items, None)).unwrap();
    assert!(built.contains("open findings: 0 critical, 1 high, 1 medium, 0 low") && built.contains("Rules applied"));
    assert!(!built.contains("No problems found"));
    let pdf = omnia_backend_rust::pdf_render::render(&report::build("Omnia", "it", &frameworks::ACN, &items, None)).unwrap();
    assert!(pdf.starts_with(b"%PDF"));
}
