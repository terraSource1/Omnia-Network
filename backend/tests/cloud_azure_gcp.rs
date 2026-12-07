// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Omnia Cloud part B: Azure and Google Cloud collectors against recorded answers served by a loopback
//! mock (`cloud::http::Client::for_tests`). No real cloud API is ever called.

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Router;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use omnia_backend_rust::cloud::http::{Client, TEST_HOST_HEADER};
use omnia_backend_rust::cloud::model::{Caps, Collection, CollectError, Credentials, Resource, KINDS};
use omnia_backend_rust::cloud::{azure, gcp};
use ring::signature::{UnparsedPublicKey, RSA_PKCS1_2048_8192_SHA256};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

// ------------------------------------------------------------------------------------------------
// Loopback mock
// ------------------------------------------------------------------------------------------------

#[derive(Clone)]
struct Reply {
    status: u16,
    retry_after: Option<u64>,
    body: String,
}

#[derive(Debug, Clone)]
struct Seen {
    method: String,
    /// real host + path + query
    target: String,
    authorization: String,
    body: String,
}

#[derive(Default)]
struct Mock {
    routes: Mutex<HashMap<String, VecDeque<Reply>>>,
    seen: Mutex<Vec<Seen>>,
}

impl Mock {
    /// Queues an answer for `target` (host + path + query); the last answer repeats.
    fn on(&self, target: &str, status: u16, body: String) -> &Self {
        self.on_full(target, Reply { status, retry_after: None, body })
    }

    fn on_full(&self, target: &str, reply: Reply) -> &Self {
        self.routes.lock().unwrap().entry(target.to_string()).or_default().push_back(reply);
        self
    }

    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
}

async fn answer(State(mock): State<Arc<Mock>>, method: Method, headers: HeaderMap, uri: Uri, body: Bytes) -> Response {
    let host = headers.get(TEST_HOST_HEADER).and_then(|v| v.to_str().ok()).unwrap_or_default();
    let target = format!("{host}{}", uri.path_and_query().map(|p| p.as_str()).unwrap_or("/"));
    mock.seen.lock().unwrap().push(Seen {
        method: method.to_string(),
        target: target.clone(),
        authorization: headers.get("authorization").and_then(|v| v.to_str().ok()).unwrap_or_default().to_string(),
        body: String::from_utf8_lossy(&body).to_string(),
    });
    let reply = {
        let mut routes = mock.routes.lock().unwrap();
        match routes.get_mut(&target) {
            Some(queue) if queue.len() > 1 => queue.pop_front(),
            Some(queue) => queue.front().cloned(),
            None => None,
        }
    };
    let Some(reply) = reply else {
        return (StatusCode::NOT_FOUND, "{}").into_response();
    };
    let mut response = (StatusCode::from_u16(reply.status).unwrap(), reply.body).into_response();
    if let Some(seconds) = reply.retry_after {
        response.headers_mut().insert("retry-after", seconds.to_string().parse().unwrap());
    }
    response
}

async fn start(mock: Arc<Mock>) -> Client {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let app = Router::new().fallback(answer).with_state(mock);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Client::for_tests(&format!("http://127.0.0.1:{port}"))
}

fn fixture(path: &str) -> String {
    std::fs::read_to_string(format!("{}/tests/fixtures/cloud/{path}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

fn creds(v: Value) -> Credentials {
    serde_json::from_value(v).unwrap()
}

fn find<'a>(c: &'a Collection, kind: &str, name: &str) -> &'a Resource {
    c.resources.iter().find(|r| r.kind == kind && r.name == name).unwrap_or_else(|| panic!("{kind} {name} missing: {c:#?}"))
}

fn not_checked(c: &Collection, api: &str) -> Option<CollectError> {
    c.not_checked.iter().find(|(a, _)| a == api).map(|(_, code)| *code)
}

/// Every request is a GET, except the OAuth2 token POST (and Google's project IAM policy read).
fn assert_read_only(seen: &[Seen], allowed_posts: &[&str]) {
    assert!(!seen.is_empty());
    for s in seen {
        if s.method == "POST" {
            assert!(allowed_posts.contains(&s.target.as_str()), "POST outside the allowed reads: {}", s.target);
        } else {
            assert_eq!(s.method, "GET", "{}", s.target);
        }
    }
}

fn assert_model(c: &Collection) {
    for r in &c.resources {
        assert!(KINDS.contains(&r.kind.as_str()), "{}", r.kind);
        assert!(!r.provider_id.is_empty());
        for text in [&r.provider_id, &r.region, &r.name] {
            assert!(!text.chars().any(|ch| ch.is_control() || ('\u{202A}'..='\u{202E}').contains(&ch)), "unclean {text:?}");
        }
    }
}

// ------------------------------------------------------------------------------------------------
// Azure
// ------------------------------------------------------------------------------------------------

const SUB: &str = "11111111-2222-3333-4444-555555555555";
const TENANT: &str = "contoso.onmicrosoft.com";
const AZURE_SECRET: &str = "azure-client-secret-value-7f3a";
const AZURE_TOKEN_PATH: &str = "/oauth2/v2.0/token";

fn azure_creds() -> Credentials {
    creds(json!({"client_secret": AZURE_SECRET}))
}

fn azure_config() -> Value {
    json!({"tenant_id": TENANT, "client_id": "00000000-0000-0000-0000-0000000000aa", "subscription_ids": [SUB]})
}

fn arm(provider_type: &str, api: &str) -> String {
    format!("management.azure.com/subscriptions/{SUB}/providers/{provider_type}?api-version={api}")
}

/// Every Azure answer of a healthy subscription.
fn azure_mock() -> Arc<Mock> {
    let mock = Arc::new(Mock::default());
    let rg = format!("/subscriptions/{SUB}/resourcegroups/rg-prod/providers");
    mock.on(&format!("login.microsoftonline.com/{TENANT}{AZURE_TOKEN_PATH}"), 200, fixture("azure/token.json"))
        .on(&format!("management.azure.com/subscriptions/{SUB}?api-version=2022-12-01"), 200, fixture("azure/subscription.json"))
        .on(&arm("Microsoft.Network/networkInterfaces", "2024-05-01"), 200, fixture("azure/nics.json"))
        .on(&arm("Microsoft.Network/publicIPAddresses", "2024-05-01"), 200, fixture("azure/public_ips.json"))
        .on(&arm("Microsoft.Network/networkSecurityGroups", "2024-05-01"), 200, fixture("azure/nsgs_page1.json"))
        .on(&format!("{}&$skiptoken=page2", arm("Microsoft.Network/networkSecurityGroups", "2024-05-01")), 200, fixture("azure/nsgs_page2.json"))
        .on(&format!("{}&statusOnly=true", arm("Microsoft.Compute/virtualMachines", "2024-07-01")), 200, fixture("azure/vms.json"))
        .on(&arm("Microsoft.Compute/disks", "2024-03-02"), 200, fixture("azure/disks.json"))
        .on(&arm("Microsoft.Compute/snapshots", "2024-03-02"), 200, fixture("azure/snapshots.json"))
        .on(&arm("Microsoft.Storage/storageAccounts", "2023-05-01"), 200, fixture("azure/storage.json"))
        .on(&arm("Microsoft.Sql/servers", "2021-11-01"), 200, fixture("azure/sql_servers.json"))
        .on(&format!("management.azure.com{rg}/microsoft.sql/servers/sql-open/firewallRules?api-version=2021-11-01"), 200, fixture("azure/sql_open_firewall.json"))
        .on(&arm("Microsoft.Insights/diagnosticSettings", "2021-05-01-preview"), 200, fixture("azure/diagnostic_settings.json"));
    mock
}

#[tokio::test]
async fn azure_collect_normalises_recorded_answers() {
    let mock = azure_mock();
    let client = start(mock.clone()).await;
    let c = azure::collect(&client, &azure_creds(), &azure_config(), &Caps::for_profile(false)).await;
    assert_eq!(c.not_checked, vec![], "{:#?}", c.not_checked);
    assert_model(&c);

    let rg = format!("/subscriptions/{SUB}/resourcegroups/rg-prod/providers");
    let vm_id = format!("{rg}/microsoft.compute/virtualmachines/web01");
    let web_nsg = format!("{rg}/microsoft.network/networksecuritygroups/web-nsg");
    let subnet_nsg = format!("{rg}/microsoft.network/networksecuritygroups/subnet-nsg");
    let vm = find(&c, "vm", "web01");
    assert_eq!(vm.provider_id, vm_id);
    assert_eq!(vm.region, "westeurope");
    assert_eq!(vm.data["state"], "running");
    assert_eq!(vm.data["instance_type"], "Standard_B2s");
    assert_eq!(vm.data["image"], "Canonical:ubuntu-24_04-lts:server:latest");
    assert_eq!(vm.data["os"], "linux");
    assert_eq!(vm.data["public_ips"], json!(["20.1.2.3"]));
    assert_eq!(vm.data["private_ips"], json!(["10.0.0.4"]));
    assert_eq!(vm.data["hostname"], "web01", "bidi override and newline cleaned");
    assert_eq!(vm.data["firewall_ids"], json!([web_nsg, subnet_nsg]), "NIC NSG and subnet NSG (second page)");

    let ip = find(&c, "public_ip", "web01-ip");
    assert_eq!(ip.data, json!({"ip": "20.1.2.3", "attached_to": vm_id}));
    assert_eq!(find(&c, "public_ip", "unused-ip").data, json!({"ip": null, "attached_to": null}));

    // NSG: only ALLOW rules, after the denies of lower priority number
    let nsg = find(&c, "firewall", "web-nsg");
    assert_eq!(nsg.data["attached_to"], json!([vm_id]));
    let rules = nsg.data["rules"].as_array().unwrap();
    let inbound: Vec<(String, Value, Value, Value)> = rules
        .iter()
        .filter(|r| r["direction"] == "in")
        .map(|r| (r["protocol"].as_str().unwrap().to_string(), r["port_from"].clone(), r["port_to"].clone(), r["sources"].clone()))
        .collect();
    let any = json!(["0.0.0.0/0", "::/0"]);
    assert_eq!(
        inbound,
        vec![
            ("tcp".into(), json!(22), json!(22), any.clone()),
            ("tcp".into(), json!(5432), json!(5432), json!(["0.0.0.0/0"])),
            ("tcp".into(), json!(6000), json!(6010), json!(["0.0.0.0/0"])),
            ("icmp".into(), Value::Null, Value::Null, json!(["203.0.113.0/24"])),
            ("all".into(), json!(0), json!(65535), json!(["virtualnetwork"])),
            ("all".into(), json!(0), json!(65535), json!(["azureloadbalancer"])),
        ],
        "3389 is denied first (priority 110 < 200), ESP has no ports, DenyAll never yields a rule"
    );
    assert!(rules.iter().any(|r| r["direction"] == "out" && r["sources"] == any));
    let subnet = find(&c, "firewall", "subnet-nsg");
    assert_eq!(subnet.data["attached_to"], json!([format!("{rg}/microsoft.network/virtualnetworks/vnet1/subnets/web")]));

    assert_eq!(find(&c, "disk", "web01-os").data, json!({"encrypted": true, "attached_to": vm_id, "size_gb": 30}));
    assert_eq!(find(&c, "disk", "old-data").data, json!({"encrypted": null, "attached_to": null, "size_gb": 128}));
    assert_eq!(find(&c, "snapshot", "exported").data, json!({"encrypted": true, "public": true}));
    assert_eq!(find(&c, "snapshot", "nightly").data, json!({"encrypted": true, "public": false}));
    assert_eq!(find(&c, "bucket", "omniapublic").data, json!({"public": true, "encrypted": true}));
    assert_eq!(find(&c, "bucket", "omniaprivate").data, json!({"public": false, "encrypted": true}));
    assert_eq!(find(&c, "bucket", "omniaold").data, json!({"public": null, "encrypted": null}), "absent = not readable, never fine");
    let open = find(&c, "database", "sql-open");
    assert_eq!(open.data["public"], true);
    assert_eq!(open.data["authorized_networks"], json!(["0.0.0.0/0", "azure-services", "203.0.113.10"]));
    assert_eq!(open.data["encrypted"], Value::Null);
    assert_eq!(find(&c, "database", "sql-closed").data["public"], false);
    let audit = c.resources.iter().find(|r| r.kind == "audit_log").unwrap();
    assert_eq!(audit.data, json!({"enabled": true, "all_regions": true}));

    let seen = mock.seen();
    assert_read_only(&seen, &[format!("login.microsoftonline.com/{TENANT}{AZURE_TOKEN_PATH}").as_str()]);
    let token_call = seen.iter().find(|s| s.method == "POST").unwrap();
    assert!(token_call.body.contains("grant_type=client_credentials"));
    assert!(token_call.body.contains("scope=https%3A%2F%2Fmanagement.azure.com%2F.default"));
    for s in seen.iter().filter(|s| s.method == "GET") {
        assert_eq!(s.authorization, "Bearer test-azure-token");
        assert!(!s.target.contains(AZURE_SECRET) && !s.authorization.contains(AZURE_SECRET));
    }
    assert!(!format!("{c:?}").contains(AZURE_SECRET));
}

#[tokio::test]
async fn azure_missing_permission_and_rate_limits_are_not_checked() {
    let mock = azure_mock();
    mock.routes.lock().unwrap().remove(&arm("Microsoft.Storage/storageAccounts", "2023-05-01"));
    mock.routes.lock().unwrap().remove(&arm("Microsoft.Sql/servers", "2021-11-01"));
    mock.routes.lock().unwrap().remove(&arm("Microsoft.Insights/diagnosticSettings", "2021-05-01-preview"));
    mock.on(&arm("Microsoft.Storage/storageAccounts", "2023-05-01"), 403, r#"{"error":{"code":"AuthorizationFailed","message":"echo me"}}"#.into())
        .on_full(&arm("Microsoft.Sql/servers", "2021-11-01"), Reply { status: 429, retry_after: Some(1), body: "{}".into() })
        .on(&arm("Microsoft.Sql/servers", "2021-11-01"), 200, fixture("azure/sql_servers.json"))
        .on_full(&arm("Microsoft.Insights/diagnosticSettings", "2021-05-01-preview"), Reply { status: 429, retry_after: Some(120), body: "{}".into() });
    let client = start(mock.clone()).await;
    let started = Instant::now();
    let c = azure::collect(&client, &azure_creds(), &azure_config(), &Caps::for_profile(false)).await;
    let elapsed = started.elapsed();
    assert_eq!(not_checked(&c, &format!("Microsoft.Storage/storageAccounts {SUB}")), Some(CollectError::PermissionDenied));
    assert_eq!(not_checked(&c, &format!("Microsoft.Insights/diagnosticSettings {SUB}")), Some(CollectError::RateLimited));
    assert_eq!(c.not_checked.len(), 2, "{:?}", c.not_checked);
    assert!(elapsed >= Duration::from_secs(1) && elapsed < Duration::from_secs(10), "waited once as asked, not 120 s: {elapsed:?}");
    assert!(c.resources.iter().all(|r| r.kind != "bucket" && r.kind != "audit_log"));
    assert_eq!(find(&c, "database", "sql-open").data["public"], true, "read after the wait");
    assert!(c.resources.iter().any(|r| r.kind == "vm"), "the rest goes on");
    assert!(!format!("{c:?}").contains("echo me"));
}

#[tokio::test]
async fn azure_refused_credentials_are_auth_failed() {
    let mock = Arc::new(Mock::default());
    mock.on(&format!("login.microsoftonline.com/{TENANT}{AZURE_TOKEN_PATH}"), 401, r#"{"error":"invalid_client","error_description":"AADSTS7000215"}"#.into());
    let client = start(mock.clone()).await;
    assert_eq!(azure::test(&client, &azure_creds(), &azure_config()).await, Err(CollectError::AuthFailed));
    let c = azure::collect(&client, &azure_creds(), &azure_config(), &Caps::for_profile(false)).await;
    assert!(c.resources.is_empty());
    assert_eq!(c.not_checked, vec![("login.microsoftonline.com token".to_string(), CollectError::AuthFailed)]);
    assert!(mock.seen().iter().all(|s| s.method == "POST"), "no read with refused credentials");
    // bad settings never reach the network
    let calls = mock.seen().len();
    let bad = json!({"tenant_id": "evil.example/x", "client_id": "00000000-0000-0000-0000-0000000000aa"});
    assert_eq!(azure::test(&client, &azure_creds(), &bad).await, Err(CollectError::InvalidInput));
    assert_eq!(mock.seen().len(), calls);
}

#[tokio::test]
async fn azure_token_revoked_midway_stops_reading() {
    let mock = azure_mock();
    mock.routes.lock().unwrap().remove(&arm("Microsoft.Network/networkInterfaces", "2024-05-01"));
    mock.on(&arm("Microsoft.Network/networkInterfaces", "2024-05-01"), 401, "{}".into());
    let client = start(mock.clone()).await;
    let c = azure::collect(&client, &azure_creds(), &azure_config(), &Caps::for_profile(false)).await;
    assert!(c.resources.is_empty());
    assert!(c.not_checked.iter().all(|(_, code)| *code == CollectError::AuthFailed));
    assert_eq!(mock.seen().iter().filter(|s| s.method == "GET").count(), 1, "no more calls after a 401");
}

#[tokio::test]
async fn azure_next_link_off_the_arm_host_is_not_followed() {
    let mock = azure_mock();
    let page = json!({"value": [], "nextLink": "https://evil.example/steal?token=1"}).to_string();
    mock.routes.lock().unwrap().remove(&arm("Microsoft.Network/networkSecurityGroups", "2024-05-01"));
    mock.on(&arm("Microsoft.Network/networkSecurityGroups", "2024-05-01"), 200, page);
    let client = start(mock.clone()).await;
    let c = azure::collect(&client, &azure_creds(), &azure_config(), &Caps::for_profile(false)).await;
    assert_eq!(not_checked(&c, &format!("Microsoft.Network/networkSecurityGroups {SUB}")), Some(CollectError::BadAnswer));
    assert!(mock.seen().iter().all(|s| !s.target.contains("evil")));
    assert_eq!(find(&c, "vm", "web01").data["firewall_ids"], Value::Null, "NSGs not readable → null, never []");
}

#[tokio::test]
async fn azure_test_and_resource_cap() {
    let mock = azure_mock();
    let client = start(mock.clone()).await;
    assert_eq!(azure::test(&client, &azure_creds(), &azure_config()).await, Ok(()));
    let c = azure::collect(&client, &azure_creds(), &azure_config(), &Caps { max_resources: 3 }).await;
    assert_eq!(c.resources.len(), 3);
    assert_eq!(not_checked(&c, "resource_limit"), Some(CollectError::BadAnswer));
}

// ------------------------------------------------------------------------------------------------
// Google Cloud
// ------------------------------------------------------------------------------------------------

const PROJECT: &str = "omnia-test-project";
const COMPUTE: &str = "compute.googleapis.com/compute/v1/projects/omnia-test-project";
const GCP_TOKEN: &str = "oauth2.googleapis.com/token";
const GCP_IAM_READ: &str = "cloudresourcemanager.googleapis.com/v1/projects/omnia-test-project:getIamPolicy";

fn gcp_creds() -> Credentials {
    creds(json!({"service_account_json": fixture("gcp/test_service_account.json")}))
}

fn gcp_mock() -> Arc<Mock> {
    let mock = Arc::new(Mock::default());
    mock.on("oauth2.googleapis.com/token", 200, fixture("gcp/token.json"))
        .on(&format!("cloudresourcemanager.googleapis.com/v1/projects/{PROJECT}"), 200, fixture("gcp/project.json"))
        .on(&format!("{COMPUTE}/aggregated/instances?maxResults=500"), 200, fixture("gcp/instances_page1.json"))
        .on(&format!("{COMPUTE}/aggregated/instances?maxResults=500&pageToken=page%2F2%2B%3D"), 200, fixture("gcp/instances_page2.json"))
        .on(&format!("{COMPUTE}/global/firewalls?maxResults=500"), 200, fixture("gcp/firewalls.json"))
        .on(&format!("{COMPUTE}/aggregated/disks?maxResults=500"), 200, fixture("gcp/disks.json"))
        .on(&format!("{COMPUTE}/global/snapshots?maxResults=500"), 200, fixture("gcp/snapshots.json"))
        .on(&format!("{COMPUTE}/global/snapshots/shared-image-snap/getIamPolicy"), 200, fixture("gcp/iam_public.json"))
        .on(&format!("{COMPUTE}/global/snapshots/nightly/getIamPolicy"), 200, fixture("gcp/iam_private.json"))
        .on(&format!("storage.googleapis.com/storage/v1/b?project={PROJECT}&maxResults=500"), 200, fixture("gcp/buckets.json"))
        .on("storage.googleapis.com/storage/v1/b/omnia-public-assets/iam", 200, fixture("gcp/iam_public.json"))
        .on("storage.googleapis.com/storage/v1/b/omnia-logs/iam", 200, fixture("gcp/iam_private.json"))
        .on(&format!("sqladmin.googleapis.com/v1/projects/{PROJECT}/instances"), 200, fixture("gcp/sql.json"))
        .on(GCP_IAM_READ, 200, fixture("gcp/project_iam.json"));
    mock
}

fn form_value(body: &str, key: &str) -> String {
    let raw = body.split('&').find_map(|kv| kv.strip_prefix(&format!("{key}="))).unwrap_or_default();
    percent_encoding::percent_decode_str(&raw.replace('+', " ")).decode_utf8().unwrap().to_string()
}

#[tokio::test]
async fn gcp_collect_normalises_recorded_answers() {
    let mock = gcp_mock();
    let client = start(mock.clone()).await;
    let c = gcp::collect(&client, &gcp_creds(), &json!({"project_ids": []}), &Caps::for_profile(false)).await;
    assert_model(&c);
    assert_eq!(c.not_checked, vec![], "{:#?}", c.not_checked);
    let audit = find(&c, "audit_log", &format!("audit config {PROJECT}"));
    assert_eq!(audit.provider_id, format!("projects/{PROJECT}/auditConfigs"));
    assert_eq!(audit.data, json!({"enabled": true, "all_regions": true}));

    // the token request: JWT-bearer grant whose RS256 signature verifies against the test key
    let seen = mock.seen();
    assert_read_only(&seen, &[GCP_TOKEN, GCP_IAM_READ]);
    let iam_read = seen.iter().find(|s| s.target == GCP_IAM_READ).unwrap();
    assert_eq!(iam_read.method, "POST");
    assert_eq!(iam_read.authorization, "Bearer test-gcp-token");
    assert_eq!(serde_json::from_str::<Value>(&iam_read.body).unwrap(), json!({"options": {"requestedPolicyVersion": 3}}));
    let token_call = seen.iter().find(|s| s.target == GCP_TOKEN).unwrap();
    assert_eq!(token_call.target, "oauth2.googleapis.com/token", "token_uri of the key file ignored");
    assert_eq!(form_value(&token_call.body, "grant_type"), "urn:ietf:params:oauth:grant-type:jwt-bearer");
    let jwt = form_value(&token_call.body, "assertion");
    let parts: Vec<&str> = jwt.split('.').collect();
    let public_key = std::fs::read(format!("{}/tests/fixtures/cloud/gcp/test_key_public.der", env!("CARGO_MANIFEST_DIR"))).unwrap();
    UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, &public_key)
        .verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &URL_SAFE_NO_PAD.decode(parts[2]).unwrap())
        .expect("signature verifies");
    let claims: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
    assert_eq!(claims["iss"], "omnia-reader@omnia-test-project.iam.gserviceaccount.com");
    assert_eq!(claims["aud"], "https://oauth2.googleapis.com/token");
    assert!((claims["iat"].as_i64().unwrap() - chrono::Utc::now().timestamp()).abs() < 60);
    for s in seen.iter().filter(|s| s.method == "GET") {
        assert_eq!(s.authorization, "Bearer test-gcp-token");
    }
    assert!(!format!("{c:?}{seen:?}").replace(&jwt, "").contains("PRIVATE KEY"));

    // instances from both pages of the aggregated list
    let web = find(&c, "vm", "web-1");
    assert_eq!(web.provider_id, "1001");
    assert_eq!(web.region, "europe-west1-b");
    assert_eq!(web.data["state"], "running");
    assert_eq!(web.data["instance_type"], "e2-small");
    assert_eq!(web.data["image"], "debian-12-bookworm-v20241112");
    assert_eq!(web.data["os"], "debian-12-bookworm");
    assert_eq!(web.data["public_ips"], json!(["34.1.2.3"]));
    assert_eq!(web.data["private_ips"], json!(["10.132.0.2"]));
    assert_eq!(web.data["hostname"], "web-1");
    let implied = format!("projects/{PROJECT}/global/networks/default#implied");
    assert_eq!(web.data["firewall_ids"], json!(["2001", "2002", "2003", "2004", "2007", implied]));
    let db = find(&c, "vm", "db-1");
    assert_eq!(db.data["state"], "terminated");
    assert_eq!(db.data["public_ips"], json!([]));
    assert_eq!(db.data["hostname"], "db-1.internal.example");
    assert_eq!(db.data["image"], Value::Null);
    assert_eq!(db.data["firewall_ids"], json!(["2001", "2003", "2005", "2007", implied]));
    assert_eq!(find(&c, "public_ip", "34.1.2.3").data, json!({"ip": "34.1.2.3", "attached_to": "1001"}));

    let rules = |name: &str| find(&c, "firewall", name).data["rules"].clone();
    let attached = |name: &str| find(&c, "firewall", name).data["attached_to"].clone();
    assert_eq!(rules("default-allow-ssh"), json!([{"direction": "in", "protocol": "tcp", "port_from": 22, "port_to": 22, "sources": ["0.0.0.0/0"]}]));
    assert_eq!(attached("default-allow-ssh"), json!(["1001", "1002"]));
    assert_eq!(rules("allow-web").as_array().unwrap().len(), 2);
    assert_eq!(attached("allow-web"), json!(["1001"]));
    assert_eq!(rules("allow-rdp"), json!([]), "denied first by deny-rdp (priority 100)");
    assert_eq!(rules("deny-rdp"), json!([]), "deny rules never count as open");
    assert_eq!(rules("allow-pg-internal")[0]["sources"], json!(["tag:web"]));
    assert_eq!(attached("allow-pg-internal"), json!(["1002"]));
    assert_eq!(rules("old-open-all"), json!([]), "disabled");
    assert_eq!(attached("old-open-all"), json!([]));
    assert_eq!(attached("other-network"), json!([]), "unattached");
    assert_eq!(rules("other-network")[0]["port_from"], 3389);
    let implied_fw = c.resources.iter().find(|r| r.provider_id == implied).unwrap();
    assert_eq!(implied_fw.data["attached_to"], json!(["1001", "1002"]));
    assert!(implied_fw.data["rules"].as_array().unwrap().iter().all(|r| r["direction"] == "out"));

    assert_eq!(find(&c, "disk", "web-1").data, json!({"encrypted": true, "attached_to": "1001", "size_gb": 10}));
    assert_eq!(find(&c, "disk", "orphan-data").data, json!({"encrypted": true, "attached_to": null, "size_gb": 200}));
    assert_eq!(find(&c, "disk", "orphan-data").region, "europe-west1");
    assert_eq!(find(&c, "snapshot", "shared-image-snap").data, json!({"encrypted": true, "public": true}));
    assert_eq!(find(&c, "snapshot", "nightly").data, json!({"encrypted": true, "public": false}));
    assert_eq!(find(&c, "bucket", "omnia-public-assets").data, json!({"public": true, "encrypted": true}));
    assert_eq!(find(&c, "bucket", "omnia-backups").data, json!({"public": false, "encrypted": true}), "public access prevention enforced");
    assert_eq!(find(&c, "bucket", "omnia-logs").data, json!({"public": false, "encrypted": true}));
    assert!(seen.iter().all(|s| !s.target.contains("omnia-backups/iam")), "no IAM read needed when prevention is enforced");
    let pg = find(&c, "database", "pg-open");
    assert_eq!(pg.provider_id, format!("{PROJECT}:pg-open"));
    assert_eq!(pg.data, json!({"engine": "postgres_15", "public": true, "encrypted": true, "authorized_networks": ["0.0.0.0/0", "203.0.113.0/24"]}));
    assert_eq!(find(&c, "database", "mysql-private").data["public"], false, "no public IPv4: authorised networks do not apply");
    assert_eq!(find(&c, "database", "mysql-private").data["authorized_networks"], json!([]));
}

#[tokio::test]
async fn gcp_missing_permission_is_not_checked_and_the_rest_goes_on() {
    let mock = gcp_mock();
    for target in [
        format!("sqladmin.googleapis.com/v1/projects/{PROJECT}/instances"),
        "storage.googleapis.com/storage/v1/b/omnia-public-assets/iam".to_string(),
        GCP_IAM_READ.to_string(),
    ] {
        mock.routes.lock().unwrap().remove(&target);
        mock.on(&target, 403, fixture("gcp/error_403.json"));
    }
    let client = start(mock.clone()).await;
    let c = gcp::collect(&client, &gcp_creds(), &json!({"project_ids": [PROJECT]}), &Caps::for_profile(false)).await;
    assert_eq!(not_checked(&c, &format!("sqladmin.instances {PROJECT}")), Some(CollectError::PermissionDenied));
    assert_eq!(not_checked(&c, &format!("storage.buckets.getIamPolicy {PROJECT}")), Some(CollectError::PermissionDenied));
    assert_eq!(not_checked(&c, &format!("cloudresourcemanager.projects.getIamPolicy {PROJECT}")), Some(CollectError::PermissionDenied));
    assert!(c.resources.iter().all(|r| r.kind != "database" && r.kind != "audit_log"), "not readable: no resource, never 'off'");
    assert_eq!(find(&c, "bucket", "omnia-public-assets").data["public"], Value::Null, "not readable, never fine");
    assert_eq!(find(&c, "bucket", "omnia-logs").data["public"], Value::Null, "no more IAM calls after a refusal");
    assert_eq!(find(&c, "bucket", "omnia-backups").data["public"], false);
    assert!(c.resources.iter().any(|r| r.kind == "vm") && c.resources.iter().any(|r| r.kind == "snapshot"));
    assert!(!format!("{c:?}").contains("never be echoed"));
    assert_eq!(mock.seen().iter().filter(|s| s.target.contains("/iam")).count(), 1);
}

#[tokio::test]
async fn gcp_test_and_refusals() {
    let mock = gcp_mock();
    let client = start(mock.clone()).await;
    assert_eq!(gcp::test(&client, &gcp_creds(), &json!({})).await, Ok(()));
    assert!(mock.seen().iter().any(|s| s.target == format!("cloudresourcemanager.googleapis.com/v1/projects/{PROJECT}")));

    // a bad key file or project id never reaches the network
    let calls = mock.seen().len();
    let broken = creds(json!({"service_account_json": "{\"type\":\"service_account\"}"}));
    assert_eq!(gcp::test(&client, &broken, &json!({})).await, Err(CollectError::InvalidInput));
    assert_eq!(gcp::test(&client, &gcp_creds(), &json!({"project_ids": ["../../evil"]})).await, Err(CollectError::InvalidInput));
    assert_eq!(mock.seen().len(), calls);

    let refused = Arc::new(Mock::default());
    refused.on("oauth2.googleapis.com/token", 400, r#"{"error":"invalid_grant"}"#.into());
    let client = start(refused.clone()).await;
    assert_eq!(gcp::test(&client, &gcp_creds(), &json!({})).await, Err(CollectError::AuthFailed));
    let c = gcp::collect(&client, &gcp_creds(), &json!({}), &Caps::for_profile(false)).await;
    assert_eq!(c.not_checked, vec![("oauth2.googleapis.com token".to_string(), CollectError::AuthFailed)]);
    assert!(refused.seen().iter().all(|s| s.target == GCP_TOKEN));
}

#[tokio::test]
async fn gcp_rate_limit_beyond_the_budget_is_rate_limited() {
    let mock = gcp_mock();
    let target = format!("{COMPUTE}/global/firewalls?maxResults=500");
    mock.routes.lock().unwrap().remove(&target);
    mock.on_full(&target, Reply { status: 429, retry_after: None, body: "{}".into() });
    mock.on_full(&target, Reply { status: 429, retry_after: Some(31), body: "{}".into() });
    let client = start(mock.clone()).await;
    let started = Instant::now();
    let c = gcp::collect(&client, &gcp_creds(), &json!({}), &Caps::for_profile(false)).await;
    assert_eq!(not_checked(&c, &format!("compute.firewalls {PROJECT}")), Some(CollectError::RateLimited));
    assert!(started.elapsed() < Duration::from_secs(10));
    assert_eq!(find(&c, "vm", "web-1").data["firewall_ids"], Value::Null);
}
