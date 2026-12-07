// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Part C: `/api/cloud/...` (Admin only, reads included: `access_control`; area `inventario-hardware`).
//!
//! - `GET /api/cloud/accounts`: the accounts with their counts (credentials never: `credentials_set`)
//! - `POST /api/cloud/accounts` `{provider, name, config, credentials}`: tested, then saved sealed
//! - `PUT /api/cloud/accounts/:id` `{name?, config?, credentials?, enabled?}`: credentials absent = kept
//! - `DELETE /api/cloud/accounts/:id`: with its resources, findings and "not checked" list
//! - `POST /api/cloud/accounts/:id/test`, `POST /api/cloud/accounts/:id/sync` (202, or 409 while one runs)
//! - `GET /api/cloud/resources?account=&kind=`, `GET /api/cloud/findings?account=&state=open|resolved`
//! - `GET /api/cloud/summary`: counts per provider and severity
//!
//! Refusals are `{"detail": "<code>", "msg": {...}}` (`server_msg.cloud.error.<code>`). Every write is
//! audited with ids only. Names and data from a cloud API are attacker data: the UI escapes them.

use super::model::{clean, CollectError, Credentials, KINDS};
use super::{db, link::Link, link::LinkIndex, provider_test, sync, PROVIDERS};
use crate::context::AppContext;
use crate::server_msg::Msg;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use regex::Regex;
use serde_json::{json, Map, Value};
use sqlx::SqlitePool;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::LazyLock;

/// Rows listed at most per answer (an account holds at most 5,000 resources).
const MAX_LISTED: i64 = 5_000;
const NAME_MAX_CHARS: usize = 100;
const LIST_MAX_ITEMS: usize = 50;
const SECRET_MAX_CHARS: usize = 256;
const SERVICE_ACCOUNT_MAX_BYTES: usize = 16 * 1024;

static GUID: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$").unwrap());
static DOMAIN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,62})(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}))+$").unwrap());
static AWS_REGION: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[a-z]{2}(?:-[a-z]+)+-[0-9]{1,2}$").unwrap());
static AWS_KEY_ID: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Z0-9]{16,128}$").unwrap());
static GCP_PROJECT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$").unwrap());

pub fn routes() -> Router<AppContext> {
    Router::new()
        .route("/api/cloud/accounts", get(list_accounts).post(create_account))
        .route("/api/cloud/accounts/:id", put(update_account).delete(delete_account))
        .route("/api/cloud/accounts/:id/test", post(test_account))
        .route("/api/cloud/accounts/:id/sync", post(sync_now))
        .route("/api/cloud/resources", get(list_resources))
        .route("/api/cloud/findings", get(list_findings))
        .route("/api/cloud/summary", get(summary))
}

/// The translatable text of a refusal code (one literal per code, `server_msg.cloud.error.<code>`).
pub fn error_msg(code: &str) -> Msg {
    match code {
        "auth_failed" => Msg::new("cloud.error.auth_failed"),
        "permission_denied" => Msg::new("cloud.error.permission_denied"),
        "network" => Msg::new("cloud.error.network"),
        "rate_limited" => Msg::new("cloud.error.rate_limited"),
        "bad_answer" => Msg::new("cloud.error.bad_answer"),
        "not_allowed_host" => Msg::new("cloud.error.not_allowed_host"),
        "not_found" => Msg::new("cloud.error.not_found"),
        "sync_running" => Msg::new("cloud.error.sync_running"),
        "account_disabled" => Msg::new("cloud.error.account_disabled"),
        "storage_error" => Msg::new("cloud.error.storage_error"),
        _ => Msg::new("cloud.error.invalid_input"),
    }
}

fn refuse(status: StatusCode, code: &str) -> Response {
    (status, Json(json!({ "detail": code, "msg": error_msg(code) }))).into_response()
}

fn invalid() -> Response {
    refuse(StatusCode::BAD_REQUEST, CollectError::InvalidInput.code())
}

fn storage_error(e: sqlx::Error) -> Response {
    tracing::warn!("Cloud storage error: {e}");
    refuse(StatusCode::INTERNAL_SERVER_ERROR, "storage_error")
}

/// A failed credential test: bad input is the caller's (400), everything else the provider's answer (422).
fn test_failed(e: CollectError) -> Response {
    let status = if e == CollectError::InvalidInput { StatusCode::BAD_REQUEST } else { StatusCode::UNPROCESSABLE_ENTITY };
    refuse(status, e.code())
}

fn parse_id(raw: &str) -> Option<i64> {
    raw.parse::<i64>().ok().filter(|id| *id > 0)
}

// ---- validation -------------------------------------------------------------------------------

fn name_of(v: &Value) -> Option<String> {
    let name = clean(v.as_str()?);
    (!name.is_empty() && name.chars().count() <= NAME_MAX_CHARS).then_some(name)
}

/// A list of strings matching `re`, at most `LIST_MAX_ITEMS`; absent = empty.
fn list_of(v: Option<&Value>, re: &Regex) -> Option<Vec<String>> {
    let Some(v) = v else { return Some(Vec::new()) };
    let items = v.as_array()?;
    if items.len() > LIST_MAX_ITEMS {
        return None;
    }
    let mut out: Vec<String> = Vec::new();
    for item in items {
        let s = item.as_str()?.trim();
        if !re.is_match(s) {
            return None;
        }
        if !out.iter().any(|o| o == s) {
            out.push(s.to_string());
        }
    }
    Some(out)
}

fn only_keys(map: &Map<String, Value>, allowed: &[&str]) -> bool {
    map.keys().all(|k| allowed.contains(&k.as_str()))
}

/// The non-secret settings of a provider, with exactly the documented keys.
pub fn valid_config(provider: &str, v: &Value) -> Option<Value> {
    let empty = Map::new();
    let map = match v {
        Value::Null => &empty,
        Value::Object(map) => map,
        _ => return None,
    };
    match provider {
        "aws" if only_keys(map, &["regions"]) => Some(json!({ "regions": list_of(map.get("regions"), &AWS_REGION)? })),
        "azure" if only_keys(map, &["tenant_id", "client_id", "subscription_ids"]) => {
            let tenant = map.get("tenant_id")?.as_str()?.trim();
            let client = map.get("client_id")?.as_str()?.trim();
            if !(GUID.is_match(tenant) || DOMAIN.is_match(tenant)) || !GUID.is_match(client) {
                return None;
            }
            let subscriptions = list_of(map.get("subscription_ids"), &GUID).filter(|l| !l.is_empty())?;
            Some(json!({ "tenant_id": tenant, "client_id": client, "subscription_ids": subscriptions }))
        }
        // Azure and Google Cloud name at least one subscription / project; AWS regions empty = every enabled region
        "gcp" if only_keys(map, &["project_ids"]) => Some(json!({ "project_ids": list_of(map.get("project_ids"), &GCP_PROJECT).filter(|l| !l.is_empty())? })),
        "hetzner" if map.is_empty() => Some(json!({})),
        _ => None,
    }
}

/// A secret string: printable ASCII without spaces, 1..=`max` characters.
fn secret(map: &Map<String, Value>, key: &str, min: usize, max: usize) -> Option<String> {
    let s = map.get(key)?.as_str()?;
    (s.len() >= min && s.len() <= max && s.bytes().all(|b| b.is_ascii_graphic())).then(|| s.to_string())
}

/// The credentials of a provider, with exactly the documented keys.
pub fn valid_credentials(provider: &str, v: &Value) -> Option<Credentials> {
    let map = v.as_object()?;
    let mut out = Credentials::new();
    match provider {
        "aws" if only_keys(map, &["access_key_id", "secret_access_key"]) => {
            let id = map.get("access_key_id")?.as_str()?.trim();
            if !AWS_KEY_ID.is_match(id) {
                return None;
            }
            out.insert("access_key_id".into(), json!(id));
            out.insert("secret_access_key".into(), json!(secret(map, "secret_access_key", 16, 128)?));
        }
        "azure" if only_keys(map, &["client_secret"]) => {
            out.insert("client_secret".into(), json!(secret(map, "client_secret", 1, SECRET_MAX_CHARS)?));
        }
        "gcp" if only_keys(map, &["service_account_json"]) => {
            let raw = map.get("service_account_json")?.as_str()?;
            if raw.len() > SERVICE_ACCOUNT_MAX_BYTES {
                return None;
            }
            let parsed: Value = serde_json::from_str(raw).ok()?;
            let usable = parsed["type"] == "service_account"
                && parsed["client_email"].as_str().is_some_and(|e| e.contains('@'))
                && parsed["private_key"].as_str().is_some_and(|k| k.contains("PRIVATE KEY"));
            if !usable {
                return None;
            }
            out.insert("service_account_json".into(), json!(raw));
        }
        "hetzner" if only_keys(map, &["token"]) => {
            let token = super::hetzner::token(map).ok()?;
            out.insert("token".into(), json!(token));
        }
        _ => return None,
    }
    Some(out)
}

fn seal(creds: &Credentials) -> String {
    crate::secret_box::seal(&Value::Object(creds.clone()).to_string())
}

// ---- reads ------------------------------------------------------------------------------------

type AccountRow = (i64, String, String, bool, String, Option<String>, String, String, i64, i64, i64);

const ACCOUNT_QUERY: &str = "SELECT a.id, a.provider, a.name, a.enabled, a.config_json, a.last_sync_at, a.last_status, a.last_error, \
     (SELECT COUNT(*) FROM cloud_resources r WHERE r.account_id = a.id), \
     (SELECT COUNT(*) FROM cloud_findings f WHERE f.account_id = a.id AND f.resolved_at IS NULL), \
     (SELECT COUNT(*) FROM cloud_not_checked n WHERE n.account_id = a.id) \
     FROM cloud_accounts a WHERE (? IS NULL OR a.id = ?) ORDER BY a.id";

fn account_json(row: AccountRow) -> Value {
    let (id, provider, name, enabled, config, last_sync_at, last_status, last_error, resources, findings_open, not_checked) = row;
    json!({
        "id": id, "provider": provider, "name": name, "enabled": enabled,
        "config": serde_json::from_str::<Value>(&config).unwrap_or_else(|_| json!({})),
        // the credentials are never sent back, in any form
        "credentials_set": true,
        // never synced: null; else `running`, `ok`, `partial` or `error` (with a `CollectError` code)
        "last_sync_at": last_sync_at,
        "last_status": Some(last_status).filter(|s| !s.is_empty()),
        "last_error": Some(last_error).filter(|s| !s.is_empty()),
        "counts": { "resources": resources, "findings_open": findings_open, "not_checked": not_checked },
    })
}

async fn accounts(pool: &SqlitePool, id: Option<i64>) -> Result<Vec<Value>, sqlx::Error> {
    if !db::schema_present(pool).await? {
        return Ok(Vec::new());
    }
    let rows: Vec<AccountRow> = sqlx::query_as(ACCOUNT_QUERY).bind(id).bind(id).fetch_all(pool).await?;
    Ok(rows.into_iter().map(account_json).collect())
}

/// `GET /api/cloud/accounts`
async fn list_accounts(State(ctx): State<AppContext>) -> Response {
    match accounts(&ctx.pool, None).await {
        Ok(list) => Json(json!({ "accounts": list })).into_response(),
        Err(e) => storage_error(e),
    }
}

async fn one_account(pool: &SqlitePool, id: i64) -> Result<Option<Value>, Response> {
    accounts(pool, Some(id)).await.map(|mut list| list.pop()).map_err(storage_error)
}

fn account_filter(params: &HashMap<String, String>) -> Result<Option<i64>, Response> {
    match params.get("account").map(|s| s.trim()).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(raw) => parse_id(raw).map(Some).ok_or_else(invalid),
    }
}

type ResourceRow = (i64, i64, String, String, String, String, String, String, String);

/// `GET /api/cloud/resources?account=&kind=`
async fn list_resources(State(ctx): State<AppContext>, Query(params): Query<HashMap<String, String>>) -> Response {
    let account = match account_filter(&params) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let kind = params.get("kind").map(|s| s.trim()).filter(|s| !s.is_empty());
    if kind.is_some_and(|k| !KINDS.contains(&k)) {
        return invalid();
    }
    let pool = &ctx.pool;
    match db::schema_present(pool).await {
        Ok(true) => {}
        Ok(false) => return Json(json!({ "resources": [] })).into_response(),
        Err(e) => return storage_error(e),
    }
    let rows: Vec<ResourceRow> = match sqlx::query_as(
        "SELECT id, account_id, kind, provider_id, region, name, data_json, first_seen, last_seen FROM cloud_resources \
         WHERE (? IS NULL OR account_id = ?) AND (? IS NULL OR kind = ?) ORDER BY account_id, kind, name, id LIMIT ?",
    )
    .bind(account)
    .bind(account)
    .bind(kind)
    .bind(kind)
    .bind(MAX_LISTED)
    .fetch_all(pool)
    .await
    {
        Ok(rows) => rows,
        Err(e) => return storage_error(e),
    };
    let index = if rows.iter().any(|r| r.2 == "vm") { Some(LinkIndex::load(pool).await) } else { None };
    let list: Vec<Value> = rows
        .into_iter()
        .map(|(id, account_id, kind, provider_id, region, name, data, first_seen, last_seen)| {
            let data: Value = serde_json::from_str(&data).unwrap_or(Value::Null);
            let linked = match (&index, kind.as_str()) {
                (Some(ix), "vm") => Link::to_json(ix.link(&provider_id, &name, &data)),
                _ => Value::Null,
            };
            json!({ "id": id, "account_id": account_id, "kind": kind, "provider_id": provider_id, "region": region, "name": name,
                    "data": data, "first_seen": first_seen, "last_seen": last_seen, "linked": linked })
        })
        .collect();
    Json(json!({ "resources": list })).into_response()
}

type FindingRow = (i64, i64, i64, Option<String>, String, String, String, String, String, Option<String>);

/// `GET /api/cloud/findings?account=&state=open|resolved`
async fn list_findings(State(ctx): State<AppContext>, Query(params): Query<HashMap<String, String>>) -> Response {
    let account = match account_filter(&params) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let open = match params.get("state").map(|s| s.trim()).unwrap_or("open") {
        "open" | "" => true,
        "resolved" => false,
        _ => return invalid(),
    };
    let pool = &ctx.pool;
    match db::schema_present(pool).await {
        Ok(true) => {}
        Ok(false) => return Json(json!({ "findings": [], "not_checked": [] })).into_response(),
        Err(e) => return storage_error(e),
    }
    let rows: Vec<FindingRow> = match sqlx::query_as(
        "SELECT f.id, f.account_id, f.resource_id, r.name, f.rule_id, f.severity, f.detail_json, f.first_seen, f.last_seen, f.resolved_at \
         FROM cloud_findings f LEFT JOIN cloud_resources r ON r.id = f.resource_id \
         WHERE (? IS NULL OR f.account_id = ?) AND (f.resolved_at IS NULL) = ? \
         ORDER BY CASE f.severity WHEN 'CRITICAL' THEN 4 WHEN 'HIGH' THEN 3 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 1 ELSE 0 END DESC, f.last_seen DESC, f.id LIMIT ?",
    )
    .bind(account)
    .bind(account)
    .bind(open)
    .bind(MAX_LISTED)
    .fetch_all(pool)
    .await
    {
        Ok(rows) => rows,
        Err(e) => return storage_error(e),
    };
    let findings: Vec<Value> = rows
        .into_iter()
        .map(|(id, account_id, resource_id, live_name, rule_id, severity, detail, first_seen, last_seen, resolved_at)| {
            let detail: Value = serde_json::from_str(&detail).unwrap_or_else(|_| json!({}));
            // a resource gone since keeps the name it had when the finding was last seen
            let resource_name = live_name.filter(|n| !n.is_empty()).or_else(|| detail["resource_name"].as_str().map(str::to_string)).unwrap_or_default();
            json!({ "id": id, "account_id": account_id, "resource_id": resource_id, "resource_name": resource_name, "rule_id": rule_id,
                    "severity": severity, "detail": detail, "first_seen": first_seen, "last_seen": last_seen, "resolved_at": resolved_at })
        })
        .collect();
    let not_checked: Vec<(i64, String, String)> =
        match sqlx::query_as("SELECT account_id, api, code FROM cloud_not_checked WHERE (? IS NULL OR account_id = ?) ORDER BY account_id, api LIMIT ?")
            .bind(account)
            .bind(account)
            .bind(MAX_LISTED)
            .fetch_all(pool)
            .await
        {
            Ok(rows) => rows,
            Err(e) => return storage_error(e),
        };
    let not_checked: Vec<Value> = not_checked.into_iter().map(|(account_id, api, code)| json!({ "account_id": account_id, "api": api, "code": code })).collect();
    Json(json!({ "findings": findings, "not_checked": not_checked })).into_response()
}

fn zero_counts() -> Value {
    json!({ "accounts": 0, "resources": 0, "not_checked": 0, "findings": { "CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0 } })
}

/// Counts per provider and severity: `{"providers": {<provider>: counts}, "totals": counts}`.
pub async fn summary_counts(pool: &SqlitePool) -> Result<Value, sqlx::Error> {
    let mut providers = Map::new();
    for p in PROVIDERS {
        providers.insert(p.into(), zero_counts());
    }
    let mut totals = zero_counts();
    if db::schema_present(pool).await? {
        let add = |providers: &mut Map<String, Value>, totals: &mut Value, provider: &str, path: &[&str], n: i64| {
            for target in [providers.get_mut(provider), Some(&mut *totals)].into_iter().flatten() {
                let mut slot: &mut Value = target;
                for key in path {
                    slot = &mut slot[*key];
                }
                *slot = json!(slot.as_i64().unwrap_or(0) + n);
            }
        };
        let accounts: Vec<(String, i64)> = sqlx::query_as("SELECT provider, COUNT(*) FROM cloud_accounts GROUP BY provider").fetch_all(pool).await?;
        for (p, n) in accounts {
            add(&mut providers, &mut totals, &p, &["accounts"], n);
        }
        let resources: Vec<(String, i64)> =
            sqlx::query_as("SELECT a.provider, COUNT(*) FROM cloud_resources r JOIN cloud_accounts a ON a.id = r.account_id GROUP BY a.provider").fetch_all(pool).await?;
        for (p, n) in resources {
            add(&mut providers, &mut totals, &p, &["resources"], n);
        }
        let not_checked: Vec<(String, i64)> =
            sqlx::query_as("SELECT a.provider, COUNT(*) FROM cloud_not_checked n JOIN cloud_accounts a ON a.id = n.account_id GROUP BY a.provider").fetch_all(pool).await?;
        for (p, n) in not_checked {
            add(&mut providers, &mut totals, &p, &["not_checked"], n);
        }
        let findings: Vec<(String, String, i64)> = sqlx::query_as(
            "SELECT a.provider, f.severity, COUNT(*) FROM cloud_findings f JOIN cloud_accounts a ON a.id = f.account_id WHERE f.resolved_at IS NULL GROUP BY a.provider, f.severity",
        )
        .fetch_all(pool)
        .await?;
        for (p, severity, n) in findings {
            if ["CRITICAL", "HIGH", "MEDIUM", "LOW"].contains(&severity.as_str()) {
                add(&mut providers, &mut totals, &p, &["findings", severity.as_str()], n);
            }
        }
    }
    Ok(json!({ "providers": providers, "totals": totals }))
}

/// `GET /api/cloud/summary`
async fn summary(State(ctx): State<AppContext>) -> Response {
    match summary_counts(&ctx.pool).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => storage_error(e),
    }
}

// ---- writes -----------------------------------------------------------------------------------

async fn audit(ctx: &AppContext, peer: SocketAddr, headers: &HeaderMap, path: &str, action: &str, text: &str) {
    crate::vuln::routes::audit(ctx, peer, headers, path, action, text).await;
}

fn body_object(body: &Bytes) -> Option<Map<String, Value>> {
    match serde_json::from_slice::<Value>(body).ok()? {
        Value::Object(map) => Some(map),
        _ => None,
    }
}

/// `POST /api/cloud/accounts`
async fn create_account(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    let Some(map) = body_object(&body) else { return invalid() };
    if !only_keys(&map, &["provider", "name", "config", "credentials"]) {
        return invalid();
    }
    let Some(provider) = map.get("provider").and_then(Value::as_str).filter(|p| PROVIDERS.contains(p)) else { return invalid() };
    let (Some(name), Some(config), Some(creds)) = (
        map.get("name").and_then(name_of),
        valid_config(provider, map.get("config").unwrap_or(&Value::Null)),
        map.get("credentials").and_then(|c| valid_credentials(provider, c)),
    ) else {
        return invalid();
    };
    if let Err(e) = provider_test(provider, &sync::client(), &creds, &config).await {
        return test_failed(e);
    }
    if let Err(e) = sync::ensure_store(&ctx.pool).await {
        return storage_error(e);
    }
    let inserted = sqlx::query("INSERT INTO cloud_accounts (provider, name, credentials_sealed, config_json, enabled, created_at) VALUES (?, ?, ?, ?, 1, ?)")
        .bind(provider)
        .bind(&name)
        .bind(seal(&creds))
        .bind(config.to_string())
        .bind(crate::util_time::now_iso())
        .execute(&ctx.pool)
        .await;
    drop(creds);
    let id = match inserted {
        Ok(done) => done.last_insert_rowid(),
        Err(e) => return storage_error(e),
    };
    audit(&ctx, peer, &headers, "/api/cloud/accounts", "CLOUD_ACCOUNT_ADDED", &format!("Cloud account #{id} ({provider}) added")).await;
    match one_account(&ctx.pool, id).await {
        Ok(Some(account)) => (StatusCode::CREATED, Json(json!({ "account": account }))).into_response(),
        Ok(None) => refuse(StatusCode::NOT_FOUND, "not_found"),
        Err(r) => r,
    }
}

/// (provider, sealed credentials, config, enabled) of an account.
async fn stored_account(pool: &SqlitePool, id: i64) -> Result<Option<(String, String, Value, bool)>, Response> {
    match db::schema_present(pool).await {
        Ok(true) => {}
        Ok(false) => return Ok(None),
        Err(e) => return Err(storage_error(e)),
    }
    let row: Option<(String, String, String, bool)> = sqlx::query_as("SELECT provider, credentials_sealed, config_json, enabled FROM cloud_accounts WHERE id = ?")
        .bind(id)
        .fetch_optional(pool)
        .await
        .map_err(storage_error)?;
    Ok(row.map(|(p, sealed, config, enabled)| (p, sealed, serde_json::from_str(&config).unwrap_or_else(|_| json!({})), enabled)))
}

/// `PUT /api/cloud/accounts/:id`
async fn update_account(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(raw): Path<String>, body: Bytes) -> Response {
    let Some(id) = parse_id(&raw) else { return invalid() };
    let (provider, sealed, old_config, old_enabled) = match stored_account(&ctx.pool, id).await {
        Ok(Some(found)) => found,
        Ok(None) => return refuse(StatusCode::NOT_FOUND, "not_found"),
        Err(r) => return r,
    };
    let Some(map) = body_object(&body) else { return invalid() };
    if !only_keys(&map, &["provider", "name", "config", "credentials", "enabled"]) || map.get("provider").is_some_and(|p| p.as_str() != Some(provider.as_str())) {
        return invalid();
    }
    let name = match map.get("name") {
        None => None,
        Some(v) => match name_of(v) {
            Some(n) => Some(n),
            None => return invalid(),
        },
    };
    let enabled = match map.get("enabled") {
        None => old_enabled,
        Some(Value::Bool(b)) => *b,
        Some(_) => return invalid(),
    };
    let config = match map.get("config") {
        None => old_config.clone(),
        Some(v) => match valid_config(&provider, v) {
            Some(c) => c,
            None => return invalid(),
        },
    };
    let new_creds = match map.get("credentials") {
        None | Some(Value::Null) => None,
        Some(v) => match valid_credentials(&provider, v) {
            Some(c) => Some(c),
            None => return invalid(),
        },
    };
    // new credentials or settings are tested before they are saved
    if new_creds.is_some() || config != old_config {
        let creds = match &new_creds {
            Some(c) => c.clone(),
            None => match sync::open_credentials(&sealed) {
                Ok(c) => c,
                Err(e) => return test_failed(e),
            },
        };
        if let Err(e) = provider_test(&provider, &sync::client(), &creds, &config).await {
            return test_failed(e);
        }
    }
    let new_sealed = new_creds.as_ref().map(seal).unwrap_or(sealed);
    let updated = sqlx::query("UPDATE cloud_accounts SET name = COALESCE(?, name), config_json = ?, enabled = ?, credentials_sealed = ? WHERE id = ?")
        .bind(name)
        .bind(config.to_string())
        .bind(enabled)
        .bind(new_sealed)
        .bind(id)
        .execute(&ctx.pool)
        .await;
    if let Err(e) = updated {
        return storage_error(e);
    }
    let note = format!("Cloud account #{id} changed (credentials replaced: {})", if new_creds.is_some() { "yes" } else { "no" });
    audit(&ctx, peer, &headers, "/api/cloud/accounts/:id", "CLOUD_ACCOUNT_CHANGED", &note).await;
    match one_account(&ctx.pool, id).await {
        Ok(Some(account)) => Json(json!({ "account": account })).into_response(),
        Ok(None) => refuse(StatusCode::NOT_FOUND, "not_found"),
        Err(r) => r,
    }
}

/// `DELETE /api/cloud/accounts/:id`: the account, its resources, findings and "not checked" rows.
async fn delete_account(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(raw): Path<String>) -> Response {
    let Some(id) = parse_id(&raw) else { return invalid() };
    match stored_account(&ctx.pool, id).await {
        Ok(Some(_)) => {}
        Ok(None) => return refuse(StatusCode::NOT_FOUND, "not_found"),
        Err(r) => return r,
    }
    let deleted = async {
        let mut tx = ctx.pool.begin().await?;
        for table in ["cloud_findings", "cloud_resources", "cloud_not_checked"] {
            sqlx::query(&format!("DELETE FROM {table} WHERE account_id = ?")).bind(id).execute(&mut *tx).await?;
        }
        sqlx::query("DELETE FROM cloud_accounts WHERE id = ?").bind(id).execute(&mut *tx).await?;
        tx.commit().await
    }
    .await;
    if let Err(e) = deleted {
        return storage_error(e);
    }
    audit(&ctx, peer, &headers, "/api/cloud/accounts/:id", "CLOUD_ACCOUNT_DELETED", &format!("Cloud account #{id} deleted with its inventory and findings")).await;
    Json(json!({ "deleted": id })).into_response()
}

/// `POST /api/cloud/accounts/:id/test`: one identity call with the saved credentials.
async fn test_account(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(raw): Path<String>) -> Response {
    let Some(id) = parse_id(&raw) else { return invalid() };
    let (provider, sealed, config, _) = match stored_account(&ctx.pool, id).await {
        Ok(Some(found)) => found,
        Ok(None) => return refuse(StatusCode::NOT_FOUND, "not_found"),
        Err(r) => return r,
    };
    let result = match sync::open_credentials(&sealed) {
        Ok(creds) => provider_test(&provider, &sync::client(), &creds, &config).await,
        Err(e) => Err(e),
    };
    let outcome = result.err().map_or("ok", CollectError::code);
    audit(&ctx, peer, &headers, "/api/cloud/accounts/:id/test", "CLOUD_ACCOUNT_TESTED", &format!("Cloud account #{id} tested: {outcome}")).await;
    match result {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => test_failed(e),
    }
}

/// `POST /api/cloud/accounts/:id/sync`: starts a sync in the background (202), 409 while one runs.
async fn sync_now(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(raw): Path<String>) -> Response {
    let Some(id) = parse_id(&raw) else { return invalid() };
    match stored_account(&ctx.pool, id).await {
        Ok(Some((_, _, _, true))) => {}
        Ok(Some(_)) => return refuse(StatusCode::CONFLICT, "account_disabled"),
        Ok(None) => return refuse(StatusCode::NOT_FOUND, "not_found"),
        Err(r) => return r,
    }
    let Some(guard) = sync::try_begin() else { return refuse(StatusCode::CONFLICT, "sync_running") };
    audit(&ctx, peer, &headers, "/api/cloud/accounts/:id/sync", "CLOUD_SYNC_STARTED", &format!("Cloud account #{id} sync started")).await;
    tokio::spawn(async move {
        let _guard = guard;
        if let Err(e) = sync::sync_account(&ctx, id).await {
            tracing::warn!("Cloud account #{id}: sync failed: {e}");
        }
    });
    (StatusCode::ACCEPTED, Json(json!({ "started": true }))).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configs_have_exactly_the_documented_keys() {
        assert_eq!(valid_config("hetzner", &json!({})), Some(json!({})));
        assert_eq!(valid_config("hetzner", &Value::Null), Some(json!({})));
        assert_eq!(valid_config("hetzner", &json!({ "x": 1 })), None);
        assert_eq!(valid_config("aws", &json!({ "regions": ["eu-central-1", "eu-central-1"] })), Some(json!({ "regions": ["eu-central-1"] })));
        assert_eq!(valid_config("aws", &json!({})), Some(json!({ "regions": [] })));
        assert_eq!(valid_config("aws", &json!({ "regions": ["eu-central-1/../x"] })), None);
        let azure = json!({ "tenant_id": "contoso.onmicrosoft.com", "client_id": "11111111-2222-3333-4444-555555555555", "subscription_ids": ["aaaaaaaa-2222-3333-4444-555555555555"] });
        assert!(valid_config("azure", &azure).is_some());
        let no_subscription = json!({ "tenant_id": "contoso.onmicrosoft.com", "client_id": "11111111-2222-3333-4444-555555555555", "subscription_ids": [] });
        assert_eq!(valid_config("azure", &no_subscription), None, "at least one subscription");
        assert_eq!(valid_config("gcp", &json!({ "project_ids": [] })), None, "at least one project");
        let bad_tenant = json!({ "tenant_id": "evil.example/x?", "client_id": "11111111-2222-3333-4444-555555555555" });
        assert_eq!(valid_config("azure", &bad_tenant), None);
        assert!(valid_config("gcp", &json!({ "project_ids": ["my-project-1"] })).is_some());
        assert_eq!(valid_config("gcp", &json!({ "project_ids": ["My Project"] })), None);
        assert_eq!(valid_config("ftp", &json!({})), None);
    }

    #[test]
    fn credentials_have_exactly_the_documented_keys() {
        assert!(valid_credentials("hetzner", &json!({ "token": "abcdefghijklmnop0123" })).is_some());
        assert!(valid_credentials("hetzner", &json!({ "token": "abc def" })).is_none());
        assert!(valid_credentials("hetzner", &json!({ "token": "abc", "extra": 1 })).is_none());
        assert!(valid_credentials("aws", &json!({ "access_key_id": "AKIAIOSFODNN7EXAMPLE", "secret_access_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" })).is_some());
        assert!(valid_credentials("aws", &json!({ "access_key_id": "akia", "secret_access_key": "x" })).is_none());
        assert!(valid_credentials("azure", &json!({ "client_secret": "s3cr3t~value" })).is_some());
        let sa = json!({ "type": "service_account", "client_email": "omnia@p.iam.gserviceaccount.com", "private_key": "-----BEGIN PRIVATE KEY-----\nx\n-----END PRIVATE KEY-----\n" });
        assert!(valid_credentials("gcp", &json!({ "service_account_json": sa.to_string() })).is_some());
        assert!(valid_credentials("gcp", &json!({ "service_account_json": "{}" })).is_none());
        assert!(valid_credentials("hetzner", &json!("token")).is_none());
    }

    #[test]
    fn every_refusal_code_has_its_own_text() {
        for e in [
            CollectError::AuthFailed,
            CollectError::PermissionDenied,
            CollectError::Network,
            CollectError::RateLimited,
            CollectError::BadAnswer,
            CollectError::NotAllowedHost,
            CollectError::InvalidInput,
        ] {
            assert_eq!(error_msg(e.code()).code, format!("cloud.error.{}", e.code()));
        }
        for code in ["not_found", "sync_running", "account_disabled", "storage_error"] {
            assert_eq!(error_msg(code).code, format!("cloud.error.{code}"));
        }
    }
}
