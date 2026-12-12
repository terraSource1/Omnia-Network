// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Endpoint agents (session 8): the registry of the Omnia agents installed on PCs and servers and
//! the authentication every agent ingest route uses.
//!
//! Enrolment: an Admin creates a one-time enrolment code (stored sealed with `secret_box`, valid
//! 24 hours, shown once). The agent sends it to `POST /api/endpoint/enrol` with its hostname and
//! OS and gets its own token back, once. Only the SHA-256 of the token is stored. Every ingest
//! route then calls [`authenticate`] with the request headers: it reads `X-Omnia-Agent-Token`,
//! looks the hash up, refuses revoked agents and updates `last_seen`.
//!
//! Off by default: an Admin switches the agents on (`PUT /api/endpoint/settings`) and
//! `OMNIA_ENDPOINT_AGENTS=off` keeps them off whatever the setting says. While off, enrolment and
//! every ingest route answer 503 `endpoint_agents_disabled`.
//!
//! Hostnames and versions come from the agent: attacker data, cleaned and cut on input, escaped by
//! the frontend, never used to decide anything (decisions use the numeric agent id).

use crate::auth_routes::detail;
use crate::context::AppContext;
use crate::py_compat::internal_server_error;
use crate::security_routes::current_user;
use crate::util_time::now_secs;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, FromRequestParts, Path, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use rand::RngCore;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::{Row, SqlitePool};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;

/// The header every agent request carries.
pub const TOKEN_HEADER: &str = "x-omnia-agent-token";
/// `OMNIA_ENDPOINT_AGENTS=off` keeps the agents off (tests, smoke server).
pub const ENABLE_ENV: &str = "OMNIA_ENDPOINT_AGENTS";
/// `system_settings` key of the Admin switch ("true"/"false", default off).
pub const ENABLED_KEY: &str = "endpoint_agents_enabled";

/// Enrolment by code: no session, the handler checks the code.
pub const ENROL_PATH: &str = "/api/endpoint/enrol";
/// Routes an agent calls with its token instead of a user session. Each handler takes an
/// [`AgentIdentity`] (extractor, runs [`authenticate`]); `access_control` only lets the exact
/// (method, path) pairs of [`AGENT_ROUTES`] past the session check, and only with a non-empty token.
pub const INGEST_PATHS: [&str; 13] = [
    "/api/endpoint/heartbeat",
    "/api/endpoint/rules",
    "/api/endpoint/scan-results",
    "/api/endpoint/logs",
    "/api/endpoint/fim",
    "/api/endpoint/software",
    crate::endpoint_inventory::INVENTORY_PATH,
    crate::endpoint_inventory::STATUS_PATH,
    crate::endpoint_inventory::POSTURE_PATH,
    crate::host_inventory::agent::NETWORK_PATH,
    // central configuration, token renewal and uninstall (session 20b-conn B)
    crate::endpoint_agent_config::CONFIG_PATH,
    crate::endpoint_agent_config::UNINSTALLED_PATH,
    // active response: the state of the agent's firewall blocks (session 0.3.4)
    crate::endpoint_response::STATE_PATH,
];

/// The only (method, path) pairs an agent may call without a user session. The enrolment needs no
/// token (its handler checks the one-time code); the others need a non-empty token header.
pub const AGENT_ROUTES: [(&str, &str); 16] = [
    ("POST", ENROL_PATH),
    ("POST", "/api/endpoint/heartbeat"),
    ("GET", "/api/endpoint/rules"),
    ("GET", "/api/endpoint/fim-paths"),
    ("POST", "/api/endpoint/scan-results"),
    ("POST", "/api/endpoint/logs"),
    ("POST", "/api/endpoint/fim"),
    ("POST", "/api/endpoint/software"),
    ("POST", crate::endpoint_inventory::INVENTORY_PATH),
    ("POST", crate::endpoint_inventory::STATUS_PATH),
    ("POST", crate::endpoint_inventory::POSTURE_PATH),
    ("POST", crate::host_inventory::agent::NETWORK_PATH),
    // agent updates (session 20b-conn C)
    ("POST", crate::agent_update::CHECK_PATH),
    // central configuration, token renewal and uninstall (session 20b-conn B)
    ("GET", crate::endpoint_agent_config::CONFIG_PATH),
    ("POST", crate::endpoint_agent_config::UNINSTALLED_PATH),
    ("POST", crate::endpoint_response::STATE_PATH),
];

/// One-time enrolment codes live this long.
pub const CODE_TTL_SECS: f64 = 24.0 * 3600.0;
/// Pending codes at most (the oldest go first when an Admin creates more).
pub const MAX_PENDING_CODES: i64 = 20;
/// Registered agents at most (revoked rows count; an Admin deletes them to make room).
pub const MAX_AGENTS: i64 = 2000;
pub const MAX_AGENTS_LITE: i64 = 1000;
/// Enrolment attempts per minute, all sources together (codes are 120 bits: this only keeps the
/// sealed-code comparison cheap under a flood).
const ENROL_ATTEMPTS_PER_MINUTE: u32 = 120;
/// Failed enrolments per source address and minute; one noisy host cannot block the others.
const ENROL_FAILURES_PER_IP: u32 = 5;
/// Source addresses tracked at most (halved under Lite).
const ENROL_IPS_CAP: usize = 4096;
const HOSTNAME_MAX: usize = 64;
const VERSION_MAX: usize = 32;
const TOKEN_MAX: usize = 128;
pub(crate) const TOKEN_PREFIX: &str = "oat_";
/// Rate limiter entries at most (agents x routes); halved under Lite.
const RATE_KEYS_CAP: usize = 16_384;

/// Who called an ingest route. `hostname` is attacker data (cleaned and cut at enrolment).
#[derive(Debug, Clone, PartialEq)]
pub struct AgentIdentity {
    pub agent_id: i64,
    pub hostname: String,
    pub os: &'static str,
}

const TABLE: &str = "
    CREATE TABLE IF NOT EXISTS endpoint_agents (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        hostname TEXT NOT NULL,
        os TEXT NOT NULL,
        token_hash TEXT NOT NULL UNIQUE,
        enrolled_at REAL NOT NULL,
        last_seen REAL,
        revoked INTEGER NOT NULL DEFAULT 0,
        revoked_at REAL,
        revoked_by TEXT,
        enrolled_by TEXT,
        agent_version TEXT NOT NULL DEFAULT '',
        last_ip TEXT NOT NULL DEFAULT '',
        health_json TEXT,
        health_at REAL);
    CREATE TABLE IF NOT EXISTS endpoint_enrol_codes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        code_sealed TEXT NOT NULL,
        os TEXT NOT NULL,
        created_at REAL NOT NULL,
        expires_at REAL NOT NULL,
        created_by TEXT NOT NULL);
";

/// Creates the tables if they are missing (idempotent, cheap).
pub async fn ensure_tables(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::raw_sql(TABLE).execute(pool).await.map(|_| ())
}

pub fn env_enabled() -> bool {
    crate::util_parse::switch_env(ENABLE_ENV, true)
}

async fn setting_enabled(pool: &SqlitePool) -> bool {
    let value: Option<String> = sqlx::query_scalar("SELECT value FROM system_settings WHERE key = ?")
        .bind(ENABLED_KEY)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten();
    value.is_some_and(|v| v.trim() == "true")
}

/// The agents are on: the Admin switched them on and the environment does not force them off.
pub async fn enabled(pool: &SqlitePool) -> bool {
    env_enabled() && setting_enabled(pool).await
}

/// The fixed OS names an agent may declare.
pub fn parse_os(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "windows" => Some("windows"),
        "linux" => Some("linux"),
        "macos" => Some("macos"),
        _ => None,
    }
}

/// Attacker text cut to `max` characters; control characters and invisible format characters
/// (zero-width, byte-order mark, bidirectional overrides: Unicode category Cf, and the variation
/// selectors) removed, so two names that look the same are the same text (security test
/// 2026-11-17, B12).
pub fn clean_text(raw: &str, max: usize) -> String {
    raw.chars().filter(|c| !c.is_control() && !invisible(*c)).take(max).collect::<String>().trim().to_string()
}

fn invisible(c: char) -> bool {
    use unicode_properties::{GeneralCategory, UnicodeGeneralCategory};
    c.general_category() == GeneralCategory::Format || matches!(c, '\u{FE00}'..='\u{FE0F}' | '\u{E0100}'..='\u{E01EF}')
}

/// The form two hostnames are compared in for the "probable duplicate" flag: invisible characters
/// dropped, Unicode NFKC (full-width and other compatibility forms become the plain ones), lower
/// case, every dash-like character a `-`, and the Cyrillic and Greek letters that look like Latin
/// ones read as those (B12: `PC-01` with a Cyrillic `С` or a non-breaking hyphen is still `pc-01`).
pub fn hostname_key(name: &str) -> String {
    use unicode_normalization::UnicodeNormalization;
    let visible: String = name.chars().filter(|c| !c.is_control() && !invisible(*c)).collect();
    visible.nfkc().map(latin_lookalike).flat_map(char::to_lowercase).collect::<String>().trim().to_string()
}

/// The Latin letter (lower case) or `-` a character is mistaken for, else the character itself.
fn latin_lookalike(c: char) -> char {
    match c {
        '\u{2010}'..='\u{2015}' | '\u{2212}' | '\u{FE58}' | '\u{FE63}' | '\u{FF0D}' | '\u{2043}' | '\u{02D7}' => '-',
        // Cyrillic and Greek capitals
        'А' | 'Α' => 'a', 'В' | 'Β' => 'b', 'Е' | 'Ё' | 'Ε' => 'e', 'К' | 'Κ' => 'k', 'М' | 'Μ' => 'm', 'Н' | 'Η' => 'h', 'О' | 'Ο' => 'o',
        'Р' | 'Ρ' => 'p', 'С' | 'Ϲ' => 'c', 'Т' | 'Τ' => 't', 'У' | 'Υ' => 'y', 'Х' | 'Χ' => 'x', 'І' | 'Ι' => 'i', 'Ј' => 'j', 'Ѕ' => 's',
        'Ζ' => 'z', 'Ν' => 'n',
        // Cyrillic
        'а' => 'a', 'в' => 'b', 'е' | 'ё' => 'e', 'к' => 'k', 'м' => 'm', 'н' => 'h', 'о' => 'o', 'р' => 'p', 'с' => 'c', 'т' => 't',
        'у' => 'y', 'х' => 'x', 'і' => 'i', 'ї' => 'i', 'ј' => 'j', 'ѕ' => 's', 'ԁ' => 'd', 'ԛ' => 'q', 'ԝ' => 'w', 'ӏ' => 'l', 'һ' => 'h',
        // Greek
        'α' => 'a', 'β' => 'b', 'ε' => 'e', 'ζ' => 'z', 'η' => 'n', 'ι' => 'i', 'κ' => 'k', 'μ' => 'u', 'ν' => 'v', 'ο' => 'o',
        'ρ' => 'p', 'τ' => 't', 'υ' => 'u', 'χ' => 'x', 'ϲ' => 'c', 'ϳ' => 'j',
        other => other,
    }
}

pub fn hash_token(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

pub fn new_token() -> String {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    format!("{TOKEN_PREFIX}{}", hex::encode(bytes))
}

/// A code an Admin can read out: 24 base32 characters (120 bits) in groups of six.
fn new_code() -> String {
    let mut bytes = [0u8; 15];
    rand::thread_rng().fill_bytes(&mut bytes);
    let plain = data_encoding::BASE32_NOPAD.encode(&bytes);
    plain.as_bytes().chunks(6).map(|c| String::from_utf8_lossy(c).into_owned()).collect::<Vec<_>>().join("-")
}

/// The code as typed: dashes and spaces dropped, upper case, and the digits base32 does not use
/// read as the letters they are mistaken for (0→O, 1→I, 8→B).
pub fn normalize_code(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(64)
        .map(|c| match c.to_ascii_uppercase() {
            '0' => 'O',
            '1' => 'I',
            '8' => 'B',
            other => other,
        })
        .collect()
}

/// The agent's real address: behind a trusted reverse proxy (`OMNIA_TRUSTED_PROXY`, e.g. Caddy on
/// loopback) the last `X-Forwarded-For` entry, from any other peer the peer itself
/// ([`crate::firewall::client_ip`]). A forwarded value that is not an IP address falls back to the peer.
pub fn agent_client_ip(peer: IpAddr, headers: &HeaderMap) -> IpAddr {
    let peer = peer.to_canonical();
    crate::firewall::client_ip(peer, headers).parse::<IpAddr>().map(|ip| ip.to_canonical()).unwrap_or(peer)
}

/// `revoked_by` of an agent replaced by a re-enrolment that presented its token: this prefix and
/// the new agent's id.
pub const REPLACED_PREFIX: &str = "replaced by agent ";

/// The new agent's id when `revoked_by` records a replacement.
pub fn replaced_by(revoked_by: Option<&str>) -> Option<i64> {
    let id = revoked_by?.strip_prefix(REPLACED_PREFIX)?;
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    id.parse().ok()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn refuse(status: StatusCode, key: &'static str) -> Response {
    detail(status, key)
}

/// Whether `access_control` lets a request past the session check: only the exact (method, path)
/// pairs of [`AGENT_ROUTES`]; the enrolment always (its handler checks the code), the ingest routes
/// when a non-empty token header is present (their handlers authenticate it). Any other method on
/// these paths goes through the normal session, role, 2FA and area checks.
pub fn agent_may_call(method: &Method, path: &str, headers: &HeaderMap) -> bool {
    if !AGENT_ROUTES.iter().any(|(m, p)| *p == path && method.as_str() == *m) {
        return false;
    }
    path == ENROL_PATH || headers.get(TOKEN_HEADER).and_then(|v| v.to_str().ok()).is_some_and(|t| !t.trim().is_empty())
}

/// Extractor for the ingest handlers: a handler that takes an `AgentIdentity` cannot run without a
/// valid, non-revoked agent token (it answers 503/401/403 from [`authenticate`] instead).
#[axum::async_trait]
impl FromRequestParts<AppContext> for AgentIdentity {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &AppContext) -> Result<Self, Self::Rejection> {
        authenticate(&state.pool, &parts.headers).await
    }
}

/// Reads `X-Omnia-Agent-Token`, checks its hash, rejects revoked agents, updates last_seen.
/// Errors are ready responses: 503 while the agents are off, 401 for a missing or unknown token,
/// 403 for a revoked agent.
pub async fn authenticate(pool: &SqlitePool, headers: &HeaderMap) -> Result<AgentIdentity, Response> {
    if !enabled(pool).await {
        return Err(refuse(StatusCode::SERVICE_UNAVAILABLE, "endpoint_agents_disabled"));
    }
    let token = headers.get(TOKEN_HEADER).and_then(|v| v.to_str().ok()).map(str::trim).unwrap_or("");
    if token.is_empty() || token.len() > TOKEN_MAX {
        return Err(refuse(StatusCode::UNAUTHORIZED, "agent_token_missing"));
    }
    if let Err(e) = ensure_tables(pool).await {
        tracing::error!("endpoint_agents table not ready: {e}");
        return Err(internal_server_error());
    }
    let row = sqlx::query("SELECT id, hostname, os, revoked FROM endpoint_agents WHERE token_hash = ?")
        .bind(hash_token(token))
        .fetch_optional(pool)
        .await;
    // a renewed token (session 20b-conn B): the pending new one, or the old one in its grace window
    let row = match row {
        Ok(None) => crate::endpoint_agent_config::row_for_renewed_token(pool, &hash_token(token)).await,
        other => other,
    };
    let row = match row {
        Ok(Some(row)) => row,
        Ok(None) => return Err(refuse(StatusCode::UNAUTHORIZED, "agent_token_invalid")),
        Err(e) => {
            tracing::error!("endpoint agent lookup failed: {e}");
            return Err(internal_server_error());
        }
    };
    if row.get::<i64, _>("revoked") != 0 {
        return Err(refuse(StatusCode::FORBIDDEN, "agent_revoked"));
    }
    let agent_id: i64 = row.get("id");
    let Some(os) = parse_os(&row.get::<String, _>("os")) else {
        return Err(refuse(StatusCode::FORBIDDEN, "agent_revoked"));
    };
    if let Err(e) = sqlx::query("UPDATE endpoint_agents SET last_seen = ? WHERE id = ?").bind(now_secs()).bind(agent_id).execute(pool).await {
        tracing::warn!("endpoint agent {agent_id}: last_seen not updated: {e}");
    }
    Ok(AgentIdentity { agent_id, hostname: row.get("hostname"), os })
}

/// The id of the active (not revoked) agent whose token is in `X-Omnia-Agent-Token`, or `None`
/// (no header, unknown token, agents off, table missing). Read only: no `last_seen` update, no
/// table created. The server area uses it to link a remote server's telemetry to its inventory.
pub async fn active_agent_id(pool: &SqlitePool, headers: &HeaderMap) -> Option<i64> {
    let token = headers.get(TOKEN_HEADER).and_then(|v| v.to_str().ok()).map(str::trim).unwrap_or("");
    if token.is_empty() || token.len() > TOKEN_MAX || !enabled(pool).await {
        return None;
    }
    sqlx::query_scalar("SELECT id FROM endpoint_agents WHERE token_hash = ? AND revoked = 0")
        .bind(hash_token(token))
        .fetch_optional(pool)
        .await
        .ok()
        .flatten()
}

/// Fixed-window request counter per (agent, route), shared by every ingest route.
struct RateLimiter {
    windows: HashMap<(i64, &'static str), (u64, u32)>,
}

static RATES: Mutex<Option<RateLimiter>> = Mutex::new(None);

fn minute_now() -> u64 {
    (now_secs() / 60.0) as u64
}

/// Whether agent `agent_id` may make one more `route` request this minute (at most `per_minute`).
/// The table is capped (`lite` halves it): stale windows go first; when every entry is current a
/// new key is refused rather than growing the table.
pub fn rate_allows(agent_id: i64, route: &'static str, per_minute: u32, lite: bool) -> bool {
    rate_allows_at(agent_id, route, per_minute, lite, minute_now())
}

fn rate_allows_at(agent_id: i64, route: &'static str, per_minute: u32, lite: bool, minute: u64) -> bool {
    let cap = if lite { RATE_KEYS_CAP / 2 } else { RATE_KEYS_CAP };
    let mut guard = RATES.lock().unwrap_or_else(|p| p.into_inner());
    let limiter = guard.get_or_insert_with(|| RateLimiter { windows: HashMap::new() });
    let key = (agent_id, route);
    if !limiter.windows.contains_key(&key) && limiter.windows.len() >= cap {
        limiter.windows.retain(|_, (window, _)| *window == minute);
        if limiter.windows.len() >= cap {
            return false;
        }
    }
    let entry = limiter.windows.entry(key).or_insert((minute, 0));
    if entry.0 != minute {
        *entry = (minute, 0);
    }
    if entry.1 >= per_minute {
        return false;
    }
    entry.1 += 1;
    true
}

/// Enrolment attempts this minute, all sources together.
static ENROL_WINDOW: Mutex<(u64, u32)> = Mutex::new((0, 0));

fn enrol_attempt_allowed() -> bool {
    let minute = minute_now();
    let mut window = ENROL_WINDOW.lock().unwrap_or_else(|p| p.into_inner());
    if window.0 != minute {
        *window = (minute, 0);
    }
    window.1 += 1;
    window.1 <= ENROL_ATTEMPTS_PER_MINUTE
}

/// Failed enrolments this minute per source address.
static ENROL_FAILURES: Mutex<Option<HashMap<IpAddr, (u64, u32)>>> = Mutex::new(None);

fn enrol_ip_blocked_at(ip: IpAddr, minute: u64) -> bool {
    let guard = ENROL_FAILURES.lock().unwrap_or_else(|p| p.into_inner());
    guard.as_ref().and_then(|m| m.get(&ip)).is_some_and(|(w, n)| *w == minute && *n >= ENROL_FAILURES_PER_IP)
}

fn record_enrol_failure_at(ip: IpAddr, lite: bool, minute: u64) {
    let cap = if lite { ENROL_IPS_CAP / 2 } else { ENROL_IPS_CAP };
    let mut guard = ENROL_FAILURES.lock().unwrap_or_else(|p| p.into_inner());
    let map = guard.get_or_insert_with(HashMap::new);
    if !map.contains_key(&ip) && map.len() >= cap {
        map.retain(|_, (w, _)| *w == minute);
        if map.len() >= cap {
            // table full of current offenders: the global cap still applies
            return;
        }
    }
    let entry = map.entry(ip).or_insert((minute, 0));
    if entry.0 != minute {
        *entry = (minute, 0);
    }
    entry.1 = entry.1.saturating_add(1);
}

pub fn max_agents(lite: bool) -> i64 {
    if lite {
        MAX_AGENTS_LITE
    } else {
        MAX_AGENTS
    }
}

async fn settings_json(ctx: &AppContext) -> Value {
    json!({
        "enabled": setting_enabled(&ctx.pool).await,
        "env_enabled": env_enabled(),
        "active": enabled(&ctx.pool).await,
        "max_agents": max_agents(ctx.settings.lite),
        "code_ttl_secs": CODE_TTL_SECS,
    })
}

/// `GET /api/endpoint/settings`
pub async fn get_settings(State(ctx): State<AppContext>) -> Response {
    Json(settings_json(&ctx).await).into_response()
}

/// `PUT /api/endpoint/settings` (Admin): `{"enabled": bool}`.
pub async fn put_settings(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    let Some(enabled) = serde_json::from_slice::<Value>(&body).ok().and_then(|v| v.get("enabled").and_then(Value::as_bool)) else {
        return detail(StatusCode::BAD_REQUEST, "enabled must be true or false");
    };
    let saved = sqlx::query("INSERT INTO system_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
        .bind(ENABLED_KEY)
        .bind(enabled.to_string())
        .execute(&ctx.pool)
        .await;
    if let Err(e) = saved {
        tracing::error!("{ENABLED_KEY} not saved: {e}");
        return internal_server_error();
    }
    let user = current_user(&ctx, peer, &headers, "/api/endpoint/settings").await;
    tracing::info!("endpoint agents switched {} by {user}", if enabled { "on" } else { "off" });
    Json(settings_json(&ctx).await).into_response()
}

async fn purge_expired_codes(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM endpoint_enrol_codes WHERE expires_at < ?").bind(now_secs()).execute(pool).await.map(|_| ())
}

async fn agent_rows(pool: &SqlitePool) -> Result<Vec<Value>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT id, hostname, os, enrolled_at, last_seen, revoked, revoked_at, revoked_by, enrolled_by, agent_version, last_ip, health_json, health_at \
         FROM endpoint_agents ORDER BY revoked, hostname COLLATE NOCASE, id",
    )
    .fetch_all(pool)
    .await?;
    let mut agents: Vec<Value> = rows.iter().map(|r| Value::Object(crate::db_json::row_to_object(r))).map(|mut v| {
        v["revoked"] = json!(v["revoked"].as_i64().unwrap_or(0) != 0);
        v["replaced_by"] = json!(if v["revoked"] == json!(true) { replaced_by(v["revoked_by"].as_str()) } else { None });
        v["health"] = v["health_json"].as_str().and_then(|h| serde_json::from_str(h).ok()).unwrap_or(Value::Null);
        if let Some(obj) = v.as_object_mut() {
            obj.remove("health_json");
        }
        v
    }).collect();
    add_possible_duplicates(&mut agents);
    Ok(agents)
}

/// Adds to each agent `possible_duplicates`: the ids of the other active agents with the same
/// hostname (ASCII case ignored) and OS (empty for a revoked agent). See [`same_name_agents`].
fn add_possible_duplicates(agents: &mut [Value]) {
    let key = |a: &Value| (a["hostname"].as_str().unwrap_or("").to_ascii_lowercase(), a["os"].as_str().unwrap_or("").to_string());
    let mut active: HashMap<(String, String), Vec<i64>> = HashMap::new();
    for agent in agents.iter().filter(|a| a["revoked"] != json!(true)) {
        if let Some(id) = agent["id"].as_i64() {
            active.entry(key(agent)).or_default().push(id);
        }
    }
    for agent in agents.iter_mut() {
        let id = agent["id"].as_i64();
        let others: Vec<i64> = if agent["revoked"] == json!(true) {
            Vec::new()
        } else {
            active.get(&key(agent)).map(|ids| ids.iter().copied().filter(|other| Some(*other) != id).collect()).unwrap_or_default()
        };
        agent["possible_duplicates"] = json!(others);
    }
}

/// Adds to each agent row `connection` (online/stale/offline from `last_seen`), `os_family` (the
/// inventory's, else the enrolled OS), `posture_worst` (null without posture) and
/// `uninstall_requested_at` (an uninstall at next contact still waiting for the agent, else null).
async fn add_connection_and_posture(pool: &SqlitePool, agents: &mut [Value]) -> Result<(), sqlx::Error> {
    let extras = crate::endpoint_inventory::agent_extras(pool).await?;
    let uninstalls = crate::endpoint_agent_config::pending_uninstalls(pool).await?;
    let now = now_secs();
    for agent in agents.iter_mut() {
        let (family, worst) = agent["id"].as_i64().and_then(|id| extras.get(&id).cloned()).unwrap_or_default();
        agent["connection"] = json!(crate::endpoint_inventory::connection(agent["last_seen"].as_f64(), now));
        agent["os_family"] = json!(family.unwrap_or_else(|| agent["os"].as_str().unwrap_or("").to_string()));
        agent["posture_worst"] = json!(worst);
        agent["uninstall_requested_at"] = json!(agent["id"].as_i64().and_then(|id| uninstalls.get(&id).copied()));
    }
    Ok(())
}

/// `GET /api/endpoint/agents`: every agent (never a token or a code) and the pending codes' count.
pub async fn list_agents(State(ctx): State<AppContext>) -> Response {
    let result = async {
        ensure_tables(&ctx.pool).await?;
        purge_expired_codes(&ctx.pool).await?;
        let mut agents = agent_rows(&ctx.pool).await?;
        add_connection_and_posture(&ctx.pool, &mut agents).await?;
        crate::endpoint_groups::add_to_agents(&ctx.pool, &mut agents).await?;
        let pending: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM endpoint_enrol_codes").fetch_one(&ctx.pool).await?;
        Ok::<_, sqlx::Error>((agents, pending))
    }
    .await;
    match result {
        Ok((agents, pending)) => Json(json!({
            "status": "success",
            "settings": settings_json(&ctx).await,
            "count": agents.len(),
            "agents": agents,
            "pending_codes": pending,
        }))
        .into_response(),
        Err(e) => {
            tracing::error!("endpoint agents not readable: {e}");
            internal_server_error()
        }
    }
}

/// This server's LAN IPv4 address as other devices most likely reach it (the one the "Prepare a PC"
/// panel offers), None when not detected or not usable from another machine.
pub fn lan_ipv4() -> Option<String> {
    crate::net_probe::local_ip_and_subnet()
        .0
        .filter(|ip| ip.parse::<std::net::Ipv4Addr>().is_ok_and(|a| !a.is_loopback() && !a.is_unspecified() && !a.is_link_local() && !a.is_broadcast()))
}

/// `POST /api/endpoint/agents/enrolment-codes` (Admin): `{"os": "windows"|"linux"|"macos"}` → the code,
/// shown once, and `server_ip` ([`lan_ipv4`], null when unknown): the page puts it in the install
/// command instead of a `.local` or single-label name other devices often cannot resolve.
pub async fn create_code(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    let os = serde_json::from_slice::<Value>(&body).ok().and_then(|v| v.get("os").and_then(Value::as_str).and_then(parse_os));
    let Some(os) = os else {
        return detail(StatusCode::BAD_REQUEST, "os must be windows, linux or macos");
    };
    let user = current_user(&ctx, peer, &headers, "/api/endpoint/agents/enrolment-codes").await;
    let code = new_code();
    let now = now_secs();
    let result = async {
        ensure_tables(&ctx.pool).await?;
        purge_expired_codes(&ctx.pool).await?;
        sqlx::query("INSERT INTO endpoint_enrol_codes (code_sealed, os, created_at, expires_at, created_by) VALUES (?, ?, ?, ?, ?)")
            .bind(crate::secret_box::seal(&normalize_code(&code)))
            .bind(os)
            .bind(now)
            .bind(now + CODE_TTL_SECS)
            .bind(&user)
            .execute(&ctx.pool)
            .await?;
        // the oldest pending codes go when there are too many
        sqlx::query("DELETE FROM endpoint_enrol_codes WHERE id NOT IN (SELECT id FROM endpoint_enrol_codes ORDER BY id DESC LIMIT ?)")
            .bind(MAX_PENDING_CODES)
            .execute(&ctx.pool)
            .await?;
        Ok::<_, sqlx::Error>(())
    }
    .await;
    if let Err(e) = result {
        tracing::error!("enrolment code not stored: {e}");
        return internal_server_error();
    }
    tracing::info!("endpoint enrolment code ({os}) created by {user}");
    Json(json!({ "status": "success", "code": code, "os": os, "expires_at": now + CODE_TTL_SECS, "server_ip": lan_ipv4() })).into_response()
}

/// `POST /api/endpoint/agents/:id/revoke` (Admin): the token stops working at once.
pub async fn revoke(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let id = match crate::util_parse::int_path("agent_id", id) {
        Ok(id) => id,
        Err(response) => return response,
    };
    let user = current_user(&ctx, peer, &headers, "/api/endpoint/agents").await;
    let result = async {
        ensure_tables(&ctx.pool).await?;
        sqlx::query("UPDATE endpoint_agents SET revoked = 1, revoked_at = ?, revoked_by = ? WHERE id = ? AND revoked = 0")
            .bind(now_secs())
            .bind(&user)
            .bind(id)
            .execute(&ctx.pool)
            .await
    }
    .await;
    match result {
        Ok(done) if done.rows_affected() == 1 => {
            tracing::info!("endpoint agent {id} revoked by {user}");
            crate::server_history::agent_retired(&ctx.pool, id).await;
            Json(json!({ "status": "success", "id": id, "revoked": true })).into_response()
        }
        Ok(_) => detail(StatusCode::NOT_FOUND, "agent_not_found"),
        Err(e) => {
            tracing::error!("endpoint agent {id} not revoked: {e}");
            internal_server_error()
        }
    }
}

/// `DELETE /api/endpoint/agents/:id` (Admin): only a revoked agent's row is removed.
pub async fn delete_agent(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let id = match crate::util_parse::int_path("agent_id", id) {
        Ok(id) => id,
        Err(response) => return response,
    };
    let user = current_user(&ctx, peer, &headers, "/api/endpoint/agents").await;
    let result = async {
        ensure_tables(&ctx.pool).await?;
        let done = sqlx::query("DELETE FROM endpoint_agents WHERE id = ? AND revoked = 1").bind(id).execute(&ctx.pool).await?;
        // its inventory, status samples, posture, server history (samples, uptime, alerts), network
        // snapshot, update history and configuration go with it (scan hits and logs keep their copy)
        if done.rows_affected() == 1 {
            crate::endpoint_inventory::delete_history(&ctx.pool, id).await?;
            crate::host_inventory::agent::delete_snapshot(&ctx.pool, id).await?;
            crate::agent_update::delete_history(&ctx.pool, id).await?;
            crate::endpoint_agent_config::delete_for_agent(&ctx.pool, id).await?;
            crate::endpoint_groups::forget_agent(&ctx.pool, id).await?;
        }
        Ok::<_, sqlx::Error>(done)
    }
    .await;
    match result {
        Ok(done) if done.rows_affected() == 1 => {
            tracing::info!("endpoint agent {id} deleted by {user}");
            Json(json!({ "status": "success", "id": id })).into_response()
        }
        Ok(_) => detail(StatusCode::CONFLICT, "agent_not_revoked"),
        Err(e) => {
            tracing::error!("endpoint agent {id} not deleted: {e}");
            internal_server_error()
        }
    }
}

/// The pending code matching `typed` (sealed codes are opened one by one), consumed on a match:
/// its OS and the Admin who created it (recorded as `enrolled_by`).
async fn take_code(pool: &SqlitePool, typed: &str) -> Result<Option<(&'static str, String)>, sqlx::Error> {
    purge_expired_codes(pool).await?;
    let rows = sqlx::query("SELECT id, code_sealed, os, created_by FROM endpoint_enrol_codes ORDER BY id").fetch_all(pool).await?;
    for row in rows {
        let Ok(stored) = crate::secret_box::open(&row.get::<String, _>("code_sealed")) else { continue };
        if constant_time_eq(stored.as_bytes(), typed.as_bytes()) {
            let deleted = sqlx::query("DELETE FROM endpoint_enrol_codes WHERE id = ?").bind(row.get::<i64, _>("id")).execute(pool).await?;
            // two agents racing with one code: only the one that deleted it enrols
            if deleted.rows_affected() == 1 {
                let created_by = row.try_get::<Option<String>, _>("created_by").ok().flatten().unwrap_or_default();
                return Ok(parse_os(&row.get::<String, _>("os")).map(|os| (os, created_by)));
            }
        }
    }
    Ok(None)
}

/// `POST /api/endpoint/enrol` (no session): `{"code", "hostname", "os", "version"?, "previous_token"?}`
/// → the agent's id and token, returned only here. The code is the only authorisation;
/// `previous_token` (the token a re-installed agent still held) only names the agent it replaces
/// ([`replace_proved`]); an unknown or revoked one is ignored. Nothing else is ever revoked:
/// `possible_duplicate_of` lists the active agents that already have this hostname and OS.
pub async fn enrol(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    if !enabled(&ctx.pool).await {
        return refuse(StatusCode::SERVICE_UNAVAILABLE, "endpoint_agents_disabled");
    }
    // failures are counted per real client: behind the proxy every peer is 127.0.0.1. The source's
    // own limit comes first and a malformed request is one of its failures, so one source cannot
    // use up the global quota of everyone (security test 2026-11-17, B11)
    let source = agent_client_ip(peer.ip(), &headers);
    let lite = ctx.settings.lite;
    if enrol_ip_blocked_at(source, minute_now()) {
        return refuse(StatusCode::TOO_MANY_REQUESTS, "too_many_enrolments");
    }
    let malformed = |message: &str| {
        record_enrol_failure_at(source, lite, minute_now());
        detail(StatusCode::BAD_REQUEST, message)
    };
    let Ok(Value::Object(input)) = serde_json::from_slice::<Value>(&body) else {
        return malformed("body must be a JSON object");
    };
    let text = |key: &str| input.get(key).and_then(Value::as_str).unwrap_or("");
    let code = normalize_code(text("code"));
    let hostname = clean_text(text("hostname"), HOSTNAME_MAX);
    let version = clean_text(text("version"), VERSION_MAX);
    let previous_hash = Some(text("previous_token").trim()).filter(|t| !t.is_empty() && t.len() <= TOKEN_MAX).map(hash_token);
    let Some(os) = parse_os(text("os")) else {
        return malformed("os must be windows, linux or macos");
    };
    if code.is_empty() || hostname.is_empty() {
        return malformed("code and hostname are required");
    }
    // the global quota guards the sealed-code comparison: only well-formed requests reach it
    if !enrol_attempt_allowed() {
        return refuse(StatusCode::TOO_MANY_REQUESTS, "too_many_enrolments");
    }
    let result = async {
        ensure_tables(&ctx.pool).await?;
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM endpoint_agents").fetch_one(&ctx.pool).await?;
        if count >= max_agents(lite) {
            return Ok(Err(refuse(StatusCode::CONFLICT, "too_many_agents")));
        }
        let Some((code_os, created_by)) = take_code(&ctx.pool, &code).await? else {
            record_enrol_failure_at(source, lite, minute_now());
            return Ok(Err(refuse(StatusCode::UNAUTHORIZED, "enrolment_code_invalid")));
        };
        if code_os != os {
            record_enrol_failure_at(source, lite, minute_now());
            return Ok(Err(refuse(StatusCode::BAD_REQUEST, "enrolment_code_other_os")));
        }
        if previous_hash.is_some() {
            crate::endpoint_agent_config::ensure_tables(&ctx.pool).await?;
        }
        let token = new_token();
        let now = now_secs();
        let mut tx = ctx.pool.begin().await?;
        let id = sqlx::query(
            "INSERT INTO endpoint_agents (hostname, os, token_hash, enrolled_at, last_seen, revoked, enrolled_by, agent_version, last_ip) \
             VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?)",
        )
        .bind(&hostname)
        .bind(os)
        .bind(hash_token(&token))
        .bind(now)
        .bind(now)
        .bind(&created_by)
        .bind(&version)
        .bind(source.to_string())
        .execute(&mut *tx)
        .await?
        .last_insert_rowid();
        let proved = match &previous_hash {
            Some(hash) => replace_proved(&mut tx, id, hash, os, now).await?,
            None => None,
        };
        let duplicates = same_name_agents(&mut tx, id, &hostname, os).await?;
        tx.commit().await?;
        Ok::<_, sqlx::Error>(Ok((id, token, duplicates, proved)))
    }
    .await;
    match result {
        Ok(Ok((id, token, duplicates, proved))) => {
            tracing::info!("endpoint agent {id} ({os}) enrolled from {source}");
            if let Some((old, copied)) = proved {
                crate::server_history::agent_retired(&ctx.pool, old).await;
                let config = if copied { "its own configuration was copied to the new agent" } else { "it had no configuration of its own" };
                let details = format!("endpoint agent {old} replaced by agent {id} ({hostname}): the re-installed PC presented the earlier agent's token; {config}, its history stays under agent {old}");
                tracing::info!("{details}");
                crate::audit_chain::record(&ctx.pool, &format!("agent {id}"), &source.to_string(), "endpoint_agent_replaced", &details).await;
            }
            if let (Some(hash), None) = (&previous_hash, &proved) {
                // the re-installed PC presented a token no active agent of this OS holds (revoked, of
                // another OS, or never Omnia's): named by its hash prefix, as the agent prints it
                tracing::warn!("endpoint agent {id} ({os}): the earlier token presented (sha256 {}…) matched no active agent", &hash[..12]);
            }
            if !duplicates.is_empty() {
                // no proof, nothing revoked (security test 2026-11-16, M2): an Admin decides
                let details = format!("endpoint agent {id} ({hostname}, {os}) enrolled without the earlier agent's token while active agent(s) {duplicates:?} have the same name: probable duplicate, nothing revoked");
                tracing::warn!("{details}");
                crate::audit_chain::record(&ctx.pool, &format!("agent {id}"), &source.to_string(), "endpoint_agent_possible_duplicate", &details).await;
            }
            Json(json!({
                "status": "success",
                "agent_id": id,
                "token": token,
                "replaced_agent": proved.map(|(old, _)| old),
                "previous_token_matched": previous_hash.as_ref().map(|_| proved.is_some()),
                "possible_duplicate_of": duplicates,
            }))
            .into_response()
        }
        Ok(Err(response)) => response,
        Err(e) => {
            tracing::error!("endpoint enrolment failed: {e}");
            internal_server_error()
        }
    }
}

/// A re-enrolment that proves which agent it replaces: `previous_hash` is the hash of the token the
/// re-installed PC still held. The matching active agent of the same OS (by its token, a pending
/// renewed one or the old one in its grace window; never by hostname) is revoked with `revoked_by`
/// naming the new agent, and its own configuration override is copied to the new agent; its
/// history (inventory, posture, results) stays under its id. Returns the replaced agent's id and
/// whether a configuration was copied; `None` when no active agent holds that token.
async fn replace_proved(tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>, new_id: i64, previous_hash: &str, os: &str, now: f64) -> Result<Option<(i64, bool)>, sqlx::Error> {
    let old: Option<i64> = sqlx::query_scalar(
        "SELECT id FROM endpoint_agents WHERE id <> ? AND revoked = 0 AND os = ? AND (token_hash = ? OR id IN \
         (SELECT agent_id FROM endpoint_agent_actions WHERE new_token_hash = ? OR (old_token_hash = ? AND old_valid_until > ?))) LIMIT 1",
    )
    .bind(new_id)
    .bind(os)
    .bind(previous_hash)
    .bind(previous_hash)
    .bind(previous_hash)
    .bind(now)
    .fetch_optional(&mut **tx)
    .await?;
    let Some(old) = old else { return Ok(None) };
    sqlx::query("UPDATE endpoint_agents SET revoked = 1, revoked_at = ?, revoked_by = ? WHERE id = ? AND revoked = 0")
        .bind(now)
        .bind(format!("{REPLACED_PREFIX}{new_id}"))
        .bind(old)
        .execute(&mut **tx)
        .await?;
    let copied = sqlx::query(
        "INSERT INTO endpoint_agent_settings (agent_id, settings_json, updated_at, updated_by) \
         SELECT ?, settings_json, updated_at, updated_by FROM endpoint_agent_settings WHERE agent_id = ?",
    )
    .bind(new_id)
    .bind(old)
    .execute(&mut **tx)
    .await?;
    Ok(Some((old, copied.rows_affected() == 1)))
}

/// The other active agents with the same hostname (compared as [`hostname_key`]) and OS as agent
/// `new_id`: probable duplicates. A re-enrolment without the earlier agent's token never revokes
/// them (a valid code and a hostname prove nothing, security test 2026-11-16, M2); the list flags
/// them and an Admin revokes the wrong one. At most `MAX_AGENTS` rows are read.
async fn same_name_agents(tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>, new_id: i64, hostname: &str, os: &str) -> Result<Vec<i64>, sqlx::Error> {
    let key = hostname_key(hostname);
    let rows: Vec<(i64, String)> = sqlx::query_as("SELECT id, hostname FROM endpoint_agents WHERE id <> ? AND revoked = 0 AND os = ? ORDER BY id")
        .bind(new_id)
        .bind(os)
        .fetch_all(&mut **tx)
        .await?;
    Ok(rows.into_iter().filter(|(_, name)| hostname_key(name) == key).map(|(id, _)| id).collect())
}

/// Heartbeats per agent and minute.
const HEARTBEATS_PER_MINUTE: u32 = 12;
const HEARTBEAT_MAX_BYTES: usize = 16 * 1024;

/// The fixed error codes an agent may report as its last error (anything else becomes "other").
pub const AGENT_ERRORS: [&str; 12] = [
    "none",
    "server_unreachable",
    "token_rejected",
    "bundle_signature_invalid",
    "bundle_downgrade_refused",
    "bundle_download_failed",
    "scan_failed",
    "eventlog_failed",
    "software_failed",
    "queue_full",
    "certificate_refused",
    "other",
];
/// The bundle states an agent may report.
pub const BUNDLE_STATES: [&str; 4] = ["valid", "missing", "signature_invalid", "outdated"];

fn pick(raw: Option<&Value>, allowed: &[&'static str], fallback: &'static str) -> &'static str {
    let text = raw.and_then(Value::as_str).unwrap_or("");
    allowed.iter().find(|a| **a == text).copied().unwrap_or(fallback)
}

fn number(raw: Option<&Value>, max: f64) -> Value {
    match raw.and_then(Value::as_f64).filter(|n| n.is_finite() && *n >= 0.0) {
        Some(n) => json!((n.min(max) * 10.0).round() / 10.0),
        None => Value::Null,
    }
}

/// The health an agent reports, reduced to fixed fields: numbers clamped, codes from fixed lists,
/// the bundle version cut (it is shown, never used to decide).
pub fn clean_health(input: &Value) -> Value {
    let h = input.get("health").unwrap_or(&Value::Null);
    json!({
        "version": clean_text(input.get("version").and_then(Value::as_str).unwrap_or(""), VERSION_MAX),
        "bundle_version": clean_text(h.get("bundle_version").and_then(Value::as_str).unwrap_or(""), 64),
        "bundle_status": pick(h.get("bundle_status"), &BUNDLE_STATES, "missing"),
        "ram_mb": number(h.get("ram_mb"), 1_000_000.0),
        "cpu_percent": number(h.get("cpu_percent"), 100.0 * 1024.0),
        "queue_len": number(h.get("queue_len"), 1e9),
        "queue_dropped": number(h.get("queue_dropped"), 1e12),
        "last_error": pick(h.get("last_error"), &AGENT_ERRORS, "other"),
        "uptime_secs": number(h.get("uptime_secs"), 1e10),
    })
}

/// `POST /api/endpoint/heartbeat` (agent token): `{"version", "health": {...}}` → server time and
/// the hints `config_pending` / `update_pending` (the agent then fetches at once).
/// The health (versions, bundle signature status, RAM, CPU, queue, last error code) is stored and
/// shown on the agent's row, so problems on a PC are visible from the server.
pub async fn heartbeat(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, agent: AgentIdentity, body: Bytes) -> Response {
    if !rate_allows(agent.agent_id, "heartbeat", HEARTBEATS_PER_MINUTE, ctx.settings.lite) {
        return refuse(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    }
    if body.len() > HEARTBEAT_MAX_BYTES {
        return refuse(StatusCode::PAYLOAD_TOO_LARGE, "body_too_large");
    }
    let input = serde_json::from_slice::<Value>(&body).unwrap_or(Value::Null);
    let health = clean_health(&input);
    let version = health["version"].as_str().filter(|v| !v.is_empty()).map(str::to_string);
    let update = sqlx::query("UPDATE endpoint_agents SET agent_version = COALESCE(?, agent_version), last_ip = ?, health_json = ?, health_at = ? WHERE id = ?")
        .bind(version)
        .bind(agent_client_ip(peer.ip(), &headers).to_string())
        .bind(health.to_string())
        .bind(now_secs())
        .bind(agent.agent_id)
        .execute(&ctx.pool)
        .await;
    if let Err(e) = update {
        tracing::warn!("endpoint agent {}: heartbeat not stored: {e}", agent.agent_id);
    }
    // hints: something waits for the agent, so it fetches now instead of at its next schedule
    let config_pending = crate::endpoint_agent_config::config_pending(&ctx.pool, agent.agent_id).await;
    let update_pending = crate::agent_update::update_pending(&ctx.pool, agent.agent_id).await;
    Json(json!({ "status": "success", "agent_id": agent.agent_id, "server_time": now_secs(), "config_pending": config_pending, "update_pending": update_pending })).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_grouped_and_normalise_back() {
        let code = new_code();
        assert_eq!(code.len(), 24 + 3);
        assert_eq!(code.matches('-').count(), 3);
        let typed = format!(" {} ", code.to_lowercase().replace('-', " - "));
        assert_eq!(normalize_code(&typed), code.replace('-', ""));
    }

    #[test]
    fn codes_accept_the_digits_mistaken_for_letters() {
        assert_eq!(normalize_code("0o1i-8b"), "OOIIBB");
        assert_eq!(normalize_code("abcdef-ghij27"), "ABCDEFGHIJ27", "base32 digits 2-7 stay");
        let code = new_code().replace('-', "");
        let typed = code.replace('O', "0").replace('I', "1").replace('B', "8");
        assert_eq!(normalize_code(&typed), code);
        assert_eq!(normalize_code(&typed).len(), 24);
    }

    #[test]
    fn without_a_trusted_proxy_the_client_address_is_the_peer() {
        // the lib tests never configure OMNIA_TRUSTED_PROXY; with one: tests/s20o_g3_client_ip.rs
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", "192.168.50.40, 10.0.0.1".parse().unwrap());
        let loopback: IpAddr = "127.0.0.1".parse().unwrap();
        let lan: IpAddr = "192.168.50.9".parse().unwrap();
        assert_eq!(agent_client_ip(loopback, &headers), loopback, "a local process is not a proxy");
        assert_eq!(agent_client_ip("::ffff:127.0.0.1".parse().unwrap(), &headers), loopback);
        assert_eq!(agent_client_ip(lan, &headers), lan, "a LAN peer cannot claim another address");
    }

    #[test]
    fn replaced_by_is_read_only_from_the_exact_text() {
        assert_eq!(replaced_by(Some("replaced by agent 12")), Some(12));
        assert_eq!(replaced_by(Some("admin")), None);
        assert_eq!(replaced_by(Some("replaced by agent ")), None);
        assert_eq!(replaced_by(Some("replaced by agent -3")), None);
        assert_eq!(replaced_by(Some("replaced by agent 12 x")), None);
        assert_eq!(replaced_by(None), None);
    }

    #[test]
    fn tokens_are_long_random_and_hashed() {
        let a = new_token();
        let b = new_token();
        assert_ne!(a, b);
        assert!(a.starts_with(TOKEN_PREFIX) && a.len() == TOKEN_PREFIX.len() + 64);
        assert_eq!(hash_token(&a).len(), 64);
        assert_ne!(hash_token(&a), a);
    }

    #[test]
    fn os_and_text_from_the_agent_are_fixed_or_cut() {
        assert_eq!(parse_os(" Windows "), Some("windows"));
        assert_eq!(parse_os("linux"), Some("linux"));
        assert_eq!(parse_os("macos"), Some("macos"));
        assert_eq!(parse_os("darwin"), None);
        assert_eq!(clean_text("pc\u{1b}[31m-01\n", 64), "pc[31m-01");
        assert_eq!(clean_text(&"x".repeat(500), HOSTNAME_MAX).len(), HOSTNAME_MAX);
    }

    #[test]
    fn lookalike_hostnames_are_the_same_name() {
        // security test 2026-11-17, B12: the reproductions
        for lookalike in ["PC-01\u{200B}", "\u{FEFF}PC-01", "PC\u{202E}-01", "P\u{0421}-01", "PC\u{2011}01", "\u{0420}\u{0421}-01", "ＰＣ－０１", "pc-01", " PC-01 ", "PC-0\u{FE0F}1"] {
            assert_eq!(hostname_key(lookalike), "pc-01", "{lookalike:?}");
        }
        assert_eq!(hostname_key("Ηost-Α"), "host-a");
        for different in ["PC-02", "PC01", "PC-01a", "Büro-PC"] {
            assert_ne!(hostname_key(different), "pc-01", "{different}");
        }
        assert_eq!(hostname_key("Büro-PC"), "büro-pc", "letters of other alphabets stay");
        // the stored name loses the invisible characters too
        assert_eq!(clean_text("PC\u{202E}-01\u{200B}\u{FEFF}\u{2066}", HOSTNAME_MAX), "PC-01");
    }

    #[test]
    fn only_agent_routes_skip_the_session_check() {
        let mut with_token = HeaderMap::new();
        with_token.insert(TOKEN_HEADER, "oat_x".parse().unwrap());
        let mut blank = HeaderMap::new();
        blank.insert(TOKEN_HEADER, "  ".parse().unwrap());
        assert!(agent_may_call(&Method::POST, ENROL_PATH, &HeaderMap::new()));
        assert!(agent_may_call(&Method::POST, "/api/endpoint/heartbeat", &with_token));
        assert!(agent_may_call(&Method::GET, "/api/endpoint/rules", &with_token));
        assert!(!agent_may_call(&Method::POST, "/api/endpoint/heartbeat", &HeaderMap::new()));
        assert!(!agent_may_call(&Method::POST, "/api/endpoint/heartbeat", &blank));
        assert!(!agent_may_call(&Method::GET, "/api/endpoint/agents", &with_token));
        assert!(!agent_may_call(&Method::PUT, "/api/endpoint/settings", &with_token));
        // any other method on the agent paths still needs a session
        for path in INGEST_PATHS.iter().chain([ENROL_PATH].iter()) {
            for method in [Method::GET, Method::PUT, Method::DELETE, Method::PATCH, Method::POST] {
                let allowed = AGENT_ROUTES.iter().any(|(m, p)| p == path && *m == method.as_str());
                assert_eq!(agent_may_call(&method, path, &with_token), allowed, "{method} {path}");
            }
        }
        assert!(!agent_may_call(&Method::GET, ENROL_PATH, &HeaderMap::new()));
        assert!(!agent_may_call(&Method::DELETE, "/api/endpoint/rules", &with_token));
    }

    #[test]
    fn enrolment_failures_are_counted_per_address() {
        let noisy: IpAddr = "10.200.0.1".parse().unwrap();
        let other: IpAddr = "10.200.0.2".parse().unwrap();
        let minute = 42_000_000;
        for _ in 0..ENROL_FAILURES_PER_IP {
            assert!(!enrol_ip_blocked_at(noisy, minute));
            record_enrol_failure_at(noisy, false, minute);
        }
        assert!(enrol_ip_blocked_at(noisy, minute));
        assert!(!enrol_ip_blocked_at(other, minute));
        assert!(!enrol_ip_blocked_at(noisy, minute + 1), "a new minute starts clean");
    }

    #[test]
    fn health_is_reduced_to_fixed_fields() {
        let input = json!({ "version": "0.1.0\u{1b}", "health": { "bundle_version": "<b>v1</b>", "bundle_status": "valid",
            "ram_mb": 12.34, "cpu_percent": -5, "queue_len": 3, "last_error": "rm -rf", "extra": "x" } });
        let h = clean_health(&input);
        assert_eq!(h["version"], json!("0.1.0"));
        assert_eq!(h["bundle_status"], json!("valid"));
        assert_eq!(h["ram_mb"], json!(12.3));
        assert_eq!(h["cpu_percent"], Value::Null);
        assert_eq!(h["last_error"], json!("other"));
        assert!(h.get("extra").is_none());
        assert_eq!(clean_health(&Value::Null)["bundle_status"], json!("missing"));
    }

    #[test]
    fn the_rate_limiter_counts_per_minute_and_stays_capped() {
        let route = "test-route";
        for _ in 0..3 {
            assert!(rate_allows_at(-1, route, 3, false, 100));
        }
        assert!(!rate_allows_at(-1, route, 3, false, 100));
        assert!(rate_allows_at(-1, route, 3, false, 101), "a new minute starts a new window");
        let len = RATES.lock().unwrap().as_ref().unwrap().windows.len();
        assert!(len <= RATE_KEYS_CAP);
    }
}
