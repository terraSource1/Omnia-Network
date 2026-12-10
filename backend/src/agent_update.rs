// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Agent updates from Omnia (session 20b-conn C). The Rust agent asks, Omnia decides, the agent
//! checks everything itself before swapping its binary (`agent/omnia-agent/src/update.rs`).
//!
//! A release is what `backend/deploy/agent_dist.sh --sign` puts in `agent_dist/<platform>/`: the
//! package, its `.sig`, and a manifest `version` (`omnia-agent-release v1`, platform, version,
//! SHA-256 of the package) with its own `version.sig`, both signed with the endpoint signing key
//! (`endpoint_signing.rs`, the `sign` subcommand of this binary). Omnia offers a release only when
//! the manifest signature is valid for its key, the package has the SHA-256 the manifest names and
//! the package `.sig` is valid too; an unsigned package is still served for the one-command
//! install but never offered as an update.
//!
//! Release signature (threat T-014): the endpoint key above lives on this server, so the maintainer
//! also signs each agent binary offline with the Omnia release key (`omnia_backend_rust sign
//! --agent`, docs/RELEASING.md); `agent_dist.sh --release-sig` puts it next to the package as
//! `<file>.release-sig`. The signature covers the version and platform of the release too, so Omnia
//! checks it with the release keys of `updates/signing.rs` against the manifest next to the package
//! and passes a valid one along in the offer (`release_sig`); the agent checks it again with the
//! same keys, compiled into it, against the manifest version and its own platform. An agent installs a binary without one only with a warning
//! (`not_release_signed`), and never once it requires release signatures.
//!
//! - `POST /api/endpoint/update` (agent token): `{"version", "platform", "report"?}`. The report is
//!   the result of the last attempt (`done`, `failed`, `rolled_back` with a fixed code), stored in
//!   the history. The answer is `{"update": null}` or the offer: only for a strictly newer version
//!   of the agent's own platform, and only when the Admin switched automatic updates on (a version
//!   that already failed on this agent is not offered again) or pressed "update now" for it.
//! - `GET /api/endpoint/agents/updates` (Admin): switch, releases and each agent's version, the
//!   newest one, a pending request and the last event. `PUT /api/endpoint/agents/updates/settings`
//!   `{"auto": bool}` (Admin, off by default, audited). `POST /api/endpoint/agents/:id/update`
//!   ("update now", audited). `GET /api/endpoint/agents/:id/update-history`.
//!
//! Versions and codes from the agent are attacker data: cut, reduced to fixed codes, escaped by the
//! frontend, never used to pick a file (the platform comes from the agent's enrolled OS).

use crate::agent_install::{self, Platform, PLATFORMS};
use crate::auth_routes::detail;
use crate::context::AppContext;
use crate::endpoint_agents::{clean_text, AgentIdentity};
use crate::py_compat::internal_server_error;
use crate::util_time::now_secs;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use sqlx::{Row, SqlitePool};
use std::collections::HashMap;
use std::path::{Path as FsPath, PathBuf};
use std::sync::Mutex;

/// The agent's update check.
pub const CHECK_PATH: &str = "/api/endpoint/update";
/// `system_settings` key of the automatic updates switch ("true"/"false", default off).
pub const AUTO_KEY: &str = "agent_auto_update";
/// The manifest next to each package (its signature is `version.sig`).
pub const MANIFEST_FILE: &str = "version";
/// The release signature next to each package: `<file>.release-sig` (one base64 line).
pub const RELEASE_SIG_SUFFIX: &str = ".release-sig";
pub const MANIFEST_HEADER: &str = "omnia-agent-release v1";
/// History rows kept per agent.
const HISTORY_PER_AGENT: i64 = 50;
/// Update checks per agent and minute (every 5 minutes, every 30 s right after a swap).
const CHECKS_PER_MINUTE: u32 = 6;
const MAX_BODY: usize = 4096;
/// Manifests and `.sig` files are short.
const MAX_TEXT: u64 = 4096;
const RESULTS: [&str; 3] = ["done", "failed", "rolled_back"];
const VERSION_MAX: usize = 32;
const DETAIL_MAX: usize = 48;

const TABLES: &str = "
    CREATE TABLE IF NOT EXISTS endpoint_agent_update_requests (
        agent_id INTEGER PRIMARY KEY,
        requested_at REAL NOT NULL,
        requested_by TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS endpoint_agent_updates (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        agent_id INTEGER NOT NULL,
        at REAL NOT NULL,
        event TEXT NOT NULL,
        from_version TEXT NOT NULL DEFAULT '',
        to_version TEXT NOT NULL DEFAULT '',
        detail TEXT NOT NULL DEFAULT '',
        actor TEXT NOT NULL DEFAULT '');
    CREATE INDEX IF NOT EXISTS idx_endpoint_agent_updates_agent ON endpoint_agent_updates(agent_id, id);
";

pub async fn ensure_tables(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::raw_sql(TABLES).execute(pool).await.map(|_| ())
}

/// `major.minor.patch`, digits only; anything else is not comparable.
pub fn parse_version(text: &str) -> Option<(u64, u64, u64)> {
    let mut parts = text.trim().split('.');
    let mut next = || parts.next().filter(|p| !p.is_empty() && p.len() <= 9 && p.bytes().all(|b| b.is_ascii_digit())).and_then(|p| p.parse().ok());
    let version = (next()?, next()?, next()?);
    parts.next().is_none().then_some(version)
}

pub fn is_newer(candidate: &str, current: &str) -> bool {
    matches!((parse_version(candidate), parse_version(current)), (Some(c), Some(o)) if c > o)
}

/// The fields of a manifest: (platform, version, sha256). None when one is missing or malformed.
pub fn parse_manifest(text: &str) -> Option<(String, String, String)> {
    if text.lines().next().map(str::trim) != Some(MANIFEST_HEADER) {
        return None;
    }
    let field = |name: &str| text.lines().find_map(|l| l.strip_prefix(name).map(str::trim)).unwrap_or("").to_string();
    let (platform, version, sha) = (field("platform:"), field("version:"), field("sha256:").to_ascii_lowercase());
    let hex64 = sha.len() == 64 && sha.bytes().all(|b| b.is_ascii_hexdigit());
    (hex64 && parse_version(&version).is_some() && !platform.is_empty()).then_some((platform, version, sha))
}

/// The text of a manifest (what agent_dist.sh writes; tests use it too).
pub fn manifest_text(platform: &str, version: &str, sha256: &str) -> String {
    format!("{MANIFEST_HEADER}\nplatform: {platform}\nversion: {version}\nsha256: {sha256}\n")
}

/// Whether Omnia offers `release` to an agent at `agent_version`: strictly newer, and either the
/// Admin asked for this agent or automatic updates are on and this version has not failed here.
pub fn should_offer(agent_version: &str, release: &str, auto: bool, requested: bool, failed_here: bool) -> bool {
    is_newer(release, agent_version) && (requested || (auto && !failed_here))
}

/// A release ready to hand out.
#[derive(Debug, Clone, PartialEq)]
pub struct Release {
    pub platform: Platform,
    pub version: String,
    pub sha256: String,
    pub size: u64,
    pub manifest: String,
    pub manifest_sig: String,
    pub package_sig: String,
    /// The release signature of the package, only when it verifies with the release keys.
    pub release_sig: Option<String>,
}

fn read_small(path: &FsPath) -> Option<String> {
    std::fs::metadata(path).ok().filter(|m| m.is_file() && m.len() <= MAX_TEXT)?;
    std::fs::read_to_string(path).ok()
}

/// Package signatures already checked: (signature file path) → (package sha256, sig text, valid).
/// Four entries at most (the `.sig` and the `.release-sig` of each platform).
static PACKAGE_SIGS: Mutex<Option<HashMap<PathBuf, (String, String, bool)>>> = Mutex::new(None);

/// `check` over the package bytes, read and run again only when the package or the signature changed.
fn package_check_cached(sig_path: &FsPath, package: &FsPath, sha: &str, sig: &str, check: impl FnOnce(&[u8]) -> bool) -> bool {
    {
        let guard = PACKAGE_SIGS.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((s, t, ok)) = guard.as_ref().and_then(|m| m.get(sig_path)) {
            if s == sha && t == sig {
                return *ok;
            }
        }
    }
    let ok = std::fs::read(package).is_ok_and(|bytes| check(&bytes));
    PACKAGE_SIGS.lock().unwrap_or_else(|p| p.into_inner()).get_or_insert_with(HashMap::new).insert(sig_path.to_path_buf(), (sha.to_string(), sig.to_string(), ok));
    ok
}

fn package_signature_valid(path: &FsPath, sha: &str, sig: &str, public_hex: &str) -> bool {
    let sig_path = path.with_file_name(format!("{}.sig", path.file_name().and_then(|n| n.to_str()).unwrap_or_default()));
    package_check_cached(&sig_path, path, sha, sig, |bytes| crate::endpoint_signing::verify_sig_file(public_hex, bytes, sig))
}

/// The release signature of a package (threat T-014), as the Admin's page shows it.
#[derive(Debug, Clone, PartialEq)]
pub enum ReleaseSignature {
    /// No `<file>.release-sig` next to the package (or no package).
    Missing,
    /// Present but not valid for this package with the release keys of `updates/signing.rs`.
    Invalid,
    /// Valid: the signature text (base64), passed on to the agents.
    Valid(String),
}

impl ReleaseSignature {
    pub fn code(&self) -> &'static str {
        match self {
            ReleaseSignature::Missing => "missing",
            ReleaseSignature::Invalid => "invalid",
            ReleaseSignature::Valid(_) => "valid",
        }
    }
}

/// Reads and checks `<file>.release-sig` of the package of `p` for the version of the manifest next
/// to it (blocking; checked once per change). Without a manifest of this platform no signature can
/// be valid: the signature covers the version.
pub fn release_signature(root: &FsPath, p: Platform) -> ReleaseSignature {
    let package = agent_install::package_path(root, p);
    let sig_path = package.with_file_name(format!("{}{RELEASE_SIG_SUFFIX}", p.file));
    let Some(sig) = std::fs::metadata(&sig_path).ok().filter(|m| m.is_file() && m.len() <= crate::updates::signing::MAX_SIGNATURE_BYTES as u64).and_then(|_| std::fs::read_to_string(&sig_path).ok()) else {
        return if sig_path.exists() { ReleaseSignature::Invalid } else { ReleaseSignature::Missing };
    };
    let sig = sig.trim().to_string();
    let Some((_, sha)) = agent_install::package_info(root, p) else { return ReleaseSignature::Missing };
    let manifest = package.parent().and_then(|dir| read_small(&dir.join(MANIFEST_FILE))).and_then(|text| parse_manifest(&text));
    let Some(version) = manifest.filter(|(platform, _, _)| platform == p.id).map(|(_, version, _)| version) else { return ReleaseSignature::Invalid };
    // the cache is keyed by the signature text: the version is part of it
    let cache_key = format!("{version}\n{sig}");
    if package_check_cached(&sig_path, &package, &sha, &cache_key, |bytes| crate::updates::signing::verify_agent_binary_signature(&version, p.id, bytes, &sig)) {
        ReleaseSignature::Valid(sig)
    } else {
        ReleaseSignature::Invalid
    }
}

/// The signed release of `p` in `agent_dist/`, None when anything is missing or does not match
/// (blocking: reads files; the package is hashed and its signature checked once per change).
pub fn load_release(root: &FsPath, p: Platform, public_hex: &str) -> Option<Release> {
    let package = agent_install::package_path(root, p);
    let dir = package.parent()?;
    let manifest = read_small(&dir.join(MANIFEST_FILE))?;
    let manifest_sig = read_small(&dir.join(format!("{MANIFEST_FILE}.sig")))?;
    let package_sig = read_small(&dir.join(format!("{}.sig", p.file)))?;
    if !crate::endpoint_signing::verify_sig_file(public_hex, manifest.as_bytes(), &manifest_sig) {
        return None;
    }
    let (platform, version, sha) = parse_manifest(&manifest)?;
    let (size, actual) = agent_install::package_info(root, p)?;
    if platform != p.id || actual != sha || !package_signature_valid(&package, &sha, &package_sig, public_hex) {
        return None;
    }
    // checked against the manifest read again: it must still be the one verified above
    let release_sig = match release_signature(root, p) {
        ReleaseSignature::Valid(sig) if read_small(&dir.join(MANIFEST_FILE)).as_deref() == Some(manifest.as_str()) => Some(sig),
        _ => None,
    };
    Some(Release { platform: p, version, sha256: sha, size, manifest, manifest_sig, package_sig, release_sig })
}

async fn release_for(ctx: &AppContext, p: Platform) -> Option<Release> {
    let root = ctx.settings.project_root.clone();
    let key = crate::endpoint_signing::load_or_create(&root).map(|k| crate::endpoint_signing::public_key_hex(&k));
    let key = match key {
        Ok(key) => key,
        Err(e) => {
            tracing::error!("agent updates: signing key not available: {e}");
            return None;
        }
    };
    tokio::task::spawn_blocking(move || load_release(&root, p, &key)).await.ok().flatten()
}

fn platform_of_os(os: &str) -> Option<Platform> {
    PLATFORMS.iter().copied().find(|p| p.os == os)
}

async fn auto_enabled(pool: &SqlitePool) -> bool {
    let value: Option<String> = sqlx::query_scalar("SELECT value FROM system_settings WHERE key = ?").bind(AUTO_KEY).fetch_optional(pool).await.ok().flatten();
    value.is_some_and(|v| v.trim() == "true")
}

/// One history row; the oldest beyond [`HISTORY_PER_AGENT`] go.
async fn add_event(pool: &SqlitePool, agent_id: i64, event: &str, from: &str, to: &str, detail: &str, actor: &str) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO endpoint_agent_updates (agent_id, at, event, from_version, to_version, detail, actor) VALUES (?, ?, ?, ?, ?, ?, ?)")
        .bind(agent_id)
        .bind(now_secs())
        .bind(event)
        .bind(from)
        .bind(to)
        .bind(detail)
        .bind(actor)
        .execute(pool)
        .await?;
    sqlx::query("DELETE FROM endpoint_agent_updates WHERE agent_id = ? AND id NOT IN (SELECT id FROM endpoint_agent_updates WHERE agent_id = ? ORDER BY id DESC LIMIT ?)")
        .bind(agent_id)
        .bind(agent_id)
        .bind(HISTORY_PER_AGENT)
        .execute(pool)
        .await
        .map(|_| ())
}

/// The history and the pending request of an agent whose row is deleted.
pub async fn delete_history(pool: &SqlitePool, agent_id: i64) -> Result<(), sqlx::Error> {
    ensure_tables(pool).await?;
    sqlx::query("DELETE FROM endpoint_agent_updates WHERE agent_id = ?").bind(agent_id).execute(pool).await?;
    sqlx::query("DELETE FROM endpoint_agent_update_requests WHERE agent_id = ?").bind(agent_id).execute(pool).await.map(|_| ())
}

/// The agent's report reduced to fixed values: (result, from, to, detail code).
pub fn clean_report(report: &Value) -> Option<(&'static str, String, String, String)> {
    let result = RESULTS.iter().copied().find(|r| report.get("result").and_then(Value::as_str) == Some(*r))?;
    let text = |name: &str| clean_text(report.get(name).and_then(Value::as_str).unwrap_or(""), VERSION_MAX);
    let raw = report.get("detail").and_then(Value::as_str).unwrap_or("");
    let detail = if raw.len() <= DETAIL_MAX && raw.bytes().all(|b| b.is_ascii_lowercase() || b == b'_') { raw.to_string() } else { "other".to_string() };
    Some((result, text("from"), text("to"), detail))
}

/// `POST /api/endpoint/update` (agent token).
pub async fn check(State(ctx): State<AppContext>, agent: AgentIdentity, body: Bytes) -> Response {
    if !crate::endpoint_agents::rate_allows(agent.agent_id, "update", CHECKS_PER_MINUTE, ctx.settings.lite) {
        return detail(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    }
    if body.len() > MAX_BODY {
        return detail(StatusCode::PAYLOAD_TOO_LARGE, "body_too_large");
    }
    let input = serde_json::from_slice::<Value>(&body).unwrap_or(Value::Null);
    match offer_for(&ctx, &agent, &input).await {
        Ok(update) => Json(json!({ "status": "success", "update": update })).into_response(),
        Err(e) => {
            tracing::error!("agent {}: update check failed: {e}", agent.agent_id);
            internal_server_error()
        }
    }
}

async fn offer_for(ctx: &AppContext, agent: &AgentIdentity, input: &Value) -> Result<Value, sqlx::Error> {
    let pool = &ctx.pool;
    ensure_tables(pool).await?;
    if let Some((result, from, to, code)) = input.get("report").and_then(clean_report) {
        add_event(pool, agent.agent_id, result, &from, &to, &code, "agent").await?;
        // a result ends an "update now": another attempt needs another press
        sqlx::query("DELETE FROM endpoint_agent_update_requests WHERE agent_id = ?").bind(agent.agent_id).execute(pool).await?;
        tracing::info!("endpoint agent {}: update {from} -> {to}: {result} {code}", agent.agent_id);
    }
    let version = clean_text(input.get("version").and_then(Value::as_str).unwrap_or(""), VERSION_MAX);
    if !version.is_empty() {
        // the version the agent runs now (right after an update, before its next heartbeat)
        sqlx::query("UPDATE endpoint_agents SET agent_version = ? WHERE id = ?").bind(&version).bind(agent.agent_id).execute(pool).await?;
    }
    // the platform follows the enrolled OS; the agent's own claim must agree (arch included)
    let Some(p) = platform_of_os(agent.os).filter(|p| input.get("platform").and_then(Value::as_str) == Some(p.id)) else {
        return Ok(Value::Null);
    };
    let Some(release) = release_for(ctx, p).await else { return Ok(Value::Null) };
    if !is_newer(&release.version, &version) {
        sqlx::query("DELETE FROM endpoint_agent_update_requests WHERE agent_id = ?").bind(agent.agent_id).execute(pool).await?;
        return Ok(Value::Null);
    }
    let requested: Option<i64> = sqlx::query_scalar("SELECT agent_id FROM endpoint_agent_update_requests WHERE agent_id = ?").bind(agent.agent_id).fetch_optional(pool).await?;
    let failed_here: Option<i64> = sqlx::query_scalar("SELECT id FROM endpoint_agent_updates WHERE agent_id = ? AND to_version = ? AND event IN ('failed', 'rolled_back') LIMIT 1")
        .bind(agent.agent_id)
        .bind(&release.version)
        .fetch_optional(pool)
        .await?;
    if !should_offer(&version, &release.version, auto_enabled(pool).await, requested.is_some(), failed_here.is_some()) {
        return Ok(Value::Null);
    }
    let last: Option<(String, String)> = sqlx::query_as("SELECT event, to_version FROM endpoint_agent_updates WHERE agent_id = ? ORDER BY id DESC LIMIT 1")
        .bind(agent.agent_id)
        .fetch_optional(pool)
        .await?;
    if last.as_ref().is_none_or(|(event, to)| event != "offered" || *to != release.version) {
        add_event(pool, agent.agent_id, "offered", &version, &release.version, "", "omnia").await?;
    }
    Ok(json!({
        "version": release.version,
        "platform": p.id,
        "path": format!("/api/endpoint/install/package/{}", p.id),
        "size": release.size,
        "sha256": release.sha256,
        "manifest": release.manifest,
        "manifest_sig": release.manifest_sig,
        "package_sig": release.package_sig,
        // threat T-014: the offline release signature, "" when there is none (the agent decides)
        "release_sig": release.release_sig.unwrap_or_default(),
    }))
}

async fn releases(ctx: &AppContext) -> Vec<(Platform, Option<Release>, bool, &'static str)> {
    let mut list = Vec::new();
    for p in PLATFORMS {
        let release = release_for(ctx, p).await;
        let root = ctx.settings.project_root.clone();
        let (package, release_sig) = tokio::task::spawn_blocking(move || (agent_install::package_info(&root, p).is_some(), release_signature(&root, p).code()))
            .await
            .unwrap_or((false, "missing"));
        list.push((p, release, package, release_sig));
    }
    list
}

/// `GET /api/endpoint/agents/updates` (Admin).
pub async fn overview(State(ctx): State<AppContext>) -> Response {
    match overview_json(&ctx).await {
        Ok(value) => Json(value).into_response(),
        Err(e) => {
            tracing::error!("agent updates overview failed: {e}");
            internal_server_error()
        }
    }
}

async fn overview_json(ctx: &AppContext) -> Result<Value, sqlx::Error> {
    let pool = &ctx.pool;
    crate::endpoint_agents::ensure_tables(pool).await?;
    ensure_tables(pool).await?;
    let releases = releases(ctx).await;
    let rows = sqlx::query("SELECT id, hostname, os, agent_version, last_seen FROM endpoint_agents WHERE revoked = 0 ORDER BY hostname COLLATE NOCASE, id").fetch_all(pool).await?;
    let requests: HashMap<i64, (f64, String)> = sqlx::query("SELECT agent_id, requested_at, requested_by FROM endpoint_agent_update_requests")
        .fetch_all(pool)
        .await?
        .iter()
        .map(|r| (r.get::<i64, _>("agent_id"), (r.get::<f64, _>("requested_at"), r.get::<String, _>("requested_by"))))
        .collect();
    let last: HashMap<i64, Value> = sqlx::query(
        "SELECT h.agent_id, h.at, h.event, h.from_version, h.to_version, h.detail FROM endpoint_agent_updates h \
         JOIN (SELECT agent_id, MAX(id) AS m FROM endpoint_agent_updates GROUP BY agent_id) x ON h.id = x.m",
    )
    .fetch_all(pool)
    .await?
    .iter()
    .map(|r| (r.get::<i64, _>("agent_id"), event_json(r)))
    .collect();
    let agents: Vec<Value> = rows
        .iter()
        .map(|r| {
            let id: i64 = r.get("id");
            let os: String = r.get("os");
            let version: String = r.get("agent_version");
            let latest = releases.iter().find(|(p, ..)| p.os == os).and_then(|(_, rel, ..)| rel.as_ref()).map(|rel| rel.version.clone());
            json!({
                "id": id,
                "hostname": r.get::<String, _>("hostname"),
                "os": os,
                "version": version,
                "last_seen": r.get::<Option<f64>, _>("last_seen"),
                "latest": latest,
                "update_available": latest.as_deref().is_some_and(|l| is_newer(l, &version)),
                "requested": requests.get(&id).map(|(at, by)| json!({ "at": at, "by": by })),
                "last_event": last.get(&id),
            })
        })
        .collect();
    let releases: Vec<Value> = releases
        .iter()
        .map(|(p, rel, package, release_sig)| {
            json!({ "platform": p.id, "os": p.os, "package": package, "signed": rel.is_some(), "release_signature": release_sig, "version": rel.as_ref().map(|r| r.version.clone()) })
        })
        .collect();
    Ok(json!({ "status": "success", "auto": auto_enabled(pool).await, "releases": releases, "agents": agents }))
}

fn event_json(r: &sqlx::sqlite::SqliteRow) -> Value {
    json!({
        "at": r.get::<f64, _>("at"),
        "event": r.get::<String, _>("event"),
        "from": r.get::<String, _>("from_version"),
        "to": r.get::<String, _>("to_version"),
        "detail": r.get::<String, _>("detail"),
    })
}

/// `PUT /api/endpoint/agents/updates/settings` (Admin): `{"auto": bool}`.
pub async fn put_settings(State(ctx): State<AppContext>, body: Bytes) -> Response {
    let Some(auto) = serde_json::from_slice::<Value>(&body).ok().and_then(|v| v.get("auto").and_then(Value::as_bool)) else {
        return detail(StatusCode::BAD_REQUEST, "auto must be true or false");
    };
    let saved = sqlx::query("INSERT INTO system_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
        .bind(AUTO_KEY)
        .bind(auto.to_string())
        .execute(&ctx.pool)
        .await;
    if let Err(e) = saved {
        tracing::error!("{AUTO_KEY} not saved: {e}");
        return internal_server_error();
    }
    crate::audit_chain::record_here(&ctx.pool, "settings_changed:agent_auto_update", &format!("auto={auto}")).await;
    Json(json!({ "status": "success", "auto": auto })).into_response()
}

/// `POST /api/endpoint/agents/:id/update` (Admin): "update now" for one agent.
pub async fn request_update(State(ctx): State<AppContext>, Path(id): Path<String>) -> Response {
    let id = match crate::util_parse::int_path("agent_id", id) {
        Ok(id) => id,
        Err(response) => return response,
    };
    let pool = &ctx.pool;
    if let Err(e) = async {
        crate::endpoint_agents::ensure_tables(pool).await?;
        ensure_tables(pool).await
    }
    .await
    {
        tracing::error!("agent update tables not ready: {e}");
        return internal_server_error();
    }
    let row: Option<(String, String)> = match sqlx::query_as("SELECT os, agent_version FROM endpoint_agents WHERE id = ? AND revoked = 0").bind(id).fetch_optional(pool).await {
        Ok(row) => row,
        Err(e) => {
            tracing::error!("agent {id} not read: {e}");
            return internal_server_error();
        }
    };
    let Some((os, version)) = row else { return detail(StatusCode::NOT_FOUND, "agent_not_found") };
    let Some(release) = (match platform_of_os(&os) {
        Some(p) => release_for(&ctx, p).await,
        None => None,
    }) else {
        return detail(StatusCode::CONFLICT, "agent_update_not_available");
    };
    if !is_newer(&release.version, &version) {
        return detail(StatusCode::CONFLICT, "agent_up_to_date");
    }
    let actor = crate::audit_chain::current_actor();
    let saved = async {
        sqlx::query("INSERT INTO endpoint_agent_update_requests (agent_id, requested_at, requested_by) VALUES (?, ?, ?) ON CONFLICT(agent_id) DO UPDATE SET requested_at = excluded.requested_at, requested_by = excluded.requested_by")
            .bind(id)
            .bind(now_secs())
            .bind(&actor)
            .execute(pool)
            .await?;
        add_event(pool, id, "requested", &version, &release.version, "", &actor).await
    }
    .await;
    if let Err(e) = saved {
        tracing::error!("agent {id}: update request not saved: {e}");
        return internal_server_error();
    }
    crate::audit_chain::record_here(pool, "agent_update_requested", &format!("agent_id={id} to={}", release.version)).await;
    Json(json!({ "status": "success", "id": id, "to": release.version })).into_response()
}

/// `GET /api/endpoint/agents/:id/update-history` (Admin): newest first.
pub async fn history(State(ctx): State<AppContext>, Path(id): Path<String>) -> Response {
    let id = match crate::util_parse::int_path("agent_id", id) {
        Ok(id) => id,
        Err(response) => return response,
    };
    let rows = async {
        ensure_tables(&ctx.pool).await?;
        sqlx::query("SELECT at, event, from_version, to_version, detail, actor FROM endpoint_agent_updates WHERE agent_id = ? ORDER BY id DESC LIMIT ?")
            .bind(id)
            .bind(HISTORY_PER_AGENT)
            .fetch_all(&ctx.pool)
            .await
    }
    .await;
    match rows {
        Ok(rows) => {
            let events: Vec<Value> = rows
                .iter()
                .map(|r| {
                    let mut e = event_json(r);
                    e["actor"] = json!(r.get::<String, _>("actor"));
                    e
                })
                .collect();
            Json(json!({ "status": "success", "id": id, "events": events })).into_response()
        }
        Err(e) => {
            tracing::error!("agent {id}: update history not read: {e}");
            internal_server_error()
        }
    }
}

/// The `update_pending` hint of the heartbeat answer: an "update now" waits for this agent (it
/// ends with the agent's report or when the agent is up to date). Errors mean false.
pub async fn update_pending(pool: &SqlitePool, agent_id: i64) -> bool {
    sqlx::query_scalar::<_, i64>("SELECT agent_id FROM endpoint_agent_update_requests WHERE agent_id = ?").bind(agent_id).fetch_optional(pool).await.is_ok_and(|r| r.is_some())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_root(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("omnia-agent-update-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        root
    }

    /// Places a package, its `.sig`, the manifest and `version.sig` the way agent_dist.sh --sign does.
    fn place(root: &FsPath, p: Platform, bytes: &[u8], version: &str) -> String {
        let key = crate::endpoint_signing::load_or_create(root).unwrap();
        let path = agent_install::package_path(root, p);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, bytes).unwrap();
        std::fs::write(path.with_file_name(format!("{}.sig", p.file)), crate::endpoint_signing::sig_file_text(&key, bytes)).unwrap();
        let sha = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(bytes));
        let manifest = manifest_text(p.id, version, &sha);
        std::fs::write(path.with_file_name(MANIFEST_FILE), &manifest).unwrap();
        std::fs::write(path.with_file_name("version.sig"), crate::endpoint_signing::sig_file_text(&key, manifest.as_bytes())).unwrap();
        crate::endpoint_signing::public_key_hex(&key)
    }

    #[test]
    fn versions_compare_as_numbers() {
        assert!(is_newer("0.10.0", "0.9.0"));
        assert!(!is_newer("0.2.0", "0.2.0"));
        assert!(!is_newer("0.3", "0.2.0"));
        assert!(!is_newer("0.3.0", ""), "an agent that never sent its version is not updated blindly");
    }

    #[test]
    fn offers_need_a_newer_version_and_the_admin() {
        assert!(!should_offer("0.2.0", "0.3.0", false, false, false), "off by default");
        assert!(should_offer("0.2.0", "0.3.0", true, false, false));
        assert!(!should_offer("0.2.0", "0.3.0", true, false, true), "a version that failed here is not retried automatically");
        assert!(should_offer("0.2.0", "0.3.0", false, true, true), "update now tries again");
        assert!(!should_offer("0.3.0", "0.3.0", true, true, false));
        assert!(!should_offer("0.4.0", "0.3.0", true, true, false), "never a downgrade");
    }

    #[test]
    fn a_signed_release_is_found_and_any_mismatch_hides_it() {
        let root = temp_root("release");
        let p = agent_install::platform("linux-x86_64").unwrap();
        assert_eq!(load_release(&root, p, &"0".repeat(64)), None, "nothing placed");
        let public = place(&root, p, b"\x7fELF agent 0.3.0", "0.3.0");
        let release = load_release(&root, p, &public).unwrap();
        assert_eq!((release.version.as_str(), release.size), ("0.3.0", 16));
        assert!(release.manifest.contains("platform: linux-x86_64"));

        let other = crate::endpoint_signing::public_key_hex(&ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]));
        assert_eq!(load_release(&root, p, &other), None, "signed with another key");
        // the package replaced without signing again: its SHA-256 no longer matches the manifest
        let path = agent_install::package_path(&root, p);
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::write(&path, b"\x7fELF agent 0.3.1 unsigned").unwrap();
        assert_eq!(load_release(&root, p, &public), None, "unsigned package");
        // a manifest edited after signing
        place(&root, p, b"\x7fELF agent 0.3.0", "0.3.0");
        let manifest = path.with_file_name(MANIFEST_FILE);
        std::fs::write(&manifest, std::fs::read_to_string(&manifest).unwrap().replace("0.3.0", "9.0.0")).unwrap();
        assert_eq!(load_release(&root, p, &public), None, "tampered manifest");
        // the Windows manifest in the Linux folder
        let key = crate::endpoint_signing::load_or_create(&root).unwrap();
        let sha = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(b"\x7fELF agent 0.3.0"));
        let wrong = manifest_text("windows-x86_64", "0.3.0", &sha);
        std::fs::write(&manifest, &wrong).unwrap();
        std::fs::write(path.with_file_name("version.sig"), crate::endpoint_signing::sig_file_text(&key, wrong.as_bytes())).unwrap();
        assert_eq!(load_release(&root, p, &public), None, "another platform's manifest");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_package_signature_of_another_key_hides_the_release() {
        let root = temp_root("pkgsig");
        let p = agent_install::platform("windows-x86_64").unwrap();
        let public = place(&root, p, b"MZ agent", "0.3.0");
        let path = agent_install::package_path(&root, p);
        let other = ed25519_dalek::SigningKey::from_bytes(&[3u8; 32]);
        std::fs::write(path.with_file_name("omnia-agent.exe.sig"), crate::endpoint_signing::sig_file_text(&other, b"MZ agent")).unwrap();
        assert_eq!(load_release(&root, p, &public), None);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn reports_are_reduced_to_fixed_values() {
        let (result, from, to, code) = clean_report(&json!({ "result": "rolled_back", "from": "0.2.0", "to": "0.3.0\u{1b}", "detail": "new_binary_did_not_report" })).unwrap();
        assert_eq!((result, from.as_str(), to.as_str(), code.as_str()), ("rolled_back", "0.2.0", "0.3.0", "new_binary_did_not_report"));
        assert_eq!(clean_report(&json!({ "result": "<b>" })), None);
        assert_eq!(clean_report(&json!({ "result": "failed", "detail": "<img src=x>" })).unwrap().3, "other");
        assert!(clean_report(&json!({ "result": "done", "to": "9".repeat(500) })).unwrap().2.len() <= VERSION_MAX);
    }

    #[test]
    fn a_valid_release_signature_rides_with_the_offer_and_any_other_is_dropped() {
        use base64::Engine;
        use ed25519_dalek::Signer;
        let release_key = ed25519_dalek::SigningKey::from_bytes(&[42u8; 32]);
        crate::updates::signing::use_test_public_key(&base64::engine::general_purpose::STANDARD.encode(release_key.verifying_key().to_bytes()));
        let sign_as = |k: &ed25519_dalek::SigningKey, version: &str, platform: &str, bytes: &[u8]| {
            base64::engine::general_purpose::STANDARD.encode(k.sign(&crate::updates::signing::agent_binary_signed_message(version, platform, bytes)).to_bytes())
        };
        let sign = |k: &ed25519_dalek::SigningKey, bytes: &[u8]| sign_as(k, "0.4.0", "linux-x86_64", bytes);
        let root = temp_root("releasesig");
        let p = agent_install::platform("linux-x86_64").unwrap();
        let bytes = b"\x7fELF agent 0.4.0";
        let public = place(&root, p, bytes, "0.4.0");
        let sig_path = agent_install::package_path(&root, p).with_file_name(format!("omnia-agent{RELEASE_SIG_SUFFIX}"));
        assert_eq!(release_signature(&root, p), ReleaseSignature::Missing);
        assert_eq!(load_release(&root, p, &public).unwrap().release_sig, None, "server-signed only: offered without one");

        std::fs::write(&sig_path, format!("{}\n", sign(&release_key, bytes))).unwrap();
        assert_eq!(release_signature(&root, p).code(), "valid");
        assert_eq!(load_release(&root, p, &public).unwrap().release_sig, Some(sign(&release_key, bytes)));

        // signed by another key (this server's endpoint key, say), or for another binary
        let other = ed25519_dalek::SigningKey::from_bytes(&[5u8; 32]);
        let older = sign_as(&release_key, "0.3.9", "linux-x86_64", bytes);
        let windows = sign_as(&release_key, "0.4.0", "windows-x86_64", bytes);
        for (name, sig) in [("other key", sign(&other, bytes)), ("other binary", sign(&release_key, b"\x7fELF agent 0.3.9")), ("other version", older), ("other platform", windows), ("garbage", "x".repeat(400))] {
            std::fs::write(&sig_path, &sig).unwrap();
            assert_eq!(release_signature(&root, p), ReleaseSignature::Invalid, "{name}");
            let release = load_release(&root, p, &public).unwrap();
            assert_eq!(release.release_sig, None, "{name}: never passed on");
        }
        let _ = std::fs::remove_dir_all(&root);
    }
}
