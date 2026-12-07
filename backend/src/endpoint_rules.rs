// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The endpoint agents' rules and results (session 8, part C):
//! - `GET /api/endpoint/rules` (agent token): the rule bundle, signed with Omnia's Ed25519 key
//!   (`endpoint_signing.rs`). It carries Omnia's own YARA rules (`backend/rules/yara/omnia/`, small:
//!   the third-party sets need ~250 MB to compile, too much for a PC agent) and the newest SHA-256
//!   hashes of the malware hash lists the server already uses (capped).
//! - `GET /api/endpoint/signing-key`: the public key an Admin copies into the agent's enrolment.
//! - `POST /api/endpoint/scan-results` (agent token): YARA/hash hits (path, rule id, SHA-256 —
//!   never the file), stored capped, each new hit raised as a threat.
//!
//! The bundle content is deterministic for the same sources (its version is their hash), so an
//! agent downloads the same version until a rule or hash file changes. Each new version gets a
//! serial (the bundle's `created_at`) persisted in `system_settings` that only grows: an agent
//! refuses a different bundle whose serial is not above the one it holds (a replayed old bundle).

use crate::auth_routes::detail;
use crate::context::AppContext;
use crate::endpoint_agents::{self, clean_text, rate_allows};
use crate::malware_engine::{parse_hashes, HASH_SOURCES, FEEDS_DIR, RULES_DIR};
use crate::py_compat::internal_server_error;
use crate::server_msg::Msg;
use crate::threats::NewThreat;
use crate::util_time::now_secs;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::Engine;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;
use std::path::Path;

/// The rule folder shipped to agents.
pub const AGENT_RULE_DIR: &str = "omnia";
const MAX_RULE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_RULE_FILES: usize = 200;
/// Hashes in a bundle at most (the agent keeps them in RAM: 32 bytes each).
pub const BUNDLE_HASHES: usize = 50_000;
pub const BUNDLE_HASHES_LITE: usize = 20_000;
const RULES_PER_HOUR: u32 = 6;
const RESULTS_PER_MINUTE: u32 = 30;
const RESULTS_MAX_BYTES: usize = 512 * 1024;
const HITS_PER_MESSAGE: usize = 200;
/// Stored hits at most (Lite halves it); the oldest go first.
pub const MAX_HITS: i64 = 20_000;
const PATH_MAX: usize = 1024;
const RULE_ID_MAX: usize = 200;
pub const THREAT_TYPE: &str = "ENDPOINT_MALWARE";

fn rule_files(root: &Path) -> Vec<(String, String)> {
    let dir = root.join(RULES_DIR).join(AGENT_RULE_DIR);
    let mut files: Vec<(String, String)> = std::fs::read_dir(&dir)
        .map(|entries| {
            entries
                .flatten()
                .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
                .filter(|e| e.path().extension().is_some_and(|x| x == "yara" || x == "yar"))
                .filter(|e| e.metadata().is_ok_and(|m| m.len() <= MAX_RULE_BYTES))
                .filter_map(|e| Some((e.file_name().to_string_lossy().into_owned(), std::fs::read_to_string(e.path()).ok()?)))
                .collect()
        })
        .unwrap_or_default();
    files.sort();
    files.truncate(MAX_RULE_FILES);
    files
}

/// The newest hashes of the server's hash lists (the newest lines are at the end of a feed).
fn bundle_hashes(root: &Path, cap: usize) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for source in HASH_SOURCES.iter() {
        let text = std::fs::read_to_string(root.join(FEEDS_DIR).join(source.file)).unwrap_or_default();
        let hashes = parse_hashes(&text);
        let room = cap.saturating_sub(out.len());
        out.extend(hashes.iter().rev().take(room).map(hex::encode));
    }
    out.sort();
    out.dedup();
    out
}

/// `system_settings` key of the bundle serial: `{"version": "...", "serial": 1.8e9}`.
pub const SERIAL_KEY: &str = "endpoint_bundle_serial";

/// The rule content sent to agents and its version (hash of the content). Deterministic for the
/// same files.
pub fn bundle_content(root: &Path, lite: bool) -> (Value, String) {
    let rules = rule_files(root);
    let hashes = bundle_hashes(root, if lite { BUNDLE_HASHES_LITE } else { BUNDLE_HASHES });
    let content = json!({
        "yara": rules.iter().map(|(name, text)| json!({ "name": name, "text": text })).collect::<Vec<_>>(),
        "sha256": hashes,
    });
    let version = hex::encode(&Sha256::digest(content.to_string().as_bytes())[..8]);
    (content, version)
}

/// The bundle bytes (JSON). `created_at` carries the serial, which only grows, so an agent can
/// refuse an older bundle (no downgrade).
pub fn bundle_bytes(content: &Value, version: &str, serial: f64) -> Vec<u8> {
    let bundle = json!({ "format": 1, "version": version, "created_at": serial, "yara": content["yara"], "sha256": content["sha256"] });
    serde_json::to_vec(&bundle).unwrap_or_default()
}

/// The serial of `version`: the stored one when the version did not change, otherwise
/// `max(previous + 1, now)` (whole seconds). Never lower than a serial already handed out, also
/// when the clock goes back or the rule files get older modification times (restore, checkout).
pub fn next_serial(stored: Option<(&str, f64)>, version: &str, now: f64) -> f64 {
    match stored {
        Some((v, serial)) if v == version => serial,
        Some((_, serial)) => (serial + 1.0).max(now.floor()),
        None => now.floor(),
    }
}

static SERIAL_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Reads and, when the version changed, advances the persisted serial.
pub async fn bundle_serial(pool: &SqlitePool, version: &str) -> Result<f64, sqlx::Error> {
    let _guard = SERIAL_LOCK.lock().await;
    let raw: Option<String> = sqlx::query_scalar("SELECT value FROM system_settings WHERE key = ?").bind(SERIAL_KEY).fetch_optional(pool).await?;
    let stored = raw
        .and_then(|r| serde_json::from_str::<Value>(&r).ok())
        .and_then(|v| Some((v.get("version")?.as_str()?.to_string(), v.get("serial")?.as_f64()?)));
    let stored = stored.as_ref().map(|(v, s)| (v.as_str(), *s));
    let serial = next_serial(stored, version, now_secs());
    if stored != Some((version, serial)) {
        sqlx::query("INSERT INTO system_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
            .bind(SERIAL_KEY)
            .bind(json!({ "version": version, "serial": serial }).to_string())
            .execute(pool)
            .await?;
    }
    Ok(serial)
}

/// `{"bundle": base64, "signature": base64, "version", "key_id"}`.
pub fn signed_bundle(root: &Path, content: &Value, version: &str, serial: f64) -> Result<Value, String> {
    let key = crate::endpoint_signing::load_or_create(root)?;
    let bytes = bundle_bytes(content, version, serial);
    let b64 = base64::engine::general_purpose::STANDARD;
    Ok(json!({
        "bundle": b64.encode(&bytes),
        "signature": b64.encode(crate::endpoint_signing::sign(&key, &bytes)),
        "version": version,
        "key_id": crate::endpoint_signing::key_id(&key.verifying_key().to_bytes()),
    }))
}

/// `GET /api/endpoint/rules` (agent token)
pub async fn rules(State(ctx): State<AppContext>, agent: endpoint_agents::AgentIdentity) -> Response {
    // the limiter counts per minute: one hour's allowance spread as a burst cap
    if !rate_allows(agent.agent_id, "rules", RULES_PER_HOUR, ctx.settings.lite) {
        return detail(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    }
    let (root, lite) = (ctx.settings.project_root.clone(), ctx.settings.lite);
    let built_root = root.clone();
    let (content, version) = match tokio::task::spawn_blocking(move || bundle_content(&built_root, lite)).await {
        Ok(built) => built,
        Err(e) => {
            tracing::error!("endpoint rule bundle task failed: {e}");
            return internal_server_error();
        }
    };
    let serial = match bundle_serial(&ctx.pool, &version).await {
        Ok(serial) => serial,
        Err(e) => {
            tracing::error!("endpoint rule bundle serial not stored: {e}");
            return internal_server_error();
        }
    };
    match tokio::task::spawn_blocking(move || signed_bundle(&root, &content, &version, serial)).await {
        Ok(Ok(bundle)) => Json(bundle).into_response(),
        Ok(Err(e)) => {
            tracing::error!("endpoint rule bundle not signed: {e}");
            internal_server_error()
        }
        Err(e) => {
            tracing::error!("endpoint rule bundle task failed: {e}");
            internal_server_error()
        }
    }
}

/// `GET /api/endpoint/signing-key`: the public key (hex) and its short id, for the agent setup.
pub async fn signing_key(State(ctx): State<AppContext>) -> Response {
    match crate::endpoint_signing::load_or_create(&ctx.settings.project_root) {
        Ok(key) => Json(json!({
            "public_key": crate::endpoint_signing::public_key_hex(&key),
            "key_id": crate::endpoint_signing::key_id(&key.verifying_key().to_bytes()),
            "algorithm": "Ed25519",
        }))
        .into_response(),
        Err(e) => {
            tracing::error!("signing key not available: {e}");
            internal_server_error()
        }
    }
}

const TABLE: &str = "
    CREATE TABLE IF NOT EXISTS endpoint_scan_hits (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        agent_id INTEGER NOT NULL,
        hostname TEXT NOT NULL,
        path TEXT NOT NULL,
        rule_id TEXT NOT NULL,
        sha256 TEXT NOT NULL,
        size INTEGER,
        detected_at REAL,
        received_at REAL NOT NULL,
        UNIQUE (agent_id, sha256, rule_id, path));
    CREATE INDEX IF NOT EXISTS idx_endpoint_scan_hits_agent ON endpoint_scan_hits (agent_id, received_at);
";

pub async fn ensure_table(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::raw_sql(TABLE).execute(pool).await.map(|_| ())
}

/// One hit as received: attacker data cut and checked (the SHA-256 must be 64 hex digits).
#[derive(Debug, Clone, PartialEq)]
pub struct Hit {
    pub path: String,
    pub rule_id: String,
    pub sha256: String,
    pub size: Option<i64>,
    pub detected_at: Option<f64>,
}

pub fn parse_hits(body: &Value) -> Option<Vec<Hit>> {
    let hits = body.get("hits")?.as_array()?;
    Some(
        hits.iter()
            .take(HITS_PER_MESSAGE)
            .filter_map(|h| {
                let sha = h.get("sha256")?.as_str()?.trim().to_ascii_lowercase();
                if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return None;
                }
                let rule_id = clean_text(h.get("rule_id")?.as_str()?, RULE_ID_MAX);
                let path = clean_text(h.get("path")?.as_str()?, PATH_MAX);
                (!rule_id.is_empty() && !path.is_empty()).then(|| Hit {
                    path,
                    rule_id,
                    sha256: sha,
                    size: h.get("size").and_then(Value::as_i64).filter(|n| *n >= 0),
                    detected_at: h.get("detected_at").and_then(Value::as_f64).filter(|t| t.is_finite() && *t > 0.0),
                })
            })
            .collect(),
    )
}

/// Stores new hits and raises a threat for each; returns how many were new.
pub async fn store_hits(ctx: &AppContext, agent: &endpoint_agents::AgentIdentity, hits: &[Hit]) -> Result<usize, sqlx::Error> {
    ensure_table(&ctx.pool).await?;
    let now = now_secs();
    let mut new = 0;
    // where the PC was last seen from: shown with the threat, never used to decide anything
    let last_ip: String = sqlx::query_scalar("SELECT last_ip FROM endpoint_agents WHERE id = ?").bind(agent.agent_id).fetch_optional(&ctx.pool).await?.unwrap_or_default();
    for hit in hits {
        let inserted = sqlx::query(
            "INSERT OR IGNORE INTO endpoint_scan_hits (agent_id, hostname, path, rule_id, sha256, size, detected_at, received_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(agent.agent_id)
        .bind(&agent.hostname)
        .bind(&hit.path)
        .bind(&hit.rule_id)
        .bind(&hit.sha256)
        .bind(hit.size)
        .bind(hit.detected_at)
        .bind(now)
        .execute(&ctx.pool)
        .await?;
        if inserted.rows_affected() == 0 {
            continue;
        }
        new += 1;
        ctx.threats
            .record_quietly(NewThreat {
                threat_type: THREAT_TYPE.into(),
                source_ip: last_ip.clone(),
                hostname: Some(agent.hostname.clone()),
                details: format!("Agente Omnia sul PC {}: file sospetto {} (regola {}, SHA-256 {}).", agent.hostname, hit.path, hit.rule_id, hit.sha256),
                details_msg: Some(
                    Msg::new("endpoint.threat.scan_hit")
                        .with("host", agent.hostname.as_str())
                        .with("path", hit.path.as_str())
                        .with("rule", hit.rule_id.as_str())
                        .with("sha256", hit.sha256.as_str()),
                ),
                severity: "CRITICAL".into(),
                scan_finding: true,
                ..Default::default()
            })
            .await;
    }
    let cap = if ctx.settings.lite { MAX_HITS / 2 } else { MAX_HITS };
    sqlx::query("DELETE FROM endpoint_scan_hits WHERE id NOT IN (SELECT id FROM endpoint_scan_hits ORDER BY id DESC LIMIT ?)").bind(cap).execute(&ctx.pool).await?;
    Ok(new)
}

/// `POST /api/endpoint/scan-results` (agent token): `{"bundle_version", "scanned_files",
/// "skipped_files", "hits": [{path, rule_id, sha256, size, detected_at}]}`.
pub async fn scan_results(State(ctx): State<AppContext>, agent: endpoint_agents::AgentIdentity, body: Bytes) -> Response {
    if !rate_allows(agent.agent_id, "scan-results", RESULTS_PER_MINUTE, ctx.settings.lite) {
        return detail(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    }
    if body.len() > RESULTS_MAX_BYTES {
        return detail(StatusCode::PAYLOAD_TOO_LARGE, "body_too_large");
    }
    let Some(hits) = serde_json::from_slice::<Value>(&body).ok().as_ref().and_then(parse_hits) else {
        return detail(StatusCode::UNPROCESSABLE_ENTITY, "hits must be a list");
    };
    match store_hits(&ctx, &agent, &hits).await {
        Ok(new) => Json(json!({ "status": "success", "received": hits.len(), "new": new })).into_response(),
        Err(e) => {
            tracing::error!("endpoint agent {}: scan results not stored: {e}", agent.agent_id);
            internal_server_error()
        }
    }
}

/// `GET /api/endpoint/scan-hits`: the newest hits of every agent (for the endpoint view).
pub async fn list_hits(State(ctx): State<AppContext>) -> Response {
    let result = async {
        ensure_table(&ctx.pool).await?;
        let rows = sqlx::query("SELECT id, agent_id, hostname, path, rule_id, sha256, size, detected_at, received_at FROM endpoint_scan_hits ORDER BY id DESC LIMIT 200")
            .fetch_all(&ctx.pool)
            .await?;
        Ok::<_, sqlx::Error>(rows.iter().map(|r| Value::Object(crate::db_json::row_to_object(r))).collect::<Vec<_>>())
    }
    .await;
    match result {
        Ok(hits) => Json(json!({ "status": "success", "count": hits.len(), "hits": hits })).into_response(),
        Err(e) => {
            tracing::error!("endpoint scan hits not readable: {e}");
            internal_server_error()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root(name: &str) -> std::path::PathBuf {
        let root = std::env::temp_dir().join(format!("omnia-endpoint-rules-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join(RULES_DIR).join(AGENT_RULE_DIR)).unwrap();
        std::fs::create_dir_all(root.join(FEEDS_DIR)).unwrap();
        std::fs::write(root.join(RULES_DIR).join(AGENT_RULE_DIR).join("t.yara"), "rule t { condition: false }").unwrap();
        std::fs::write(root.join(FEEDS_DIR).join(HASH_SOURCES[1].file), format!("{}\n# c\n{}\n", "a".repeat(64), "b".repeat(64))).unwrap();
        root
    }

    #[test]
    fn the_bundle_is_deterministic_signed_and_capped() {
        let root = root("bundle");
        let (ca, va) = bundle_content(&root, false);
        let (cb, vb) = bundle_content(&root, false);
        assert_eq!((ca.clone(), va.clone()), (cb, vb));
        let a = bundle_bytes(&ca, &va, 7.0);
        let parsed: Value = serde_json::from_slice(&a).unwrap();
        assert_eq!(parsed["sha256"].as_array().unwrap().len(), 2);
        assert_eq!(parsed["yara"][0]["name"], "t.yara");
        assert_eq!((parsed["version"].as_str(), parsed["created_at"].as_f64()), (Some(va.as_str()), Some(7.0)));
        let signed = signed_bundle(&root, &ca, &va, 7.0).unwrap();
        let b64 = base64::engine::general_purpose::STANDARD;
        let bytes = b64.decode(signed["bundle"].as_str().unwrap()).unwrap();
        let sig = b64.decode(signed["signature"].as_str().unwrap()).unwrap();
        let key = crate::endpoint_signing::load_or_create(&root).unwrap();
        assert!(crate::endpoint_signing::verify(&crate::endpoint_signing::public_key_hex(&key), &bytes, &sig));
        std::fs::write(root.join(FEEDS_DIR).join(HASH_SOURCES[1].file), "c".repeat(64)).unwrap();
        assert_ne!(bundle_content(&root, false).1, va, "a new hash list is a new version");
        assert_eq!(bundle_hashes(&root, 0).len(), 0);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_serial_only_grows_and_moves_only_with_the_version() {
        assert_eq!(next_serial(None, "v1", 1000.7), 1000.0);
        assert_eq!(next_serial(Some(("v1", 1000.0)), "v1", 5000.0), 1000.0, "same version, same serial");
        assert_eq!(next_serial(Some(("v1", 1000.0)), "v2", 5000.0), 5000.0);
        // clock gone back, or rule files restored with older modification times
        assert_eq!(next_serial(Some(("v1", 1000.0)), "v2", 10.0), 1001.0);
        assert_eq!(next_serial(Some(("v1", 1000.0)), "v2", 1000.0), 1001.0, "a new version is always strictly above");
    }

    #[tokio::test]
    async fn the_serial_is_persisted_across_calls() {
        let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
        sqlx::query("CREATE TABLE system_settings (key TEXT PRIMARY KEY, value TEXT)").execute(&pool).await.unwrap();
        let first = bundle_serial(&pool, "v1").await.unwrap();
        assert_eq!(bundle_serial(&pool, "v1").await.unwrap(), first);
        let second = bundle_serial(&pool, "v2").await.unwrap();
        assert!(second > first);
        // going back to v1 (an older rule set restored) still gets a higher serial
        let third = bundle_serial(&pool, "v1").await.unwrap();
        assert!(third > second);
        sqlx::query("UPDATE system_settings SET value = 'damaged' WHERE key = ?").bind(SERIAL_KEY).execute(&pool).await.unwrap();
        assert!(bundle_serial(&pool, "v3").await.unwrap() >= third.min(crate::util_time::now_secs().floor()));
    }

    #[test]
    fn hits_are_checked_and_cut() {
        let body = json!({ "hits": [
            { "path": "C:\\Users\\u\\eicar.com", "rule_id": "yara:r0.eicar_test_file", "sha256": "A".repeat(64), "size": 68, "detected_at": 1.8e9 },
            { "path": "x", "rule_id": "sha256", "sha256": "not-a-hash" },
            { "path": "<img src=x>".repeat(500), "rule_id": "r\u{1b}", "sha256": "b".repeat(64), "size": -1 }
        ] });
        let hits = parse_hits(&body).unwrap();
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].sha256, "a".repeat(64));
        assert!(hits[1].path.chars().count() <= PATH_MAX);
        assert_eq!(hits[1].rule_id, "r");
        assert_eq!(hits[1].size, None);
        assert!(parse_hits(&json!({ "hits": "x" })).is_none());
    }
}
