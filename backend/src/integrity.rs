// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Integrity of Omnia's own files (session 19k part B): the SHA-256 of the running binary and of
//! every file under `frontend/`, compared with an accepted baseline (table `integrity_baseline`).
//! Checked at start and every `interval_minutes`; a difference raises one HIGH threat
//! (`OMNIA_INTEGRITY_CHANGED`, e-mailed by the threat alerts) listing the changed paths, again
//! only when the set of changes differs. An Admin accepts the current files after an update by
//! hand; the signed update install marks the next check to accept by itself.
//!
//! Files are hashed one at a time through a small buffer; only the path → hash map of one pass
//! is kept, and one pass runs at a time. A first check with no baseline creates it silently.
//! The job is off under `threats::is_test_env()` and with `OMNIA_INTEGRITY=off` (the dev server);
//! the routes still check on request.

use crate::context::AppContext;
use crate::server_msg::Msg;
use crate::threats::NewThreat;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Read;
use std::path::Path;
use std::time::{Duration, Instant};

/// `self_defense_store` section of the switches.
pub const SECTION: &str = "integrity";
pub const THREAT_TYPE: &str = "OMNIA_INTEGRITY_CHANGED";
pub const MIN_INTERVAL_MINUTES: u32 = 5;
pub const MAX_INTERVAL_MINUTES: u32 = 1440;
/// Changed paths listed in the status, the threat and its e-mail.
pub const MAX_LISTED: usize = 50;
/// Files hashed in one pass at most (the map stays small whatever the folder holds).
const MAX_FILES: usize = 20_000;
const MAX_DEPTH: usize = 16;
const READ_BUFFER: usize = 64 * 1024;
/// How often the job looks at its switch and interval.
const TICK: Duration = Duration::from_secs(60);
const ENV: &str = "OMNIA_INTEGRITY";
/// Display prefix of the files under the web folder.
const FRONTEND_PREFIX: &str = "frontend";
const BINARY_PREFIX: &str = "binary";
/// The hash given to a file that could not be read (it then differs from the baseline).
const UNREADABLE: &str = "unreadable";

const SCHEMA: [&str; 3] = [
    "CREATE TABLE IF NOT EXISTS integrity_baseline (path TEXT PRIMARY KEY, sha256 TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS integrity_state (id INTEGER PRIMARY KEY CHECK (id = 1), baseline_at TEXT, checked_at TEXT, \
     status TEXT NOT NULL DEFAULT 'unknown', changed_json TEXT NOT NULL DEFAULT '[]', changed_total INTEGER NOT NULL DEFAULT 0, \
     alerted TEXT, accept_for_version TEXT)",
    "INSERT OR IGNORE INTO integrity_state (id) VALUES (1)",
];

/// One pass (check or accept) at a time.
static PASS_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// The switches (`self_defense.integrity`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IntegritySettings {
    pub enabled: bool,
    pub interval_minutes: u32,
}

impl Default for IntegritySettings {
    fn default() -> Self {
        Self { enabled: true, interval_minutes: 60 }
    }
}

impl IntegritySettings {
    /// The settings with the fields of a PUT body applied; `None` when a field is invalid.
    pub fn updated(&self, body: &Value) -> Option<Self> {
        let body = body.as_object()?;
        let mut next = self.clone();
        if let Some(enabled) = body.get("enabled") {
            next.enabled = enabled.as_bool()?;
        }
        if let Some(minutes) = body.get("interval_minutes") {
            let minutes = u32::try_from(minutes.as_u64()?).ok()?;
            if !(MIN_INTERVAL_MINUTES..=MAX_INTERVAL_MINUTES).contains(&minutes) {
                return None;
            }
            next.interval_minutes = minutes;
        }
        Some(next)
    }
}

pub async fn ensure_schema(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    for statement in SCHEMA {
        sqlx::query(statement).execute(pool).await?;
    }
    Ok(())
}

pub async fn load_settings(pool: &SqlitePool) -> IntegritySettings {
    crate::self_defense_store::load(pool, SECTION).await
}

// ---- hashing ------------------------------------------------------------------------------

fn hash_file(path: &Path) -> String {
    let hashed = (|| {
        let mut file = std::fs::File::open(path)?;
        let mut hasher = Sha256::new();
        let mut buffer = vec![0u8; READ_BUFFER];
        loop {
            let read = file.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
        }
        Ok::<_, std::io::Error>(hex::encode(hasher.finalize()))
    })();
    hashed.unwrap_or_else(|e| {
        tracing::warn!("Integrity: {} not readable: {e}", path.display());
        UNREADABLE.to_string()
    })
}

fn walk(dir: &Path, prefix: &str, depth: usize, out: &mut BTreeMap<String, String>) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        if out.len() >= MAX_FILES {
            tracing::warn!("Integrity: more than {MAX_FILES} files under {}, the rest is not watched", dir.display());
            return;
        }
        let path = entry.path();
        let name = format!("{prefix}/{}", entry.file_name().to_string_lossy());
        let Ok(meta) = std::fs::symlink_metadata(&path) else { continue };
        if meta.file_type().is_symlink() {
            // a link is watched by its target, never followed
            let target = std::fs::read_link(&path).map(|t| t.display().to_string()).unwrap_or_default();
            out.insert(name, format!("symlink:{target}"));
        } else if meta.is_dir() {
            if depth < MAX_DEPTH {
                walk(&path, &name, depth + 1, out);
            }
        } else if meta.is_file() {
            out.insert(name, hash_file(&path));
        }
    }
}

/// The watched files now: the binary (`binary/<name>`) and everything under `web_dir`
/// (`frontend/...`), path → SHA-256.
pub fn scan(web_dir: &Path, binary: Option<&Path>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if let Some(binary) = binary {
        let name = binary.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| "omnia".into());
        out.insert(format!("{BINARY_PREFIX}/{name}"), hash_file(binary));
    }
    walk(web_dir, FRONTEND_PREFIX, 0, &mut out);
    out
}

async fn scan_now(ctx: &AppContext) -> Result<BTreeMap<String, String>, String> {
    let web_dir = ctx.settings.web_dir.clone();
    let binary = std::env::current_exe().ok();
    tokio::task::spawn_blocking(move || scan(&web_dir, binary.as_deref())).await.map_err(|e| e.to_string())
}

/// The paths that differ (changed, added or removed), sorted.
pub fn diff(baseline: &HashMap<String, String>, current: &BTreeMap<String, String>) -> Vec<String> {
    let paths: BTreeSet<&String> = baseline.keys().chain(current.keys()).collect();
    paths.into_iter().filter(|p| baseline.get(*p) != current.get(*p)).cloned().collect()
}

/// Identifies one set of changes: the same files changed the same way give the same value.
fn fingerprint(changed: &[String], current: &BTreeMap<String, String>) -> String {
    let mut hasher = Sha256::new();
    for path in changed {
        hasher.update(path.as_bytes());
        hasher.update([0]);
        hasher.update(current.get(path).map_or("-", String::as_str).as_bytes());
        hasher.update([0]);
    }
    hex::encode(hasher.finalize())
}

// ---- state ------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    pub status: String,
    pub checked_at: Option<String>,
    pub baseline_at: Option<String>,
    pub changed: Vec<String>,
    pub changed_total: i64,
}

pub async fn status(pool: &SqlitePool) -> Result<Status, sqlx::Error> {
    ensure_schema(pool).await?;
    let (status, checked_at, baseline_at, changed_json, changed_total): (String, Option<String>, Option<String>, String, i64) =
        sqlx::query_as("SELECT status, checked_at, baseline_at, changed_json, changed_total FROM integrity_state WHERE id = 1").fetch_one(pool).await?;
    let changed = serde_json::from_str(&changed_json).unwrap_or_default();
    Ok(Status { status, checked_at, baseline_at, changed, changed_total })
}

/// The answer of `GET/PUT .../integrity`.
pub fn answer(settings: &IntegritySettings, status: &Status) -> Value {
    json!({
        "enabled": settings.enabled,
        "interval_minutes": settings.interval_minutes,
        "status": status.status,
        "checked_at": status.checked_at,
        "baseline_at": status.baseline_at,
        "changed": status.changed,
        "changed_total": status.changed_total,
    })
}

async fn store_baseline(pool: &SqlitePool, current: &BTreeMap<String, String>, now: &str) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("DELETE FROM integrity_baseline").execute(&mut *tx).await?;
    for (path, hash) in current {
        sqlx::query("INSERT INTO integrity_baseline (path, sha256) VALUES (?, ?)").bind(path).bind(hash).execute(&mut *tx).await?;
    }
    sqlx::query(
        "UPDATE integrity_state SET baseline_at = ?, checked_at = ?, status = 'ok', changed_json = '[]', changed_total = 0, \
         alerted = NULL, accept_for_version = NULL WHERE id = 1",
    )
    .bind(now)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    tx.commit().await
}

/// What one check found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// No baseline yet: the current files became it, silently.
    BaselineCreated,
    /// A signed update was installed: its files became the baseline.
    AcceptedAfterUpdate,
    Unchanged,
    /// The changed paths (all of them) and whether this set was reported now.
    Changed { paths: Vec<String>, reported: bool },
}

/// One check now (the job, a PUT, or a test).
pub async fn check(ctx: &AppContext) -> Result<Outcome, String> {
    let _pass = PASS_LOCK.lock().await;
    ensure_schema(&ctx.pool).await.map_err(|e| e.to_string())?;
    let current = scan_now(ctx).await?;
    let now = crate::util_time::now_iso();
    let pool = &ctx.pool;
    let baseline: HashMap<String, String> =
        sqlx::query_as::<_, (String, String)>("SELECT path, sha256 FROM integrity_baseline").fetch_all(pool).await.map_err(|e| e.to_string())?.into_iter().collect();
    let (pending, alerted): (Option<String>, Option<String>) =
        sqlx::query_as("SELECT accept_for_version, alerted FROM integrity_state WHERE id = 1").fetch_one(pool).await.map_err(|e| e.to_string())?;
    if baseline.is_empty() {
        store_baseline(pool, &current, &now).await.map_err(|e| e.to_string())?;
        tracing::info!("Integrity: baseline of {} file(s) created", current.len());
        return Ok(Outcome::BaselineCreated);
    }
    // only the version the update installed takes its files (not the old process before its restart)
    if pending.as_deref() == Some(crate::updates::manifest::VERSION) {
        store_baseline(pool, &current, &now).await.map_err(|e| e.to_string())?;
        let details = format!("Files of the signed update accepted ({} file(s))", current.len());
        crate::audit_chain::record(pool, crate::audit_chain::SYSTEM_ACTOR, "", "integrity_accepted", &details).await;
        return Ok(Outcome::AcceptedAfterUpdate);
    }
    let changed = diff(&baseline, &current);
    let listed: Vec<&String> = changed.iter().take(MAX_LISTED).collect();
    let status = if changed.is_empty() { "ok" } else { "changed" };
    let print = (!changed.is_empty()).then(|| fingerprint(&changed, &current));
    let report = print.is_some() && print != alerted;
    sqlx::query("UPDATE integrity_state SET checked_at = ?, status = ?, changed_json = ?, changed_total = ?, alerted = ? WHERE id = 1")
        .bind(&now)
        .bind(status)
        .bind(serde_json::to_string(&listed).unwrap_or_else(|_| "[]".into()))
        .bind(changed.len() as i64)
        .bind(&print)
        .execute(pool)
        .await
        .map_err(|e| e.to_string())?;
    if changed.is_empty() {
        return Ok(Outcome::Unchanged);
    }
    if report {
        report_change(ctx, &changed).await;
    }
    Ok(Outcome::Changed { paths: changed, reported: report })
}

async fn report_change(ctx: &AppContext, changed: &[String]) {
    let shown = changed.iter().take(MAX_LISTED).cloned().collect::<Vec<_>>().join(", ");
    let more = changed.len().saturating_sub(MAX_LISTED);
    let paths = if more > 0 { format!("{shown} (+{more})") } else { shown };
    let details = format!("Omnia's own files differ from the accepted ones ({} file(s)): {paths}", changed.len());
    tracing::warn!("Integrity: {details}");
    crate::audit_chain::record(&ctx.pool, crate::audit_chain::SYSTEM_ACTOR, "", "integrity_changed", &details).await;
    let threat = NewThreat {
        threat_type: THREAT_TYPE.into(),
        details,
        details_msg: Some(Msg::new("threat.integrity_changed").with("count", changed.len()).with("paths", paths)),
        severity: "HIGH".into(),
        hostname: Some("Omnia".into()),
        // found on this host by Omnia itself: no safe-list, no merging with other kinds of threat
        scan_finding: true,
        ..Default::default()
    };
    ctx.threats.record_quietly(threat).await;
}

/// Makes the current files the baseline (an Admin, after an update by hand).
pub async fn accept(ctx: &AppContext) -> Result<usize, String> {
    let _pass = PASS_LOCK.lock().await;
    ensure_schema(&ctx.pool).await.map_err(|e| e.to_string())?;
    let current = scan_now(ctx).await?;
    store_baseline(&ctx.pool, &current, &crate::util_time::now_iso()).await.map_err(|e| e.to_string())?;
    Ok(current.len())
}

/// Called by the signed update install once it has put the files of `version` in place (and
/// after a rollback, with the version put back): the first check run by that version takes the
/// files as they are then for the baseline, without a threat.
pub async fn accept_after_update(pool: &SqlitePool, version: &str) {
    let marked = async {
        ensure_schema(pool).await?;
        sqlx::query("UPDATE integrity_state SET accept_for_version = ? WHERE id = 1").bind(version).execute(pool).await
    };
    if let Err(e) = marked.await {
        tracing::warn!("Integrity: update not marked for acceptance: {e}");
    }
}

fn job_enabled() -> bool {
    !crate::threats::is_test_env() && !std::env::var(ENV).is_ok_and(|v| v.trim().eq_ignore_ascii_case("off"))
}

/// The periodic check (server start): at once, then every `interval_minutes` while enabled.
pub fn spawn(ctx: AppContext) {
    if !job_enabled() {
        return;
    }
    tokio::spawn(async move {
        let mut last: Option<Instant> = None;
        loop {
            let settings = load_settings(&ctx.pool).await;
            let every = Duration::from_secs(u64::from(settings.interval_minutes.max(MIN_INTERVAL_MINUTES)) * 60);
            if settings.enabled && last.is_none_or(|at| at.elapsed() >= every) {
                if let Err(e) = check(&ctx).await {
                    tracing::warn!("Integrity check not run: {e}");
                }
                last = Some(Instant::now());
            }
            tokio::time::sleep(TICK).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("omnia-integrity-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn scan_hashes_every_file_and_diff_finds_changed_added_and_removed() {
        let web = temp("scan");
        std::fs::create_dir_all(web.join("js/views")).unwrap();
        std::fs::write(web.join("index.html"), "<html>").unwrap();
        std::fs::write(web.join("js/views/a.js"), "a").unwrap();
        std::fs::write(web.join("gone.css"), "x").unwrap();
        let first = scan(&web, None);
        assert_eq!(first.keys().collect::<Vec<_>>(), ["frontend/gone.css", "frontend/index.html", "frontend/js/views/a.js"]);
        assert_eq!(first["frontend/js/views/a.js"], hex::encode(Sha256::digest(b"a")));
        let baseline: HashMap<String, String> = first.clone().into_iter().collect();
        std::fs::write(web.join("js/views/a.js"), "b").unwrap();
        std::fs::write(web.join("new.js"), "n").unwrap();
        std::fs::remove_file(web.join("gone.css")).unwrap();
        let now = scan(&web, None);
        assert_eq!(diff(&baseline, &now), ["frontend/gone.css", "frontend/js/views/a.js", "frontend/new.js"]);
        assert!(diff(&baseline, &first).is_empty());
        std::fs::remove_dir_all(web).unwrap();
    }

    #[test]
    fn the_binary_is_watched_under_its_name() {
        let web = temp("binary");
        let bin = web.join("omnia_backend_rust");
        std::fs::write(&bin, b"\x7fELF").unwrap();
        let found = scan(&web.join("missing-frontend"), Some(&bin));
        assert_eq!(found.keys().collect::<Vec<_>>(), ["binary/omnia_backend_rust"]);
        std::fs::remove_dir_all(web).unwrap();
    }

    #[test]
    fn a_put_body_is_checked_field_by_field() {
        let base = IntegritySettings::default();
        assert_eq!(base.updated(&json!({})), Some(base.clone()));
        assert_eq!(base.updated(&json!({"enabled": false, "interval_minutes": 5, "status": "ok"})), Some(IntegritySettings { enabled: false, interval_minutes: 5 }));
        for bad in [json!({"enabled": "no"}), json!({"interval_minutes": 4}), json!({"interval_minutes": 1441}), json!({"interval_minutes": 7.5}), json!([1])] {
            assert_eq!(base.updated(&bad), None, "{bad}");
        }
    }

    #[test]
    fn the_same_changes_give_the_same_fingerprint() {
        let mut current = BTreeMap::new();
        current.insert("frontend/a.js".to_string(), "1".to_string());
        let changed = vec!["frontend/a.js".to_string(), "frontend/b.js".to_string()];
        let first = fingerprint(&changed, &current);
        assert_eq!(first, fingerprint(&changed, &current));
        current.insert("frontend/a.js".to_string(), "2".to_string());
        assert_ne!(first, fingerprint(&changed, &current));
    }
}
