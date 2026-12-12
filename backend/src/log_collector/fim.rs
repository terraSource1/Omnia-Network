// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! File integrity monitoring. An Admin chooses the watched paths per agent (`fim_watch`; without
//! a choice the defaults of the agent's OS apply). The agent reports path, SHA-256, size and
//! mtime; the first report is the baseline (`fim_baseline`), later reports are compared with it
//! and every difference becomes a `log_events` row: `fim.added`, `fim.changed`, `fim.removed`
//! (removed only from a complete report). Omnia never reads the files itself.
//!
//! Secret files (`/etc/shadow`, `/etc/gshadow`, the Windows SAM/SECURITY hives...) are
//! metadata-only: the agent is told not to hash them and a hash sent anyway is dropped here, so
//! only size and mtime changes are seen. Windows services come as `service:<name>` entries when
//! the list holds `@services` (the agent hashes the service's image path and start type).

use super::clean;
use super::store::{NewEvent, Origin};
use serde_json::{json, Value};
use sqlx::SqlitePool;
use std::collections::HashMap;

pub const MAX_PATHS: usize = 64;
pub const MAX_PATH_CHARS: usize = 260;
const MAX_ENTRIES: usize = 2000;
const MAX_ENTRIES_LITE: usize = 1000;
const MAX_CHANGE_EVENTS: usize = 500;
pub const SERVICES: &str = "@services";
const SERVICE_PREFIX: &str = "service:";
/// The event recorded when new paths were left out of a full baseline.
pub const TRUNCATED_RULE: &str = "fim.truncated";
/// How often the agents are asked to report (minutes).
pub const REPORT_MINUTES: i64 = 15;

pub const LINUX_DEFAULTS: &[&str] = &[
    "/etc/passwd",
    "/etc/shadow",
    "/etc/group",
    "/etc/gshadow",
    "/etc/sudoers",
    "/etc/sudoers.d/",
    "/etc/ssh/sshd_config",
    "/etc/systemd/system/",
    "/etc/crontab",
    "/etc/hosts",
];

/// macOS (session 13b): `/etc` is `/private/etc`, the launchd folders hold the persistence plists.
pub const MACOS_DEFAULTS: &[&str] = &[
    "/etc/hosts",
    "/etc/sudoers",
    "/etc/sudoers.d/",
    "/etc/ssh/sshd_config",
    "/Library/LaunchDaemons/",
    "/Library/LaunchAgents/",
];

pub const WINDOWS_DEFAULTS: &[&str] = &[
    r"C:\Windows\System32\drivers\etc\hosts",
    r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\",
    r"C:\Users\*\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\",
    SERVICES,
];

/// Never hashed: only size and mtime are compared.
const METADATA_ONLY: &[&str] = &[
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/shadow-",
    "/etc/gshadow-",
    "/etc/security/opasswd",
    // macOS: the local password hashes
    "/etc/master.passwd",
    r"c:\windows\system32\config\sam",
    r"c:\windows\system32\config\security",
    r"c:\windows\system32\config\system",
];
/// Every file below these folders is metadata-only too (private SSH keys of root).
const METADATA_ONLY_FOLDERS: &[&str] = &["/root/.ssh/"];
/// SSH host private keys: `/etc/ssh/ssh_host_<type>_key` (the `.pub` files are hashed).
const SSH_HOST_KEY: (&str, &str) = ("/etc/ssh/ssh_host_", "_key");

/// Changes here are warnings, elsewhere notices.
const SENSITIVE: &[&str] = &["/etc/passwd", "/etc/shadow", "/etc/sudoers", "/etc/ssh/sshd_config", r"c:\windows\system32\drivers\etc\hosts"];

pub fn max_entries(lite: bool) -> usize {
    if lite { MAX_ENTRIES_LITE } else { MAX_ENTRIES }
}

/// `path` must already be normalised (`normalize_reported`) for the check to hold.
pub fn is_metadata_only(path: &str) -> bool {
    let lower = path.to_lowercase();
    METADATA_ONLY.contains(&lower.as_str())
        || METADATA_ONLY_FOLDERS.iter().any(|f| lower.starts_with(f))
        || (lower.starts_with(SSH_HOST_KEY.0) && lower.ends_with(SSH_HOST_KEY.1) && !lower[SSH_HOST_KEY.0.len()..].contains('/'))
}

/// A reported file path in one spelling: no empty, `.` or `..` segments (Linux: absolute;
/// Windows: `/` turned into `\` and lower case, as Windows compares paths). `service:` entries
/// pass as they are (lower case on Windows). None for a path to skip.
pub fn normalize_reported(path: &str, windows: bool) -> Option<String> {
    if path.to_lowercase().starts_with(SERVICE_PREFIX) {
        return Some(if windows { path.to_lowercase() } else { path.to_string() });
    }
    let path = if windows { path.replace('/', "\\").to_lowercase() } else { path.to_string() };
    let segments: Vec<&str> = path.split(if windows { '\\' } else { '/' }).collect();
    let (first, rest) = segments.split_first()?;
    let rooted = if windows { first.len() == 2 && first.as_bytes()[0].is_ascii_alphabetic() && first.as_bytes()[1] == b':' } else { first.is_empty() };
    if !rooted || rest.is_empty() || rest.iter().any(|s| s.is_empty() || *s == "." || *s == "..") {
        return None;
    }
    Some(path)
}

pub fn defaults(os: &str) -> Vec<String> {
    let list = match os {
        "windows" => WINDOWS_DEFAULTS,
        "macos" => MACOS_DEFAULTS,
        _ => LINUX_DEFAULTS,
    };
    list.iter().map(|p| p.to_string()).collect()
}

pub async fn ensure_tables(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query("CREATE TABLE IF NOT EXISTS fim_watch (agent_id INTEGER PRIMARY KEY, paths_json TEXT NOT NULL, updated_at REAL NOT NULL)").execute(pool).await?;
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS fim_baseline (agent_id INTEGER NOT NULL, path TEXT NOT NULL, sha256 TEXT, size INTEGER NOT NULL, \
         mtime REAL NOT NULL, PRIMARY KEY (agent_id, path))",
    )
    .execute(pool)
    .await?;
    sqlx::query("CREATE TABLE IF NOT EXISTS fim_generation (agent_id INTEGER PRIMARY KEY, generation INTEGER NOT NULL)").execute(pool).await.map(|_| ())
}

/// An Admin-entered path: absolute (`/...` or `X:\...`), no empty, `.` or `..` segments (a
/// folder may end with the separator), no control characters, or `@services`.
pub fn valid_path(path: &str) -> bool {
    if path == SERVICES {
        return true;
    }
    let b = path.as_bytes();
    let absolute = path.starts_with('/') || (b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\');
    let segments: Vec<&str> = path.split(['/', '\\']).collect();
    let last = segments.len() - 1;
    let segments_ok = segments.iter().enumerate().all(|(i, seg)| match *seg {
        "." | ".." => false,
        "" => (i == 0 && path.starts_with('/')) || (i == last && i > 1),
        _ => true,
    });
    absolute && segments_ok && path.chars().count() <= MAX_PATH_CHARS && !path.chars().any(|c| c.is_control())
}

/// The Admin's list: trimmed, validated, duplicates dropped. Err is a fixed code.
pub fn parse_paths(body: &Value) -> Result<Vec<String>, &'static str> {
    let items = body.get("paths").and_then(Value::as_array).ok_or("bad_paths")?;
    if items.len() > MAX_PATHS {
        return Err("too_many_paths");
    }
    let mut out: Vec<String> = Vec::new();
    for item in items {
        let path = item.as_str().map(str::trim).ok_or("bad_paths")?;
        if path.is_empty() {
            continue;
        }
        if !valid_path(path) {
            return Err("bad_path");
        }
        if !out.iter().any(|p| p == path) {
            out.push(path.to_string());
        }
    }
    Ok(out)
}

/// The watched list of an agent: its own list plus its endpoint group's paths (endpoint_groups.rs).
/// (list, custom?) where custom tells whether the agent has its own list.
pub async fn watched(pool: &SqlitePool, agent_id: i64, os: &str) -> Result<(Vec<String>, bool), sqlx::Error> {
    let (own, custom) = own_watched(pool, agent_id, os).await?;
    Ok((crate::endpoint_groups::with_group_paths(pool, agent_id, own).await?, custom))
}

/// The agent's own list: the Admin's choice, else the OS defaults. (list, custom?)
pub async fn own_watched(pool: &SqlitePool, agent_id: i64, os: &str) -> Result<(Vec<String>, bool), sqlx::Error> {
    ensure_tables(pool).await?;
    let raw: Option<String> = sqlx::query_scalar("SELECT paths_json FROM fim_watch WHERE agent_id = ?").bind(agent_id).fetch_optional(pool).await?;
    Ok(match raw.and_then(|r| serde_json::from_str::<Vec<String>>(&r).ok()) {
        Some(list) => (list.into_iter().take(MAX_PATHS).collect(), true),
        None => (defaults(os), false),
    })
}

/// Saves the Admin's list (None: back to the defaults) and forgets baseline entries no longer watched.
pub async fn set_watched(pool: &SqlitePool, agent_id: i64, os: &str, paths: Option<&[String]>) -> Result<(), sqlx::Error> {
    ensure_tables(pool).await?;
    match paths {
        Some(list) => {
            sqlx::query("INSERT INTO fim_watch (agent_id, paths_json, updated_at) VALUES (?, ?, ?) ON CONFLICT(agent_id) DO UPDATE SET paths_json = excluded.paths_json, updated_at = excluded.updated_at")
                .bind(agent_id)
                .bind(json!(list).to_string())
                .bind(crate::util_time::now_secs())
                .execute(pool)
                .await?;
        }
        None => {
            sqlx::query("DELETE FROM fim_watch WHERE agent_id = ?").bind(agent_id).execute(pool).await?;
        }
    }
    let (list, _) = watched(pool, agent_id, os).await?;
    let windows = os == "windows";
    let stored: Vec<String> = sqlx::query_scalar("SELECT path FROM fim_baseline WHERE agent_id = ?").bind(agent_id).fetch_all(pool).await?;
    for path in stored.iter().filter(|p| !covered(&list, p, windows)) {
        sqlx::query("DELETE FROM fim_baseline WHERE agent_id = ? AND path = ?").bind(agent_id).bind(path).execute(pool).await?;
    }
    Ok(())
}

/// Empties the baseline and bumps the agent's baseline generation, which the agent reads from
/// `fim-paths` and answers with its full list again. Returns the number of baseline rows removed.
pub async fn reset_baseline(pool: &SqlitePool, agent_id: i64) -> Result<u64, sqlx::Error> {
    ensure_tables(pool).await?;
    let mut tx = pool.begin().await?;
    let removed = sqlx::query("DELETE FROM fim_baseline WHERE agent_id = ?").bind(agent_id).execute(&mut *tx).await?.rows_affected();
    sqlx::query("INSERT INTO fim_generation (agent_id, generation) VALUES (?, 1) ON CONFLICT(agent_id) DO UPDATE SET generation = generation + 1").bind(agent_id).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(removed)
}

/// How many baseline resets the agent has had (0 before the first one).
pub async fn baseline_generation(pool: &SqlitePool, agent_id: i64) -> Result<i64, sqlx::Error> {
    ensure_tables(pool).await?;
    let generation: Option<i64> = sqlx::query_scalar("SELECT generation FROM fim_generation WHERE agent_id = ?").bind(agent_id).fetch_optional(pool).await?;
    Ok(generation.unwrap_or(0))
}

pub async fn baseline_count(pool: &SqlitePool, agent_id: i64) -> Result<i64, sqlx::Error> {
    ensure_tables(pool).await?;
    sqlx::query_scalar("SELECT COUNT(*) FROM fim_baseline WHERE agent_id = ?").bind(agent_id).fetch_one(pool).await
}

/// One segment of `pattern` may be `*` (the Windows user folders).
fn segment_match(pattern: &str, path: &str) -> bool {
    let p: Vec<&str> = pattern.split(['/', '\\']).collect();
    let q: Vec<&str> = path.split(['/', '\\']).collect();
    q.len() >= p.len() && p.iter().zip(&q).all(|(a, b)| *a == "*" || a == b)
}

/// A reported path is accepted only inside the watched list: the entry itself, or below a
/// watched folder. Windows paths compare without case.
pub fn covered(list: &[String], path: &str, windows: bool) -> bool {
    let norm = |s: &str| if windows { s.to_lowercase() } else { s.to_string() };
    let path_n = norm(path);
    if path_n.starts_with(SERVICE_PREFIX) {
        return list.iter().any(|w| w == SERVICES);
    }
    list.iter().filter(|w| w.as_str() != SERVICES).any(|w| {
        let w = norm(w);
        let folder = w.ends_with('/') || w.ends_with('\\');
        if w.contains('*') {
            let segments = |s: &str| s.split(['/', '\\']).count();
            return if folder { segment_match(w.trim_end_matches(['/', '\\']), &path_n) } else { segments(&w) == segments(&path_n) && segment_match(&w, &path_n) };
        }
        path_n == w || (folder && path_n.starts_with(&w)) || (!folder && path_n.starts_with(&format!("{w}/"))) || (!folder && path_n.starts_with(&format!("{w}\\")))
    })
}

#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    pub path: String,
    pub sha256: Option<String>,
    pub size: i64,
    pub mtime: f64,
}

/// One reported entry, validated: path in the watched list, hash 64 hex (dropped for
/// metadata-only paths), size and mtime numbers. None for an entry to skip.
pub fn parse_entry(item: &Value, list: &[String], windows: bool) -> Option<Entry> {
    let o = item.as_object()?;
    let raw = o.get("path")?.as_str()?;
    if raw.is_empty() || raw.chars().count() > MAX_PATH_CHARS * 2 || raw.chars().any(char::is_control) {
        return None;
    }
    // one spelling before any check: "/etc/./shadow" or "C:/Windows/..." must not slip past
    // the watched list or the metadata-only rule
    let path = normalize_reported(raw, windows)?;
    let path = path.as_str();
    if !covered(list, path, windows) {
        return None;
    }
    if o.get("missing").and_then(Value::as_bool) == Some(true) {
        return None;
    }
    let sha256 = o
        .get("sha256")
        .and_then(Value::as_str)
        .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(str::to_ascii_lowercase)
        .filter(|_| !is_metadata_only(path));
    let size = o.get("size").and_then(Value::as_i64).filter(|n| *n >= 0)?;
    let mtime = o.get("mtime").and_then(Value::as_f64).filter(|t| t.is_finite() && *t >= 0.0)?;
    Some(Entry { path: path.to_string(), sha256, size, mtime })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    Added,
    Changed,
    Removed,
}

impl Change {
    pub fn rule_id(self) -> &'static str {
        match self {
            Self::Added => "fim.added",
            Self::Changed => "fim.changed",
            Self::Removed => "fim.removed",
        }
    }
}

fn differs(old: &Entry, new: &Entry) -> bool {
    match (&old.sha256, &new.sha256) {
        (Some(a), Some(b)) => a != b || old.size != new.size,
        _ => old.size != new.size || (old.mtime - new.mtime).abs() > 0.5,
    }
}

/// The differences between the stored baseline and a report.
pub fn diff(baseline: &HashMap<String, Entry>, report: &[Entry], complete: bool) -> Vec<(Change, String)> {
    let mut out = Vec::new();
    for e in report {
        match baseline.get(&e.path) {
            None => out.push((Change::Added, e.path.clone())),
            Some(old) if differs(old, e) => out.push((Change::Changed, e.path.clone())),
            Some(_) => {}
        }
    }
    if complete {
        let reported: std::collections::HashSet<&str> = report.iter().map(|e| e.path.as_str()).collect();
        let mut removed: Vec<&String> = baseline.keys().filter(|p| !reported.contains(p.as_str())).collect();
        removed.sort();
        out.extend(removed.into_iter().map(|p| (Change::Removed, p.clone())));
    }
    out
}

/// What a report did: (baseline created?, change events, new paths left out by the cap).
pub struct Outcome {
    pub baseline_created: bool,
    pub events: Vec<NewEvent>,
    pub skipped_new: usize,
}

/// Compares a report with the baseline, updates the baseline and returns the events to store.
/// The baseline of one agent holds at most `cap` paths (`max_entries`): new paths beyond it are
/// not stored and one `fim.truncated` event says how many were left out.
pub async fn apply_report(pool: &SqlitePool, agent_id: i64, host: &str, report: &[Entry], complete: bool, cap: usize) -> Result<Outcome, sqlx::Error> {
    ensure_tables(pool).await?;
    let rows: Vec<(String, Option<String>, i64, f64)> = sqlx::query_as("SELECT path, sha256, size, mtime FROM fim_baseline WHERE agent_id = ?").bind(agent_id).fetch_all(pool).await?;
    let first = rows.is_empty();
    let baseline: HashMap<String, Entry> = rows.into_iter().map(|(path, sha256, size, mtime)| (path.clone(), Entry { path, sha256, size, mtime })).collect();
    let mut room = cap.saturating_sub(baseline.len());
    let mut skipped_new = 0;
    let report: Vec<Entry> = report
        .iter()
        .filter(|e| {
            if baseline.contains_key(&e.path) {
                return true;
            }
            if room == 0 {
                skipped_new += 1;
                return false;
            }
            room -= 1;
            true
        })
        .cloned()
        .collect();
    let report = report.as_slice();
    let changes = if first { Vec::new() } else { diff(&baseline, report, complete) };
    let mut tx = pool.begin().await?;
    for e in report {
        sqlx::query("INSERT INTO fim_baseline (agent_id, path, sha256, size, mtime) VALUES (?, ?, ?, ?, ?) ON CONFLICT(agent_id, path) DO UPDATE SET sha256 = excluded.sha256, size = excluded.size, mtime = excluded.mtime")
            .bind(agent_id)
            .bind(&e.path)
            .bind(&e.sha256)
            .bind(e.size)
            .bind(e.mtime)
            .execute(&mut *tx)
            .await?;
    }
    for (_, path) in changes.iter().filter(|(c, _)| *c == Change::Removed) {
        sqlx::query("DELETE FROM fim_baseline WHERE agent_id = ? AND path = ?").bind(agent_id).bind(path).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    let now = crate::util_time::now_secs();
    let mut events: Vec<NewEvent> = changes
        .iter()
        .take(MAX_CHANGE_EVENTS)
        .map(|(change, path)| {
            let sensitive = SENSITIVE.contains(&path.to_lowercase().as_str());
            let mut event = NewEvent::new(Origin::Fim, now, host.to_string(), clean(path, MAX_PATH_CHARS * 2));
            event.agent_id = Some(agent_id);
            event.app = "fim".into();
            event.rule_id = Some(change.rule_id().to_string());
            event.severity = if sensitive { super::rules::SEV_WARNING } else { super::rules::SEV_NOTICE };
            event
        })
        .collect();
    if first && !report.is_empty() {
        let mut event = NewEvent::new(Origin::Fim, now, host.to_string(), report.len().to_string());
        event.agent_id = Some(agent_id);
        event.app = "fim".into();
        event.rule_id = Some("fim.baseline".into());
        event.severity = 6;
        events.push(event);
    }
    if skipped_new > 0 {
        let mut event = NewEvent::new(Origin::Fim, now, host.to_string(), skipped_new.to_string());
        event.agent_id = Some(agent_id);
        event.app = "fim".into();
        event.rule_id = Some(TRUNCATED_RULE.into());
        event.severity = super::rules::SEV_WARNING;
        events.push(event);
    }
    Ok(Outcome { baseline_created: first && !report.is_empty(), events, skipped_new })
}

/// What the agent is told to watch (`GET /api/endpoint/fim-paths`).
pub async fn agent_view(pool: &SqlitePool, agent_id: i64, os: &str, lite: bool) -> Result<Value, sqlx::Error> {
    let (paths, custom) = watched(pool, agent_id, os).await?;
    let metadata_only: Vec<&String> = paths.iter().filter(|p| is_metadata_only(p)).collect();
    let generation = baseline_generation(pool, agent_id).await?;
    Ok(json!({ "paths": paths, "custom": custom, "metadata_only": metadata_only, "report_minutes": REPORT_MINUTES, "max_entries": max_entries(lite), "baseline_generation": generation }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::log_collector::store;

    fn list(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn admin_paths_are_validated() {
        assert!(valid_path("/etc/passwd") && valid_path(r"C:\Windows\x") && valid_path(SERVICES));
        for bad in ["etc/passwd", "/etc/../root", "C:relative", "/a\nb", ""] {
            assert!(!valid_path(bad), "{bad:?}");
        }
        assert_eq!(parse_paths(&json!({ "paths": ["/etc/hosts", " /etc/hosts ", ""] })).unwrap(), ["/etc/hosts"]);
        assert_eq!(parse_paths(&json!({ "paths": ["../x"] })), Err("bad_path"));
        assert_eq!(parse_paths(&json!({ "paths": vec!["/x"; MAX_PATHS + 1] })), Err("too_many_paths"));
        assert_eq!(parse_paths(&json!({})), Err("bad_paths"));
    }

    #[test]
    fn only_watched_paths_are_accepted() {
        let linux = list(LINUX_DEFAULTS);
        assert!(covered(&linux, "/etc/passwd", false));
        assert!(covered(&linux, "/etc/sudoers.d/90-admins", false));
        assert!(!covered(&linux, "/etc/passwd.bak", false));
        assert!(!covered(&linux, "/home/bob/secret", false));
        assert!(!covered(&linux, "service:sshd", false));
        let win = list(WINDOWS_DEFAULTS);
        assert!(covered(&win, r"c:\windows\system32\drivers\etc\HOSTS", true));
        assert!(covered(&win, r"C:\Users\bob\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\evil.lnk", true));
        assert!(!covered(&win, r"C:\Users\bob\Desktop\x.txt", true));
        assert!(covered(&win, "service:EvilSvc", true));
    }

    #[test]
    fn secret_files_never_keep_a_hash() {
        let linux = list(LINUX_DEFAULTS);
        let hash = "a".repeat(64);
        let shadow = parse_entry(&json!({ "path": "/etc/shadow", "sha256": hash, "size": 10, "mtime": 5.0 }), &linux, false).unwrap();
        assert_eq!(shadow.sha256, None);
        let passwd = parse_entry(&json!({ "path": "/etc/passwd", "sha256": "A".repeat(64), "size": 10, "mtime": 5.0 }), &linux, false).unwrap();
        assert_eq!(passwd.sha256, Some(hash));
        assert!(parse_entry(&json!({ "path": "/etc/passwd", "size": -1, "mtime": 5.0 }), &linux, false).is_none());
        assert!(parse_entry(&json!({ "path": "/root/x", "size": 1, "mtime": 5.0 }), &linux, false).is_none());
        assert!(parse_entry(&json!({ "path": "/etc/passwd", "missing": true }), &linux, false).is_none());
        assert!(defaults("linux").iter().any(|p| is_metadata_only(p)));
        assert!(defaults("macos").contains(&"/Library/LaunchDaemons/".to_string()));
        assert!(defaults("macos").iter().all(|p| valid_path(p)));
        assert!(is_metadata_only("/etc/master.passwd"));
    }

    #[test]
    fn reported_paths_have_one_spelling() {
        let linux = list(LINUX_DEFAULTS);
        let hash = "a".repeat(64);
        // dot segments and doubled slashes are skipped, never matched past the secret list
        for sneaky in ["/etc/./shadow", "/etc//shadow", "/etc/sudoers.d/../shadow", "etc/shadow", "/etc/shadow/"] {
            assert!(parse_entry(&json!({ "path": sneaky, "sha256": hash, "size": 1, "mtime": 1.0 }), &linux, false).is_none(), "{sneaky}");
        }
        assert_eq!(normalize_reported("C:/Windows/System32/config/SAM", true).as_deref(), Some(r"c:\windows\system32\config\sam"));
        assert_eq!(normalize_reported(r"\\?\C:\x", true), None);
        assert_eq!(normalize_reported("service:EvilSvc", true).as_deref(), Some("service:evilsvc"));
        let win = list(&[r"C:\Windows\System32\config\"]);
        let sam = parse_entry(&json!({ "path": "C:/Windows/System32/config/SAM", "sha256": hash, "size": 1, "mtime": 1.0 }), &win, true).unwrap();
        assert_eq!((sam.path.as_str(), sam.sha256.as_deref()), (r"c:\windows\system32\config\sam", None));
        // more secret files: SSH private keys
        assert!(is_metadata_only("/etc/ssh/ssh_host_ed25519_key") && is_metadata_only("/root/.ssh/id_rsa"));
        assert!(!is_metadata_only("/etc/ssh/ssh_host_ed25519_key.pub") && !is_metadata_only("/etc/ssh/sshd_config"));
        // the Admin list too
        for bad in ["/etc//x", "/etc/./x", "/", r"C:\", r"C:\a\\b"] {
            assert!(!valid_path(bad), "{bad:?}");
        }
        assert!(valid_path("/etc/sudoers.d/") && valid_path(r"C:\Users\*\Startup\"));
    }

    #[tokio::test]
    async fn baseline_then_changes_become_events() {
        let pool = store::test_pool().await;
        let e = |path: &str, sha: &str, size: i64| Entry { path: path.into(), sha256: Some(sha.repeat(64)), size, mtime: 1.0 };
        let first = apply_report(&pool, 1, "web01", &[e("/etc/passwd", "a", 10), e("/etc/hosts", "b", 5)], true, 2000).await.unwrap();
        assert!(first.baseline_created);
        assert_eq!(first.events.len(), 1);
        assert_eq!(first.events[0].rule_id.as_deref(), Some("fim.baseline"));
        let second = apply_report(&pool, 1, "web01", &[e("/etc/passwd", "c", 10), e("/etc/crontab", "d", 1)], true, 2000).await.unwrap();
        let got: Vec<(String, String)> = second.events.iter().map(|ev| (ev.rule_id.clone().unwrap(), ev.message.clone())).collect();
        assert_eq!(
            got,
            [("fim.changed".into(), "/etc/passwd".into()), ("fim.added".into(), "/etc/crontab".into()), ("fim.removed".into(), "/etc/hosts".into())]
        );
        assert_eq!(second.events[0].severity, super::super::rules::SEV_WARNING);
        // an incomplete report never removes
        let third = apply_report(&pool, 1, "web01", &[e("/etc/passwd", "c", 10)], false, 2000).await.unwrap();
        assert!(third.events.is_empty());
        assert_eq!(baseline_count(&pool, 1).await.unwrap(), 2);
        // a narrower list forgets what is no longer watched
        set_watched(&pool, 1, "linux", Some(&list(&["/etc/passwd"]))).await.unwrap();
        assert_eq!(baseline_count(&pool, 1).await.unwrap(), 1);
        assert_eq!(watched(&pool, 1, "linux").await.unwrap(), (list(&["/etc/passwd"]), true));
        set_watched(&pool, 1, "linux", None).await.unwrap();
        assert!(!watched(&pool, 1, "linux").await.unwrap().1);
    }

    #[tokio::test]
    async fn a_baseline_reset_tells_the_agent_to_send_its_list_again() {
        let pool = store::test_pool().await;
        let generation = |view: Value| view["baseline_generation"].as_u64();
        assert_eq!(generation(agent_view(&pool, 4, "linux", false).await.unwrap()), Some(0));
        reset_baseline(&pool, 4).await.unwrap();
        assert_eq!(generation(agent_view(&pool, 4, "linux", false).await.unwrap()), Some(1));
        reset_baseline(&pool, 4).await.unwrap();
        assert_eq!(generation(agent_view(&pool, 4, "linux", false).await.unwrap()), Some(2));
        assert_eq!(generation(agent_view(&pool, 5, "linux", false).await.unwrap()), Some(0), "per agent");
    }

    #[tokio::test]
    async fn the_baseline_of_one_agent_is_capped() {
        let pool = store::test_pool().await;
        let e = |path: &str| Entry { path: path.into(), sha256: Some("a".repeat(64)), size: 1, mtime: 1.0 };
        let first = apply_report(&pool, 2, "pc", &[e("/a"), e("/b"), e("/c")], true, 2).await.unwrap();
        assert_eq!(first.skipped_new, 1);
        assert_eq!(baseline_count(&pool, 2).await.unwrap(), 2);
        let rules: Vec<_> = first.events.iter().map(|ev| (ev.rule_id.clone().unwrap(), ev.message.clone())).collect();
        assert_eq!(rules, [("fim.baseline".to_string(), "2".to_string()), (TRUNCATED_RULE.to_string(), "1".to_string())]);
        // known paths still update; a new one stays out and is not reported as added
        let second = apply_report(&pool, 2, "pc", &[Entry { size: 9, ..e("/a") }, e("/b"), e("/d")], false, 2).await.unwrap();
        let rules: Vec<_> = second.events.iter().map(|ev| ev.rule_id.clone().unwrap()).collect();
        assert_eq!(rules, ["fim.changed", TRUNCATED_RULE]);
        assert_eq!(baseline_count(&pool, 2).await.unwrap(), 2);
    }
}
