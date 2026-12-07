// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Hash-chained security audit trail (session 19k part B): table `security_audit_chain`, one row
//! per security event, each carrying the SHA-256 of the previous row's hash plus its own fields,
//! so an edited, inserted or deleted row breaks the chain (`verify`). The newest
//! `RETAINED_ROWS` rows are kept; the hash of the last pruned row stays in
//! `security_audit_anchor`, so the remaining chain still verifies.
//!
//! `record` also appends the old text line to `logs/security_audit.log` (`audit.rs`), found
//! through the database the pool opens (`attach_text_log`, set by `app::context`).
//! Places that already write their own text line add only the chain row (`chain`, `chain_here`).
//!
//! Inside a request, `request_scope` (a layer in app.rs, inside the access check) remembers who
//! asks and from where, so a handler records with `record_here` / `chain_here` in one line.
//! The chain resists edits of the database by hand, not someone able to rewrite every row.

use crate::audit::AuditLog;
use axum::extract::{ConnectInfo, Request};
use axum::middleware::Next;
use axum::response::Response;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Mutex;

/// Hash of the row before the first one.
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";
/// Rows kept; older ones are pruned behind the anchor.
pub const RETAINED_ROWS: i64 = 200_000;
/// Pruning runs after every this many rows.
const PRUNE_EVERY: i64 = 1_000;
/// Rows read at a time by `verify` (bounded memory whatever the table size).
const VERIFY_BATCH: i64 = 2_000;
/// Longest stored field, in characters (a row stays small whatever the caller passes).
const MAX_FIELD_CHARS: usize = 2_000;
/// Databases whose text log is known (one per app context; tests open many).
const MAX_TEXT_LOGS: usize = 64;
/// The actor of a request made without a session.
const NO_SESSION_ACTOR: &str = "anonymous";
/// The actor of the local console (no session, loopback).
const CONSOLE_ACTOR: &str = "local console";
/// The actor of a background job.
pub const SYSTEM_ACTOR: &str = "system";

const SCHEMA: [&str; 3] = [
    "CREATE TABLE IF NOT EXISTS security_audit_chain (id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL, actor TEXT NOT NULL, \
     ip TEXT NOT NULL, event TEXT NOT NULL, details TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL)",
    "CREATE INDEX IF NOT EXISTS idx_security_audit_chain_event ON security_audit_chain(event)",
    "CREATE TABLE IF NOT EXISTS security_audit_anchor (id INTEGER PRIMARY KEY CHECK (id = 1), pruned_through INTEGER NOT NULL, hash TEXT NOT NULL)",
];

/// Writes are serialised in-process so two rows never take the same `prev_hash`.
static WRITE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
static TEXT_LOGS: Mutex<Vec<(PathBuf, AuditLog)>> = Mutex::new(Vec::new());

#[derive(Clone)]
struct Who {
    actor: String,
    ip: String,
}

tokio::task_local! {
    static WHO: Who;
}

pub async fn ensure_schema(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    for statement in SCHEMA {
        sqlx::query(statement).execute(pool).await?;
    }
    Ok(())
}

/// The text log of the database `pool` opens (called once per app context).
pub fn attach_text_log(pool: &SqlitePool, log: AuditLog) {
    let db = pool.connect_options().get_filename().to_path_buf();
    let mut logs = TEXT_LOGS.lock().unwrap_or_else(|e| e.into_inner());
    logs.retain(|(path, _)| *path != db);
    logs.push((db, log));
    if logs.len() > MAX_TEXT_LOGS {
        logs.remove(0);
    }
}

fn write_text_line(pool: &SqlitePool, event: &str, details: &str, ip: &str) {
    let db = pool.connect_options().get_filename().to_path_buf();
    let log = TEXT_LOGS.lock().unwrap_or_else(|e| e.into_inner()).iter().find(|(path, _)| *path == db).map(|(_, log)| log.clone());
    if let Some(log) = log {
        log.record(event, details, ip);
    }
}

fn clip(value: &str) -> String {
    value.chars().take(MAX_FIELD_CHARS).collect()
}

fn row_hash(prev_hash: &str, at: &str, actor: &str, ip: &str, event: &str, details: &str) -> String {
    let mut hasher = Sha256::new();
    // each part with its length first: "a|b" + "c" never hashes like "a" + "b|c"
    for part in [prev_hash, at, actor, ip, event, details] {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part.as_bytes());
    }
    hex::encode(hasher.finalize())
}

/// Records one security event (who, from where, what): the chain row and the text log line.
/// Never fails the caller.
pub async fn record(pool: &SqlitePool, actor: &str, ip: &str, event: &str, details: &str) {
    write_text_line(pool, event, details, ip);
    chain(pool, actor, ip, event, details).await;
}

/// The chain row only, for a place that writes its own text log line. Never fails the caller.
pub async fn chain(pool: &SqlitePool, actor: &str, ip: &str, event: &str, details: &str) {
    if let Err(e) = append(pool, actor, ip, event, details).await {
        tracing::error!("Security audit chain not written ({event}): {e}");
    }
}

/// `chain` from code that cannot wait (the row is written by a task of its own).
pub fn chain_detached(pool: &SqlitePool, actor: &str, ip: &str, event: &str, details: &str) {
    let (pool, actor, ip, event, details) = (pool.clone(), actor.to_string(), ip.to_string(), event.to_string(), details.to_string());
    tokio::spawn(async move { chain(&pool, &actor, &ip, &event, &details).await });
}

/// Who the current request is (user and client address), or the system outside a request.
fn who() -> (String, String) {
    WHO.try_with(|who| (who.actor.clone(), who.ip.clone())).unwrap_or_else(|_| (SYSTEM_ACTOR.to_string(), String::new()))
}

/// The user of the current request (the system outside a request).
pub fn current_actor() -> String {
    who().0
}

/// `record` with the user and address of the current request.
pub async fn record_here(pool: &SqlitePool, event: &str, details: &str) {
    let (actor, ip) = who();
    record(pool, &actor, &ip, event, details).await;
}

/// `chain` with the user and address of the current request.
pub async fn chain_here(pool: &SqlitePool, event: &str, details: &str) {
    let (actor, ip) = who();
    chain(pool, &actor, &ip, event, details).await;
}

/// The layer that remembers who makes the request, for `record_here` (inside the access check,
/// which leaves the session's scope in the request; no database read).
pub async fn request_scope(ConnectInfo(peer): ConnectInfo<SocketAddr>, req: Request, next: Next) -> Response {
    let username = req.extensions().get::<crate::scope::Scope>().map(|s| s.username.clone()).unwrap_or_default();
    let actor = if !username.is_empty() {
        username
    } else if crate::access_control::is_local_console(peer.ip(), req.headers()) {
        CONSOLE_ACTOR.to_string()
    } else {
        NO_SESSION_ACTOR.to_string()
    };
    let who = Who { actor, ip: crate::firewall::client_ip(peer.ip(), req.headers()) };
    WHO.scope(who, next.run(req)).await
}

async fn anchor(pool: &SqlitePool) -> Result<Option<(i64, String)>, sqlx::Error> {
    sqlx::query_as("SELECT pruned_through, hash FROM security_audit_anchor WHERE id = 1").fetch_optional(pool).await
}

/// Appends one row; returns its id.
pub async fn append(pool: &SqlitePool, actor: &str, ip: &str, event: &str, details: &str) -> Result<i64, sqlx::Error> {
    ensure_schema(pool).await?;
    let (actor, ip, event, details) = (clip(actor), clip(ip), clip(event), clip(details));
    let _guard = WRITE_LOCK.lock().await;
    let last: Option<(String,)> = sqlx::query_as("SELECT hash FROM security_audit_chain ORDER BY id DESC LIMIT 1").fetch_optional(pool).await?;
    let prev_hash = match last {
        Some((hash,)) => hash,
        None => anchor(pool).await?.map_or_else(|| GENESIS.to_string(), |(_, hash)| hash),
    };
    let at = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let hash = row_hash(&prev_hash, &at, &actor, &ip, &event, &details);
    let id = sqlx::query("INSERT INTO security_audit_chain (at, actor, ip, event, details, prev_hash, hash) VALUES (?, ?, ?, ?, ?, ?, ?)")
        .bind(&at)
        .bind(&actor)
        .bind(&ip)
        .bind(&event)
        .bind(&details)
        .bind(&prev_hash)
        .bind(&hash)
        .execute(pool)
        .await?
        .last_insert_rowid();
    if id % PRUNE_EVERY == 0 {
        prune_locked(pool, RETAINED_ROWS).await?;
    }
    Ok(id)
}

/// Keeps the newest `keep` rows; the hash of the last pruned row becomes the anchor.
/// Returns how many rows were removed.
pub async fn prune(pool: &SqlitePool, keep: i64) -> Result<u64, sqlx::Error> {
    ensure_schema(pool).await?;
    let _guard = WRITE_LOCK.lock().await;
    prune_locked(pool, keep).await
}

async fn prune_locked(pool: &SqlitePool, keep: i64) -> Result<u64, sqlx::Error> {
    let cut: Option<(i64, String)> =
        sqlx::query_as("SELECT id, hash FROM security_audit_chain ORDER BY id DESC LIMIT 1 OFFSET ?").bind(keep.max(0)).fetch_optional(pool).await?;
    let Some((cut_id, cut_hash)) = cut else { return Ok(0) };
    prune_through(pool, cut_id, &cut_hash).await
}

/// Rows written more than `days` days ago go behind the anchor, like the row-count rule (the
/// retention an Admin sets in Settings → Privacy, session 20a; off unless set). Returns how many
/// rows were removed.
pub async fn prune_older_than(pool: &SqlitePool, days: i64) -> Result<u64, sqlx::Error> {
    ensure_schema(pool).await?;
    let _guard = WRITE_LOCK.lock().await;
    let cutoff = (chrono::Utc::now() - chrono::Duration::days(days.max(0))).to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    // `at` is always RFC 3339 UTC with milliseconds, so text order is time order
    let cut: Option<(i64, String)> =
        sqlx::query_as("SELECT id, hash FROM security_audit_chain WHERE at < ? ORDER BY id DESC LIMIT 1").bind(&cutoff).fetch_optional(pool).await?;
    let Some((cut_id, cut_hash)) = cut else { return Ok(0) };
    prune_through(pool, cut_id, &cut_hash).await
}

/// Deletes the rows up to `cut_id`; `cut_hash` (that row's hash) becomes the anchor. The caller
/// holds the write lock.
async fn prune_through(pool: &SqlitePool, cut_id: i64, cut_hash: &str) -> Result<u64, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let removed = sqlx::query("DELETE FROM security_audit_chain WHERE id <= ?").bind(cut_id).execute(&mut *tx).await?.rows_affected();
    sqlx::query(
        "INSERT INTO security_audit_anchor (id, pruned_through, hash) VALUES (1, ?, ?) \
         ON CONFLICT(id) DO UPDATE SET pruned_through = excluded.pruned_through, hash = excluded.hash",
    )
    .bind(cut_id)
    .bind(cut_hash)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    tracing::info!("Security audit chain: {removed} old row(s) pruned, anchor at row {cut_id}");
    Ok(removed)
}

/// What `rewrite` did: rows whose fields changed, rows whose hash was recomputed, and the hash of
/// the newest row before and after.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Rewrite {
    pub changed: u64,
    pub rehashed: u64,
    pub head_before: String,
    pub head_after: String,
}

#[derive(Debug)]
pub enum RewriteError {
    /// The chain was already broken at this row: nothing was written.
    Broken(i64),
    Db(sqlx::Error),
}

impl From<sqlx::Error> for RewriteError {
    fn from(e: sqlx::Error) -> Self {
        Self::Db(e)
    }
}

/// The new `(actor, ip, details)` of a row to change, or `None` to keep it.
pub type RowEdit<'a> = dyn FnMut(&str, &str, &str) -> Option<(String, String, String)> + Send + 'a;

/// Changes rows in place and keeps the chain verifiable: every row is checked while it is read (a
/// chain already broken is left as it is: `Broken`, nothing written), `edit` gives the new fields
/// of the rows to change, and every hash from the first changed row on is recomputed in one
/// transaction. Only the erasure of a person's data uses it (`privacy::person`, session 20a),
/// and it records the erasure in the chain right after, with the head hashes before and after.
pub async fn rewrite(pool: &SqlitePool, edit: &mut RowEdit<'_>) -> Result<Rewrite, RewriteError> {
    ensure_schema(pool).await?;
    let _guard = WRITE_LOCK.lock().await;
    let mut tx = pool.begin().await?;
    let anchor_hash: Option<(String,)> = sqlx::query_as("SELECT hash FROM security_audit_anchor WHERE id = 1").fetch_optional(&mut *tx).await?;
    let mut stored_prev = anchor_hash.map_or_else(|| GENESIS.to_string(), |(hash,)| hash);
    let mut new_prev = stored_prev.clone();
    let mut done = Rewrite { head_before: stored_prev.clone(), head_after: stored_prev.clone(), ..Rewrite::default() };
    let mut after = 0_i64;
    loop {
        let rows: Vec<ChainRow> = sqlx::query_as(
            "SELECT id, at, actor, ip, event, details, prev_hash, hash FROM security_audit_chain WHERE id > ? ORDER BY id LIMIT ?",
        )
        .bind(after)
        .bind(VERIFY_BATCH)
        .fetch_all(&mut *tx)
        .await?;
        let Some(last) = rows.last() else { break };
        after = last.0;
        for (id, at, actor, ip, event, details, prev_hash, hash) in rows {
            if prev_hash != stored_prev || row_hash(&prev_hash, &at, &actor, &ip, &event, &details) != hash {
                return Err(RewriteError::Broken(id));
            }
            stored_prev = hash.clone();
            let edited = edit(&actor, &ip, &details).map(|(a, i, d)| (clip(&a), clip(&i), clip(&d)));
            let changed = edited.is_some();
            let (actor, ip, details) = edited.unwrap_or((actor, ip, details));
            let new_hash = row_hash(&new_prev, &at, &actor, &ip, &event, &details);
            if changed || new_hash != hash {
                sqlx::query("UPDATE security_audit_chain SET actor = ?, ip = ?, details = ?, prev_hash = ?, hash = ? WHERE id = ?")
                    .bind(&actor)
                    .bind(&ip)
                    .bind(&details)
                    .bind(&new_prev)
                    .bind(&new_hash)
                    .bind(id)
                    .execute(&mut *tx)
                    .await?;
                done.changed += u64::from(changed);
                done.rehashed += 1;
            }
            new_prev = new_hash;
        }
    }
    tx.commit().await?;
    done.head_before = stored_prev;
    done.head_after = new_prev;
    Ok(done)
}

/// The result of `verify`: `broken_at` is the first row that does not match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verification {
    pub ok: bool,
    pub checked: i64,
    pub broken_at: Option<i64>,
}

impl Verification {
    pub fn to_json(&self) -> Value {
        json!({ "ok": self.ok, "checked": self.checked, "broken_at": self.broken_at })
    }
}

type ChainRow = (i64, String, String, String, String, String, String, String);

/// Walks the whole chain from the anchor (or the genesis hash), a batch at a time.
pub async fn verify(pool: &SqlitePool) -> Result<Verification, sqlx::Error> {
    ensure_schema(pool).await?;
    let mut expected_prev = anchor(pool).await?.map_or_else(|| GENESIS.to_string(), |(_, hash)| hash);
    let (mut after, mut checked) = (0_i64, 0_i64);
    loop {
        let rows: Vec<ChainRow> = sqlx::query_as(
            "SELECT id, at, actor, ip, event, details, prev_hash, hash FROM security_audit_chain WHERE id > ? ORDER BY id LIMIT ?",
        )
        .bind(after)
        .bind(VERIFY_BATCH)
        .fetch_all(pool)
        .await?;
        let Some(last) = rows.last() else { break };
        after = last.0;
        for (id, at, actor, ip, event, details, prev_hash, hash) in rows {
            checked += 1;
            if prev_hash != expected_prev || row_hash(&prev_hash, &at, &actor, &ip, &event, &details) != hash {
                return Ok(Verification { ok: false, checked, broken_at: Some(id) });
            }
            expected_prev = hash;
        }
    }
    Ok(Verification { ok: true, checked, broken_at: None })
}

/// One page of the trail, newest first, with the number of matching rows. `event` matches the
/// event itself or its family (`settings_changed` matches `settings_changed:login`).
pub async fn list(pool: &SqlitePool, event: Option<&str>, limit: i64, offset: i64) -> Result<(Vec<Value>, i64), sqlx::Error> {
    ensure_schema(pool).await?;
    let event = event.map(str::trim).filter(|e| !e.is_empty());
    let filter = if event.is_some() { " WHERE event = ? OR substr(event, 1, length(?) + 1) = ? || ':'" } else { "" };
    let count_sql = format!("SELECT COUNT(*) FROM security_audit_chain{filter}");
    let page_sql = format!("SELECT id, at, actor, ip, event, details FROM security_audit_chain{filter} ORDER BY id DESC LIMIT ? OFFSET ?");
    let mut count = sqlx::query_scalar::<_, i64>(&count_sql);
    let mut page = sqlx::query_as::<_, (i64, String, String, String, String, String)>(&page_sql);
    if let Some(e) = event {
        count = count.bind(e).bind(e).bind(e);
        page = page.bind(e).bind(e).bind(e);
    }
    let total = count.fetch_one(pool).await?;
    let rows = page.bind(limit).bind(offset).fetch_all(pool).await?;
    let items = rows
        .into_iter()
        .map(|(id, at, actor, ip, event, details)| json!({ "id": id, "at": at, "actor": actor, "ip": ip, "event": event, "details": details }))
        .collect();
    Ok((items, total))
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn pool() -> SqlitePool {
        SqlitePool::connect("sqlite::memory:").await.expect("memory db")
    }

    #[tokio::test]
    async fn an_intact_chain_verifies_and_an_edited_row_is_found() {
        let pool = pool().await;
        append(&pool, "admin", "10.0.0.1", "login_ok", "User 'admin'").await.unwrap();
        let second = append(&pool, "admin", "10.0.0.1", "user_created", "user 'bob'").await.unwrap();
        append(&pool, "system", "", "integrity_accepted", "").await.unwrap();
        assert_eq!(verify(&pool).await.unwrap(), Verification { ok: true, checked: 3, broken_at: None });
        sqlx::query("UPDATE security_audit_chain SET details = 'user ''eve''' WHERE id = ?").bind(second).execute(&pool).await.unwrap();
        assert_eq!(verify(&pool).await.unwrap(), Verification { ok: false, checked: 2, broken_at: Some(second) });
    }

    #[tokio::test]
    async fn a_deleted_row_breaks_the_chain() {
        let pool = pool().await;
        let first = append(&pool, "a", "", "x", "").await.unwrap();
        let second = append(&pool, "a", "", "y", "").await.unwrap();
        sqlx::query("DELETE FROM security_audit_chain WHERE id = ?").bind(first).execute(&pool).await.unwrap();
        assert_eq!(verify(&pool).await.unwrap().broken_at, Some(second));
    }

    #[tokio::test]
    async fn pruning_keeps_the_newest_rows_and_the_chain_still_verifies() {
        let pool = pool().await;
        for n in 0..10 {
            append(&pool, "a", "", "e", &n.to_string()).await.unwrap();
        }
        assert_eq!(prune(&pool, 4).await.unwrap(), 6);
        let ids: Vec<i64> = sqlx::query_scalar("SELECT id FROM security_audit_chain ORDER BY id").fetch_all(&pool).await.unwrap();
        assert_eq!(ids, vec![7, 8, 9, 10]);
        assert_eq!(verify(&pool).await.unwrap(), Verification { ok: true, checked: 4, broken_at: None });
        // rows written after the pruning chain on, and the oldest kept row is still guarded by the anchor
        append(&pool, "a", "", "e", "later").await.unwrap();
        assert!(verify(&pool).await.unwrap().ok);
        sqlx::query("DELETE FROM security_audit_chain WHERE id = 7").execute(&pool).await.unwrap();
        assert_eq!(verify(&pool).await.unwrap().broken_at, Some(8));
        // nothing to prune below the limit
        assert_eq!(prune(&pool, 100).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn a_rewrite_keeps_the_chain_verifiable_from_the_anchor_on() {
        let pool = pool().await;
        for n in 0..6 {
            append(&pool, if n % 2 == 0 { "bob" } else { "eve" }, "10.0.0.1", "e", &format!("row {n} by 'bob'")).await.unwrap();
        }
        prune(&pool, 4).await.unwrap();
        let mut edit = |actor: &str, ip: &str, details: &str| {
            (actor == "bob").then(|| ("erased-1".to_string(), ip.to_string(), details.replace("'bob'", "'erased-1'")))
        };
        let done = rewrite(&pool, &mut edit).await.unwrap();
        assert_eq!((done.changed, done.rehashed), (2, 4), "rows 3 and 5 changed, every row from 3 on rehashed");
        assert_ne!(done.head_before, done.head_after);
        assert_eq!(verify(&pool).await.unwrap(), Verification { ok: true, checked: 4, broken_at: None });
        let (items, _) = list(&pool, None, 10, 0).await.unwrap();
        assert!(items.iter().all(|i| i["actor"] != "bob"), "{items:?}");
        assert_eq!(items.iter().filter(|i| i["details"].as_str().unwrap().contains("'bob'")).count(), 2, "eve's rows keep their text");
        // nothing to change: nothing written
        let mut none = |_: &str, _: &str, _: &str| None;
        assert_eq!(rewrite(&pool, &mut none).await.unwrap().rehashed, 0);
        append(&pool, "a", "", "after", "").await.unwrap();
        assert!(verify(&pool).await.unwrap().ok);
    }

    #[tokio::test]
    async fn a_broken_chain_is_never_rewritten() {
        let pool = pool().await;
        for n in 0..3 {
            append(&pool, "bob", "", "e", &n.to_string()).await.unwrap();
        }
        sqlx::query("UPDATE security_audit_chain SET details = 'x' WHERE id = 2").execute(&pool).await.unwrap();
        let mut edit = |_: &str, ip: &str, d: &str| Some(("p".to_string(), ip.to_string(), d.to_string()));
        assert!(matches!(rewrite(&pool, &mut edit).await, Err(RewriteError::Broken(2))));
        let actors: Vec<String> = sqlx::query_scalar("SELECT actor FROM security_audit_chain").fetch_all(&pool).await.unwrap();
        assert_eq!(actors, ["bob", "bob", "bob"]);
    }

    /// A chained row written at `at` (the clock of `append` cannot be set).
    async fn append_at(pool: &SqlitePool, at: &str, details: &str) {
        ensure_schema(pool).await.unwrap();
        let prev: Option<String> = sqlx::query_scalar("SELECT hash FROM security_audit_chain ORDER BY id DESC LIMIT 1").fetch_optional(pool).await.unwrap();
        let prev = prev.unwrap_or_else(|| GENESIS.to_string());
        let hash = row_hash(&prev, at, "a", "", "e", details);
        sqlx::query("INSERT INTO security_audit_chain (at, actor, ip, event, details, prev_hash, hash) VALUES (?, 'a', '', 'e', ?, ?, ?)")
            .bind(at)
            .bind(details)
            .bind(&prev)
            .bind(&hash)
            .execute(pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn pruning_by_age_moves_only_old_rows_behind_the_anchor() {
        let pool = pool().await;
        append_at(&pool, "2023-05-01T10:00:00.000Z", "old 1").await;
        append_at(&pool, "2024-01-01T10:00:00.000Z", "old 2").await;
        append(&pool, "a", "", "e", "new 1").await.unwrap();
        append(&pool, "a", "", "e", "new 2").await.unwrap();
        assert!(verify(&pool).await.unwrap().ok);
        assert_eq!(prune_older_than(&pool, 365).await.unwrap(), 2);
        let left: Vec<String> = sqlx::query_scalar("SELECT details FROM security_audit_chain ORDER BY id").fetch_all(&pool).await.unwrap();
        assert_eq!(left, ["new 1", "new 2"]);
        assert_eq!(verify(&pool).await.unwrap(), Verification { ok: true, checked: 2, broken_at: None });
        assert_eq!(prune_older_than(&pool, 365).await.unwrap(), 0);
        append(&pool, "a", "", "e", "after").await.unwrap();
        assert!(verify(&pool).await.unwrap().ok);
    }

    #[tokio::test]
    async fn the_list_is_newest_first_paged_and_filters_by_event_family() {
        let pool = pool().await;
        append(&pool, "a", "", "settings_changed:login", "1").await.unwrap();
        append(&pool, "a", "", "settings_changed_other", "2").await.unwrap();
        append(&pool, "a", "", "settings_changed", "3").await.unwrap();
        append(&pool, "a", "", "login_ok", "4").await.unwrap();
        let (items, total) = list(&pool, None, 2, 0).await.unwrap();
        assert_eq!(total, 4);
        assert_eq!(items.iter().map(|i| i["details"].as_str().unwrap()).collect::<Vec<_>>(), ["4", "3"]);
        let (items, total) = list(&pool, Some("settings_changed"), 10, 0).await.unwrap();
        assert_eq!(total, 2);
        assert_eq!(items.iter().map(|i| i["details"].as_str().unwrap()).collect::<Vec<_>>(), ["3", "1"]);
        let (items, total) = list(&pool, Some("100%"), 10, 0).await.unwrap();
        assert_eq!((items.len(), total), (0, 0));
    }

    #[tokio::test]
    async fn record_writes_the_text_line_of_its_database_and_long_fields_are_clipped() {
        let dir = std::env::temp_dir().join(format!("omnia-audit-chain-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pool = SqlitePool::connect(&format!("sqlite://{}?mode=rwc", dir.join("t.db").display())).await.unwrap();
        attach_text_log(&pool, AuditLog::new(&dir));
        record(&pool, "bob", "10.0.0.9", "login_failed", "Invalid credentials for user 'bob'").await;
        chain(&pool, "bob", "10.0.0.9", "login_ok", &"x".repeat(MAX_FIELD_CHARS + 50)).await;
        let text = std::fs::read_to_string(dir.join("logs/security_audit.log")).unwrap();
        assert!(text.ends_with("] [LOGIN_FAILED] IP=10.0.0.9 | Invalid credentials for user 'bob'\n"), "{text}");
        assert_eq!(text.lines().count(), 1, "chain() adds no text line");
        let (items, _) = list(&pool, None, 10, 0).await.unwrap();
        assert_eq!(items[0]["details"].as_str().unwrap().len(), MAX_FIELD_CHARS);
        assert_eq!(items[1]["actor"], "bob");
        assert!(verify(&pool).await.unwrap().ok);
        pool.close().await;
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn outside_a_request_the_actor_is_the_system() {
        assert_eq!(who(), (SYSTEM_ACTOR.to_string(), String::new()));
        let inside = WHO.scope(Who { actor: "boss".into(), ip: "10.1.1.1".into() }, async { who() }).await;
        assert_eq!(inside, ("boss".to_string(), "10.1.1.1".to_string()));
    }
}
