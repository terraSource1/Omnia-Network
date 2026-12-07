// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Schema of the MCP server, created on first use (`ensure_schema` before writing; reads check
//! `schema_present` and never create tables). Owned by part A; add columns only with a guarded
//! `ALTER TABLE ... ADD COLUMN`. Dates are RFC 3339 text (UTC).

use sqlx::SqlitePool;

const SCHEMA: &[&str] = &[
    // one row per external agent. token_hash: SHA-256 of the bearer token, the token itself is
    // never stored. tools_json: the tool names the token may call. allowed_ips_json: IPs or CIDRs
    // the token may come from (empty = any). A revoked row stays for the call log.
    "CREATE TABLE IF NOT EXISTS mcp_tokens (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, \
     token_hash TEXT NOT NULL UNIQUE, role TEXT NOT NULL, tools_json TEXT NOT NULL DEFAULT '[]', \
     allowed_ips_json TEXT NOT NULL DEFAULT '[]', rate_per_minute INTEGER NOT NULL DEFAULT 60, expires_at TEXT, \
     created_at TEXT NOT NULL, created_by TEXT NOT NULL, last_used_at TEXT, last_ip TEXT, revoked_at TEXT, revoked_by TEXT)",
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_mcp_tokens_live_name ON mcp_tokens (name) WHERE revoked_at IS NULL",
    // every call an agent made. args_json is capped and never holds a token. outcome: ok,
    // refused, invalid, error, rate_limited, denied. flags_json: what the sanitiser replaced.
    "CREATE TABLE IF NOT EXISTS mcp_calls (id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL, token_id INTEGER, \
     token_name TEXT NOT NULL DEFAULT '', method TEXT NOT NULL, tool TEXT NOT NULL DEFAULT '', \
     args_json TEXT NOT NULL DEFAULT '{}', outcome TEXT NOT NULL, flags_json TEXT NOT NULL DEFAULT '[]', \
     duration_ms INTEGER NOT NULL DEFAULT 0, ip TEXT NOT NULL DEFAULT '')",
    "CREATE INDEX IF NOT EXISTS idx_mcp_calls_token ON mcp_calls (token_id, id)",
    "CREATE INDEX IF NOT EXISTS idx_mcp_calls_at ON mcp_calls (at)",
];

pub async fn ensure_schema(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    for statement in SCHEMA {
        sqlx::query(statement).execute(pool).await?;
    }
    Ok(())
}

pub async fn schema_present(pool: &SqlitePool) -> Result<bool, sqlx::Error> {
    let row: Option<(i64,)> =
        sqlx::query_as("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'mcp_tokens'").fetch_optional(pool).await?;
    Ok(row.is_some())
}

/// The on/off switch in `system_settings`; off when missing or unreadable.
pub const ENABLED_KEY: &str = "mcp_enabled";

pub async fn enabled(pool: &SqlitePool) -> bool {
    let value: Option<String> = sqlx::query_scalar("SELECT value FROM system_settings WHERE key = ?")
        .bind(ENABLED_KEY)
        .fetch_optional(pool)
        .await
        .unwrap_or_else(|e| {
            tracing::warn!("MCP switch unreadable: {e}");
            None
        });
    value.is_some_and(|v| v.trim() == "true")
}

pub async fn set_enabled(pool: &SqlitePool, on: bool) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO system_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
        .bind(ENABLED_KEY)
        .bind(if on { "true" } else { "false" })
        .execute(pool)
        .await
        .map(|_| ())
}

/// Largest `args_json` of a call row.
pub const ARGS_MAX_BYTES: usize = 2 * 1024;
pub const RETENTION_DAYS: i64 = 90;
pub const RETENTION_ROWS: i64 = 50_000;
/// The call log is pruned every this many rows written.
const PRUNE_EVERY: u64 = 200;
pub const CALLS_PAGE_DEFAULT: i64 = 50;
pub const CALLS_PAGE_MAX: i64 = 200;

/// One row of the call log, as the endpoint writes it. `outcome` is one of `ok`, `refused`,
/// `invalid`, `error`, `rate_limited`, `denied`.
#[derive(Debug, Clone, Default)]
pub struct Call {
    pub token_id: Option<i64>,
    pub token_name: String,
    pub method: String,
    pub tool: String,
    /// The arguments as the agent sent them; redacted and capped when written.
    pub args: Option<serde_json::Value>,
    pub outcome: &'static str,
    /// `[{path, rule}]` of the sanitiser.
    pub flags: Vec<serde_json::Value>,
    pub duration_ms: i64,
    pub ip: String,
}

/// The arguments as stored: tokens redacted, at most `ARGS_MAX_BYTES` (cut on a character
/// boundary; a cut text is no longer JSON, which the log only stores).
pub fn args_text(args: Option<&serde_json::Value>) -> String {
    let text = super::tokens::redact(&args.map(|a| a.to_string()).unwrap_or_else(|| "{}".into()));
    if text.len() <= ARGS_MAX_BYTES {
        return text;
    }
    let mut end = ARGS_MAX_BYTES;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_string()
}

static WRITTEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Writes one call row; a failure is logged and never fails the call.
pub async fn log_call(pool: &SqlitePool, call: Call) {
    if let Err(e) = write_call(pool, &call).await {
        tracing::warn!("MCP call not logged: {e}");
        return;
    }
    if WRITTEN.fetch_add(1, std::sync::atomic::Ordering::Relaxed) % PRUNE_EVERY == PRUNE_EVERY - 1 {
        if let Err(e) = prune(pool).await {
            tracing::warn!("MCP call log not pruned: {e}");
        }
    }
}

async fn write_call(pool: &SqlitePool, call: &Call) -> Result<(), sqlx::Error> {
    ensure_schema(pool).await?;
    let flags = serde_json::to_string(&call.flags).unwrap_or_else(|_| "[]".into());
    sqlx::query(
        "INSERT INTO mcp_calls (at, token_id, token_name, method, tool, args_json, outcome, flags_json, duration_ms, ip) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(super::tokens::now_text())
    .bind(call.token_id)
    .bind(&call.token_name)
    .bind(&call.method)
    .bind(&call.tool)
    .bind(args_text(call.args.as_ref()))
    .bind(call.outcome)
    .bind(flags)
    .bind(call.duration_ms)
    .bind(&call.ip)
    .execute(pool)
    .await
    .map(|_| ())
}

/// Drops rows older than `RETENTION_DAYS` and all but the newest `RETENTION_ROWS`.
pub async fn prune(pool: &SqlitePool) -> Result<u64, sqlx::Error> {
    if !schema_present(pool).await? {
        return Ok(0);
    }
    let cutoff = super::tokens::stamp(chrono::Utc::now() - chrono::Duration::days(RETENTION_DAYS));
    let old = sqlx::query("DELETE FROM mcp_calls WHERE at < ?").bind(cutoff).execute(pool).await?.rows_affected();
    let over = sqlx::query("DELETE FROM mcp_calls WHERE id <= (SELECT MAX(id) FROM mcp_calls) - ?")
        .bind(RETENTION_ROWS)
        .execute(pool)
        .await?
        .rows_affected();
    Ok(old + over)
}

/// A page of the call log, newest first: rows with `id < before_id`, of one token or all.
/// Answers the rows and the `before_id` of the next page (None on the last one).
pub async fn list_calls(pool: &SqlitePool, token_id: Option<i64>, before_id: Option<i64>, limit: i64) -> Result<(Vec<serde_json::Value>, Option<i64>), sqlx::Error> {
    if !schema_present(pool).await? {
        return Ok((Vec::new(), None));
    }
    let limit = limit.clamp(1, CALLS_PAGE_MAX);
    type Row = (i64, String, Option<i64>, String, String, String, String, String, i64, String);
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT id, at, token_id, token_name, method, tool, outcome, flags_json, duration_ms, ip FROM mcp_calls \
         WHERE (? IS NULL OR token_id = ?) AND (? IS NULL OR id < ?) ORDER BY id DESC LIMIT ?",
    )
    .bind(token_id)
    .bind(token_id)
    .bind(before_id)
    .bind(before_id)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    let next = if rows.len() as i64 == limit { rows.last().map(|r| r.0) } else { None };
    let calls = rows
        .into_iter()
        .map(|(id, at, token_id, token_name, method, tool, outcome, flags, duration_ms, ip)| {
            let flags: serde_json::Value = serde_json::from_str(&flags).unwrap_or_else(|_| serde_json::json!([]));
            serde_json::json!({"id": id, "at": at, "token_id": token_id, "token_name": token_name, "method": method, "tool": tool,
                               "outcome": outcome, "flags": flags, "duration_ms": duration_ms, "ip": ip})
        })
        .collect();
    Ok((calls, next))
}

/// Calls of each token in the last 24 hours.
pub async fn calls_last_day(pool: &SqlitePool) -> Result<std::collections::HashMap<i64, i64>, sqlx::Error> {
    if !schema_present(pool).await? {
        return Ok(Default::default());
    }
    let since = super::tokens::stamp(chrono::Utc::now() - chrono::Duration::hours(24));
    let rows: Vec<(i64, i64)> =
        sqlx::query_as("SELECT token_id, COUNT(*) FROM mcp_calls WHERE token_id IS NOT NULL AND at >= ? GROUP BY token_id").bind(since).fetch_all(pool).await?;
    Ok(rows.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn schema_is_created_once_and_twice() {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        assert!(!schema_present(&pool).await.unwrap());
        ensure_schema(&pool).await.unwrap();
        ensure_schema(&pool).await.unwrap();
        assert!(schema_present(&pool).await.unwrap());
        // a revoked token frees its name
        let insert = "INSERT INTO mcp_tokens (name, token_hash, role, created_at, created_by, revoked_at) VALUES (?, ?, 'Viewer', 't', 'admin', ?)";
        sqlx::query(insert).bind("agent").bind("h1").bind(Some("t")).execute(&pool).await.unwrap();
        sqlx::query(insert).bind("agent").bind("h2").bind(None::<String>).execute(&pool).await.unwrap();
        assert!(sqlx::query(insert).bind("agent").bind("h3").bind(None::<String>).execute(&pool).await.is_err());
    }

    async fn memory() -> SqlitePool {
        sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap()
    }

    #[test]
    fn logged_arguments_are_capped_and_never_hold_a_token() {
        let token = super::super::tokens::new_token();
        let text = args_text(Some(&serde_json::json!({"note": format!("key {token}")})));
        assert!(!text.contains(&token[10..]), "{text}");
        let long = args_text(Some(&serde_json::json!({"x": "é".repeat(3000)})));
        assert!(long.len() <= ARGS_MAX_BYTES);
        assert_eq!(args_text(None), "{}");
    }

    #[tokio::test]
    async fn calls_are_paged_and_pruned() {
        let pool = memory().await;
        assert_eq!(list_calls(&pool, None, None, 10).await.unwrap().0.len(), 0);
        for n in 0..5 {
            let call = Call { token_id: Some(n % 2), token_name: "a".into(), method: "tools/call".into(), outcome: "ok", ..Default::default() };
            write_call(&pool, &call).await.unwrap();
        }
        let (page, next) = list_calls(&pool, None, None, 2).await.unwrap();
        assert_eq!(page.iter().map(|c| c["id"].as_i64().unwrap()).collect::<Vec<_>>(), vec![5, 4]);
        assert_eq!(next, Some(4));
        let (rest, next) = list_calls(&pool, None, Some(4), 10).await.unwrap();
        assert_eq!(rest.len(), 3);
        assert_eq!(next, None);
        assert_eq!(list_calls(&pool, Some(1), None, 10).await.unwrap().0.len(), 2);
        assert_eq!(calls_last_day(&pool).await.unwrap().get(&0), Some(&3));
        sqlx::query("UPDATE mcp_calls SET at = '2001-01-01T00:00:00Z' WHERE id = 1").execute(&pool).await.unwrap();
        assert_eq!(prune(&pool).await.unwrap(), 1);
    }

    #[tokio::test]
    async fn the_switch_is_off_by_default() {
        let pool = memory().await;
        sqlx::query("CREATE TABLE system_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)").execute(&pool).await.unwrap();
        assert!(!enabled(&pool).await);
        set_enabled(&pool, true).await.unwrap();
        assert!(enabled(&pool).await);
        set_enabled(&pool, false).await.unwrap();
        assert!(!enabled(&pool).await);
    }
}
