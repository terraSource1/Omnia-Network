// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Agent Shield schema. Every module calls `ensure_schema` before touching its tables (idempotent).
//! Changes to these tables go through the integrator: the parts only add columns they own, with
//! `ALTER TABLE ... ADD COLUMN` guarded by a column check, never by editing the statements below.

use sqlx::SqlitePool;

const SCHEMA: &[&str] = &[
    // inventory: `managed` agents run in Omnia's sandbox, `external` ones are only recorded
    "CREATE TABLE IF NOT EXISTS shield_agents (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE, \
     kind TEXT NOT NULL CHECK (kind IN ('managed','external')), owner TEXT NOT NULL DEFAULT '', vendor TEXT NOT NULL DEFAULT '', \
     description TEXT NOT NULL DEFAULT '', runs_where TEXT NOT NULL DEFAULT '', data_access TEXT NOT NULL DEFAULT '', \
     permissions TEXT NOT NULL DEFAULT '', risk TEXT NOT NULL DEFAULT 'unknown', review_due TEXT, \
     current_version_id INTEGER, entry_command TEXT NOT NULL DEFAULT '[]', mem_limit_mb INTEGER NOT NULL DEFAULT 512, \
     nproc_limit INTEGER NOT NULL DEFAULT 64, max_runtime_min INTEGER NOT NULL DEFAULT 0, \
     status TEXT NOT NULL DEFAULT 'stopped', killed INTEGER NOT NULL DEFAULT 0, \
     created_at TEXT NOT NULL, created_by TEXT NOT NULL, updated_at TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS shield_versions (id INTEGER PRIMARY KEY AUTOINCREMENT, agent_id INTEGER NOT NULL, \
     version_no INTEGER NOT NULL, archive_file TEXT NOT NULL, manifest_json TEXT NOT NULL, manifest_sha256 TEXT NOT NULL, \
     signature_hex TEXT NOT NULL, size_bytes INTEGER NOT NULL, file_count INTEGER NOT NULL, note TEXT NOT NULL DEFAULT '', \
     created_at TEXT NOT NULL, created_by TEXT NOT NULL, UNIQUE (agent_id, version_no))",
    "CREATE TABLE IF NOT EXISTS shield_runs (id INTEGER PRIMARY KEY AUTOINCREMENT, agent_id INTEGER NOT NULL, \
     version_id INTEGER NOT NULL, started_at TEXT NOT NULL, started_by TEXT NOT NULL, stopped_at TEXT, stop_reason TEXT, \
     exit_code INTEGER, pid INTEGER, peak_rss_kb INTEGER)",
    "CREATE TABLE IF NOT EXISTS shield_egress (id INTEGER PRIMARY KEY AUTOINCREMENT, agent_id INTEGER NOT NULL, \
     host TEXT NOT NULL, port INTEGER NOT NULL DEFAULT 443, internal INTEGER NOT NULL DEFAULT 0, \
     created_at TEXT NOT NULL, created_by TEXT NOT NULL, UNIQUE (agent_id, host, port))",
    "CREATE TABLE IF NOT EXISTS shield_upstreams (id INTEGER PRIMARY KEY AUTOINCREMENT, agent_id INTEGER NOT NULL, \
     name TEXT NOT NULL, base_url TEXT NOT NULL, header_name TEXT NOT NULL, secret_sealed TEXT NOT NULL, \
     created_at TEXT NOT NULL, created_by TEXT NOT NULL, UNIQUE (agent_id, name))",
    "CREATE TABLE IF NOT EXISTS shield_tool_rules (id INTEGER PRIMARY KEY AUTOINCREMENT, agent_id INTEGER NOT NULL, \
     tool_pattern TEXT NOT NULL, level TEXT NOT NULL CHECK (level IN ('off','suggest','confirm','auto')), \
     created_at TEXT NOT NULL, created_by TEXT NOT NULL, UNIQUE (agent_id, tool_pattern))",
    "CREATE TABLE IF NOT EXISTS shield_guard_requests (id INTEGER PRIMARY KEY AUTOINCREMENT, agent_id INTEGER NOT NULL, \
     run_id INTEGER NOT NULL, tool TEXT NOT NULL, action TEXT NOT NULL DEFAULT '', target TEXT NOT NULL DEFAULT '', \
     args_json TEXT NOT NULL DEFAULT '{}', flags TEXT NOT NULL DEFAULT '', decision TEXT NOT NULL, reason TEXT NOT NULL DEFAULT '', \
     created_at TEXT NOT NULL, expires_at TEXT, decided_at TEXT, decided_by TEXT)",
    // append-only, hash-chained (`audit_chain`): never UPDATE or DELETE a row
    "CREATE TABLE IF NOT EXISTS shield_audit (id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL, agent_id INTEGER, \
     kind TEXT NOT NULL, actor TEXT NOT NULL, detail_json TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL)",
    "CREATE INDEX IF NOT EXISTS idx_shield_audit_agent ON shield_audit (agent_id, id)",
    "CREATE INDEX IF NOT EXISTS idx_shield_guard_agent ON shield_guard_requests (agent_id, decision, id)",
];

/// True once Agent Shield has been used on this database (its tables are created on first use,
/// so background jobs check this instead of creating them).
pub async fn schema_present(pool: &SqlitePool) -> Result<bool, sqlx::Error> {
    let row: Option<(i64,)> = sqlx::query_as("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'shield_runs'")
        .fetch_optional(pool)
        .await?;
    Ok(row.is_some())
}

pub async fn ensure_schema(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    for statement in SCHEMA {
        sqlx::query(statement).execute(pool).await?;
    }
    Ok(())
}
