// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Schema of the server inventory, created on first use (`ensure_schema` before writing; reads
//! check `schema_present` and never create tables). Every table but `ssh_hosts` holds only the
//! latest snapshot of a host, keyed by `(source_kind, source_id)`: a new collection replaces the
//! host's rows in one transaction. Add columns only with a guarded `ALTER TABLE ... ADD COLUMN`.
//! Dates are RFC 3339 text (UTC).

use sqlx::SqlitePool;

const SCHEMA: &[&str] = &[
    // Linux servers read over SSH (part A). auth: 'key' (Omnia's own key) or 'password'
    // (password_sealed, sealed with secret_box, never returned). host_key: the pinned public key
    // line an Admin accepted; host_key_sha256 its fingerprint. last_error: a fixed code.
    // from_address: the address this server sees Omnia from (`onboarding::parse_from`), NULL:
    // the installation's default (session 20a-ssh; added to older tables by `ensure_schema`).
    "CREATE TABLE IF NOT EXISTS ssh_hosts (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, address TEXT NOT NULL, \
     port INTEGER NOT NULL DEFAULT 22, username TEXT NOT NULL, auth TEXT NOT NULL DEFAULT 'key', password_sealed TEXT, \
     host_key TEXT, host_key_sha256 TEXT, pending_host_key TEXT, pending_host_key_sha256 TEXT, enabled INTEGER NOT NULL DEFAULT 1, \
     created_at TEXT NOT NULL, created_by TEXT NOT NULL, last_collected_at TEXT, last_error TEXT, from_address TEXT)",
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_ssh_hosts_address ON ssh_hosts (address, port)",
    // one row per host and snapshot: what the collection found and when
    "CREATE TABLE IF NOT EXISTS host_inventory_meta (source_kind TEXT NOT NULL, source_id INTEGER NOT NULL, \
     hostname TEXT NOT NULL DEFAULT '', os_id TEXT NOT NULL DEFAULT '', os_version TEXT NOT NULL DEFAULT '', \
     os_name TEXT NOT NULL DEFAULT '', collected_at TEXT NOT NULL, packages_truncated INTEGER NOT NULL DEFAULT 0, \
     ports_truncated INTEGER NOT NULL DEFAULT 0, connections_truncated INTEGER NOT NULL DEFAULT 0, \
     updates_truncated INTEGER NOT NULL DEFAULT 0, last_error TEXT, PRIMARY KEY (source_kind, source_id))",
    // kind: dpkg, rpm, apk
    "CREATE TABLE IF NOT EXISTS host_packages (source_kind TEXT NOT NULL, source_id INTEGER NOT NULL, name TEXT NOT NULL, \
     version TEXT NOT NULL, kind TEXT NOT NULL)",
    "CREATE INDEX IF NOT EXISTS idx_host_packages_host ON host_packages (source_kind, source_id, name)",
    // proto: tcp, tcp6, udp, udp6. process / pid: NULL when the account could not see them
    "CREATE TABLE IF NOT EXISTS host_ports (source_kind TEXT NOT NULL, source_id INTEGER NOT NULL, proto TEXT NOT NULL, \
     addr TEXT NOT NULL, port INTEGER NOT NULL, process TEXT, pid INTEGER)",
    "CREATE INDEX IF NOT EXISTS idx_host_ports_host ON host_ports (source_kind, source_id, port)",
    "CREATE TABLE IF NOT EXISTS host_connections (source_kind TEXT NOT NULL, source_id INTEGER NOT NULL, proto TEXT NOT NULL, \
     local_addr TEXT NOT NULL, local_port INTEGER NOT NULL, remote_addr TEXT NOT NULL, remote_port INTEGER NOT NULL, \
     state TEXT NOT NULL DEFAULT '', process TEXT, pid INTEGER)",
    "CREATE INDEX IF NOT EXISTS idx_host_connections_host ON host_connections (source_kind, source_id)",
    // packages the server's own package manager says have a security update waiting.
    // origin: e.g. 'Ubuntu:22.04/jammy-security', 'Debian-Security', an advisory id for dnf
    "CREATE TABLE IF NOT EXISTS host_security_updates (source_kind TEXT NOT NULL, source_id INTEGER NOT NULL, \
     package TEXT NOT NULL, installed TEXT NOT NULL DEFAULT '', available TEXT NOT NULL DEFAULT '', origin TEXT NOT NULL DEFAULT '')",
    "CREATE INDEX IF NOT EXISTS idx_host_security_updates_host ON host_security_updates (source_kind, source_id)",
    // session 20a-net: what the read-only checks of a public server found, `server_checks::ServerFacts`
    // as JSON; what is to fix is decided when it is read
    "CREATE TABLE IF NOT EXISTS host_server_checks (source_kind TEXT NOT NULL, source_id INTEGER NOT NULL, facts TEXT NOT NULL, \
     PRIMARY KEY (source_kind, source_id))",
];

pub async fn ensure_schema(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    for statement in SCHEMA {
        sqlx::query(statement).execute(pool).await?;
    }
    if !has_from_address(pool).await? {
        // a concurrent request may have added it meanwhile: only a column still missing is an error
        if let Err(e) = sqlx::query("ALTER TABLE ssh_hosts ADD COLUMN from_address TEXT").execute(pool).await {
            if !has_from_address(pool).await? {
                return Err(e);
            }
        }
    }
    Ok(())
}

async fn has_from_address(pool: &SqlitePool) -> Result<bool, sqlx::Error> {
    let found: Option<i64> = sqlx::query_scalar("SELECT 1 FROM pragma_table_info('ssh_hosts') WHERE name = 'from_address'").fetch_optional(pool).await?;
    Ok(found.is_some())
}

pub async fn schema_present(pool: &SqlitePool) -> Result<bool, sqlx::Error> {
    let row: Option<(i64,)> =
        sqlx::query_as("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'host_inventory_meta'").fetch_optional(pool).await?;
    Ok(row.is_some())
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
        // one SSH host per address and port
        let insert = "INSERT INTO ssh_hosts (name, address, port, username, created_at, created_by) VALUES ('a', '10.0.0.5', 22, 'omnia', 't', 'admin')";
        sqlx::query(insert).execute(&pool).await.unwrap();
        assert!(sqlx::query(insert).execute(&pool).await.is_err());
    }

    #[tokio::test]
    async fn an_older_table_gets_the_from_address_column() {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::query("CREATE TABLE ssh_hosts (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, address TEXT NOT NULL, port INTEGER NOT NULL DEFAULT 22, \
             username TEXT NOT NULL, auth TEXT NOT NULL DEFAULT 'key', password_sealed TEXT, host_key TEXT, host_key_sha256 TEXT, pending_host_key TEXT, \
             pending_host_key_sha256 TEXT, enabled INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL, created_by TEXT NOT NULL, last_collected_at TEXT, last_error TEXT)")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO ssh_hosts (name, address, username, created_at, created_by) VALUES ('a', '10.0.0.5', 'omnia', 't', 'admin')").execute(&pool).await.unwrap();
        assert!(!has_from_address(&pool).await.unwrap());
        ensure_schema(&pool).await.unwrap();
        ensure_schema(&pool).await.unwrap();
        let from: Option<String> = sqlx::query_scalar("SELECT from_address FROM ssh_hosts").fetch_one(&pool).await.unwrap();
        assert_eq!(from, None, "the row is kept, the new column empty");
    }
}
