// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Writing a host's snapshot (part A): a new collection replaces every row of the host in
//! `host_inventory_meta`, `host_packages`, `host_ports`, `host_connections`,
//! `host_security_updates` and `host_server_checks` in one transaction, so a reader never sees half of two collections.
//! Every text is cleaned again and every list capped again here, whatever the parser did.

use super::server_checks::{self, ServerFacts};
use super::parse::{clean, Connection, ListeningPort, Listing, OsRelease, Package, SecurityUpdate, MAX_FIELD_CHARS};
use super::Caps;
use sqlx::{SqliteConnection, SqlitePool};

/// Longest protocol / state text kept (`tcp6`, `ESTAB`...).
const SHORT_FIELD_CHARS: usize = 16;

/// What one collection read from a host. `error`: the first part that could not be read (a
/// fixed code), stored next to the parts that could.
#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    pub os: OsRelease,
    pub packages: Listing<Package>,
    pub ports: Listing<ListeningPort>,
    pub connections: Listing<Connection>,
    pub updates: Listing<SecurityUpdate>,
    /// The public server checks (session 20a-net); `None`: not read, nothing stored.
    pub checks: Option<ServerFacts>,
    pub error: Option<&'static str>,
}

const TABLES: [&str; 6] = ["host_inventory_meta", "host_packages", "host_ports", "host_connections", "host_security_updates", "host_server_checks"];

/// Removes every snapshot row of one host (inside the caller's transaction).
pub async fn delete_rows(conn: &mut SqliteConnection, source_kind: &str, source_id: i64) -> Result<(), sqlx::Error> {
    for table in TABLES {
        sqlx::query(&format!("DELETE FROM {table} WHERE source_kind = ? AND source_id = ?")).bind(source_kind).bind(source_id).execute(&mut *conn).await?;
    }
    Ok(())
}

fn text(value: &str) -> String {
    clean(value, MAX_FIELD_CHARS)
}

fn short(value: &str) -> String {
    clean(value, SHORT_FIELD_CHARS)
}

/// Replaces the host's snapshot. Call `db::ensure_schema` first.
pub async fn replace(pool: &SqlitePool, source_kind: &str, source_id: i64, hostname: &str, snap: &Snapshot, caps: Caps, collected_at: &str) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    delete_rows(&mut tx, source_kind, source_id).await?;
    let truncated = |listing_truncated: bool, len: usize, cap: usize| listing_truncated || len > cap;
    sqlx::query(
        "INSERT INTO host_inventory_meta (source_kind, source_id, hostname, os_id, os_version, os_name, collected_at, packages_truncated, \
         ports_truncated, connections_truncated, updates_truncated, last_error) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(source_kind)
    .bind(source_id)
    .bind(text(hostname))
    .bind(text(&snap.os.id))
    .bind(text(&snap.os.version_id))
    .bind(text(&snap.os.name))
    .bind(collected_at)
    .bind(truncated(snap.packages.truncated, snap.packages.items.len(), caps.packages))
    .bind(truncated(snap.ports.truncated, snap.ports.items.len(), caps.ports))
    .bind(truncated(snap.connections.truncated, snap.connections.items.len(), caps.connections))
    .bind(truncated(snap.updates.truncated, snap.updates.items.len(), caps.security_updates))
    .bind(snap.error)
    .execute(&mut *tx)
    .await?;
    for p in snap.packages.items.iter().take(caps.packages) {
        sqlx::query("INSERT INTO host_packages (source_kind, source_id, name, version, kind) VALUES (?, ?, ?, ?, ?)")
            .bind(source_kind)
            .bind(source_id)
            .bind(text(&p.name))
            .bind(text(&p.version))
            .bind(short(&p.kind))
            .execute(&mut *tx)
            .await?;
    }
    for p in snap.ports.items.iter().take(caps.ports) {
        sqlx::query("INSERT INTO host_ports (source_kind, source_id, proto, addr, port, process, pid) VALUES (?, ?, ?, ?, ?, ?, ?)")
            .bind(source_kind)
            .bind(source_id)
            .bind(short(&p.proto))
            .bind(text(&p.addr))
            .bind(i64::from(p.port))
            .bind(p.process.as_deref().map(text))
            .bind(p.pid.map(i64::from))
            .execute(&mut *tx)
            .await?;
    }
    for c in snap.connections.items.iter().take(caps.connections) {
        sqlx::query(
            "INSERT INTO host_connections (source_kind, source_id, proto, local_addr, local_port, remote_addr, remote_port, state, process, pid) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(source_kind)
        .bind(source_id)
        .bind(short(&c.proto))
        .bind(text(&c.local_addr))
        .bind(i64::from(c.local_port))
        .bind(text(&c.remote_addr))
        .bind(i64::from(c.remote_port))
        .bind(short(&c.state))
        .bind(c.process.as_deref().map(text))
        .bind(c.pid.map(i64::from))
        .execute(&mut *tx)
        .await?;
    }
    for u in snap.updates.items.iter().take(caps.security_updates) {
        sqlx::query("INSERT INTO host_security_updates (source_kind, source_id, package, installed, available, origin) VALUES (?, ?, ?, ?, ?, ?)")
            .bind(source_kind)
            .bind(source_id)
            .bind(text(&u.package))
            .bind(text(&u.installed))
            .bind(text(&u.available))
            .bind(text(&u.origin))
            .execute(&mut *tx)
            .await?;
    }
    if let Some(checks) = &snap.checks {
        server_checks::store_facts(&mut tx, source_kind, source_id, checks).await?;
    }
    tx.commit().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host_inventory::db::ensure_schema;

    fn listing<T>(items: Vec<T>) -> Listing<T> {
        Listing { items, truncated: false, skipped: 0 }
    }

    fn snapshot(packages: usize) -> Snapshot {
        Snapshot {
            os: OsRelease { id: "debian".into(), version_id: "12".into(), name: "Debian GNU/Linux 12 (bookworm)".into() },
            packages: listing((0..packages).map(|i| Package { name: format!("pkg{i}"), version: "1.0-1".into(), kind: "dpkg".into() }).collect()),
            ports: listing(vec![
                ListeningPort { proto: "tcp".into(), addr: "0.0.0.0".into(), port: 22, process: Some("sshd".into()), pid: Some(812) },
                // another user's socket: no process, never invented
                ListeningPort { proto: "tcp6".into(), addr: "::".into(), port: 5432, process: None, pid: None },
            ]),
            connections: listing(vec![Connection {
                proto: "tcp".into(),
                local_addr: "10.0.0.5".into(),
                local_port: 22,
                remote_addr: "10.0.0.9".into(),
                remote_port: 50122,
                state: "ESTAB".into(),
                process: Some("sshd\u{1b}[31m".into()),
                pid: Some(990),
            }]),
            updates: listing(vec![SecurityUpdate {
                package: "openssl".into(),
                installed: "3.0.11-1~deb12u1".into(),
                available: "3.0.11-1~deb12u2".into(),
                origin: "Debian-Security:12/stable-security".into(),
            }]),
            checks: Some(ServerFacts { family: "deb".into(), ..ServerFacts::default() }),
            error: None,
        }
    }

    async fn count(pool: &SqlitePool, table: &str, kind: &str, id: i64) -> i64 {
        sqlx::query_scalar(&format!("SELECT COUNT(*) FROM {table} WHERE source_kind = ? AND source_id = ?")).bind(kind).bind(id).fetch_one(pool).await.unwrap()
    }

    #[tokio::test]
    async fn a_collection_replaces_the_hosts_snapshot_and_nothing_else() {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        ensure_schema(&pool).await.unwrap();
        let caps = Caps { packages: 3, ports: 500, connections: 2000, security_updates: 1000 };
        replace(&pool, "ssh", 1, "db-01", &snapshot(5), caps, "2026-11-11T10:00:00Z").await.unwrap();
        replace(&pool, "agent", 1, "pc", &snapshot(2), caps, "2026-11-11T10:00:00Z").await.unwrap();
        // capped again here, and marked as cut
        assert_eq!(count(&pool, "host_packages", "ssh", 1).await, 3);
        let (os, truncated, error): (String, bool, Option<String>) =
            sqlx::query_as("SELECT os_name, packages_truncated, last_error FROM host_inventory_meta WHERE source_kind = 'ssh' AND source_id = 1").fetch_one(&pool).await.unwrap();
        assert_eq!((os.as_str(), truncated, error), ("Debian GNU/Linux 12 (bookworm)", true, None));
        let hidden: (Option<String>, Option<i64>) = sqlx::query_as("SELECT process, pid FROM host_ports WHERE source_kind = 'ssh' AND port = 5432").fetch_one(&pool).await.unwrap();
        assert_eq!(hidden, (None, None));
        let process: String = sqlx::query_scalar("SELECT process FROM host_connections WHERE source_kind = 'ssh'").fetch_one(&pool).await.unwrap();
        assert_eq!(process, "sshd[31m", "control characters dropped");
        assert_eq!(count(&pool, "host_security_updates", "ssh", 1).await, 1);
        assert_eq!(count(&pool, "host_server_checks", "ssh", 1).await, 1);

        // the next collection of the same host replaces its rows; the agent host keeps its own
        let mut next = snapshot(1);
        next.ports = Listing::default();
        next.error = Some("not_supported");
        replace(&pool, "ssh", 1, "db-01", &next, caps, "2026-11-11T16:00:00Z").await.unwrap();
        assert_eq!(count(&pool, "host_packages", "ssh", 1).await, 1);
        assert_eq!(count(&pool, "host_ports", "ssh", 1).await, 0);
        assert_eq!(count(&pool, "host_inventory_meta", "ssh", 1).await, 1);
        assert_eq!(count(&pool, "host_packages", "agent", 1).await, 2);
        let (at, error): (String, Option<String>) =
            sqlx::query_as("SELECT collected_at, last_error FROM host_inventory_meta WHERE source_kind = 'ssh'").fetch_one(&pool).await.unwrap();
        assert_eq!((at.as_str(), error.as_deref()), ("2026-11-11T16:00:00Z", Some("not_supported")));

        let mut conn = pool.acquire().await.unwrap();
        delete_rows(&mut conn, "ssh", 1).await.unwrap();
        drop(conn);
        for table in TABLES {
            assert_eq!(count(&pool, table, "ssh", 1).await, 0, "{table}");
        }
        assert_eq!(count(&pool, "host_packages", "agent", 1).await, 2);
    }
}
