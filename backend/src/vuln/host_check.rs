// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Vulnerabilities of the servers of the server inventory (session 19f, `crate::host_inventory`).
//!
//! - SSH hosts (`asset_kind = "ssh"`, `asset_id = ssh_hosts.id`): the packages of the latest
//!   snapshot are matched with the host's os-release through `identify::software`: AlmaLinux /
//!   Rocky / Alpine against OSV as for agents, Debian / Ubuntu only the curated upstream programs
//!   against NVD, flagged `distro_may_have_patched` (`identify_dpkg`).
//! - Agents keep `matcher::check_agent` (their packages are in `endpoint_software`).
//! - Security updates are not CVEs: `vuln_assets.security_updates` counts the rows of
//!   `host_security_updates` of the asset, kept apart from the findings.
//!
//! Part A calls `check_ssh_host` after each collection and `forget_ssh_host` when a host is
//! removed; part B calls `refresh_security_updates` after storing an agent's security updates.

use super::identify;
use super::matcher::{self, Item};
use super::{store, Caps};
use crate::host_inventory::db;
use sqlx::SqlitePool;

/// Packages read per host at most (the collection already keeps no more).
const MAX_PACKAGES: i64 = crate::host_inventory::Caps::FULL.packages as i64;
const RESULT_TABLES: [&str; 3] = ["vuln_findings", "vuln_unidentified", "vuln_assets"];

/// Re-checks one SSH host from its latest snapshot and replaces its stored results. A host
/// without a snapshot (never collected) is left alone.
pub async fn check_ssh_host(pool: &SqlitePool, caps: &Caps, host_id: i64) -> Result<(), sqlx::Error> {
    if !db::schema_present(pool).await? {
        return Ok(());
    }
    store::ensure_tables(pool).await?;
    check_ready_ssh_host(pool, caps, host_id).await
}

async fn check_ready_ssh_host(pool: &SqlitePool, caps: &Caps, host_id: i64) -> Result<(), sqlx::Error> {
    let host: Option<(String, String, String, String, bool)> = sqlx::query_as(
        "SELECT h.name, m.hostname, m.os_id, m.os_version, m.packages_truncated FROM ssh_hosts h \
         JOIN host_inventory_meta m ON m.source_kind = ? AND m.source_id = h.id WHERE h.id = ?",
    )
    .bind(matcher::SSH)
    .bind(host_id)
    .fetch_optional(pool)
    .await?;
    let Some((name, hostname, os_id, os_version, list_truncated)) = host else { return Ok(()) };
    let rows: Vec<(String, String, String)> =
        sqlx::query_as("SELECT name, version, kind FROM host_packages WHERE source_kind = ? AND source_id = ? ORDER BY name LIMIT ?")
            .bind(matcher::SSH)
            .bind(host_id)
            .bind(MAX_PACKAGES)
            .fetch_all(pool)
            .await?;
    let items: Vec<(Item, bool)> = rows
        .into_iter()
        .map(|(package, version, kind)| {
            let candidate = identify::software(&package, &version, "", &kind, &os_id, &os_version);
            (Item { candidate, label: package, version }, kind == "dpkg")
        })
        .collect();
    let label = if name.trim().is_empty() { hostname } else { name };
    matcher::check_flagged_asset(pool, caps, matcher::SSH, host_id, &label, items, list_truncated).await?;
    set_security_updates(pool, matcher::SSH, host_id).await
}

/// Re-checks every collected SSH host and drops the results of removed hosts (`check_all`).
pub async fn check_ssh_hosts(pool: &SqlitePool, caps: &Caps) -> Result<usize, sqlx::Error> {
    if !db::schema_present(pool).await? {
        return Ok(0);
    }
    store::ensure_tables(pool).await?;
    let ids: Vec<i64> = sqlx::query_scalar("SELECT h.id FROM ssh_hosts h JOIN host_inventory_meta m ON m.source_kind = ? AND m.source_id = h.id ORDER BY h.id")
        .bind(matcher::SSH)
        .fetch_all(pool)
        .await?;
    for id in &ids {
        check_ready_ssh_host(pool, caps, *id).await?;
    }
    for table in RESULT_TABLES {
        sqlx::query(&format!("DELETE FROM {table} WHERE asset_kind = ? AND asset_id NOT IN (SELECT id FROM ssh_hosts)")).bind(matcher::SSH).execute(pool).await?;
    }
    Ok(ids.len())
}

/// Drops the stored results of one SSH host (it was removed).
pub async fn forget_ssh_host(pool: &SqlitePool, host_id: i64) -> Result<(), sqlx::Error> {
    let present: Option<i64> = sqlx::query_scalar("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'vuln_assets'").fetch_optional(pool).await?;
    if present.is_none() {
        return Ok(());
    }
    for table in RESULT_TABLES {
        sqlx::query(&format!("DELETE FROM {table} WHERE asset_kind = ? AND asset_id = ?")).bind(matcher::SSH).bind(host_id).execute(pool).await?;
    }
    Ok(())
}

/// Sets the asset's `security_updates` from `host_security_updates` (vulnerability tables ready).
pub(crate) async fn set_security_updates(pool: &SqlitePool, kind: &str, id: i64) -> Result<(), sqlx::Error> {
    if !db::schema_present(pool).await? {
        return Ok(());
    }
    sqlx::query(
        "UPDATE vuln_assets SET security_updates = (SELECT COUNT(*) FROM host_security_updates WHERE source_kind = ? AND source_id = ?) \
         WHERE asset_kind = ? AND asset_id = ?",
    )
    .bind(kind)
    .bind(id)
    .bind(kind)
    .bind(id)
    .execute(pool)
    .await?;
    Ok(())
}

/// `set_security_updates` for a caller that has not prepared the vulnerability tables (part B's
/// agent route after storing an agent's security updates). `kind`: `agent` or `ssh`.
pub async fn refresh_security_updates(pool: &SqlitePool, kind: &str, id: i64) -> Result<(), sqlx::Error> {
    store::ensure_tables(pool).await?;
    set_security_updates(pool, kind, id).await
}

#[cfg(test)]
#[path = "host_check_tests.rs"]
mod tests;
