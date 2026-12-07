// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The tables of the local vulnerability database and of the matching results. Created on first
//! use (`CREATE TABLE IF NOT EXISTS`); rows are capped (`super::Caps`).

use super::{Caps, CveRecord};
use sqlx::SqlitePool;

pub async fn ensure_tables(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    for sql in [
        "CREATE TABLE IF NOT EXISTS vuln_cves (id TEXT PRIMARY KEY, severity TEXT NOT NULL DEFAULT 'UNKNOWN', cvss REAL, \
         published TEXT NOT NULL DEFAULT '', summary TEXT NOT NULL DEFAULT '', aliases TEXT NOT NULL DEFAULT '', source TEXT NOT NULL DEFAULT '')",
        "CREATE TABLE IF NOT EXISTS vuln_affected (cve_id TEXT NOT NULL, source TEXT NOT NULL, part TEXT NOT NULL, vendor TEXT NOT NULL, \
         product TEXT NOT NULL, exact TEXT NOT NULL DEFAULT '', start_incl TEXT NOT NULL DEFAULT '', start_excl TEXT NOT NULL DEFAULT '', \
         end_incl TEXT NOT NULL DEFAULT '', end_excl TEXT NOT NULL DEFAULT '')",
        "CREATE INDEX IF NOT EXISTS idx_vuln_cves_published ON vuln_cves (published)",
        "CREATE INDEX IF NOT EXISTS idx_vuln_affected_product ON vuln_affected (product, vendor)",
        "CREATE INDEX IF NOT EXISTS idx_vuln_affected_cve ON vuln_affected (cve_id, source)",
        "CREATE TABLE IF NOT EXISTS vuln_kev (cve_id TEXT PRIMARY KEY, vendor TEXT NOT NULL DEFAULT '', product TEXT NOT NULL DEFAULT '', \
         name TEXT NOT NULL DEFAULT '', date_added TEXT NOT NULL DEFAULT '', due_date TEXT NOT NULL DEFAULT '', ransomware TEXT NOT NULL DEFAULT '')",
        "CREATE TABLE IF NOT EXISTS vuln_sources (id TEXT PRIMARY KEY, updated_at REAL, entries INTEGER NOT NULL DEFAULT 0, \
         last_attempt REAL, last_error TEXT, truncated INTEGER NOT NULL DEFAULT 0)",
        "CREATE TABLE IF NOT EXISTS endpoint_software (agent_id INTEGER NOT NULL, name TEXT NOT NULL, version TEXT NOT NULL DEFAULT '', \
         publisher TEXT NOT NULL DEFAULT '', kind TEXT NOT NULL DEFAULT 'app')",
        "CREATE INDEX IF NOT EXISTS idx_endpoint_software_agent ON endpoint_software (agent_id)",
        "CREATE TABLE IF NOT EXISTS endpoint_software_hosts (agent_id INTEGER PRIMARY KEY, hostname TEXT NOT NULL DEFAULT '', \
         os_family TEXT NOT NULL DEFAULT '', os_id TEXT NOT NULL DEFAULT '', os_version TEXT NOT NULL DEFAULT '', items INTEGER NOT NULL DEFAULT 0, \
         truncated INTEGER NOT NULL DEFAULT 0, received_at REAL NOT NULL)",
        "CREATE TABLE IF NOT EXISTS vuln_findings (asset_kind TEXT NOT NULL, asset_id INTEGER NOT NULL, cve_id TEXT NOT NULL, \
         product TEXT NOT NULL, version TEXT NOT NULL, severity TEXT NOT NULL, cvss REAL, kev INTEGER NOT NULL DEFAULT 0, \
         fixed TEXT NOT NULL DEFAULT '', source TEXT NOT NULL, aliases TEXT NOT NULL DEFAULT '', found_at REAL NOT NULL)",
        "CREATE INDEX IF NOT EXISTS idx_vuln_findings_asset ON vuln_findings (asset_kind, asset_id)",
        "CREATE TABLE IF NOT EXISTS vuln_assets (asset_kind TEXT NOT NULL, asset_id INTEGER NOT NULL, name TEXT NOT NULL DEFAULT '', \
         items INTEGER NOT NULL DEFAULT 0, identified INTEGER NOT NULL DEFAULT 0, not_identified INTEGER NOT NULL DEFAULT 0, \
         findings INTEGER NOT NULL DEFAULT 0, kev INTEGER NOT NULL DEFAULT 0, critical INTEGER NOT NULL DEFAULT 0, \
         truncated INTEGER NOT NULL DEFAULT 0, checked_at REAL NOT NULL, PRIMARY KEY (asset_kind, asset_id))",
        "CREATE TABLE IF NOT EXISTS vuln_unidentified (asset_kind TEXT NOT NULL, asset_id INTEGER NOT NULL, item TEXT NOT NULL, \
         version TEXT NOT NULL DEFAULT '', reason TEXT NOT NULL)",
        "CREATE INDEX IF NOT EXISTS idx_vuln_unidentified_asset ON vuln_unidentified (asset_kind, asset_id)",
    ] {
        sqlx::query(sql).execute(pool).await?;
    }
    for sql in super::cisa::SCHEMA {
        sqlx::query(sql).execute(pool).await?;
    }
    for column in KEV_ADDED_COLUMNS {
        add_column(pool, "vuln_kev", column, "TEXT NOT NULL DEFAULT ''").await?;
    }
    for (table, column) in FLAG_COLUMNS {
        add_column(pool, table, column, "INTEGER NOT NULL DEFAULT 0").await?;
    }
    // session 19g: when the list in use was imported by hand (NULL: downloaded)
    add_column(pool, "vuln_sources", "manual_import_at", "REAL").await?;
    Ok(())
}

/// KEV columns added in session 15: the CISA "required action" and notes (CC0).
const KEV_ADDED_COLUMNS: [&str; 2] = ["required_action", "notes"];
/// Columns added in session 19f: a finding of a Debian / Ubuntu package matched against NVD with
/// its upstream version, which the distribution may already have fixed (a possible false
/// positive); the security updates a server's own package manager says are waiting (not CVEs).
const FLAG_COLUMNS: [(&str, &str); 2] = [("vuln_findings", "distro_may_have_patched"), ("vuln_assets", "security_updates")];
/// Characters kept of the required action and of the notes.
pub const KEV_TEXT_CHARS: usize = 1000;

async fn has_column(pool: &SqlitePool, table: &str, column: &str) -> Result<bool, sqlx::Error> {
    let found: Option<i64> = sqlx::query_scalar("SELECT 1 FROM pragma_table_info(?) WHERE name = ?").bind(table).bind(column).fetch_optional(pool).await?;
    Ok(found.is_some())
}

/// Adds a column when it is missing. Two callers racing here are fine: the loser's ALTER fails
/// and the column is there.
async fn add_column(pool: &SqlitePool, table: &'static str, column: &'static str, declaration: &'static str) -> Result<(), sqlx::Error> {
    if has_column(pool, table, column).await? {
        return Ok(());
    }
    if let Err(e) = sqlx::query(&format!("ALTER TABLE {table} ADD COLUMN {column} {declaration}")).execute(pool).await {
        if !has_column(pool, table, column).await? {
            return Err(e);
        }
    }
    Ok(())
}

pub async fn get_setting(pool: &SqlitePool, key: &str) -> Option<String> {
    crate::snmp::store::get_setting(pool, key).await
}

pub async fn set_setting(pool: &SqlitePool, key: &str, value: &str) -> Result<(), sqlx::Error> {
    crate::snmp::store::set_setting(pool, key, value).await
}

pub async fn affected_rows(pool: &SqlitePool) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM vuln_affected").fetch_one(pool).await.unwrap_or(0)
}

/// Makes room for a record published on `published`: drops the oldest NVD CVE published before
/// it (one at a time, so no more is freed than needed) and marks its year's source truncated. Returns (anything evicted, affected
/// rows freed); nothing evicted means nothing older is stored and the new record is left out.
async fn evict_older(tx: &mut sqlx::SqliteConnection, published: &str) -> Result<(bool, i64), sqlx::Error> {
    if published.is_empty() {
        return Ok((false, 0));
    }
    let victims: Vec<(String, String)> =
        sqlx::query_as("SELECT id, published FROM vuln_cves WHERE source = 'nvd' AND published != '' AND published < ? ORDER BY published, id LIMIT 1")
            .bind(published)
            .fetch_all(&mut *tx)
            .await?;
    let mut freed = 0;
    let mut years: Vec<String> = Vec::new();
    for (id, when) in &victims {
        freed += sqlx::query("DELETE FROM vuln_affected WHERE cve_id = ? AND source = 'nvd'").bind(id).execute(&mut *tx).await?.rows_affected() as i64;
        sqlx::query("DELETE FROM vuln_cves WHERE id = ?").bind(id).execute(&mut *tx).await?;
        let year: String = when.chars().take(4).collect();
        if !years.contains(&year) {
            years.push(year);
        }
    }
    for year in years {
        sqlx::query("UPDATE vuln_sources SET truncated = 1 WHERE id = ?").bind(format!("nvd_{year}")).execute(&mut *tx).await?;
    }
    Ok((!victims.is_empty(), freed))
}

/// Writes one batch of records in one transaction (replacing what the same source had for each
/// id). At `caps.affected_rows` the oldest NVD CVEs make room for newer ones (`evict_older`), so
/// the newest stay; returns whether some rows of this batch were left out.
pub async fn import_batch(pool: &SqlitePool, records: &[CveRecord], caps: &Caps, rows: &mut i64) -> Result<bool, sqlx::Error> {
    let mut truncated = false;
    let mut tx = pool.begin().await?;
    for r in records {
        let source = r.affected.first().map_or(super::nvd::SOURCE, |a| a.source);
        let removed = sqlx::query("DELETE FROM vuln_affected WHERE cve_id = ? AND source = ?").bind(&r.id).bind(source).execute(&mut *tx).await?;
        *rows -= removed.rows_affected() as i64;
        if r.rejected {
            sqlx::query("DELETE FROM vuln_cves WHERE id = ?").bind(&r.id).execute(&mut *tx).await?;
            continue;
        }
        // an NVD record replaces what an OSV record said about the same id; an OSV record never
        // overwrites NVD's severity and score
        let verb = if source == super::nvd::SOURCE { "INSERT OR REPLACE" } else { "INSERT OR IGNORE" };
        sqlx::query(&format!("{verb} INTO vuln_cves (id, severity, cvss, published, summary, aliases, source) VALUES (?, ?, ?, ?, ?, ?, ?)"))
            .bind(&r.id)
            .bind(r.severity)
            .bind(r.cvss)
            .bind(&r.published)
            .bind(&r.summary)
            .bind(&r.aliases)
            .bind(source)
            .execute(&mut *tx)
            .await?;
        for a in &r.affected {
            while *rows >= caps.affected_rows {
                let (evicted, freed) = evict_older(&mut *tx, &r.published).await?;
                if !evicted {
                    break;
                }
                *rows -= freed;
            }
            if *rows >= caps.affected_rows {
                truncated = true;
                break;
            }
            sqlx::query(
                "INSERT INTO vuln_affected (cve_id, source, part, vendor, product, exact, start_incl, start_excl, end_incl, end_excl) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(&r.id)
            .bind(a.source)
            .bind(&a.part)
            .bind(&a.vendor)
            .bind(&a.product)
            .bind(&a.range.exact)
            .bind(&a.range.start_incl)
            .bind(&a.range.start_excl)
            .bind(&a.range.end_incl)
            .bind(&a.range.end_excl)
            .execute(&mut *tx)
            .await?;
            *rows += 1;
        }
    }
    tx.commit().await?;
    Ok(truncated)
}

/// One KEV catalogue entry (CISA).
#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KevEntry {
    #[serde(rename = "cveID")]
    pub cve_id: String,
    #[serde(default)]
    pub vendor_project: String,
    #[serde(default)]
    pub product: String,
    #[serde(default)]
    pub vulnerability_name: String,
    #[serde(default)]
    pub date_added: String,
    #[serde(default)]
    pub due_date: String,
    #[serde(default)]
    pub known_ransomware_campaign_use: String,
    #[serde(default)]
    pub required_action: String,
    #[serde(default)]
    pub notes: String,
}

fn capped(text: &str, n: usize) -> String {
    text.chars().filter(|c| !c.is_control()).take(n).collect()
}

/// Replaces the whole KEV list (it is small: about 1,500 entries).
pub async fn replace_kev(pool: &SqlitePool, entries: &[KevEntry]) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("DELETE FROM vuln_kev").execute(&mut *tx).await?;
    for e in entries {
        sqlx::query(
            "INSERT OR REPLACE INTO vuln_kev (cve_id, vendor, product, name, date_added, due_date, ransomware, required_action, notes) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
            .bind(capped(&e.cve_id, 32))
            .bind(capped(&e.vendor_project, 64))
            .bind(capped(&e.product, 64))
            .bind(capped(&e.vulnerability_name, 160))
            .bind(capped(&e.date_added, 10))
            .bind(capped(&e.due_date, 10))
            .bind(capped(&e.known_ransomware_campaign_use, 16))
            .bind(capped(&e.required_action, KEV_TEXT_CHARS))
            .bind(capped(&e.notes, KEV_TEXT_CHARS))
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await
}

/// Records the outcome of one download attempt (a download replaces a list imported by hand).
pub async fn record_attempt(pool: &SqlitePool, id: &str, outcome: &Result<(usize, bool), String>) -> Result<(), sqlx::Error> {
    let now = crate::util_time::now_secs();
    match outcome {
        Ok((entries, truncated)) => sqlx::query(
            "INSERT INTO vuln_sources (id, updated_at, entries, last_attempt, last_error, truncated) VALUES (?, ?, ?, ?, NULL, ?) \
             ON CONFLICT(id) DO UPDATE SET updated_at = excluded.updated_at, entries = excluded.entries, last_attempt = excluded.last_attempt, \
             last_error = NULL, truncated = excluded.truncated, manual_import_at = NULL",
        )
        .bind(id)
        .bind(now)
        .bind(*entries as i64)
        .bind(now)
        .bind(*truncated)
        .execute(pool)
        .await
        .map(|_| ()),
        Err(e) => sqlx::query(
            "INSERT INTO vuln_sources (id, last_attempt, last_error) VALUES (?, ?, ?) \
             ON CONFLICT(id) DO UPDATE SET last_attempt = excluded.last_attempt, last_error = excluded.last_error",
        )
        .bind(id)
        .bind(now)
        .bind(capped(e, 300))
        .execute(pool)
        .await
        .map(|_| ()),
    }
}

/// Records a list imported by hand (session 19g): up to date now, marked `manual_import_at`. A
/// refused import is not recorded (the Admin sees the refusal; the scheduled retry is not delayed).
pub async fn record_manual_import(pool: &SqlitePool, id: &str, entries: usize, truncated: bool) -> Result<(), sqlx::Error> {
    let now = crate::util_time::now_secs();
    sqlx::query(
        "INSERT INTO vuln_sources (id, updated_at, entries, last_attempt, last_error, truncated, manual_import_at) VALUES (?, ?, ?, ?, NULL, ?, ?) \
         ON CONFLICT(id) DO UPDATE SET updated_at = excluded.updated_at, entries = excluded.entries, last_attempt = excluded.last_attempt, \
         last_error = NULL, truncated = excluded.truncated, manual_import_at = excluded.manual_import_at",
    )
    .bind(id)
    .bind(now)
    .bind(entries as i64)
    .bind(now)
    .bind(truncated)
    .bind(now)
    .execute(pool)
    .await
    .map(|_| ())
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct SourceRow {
    pub id: String,
    pub updated_at: Option<f64>,
    pub entries: i64,
    pub last_attempt: Option<f64>,
    pub last_error: Option<String>,
    pub truncated: bool,
    /// When the list in use was imported by hand (session 19g); None when it was downloaded.
    pub manual_import_at: Option<f64>,
}

pub async fn sources(pool: &SqlitePool) -> Vec<SourceRow> {
    sqlx::query_as("SELECT id, updated_at, entries, last_attempt, last_error, truncated, manual_import_at FROM vuln_sources").fetch_all(pool).await.unwrap_or_default()
}

/// Whether `id` is a list of affected products (an NVD feed or an OSV export): the KEV catalogue
/// and the CISA ICS advisories only flag or name CVEs, they match nothing on their own.
pub fn is_cve_list(id: &str) -> bool {
    id.starts_with("nvd_") || id.starts_with("osv_")
}

/// Whether a CVE list was ever stored (downloaded or imported by hand). With the KEV catalogue
/// alone no device can be checked: "no vulnerability" then means "not checked".
pub async fn cve_lists_downloaded(pool: &SqlitePool) -> bool {
    sources(pool).await.iter().any(|r| is_cve_list(&r.id) && r.updated_at.is_some())
}
