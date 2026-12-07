// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Storing parsed items: dedup on (source, external id), retention, the KEV flag and the
//! per-source status rows.

use super::parse::{self, Parsed};
use super::sources::{self, Source};
use sqlx::SqlitePool;

/// How much is kept: the newest `max_items`, none older than `max_days`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Retention {
    pub max_items: i64,
    pub max_days: i64,
}

impl Retention {
    pub fn new(lite: bool) -> Self {
        if lite {
            Retention { max_items: 1_500, max_days: 90 }
        } else {
            Retention { max_items: 5_000, max_days: 180 }
        }
    }
}

pub fn now_rfc3339() -> String {
    chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

fn days_ago(days: i64) -> String {
    (chrono::Utc::now() - chrono::Duration::days(days)).format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

/// The oldest date an import still stores: the age limit, or the oldest item kept when the table
/// is full (so a long feed does not re-insert what retention just removed).
async fn import_floor(pool: &SqlitePool, retention: Retention) -> Result<String, sqlx::Error> {
    let age = days_ago(retention.max_days);
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM threat_news_items").fetch_one(pool).await?;
    if count < retention.max_items {
        return Ok(age);
    }
    let oldest: Option<String> = sqlx::query_scalar("SELECT MIN(published) FROM threat_news_items").fetch_one(pool).await?;
    Ok(oldest.filter(|o| *o > age).unwrap_or(age))
}

/// Writes the items of one source in one transaction; an item already stored is updated in
/// place (same id). Returns the number of items stored or updated.
pub async fn store_items(pool: &SqlitePool, source: &Source, items: &[Parsed], retention: Retention) -> Result<usize, sqlx::Error> {
    super::ensure_tables(pool).await?;
    let floor = import_floor(pool, retention).await?;
    let now = now_rfc3339();
    let mut tx = pool.begin().await?;
    let mut stored = 0;
    for item in items {
        let published = if item.published.is_empty() { now.clone() } else { item.published.clone() };
        if published < floor {
            continue;
        }
        let summary = item.summary.as_ref().filter(|_| source.summary_allowed);
        let severity = item.severity.as_ref().filter(|s| super::SEVERITIES.contains(&s.as_str()));
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO threat_news_items (source, external_id, country, title, link, published, severity, summary, cves, products, imported_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT (source, external_id) DO UPDATE SET title = excluded.title, link = excluded.link, severity = excluded.severity, \
             summary = excluded.summary, cves = excluded.cves, products = excluded.products RETURNING id",
        )
        .bind(source.id)
        .bind(&item.external_id)
        .bind(source.country)
        .bind(&item.title)
        .bind(&item.link)
        .bind(&published)
        .bind(severity)
        .bind(summary)
        .bind(item.cves.join(","))
        .bind(item.products.join("\n"))
        .bind(&now)
        .fetch_one(&mut *tx)
        .await?;
        sqlx::query("DELETE FROM threat_news_cves WHERE item_id = ?").bind(id).execute(&mut *tx).await?;
        for cve in &item.cves {
            sqlx::query("INSERT OR IGNORE INTO threat_news_cves (item_id, cve) VALUES (?, ?)").bind(id).bind(cve).execute(&mut *tx).await?;
        }
        stored += 1;
    }
    tx.commit().await?;
    Ok(stored)
}

/// Drops items older than the age limit and beyond the count limit (oldest first).
pub async fn apply_retention(pool: &SqlitePool, retention: Retention) -> Result<u64, sqlx::Error> {
    super::ensure_tables(pool).await?;
    let removed = sqlx::query(
        "DELETE FROM threat_news_items WHERE published < ? OR id IN \
         (SELECT id FROM threat_news_items ORDER BY published DESC, id DESC LIMIT -1 OFFSET ?)",
    )
    .bind(days_ago(retention.max_days))
    .bind(retention.max_items)
    .execute(pool)
    .await?
    .rows_affected();
    if removed > 0 {
        sqlx::query("DELETE FROM threat_news_cves WHERE item_id NOT IN (SELECT id FROM threat_news_items)").execute(pool).await?;
    }
    Ok(removed)
}

async fn table_exists(pool: &SqlitePool, name: &str) -> Result<bool, sqlx::Error> {
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?").bind(name).fetch_one(pool).await?;
    Ok(n > 0)
}

/// Sets `exploited` on every item naming a CVE of the CISA KEV catalogue (the vulnerability
/// database's copy, `vuln_kev`), and clears it where none is left.
pub async fn mark_exploited(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    super::ensure_tables(pool).await?;
    if !table_exists(pool, "vuln_kev").await? {
        return Ok(());
    }
    sqlx::query(
        "UPDATE threat_news_items SET exploited = EXISTS (SELECT 1 FROM threat_news_cves c JOIN vuln_kev k ON k.cve_id = c.cve \
         WHERE c.item_id = threat_news_items.id) WHERE source != ?",
    )
    .bind(sources::KEV)
    .execute(pool)
    .await?;
    Ok(())
}

/// The KEV catalogue as items (newest additions first), from the vulnerability database. The
/// severity comes from the NVD record when one is stored.
pub async fn kev_items(pool: &SqlitePool, since: &str) -> Result<Vec<Parsed>, sqlx::Error> {
    type Row = (String, String, String, String, String, String, Option<String>);
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT k.cve_id, k.vendor, k.product, k.name, k.date_added, k.ransomware, c.severity FROM vuln_kev k \
         LEFT JOIN vuln_cves c ON c.id = k.cve_id WHERE k.date_added >= ? ORDER BY k.date_added DESC LIMIT ?",
    )
    .bind(since.get(..10).unwrap_or(since))
    .bind(parse::MAX_ITEMS as i64 * 4)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .filter(|(cve, ..)| cve.starts_with("CVE-"))
        .map(|(cve, vendor, product, name, added, ransomware, severity)| {
            let title = parse::plain_text(&format!("{cve}: {name}"), parse::TITLE_CHARS);
            let mut summary = format!("Exploited in the wild. Vendor: {vendor}. Product: {product}.");
            if ransomware.eq_ignore_ascii_case("known") {
                summary.push_str(" Known use in ransomware campaigns.");
            }
            let product_id = format!("{}:{}", parse::plain_text(&vendor, 60).to_lowercase(), parse::plain_text(&product, 60).to_lowercase());
            Parsed {
                external_id: cve.clone(),
                title,
                link: parse::safe_link(&format!("https://nvd.nist.gov/vuln/detail/{cve}")),
                published: parse::normalize_date(&added),
                severity: severity.map(|s| s.to_lowercase()).filter(|s| super::SEVERITIES.contains(&s.as_str())),
                summary: Some(parse::plain_text(&summary, parse::SUMMARY_CHARS)),
                cves: vec![cve],
                products: if product_id == ":" { Vec::new() } else { vec![product_id] },
            }
        })
        .collect())
}

/// KEV items are exploited by definition.
pub async fn mark_kev_items(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE threat_news_items SET exploited = 1 WHERE source = ?").bind(sources::KEV).execute(pool).await?;
    Ok(())
}

/// One stored status row of a source.
#[derive(Debug, Clone, Default, PartialEq, sqlx::FromRow)]
pub struct SourceState {
    pub id: String,
    pub enabled: bool,
    pub last_ok: Option<String>,
    pub last_error: Option<String>,
    pub last_attempt: Option<String>,
    pub items: i64,
}

/// The state of every registered source (the registry default when no row exists yet).
pub async fn states(pool: &SqlitePool) -> Result<Vec<SourceState>, sqlx::Error> {
    super::ensure_tables(pool).await?;
    let rows: Vec<SourceState> =
        sqlx::query_as("SELECT id, enabled, last_ok, last_error, last_attempt, items FROM threat_news_sources").fetch_all(pool).await?;
    Ok(sources::SOURCES
        .iter()
        .map(|s| rows.iter().find(|r| r.id == s.id).cloned().unwrap_or(SourceState { id: s.id.into(), enabled: s.default_on, ..Default::default() }))
        .collect())
}

pub async fn set_enabled(pool: &SqlitePool, source: &Source, enabled: bool) -> Result<(), sqlx::Error> {
    super::ensure_tables(pool).await?;
    sqlx::query("INSERT INTO threat_news_sources (id, enabled) VALUES (?, ?) ON CONFLICT (id) DO UPDATE SET enabled = excluded.enabled")
        .bind(source.id)
        .bind(enabled)
        .execute(pool)
        .await?;
    Ok(())
}

/// Records one attempt: a success sets `last_ok` and clears the error, a failure keeps
/// `last_ok` (the stored items stay) and records the error.
pub async fn record_attempt(pool: &SqlitePool, source: &Source, outcome: &Result<usize, String>) -> Result<(), sqlx::Error> {
    let now = now_rfc3339();
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM threat_news_items WHERE source = ?").bind(source.id).fetch_one(pool).await?;
    let (ok, error) = match outcome {
        Ok(_) => (Some(now.clone()), None),
        Err(e) => (None, Some(e.chars().filter(|c| !c.is_control()).take(300).collect::<String>())),
    };
    sqlx::query(
        "INSERT INTO threat_news_sources (id, enabled, last_ok, last_error, last_attempt, items) VALUES (?, ?, ?, ?, ?, ?) \
         ON CONFLICT (id) DO UPDATE SET last_ok = COALESCE(excluded.last_ok, threat_news_sources.last_ok), last_error = excluded.last_error, \
         last_attempt = excluded.last_attempt, items = excluded.items",
    )
    .bind(source.id)
    .bind(source.default_on)
    .bind(ok)
    .bind(error)
    .bind(&now)
    .bind(count)
    .execute(pool)
    .await?;
    Ok(())
}
