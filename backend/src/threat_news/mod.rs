// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Threat and news centre (session 11): advisories and news from official sources, stored as
//! plain text and listed with filters.
//!
//! - Sources (`sources`): a fixed registry with HTTPS URLs written in code (never from user input
//!   or feed content). Only CISA is on out of the box; every other source is opt-in and its
//!   licence is in backend/deploy/THIRD_PARTY_FEEDS.md.
//! - Import (`fetch`, `parse`, `import`): GET only, size and time capped, XML without DTD or
//!   entities, HTML stripped, links only `https://`, length caps, dedup on (source, external id),
//!   a bad answer keeps what was stored. Retention: `Retention` (fewer items in Lite).
//! - Job (`job`): refreshes due enabled sources; `OMNIA_THREAT_NEWS=off` stops it, test runs never
//!   download. Offline: the stored items stay, with each source's last good update.
//!
//! Tables (created on first use): `threat_news_items` (unique on source + external id),
//! `threat_news_cves` (item id -> CVE, for matching and the KEV flag) and `threat_news_sources`.
//! Nothing about the company is ever sent to a source.

pub mod attacks;
pub mod csaf;
pub mod fetch;
pub mod import;
pub mod job;
pub mod match_routes;
pub mod parse;
pub mod relevance;
pub mod routes;
pub mod sources;

#[cfg(test)]
mod tests;

use crate::paging::Page;
use sqlx::sqlite::SqliteRow;
use sqlx::{Row, SqlitePool};

/// One stored advisory or news item. Every text field came from outside: escape it wherever it
/// is shown and never render it as HTML.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct NewsItem {
    pub id: i64,
    /// Source id (`sources::Source::id`).
    pub source: String,
    /// ISO-2 country of the source, or "INT" for international ones.
    pub country: String,
    pub title: String,
    /// Always `https://` (an item without a safe link has an empty one).
    pub link: String,
    /// RFC 3339, UTC.
    pub published: String,
    /// "critical" | "high" | "medium" | "low", when the source says so.
    pub severity: Option<String>,
    /// Plain text, only when the source's licence allows storing summaries.
    pub summary: Option<String>,
    pub cves: Vec<String>,
    /// CPE or "vendor:product", lower case.
    pub products: Vec<String>,
    /// One of `cves` is in the CISA KEV catalogue (already exploited).
    pub exploited: bool,
}

/// List filters; `None` means "any". Dates compare as RFC 3339 text (`since` inclusive,
/// `until` exclusive).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct NewsFilter {
    pub source: Option<String>,
    pub country: Option<String>,
    pub severity: Option<String>,
    pub since: Option<String>,
    pub until: Option<String>,
    /// Only items flagged `exploited`.
    pub exploited: Option<bool>,
}

/// One page of a list and the total of matching rows.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct Paged<T> {
    pub items: Vec<T>,
    pub total: i64,
}

pub const SEVERITIES: [&str; 4] = ["critical", "high", "medium", "low"];

/// Creates the tables if they are missing (idempotent, cheap: run before every use).
pub async fn ensure_tables(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    for sql in [
        "CREATE TABLE IF NOT EXISTS threat_news_items (id INTEGER PRIMARY KEY AUTOINCREMENT, source TEXT NOT NULL, external_id TEXT NOT NULL, \
         country TEXT NOT NULL DEFAULT 'INT', title TEXT NOT NULL, link TEXT NOT NULL DEFAULT '', published TEXT NOT NULL, severity TEXT, \
         summary TEXT, cves TEXT NOT NULL DEFAULT '', products TEXT NOT NULL DEFAULT '', exploited INTEGER NOT NULL DEFAULT 0, \
         imported_at TEXT NOT NULL, UNIQUE (source, external_id))",
        "CREATE INDEX IF NOT EXISTS idx_threat_news_published ON threat_news_items (published)",
        "CREATE INDEX IF NOT EXISTS idx_threat_news_source ON threat_news_items (source, published)",
        "CREATE TABLE IF NOT EXISTS threat_news_cves (item_id INTEGER NOT NULL, cve TEXT NOT NULL, PRIMARY KEY (cve, item_id))",
        "CREATE INDEX IF NOT EXISTS idx_threat_news_cves_item ON threat_news_cves (item_id)",
        "CREATE TABLE IF NOT EXISTS threat_news_sources (id TEXT PRIMARY KEY, enabled INTEGER NOT NULL, last_ok TEXT, last_error TEXT, \
         last_attempt TEXT, items INTEGER NOT NULL DEFAULT 0)",
    ] {
        sqlx::query(sql).execute(pool).await?;
    }
    Ok(())
}

const COLUMNS: &str = "id, source, country, title, link, published, severity, summary, cves, products, exploited";

fn split_list(text: &str, sep: char) -> Vec<String> {
    text.split(sep).map(str::trim).filter(|s| !s.is_empty()).map(str::to_string).collect()
}

fn from_row(row: &SqliteRow) -> NewsItem {
    NewsItem {
        id: row.get("id"),
        source: row.get("source"),
        country: row.get("country"),
        title: row.get("title"),
        link: row.get("link"),
        published: row.get("published"),
        severity: row.get("severity"),
        summary: row.get("summary"),
        cves: split_list(&row.get::<String, _>("cves"), ','),
        products: split_list(&row.get::<String, _>("products"), '\n'),
        exploited: row.get::<i64, _>("exploited") != 0,
    }
}

/// The WHERE clause of `filter` and its values, in bind order.
fn where_clause(filter: &NewsFilter) -> (String, Vec<String>) {
    let mut parts = Vec::new();
    let mut binds = Vec::new();
    for (column, op, value) in [
        ("source", "=", &filter.source),
        ("country", "=", &filter.country),
        ("severity", "=", &filter.severity),
        ("published", ">=", &filter.since),
        ("published", "<", &filter.until),
    ] {
        if let Some(v) = value {
            parts.push(format!("{column} {op} ?"));
            binds.push(v.clone());
        }
    }
    if let Some(exploited) = filter.exploited {
        parts.push(format!("exploited = {}", i64::from(exploited)));
    }
    let clause = if parts.is_empty() { String::new() } else { format!(" WHERE {}", parts.join(" AND ")) };
    (clause, binds)
}

/// One page of items matching `filter`, newest first.
pub async fn list(pool: &SqlitePool, filter: &NewsFilter, page: Page) -> Result<Paged<NewsItem>, sqlx::Error> {
    ensure_tables(pool).await?;
    let (clause, binds) = where_clause(filter);
    let count_sql = format!("SELECT COUNT(*) FROM threat_news_items{clause}");
    let mut count = sqlx::query_scalar::<_, i64>(&count_sql);
    for b in &binds {
        count = count.bind(b);
    }
    let total = count.fetch_one(pool).await?;
    let sql = format!("SELECT {COLUMNS} FROM threat_news_items{clause} ORDER BY published DESC, id DESC LIMIT ? OFFSET ?");
    let mut query = sqlx::query(&sql);
    for b in &binds {
        query = query.bind(b);
    }
    let rows = query.bind(page.limit).bind(page.offset).fetch_all(pool).await?;
    Ok(Paged { items: rows.iter().map(from_row).collect(), total })
}

/// Items published at or after `since` (RFC 3339), newest first; at most `RECENT_MAX`.
pub async fn recent_since(pool: &SqlitePool, since: &str) -> Result<Vec<NewsItem>, sqlx::Error> {
    ensure_tables(pool).await?;
    let sql = format!("SELECT {COLUMNS} FROM threat_news_items WHERE published >= ? ORDER BY published DESC, id DESC LIMIT {RECENT_MAX}");
    let rows = sqlx::query(&sql).bind(since).fetch_all(pool).await?;
    Ok(rows.iter().map(from_row).collect())
}

/// Cap of `recent_since` (a summary never needs more).
pub const RECENT_MAX: i64 = 500;

/// One item by id.
pub async fn get(pool: &SqlitePool, id: i64) -> Result<Option<NewsItem>, sqlx::Error> {
    ensure_tables(pool).await?;
    let sql = format!("SELECT {COLUMNS} FROM threat_news_items WHERE id = ?");
    Ok(sqlx::query(&sql).bind(id).fetch_optional(pool).await?.as_ref().map(from_row))
}
