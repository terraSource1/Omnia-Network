// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Optional `limit`/`offset` paging for list endpoints that grow with the network (session 9).
//!
//! A caller that sends neither parameter gets the old response, still bounded by the endpoint's
//! hard cap; a caller that sends either one gets one page plus the `total` of matching rows.
//! A bad value is the same 422 every other query parameter gets.

use crate::validation::{parse_params, Field};
use axum::response::Response;
use std::collections::HashMap;

/// The furthest a page may start: deeper pages are refused rather than scanned.
pub const MAX_OFFSET: i64 = 1_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Page {
    pub limit: i64,
    pub offset: i64,
}

/// `Ok(None)` when the request carries no paging parameter. `limit` alone starts at 0,
/// `offset` alone takes `default_limit`; `limit` must be 1..=`max_limit`.
pub fn from_params(params: &HashMap<String, String>, default_limit: i64, max_limit: i64) -> Result<Option<Page>, Response> {
    if !params.contains_key("limit") && !params.contains_key("offset") {
        return Ok(None);
    }
    let fields = [
        Field::int("limit").or("null").nullable().ge(1).le(max_limit),
        Field::int("offset").or("null").nullable().ge(0).le(MAX_OFFSET),
    ];
    let q = parse_params(params, &fields, "query")?;
    Ok(Some(Page { limit: q["limit"].as_i64().unwrap_or(default_limit).min(max_limit), offset: q["offset"].as_i64().unwrap_or(0) }))
}

/// Indexes for the paged lists, each one created only where a measured query needed it
/// (docs/S9_SCALE.md, 5,000 fake devices, 50,000 alarms):
/// - `idx_all_risolto_time`: the unresolved-alarm count every alarm list returns, 7.2 ms to
///   0.7 ms, and a page of unresolved alarms, 3.7 ms to 0.9 ms;
/// - `idx_asset_reparto_nome`: a device page in list order (department, name), 6.9 ms to 0.7 ms,
///   without sorting the whole inventory for every page.
const INDEXES: &[&str] = &[
    "CREATE INDEX IF NOT EXISTS idx_all_risolto_time ON Allarmi_Rete(Risolto, Timestamp)",
    "CREATE INDEX IF NOT EXISTS idx_asset_reparto_nome ON Asset_Hardware(Reparto, Nome)",
];

/// Creates the indexes above if they are missing (idempotent; run once at startup, after the
/// schema). A failure is logged: the lists still work, only slower.
pub async fn ensure_indexes(pool: &sqlx::SqlitePool) {
    for sql in INDEXES {
        if let Err(e) = sqlx::query(sql).execute(pool).await {
            tracing::warn!("list index not created: {e}");
        }
    }
}
