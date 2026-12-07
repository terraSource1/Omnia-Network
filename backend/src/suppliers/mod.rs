// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Supplier register (session 8b, NIS2 art. 21(2)(d) — supply-chain security): who the
//! suppliers are, what they can reach (access type and level to systems, data), which contract
//! clauses are in place, when they were last assessed and when the next review is due, and a risk
//! level by fixed, documented rules (`risk`) that an Admin may override with a reason.
//!
//! - `risk`: the rules
//! - `store`: the `suppliers` table (created on first use) and input validation
//! - `routes`: `/api/suppliers*` (Admin only, audited)
//! - `export`: CSV export, formula cells neutralised
//! - `reminders`: alerts before the next review (`OMNIA_SUPPLIER_REMINDERS=off`)
//!
//! The compliance pack reads `summary` (counts only, no names).

pub mod export;
pub mod reminders;
pub mod risk;
pub mod routes;
pub mod store;

#[cfg(test)]
mod tests;

use chrono::NaiveDate;
use sqlx::SqlitePool;

/// Counts for the compliance evidence (numbers only).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Summary {
    pub suppliers: i64,
    pub high_risk: i64,
    pub review_overdue: i64,
    pub not_assessed: i64,
    pub missing_clauses: i64,
}

/// The register's counts on `today`; an install that never opened the register has none (the
/// table is not created here).
pub async fn summary(pool: &SqlitePool, today: NaiveDate) -> Result<Summary, sqlx::Error> {
    if !store::table_exists(pool).await? {
        return Ok(Summary::default());
    }
    let all = store::list(pool).await?;
    let mut s = Summary { suppliers: all.len() as i64, ..Summary::default() };
    for x in &all {
        if matches!(x.level(today).as_str(), "high" | "critical") {
            s.high_risk += 1;
        }
        if x.draft.next_review.is_some_and(|n| n < today) {
            s.review_overdue += 1;
        }
        if x.draft.last_assessment.is_none() {
            s.not_assessed += 1;
        }
        s.missing_clauses += i64::from(x.risk(today).missing_clauses);
    }
    Ok(s)
}
