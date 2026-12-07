// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Sorting new hardware into its area (session 19h, part A).
//!
//! Contract: `omnia-agent-notes/session19h-spec.md`. A device found on the network that is in no
//! inventory is "new"; the person who sees it decides where it goes (IT inventory, IoT, OT,
//! biomedical, printer, SNMP, exception). The decision is written to `hardware_triage` (one row
//! per MAC, lazy schema) next to the row the target area's own create code writes.
//!
//! What counts as handled for the "new" checks (scanner, `unregistered-devices`, the banner event,
//! the triage proposals of the Autopilot): the inventory and the exceptions as before, plus the
//! MACs sorted into IoT, OT or SNMP (`HANDLED_ELSEWHERE`). A device sorted into the inventory or
//! the exceptions is handled by those tables: when its row there is deleted it is new again, as
//! it always was, and can be sorted once more.
//!
//! Routes (`routes`): `GET /api/hardware/new`, `POST /api/hardware/new/:mac/assign`,
//! `GET /api/hardware/types`.

pub mod assign;
pub mod catalogue;
pub mod listing;
pub mod routes;

pub use routes::routes;

use sqlx::SqlitePool;
use std::collections::HashMap;

/// Every area a device can be sorted into.
pub const AREAS: [&str; 7] = ["it", "iot", "ot", "biomed", "printer", "snmp", "exception"];

/// Areas whose decision alone makes a device no longer new: their devices have no row in
/// `Asset_Hardware` or `Network_Exceptions`.
pub const HANDLED_ELSEWHERE: [&str; 3] = ["iot", "ot", "snmp"];

const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS hardware_triage (mac TEXT PRIMARY KEY, ip TEXT NOT NULL DEFAULT '', \
     area TEXT NOT NULL CHECK (area IN ('it','iot','ot','biomed','printer','snmp','exception')), \
     decided_at TEXT NOT NULL, decided_by TEXT NOT NULL DEFAULT '')";

pub async fn ensure_schema(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query(SCHEMA).execute(pool).await.map(|_| ())
}

async fn schema_present(pool: &SqlitePool) -> Result<bool, sqlx::Error> {
    crate::biomed::db::table_exists(pool, "hardware_triage").await
}

/// The MACs (normalised, `AA:BB:..`) sorted into an area of `HANDLED_ELSEWHERE`, with their area.
/// Empty while nothing was ever sorted. A read error is logged and counts as nothing sorted, so a
/// scan never fails because of this table.
pub async fn handled_elsewhere(pool: &SqlitePool) -> HashMap<String, String> {
    let read = async {
        if !schema_present(pool).await? {
            return Ok(Vec::new());
        }
        sqlx::query_as::<_, (String, String)>("SELECT mac, area FROM hardware_triage WHERE area IN ('iot', 'ot', 'snmp')").fetch_all(pool).await
    };
    match read.await {
        Ok(rows) => rows.into_iter().collect(),
        Err(e) => {
            tracing::warn!("hardware triage: decisions not readable: {e}");
            HashMap::new()
        }
    }
}

/// Whether `mac` (normalised) was sorted into IoT, OT or SNMP.
pub async fn is_handled_elsewhere(pool: &SqlitePool, mac: &str) -> bool {
    area_elsewhere(pool, mac).await.is_some()
}

/// The area of `HANDLED_ELSEWHERE` that `mac` (normalised) was sorted into, if any. A read error
/// is logged and counts as not sorted.
pub async fn area_elsewhere(pool: &SqlitePool, mac: &str) -> Option<&'static str> {
    let read = async {
        if !schema_present(pool).await? {
            return Ok(None);
        }
        sqlx::query_scalar::<_, String>("SELECT area FROM hardware_triage WHERE mac = ? AND area IN ('iot', 'ot', 'snmp')").bind(mac).fetch_optional(pool).await
    };
    match read.await {
        Ok(found) => found.and_then(|area| HANDLED_ELSEWHERE.into_iter().find(|known| *known == area)),
        Err(e) => {
            tracing::warn!("hardware triage: decision not readable: {e}");
            None
        }
    }
}

/// Writes the decision for `mac` (a later decision replaces an earlier one). The caller created
/// the table (`ensure_schema`) before opening its transaction.
pub async fn record<'e, E>(executor: E, mac: &str, ip: &str, area: &str, by: &str) -> Result<(), sqlx::Error>
where
    E: sqlx::Executor<'e, Database = sqlx::Sqlite>,
{
    sqlx::query(
        "INSERT INTO hardware_triage (mac, ip, area, decided_at, decided_by) VALUES (?, ?, ?, ?, ?) \
         ON CONFLICT (mac) DO UPDATE SET ip = excluded.ip, area = excluded.area, decided_at = excluded.decided_at, decided_by = excluded.decided_by",
    )
    .bind(mac)
    .bind(ip)
    .bind(area)
    .bind(crate::util_time::now_iso())
    .bind(by)
    .execute(executor)
    .await
    .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn pool() -> SqlitePool {
        SqlitePool::connect("sqlite::memory:").await.unwrap()
    }

    #[tokio::test]
    async fn only_iot_ot_and_snmp_decisions_count_as_handled() {
        let pool = pool().await;
        assert!(handled_elsewhere(&pool).await.is_empty(), "no table: nothing sorted");
        assert!(!is_handled_elsewhere(&pool, "AA:BB:CC:00:00:01").await);
        ensure_schema(&pool).await.unwrap();
        for (i, area) in AREAS.iter().enumerate() {
            record(&pool, &format!("AA:BB:CC:00:00:0{i}"), "10.0.0.1", area, "admin").await.unwrap();
        }
        let handled = handled_elsewhere(&pool).await;
        let mut areas: Vec<&str> = handled.values().map(String::as_str).collect();
        areas.sort_unstable();
        assert_eq!(areas, ["iot", "ot", "snmp"]);
        assert!(is_handled_elsewhere(&pool, "AA:BB:CC:00:00:01").await, "iot");
        assert_eq!(area_elsewhere(&pool, "AA:BB:CC:00:00:02").await, Some("ot"));
        assert_eq!(area_elsewhere(&pool, "AA:BB:CC:00:00:00").await, None);
        assert!(!is_handled_elsewhere(&pool, "AA:BB:CC:00:00:00").await, "it: the inventory row decides");
        // a later decision replaces the earlier one
        record(&pool, "AA:BB:CC:00:00:01", "10.0.0.2", "it", "admin").await.unwrap();
        assert!(!is_handled_elsewhere(&pool, "AA:BB:CC:00:00:01").await);
        assert!(record(&pool, "AA:BB:CC:00:00:09", "", "nowhere", "admin").await.is_err(), "the area is checked by the table");
    }
}
