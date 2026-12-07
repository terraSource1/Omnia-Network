// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Schema of the hospital structure and the biomedical inventory, created on first use
//! (`ensure_schema` before writing; reads check `schema_present` and never create tables).
//! Parts add columns only with a guarded `ALTER TABLE ... ADD COLUMN` (see `add_column`).
//! Dates are RFC 3339 text (UTC). Free text is capped by the routes, never trusted when shown.

use sqlx::SqlitePool;

/// Area keys of the hospital template (`Settori_Aziendali.area`; NULL = no area, other kinds of
/// company). Order = display order.
pub const AREAS: [&str; 7] = ["emergency", "wards", "critical", "surgery", "diagnostics", "outpatient", "technical"];
/// `biomed_assets.status`.
pub const STATUSES: [&str; 3] = ["active", "maintenance", "retired"];
/// `biomed_nics.connection`.
pub const CONNECTIONS: [&str; 2] = ["lan", "wifi"];
/// `biomed_nics.protocol` (anything else is stored as `other` with the name in `protocol_other`).
pub const PROTOCOLS: [&str; 5] = ["dicom", "hl7", "mqtt", "fhir", "other"];
/// `biomed_maintenance.kind`.
pub const MAINTENANCE_KINDS: [&str; 4] = ["preventive", "corrective", "safety_check", "calibration"];

const SCHEMA: &[&str] = &[
    // rooms of a department (part A); a device or product sits in at most one room
    "CREATE TABLE IF NOT EXISTS sector_rooms (id INTEGER PRIMARY KEY AUTOINCREMENT, sector_id INTEGER NOT NULL, \
     name TEXT NOT NULL, sort INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL, UNIQUE (sector_id, name))",
    // a biomedical product (part B). hardware_id: the Asset_Hardware row of a networked device, or
    // NULL for a manual inventory item that Omnia never monitors. sector_id/room_id: location.
    // comm_*: the communication module (serial-to-network converter, Wi-Fi module...).
    // connected_via_id: the biomed_assets row it reaches the network through (docking station,
    // monitoring centre, converter), connected_via: the same as free text when not registered.
    "CREATE TABLE IF NOT EXISTS biomed_assets (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, \
     hardware_id INTEGER, sector_id INTEGER, room_id INTEGER, udi TEXT NOT NULL DEFAULT '', emdn TEXT NOT NULL DEFAULT '', \
     gmdn TEXT NOT NULL DEFAULT '', civab TEXT NOT NULL DEFAULT '', vendor TEXT NOT NULL DEFAULT '', model TEXT NOT NULL DEFAULT '', \
     serial TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','maintenance','retired')), \
     os TEXT NOT NULL DEFAULT '', firmware TEXT NOT NULL DEFAULT '', comm_vendor TEXT NOT NULL DEFAULT '', \
     comm_model TEXT NOT NULL DEFAULT '', comm_firmware TEXT NOT NULL DEFAULT '', connected_via_id INTEGER, \
     connected_via TEXT NOT NULL DEFAULT '', notes TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL)",
    "CREATE INDEX IF NOT EXISTS idx_biomed_assets_location ON biomed_assets (sector_id, room_id)",
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_biomed_assets_hardware ON biomed_assets (hardware_id) WHERE hardware_id IS NOT NULL",
    // network cards of a product (part B), several per product; all fields optional except the link
    "CREATE TABLE IF NOT EXISTS biomed_nics (id INTEGER PRIMARY KEY AUTOINCREMENT, biomed_id INTEGER NOT NULL, \
     ip TEXT NOT NULL DEFAULT '', mac TEXT NOT NULL DEFAULT '', connection TEXT NOT NULL DEFAULT 'lan' CHECK (connection IN ('lan','wifi')), \
     ssid TEXT NOT NULL DEFAULT '', vlan INTEGER, switch_port TEXT NOT NULL DEFAULT '', \
     protocol TEXT NOT NULL DEFAULT '' CHECK (protocol IN ('','dicom','hl7','mqtt','fhir','other')), protocol_other TEXT NOT NULL DEFAULT '', \
     service_port INTEGER)",
    "CREATE INDEX IF NOT EXISTS idx_biomed_nics_asset ON biomed_nics (biomed_id)",
    // maintenance of a product (part B), shown on the card and in the calendar
    "CREATE TABLE IF NOT EXISTS biomed_maintenance (id INTEGER PRIMARY KEY AUTOINCREMENT, biomed_id INTEGER NOT NULL, \
     kind TEXT NOT NULL CHECK (kind IN ('preventive','corrective','safety_check','calibration')), due_date TEXT NOT NULL, \
     done_at TEXT, notes TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL)",
    "CREATE INDEX IF NOT EXISTS idx_biomed_maintenance_due ON biomed_maintenance (due_date)",
    // the Threat centre notices already raised (part C): one per product, CVE and part
    "CREATE TABLE IF NOT EXISTS biomed_vuln_notified (biomed_id INTEGER NOT NULL, cve_id TEXT NOT NULL, \
     part TEXT NOT NULL CHECK (part IN ('device','comm')), notified_at TEXT NOT NULL, PRIMARY KEY (biomed_id, cve_id, part))",
];

pub async fn ensure_schema(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    for statement in SCHEMA {
        sqlx::query(statement).execute(pool).await?;
    }
    // the hospital area of a department (part A)
    add_column(pool, "Settori_Aziendali", "area", "TEXT").await?;
    // the room of a networked device (part A); its department stays `Reparto`
    add_column(pool, "Asset_Hardware", "room_id", "INTEGER").await?;
    Ok(())
}

/// True once anything of the biomedical inventory was ever stored on this database.
pub async fn schema_present(pool: &SqlitePool) -> Result<bool, sqlx::Error> {
    table_exists(pool, "biomed_assets").await
}

pub async fn table_exists(pool: &SqlitePool, table: &str) -> Result<bool, sqlx::Error> {
    let row: Option<(i64,)> = sqlx::query_as("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?")
        .bind(table)
        .fetch_optional(pool)
        .await?;
    Ok(row.is_some())
}

/// Adds `column` to `table` when the table exists and the column does not (names are constants
/// of this crate, never user input).
pub async fn add_column(pool: &SqlitePool, table: &'static str, column: &'static str, decl: &'static str) -> Result<(), sqlx::Error> {
    if !table_exists(pool, table).await? {
        return Ok(());
    }
    let columns: Vec<(String,)> = sqlx::query_as(&format!("SELECT name FROM pragma_table_info('{table}')")).fetch_all(pool).await?;
    if columns.iter().any(|(name,)| name.eq_ignore_ascii_case(column)) {
        return Ok(());
    }
    sqlx::query(&format!("ALTER TABLE {table} ADD COLUMN {column} {decl}")).execute(pool).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn lazy_schema_and_checks() {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        assert!(!schema_present(&pool).await.unwrap());
        sqlx::query("CREATE TABLE Settori_Aziendali (ID INTEGER PRIMARY KEY, Nome TEXT UNIQUE)").execute(&pool).await.unwrap();
        ensure_schema(&pool).await.unwrap();
        ensure_schema(&pool).await.unwrap();
        assert!(schema_present(&pool).await.unwrap());
        sqlx::query("UPDATE Settori_Aziendali SET area = 'emergency'").execute(&pool).await.unwrap();
        let bad = sqlx::query("INSERT INTO biomed_assets (name, status, created_at, updated_at) VALUES ('x', 'broken', '', '')").execute(&pool).await;
        assert!(bad.is_err());
        let ok = "INSERT INTO biomed_assets (name, hardware_id, created_at, updated_at) VALUES ('x', 7, '', '')";
        sqlx::query(ok).execute(&pool).await.unwrap();
        assert!(sqlx::query(ok).execute(&pool).await.is_err(), "one card per networked device");
        let manual = "INSERT INTO biomed_assets (name, created_at, updated_at) VALUES ('m', '', '')";
        sqlx::query(manual).execute(&pool).await.unwrap();
        sqlx::query(manual).execute(&pool).await.unwrap();
    }
}
