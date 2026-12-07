// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Part B: reads and writes of the biomedical card (`biomed_assets`, `biomed_nics`,
//! `biomed_maintenance`).
//!
//! Location rule (skeleton): a networked product (`hardware_id` set) is where its device is,
//! `Asset_Hardware.Reparto` (matched to a `Settori_Aziendali` row by name) and
//! `Asset_Hardware.room_id`; its own `sector_id/room_id` stay NULL. A manual product uses
//! `biomed_assets.sector_id/room_id`.
//!
//! Scope, as the sectors list: a networked product is seen when its device is
//! (`Scope::hardware`); a manual product has no site, so a user limited to a department sees the
//! manual products of that department and those without one.

use super::card::{MaintenanceDraft, NicDraft, ProductDraft, PRODUCT_TEXTS};
use crate::db_json::{bind_values, row_to_object};
use crate::scope::{Reach, Scope};
use serde_json::{json, Map, Value};
use sqlx::SqlitePool;
use std::collections::HashMap;

/// Products listed at most in one answer.
pub const LIST_MAX: i64 = 5000;
/// Network cards of one product at most.
pub const NICS_MAX: i64 = 32;
/// Maintenance entries of one product at most.
pub const MAINTENANCE_MAX: i64 = 500;
/// Calendar entries in one answer at most.
pub const CALENDAR_MAX: i64 = 2000;
/// Links followed when looking for a "connected through" loop.
const VIA_DEPTH: usize = 64;

#[derive(Debug, Default, Clone)]
pub struct Filters {
    pub id: Option<i64>,
    pub sector_id: Option<i64>,
    /// `Some(None)`: products without a room.
    pub room_id: Option<Option<i64>>,
    pub q: String,
    pub status: Option<String>,
    /// `Some(true)`: manual only, `Some(false)`: networked only.
    pub manual: Option<bool>,
}

pub fn now() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

/// The scope condition on `biomed_assets b LEFT JOIN Asset_Hardware a`, with its values.
pub fn scope_filter(scope: &Scope) -> (String, Vec<Value>) {
    let Reach::Site { department, .. } = &scope.reach else { return (String::new(), Vec::new()) };
    let hw = scope.hardware("a");
    let mut binds: Vec<Value> = hw.json_binds().collect();
    let manual = match department {
        Some(d) => {
            binds.push(json!(d));
            " AND (b.sector_id IS NULL OR LOWER(TRIM(COALESCE((SELECT s2.Nome FROM Settori_Aziendali s2 WHERE s2.ID = b.sector_id), ''))) = LOWER(TRIM(?)))"
        }
        None => "",
    };
    (format!(" AND ((b.hardware_id IS NOT NULL AND a.ID IS NOT NULL{}) OR (b.hardware_id IS NULL{manual}))", hw.sql), binds)
}

/// Whether a user limited to a department may place a manual product in this sector.
pub fn sector_in_scope(scope: &Scope, sector_name: Option<&str>) -> bool {
    match (&scope.reach, sector_name) {
        (Reach::Site { department: Some(d), .. }, Some(name)) => d.trim().eq_ignore_ascii_case(name.trim()),
        _ => true,
    }
}

fn str_of<'a>(row: &'a Map<String, Value>, key: &str) -> &'a str {
    row.get(key).and_then(Value::as_str).unwrap_or("")
}

fn item(row: &Map<String, Value>, vulns: &HashMap<i64, Value>) -> Value {
    let id = row.get("id").and_then(Value::as_i64).unwrap_or_default();
    let networked = !row.get("hardware_id").unwrap_or(&Value::Null).is_null();
    let device = if row.get("device_id").is_some_and(|v| !v.is_null()) {
        json!({
            "ip": str_of(row, "device_ip"),
            "mac": str_of(row, "device_mac"),
            "online": crate::presence::asset_state_is_connected(row.get("device_state").and_then(Value::as_str)),
        })
    } else {
        Value::Null
    };
    let sector_name = match row.get("sector_label").and_then(Value::as_str) {
        Some(name) => name.to_string(),
        None if networked => str_of(row, "device_department").to_string(),
        None => String::new(),
    };
    let mut out = json!({
        "id": id,
        "name": str_of(row, "name"),
        "kind": if networked { "networked" } else { "manual" },
        "hardware_id": row.get("hardware_id").cloned().unwrap_or(Value::Null),
        "sector_id": row.get("sector_id").cloned().unwrap_or(Value::Null),
        "sector_name": sector_name,
        "area": row.get("area").cloned().unwrap_or(Value::Null),
        "room_id": row.get("room_id").cloned().unwrap_or(Value::Null),
        "room_name": row.get("room_name").cloned().unwrap_or(Value::Null),
        "status": str_of(row, "status"),
        "connected_via_id": row.get("connected_via_id").cloned().unwrap_or(Value::Null),
        "connected_via_name": row.get("connected_via_name").cloned().unwrap_or(Value::Null),
        "next_maintenance": row.get("next_maintenance").cloned().unwrap_or(Value::Null),
        "device": device,
        "vuln": vulns.get(&id).cloned().unwrap_or(Value::Null),
        "updated_at": str_of(row, "updated_at"),
    });
    for key in PRODUCT_TEXTS {
        out[key] = json!(str_of(row, key));
    }
    out
}

/// `{count, kev, probable}` per product from the findings part C writes (kind `biomed`); a
/// finding without a matched version is "probable".
async fn vuln_summaries(pool: &SqlitePool, id: Option<i64>) -> Result<HashMap<i64, Value>, sqlx::Error> {
    if !super::db::table_exists(pool, "vuln_findings").await? {
        return Ok(HashMap::new());
    }
    let rows: Vec<(i64, i64, i64, i64)> = sqlx::query_as(
        "SELECT asset_id, COUNT(*), COALESCE(SUM(kev != 0), 0), COALESCE(SUM(version = ''), 0) FROM vuln_findings \
         WHERE asset_kind = 'biomed' AND (? IS NULL OR asset_id = ?) GROUP BY asset_id",
    )
    .bind(id)
    .bind(id)
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().map(|(id, count, kev, probable)| (id, json!({ "count": count, "kev": kev, "probable": probable }))).collect())
}

/// The products the scope reaches that match `filters`, ordered by department, room and name.
pub async fn list(pool: &SqlitePool, scope: &Scope, filters: &Filters) -> Result<Vec<Value>, sqlx::Error> {
    if !super::db::schema_present(pool).await? {
        return Ok(Vec::new());
    }
    let (scope_sql, mut binds) = scope_filter(scope);
    let mut inner = scope_sql;
    let mut outer = String::new();
    if let Some(id) = filters.id {
        inner.push_str(" AND b.id = ?");
        binds.push(json!(id));
    }
    match filters.manual {
        Some(true) => inner.push_str(" AND b.hardware_id IS NULL"),
        Some(false) => inner.push_str(" AND b.hardware_id IS NOT NULL"),
        None => {}
    }
    if let Some(status) = &filters.status {
        inner.push_str(" AND b.status = ?");
        binds.push(json!(status));
    }
    if !filters.q.is_empty() {
        inner.push_str(
            " AND instr(LOWER(b.name || ' ' || b.vendor || ' ' || b.model || ' ' || b.serial || ' ' || b.udi || ' ' || b.emdn || ' ' || COALESCE(a.IP_Address, '')), LOWER(?)) > 0",
        );
        binds.push(json!(filters.q));
    }
    let mut outer_binds = Vec::new();
    if let Some(sector) = filters.sector_id {
        outer.push_str(" AND x.sector_id = ?");
        outer_binds.push(json!(sector));
    }
    match filters.room_id {
        Some(Some(room)) => {
            outer.push_str(" AND x.room_id = ?");
            outer_binds.push(json!(room));
        }
        Some(None) => outer.push_str(" AND x.room_id IS NULL"),
        None => {}
    }
    binds.extend(outer_binds);
    binds.push(json!(LIST_MAX));
    let sql = format!(
        "SELECT x.*, s.Nome AS sector_label, s.area AS area, r.name AS room_name FROM (\
           SELECT b.id, b.name, b.hardware_id, b.udi, b.emdn, b.gmdn, b.civab, b.vendor, b.model, b.serial, b.status, b.os, \
             b.firmware, b.comm_vendor, b.comm_model, b.comm_firmware, b.connected_via_id, b.connected_via, b.updated_at, \
             v.name AS connected_via_name, a.ID AS device_id, a.IP_Address AS device_ip, a.MAC_Address AS device_mac, \
             a.Stato_Connessione AS device_state, a.Reparto AS device_department, \
             CASE WHEN b.hardware_id IS NULL THEN b.sector_id ELSE (SELECT s1.ID FROM Settori_Aziendali s1 \
               WHERE LOWER(TRIM(s1.Nome)) = LOWER(TRIM(a.Reparto)) ORDER BY s1.ID LIMIT 1) END AS sector_id, \
             CASE WHEN b.hardware_id IS NULL THEN b.room_id ELSE a.room_id END AS room_id, \
             (SELECT MIN(m.due_date) FROM biomed_maintenance m WHERE m.biomed_id = b.id AND m.done_at IS NULL) AS next_maintenance \
           FROM biomed_assets b LEFT JOIN Asset_Hardware a ON a.ID = b.hardware_id \
           LEFT JOIN biomed_assets v ON v.id = b.connected_via_id WHERE 1=1{inner}) x \
         LEFT JOIN Settori_Aziendali s ON s.ID = x.sector_id LEFT JOIN sector_rooms r ON r.id = x.room_id \
         WHERE 1=1{outer} ORDER BY LOWER(COALESCE(s.Nome, x.device_department, '')), LOWER(COALESCE(r.name, '')), LOWER(x.name), x.id LIMIT ?"
    );
    let rows = bind_values(sqlx::query(&sql), &binds).fetch_all(pool).await?;
    let vulns = vuln_summaries(pool, filters.id).await?;
    Ok(rows.iter().map(|r| item(&row_to_object(r), &vulns)).collect())
}

/// One product the scope reaches, with its notes, network cards and maintenance.
pub async fn get(pool: &SqlitePool, scope: &Scope, id: i64) -> Result<Option<Value>, sqlx::Error> {
    let filters = Filters { id: Some(id), ..Default::default() };
    let Some(mut product) = list(pool, scope, &filters).await?.into_iter().next() else { return Ok(None) };
    let notes: Option<String> = sqlx::query_scalar("SELECT notes FROM biomed_assets WHERE id = ?").bind(id).fetch_optional(pool).await?;
    product["notes"] = json!(notes.unwrap_or_default());
    let nics = sqlx::query(
        "SELECT id, ip, mac, connection, ssid, vlan, switch_port, protocol, protocol_other, service_port FROM biomed_nics WHERE biomed_id = ? ORDER BY id",
    )
    .bind(id)
    .fetch_all(pool)
    .await?;
    product["nics"] = Value::Array(nics.iter().map(|r| Value::Object(row_to_object(r))).collect());
    let maintenance = sqlx::query("SELECT id, kind, due_date, done_at, notes FROM biomed_maintenance WHERE biomed_id = ? ORDER BY due_date, id")
        .bind(id)
        .fetch_all(pool)
        .await?;
    product["maintenance"] = Value::Array(maintenance.iter().map(|r| Value::Object(row_to_object(r))).collect());
    Ok(Some(product))
}

/// Whether the scope reaches product `id` (it exists too).
pub async fn reaches(pool: &SqlitePool, scope: &Scope, id: i64) -> Result<bool, sqlx::Error> {
    if !super::db::schema_present(pool).await? {
        return Ok(false);
    }
    let (scope_sql, mut binds) = scope_filter(scope);
    binds.push(json!(id));
    let sql = format!("SELECT COUNT(*) FROM biomed_assets b LEFT JOIN Asset_Hardware a ON a.ID = b.hardware_id WHERE 1=1{scope_sql} AND b.id = ?");
    let count: i64 = sqlx::Row::get(&bind_values(sqlx::query(&sql), &binds).fetch_one(pool).await?, 0);
    Ok(count > 0)
}

/// Where a product goes: the department (id, name) and the room.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Location {
    pub sector: Option<(i64, String)>,
    pub room_id: Option<i64>,
}

/// The department and room of a draft, checked against each other (a room alone gives its
/// department). The inner error is a refusal code.
pub async fn resolve_location(pool: &SqlitePool, sector_id: Option<i64>, room_id: Option<i64>) -> Result<Result<Location, &'static str>, sqlx::Error> {
    let mut sector_id = sector_id;
    if let Some(room) = room_id {
        let owner: Option<i64> = sqlx::query_scalar("SELECT sector_id FROM sector_rooms WHERE id = ?").bind(room).fetch_optional(pool).await?;
        let Some(owner) = owner else { return Ok(Err("room_not_found")) };
        if sector_id.is_some_and(|s| s != owner) {
            return Ok(Err("room_mismatch"));
        }
        sector_id = Some(owner);
    }
    let Some(sector) = sector_id else { return Ok(Ok(Location::default())) };
    let name: Option<String> = sqlx::query_scalar("SELECT Nome FROM Settori_Aziendali WHERE ID = ?").bind(sector).fetch_optional(pool).await?;
    match name {
        Some(name) => Ok(Ok(Location { sector: Some((sector, name)), room_id })),
        None => Ok(Err("sector_not_found")),
    }
}

/// A refusal of the device link: `hardware_not_found` (missing or outside the scope) or
/// `hardware_taken` (another card has it).
pub async fn check_hardware(pool: &SqlitePool, scope: &Scope, hardware_id: i64, own_id: Option<i64>) -> Result<Option<&'static str>, sqlx::Error> {
    let exists: Option<i64> = sqlx::query_scalar("SELECT ID FROM Asset_Hardware WHERE ID = ?").bind(hardware_id).fetch_optional(pool).await?;
    if exists.is_none() || !scope.reaches_hardware(pool, &hardware_id.to_string()).await? {
        return Ok(Some("hardware_not_found"));
    }
    let taken: Option<i64> = sqlx::query_scalar("SELECT id FROM biomed_assets WHERE hardware_id = ? AND id != ?")
        .bind(hardware_id)
        .bind(own_id.unwrap_or(0))
        .fetch_optional(pool)
        .await?;
    Ok(taken.map(|_| "hardware_taken"))
}

/// A refusal of the "connected through" link: `via_not_found` or `via_cycle` (the chain comes
/// back to this product, itself included).
pub async fn check_via(pool: &SqlitePool, via: i64, own_id: Option<i64>) -> Result<Option<&'static str>, sqlx::Error> {
    if Some(via) == own_id {
        return Ok(Some("via_cycle"));
    }
    let mut current = Some(via);
    let mut first = true;
    for _ in 0..VIA_DEPTH {
        let Some(id) = current else { return Ok(None) };
        let row: Option<(Option<i64>,)> = sqlx::query_as("SELECT connected_via_id FROM biomed_assets WHERE id = ?").bind(id).fetch_optional(pool).await?;
        let Some((next,)) = row else { return Ok(if first { Some("via_not_found") } else { None }) };
        if next.is_some() && next == own_id {
            return Ok(Some("via_cycle"));
        }
        first = false;
        current = next;
    }
    // a chain this long only exists with a loop elsewhere: refuse to extend it
    Ok(Some("via_cycle"))
}

/// Inserts (`id` None) or replaces a product; places the device of a networked product.
pub async fn save_product(pool: &SqlitePool, id: Option<i64>, draft: &ProductDraft, location: &Location) -> Result<i64, sqlx::Error> {
    let manual = draft.hardware_id.is_none();
    let (sector, room) = if manual { (location.sector.as_ref().map(|(id, _)| *id), location.room_id) } else { (None, None) };
    let now = now();
    let mut values: Vec<Value> = vec![json!(draft.name), json!(draft.hardware_id), json!(sector), json!(room), json!(draft.status)];
    values.extend(draft.texts.iter().map(|t| json!(t)));
    values.extend([json!(draft.connected_via_id), json!(draft.notes), json!(now)]);
    let columns = format!("name, hardware_id, sector_id, room_id, status, {}, connected_via_id, notes", PRODUCT_TEXTS.join(", "));
    let mut tx = pool.begin().await?;
    let id = match id {
        None => {
            values.push(json!(now));
            let marks = vec!["?"; values.len()].join(", ");
            let sql = format!("INSERT INTO biomed_assets ({columns}, updated_at, created_at) VALUES ({marks})");
            bind_values(sqlx::query(&sql), &values).execute(&mut *tx).await?.last_insert_rowid()
        }
        Some(id) => {
            values.push(json!(id));
            let sets: Vec<String> = columns.split(", ").chain(["updated_at"]).map(|c| format!("{c} = ?")).collect();
            let sql = format!("UPDATE biomed_assets SET {} WHERE id = ?", sets.join(", "));
            bind_values(sqlx::query(&sql), &values).execute(&mut *tx).await?;
            id
        }
    };
    if let (Some(hardware), Some((_, sector_name))) = (draft.hardware_id, &location.sector) {
        sqlx::query("UPDATE Asset_Hardware SET Reparto = ?, room_id = ? WHERE ID = ?")
            .bind(sector_name)
            .bind(location.room_id)
            .bind(hardware)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(id)
}

/// Deletes a product with its network cards and maintenance; products connected through it
/// keep their own card, without the link.
pub async fn delete_product(pool: &SqlitePool, id: i64) -> Result<bool, sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("DELETE FROM biomed_nics WHERE biomed_id = ?").bind(id).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM biomed_maintenance WHERE biomed_id = ?").bind(id).execute(&mut *tx).await?;
    sqlx::query("UPDATE biomed_assets SET connected_via_id = NULL WHERE connected_via_id = ?").bind(id).execute(&mut *tx).await?;
    let done = sqlx::query("DELETE FROM biomed_assets WHERE id = ?").bind(id).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(done.rows_affected() > 0)
}

pub async fn product_name(pool: &SqlitePool, id: i64) -> Result<String, sqlx::Error> {
    let name: Option<String> = sqlx::query_scalar("SELECT name FROM biomed_assets WHERE id = ?").bind(id).fetch_optional(pool).await?;
    Ok(name.unwrap_or_default())
}

/// The product a network card or maintenance entry belongs to.
pub async fn owner_of(pool: &SqlitePool, table: Child, id: i64) -> Result<Option<i64>, sqlx::Error> {
    if !super::db::schema_present(pool).await? {
        return Ok(None);
    }
    let sql = match table {
        Child::Nic => "SELECT biomed_id FROM biomed_nics WHERE id = ?",
        Child::Maintenance => "SELECT biomed_id FROM biomed_maintenance WHERE id = ?",
    };
    sqlx::query_scalar(sql).bind(id).fetch_optional(pool).await
}

#[derive(Debug, Clone, Copy)]
pub enum Child {
    Nic,
    Maintenance,
}

pub async fn count_children(pool: &SqlitePool, table: Child, biomed_id: i64) -> Result<i64, sqlx::Error> {
    let sql = match table {
        Child::Nic => "SELECT COUNT(*) FROM biomed_nics WHERE biomed_id = ?",
        Child::Maintenance => "SELECT COUNT(*) FROM biomed_maintenance WHERE biomed_id = ?",
    };
    sqlx::query_scalar(sql).bind(biomed_id).fetch_one(pool).await
}

fn nic_values(n: &NicDraft) -> Vec<Value> {
    vec![
        json!(n.ip), json!(n.mac), json!(n.connection), json!(n.ssid), json!(n.vlan), json!(n.switch_port), json!(n.protocol), json!(n.protocol_other),
        json!(n.service_port),
    ]
}

const NIC_COLUMNS: [&str; 9] = ["ip", "mac", "connection", "ssid", "vlan", "switch_port", "protocol", "protocol_other", "service_port"];

pub async fn insert_nic(pool: &SqlitePool, biomed_id: i64, n: &NicDraft) -> Result<i64, sqlx::Error> {
    let mut values = nic_values(n);
    values.push(json!(biomed_id));
    let sql = format!("INSERT INTO biomed_nics ({}, biomed_id) VALUES ({})", NIC_COLUMNS.join(", "), vec!["?"; values.len()].join(", "));
    Ok(bind_values(sqlx::query(&sql), &values).execute(pool).await?.last_insert_rowid())
}

pub async fn update_nic(pool: &SqlitePool, id: i64, n: &NicDraft) -> Result<(), sqlx::Error> {
    let mut values = nic_values(n);
    values.push(json!(id));
    let sets: Vec<String> = NIC_COLUMNS.iter().map(|c| format!("{c} = ?")).collect();
    let sql = format!("UPDATE biomed_nics SET {} WHERE id = ?", sets.join(", "));
    bind_values(sqlx::query(&sql), &values).execute(pool).await?;
    Ok(())
}

pub async fn delete_child(pool: &SqlitePool, table: Child, id: i64) -> Result<(), sqlx::Error> {
    let sql = match table {
        Child::Nic => "DELETE FROM biomed_nics WHERE id = ?",
        Child::Maintenance => "DELETE FROM biomed_maintenance WHERE id = ?",
    };
    sqlx::query(sql).bind(id).execute(pool).await?;
    Ok(())
}

pub async fn insert_maintenance(pool: &SqlitePool, biomed_id: i64, m: &MaintenanceDraft) -> Result<i64, sqlx::Error> {
    let done = sqlx::query("INSERT INTO biomed_maintenance (biomed_id, kind, due_date, done_at, notes, created_at) VALUES (?, ?, ?, ?, ?, ?)")
        .bind(biomed_id)
        .bind(&m.kind)
        .bind(&m.due_date)
        .bind(&m.done_at)
        .bind(&m.notes)
        .bind(now())
        .execute(pool)
        .await?;
    Ok(done.last_insert_rowid())
}

pub async fn update_maintenance(pool: &SqlitePool, id: i64, m: &MaintenanceDraft) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE biomed_maintenance SET kind = ?, due_date = ?, done_at = ?, notes = ? WHERE id = ?")
        .bind(&m.kind)
        .bind(&m.due_date)
        .bind(&m.done_at)
        .bind(&m.notes)
        .bind(id)
        .execute(pool)
        .await?;
    Ok(())
}

/// Maintenance due between `from` and `to` (dates, both included) of the products the scope
/// reaches, for the calendar.
pub async fn maintenance_between(pool: &SqlitePool, scope: &Scope, from: &str, to: &str) -> Result<Vec<Value>, sqlx::Error> {
    if !super::db::schema_present(pool).await? {
        return Ok(Vec::new());
    }
    let (scope_sql, mut binds) = scope_filter(scope);
    binds.extend([json!(from), json!(to), json!(CALENDAR_MAX)]);
    let sql = format!(
        "SELECT m.id, m.biomed_id, b.name, b.hardware_id IS NULL AS manual, m.kind, m.due_date, m.done_at FROM biomed_maintenance m \
         JOIN biomed_assets b ON b.id = m.biomed_id LEFT JOIN Asset_Hardware a ON a.ID = b.hardware_id \
         WHERE 1=1{scope_sql} AND m.due_date >= ? AND m.due_date <= ? ORDER BY m.due_date, LOWER(b.name), m.id LIMIT ?"
    );
    let rows = bind_values(sqlx::query(&sql), &binds).fetch_all(pool).await?;
    Ok(rows
        .iter()
        .map(|r| {
            let mut o = row_to_object(r);
            let manual = o.get("manual").and_then(Value::as_i64) == Some(1);
            o.insert("manual".into(), json!(manual));
            Value::Object(o)
        })
        .collect())
}
