// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The tables of places and rooms (created on first use) and the validation of what a user sends.
//!
//! - `structure_sites`: places ("Luoghi"; name, `legacy_location`: the existing location string
//!   the place stands for)
//! - `structure_zones`: rooms ("Stanze") -> site, with a free `label` (building/floor, e.g.
//!   "Palazzina uffici · Piano 1"), an optional `department` and `legacy_sector_room_id` (filled
//!   by the department import, part 2). `floor_id` keeps the link of rooms converted from the
//!   older site -> building -> floor -> zone hierarchy (session 4p, `super::convert`).
//! - `structure_buildings`, `structure_floors`: the older levels, read-only history since 4p
//!   (never written any more, to be dropped in a later release)
//! - `structure_device_zones`: (kind, device id) -> zone, one zone per device; a device without
//!   a row is not placed. No column is added to the inventory tables.
//! - view `structure_zone_sites` (zone_id, site_id, department): the site of each room for
//!   `tree::device_filter`; it reads the older levels while the conversion is pending.
//!
//! Site names are unique; a room is unique per (site, label, name), case-insensitive, so applying
//! a template twice never doubles a room. Caps hold per site and in total (`Caps`, lower under
//! `Settings.lite`); inserts check them in the same statement. A site with rooms cannot be
//! deleted; a room that holds devices is deleted only with a choice for them (taken out of any
//! room, or moved to another room). Sites and rooms keep a manual order (`sort_order`, see `moves`).

use super::scope::same_text;
use serde_json::{Map, Value};
use sqlx::SqlitePool;

pub const MAX_NAME_CHARS: usize = 80;
/// A label holds "building · floor" for converted rooms, so it may be as long as two names.
pub const MAX_LABEL_CHARS: usize = 2 * MAX_NAME_CHARS + 3;
pub const MIN_FLOOR_LEVEL: i64 = -20;
pub const MAX_FLOOR_LEVEL: i64 = 200;

const TABLES: &str = "\
CREATE TABLE IF NOT EXISTS structure_sites (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, \
 legacy_location TEXT NOT NULL DEFAULT '', sort_order INTEGER NOT NULL DEFAULT 0, created_at REAL NOT NULL, updated_at REAL NOT NULL, updated_by TEXT NOT NULL DEFAULT '', \
 UNIQUE (name COLLATE NOCASE));
CREATE UNIQUE INDEX IF NOT EXISTS idx_structure_sites_legacy ON structure_sites(legacy_location COLLATE NOCASE) WHERE legacy_location <> '';
CREATE TABLE IF NOT EXISTS structure_buildings (id INTEGER PRIMARY KEY AUTOINCREMENT, site_id INTEGER NOT NULL, name TEXT NOT NULL, \
 sort_order INTEGER NOT NULL DEFAULT 0, created_at REAL NOT NULL, updated_at REAL NOT NULL, updated_by TEXT NOT NULL DEFAULT '', UNIQUE (site_id, name COLLATE NOCASE));
CREATE TABLE IF NOT EXISTS structure_floors (id INTEGER PRIMARY KEY AUTOINCREMENT, building_id INTEGER NOT NULL, name TEXT NOT NULL, \
 level INTEGER NOT NULL DEFAULT 0, created_at REAL NOT NULL, updated_at REAL NOT NULL, updated_by TEXT NOT NULL DEFAULT '', \
 UNIQUE (building_id, name COLLATE NOCASE));
CREATE TABLE IF NOT EXISTS structure_device_zones (kind TEXT NOT NULL, device_id INTEGER NOT NULL, zone_id INTEGER NOT NULL, \
 assigned_at REAL NOT NULL, assigned_by TEXT NOT NULL DEFAULT '', PRIMARY KEY (kind, device_id));
CREATE INDEX IF NOT EXISTS idx_structure_device_zones_zone ON structure_device_zones(zone_id);";

/// The rooms table (session 4p). `super::convert` builds the same shape as `structure_zones_v2`.
pub(crate) const ZONES_TABLE: &str = "\
CREATE TABLE IF NOT EXISTS structure_zones (id INTEGER PRIMARY KEY AUTOINCREMENT, site_id INTEGER NOT NULL, floor_id INTEGER, name TEXT NOT NULL, \
 label TEXT NOT NULL DEFAULT '', department TEXT NOT NULL DEFAULT '', sort_order INTEGER NOT NULL DEFAULT 0, legacy_sector_room_id INTEGER, \
 created_at REAL NOT NULL, updated_at REAL NOT NULL, updated_by TEXT NOT NULL DEFAULT '', \
 UNIQUE (site_id, label COLLATE NOCASE, name COLLATE NOCASE))";

pub(crate) const ZONES_INDEXES: &str = "\
CREATE INDEX IF NOT EXISTS idx_structure_zones_site ON structure_zones(site_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_structure_zones_legacy_room ON structure_zones(legacy_sector_room_id) WHERE legacy_sector_room_id IS NOT NULL;";

/// The site of each room, read by `tree::device_filter`.
pub(crate) const ZONE_SITES_VIEW: &str = "CREATE VIEW structure_zone_sites AS SELECT id AS zone_id, site_id, department FROM structure_zones";
/// The same view over the older levels, while the conversion is pending (`super::convert`).
pub(crate) const LEGACY_ZONE_SITES_VIEW: &str = "CREATE VIEW structure_zone_sites AS SELECT z.id AS zone_id, b.site_id AS site_id, z.department AS department \
 FROM structure_zones z JOIN structure_floors f ON f.id = z.floor_id JOIN structure_buildings b ON b.id = f.building_id";

/// Every table of the hierarchy (the parity tests list them as Rust-only).
pub const TABLE_NAMES: [&str; 5] = ["structure_sites", "structure_buildings", "structure_floors", "structure_zones", "structure_device_zones"];

/// Tables ordered by hand (`sort_order`, 0 = not ordered: by name).
pub const ORDERED_TABLES: [&str; 3] = ["structure_sites", "structure_buildings", "structure_zones"];

pub(crate) async fn has_column(pool: &SqlitePool, table: &str, column: &str) -> Result<bool, sqlx::Error> {
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM pragma_table_info(?) WHERE name = ?").bind(table).bind(column).fetch_one(pool).await?;
    Ok(n > 0)
}

/// Creates the tables on first use and keeps `structure_zone_sites` in step with the shape of
/// `structure_zones`. A database of the older shape is converted here only when it holds no
/// building, floor or zone; otherwise the conversion runs at startup with a backup first
/// (`super::convert::at_startup`) and the older shape keeps working meanwhile.
pub async fn ensure_tables(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::raw_sql(TABLES).execute(pool).await?;
    // tables created before the manual order (session 20x) get the column once
    for table in ORDERED_TABLES {
        if table_exists(pool, table).await? && !has_column(pool, table, "sort_order").await? {
            sqlx::query(&format!("ALTER TABLE {table} ADD COLUMN sort_order INTEGER NOT NULL DEFAULT 0")).execute(pool).await?;
        }
    }
    super::convert::ensure_shape(pool).await
}

fn now() -> f64 {
    chrono::Utc::now().timestamp_millis() as f64 / 1000.0
}

/// A level: a place (site) or a room (zone).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Node {
    Site,
    Zone,
}

impl Node {
    pub fn table(self) -> &'static str {
        match self {
            Node::Site => "structure_sites",
            Node::Zone => "structure_zones",
        }
    }

    /// Word used in audit lines and refusals.
    pub fn word(self) -> &'static str {
        match self {
            Node::Site => "site",
            Node::Zone => "zone",
        }
    }
}

/// How many nodes the hierarchy may hold: (per parent, in total).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Caps {
    pub per_parent: i64,
    pub total: i64,
}

/// Rooms per site are many: a hospital is one flat site with hundreds of rooms.
pub fn caps(node: Node, lite: bool) -> Caps {
    let (per_parent, total, lite_per_parent, lite_total) = match node {
        Node::Site => (200, 200, 50, 50),
        Node::Zone => (1_000, 5_000, 300, 1_500),
    };
    if lite {
        Caps { per_parent: lite_per_parent, total: lite_total }
    } else {
        Caps { per_parent, total }
    }
}

/// A place or a room as a user sends it, validated for its level (the fields of the other level
/// stay empty).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Draft {
    pub name: String,
    /// Site: the location string of Local users the site stands for.
    pub legacy_location: String,
    /// Room: building/floor or any grouping text.
    pub label: String,
    /// Room: the department whose Local users see it ("" = the whole site).
    pub department: String,
}

impl Draft {
    pub fn site(name: &str, legacy_location: &str) -> Draft {
        Draft { name: name.into(), legacy_location: legacy_location.into(), ..Draft::default() }
    }

    pub fn room(name: &str, label: &str, department: &str) -> Draft {
        Draft { name: name.into(), label: label.into(), department: department.into(), ..Draft::default() }
    }
}

fn text(map: &Map<String, Value>, key: &str, max: usize) -> Result<String, &'static str> {
    let raw = match map.get(key) {
        None | Some(Value::Null) => "",
        Some(Value::String(s)) => s.as_str(),
        Some(_) => return Err("bad_text"),
    };
    let value = raw.trim();
    if value.chars().count() > max {
        return Err("too_long");
    }
    if value.chars().any(char::is_control) {
        return Err("bad_text");
    }
    Ok(value.to_string())
}

/// Validates `{name}` plus `legacy_location` (site) or `label` and `department` (room). Every
/// field is replaced on update; an absent optional field is empty.
pub fn parse_draft(node: Node, body: &[u8]) -> Result<Draft, &'static str> {
    let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(body) else { return Err("bad_json") };
    let name = text(&map, "name", MAX_NAME_CHARS)?;
    if name.is_empty() {
        return Err("name_required");
    }
    Ok(match node {
        Node::Site => Draft { name, legacy_location: text(&map, "legacy_location", MAX_NAME_CHARS)?, ..Draft::default() },
        Node::Zone => Draft { name, label: text(&map, "label", MAX_LABEL_CHARS)?, department: text(&map, "department", MAX_NAME_CHARS)?, ..Draft::default() },
    })
}

/// Why a write did not happen.
#[derive(Debug)]
pub enum WriteError {
    /// The parent (or the node) does not exist.
    NotFound,
    /// A cap is reached.
    Full,
    /// Another site with this name or legacy location, or another room with this label and name
    /// in the same site.
    Duplicate,
    /// The site still has rooms.
    HasChildren,
    /// The zone still holds devices and the request did not say what to do with them.
    HasDevices,
    /// A move the level does not allow (a site has no parent).
    BadMove,
    Db(sqlx::Error),
}

impl From<sqlx::Error> for WriteError {
    fn from(e: sqlx::Error) -> Self {
        match &e {
            sqlx::Error::Database(d) if d.is_unique_violation() => WriteError::Duplicate,
            _ => WriteError::Db(e),
        }
    }
}

pub(crate) async fn exists(pool: &SqlitePool, table: &str, id: i64) -> Result<bool, sqlx::Error> {
    let n: i64 = sqlx::query_scalar(&format!("SELECT COUNT(*) FROM {table} WHERE id = ?")).bind(id).fetch_one(pool).await?;
    Ok(n > 0)
}

/// The rooms of a site in display order: manual order first, then by label and name.
pub const ROOM_ORDER: &str = "CASE WHEN sort_order > 0 THEN 0 ELSE 1 END, sort_order, label COLLATE NOCASE, name COLLATE NOCASE, id";

/// Numbers the rooms of `site` 1, 2, 3... in display order, with each of the new `rooms` (id,
/// label; in this order) right after the last other room of its label (at the end when no other
/// room has it).
pub(crate) async fn place_after_their_label(conn: &mut sqlx::SqliteConnection, site: i64, rooms: &[(i64, String)]) -> Result<(), sqlx::Error> {
    let mut order: Vec<(i64, String)> = sqlx::query_as::<_, (i64, String)>(&format!("SELECT id, label FROM structure_zones WHERE site_id = ? ORDER BY {ROOM_ORDER}"))
        .bind(site)
        .fetch_all(&mut *conn)
        .await?
        .into_iter()
        .filter(|(id, _)| !rooms.iter().any(|r| r.0 == *id))
        .collect();
    for room in rooms {
        let at = order.iter().rposition(|(_, l)| same_text(l, &room.1)).map_or(order.len(), |i| i + 1);
        order.insert(at, room.clone());
    }
    for (i, (id, _)) in order.iter().enumerate() {
        sqlx::query("UPDATE structure_zones SET sort_order = ? WHERE id = ?").bind(i as i64 + 1).bind(id).execute(&mut *conn).await?;
    }
    Ok(())
}

/// Inserts a site (`parent` None) or a room of the site `parent`; the parent check and both caps
/// are part of the insert itself. A new room goes after the other rooms of its label.
pub async fn create(pool: &SqlitePool, node: Node, parent: Option<i64>, draft: &Draft, by: &str, lite: bool) -> Result<i64, WriteError> {
    let caps = caps(node, lite);
    let at = now();
    let site = parent.unwrap_or(0);
    let mut tx = pool.begin().await?;
    let done = match node {
        Node::Site => {
            sqlx::query("INSERT INTO structure_sites (name, legacy_location, created_at, updated_at, updated_by) SELECT ?1, ?2, ?3, ?3, ?4 WHERE (SELECT COUNT(*) FROM structure_sites) < ?5")
                .bind(&draft.name)
                .bind(&draft.legacy_location)
                .bind(at)
                .bind(by)
                .bind(caps.total)
                .execute(&mut *tx)
                .await?
        }
        Node::Zone => {
            sqlx::query(
                "INSERT INTO structure_zones (site_id, name, label, department, created_at, updated_at, updated_by) \
                 SELECT ?1, ?2, ?3, ?4, ?5, ?5, ?6 WHERE (SELECT COUNT(*) FROM structure_zones) < ?7 \
                 AND EXISTS (SELECT 1 FROM structure_sites WHERE id = ?1) AND (SELECT COUNT(*) FROM structure_zones WHERE site_id = ?1) < ?8",
            )
            .bind(site)
            .bind(&draft.name)
            .bind(&draft.label)
            .bind(&draft.department)
            .bind(at)
            .bind(by)
            .bind(caps.total)
            .bind(caps.per_parent)
            .execute(&mut *tx)
            .await?
        }
    };
    if done.rows_affected() == 1 {
        let id = done.last_insert_rowid();
        if node == Node::Zone {
            place_after_their_label(&mut tx, site, &[(id, draft.label.clone())]).await?;
        }
        tx.commit().await?;
        return Ok(id);
    }
    drop(tx);
    if node == Node::Zone && !exists(pool, "structure_sites", site).await? {
        return Err(WriteError::NotFound);
    }
    Err(WriteError::Full)
}

/// Replaces the name and the fields of the level (legacy location; label and department).
pub async fn update(pool: &SqlitePool, node: Node, id: i64, draft: &Draft, by: &str) -> Result<(), WriteError> {
    let q = match node {
        Node::Site => sqlx::query("UPDATE structure_sites SET name = ?, legacy_location = ?, updated_at = ?, updated_by = ? WHERE id = ?").bind(&draft.name).bind(&draft.legacy_location),
        Node::Zone => sqlx::query("UPDATE structure_zones SET name = ?, label = ?, department = ?, updated_at = ?, updated_by = ? WHERE id = ?")
            .bind(&draft.name)
            .bind(&draft.label)
            .bind(&draft.department),
    };
    let done = q.bind(now()).bind(by).bind(id).execute(pool).await?;
    if done.rows_affected() == 0 {
        return Err(WriteError::NotFound);
    }
    Ok(())
}

/// What happens to the devices of a deleted zone (they are never deleted from the inventory).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZoneDevices {
    /// Refuse (`HasDevices`) when the zone still holds devices.
    Ask,
    /// They stay in the inventory, placed in no zone.
    Unplace,
    /// They move to this other zone.
    MoveTo(i64),
}

/// How many existing devices a zone holds (placements of devices gone from the inventory do not count).
pub async fn zone_device_count(pool: &SqlitePool, zone: i64) -> Result<i64, sqlx::Error> {
    let mut n = 0;
    for kind in [DeviceKind::Hardware, DeviceKind::Ot] {
        let (table, id_col) = kind.source();
        if table_exists(pool, table).await? {
            n += sqlx::query_scalar::<_, i64>(&format!(
                "SELECT COUNT(*) FROM structure_device_zones dz WHERE dz.zone_id = ? AND dz.kind = ? AND EXISTS (SELECT 1 FROM {table} WHERE {id_col} = dz.device_id)"
            ))
            .bind(zone)
            .bind(kind.as_str())
            .fetch_one(pool)
            .await?;
        }
    }
    Ok(n)
}

/// Deletes a site without rooms, or a room. A room that still holds devices is deleted only when
/// `devices` says what happens to them: taken out of any zone, or moved to another zone.
pub async fn delete(pool: &SqlitePool, node: Node, id: i64, devices: ZoneDevices) -> Result<(), WriteError> {
    if node == Node::Zone {
        if let ZoneDevices::MoveTo(target) = devices {
            if target == id || !exists(pool, "structure_zones", target).await? {
                return Err(WriteError::BadMove);
            }
        } else if devices == ZoneDevices::Ask && zone_device_count(pool, id).await? > 0 {
            return Err(WriteError::HasDevices);
        }
    }
    let mut tx = pool.begin().await?;
    if node == Node::Site {
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM structure_zones WHERE site_id = ?").bind(id).fetch_one(&mut *tx).await?;
        if n > 0 {
            return Err(WriteError::HasChildren);
        }
    }
    let done = sqlx::query(&format!("DELETE FROM {} WHERE id = ?", node.table())).bind(id).execute(&mut *tx).await?;
    if done.rows_affected() == 0 {
        return Err(WriteError::NotFound);
    }
    if node == Node::Zone {
        match devices {
            ZoneDevices::MoveTo(target) => {
                sqlx::query("UPDATE structure_device_zones SET zone_id = ? WHERE zone_id = ?").bind(target).bind(id).execute(&mut *tx).await?;
            }
            ZoneDevices::Ask | ZoneDevices::Unplace => {
                sqlx::query("DELETE FROM structure_device_zones WHERE zone_id = ?").bind(id).execute(&mut *tx).await?;
            }
        }
    }
    tx.commit().await?;
    Ok(())
}

/// The kinds of device a zone can hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DeviceKind {
    /// `Asset_Hardware` (the hardware inventory and the IT asset list share it), by `ID`.
    Hardware,
    /// `ot_assets` (OT inventory), by `id`.
    Ot,
}

impl DeviceKind {
    pub fn parse(raw: &str) -> Option<DeviceKind> {
        match raw {
            "hardware" => Some(DeviceKind::Hardware),
            "ot" => Some(DeviceKind::Ot),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            DeviceKind::Hardware => "hardware",
            DeviceKind::Ot => "ot",
        }
    }

    /// (table, id column)
    pub fn source(self) -> (&'static str, &'static str) {
        match self {
            DeviceKind::Hardware => ("Asset_Hardware", "ID"),
            DeviceKind::Ot => ("ot_assets", "id"),
        }
    }
}

pub async fn table_exists(pool: &SqlitePool, name: &str) -> Result<bool, sqlx::Error> {
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?").bind(name).fetch_one(pool).await?;
    Ok(n > 0)
}

/// Places one device through `conn` (inside the caller's transaction); NotFound when the device
/// or the zone does not exist.
async fn place(conn: &mut sqlx::SqliteConnection, kind: DeviceKind, device_id: i64, zone: Option<i64>, by: &str, at: f64) -> Result<(), WriteError> {
    let (table, id_col) = kind.source();
    let n: i64 = sqlx::query_scalar(&format!("SELECT COUNT(*) FROM {table} WHERE {id_col} = ?")).bind(device_id).fetch_one(&mut *conn).await?;
    if n == 0 {
        return Err(WriteError::NotFound);
    }
    match zone {
        Some(zone_id) => {
            let done = sqlx::query(
                "INSERT INTO structure_device_zones (kind, device_id, zone_id, assigned_at, assigned_by) \
                 SELECT ?, ?, ?, ?, ? WHERE EXISTS (SELECT 1 FROM structure_zones WHERE id = ?) \
                 ON CONFLICT (kind, device_id) DO UPDATE SET zone_id = excluded.zone_id, assigned_at = excluded.assigned_at, assigned_by = excluded.assigned_by",
            )
            .bind(kind.as_str())
            .bind(device_id)
            .bind(zone_id)
            .bind(at)
            .bind(by)
            .bind(zone_id)
            .execute(&mut *conn)
            .await?;
            if done.rows_affected() == 0 {
                return Err(WriteError::NotFound);
            }
        }
        None => {
            sqlx::query("DELETE FROM structure_device_zones WHERE kind = ? AND device_id = ?").bind(kind.as_str()).bind(device_id).execute(&mut *conn).await?;
        }
    }
    Ok(())
}

/// Drops the placements of devices that no longer exist in `kind`'s table.
async fn drop_stale_placements(conn: &mut sqlx::SqliteConnection, kind: DeviceKind) -> Result<(), sqlx::Error> {
    let (table, id_col) = kind.source();
    sqlx::query(&format!("DELETE FROM structure_device_zones WHERE kind = ? AND device_id NOT IN (SELECT {id_col} FROM {table})"))
        .bind(kind.as_str())
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// Places a device in a zone (`Some`) or takes it out (`None`). NotFound when the device or the
/// zone does not exist. Placements of devices that no longer exist are dropped on the way.
pub async fn assign(pool: &SqlitePool, kind: DeviceKind, device_id: i64, zone: Option<i64>, by: &str) -> Result<(), WriteError> {
    assign_many(pool, &[(kind, device_id, zone)], by).await
}

/// Most placements one bulk request may carry (`PUT /api/structure/devices`).
pub const MAX_BULK_PLACEMENTS: usize = 200;

/// Places (or takes out) every device of `items` in one transaction: all of them or none
/// (NotFound when any device or zone does not exist).
pub async fn assign_many(pool: &SqlitePool, items: &[(DeviceKind, i64, Option<i64>)], by: &str) -> Result<(), WriteError> {
    for kind in [DeviceKind::Hardware, DeviceKind::Ot] {
        if items.iter().any(|i| i.0 == kind) && !table_exists(pool, kind.source().0).await? {
            return Err(WriteError::NotFound);
        }
    }
    let at = now();
    let mut tx = pool.begin().await?;
    for kind in [DeviceKind::Hardware, DeviceKind::Ot] {
        if items.iter().any(|i| i.0 == kind) {
            drop_stale_placements(&mut tx, kind).await?;
        }
    }
    for (kind, device_id, zone) in items {
        place(&mut tx, *kind, *device_id, *zone, by, at).await?;
    }
    tx.commit().await?;
    Ok(())
}

/// The location strings already in use (users, warehouses, scheduled scans), each with the site
/// mapped to it (`legacy_location` or a site of that name), for the Admin to map the rest.
pub async fn legacy_locations(pool: &SqlitePool) -> Result<Vec<(String, Option<i64>)>, sqlx::Error> {
    let mut sources = Vec::new();
    for (table, select) in [
        ("users", "SELECT assigned_location AS loc FROM users"),
        ("warehouses", "SELECT city AS loc FROM warehouses UNION ALL SELECT name AS loc FROM warehouses"),
        ("scheduled_scans", "SELECT location AS loc FROM scheduled_scans"),
    ] {
        if table_exists(pool, table).await? {
            sources.push(select);
        }
    }
    if sources.is_empty() {
        return Ok(Vec::new());
    }
    let sql = format!(
        "SELECT TRIM(loc) FROM ({}) WHERE loc IS NOT NULL AND TRIM(loc) <> '' AND TRIM(loc) <> 'Tutte' \
         GROUP BY TRIM(loc) COLLATE NOCASE ORDER BY TRIM(loc) COLLATE NOCASE LIMIT 500",
        sources.join(" UNION ALL ")
    );
    let locations: Vec<String> = sqlx::query_scalar(&sql).fetch_all(pool).await?;
    let sites: Vec<(i64, String, String)> = sqlx::query_as("SELECT id, name, legacy_location FROM structure_sites ORDER BY id").fetch_all(pool).await?;
    let site_of = |loc: &str| {
        let by_legacy = sites.iter().find(|s| same_text(&s.2, loc));
        by_legacy.or_else(|| sites.iter().find(|s| same_text(&s.1, loc))).map(|s| s.0)
    };
    Ok(locations.into_iter().map(|l| {
        let site = site_of(&l);
        (l, site)
    }).collect())
}

/// Most "Sedi" without a place one tree answer lists.
pub const MAX_SEDI_WITHOUT_PLACE: i64 = 200;

/// A `warehouses` row ("Sede") whose city and name map to no site (`legacy_location` or name).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct SedeWithoutPlace {
    pub id: i64,
    pub name: String,
    pub city: String,
}

/// The warehouses no site stands for yet, by name (at most `MAX_SEDI_WITHOUT_PLACE`). Nothing is
/// created here: a new site changes what Local users see, so an Admin creates it.
pub async fn sedi_without_place(pool: &SqlitePool) -> Result<Vec<SedeWithoutPlace>, sqlx::Error> {
    if !table_exists(pool, "warehouses").await? {
        return Ok(Vec::new());
    }
    const MAPPED: &str = "(TRIM(s.legacy_location) <> '' AND (TRIM(s.legacy_location) = TRIM(w.city) COLLATE NOCASE OR TRIM(s.legacy_location) = TRIM(w.name) COLLATE NOCASE)) \
         OR TRIM(s.name) = TRIM(w.city) COLLATE NOCASE OR TRIM(s.name) = TRIM(w.name) COLLATE NOCASE";
    let rows: Vec<(i64, Option<String>, Option<String>)> = sqlx::query_as(&format!(
        "SELECT w.id, w.name, w.city FROM warehouses w WHERE NOT EXISTS (SELECT 1 FROM structure_sites s WHERE {MAPPED}) \
         ORDER BY w.name COLLATE NOCASE, w.id LIMIT ?"
    ))
    .bind(MAX_SEDI_WITHOUT_PLACE)
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().map(|(id, name, city)| SedeWithoutPlace { id, name: name.unwrap_or_default(), city: city.unwrap_or_default() }).collect())
}
