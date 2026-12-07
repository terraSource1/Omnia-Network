// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Conversion part 1 (session 4p): the site -> building -> floor -> zone hierarchy becomes places
//! (sites) and rooms (zones with a `label`), once, at startup, without changing what anyone sees.
//!
//! - Marker `system_settings.structure_rooms_v2 = 'done'`; the shape of `structure_zones` (with
//!   or without `site_id`) is the truth, the marker the record.
//! - A database without zones, floors and buildings gets the new shape at once (`ensure_shape`,
//!   from `store::ensure_tables`). Otherwise a `VACUUM INTO` copy is written to the backups
//!   folder first (`before-4p-<time>.db`); without it nothing is converted and the conversion is
//!   tried again at the next start. Meanwhile the older shape keeps working: the view
//!   `structure_zone_sites` reads the older levels (`tree::device_filter` uses it) and the
//!   structure routes answer 503 `conversion_pending`.
//! - One transaction: rooms keep their ids (placements need no change) and get the site of their
//!   building and the label "building · floor", in the order the tree showed them; a floor
//!   without zones becomes a room named after it (label: the building), a building without floors
//!   a room named after it (decision 6A). A zone whose floor, building or site is missing stops
//!   the conversion (never guess a site). `sqlite_sequence` is carried over, so a deleted zone id
//!   is never used again.
//! - Before COMMIT: every old zone is there with the same site and department, placements are
//!   unchanged, and every Local user (and a Local user made up for each site location, with and
//!   without each department of its zones) sees exactly the same inventory and OT ids through the
//!   old filter SQL before and `device_filter` after. Any difference rolls everything back.
//! - The report (`system_settings.structure_rooms_v2_report`, JSON) feeds the one-time "what
//!   changed" note of the page.

use super::scope::Scope;
use super::store::{self, DeviceKind};
use serde::Serialize;
use sha2::{Digest, Sha256};
use sqlx::{Row, SqliteConnection, SqlitePool};
use std::collections::{HashMap, HashSet};
use std::path::Path;

pub const MARKER_KEY: &str = "structure_rooms_v2";
pub const REPORT_KEY: &str = "structure_rooms_v2_report";
const DONE: &str = "done";
/// The same table as `schema.rs` (unit tests start without it).
const SETTINGS_TABLE: &str = "CREATE TABLE IF NOT EXISTS system_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)";
/// A department no zone carries: a Local user of such a department sees the rooms without one.
const NO_DEPARTMENT: &str = "__omnia_no_such_department__";
/// Most names a report lists per kind (clashes, renames).
const MAX_REPORT_ITEMS: usize = 100;

/// The shape of `structure_zones`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shape {
    /// Rooms under a site (session 4p).
    Rooms,
    /// Zones under a floor (sessions 10 to 4o).
    Legacy,
}

async fn shape(conn: &mut SqliteConnection) -> Result<Option<Shape>, sqlx::Error> {
    let cols: Vec<String> = sqlx::query_scalar("SELECT name FROM pragma_table_info('structure_zones')").fetch_all(&mut *conn).await?;
    Ok(match cols.is_empty() {
        true => None,
        false if cols.iter().any(|c| c == "site_id") => Some(Shape::Rooms),
        false => Some(Shape::Legacy),
    })
}

/// Whether the older shape is still in place (the structure routes answer 503 meanwhile).
pub async fn is_pending(pool: &SqlitePool) -> Result<bool, sqlx::Error> {
    let mut conn = pool.acquire().await?;
    Ok(shape(&mut conn).await? == Some(Shape::Legacy))
}

async fn setting(conn: &mut SqliteConnection, key: &str) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar("SELECT value FROM system_settings WHERE key = ?").bind(key).fetch_optional(&mut *conn).await
}

async fn set_setting(conn: &mut SqliteConnection, key: &str, value: &str) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO system_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value").bind(key).bind(value).execute(&mut *conn).await?;
    Ok(())
}

/// Runs `;`-separated DDL on a connection one statement at a time (`raw_sql` on a borrowed
/// connection makes the future of an axum handler not `Send`). No statement here holds a `;`.
async fn exec_script(conn: &mut SqliteConnection, script: &str) -> Result<(), sqlx::Error> {
    let statements: Vec<&str> = script.split(';').map(str::trim).filter(|s| !s.is_empty()).collect();
    for statement in statements {
        sqlx::query(statement).execute(&mut *conn).await?;
    }
    Ok(())
}

/// The conversion report of this database, None before the conversion.
pub async fn report(pool: &SqlitePool) -> Result<Option<serde_json::Value>, sqlx::Error> {
    let mut conn = pool.acquire().await?;
    exec_script(&mut conn, SETTINGS_TABLE).await?;
    Ok(setting(&mut conn, REPORT_KEY).await?.and_then(|raw| serde_json::from_str(&raw).ok()))
}

/// Whether `structure_zone_sites` exists and reads the shape it should.
async fn view_fits(conn: &mut SqliteConnection, legacy: bool) -> Result<bool, sqlx::Error> {
    let sql: Option<String> = sqlx::query_scalar("SELECT sql FROM sqlite_master WHERE type = 'view' AND name = 'structure_zone_sites'").fetch_optional(&mut *conn).await?;
    Ok(sql.is_some_and(|s| s.contains("structure_floors") == legacy))
}

async fn replace_view(conn: &mut SqliteConnection, legacy: bool) -> Result<(), sqlx::Error> {
    sqlx::query("DROP VIEW IF EXISTS structure_zone_sites").execute(&mut *conn).await?;
    sqlx::query(if legacy { store::LEGACY_ZONE_SITES_VIEW } else { store::ZONE_SITES_VIEW }).execute(&mut *conn).await?;
    Ok(())
}

/// Rows of the older levels (zones, floors, buildings) together.
async fn legacy_rows(conn: &mut SqliteConnection) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT (SELECT COUNT(*) FROM structure_zones) + (SELECT COUNT(*) FROM structure_floors) + (SELECT COUNT(*) FROM structure_buildings)")
        .fetch_one(&mut *conn)
        .await
}

/// Brings `structure_zones` to the rooms shape when nothing can be lost (no table yet, or the
/// older one empty), and the view and indexes in step with the shape (`store::ensure_tables`).
pub async fn ensure_shape(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    let mut conn = pool.acquire().await?;
    match shape(&mut conn).await? {
        Some(Shape::Rooms) => {
            if view_fits(&mut conn, false).await? {
                return Ok(());
            }
        }
        Some(Shape::Legacy) => {
            if legacy_rows(&mut conn).await? == 0 {
                drop(conn);
                if let Outcome::Converted(report) = run(pool, None).await? {
                    tracing::info!("structure: empty older levels converted to rooms ({} Local views checked)", report.views_checked);
                }
                return Ok(());
            }
            if view_fits(&mut conn, true).await? {
                return Ok(());
            }
        }
        None => {}
    }
    drop(conn);
    // first use, or a view to fix: one writer at a time, checked again inside
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    exec_script(&mut tx, SETTINGS_TABLE).await?;
    match shape(&mut tx).await? {
        None | Some(Shape::Rooms) => {
            exec_script(&mut tx, store::ZONES_TABLE).await?;
            exec_script(&mut tx, store::ZONES_INDEXES).await?;
            if !view_fits(&mut tx, false).await? {
                replace_view(&mut tx, false).await?;
            }
            if setting(&mut tx, MARKER_KEY).await?.as_deref() != Some(DONE) {
                set_setting(&mut tx, MARKER_KEY, DONE).await?;
            }
        }
        Some(Shape::Legacy) => {
            if !view_fits(&mut tx, true).await? {
                replace_view(&mut tx, true).await?;
            }
        }
    }
    tx.commit().await
}

/// What `run` did.
#[derive(Debug, Clone, PartialEq)]
pub enum Outcome {
    /// The rooms shape was already there.
    AlreadyDone,
    Converted(Report),
    /// No copy of the database could be written: nothing converted (retried at the next start).
    BackupFailed(String),
    /// A check failed: everything rolled back, the older shape stays (the reason names ids only).
    Refused(String),
}

/// A floor or building that could not become a room, or a room renamed on the way.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Note {
    pub site_id: i64,
    pub label: String,
    pub name: String,
    /// The id of the zone renamed (its old name in `name`), or of the floor/building skipped.
    pub id: i64,
    /// The new name of a renamed zone.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub renamed_to: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Report {
    pub version: i64,
    pub converted_at: String,
    /// File name of the copy made first (in the backups folder), None when nothing was there to lose.
    pub backup: Option<String>,
    pub sites: i64,
    /// Rooms after the conversion.
    pub rooms: i64,
    /// Zones that became rooms (same ids).
    pub zones_converted: i64,
    /// Different labels the rooms got from their buildings and floors.
    pub labels: i64,
    pub buildings: i64,
    pub floors: i64,
    /// Empty floors and buildings that became empty rooms (decision 6A).
    pub empty_floors_converted: i64,
    pub empty_buildings_converted: i64,
    /// Empty floors/buildings whose room name was taken already (left out, listed).
    pub skipped: Vec<Note>,
    /// Zones whose (label, name) was taken by another zone of the site (only when a building or
    /// floor name itself contains " · "): renamed "<name> (#<id>)".
    pub renamed: Vec<Note>,
    /// Floors or buildings whose own parent was missing (not shown before either), left out.
    pub levels_without_parent: i64,
    /// Placements of devices (unchanged).
    pub placements: i64,
    /// Local views compared before and after (users and made-up per site location).
    pub views_checked: i64,
}

/// Takes the copy, then converts in one transaction. `backup_dir` None: only an empty older shape
/// is converted (nothing to lose), otherwise `BackupFailed`.
pub async fn run(pool: &SqlitePool, backup_dir: Option<&Path>) -> Result<Outcome, sqlx::Error> {
    let mut conn = pool.acquire().await?;
    if shape(&mut conn).await? != Some(Shape::Legacy) {
        return Ok(Outcome::AlreadyDone);
    }
    let empty = legacy_rows(&mut conn).await? == 0;
    drop(conn);
    let backup = if empty {
        None
    } else {
        let Some(dir) = backup_dir else { return Ok(Outcome::BackupFailed("no backup folder".into())) };
        match snapshot(pool, dir).await {
            Ok(name) => Some(name),
            Err(e) => return Ok(Outcome::BackupFailed(e)),
        }
    };
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    exec_script(&mut tx, SETTINGS_TABLE).await?;
    if shape(&mut tx).await? != Some(Shape::Legacy) {
        tx.commit().await?;
        return Ok(Outcome::AlreadyDone);
    }
    match convert_in(&mut tx, backup).await? {
        Ok(report) => {
            let json = serde_json::to_string(&report).unwrap_or_else(|_| "{}".into());
            set_setting(&mut tx, REPORT_KEY, &json).await?;
            set_setting(&mut tx, MARKER_KEY, DONE).await?;
            tx.commit().await?;
            Ok(Outcome::Converted(report))
        }
        Err(reason) => {
            tx.rollback().await?;
            Ok(Outcome::Refused(reason))
        }
    }
}

/// `VACUUM INTO <dir>/before-4p-<time>.db`; the file name, or why it failed.
async fn snapshot(pool: &SqlitePool, dir: &Path) -> Result<String, String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("backup folder: {e}"))?;
    let stamp = chrono::Local::now().format("%Y%m%d_%H%M%S").to_string();
    let mut name = format!("before-4p-{stamp}.db");
    let mut n = 1;
    while dir.join(&name).exists() {
        name = format!("before-4p-{stamp}-{n}.db");
        n += 1;
    }
    let path = dir.join(&name);
    sqlx::query("VACUUM INTO ?").bind(path.to_string_lossy().to_string()).execute(pool).await.map_err(|e| format!("copy: {e}"))?;
    match std::fs::metadata(&path) {
        Ok(m) if m.len() > 0 => Ok(name),
        _ => Err("copy: empty file".into()),
    }
}

/// One future room, from a zone (`zone` Some) or an empty floor/building.
struct Item {
    zone: Option<i64>,
    /// The floor or building it comes from, when it is not a zone.
    level_id: i64,
    site_id: i64,
    floor_id: Option<i64>,
    name: String,
    label: String,
    department: String,
    created_at: f64,
    updated_at: f64,
    updated_by: String,
    /// 'z' zone, 'f' empty floor, 'b' empty building
    kind: String,
}

/// Every future room in the order the old tree showed it (sites, then buildings by manual order
/// and name, floors by level and name, zones by manual order and name).
const ITEMS: &str = "SELECT * FROM (
 SELECT z.id AS zone, 0 AS level_id, b.site_id AS site_id, z.floor_id AS floor_id, z.name AS name, b.name || ' · ' || f.name AS label, z.department AS department,
  z.created_at AS created_at, z.updated_at AS updated_at, z.updated_by AS updated_by, 'z' AS kind,
  CASE WHEN b.sort_order > 0 THEN 0 ELSE 1 END AS k1, b.sort_order AS k2, b.name AS k3, b.id AS k4, 1 AS k5, f.level AS k6, f.name AS k7, f.id AS k8,
  CASE WHEN z.sort_order > 0 THEN 0 ELSE 1 END AS k9, z.sort_order AS k10, z.name AS k11, z.id AS k12
 FROM structure_zones z JOIN structure_floors f ON f.id = z.floor_id JOIN structure_buildings b ON b.id = f.building_id JOIN structure_sites s ON s.id = b.site_id
 UNION ALL
 SELECT NULL, f.id, b.site_id, f.id, f.name, b.name, '', f.created_at, f.updated_at, f.updated_by, 'f',
  CASE WHEN b.sort_order > 0 THEN 0 ELSE 1 END, b.sort_order, b.name, b.id, 1, f.level, f.name, f.id, 0, 0, '', 0
 FROM structure_floors f JOIN structure_buildings b ON b.id = f.building_id JOIN structure_sites s ON s.id = b.site_id
 WHERE NOT EXISTS (SELECT 1 FROM structure_zones z WHERE z.floor_id = f.id)
 UNION ALL
 SELECT NULL, b.id, b.site_id, NULL, b.name, '', '', b.created_at, b.updated_at, b.updated_by, 'b',
  CASE WHEN b.sort_order > 0 THEN 0 ELSE 1 END, b.sort_order, b.name, b.id, 0, 0, '', 0, 0, 0, '', 0
 FROM structure_buildings b JOIN structure_sites s ON s.id = b.site_id
 WHERE NOT EXISTS (SELECT 1 FROM structure_floors f WHERE f.building_id = b.id)
) ORDER BY site_id, k1, k2, k3 COLLATE NOCASE, k4, k5, k6, k7 COLLATE NOCASE, k8, k9, k10, k11 COLLATE NOCASE, k12";

async fn items(conn: &mut SqliteConnection) -> Result<Vec<Item>, sqlx::Error> {
    let rows = sqlx::query(ITEMS).fetch_all(&mut *conn).await?;
    let text = |r: &sqlx::sqlite::SqliteRow, c: &str| -> Result<String, sqlx::Error> { Ok(r.try_get::<Option<String>, _>(c)?.unwrap_or_default()) };
    rows.iter()
        .map(|r| {
            Ok(Item {
                zone: r.try_get("zone")?,
                level_id: r.try_get("level_id")?,
                site_id: r.try_get("site_id")?,
                floor_id: r.try_get("floor_id")?,
                name: text(r, "name")?,
                label: text(r, "label")?,
                department: text(r, "department")?,
                created_at: r.try_get::<Option<f64>, _>("created_at")?.unwrap_or(0.0),
                updated_at: r.try_get::<Option<f64>, _>("updated_at")?.unwrap_or(0.0),
                updated_by: text(r, "updated_by")?,
                kind: text(r, "kind")?,
            })
        })
        .collect()
}

fn unique_clash(e: &sqlx::Error) -> bool {
    matches!(e, sqlx::Error::Database(d) if d.is_unique_violation())
}

async fn insert_room(conn: &mut SqliteConnection, item: &Item, name: &str, sort_order: i64) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO structure_zones_v2 (id, site_id, floor_id, name, label, department, sort_order, legacy_sector_room_id, created_at, updated_at, updated_by) \
         VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?)",
    )
    .bind(item.zone)
    .bind(item.site_id)
    .bind(item.floor_id)
    .bind(name)
    .bind(&item.label)
    .bind(&item.department)
    .bind(sort_order)
    .bind(item.created_at)
    .bind(item.updated_at)
    .bind(&item.updated_by)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// A Local view to compare: a description without names (ids only) and the scope.
struct View {
    what: String,
    scope: Scope,
}

/// Every Local user, and per site one made-up Local user per location string (legacy location,
/// name) and department (none, each department of the site's zones, one no zone carries).
async fn views(conn: &mut SqliteConnection) -> Result<Vec<View>, sqlx::Error> {
    let mut out = Vec::new();
    let users: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'users'").fetch_one(&mut *conn).await?;
    if users > 0 {
        let rows: Vec<(i64, Option<String>, Option<String>, Option<String>, Option<String>)> =
            sqlx::query_as("SELECT id, role, scope, assigned_location, assigned_department FROM users ORDER BY id").fetch_all(&mut *conn).await?;
        for (id, role, scope, location, department) in rows {
            let scope = Scope::from_user(role.as_deref().unwrap_or(""), scope.as_deref(), location.as_deref(), department.as_deref());
            if !scope.sees_everything() {
                out.push(View { what: format!("Local user #{id}"), scope });
            }
        }
    }
    let sites: Vec<(i64, String, String)> = sqlx::query_as("SELECT id, name, legacy_location FROM structure_sites ORDER BY id").fetch_all(&mut *conn).await?;
    let departments: Vec<(i64, String)> = sqlx::query_as(
        "SELECT DISTINCT b.site_id, TRIM(z.department) FROM structure_zones z JOIN structure_floors f ON f.id = z.floor_id \
         JOIN structure_buildings b ON b.id = f.building_id WHERE TRIM(z.department) <> ''",
    )
    .fetch_all(&mut *conn)
    .await?;
    let mut seen = HashSet::new();
    for (site, name, legacy) in &sites {
        let mut wanted: Vec<&str> = vec!["", NO_DEPARTMENT];
        wanted.extend(departments.iter().filter(|(s, _)| s == site).map(|(_, d)| d.as_str()));
        for location in [legacy.as_str(), name.as_str()].into_iter().filter(|l| !l.trim().is_empty()) {
            for department in &wanted {
                if seen.insert((location.trim().to_lowercase(), department.trim().to_lowercase())) {
                    let scope = Scope::from_user("Worker", Some("Local"), Some(location), Some(department));
                    out.push(View { what: format!("site #{site} location view {}", seen.len()), scope });
                }
            }
        }
    }
    Ok(out)
}

/// (count, SHA-256 of the ordered ids) of the `kind` devices `cond` lets through.
async fn fingerprint(conn: &mut SqliteConnection, kind: DeviceKind, cond: &str, binds: &[String]) -> Result<(i64, Vec<u8>), sqlx::Error> {
    let (table, id_col) = kind.source();
    let sql = format!("SELECT x.{id_col} FROM {table} x WHERE {cond} ORDER BY x.{id_col}");
    let mut q = sqlx::query_scalar::<_, i64>(&sql);
    for b in binds {
        q = q.bind(b);
    }
    let ids = q.fetch_all(&mut *conn).await?;
    let mut hash = Sha256::new();
    for id in &ids {
        hash.update(id.to_le_bytes());
    }
    Ok((ids.len() as i64, hash.finalize().to_vec()))
}

async fn kinds(conn: &mut SqliteConnection) -> Result<Vec<DeviceKind>, sqlx::Error> {
    let mut out = Vec::new();
    for kind in [DeviceKind::Hardware, DeviceKind::Ot] {
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?").bind(kind.source().0).fetch_one(&mut *conn).await?;
        if n > 0 {
            out.push(kind);
        }
    }
    Ok(out)
}

/// SHA-256 of every placement, ordered.
async fn placements(conn: &mut SqliteConnection) -> Result<(i64, Vec<u8>), sqlx::Error> {
    let rows: Vec<(String, i64, i64)> = sqlx::query_as("SELECT kind, device_id, zone_id FROM structure_device_zones ORDER BY kind, device_id").fetch_all(&mut *conn).await?;
    let mut hash = Sha256::new();
    for (kind, device, zone) in &rows {
        hash.update(kind.as_bytes());
        hash.update(device.to_le_bytes());
        hash.update(zone.to_le_bytes());
    }
    Ok((rows.len() as i64, hash.finalize().to_vec()))
}

async fn count(conn: &mut SqliteConnection, sql: &str) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(sql).fetch_one(&mut *conn).await
}

/// The conversion inside the caller's transaction: Ok(Err(reason)) when a check fails (the
/// caller rolls back).
async fn convert_in(conn: &mut SqliteConnection, backup: Option<String>) -> Result<Result<Report, String>, sqlx::Error> {
    // a zone whose floor, building or site is gone: never guess its site
    let orphans: Vec<i64> = sqlx::query_scalar(
        "SELECT z.id FROM structure_zones z LEFT JOIN structure_floors f ON f.id = z.floor_id LEFT JOIN structure_buildings b ON b.id = f.building_id \
         LEFT JOIN structure_sites s ON s.id = b.site_id WHERE s.id IS NULL ORDER BY z.id LIMIT 50",
    )
    .fetch_all(&mut *conn)
    .await?;
    if !orphans.is_empty() {
        return Ok(Err(format!("zones without a floor, building or site: {orphans:?}")));
    }

    // what holds before
    let old_zones: HashMap<i64, (i64, String)> = sqlx::query_as::<_, (i64, i64, String)>(
        "SELECT z.id, b.site_id, z.department FROM structure_zones z JOIN structure_floors f ON f.id = z.floor_id JOIN structure_buildings b ON b.id = f.building_id",
    )
    .fetch_all(&mut *conn)
    .await?
    .into_iter()
    .map(|(id, site, department)| (id, (site, department)))
    .collect();
    let old_seq: i64 = sqlx::query_scalar("SELECT COALESCE(MAX(seq), 0) FROM sqlite_sequence WHERE name = 'structure_zones'").fetch_one(&mut *conn).await?;
    let old_max: i64 = count(conn, "SELECT COALESCE(MAX(id), 0) FROM structure_zones").await?;
    let dangling = "SELECT COUNT(*) FROM structure_device_zones dz WHERE NOT EXISTS (SELECT 1 FROM structure_zones z WHERE z.id = dz.zone_id)";
    let dangling_before = count(conn, dangling).await?;
    let placements_before = placements(conn).await?;
    let views = views(conn).await?;
    let kinds = kinds(conn).await?;
    let mut before = Vec::with_capacity(views.len() * kinds.len());
    for view in &views {
        for kind in &kinds {
            let Some((cond, binds)) = legacy_device_filter(&view.scope, *kind, &format!("x.{}", kind.source().1)) else { continue };
            before.push(fingerprint(conn, *kind, &cond, &binds).await?);
        }
    }
    let buildings = count(conn, "SELECT COUNT(*) FROM structure_buildings").await?;
    let floors = count(conn, "SELECT COUNT(*) FROM structure_floors").await?;
    let levels_without_parent = count(
        conn,
        "SELECT (SELECT COUNT(*) FROM structure_floors f WHERE NOT EXISTS (SELECT 1 FROM structure_buildings b JOIN structure_sites s ON s.id = b.site_id WHERE b.id = f.building_id)) \
         + (SELECT COUNT(*) FROM structure_buildings b WHERE NOT EXISTS (SELECT 1 FROM structure_sites s WHERE s.id = b.site_id))",
    )
    .await?;

    // the new table, rooms in the old display order
    sqlx::query("DROP VIEW IF EXISTS structure_zone_sites").execute(&mut *conn).await?;
    sqlx::query("DROP TABLE IF EXISTS structure_zones_v2").execute(&mut *conn).await?;
    sqlx::query(&store::ZONES_TABLE.replacen("CREATE TABLE IF NOT EXISTS structure_zones (", "CREATE TABLE structure_zones_v2 (", 1)).execute(&mut *conn).await?;
    let items = items(conn).await?;
    let mut rank: HashMap<i64, i64> = HashMap::new();
    let orders: Vec<i64> = items
        .iter()
        .map(|i| {
            let r = rank.entry(i.site_id).or_insert(0);
            *r += 1;
            *r
        })
        .collect();
    let mut renamed = Vec::new();
    for (item, order) in items.iter().zip(orders.iter().copied()) {
        let Some(id) = item.zone else { continue };
        match insert_room(conn, item, &item.name, order).await {
            Ok(()) => {}
            Err(e) if unique_clash(&e) => {
                let new_name = format!("{} (#{id})", item.name);
                if let Err(e) = insert_room(conn, item, &new_name, order).await {
                    if unique_clash(&e) {
                        return Ok(Err(format!("zone #{id}: its label and name are taken twice")));
                    }
                    return Err(e);
                }
                renamed.push(Note { site_id: item.site_id, label: item.label.clone(), name: item.name.clone(), id, renamed_to: Some(new_name) });
            }
            Err(e) => return Err(e),
        }
    }
    // new rooms never take an id a deleted zone had
    let seq = old_seq.max(old_max).max(count(conn, "SELECT COALESCE(MAX(id), 0) FROM structure_zones_v2").await?);
    sqlx::query("DELETE FROM sqlite_sequence WHERE name = 'structure_zones_v2'").execute(&mut *conn).await?;
    sqlx::query("INSERT INTO sqlite_sequence (name, seq) VALUES ('structure_zones_v2', ?)").bind(seq).execute(&mut *conn).await?;
    let (mut empty_floors, mut empty_buildings, mut skipped) = (0, 0, Vec::new());
    for (item, order) in items.iter().zip(orders.iter().copied()) {
        if item.zone.is_some() {
            continue;
        }
        match insert_room(conn, item, &item.name, order).await {
            Ok(()) if item.kind == "f" => empty_floors += 1,
            Ok(()) => empty_buildings += 1,
            Err(e) if unique_clash(&e) => skipped.push(Note { site_id: item.site_id, label: item.label.clone(), name: item.name.clone(), id: item.level_id, renamed_to: None }),
            Err(e) => return Err(e),
        }
    }
    sqlx::query("DROP TABLE structure_zones").execute(&mut *conn).await?;
    sqlx::query("ALTER TABLE structure_zones_v2 RENAME TO structure_zones").execute(&mut *conn).await?;
    exec_script(conn, store::ZONES_INDEXES).await?;
    replace_view(conn, false).await?;

    // verification before COMMIT
    let rooms = count(conn, "SELECT COUNT(*) FROM structure_zones").await?;
    if rooms != old_zones.len() as i64 + empty_floors + empty_buildings {
        return Ok(Err(format!("{rooms} rooms after, {} zones and {} empty levels before", old_zones.len(), empty_floors + empty_buildings)));
    }
    let new_zones: HashMap<i64, (i64, String)> =
        sqlx::query_as::<_, (i64, i64, String)>("SELECT id, site_id, department FROM structure_zones").fetch_all(&mut *conn).await?.into_iter().map(|(id, s, d)| (id, (s, d))).collect();
    if let Some(id) = old_zones.iter().find(|(id, v)| new_zones.get(id) != Some(v)).map(|(id, _)| *id) {
        return Ok(Err(format!("zone #{id} lost its site or department")));
    }
    if count(conn, dangling).await? != dangling_before || placements(conn).await? != placements_before {
        return Ok(Err("device placements changed".into()));
    }
    let new_seq: i64 = sqlx::query_scalar("SELECT COALESCE(MAX(seq), 0) FROM sqlite_sequence WHERE name = 'structure_zones'").fetch_one(&mut *conn).await?;
    if new_seq < old_seq {
        return Ok(Err(format!("id sequence {new_seq} below the old {old_seq}")));
    }
    let mut at = 0;
    for view in &views {
        for kind in &kinds {
            let Some((cond, binds)) = super::tree::device_filter(&view.scope, *kind, &format!("x.{}", kind.source().1)) else { continue };
            let after = fingerprint(conn, *kind, &cond, &binds).await?;
            if before.get(at) != Some(&after) {
                return Ok(Err(format!("{} would see other {} devices", view.what, kind.as_str())));
            }
            at += 1;
        }
    }
    renamed.truncate(MAX_REPORT_ITEMS);
    skipped.truncate(MAX_REPORT_ITEMS);
    Ok(Ok(Report {
        version: 1,
        converted_at: chrono::Utc::now().to_rfc3339(),
        backup,
        sites: count(conn, "SELECT COUNT(*) FROM structure_sites").await?,
        rooms,
        zones_converted: old_zones.len() as i64,
        labels: count(conn, "SELECT COUNT(DISTINCT label COLLATE NOCASE) FROM structure_zones WHERE label <> ''").await?,
        buildings,
        floors,
        empty_floors_converted: empty_floors,
        empty_buildings_converted: empty_buildings,
        skipped,
        renamed,
        levels_without_parent,
        placements: placements_before.0,
        views_checked: views.len() as i64,
    }))
}

/// `device_filter` as it was before session 4p (four-table join), kept word for word to compare
/// what Local users saw before the conversion with what they see after.
fn legacy_device_filter(scope: &Scope, kind: DeviceKind, id_expr: &str) -> Option<(String, Vec<String>)> {
    if scope.sees_everything() {
        return None;
    }
    if scope.location.is_empty() {
        return Some(("0 = 1".into(), Vec::new()));
    }
    const SITE: &str = "(TRIM(s.legacy_location) = ? COLLATE NOCASE OR TRIM(s.name) = ? COLLATE NOCASE)";
    const ZONE_SITE: &str = "structure_zones z JOIN structure_floors f ON f.id = z.floor_id \
         JOIN structure_buildings b ON b.id = f.building_id JOIN structure_sites s ON s.id = b.site_id";
    let k = kind.as_str();
    let (loc, dept) = (scope.location.clone(), scope.department.clone());
    let placed = format!(
        "{id_expr} IN (SELECT dz.device_id FROM structure_device_zones dz JOIN structure_zones z ON z.id = dz.zone_id \
         JOIN structure_floors f ON f.id = z.floor_id JOIN structure_buildings b ON b.id = f.building_id \
         JOIN structure_sites s ON s.id = b.site_id WHERE dz.kind = '{k}' \
         AND {SITE} AND (? = '' OR TRIM(z.department) = '' OR TRIM(z.department) = ? COLLATE NOCASE))"
    );
    let mut binds = vec![loc.clone(), loc.clone(), dept.clone(), dept];
    let only_site = format!("((SELECT COUNT(*) FROM structure_sites) = 1 AND EXISTS (SELECT 1 FROM structure_sites s WHERE {SITE}))");
    binds.extend([loc.clone(), loc.clone()]);
    let mut owner = only_site;
    if kind == DeviceKind::Hardware {
        owner = format!(
            "({owner} OR {id_expr} IN (SELECT h.ID FROM Asset_Hardware h WHERE TRIM(COALESCE(h.Reparto, '')) <> '' \
             AND EXISTS (SELECT 1 FROM {ZONE_SITE} WHERE TRIM(z.department) = TRIM(h.Reparto) COLLATE NOCASE AND {SITE}) \
             AND NOT EXISTS (SELECT 1 FROM {ZONE_SITE} WHERE TRIM(z.department) = TRIM(h.Reparto) COLLATE NOCASE AND NOT {SITE})))"
        );
        binds.extend([loc.clone(), loc.clone(), loc.clone(), loc]);
    }
    let unplaced = format!("({id_expr} NOT IN (SELECT dz.device_id FROM structure_device_zones dz WHERE dz.kind = '{k}') AND {owner})");
    Some((format!("({placed} OR {unplaced})"), binds))
}

/// At startup, before any request: the tables, then the conversion with a copy first.
pub async fn at_startup(ctx: &crate::context::AppContext) {
    if let Err(e) = store::ensure_tables(&ctx.pool).await {
        tracing::warn!("structure: tables not ready: {e}");
        return;
    }
    match is_pending(&ctx.pool).await {
        Ok(true) => {}
        Ok(false) => return,
        Err(e) => {
            tracing::warn!("structure: shape not readable: {e}");
            return;
        }
    }
    let dir = crate::system_routes::backup_dir(ctx);
    match run(&ctx.pool, Some(&dir)).await {
        Ok(Outcome::Converted(report)) => {
            tracing::info!("structure: places and rooms conversion done: {}", serde_json::to_string(&report).unwrap_or_default());
        }
        Ok(Outcome::AlreadyDone) => {}
        Ok(Outcome::BackupFailed(e)) => tracing::warn!("structure: rooms conversion not started, no backup ({e}); retried at the next start"),
        Ok(Outcome::Refused(reason)) => tracing::error!("structure: rooms conversion rolled back: {reason}"),
        Err(e) => tracing::error!("structure: rooms conversion failed and rolled back: {e}"),
    }
}
