// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Places and rooms as a tree, cut to a `Scope`, with device counts and a status per node.
//!
//! Status by fixed rules on the placed devices the scope sees: `empty` (none), `unknown` (only
//! devices without a known state: OT entries, inventory rows with an empty state), `ok` (none
//! offline), `warning` (some offline, some online), `critical` (offline and none online).
//! Inventory rows are online when `Stato_Connessione` is `Connesso`/`Online` (`presence`).

use super::scope::Scope;
use super::store::{self, DeviceKind, SedeWithoutPlace};
use serde::Serialize;
use sqlx::{Row, SqlitePool};
use std::collections::{BTreeMap, HashMap};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Counts {
    pub total: i64,
    pub online: i64,
    pub offline: i64,
    pub unknown: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Empty,
    Unknown,
    Ok,
    Warning,
    Critical,
}

impl Counts {
    fn add(&mut self, other: &Counts) {
        self.total += other.total;
        self.online += other.online;
        self.offline += other.offline;
        self.unknown += other.unknown;
    }

    fn add_state(&mut self, state: DeviceState, n: i64) {
        self.total += n;
        match state {
            DeviceState::Online => self.online += n,
            DeviceState::Offline => self.offline += n,
            DeviceState::Unknown => self.unknown += n,
        }
    }

    pub fn status(&self) -> Status {
        match (self.total, self.online, self.offline) {
            (0, _, _) => Status::Empty,
            (_, 0, 0) => Status::Unknown,
            (_, _, 0) => Status::Ok,
            (_, 0, _) => Status::Critical,
            _ => Status::Warning,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DeviceState {
    Online,
    Offline,
    Unknown,
}

/// The state of an inventory row from its `Stato_Connessione`.
pub fn hardware_state(raw: Option<&str>) -> DeviceState {
    match raw.map(str::trim) {
        None | Some("") => DeviceState::Unknown,
        Some(s) if crate::presence::asset_state_is_online(Some(s)) => DeviceState::Online,
        Some(_) => DeviceState::Offline,
    }
}

/// A room.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ZoneNode {
    pub id: i64,
    pub name: String,
    pub label: String,
    pub department: String,
    pub sort_order: i64,
    pub counts: Counts,
    pub status: Status,
}

/// A place with its rooms (display order: manual order, then label and name).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SiteNode {
    pub id: i64,
    pub name: String,
    pub legacy_location: String,
    pub counts: Counts,
    pub status: Status,
    pub zones: Vec<ZoneNode>,
}

/// Department rooms (`sector_rooms`) not yet brought into places (part 2 of the conversion).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct PendingDepartments {
    pub rooms: i64,
    /// Inventory devices in such a room and in no place room.
    pub devices: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Tree {
    pub sites: Vec<SiteNode>,
    /// Counts of every visible node together.
    pub counts: Counts,
    pub status: Status,
    /// Devices placed in no zone; only for scopes that see everything (they belong to no site).
    pub unassigned: Option<Counts>,
    /// Department rooms waiting for the import; only for scopes that see everything.
    pub pending_departments: Option<PendingDepartments>,
    /// "Sedi" (`warehouses`) no place stands for yet: Administrators only (empty otherwise).
    pub sedi_without_place: Vec<SedeWithoutPlace>,
    /// The conversion report (`convert`), for the one-time note; only for scopes that see everything.
    pub report: Option<serde_json::Value>,
}

/// Counts per zone of the placed devices `scope` sees (department of inventory rows).
async fn zone_counts(pool: &SqlitePool, scope: &Scope) -> Result<HashMap<i64, Counts>, sqlx::Error> {
    let mut out: HashMap<i64, Counts> = HashMap::new();
    let rows = sqlx::query(
        "SELECT dz.zone_id, a.Stato_Connessione, a.Reparto, COUNT(*) FROM structure_device_zones dz \
         JOIN Asset_Hardware a ON a.ID = dz.device_id WHERE dz.kind = 'hardware' GROUP BY dz.zone_id, a.Stato_Connessione, a.Reparto",
    )
    .fetch_all(pool)
    .await?;
    for r in &rows {
        let department: Option<String> = r.try_get(2)?;
        if !scope.sees_department(department.as_deref().unwrap_or("")) {
            continue;
        }
        let state: Option<String> = r.try_get(1)?;
        out.entry(r.try_get(0)?).or_default().add_state(hardware_state(state.as_deref()), r.try_get(3)?);
    }
    if store::table_exists(pool, "ot_assets").await? {
        let rows = sqlx::query("SELECT dz.zone_id, COUNT(*) FROM structure_device_zones dz JOIN ot_assets o ON o.id = dz.device_id WHERE dz.kind = 'ot' GROUP BY dz.zone_id")
            .fetch_all(pool)
            .await?;
        for r in &rows {
            out.entry(r.try_get(0)?).or_default().add_state(DeviceState::Unknown, r.try_get(1)?);
        }
    }
    Ok(out)
}

async fn unassigned(pool: &SqlitePool) -> Result<Counts, sqlx::Error> {
    let mut c = Counts::default();
    let rows = sqlx::query(
        "SELECT a.Stato_Connessione, COUNT(*) FROM Asset_Hardware a WHERE NOT EXISTS \
         (SELECT 1 FROM structure_device_zones dz WHERE dz.kind = 'hardware' AND dz.device_id = a.ID) GROUP BY a.Stato_Connessione",
    )
    .fetch_all(pool)
    .await?;
    for r in &rows {
        let state: Option<String> = r.try_get(0)?;
        c.add_state(hardware_state(state.as_deref()), r.try_get(1)?);
    }
    if store::table_exists(pool, "ot_assets").await? {
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM ot_assets o WHERE NOT EXISTS (SELECT 1 FROM structure_device_zones dz WHERE dz.kind = 'ot' AND dz.device_id = o.id)")
            .fetch_one(pool)
            .await?;
        c.add_state(DeviceState::Unknown, n);
    }
    Ok(c)
}

/// The marker part 2 of the conversion (department import) writes when applied.
pub const DEPARTMENTS_IMPORTED_KEY: &str = "structure_departments_imported";

/// Department rooms and their devices still outside places; None when there are none or the
/// import was applied. Read only.
pub async fn pending_departments(pool: &SqlitePool) -> Result<Option<PendingDepartments>, sqlx::Error> {
    if !store::table_exists(pool, "sector_rooms").await? {
        return Ok(None);
    }
    if store::table_exists(pool, "system_settings").await? {
        let done: Option<String> = sqlx::query_scalar("SELECT value FROM system_settings WHERE key = ?").bind(DEPARTMENTS_IMPORTED_KEY).fetch_optional(pool).await?;
        if done.as_deref() == Some("done") {
            return Ok(None);
        }
    }
    let rooms: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sector_rooms").fetch_one(pool).await?;
    if rooms == 0 {
        return Ok(None);
    }
    let devices: i64 = if store::has_column(pool, "Asset_Hardware", "room_id").await? {
        sqlx::query_scalar(
            "SELECT COUNT(*) FROM Asset_Hardware a WHERE a.room_id IN (SELECT id FROM sector_rooms) \
             AND NOT EXISTS (SELECT 1 FROM structure_device_zones dz WHERE dz.kind = 'hardware' AND dz.device_id = a.ID)",
        )
        .fetch_one(pool)
        .await?
    } else {
        0
    };
    Ok(Some(PendingDepartments { rooms, devices }))
}

/// Every room as (id, site id, name, label, department, sort order), in display order.
async fn rooms(pool: &SqlitePool) -> Result<Vec<(i64, i64, String, String, String, i64)>, sqlx::Error> {
    sqlx::query_as(&format!("SELECT id, site_id, name, label, department, sort_order FROM structure_zones ORDER BY site_id, {}", store::ROOM_ORDER)).fetch_all(pool).await
}

/// The places `scope` sees (all for Admin/Global), the rooms of its department, counts of the
/// devices it sees. The tables must be in the rooms shape (the routes answer 503 before).
pub async fn tree(pool: &SqlitePool, scope: &Scope) -> Result<Tree, sqlx::Error> {
    store::ensure_tables(pool).await?;
    let sites: Vec<(i64, String, String)> =
        sqlx::query_as("SELECT id, name, legacy_location FROM structure_sites ORDER BY CASE WHEN sort_order > 0 THEN 0 ELSE 1 END, sort_order, name COLLATE NOCASE, id").fetch_all(pool).await?;
    let rooms = rooms(pool).await?;
    let counts = zone_counts(pool, scope).await?;

    let mut out = Vec::new();
    let mut total = Counts::default();
    for (site_id, site_name, legacy) in sites.iter().filter(|s| scope.sees_site(&s.1, &s.2)) {
        let mut site = SiteNode { id: *site_id, name: site_name.clone(), legacy_location: legacy.clone(), counts: Counts::default(), status: Status::Empty, zones: Vec::new() };
        for (zone_id, _, name, label, department, sort_order) in rooms.iter().filter(|z| z.1 == *site_id && scope.sees_department(&z.4)) {
            let c = counts.get(zone_id).copied().unwrap_or_default();
            site.counts.add(&c);
            site.zones.push(ZoneNode { id: *zone_id, name: name.clone(), label: label.clone(), department: department.clone(), sort_order: *sort_order, counts: c, status: c.status() });
        }
        site.status = site.counts.status();
        total.add(&site.counts);
        out.push(site);
    }
    let everything = scope.sees_everything();
    let admin = crate::access_control::role_level(&scope.role) == crate::access_control::Level::Admin;
    Ok(Tree {
        sites: out,
        counts: total,
        status: total.status(),
        unassigned: if everything { Some(unassigned(pool).await?) } else { None },
        pending_departments: if everything { pending_departments(pool).await? } else { None },
        sedi_without_place: if admin { store::sedi_without_place(pool).await? } else { Vec::new() },
        report: if everything { super::convert::report(pool).await? } else { None },
    })
}

/// A device placed in a zone.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ZoneDevice {
    pub kind: DeviceKind,
    pub id: i64,
    pub name: String,
    pub ip: String,
    pub mac: String,
    pub device_type: String,
    pub department: String,
    pub state: DeviceState,
}

fn text_at(r: &sqlx::sqlite::SqliteRow, i: usize) -> Result<String, sqlx::Error> {
    Ok(r.try_get::<Option<String>, _>(i)?.unwrap_or_default())
}

fn hardware_device(r: &sqlx::sqlite::SqliteRow, at: usize) -> Result<ZoneDevice, sqlx::Error> {
    let state: Option<String> = r.try_get(at + 6)?;
    Ok(ZoneDevice {
        kind: DeviceKind::Hardware,
        id: r.try_get(at)?,
        name: text_at(r, at + 1)?,
        ip: text_at(r, at + 2)?,
        mac: text_at(r, at + 3)?,
        device_type: text_at(r, at + 4)?,
        department: text_at(r, at + 5)?,
        state: hardware_state(state.as_deref()),
    })
}

fn ot_device(r: &sqlx::sqlite::SqliteRow, at: usize) -> Result<ZoneDevice, sqlx::Error> {
    Ok(ZoneDevice { kind: DeviceKind::Ot, id: r.try_get(at)?, name: text_at(r, at + 1)?, ip: text_at(r, at + 2)?, mac: text_at(r, at + 3)?, device_type: text_at(r, at + 4)?, department: String::new(), state: DeviceState::Unknown })
}

const HARDWARE_COLUMNS: &str = "a.ID, a.Nome, a.IP_Address, a.MAC_Address, a.Tipo_Dispositivo, a.Reparto, a.Stato_Connessione";
const OT_COLUMNS: &str = "o.id, o.name, o.ip, o.mac, o.role";

/// (site name, legacy location, zone department) of a zone, None when it does not exist.
async fn zone_path(pool: &SqlitePool, zone_id: i64) -> Result<Option<(String, String, String)>, sqlx::Error> {
    sqlx::query_as("SELECT s.name, s.legacy_location, z.department FROM structure_zones z JOIN structure_sites s ON s.id = z.site_id WHERE z.id = ?")
        .bind(zone_id)
        .fetch_optional(pool)
        .await
}

/// Whether `scope` sees the zone (its site and department); false when it does not exist.
pub async fn zone_visible(pool: &SqlitePool, scope: &Scope, zone_id: i64) -> Result<bool, sqlx::Error> {
    store::ensure_tables(pool).await?;
    Ok(zone_path(pool, zone_id).await?.is_some_and(|(site, legacy, department)| scope.sees_site(&site, &legacy) && scope.sees_department(&department)))
}

/// The devices of a zone `scope` sees; None when the zone does not exist or is outside the scope.
pub async fn zone_devices(pool: &SqlitePool, scope: &Scope, zone_id: i64) -> Result<Option<Vec<ZoneDevice>>, sqlx::Error> {
    if !zone_visible(pool, scope, zone_id).await? {
        return Ok(None);
    }
    let mut out = Vec::new();
    let rows = sqlx::query(&format!(
        "SELECT {HARDWARE_COLUMNS} FROM structure_device_zones dz JOIN Asset_Hardware a ON a.ID = dz.device_id \
         WHERE dz.kind = 'hardware' AND dz.zone_id = ? ORDER BY a.Nome COLLATE NOCASE, a.ID"
    ))
    .bind(zone_id)
    .fetch_all(pool)
    .await?;
    for r in &rows {
        let device = hardware_device(r, 0)?;
        if scope.sees_department(&device.department) {
            out.push(device);
        }
    }
    if store::table_exists(pool, "ot_assets").await? {
        let rows = sqlx::query(&format!(
            "SELECT {OT_COLUMNS} FROM structure_device_zones dz JOIN ot_assets o ON o.id = dz.device_id WHERE dz.kind = 'ot' AND dz.zone_id = ? ORDER BY o.name COLLATE NOCASE, o.id"
        ))
        .bind(zone_id)
        .fetch_all(pool)
        .await?;
        for r in &rows {
            out.push(ot_device(r, 0)?);
        }
    }
    Ok(Some(out))
}

/// At most this many devices answer one request for the devices of a site.
pub const SITE_DEVICES_LIMIT: i64 = 2000;

/// The devices of every room of a site `scope` sees, by room id (every visible room is a key,
/// also when empty); with `true` when the list was cut at `SITE_DEVICES_LIMIT`. None when the
/// site does not exist or is outside the scope.
pub async fn site_devices(pool: &SqlitePool, scope: &Scope, site_id: i64) -> Result<Option<(BTreeMap<i64, Vec<ZoneDevice>>, bool)>, sqlx::Error> {
    store::ensure_tables(pool).await?;
    let site: Option<(String, String)> = sqlx::query_as("SELECT name, legacy_location FROM structure_sites WHERE id = ?").bind(site_id).fetch_optional(pool).await?;
    let Some((name, legacy)) = site else { return Ok(None) };
    if !scope.sees_site(&name, &legacy) {
        return Ok(None);
    }
    let mut zones: BTreeMap<i64, Vec<ZoneDevice>> = BTreeMap::new();
    let rows: Vec<(i64, String)> = sqlx::query_as("SELECT id, department FROM structure_zones WHERE site_id = ?").bind(site_id).fetch_all(pool).await?;
    for (id, department) in rows {
        if scope.sees_department(&department) {
            zones.insert(id, Vec::new());
        }
    }
    // the department rules in SQL, so the cap counts only what is answered
    let all = scope.sees_everything() || scope.department.is_empty();
    let department = if all { String::new() } else { scope.department.clone() };
    let visible = "(?2 = '' OR TRIM(z.department) = '' OR TRIM(z.department) = ?2 COLLATE NOCASE)";
    let rows = sqlx::query(&format!(
        "SELECT dz.zone_id, {HARDWARE_COLUMNS} FROM structure_device_zones dz JOIN structure_zones z ON z.id = dz.zone_id JOIN Asset_Hardware a ON a.ID = dz.device_id \
         WHERE dz.kind = 'hardware' AND z.site_id = ?1 AND {visible} \
         AND (?2 = '' OR TRIM(COALESCE(a.Reparto, '')) = '' OR TRIM(a.Reparto) = ?2 COLLATE NOCASE) \
         ORDER BY dz.zone_id, a.Nome COLLATE NOCASE, a.ID LIMIT ?3"
    ))
    .bind(site_id)
    .bind(&department)
    .bind(SITE_DEVICES_LIMIT + 1)
    .fetch_all(pool)
    .await?;
    let mut answered = 0;
    let mut cut = false;
    for r in &rows {
        if answered == SITE_DEVICES_LIMIT {
            cut = true;
            break;
        }
        let device = hardware_device(r, 1)?;
        // the SQL compares like `sees_department`; the Rust check keeps them in step
        if scope.sees_department(&device.department) {
            zones.entry(r.try_get(0)?).or_default().push(device);
            answered += 1;
        }
    }
    if !cut && store::table_exists(pool, "ot_assets").await? {
        let rows = sqlx::query(&format!(
            "SELECT dz.zone_id, {OT_COLUMNS} FROM structure_device_zones dz JOIN structure_zones z ON z.id = dz.zone_id JOIN ot_assets o ON o.id = dz.device_id \
             WHERE dz.kind = 'ot' AND z.site_id = ?1 AND {visible} ORDER BY dz.zone_id, o.name COLLATE NOCASE, o.id LIMIT ?3"
        ))
        .bind(site_id)
        .bind(&department)
        .bind(SITE_DEVICES_LIMIT - answered + 1)
        .fetch_all(pool)
        .await?;
        for r in &rows {
            if answered == SITE_DEVICES_LIMIT {
                cut = true;
                break;
            }
            zones.entry(r.try_get(0)?).or_default().push(ot_device(r, 1)?);
            answered += 1;
        }
    }
    Ok(Some((zones, cut)))
}

/// At most this many devices answer one search for devices not yet placed in a zone.
pub const UNPLACED_LIMIT: i64 = 200;

/// A device placed in no room, with the room the server proposes.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct UnplacedDevice {
    #[serde(flatten)]
    pub device: ZoneDevice,
    /// The one room the caller sees whose department is the device's `Reparto`, if exactly one.
    pub suggested_zone_id: Option<i64>,
}

/// Devices placed in no zone (inventory first, then OT) whose name, IP or MAC contains `search`
/// (all when empty), at most `UNPLACED_LIMIT`; with the number of matches. Each carries the room
/// whose department is the device's, when exactly one room `scope` sees has it.
pub async fn unplaced_devices(pool: &SqlitePool, scope: &Scope, search: &str) -> Result<(Vec<UnplacedDevice>, i64), sqlx::Error> {
    store::ensure_tables(pool).await?;
    let pattern = format!("%{}%", search.trim().replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_"));
    let matches = "(COALESCE(Nome, '') LIKE ?1 ESCAPE '\\' OR COALESCE(IP_Address, '') LIKE ?1 ESCAPE '\\' OR COALESCE(MAC_Address, '') LIKE ?1 ESCAPE '\\')";
    let free = "NOT EXISTS (SELECT 1 FROM structure_device_zones dz WHERE dz.kind = 'hardware' AND dz.device_id = a.ID)";
    let mut total: i64 = sqlx::query_scalar(&format!("SELECT COUNT(*) FROM Asset_Hardware a WHERE {free} AND {matches}")).bind(&pattern).fetch_one(pool).await?;
    let rows = sqlx::query(&format!("SELECT {HARDWARE_COLUMNS} FROM Asset_Hardware a WHERE {free} AND {matches} ORDER BY a.Nome COLLATE NOCASE, a.ID LIMIT ?2"))
        .bind(&pattern)
        .bind(UNPLACED_LIMIT)
        .fetch_all(pool)
        .await?;
    let suggest = department_rooms(pool, scope).await?;
    let mut out = Vec::new();
    for r in &rows {
        let device = hardware_device(r, 0)?;
        let key = device.department.trim().to_ascii_lowercase();
        let suggested_zone_id = if key.is_empty() { None } else { suggest.get(&key).copied().flatten() };
        out.push(UnplacedDevice { device, suggested_zone_id });
    }
    if store::table_exists(pool, "ot_assets").await? {
        let matches = "(COALESCE(o.name, '') LIKE ?1 ESCAPE '\\' OR COALESCE(o.ip, '') LIKE ?1 ESCAPE '\\' OR COALESCE(o.mac, '') LIKE ?1 ESCAPE '\\')";
        let free = "NOT EXISTS (SELECT 1 FROM structure_device_zones dz WHERE dz.kind = 'ot' AND dz.device_id = o.id)";
        total += sqlx::query_scalar::<_, i64>(&format!("SELECT COUNT(*) FROM ot_assets o WHERE {free} AND {matches}")).bind(&pattern).fetch_one(pool).await?;
        let room = UNPLACED_LIMIT - out.len() as i64;
        if room > 0 {
            let rows = sqlx::query(&format!("SELECT {OT_COLUMNS} FROM ot_assets o WHERE {free} AND {matches} ORDER BY o.name COLLATE NOCASE, o.id LIMIT ?2"))
                .bind(&pattern)
                .bind(room)
                .fetch_all(pool)
                .await?;
            for r in &rows {
                out.push(UnplacedDevice { device: ot_device(r, 0)?, suggested_zone_id: None });
            }
        }
    }
    Ok((out, total))
}

/// Per department (lowercase, trimmed): the room carrying it when exactly one room `scope` sees
/// does (None when several do).
async fn department_rooms(pool: &SqlitePool, scope: &Scope) -> Result<HashMap<String, Option<i64>>, sqlx::Error> {
    let rows: Vec<(i64, String, String, String)> = sqlx::query_as(
        "SELECT z.id, TRIM(z.department), s.name, s.legacy_location FROM structure_zones z JOIN structure_sites s ON s.id = z.site_id WHERE TRIM(z.department) <> ''",
    )
    .fetch_all(pool)
    .await?;
    let mut out: HashMap<String, Option<i64>> = HashMap::new();
    for (id, department, site, legacy) in rows {
        if !scope.sees_site(&site, &legacy) || !scope.sees_department(&department) {
            continue;
        }
        out.entry(department.to_ascii_lowercase()).and_modify(|v| *v = None).or_insert(Some(id));
    }
    Ok(out)
}

/// A SQL condition limiting `id_expr` (the id column of `kind`'s table in the caller's query)
/// to the devices of the sites and zones `scope` sees, with its bind values in order. None when
/// the scope sees everything (no condition). The hierarchy tables must exist
/// (`store::ensure_tables`). The inventory's own department (`Asset_Hardware.Reparto`) is not
/// part of it.
///
/// A device belongs to a site when it is placed in one of its zones (and the zone's department
/// is the user's, or none). A device not yet placed in any zone belongs to a site too when the
/// site can be told without guessing: the hierarchy has that one site only, or (inventory
/// devices) the device's department is carried by zones of that site and of no other site.
/// Otherwise it belongs to no site and a Local user does not see it (fail closed).
///
/// The site of a zone comes from the view `structure_zone_sites`, which reads the older
/// building/floor levels until the conversion is done (`convert`), so the condition is the same
/// before and after it.
pub fn device_filter(scope: &Scope, kind: DeviceKind, id_expr: &str) -> Option<(String, Vec<String>)> {
    if scope.sees_everything() {
        return None;
    }
    if scope.location.is_empty() {
        return Some(("0 = 1".into(), Vec::new()));
    }
    const SITE: &str = "(TRIM(s.legacy_location) = ? COLLATE NOCASE OR TRIM(s.name) = ? COLLATE NOCASE)";
    const ZONE_SITE: &str = "structure_zone_sites z JOIN structure_sites s ON s.id = z.site_id";
    let k = kind.as_str();
    let (loc, dept) = (scope.location.clone(), scope.department.clone());
    let placed = format!(
        "{id_expr} IN (SELECT dz.device_id FROM structure_device_zones dz JOIN structure_zone_sites z ON z.zone_id = dz.zone_id \
         JOIN structure_sites s ON s.id = z.site_id WHERE dz.kind = '{k}' \
         AND {SITE} AND (? = '' OR TRIM(z.department) = '' OR TRIM(z.department) = ? COLLATE NOCASE))"
    );
    let mut binds = vec![loc.clone(), loc.clone(), dept.clone(), dept];
    let only_site = format!("((SELECT COUNT(*) FROM structure_sites) = 1 AND EXISTS (SELECT 1 FROM structure_sites s WHERE {SITE}))");
    binds.extend([loc.clone(), loc.clone()]);
    let mut owner = only_site;
    if kind == DeviceKind::Hardware {
        // the department of the device is carried by zones of the user's site and of no other site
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
