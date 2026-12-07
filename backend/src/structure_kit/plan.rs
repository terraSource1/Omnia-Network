// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! What applying a kit to a site creates, and the apply itself.
//!
//! Since session 4p a kit creates rooms only: each zone of the template becomes a room of the
//! site with the label "<building> · <floor>" in the chosen language. A room "exists" when the
//! site has one with the same label and name (case-insensitive, the unique rule of rooms); it is
//! then kept as it is. The plan keeps the template's buildings and floors as groups for the
//! preview (they are never created: `id` stays null, `exists` = all their rooms exist). Caps
//! (`structure::store::caps`, lower under Lite) are checked for the whole plan before anything is
//! written; the apply runs in one `BEGIN IMMEDIATE` transaction, so it creates all the missing
//! rooms or none.

use super::{name_in, Kit};
use crate::structure::store::{self, caps, Draft, Node};
use serde::Serialize;
use sqlx::{SqliteConnection, SqlitePool};

/// Where the kit goes: an existing site, or a new one (validated with `store::parse_draft`).
#[derive(Debug, Clone)]
pub enum Target {
    Site(i64),
    NewSite(Draft),
}

/// Nodes per level; buildings and floors stay 0 since session 4p (they are labels of rooms).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Tally {
    pub sites: i64,
    pub buildings: i64,
    pub floors: i64,
    pub zones: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct PlanZone {
    pub id: Option<i64>,
    pub name: String,
    /// "<building> · <floor>" in the plan's language.
    pub label: String,
    pub exists: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct PlanFloor {
    pub id: Option<i64>,
    pub name: String,
    pub level: i64,
    pub exists: bool,
    pub zones: Vec<PlanZone>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PlanBuilding {
    pub id: Option<i64>,
    pub name: String,
    pub exists: bool,
    pub floors: Vec<PlanFloor>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PlanSite {
    pub id: Option<i64>,
    pub name: String,
    pub legacy_location: String,
    pub exists: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Plan {
    pub kit: String,
    pub lang: &'static str,
    pub site: PlanSite,
    pub buildings: Vec<PlanBuilding>,
    /// Nodes the apply adds.
    pub create: Tally,
    /// Nodes of the kit that already exist and stay as they are.
    pub keep: Tally,
    /// False when a cap would be passed; `full` names the level.
    pub fits: bool,
    pub full: Option<&'static str>,
}

#[derive(Debug)]
pub enum KitError {
    /// The site of `Target::Site` does not exist.
    SiteNotFound,
    /// A new site would take a name or legacy location already in use.
    Duplicate,
    /// A cap would be passed (level word).
    Full(&'static str),
    Db(sqlx::Error),
}

impl From<sqlx::Error> for KitError {
    fn from(e: sqlx::Error) -> Self {
        match &e {
            sqlx::Error::Database(d) if d.is_unique_violation() => KitError::Duplicate,
            _ => KitError::Db(e),
        }
    }
}

/// The label of the rooms of a kit floor.
pub fn room_label(building: &str, floor: &str) -> String {
    format!("{building} · {floor}")
}

async fn room_id(conn: &mut SqliteConnection, site: Option<i64>, label: &str, name: &str) -> Result<Option<i64>, sqlx::Error> {
    let Some(site) = site else { return Ok(None) };
    sqlx::query_scalar("SELECT id FROM structure_zones WHERE site_id = ? AND label = ? COLLATE NOCASE AND name = ? COLLATE NOCASE LIMIT 1")
        .bind(site)
        .bind(label)
        .bind(name)
        .fetch_optional(&mut *conn)
        .await
}

async fn count(conn: &mut SqliteConnection, sql: &str, bind: Option<i64>) -> Result<i64, sqlx::Error> {
    let q = sqlx::query_scalar::<_, i64>(sql);
    match bind {
        Some(v) => q.bind(v).fetch_one(&mut *conn).await,
        None => q.fetch_one(&mut *conn).await,
    }
}

async fn site_plan(conn: &mut SqliteConnection, target: &Target) -> Result<PlanSite, KitError> {
    match target {
        Target::Site(id) => {
            let row: Option<(String, String)> = sqlx::query_as("SELECT name, legacy_location FROM structure_sites WHERE id = ?").bind(id).fetch_optional(&mut *conn).await?;
            let (name, legacy_location) = row.ok_or(KitError::SiteNotFound)?;
            Ok(PlanSite { id: Some(*id), name, legacy_location, exists: true })
        }
        Target::NewSite(draft) => {
            let legacy = draft.legacy_location.clone();
            let n: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM structure_sites WHERE name = ? COLLATE NOCASE OR (? <> '' AND legacy_location = ? COLLATE NOCASE)",
            )
            .bind(&draft.name)
            .bind(&legacy)
            .bind(&legacy)
            .fetch_one(&mut *conn)
            .await?;
            if n > 0 {
                return Err(KitError::Duplicate);
            }
            Ok(PlanSite { id: None, name: draft.name.clone(), legacy_location: legacy, exists: false })
        }
    }
}

/// Builds the plan of `kit` for `target` in `lang`, reading through `conn` (a transaction on apply).
pub async fn plan(conn: &mut SqliteConnection, kit: &Kit, target: &Target, lang: &'static str, lite: bool) -> Result<Plan, KitError> {
    let site = site_plan(&mut *conn, target).await?;
    let mut create = Tally::default();
    let mut keep = Tally::default();
    if site.exists {
        keep.sites += 1
    } else {
        create.sites += 1
    }
    let mut buildings = Vec::with_capacity(kit.buildings.len());
    for kb in &kit.buildings {
        let bname = name_in(&kb.name, lang).to_string();
        let mut floors = Vec::with_capacity(kb.floors.len());
        for kf in &kb.floors {
            let fname = name_in(&kf.name, lang).to_string();
            let label = room_label(&bname, &fname);
            let mut zones = Vec::with_capacity(kf.zones.len());
            for kz in &kf.zones {
                let zname = name_in(&kz.name, lang).to_string();
                let id = room_id(&mut *conn, site.id, &label, &zname).await?;
                if id.is_some() {
                    keep.zones += 1
                } else {
                    create.zones += 1
                }
                zones.push(PlanZone { id, name: zname, label: label.clone(), exists: id.is_some() });
            }
            let exists = !zones.is_empty() && zones.iter().all(|z| z.exists);
            floors.push(PlanFloor { id: None, name: fname, level: kf.level, exists, zones });
        }
        let exists = !floors.is_empty() && floors.iter().all(|f| f.exists);
        buildings.push(PlanBuilding { id: None, name: bname, exists, floors });
    }
    let mut full: Option<&'static str> = None;
    if create.sites > 0 && count(&mut *conn, "SELECT COUNT(*) FROM structure_sites", None).await? + 1 > caps(Node::Site, lite).total {
        full = Some(Node::Site.word());
    }
    if full.is_none() && create.zones > 0 {
        let in_site = match site.id {
            Some(id) => count(&mut *conn, "SELECT COUNT(*) FROM structure_zones WHERE site_id = ?", Some(id)).await?,
            None => 0,
        };
        let total = count(&mut *conn, "SELECT COUNT(*) FROM structure_zones", None).await?;
        let cap = caps(Node::Zone, lite);
        if in_site + create.zones > cap.per_parent || total + create.zones > cap.total {
            full = Some(Node::Zone.word());
        }
    }
    Ok(Plan { kit: kit.id.clone(), lang, site, buildings, create, keep, fits: full.is_none(), full })
}

/// Read-only plan (preview).
pub async fn preview(pool: &SqlitePool, kit: &Kit, target: &Target, lang: &'static str, lite: bool) -> Result<Plan, KitError> {
    let mut conn = pool.acquire().await?;
    plan(&mut conn, kit, target, lang, lite).await
}

fn now() -> f64 {
    chrono::Utc::now().timestamp_millis() as f64 / 1000.0
}

/// Creates every missing room of the plan (and the new site) in one transaction. Returns the plan
/// as it was before (`exists` = was already there), with every room id filled in.
pub async fn apply(pool: &SqlitePool, kit: &Kit, target: &Target, lang: &'static str, by: &str, lite: bool) -> Result<Plan, KitError> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let mut plan = plan(&mut tx, kit, target, lang, lite).await?;
    if let Some(level) = plan.full {
        return Err(KitError::Full(level));
    }
    let at = now();
    if plan.site.id.is_none() {
        let done = sqlx::query("INSERT INTO structure_sites (name, legacy_location, created_at, updated_at, updated_by) VALUES (?, ?, ?, ?, ?)")
            .bind(&plan.site.name)
            .bind(&plan.site.legacy_location)
            .bind(at)
            .bind(at)
            .bind(by)
            .execute(&mut *tx)
            .await?;
        plan.site.id = Some(done.last_insert_rowid());
    }
    let site_id = plan.site.id.unwrap_or_default();
    let mut added = Vec::new();
    // collected first: an iterator of closures held across `.await` makes the handler not `Send`
    let missing: Vec<_> = plan.buildings.iter_mut().flat_map(|b| b.floors.iter_mut()).flat_map(|f| f.zones.iter_mut()).filter(|z| z.id.is_none()).collect();
    for z in missing {
        let done = sqlx::query("INSERT INTO structure_zones (site_id, name, label, department, created_at, updated_at, updated_by) VALUES (?, ?, ?, '', ?, ?, ?)")
            .bind(site_id)
            .bind(&z.name)
            .bind(&z.label)
            .bind(at)
            .bind(at)
            .bind(by)
            .execute(&mut *tx)
            .await?;
        z.id = Some(done.last_insert_rowid());
        added.push((done.last_insert_rowid(), z.label.clone()));
    }
    if !added.is_empty() {
        store::place_after_their_label(&mut tx, site_id, &added).await?;
    }
    tx.commit().await?;
    Ok(plan)
}
