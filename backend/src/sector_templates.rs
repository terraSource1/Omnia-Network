// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The sector templates (session 19b part A for the hospital, session 19e part A for the other
//! three sectors): areas, their departments and rooms in five languages, quick-choice sets and a
//! catalogue of the device types usually found on the network there. One JSON file per sector in
//! `backend/rules/` (`hospital_template.json`, `logistics_template.json`,
//! `manufacturing_template.json`, `corporate_template.json`), embedded at build time. The
//! templates are names to choose from: no device is ever created from them.
//!
//! Per sector `s` in `hospital`, `logistics`, `manufacturing`, `corporate`:
//! - `GET /api/fleet/vertical-presets/<s>/template?lang=xx`: the template in one language
//! - `POST /api/fleet/vertical-presets/<s>/apply` `{lang, departments: [keys], rooms: bool}`:
//!   creates the missing departments (`Settori_Aziendali` + `departments`) and, with `rooms`, their
//!   rooms. Idempotent: a department that exists (same code or same name) is kept as it is, never
//!   renamed or duplicated; it only gets its area when it had none. No device is created.
//!
//! `Settori_Aziendali.area` holds the area key: the bare key for the hospital (`emergency`, as in
//! 19b), the key prefixed by the sector for the others (`logistics:inbound`). The served template
//! uses the stored form everywhere (area keys and the `areas` of each catalogue entry), so a
//! department's `area` compares directly with the template. Catalogue keys are stable lowercase
//! snake_case; the same device type has the same key and names in every sector.
//!
//! Refusals are `{"detail": <English text>, "code": <fixed code>}`.

use crate::biomed::db;
use crate::context::AppContext;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::LazyLock;

pub const LANGS: [&str; 5] = ["it", "de", "en", "fr", "es"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sector {
    Hospital,
    Logistics,
    Manufacturing,
    Corporate,
}

impl Sector {
    pub const ALL: [Sector; 4] = [Sector::Hospital, Sector::Logistics, Sector::Manufacturing, Sector::Corporate];

    pub fn key(self) -> &'static str {
        match self {
            Sector::Hospital => "hospital",
            Sector::Logistics => "logistics",
            Sector::Manufacturing => "manufacturing",
            Sector::Corporate => "corporate",
        }
    }

    pub fn from_key(key: &str) -> Option<Sector> {
        Sector::ALL.into_iter().find(|s| s.key() == key)
    }

    /// `Settori_Aziendali.facility_type` and the `facility_type` setting (the vertical preset id).
    fn facility(self) -> &'static str {
        match self {
            Sector::Hospital => "healthcare",
            Sector::Logistics => "logistics",
            Sector::Manufacturing => "manufacturing",
            Sector::Corporate => "corporate",
        }
    }

    fn apply_path(self) -> &'static str {
        match self {
            Sector::Hospital => "/api/fleet/vertical-presets/hospital/apply",
            Sector::Logistics => "/api/fleet/vertical-presets/logistics/apply",
            Sector::Manufacturing => "/api/fleet/vertical-presets/manufacturing/apply",
            Sector::Corporate => "/api/fleet/vertical-presets/corporate/apply",
        }
    }

    fn audit_action(self) -> &'static str {
        match self {
            Sector::Hospital => "HOSPITAL_TEMPLATE_APPLIED",
            Sector::Logistics => "LOGISTICS_TEMPLATE_APPLIED",
            Sector::Manufacturing => "MANUFACTURING_TEMPLATE_APPLIED",
            Sector::Corporate => "CORPORATE_TEMPLATE_APPLIED",
        }
    }

    /// English name for logs and the audit trail.
    fn label(self) -> &'static str {
        match self {
            Sector::Hospital => "Hospital",
            Sector::Logistics => "Logistics",
            Sector::Manufacturing => "Manufacturing",
            Sector::Corporate => "Corporate",
        }
    }

    pub fn template(self) -> &'static Template {
        match self {
            Sector::Hospital => &HOSPITAL,
            Sector::Logistics => &LOGISTICS,
            Sector::Manufacturing => &MANUFACTURING,
            Sector::Corporate => &CORPORATE,
        }
    }

    /// The `Settori_Aziendali.area` value of an area key of this sector's template.
    pub fn stored_area(self, key: &str) -> String {
        match self {
            Sector::Hospital => key.to_string(),
            other => format!("{}:{key}", other.key()),
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct Names {
    pub it: String,
    pub de: String,
    pub en: String,
    pub fr: String,
    pub es: String,
}

impl Names {
    pub fn get(&self, lang: &str) -> &str {
        match lang {
            "it" => &self.it,
            "de" => &self.de,
            "fr" => &self.fr,
            "es" => &self.es,
            _ => &self.en,
        }
    }

    #[cfg(test)]
    fn all(&self) -> [&str; 5] {
        [&self.it, &self.de, &self.en, &self.fr, &self.es]
    }
}

#[derive(Debug, Deserialize)]
pub struct Room {
    pub key: String,
    pub names: Names,
}

#[derive(Debug, Deserialize)]
pub struct Department {
    pub key: String,
    pub names: Names,
    pub sets: Vec<String>,
    pub rooms: Vec<Room>,
}

#[derive(Debug, Deserialize)]
pub struct Area {
    pub key: String,
    pub names: Names,
    pub departments: Vec<Department>,
}

/// A device type of the catalogue: a name to choose from, never a device.
#[derive(Debug, Deserialize)]
pub struct Equipment {
    pub key: String,
    pub names: Names,
    pub areas: Vec<String>,
    pub networked: bool,
}

#[derive(Debug, Deserialize)]
pub struct Template {
    pub version: u32,
    pub sets: Vec<String>,
    pub areas: Vec<Area>,
    pub equipment: Vec<Equipment>,
}

fn parse(name: &str, raw: &str) -> Template {
    serde_json::from_str(raw).unwrap_or_else(|e| panic!("{name} is valid: {e}"))
}

static HOSPITAL: LazyLock<Template> = LazyLock::new(|| parse("hospital_template.json", include_str!("../rules/hospital_template.json")));
static LOGISTICS: LazyLock<Template> = LazyLock::new(|| parse("logistics_template.json", include_str!("../rules/logistics_template.json")));
static MANUFACTURING: LazyLock<Template> =
    LazyLock::new(|| parse("manufacturing_template.json", include_str!("../rules/manufacturing_template.json")));
static CORPORATE: LazyLock<Template> = LazyLock::new(|| parse("corporate_template.json", include_str!("../rules/corporate_template.json")));

/// Every `Settori_Aziendali.area` value a template can write, sector by sector in template order.
static AREA_KEYS: LazyLock<Vec<String>> =
    LazyLock::new(|| Sector::ALL.iter().flat_map(|s| s.template().areas.iter().map(move |a| s.stored_area(&a.key))).collect());

/// The stored form of a known area key (`emergency`, `logistics:inbound`...), None for anything else.
pub fn known_area(stored: &str) -> Option<&'static str> {
    AREA_KEYS.iter().find(|k| k.as_str() == stored).map(String::as_str)
}

/// Tailored templates of the installed customisation packs (session 19g), one slot per sector.
static PACK_TEMPLATES: std::sync::RwLock<[Option<std::sync::Arc<Template>>; 4]> = std::sync::RwLock::new([None, None, None, None]);

/// The template a sector uses: a pack's tailored one when installed, else the shipped one.
pub enum Effective {
    Shipped(&'static Template),
    Pack(std::sync::Arc<Template>),
}

impl std::ops::Deref for Effective {
    type Target = Template;
    fn deref(&self) -> &Template {
        match self {
            Effective::Shipped(t) => t,
            Effective::Pack(t) => t,
        }
    }
}

fn slot(sector: Sector) -> usize {
    Sector::ALL.iter().position(|s| *s == sector).unwrap_or(0)
}

impl Sector {
    pub fn effective(self) -> Effective {
        match PACK_TEMPLATES.read().unwrap_or_else(|e| e.into_inner())[slot(self)].clone() {
            Some(t) => Effective::Pack(t),
            None => Effective::Shipped(self.template()),
        }
    }
}

/// Replaces the tailored templates in use (`packs::reload`); sectors left out use the shipped one.
pub fn set_pack_templates(templates: Vec<(Sector, Template)>) {
    let mut slots: [Option<std::sync::Arc<Template>>; 4] = [None, None, None, None];
    for (sector, t) in templates {
        slots[slot(sector)] = Some(std::sync::Arc::new(t));
    }
    *PACK_TEMPLATES.write().unwrap_or_else(|e| e.into_inner()) = slots;
}

pub(crate) fn is_key(key: &str) -> bool {
    !key.is_empty() && !key.starts_with('_') && key.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

fn ensure(ok: bool, what: impl FnOnce() -> String) -> Result<(), String> {
    if ok { Ok(()) } else { Err(what()) }
}

/// The rules every template follows (the shipped ones and a pack's tailored one); the department
/// count, or what is wrong.
pub fn validate(sector: Sector, t: &Template) -> Result<usize, String> {
    use std::collections::HashSet;
    ensure(t.version == 1, || format!("version {}: {sector:?}", t.version))?;
    ensure(t.sets.len() == 3, || format!("three quick choices: {sector:?}"))?;
    let area_keys: HashSet<&str> = t.areas.iter().map(|a| a.key.as_str()).collect();
    ensure(area_keys.len() == t.areas.len(), || format!("unique area keys: {sector:?}"))?;
    let mut names: Vec<&Names> = Vec::new();
    let mut dept_keys = HashSet::new();
    for a in &t.areas {
        ensure(is_key(&a.key), || a.key.clone())?;
        names.push(&a.names);
        ensure(!a.departments.is_empty(), || a.key.clone())?;
        for d in &a.departments {
            ensure(is_key(&d.key), || d.key.clone())?;
            ensure(dept_keys.insert(d.key.as_str()), || format!("duplicate department key {}", d.key))?;
            ensure(!d.sets.is_empty() && d.sets.iter().all(|s| t.sets.contains(s)), || d.key.clone())?;
            names.push(&d.names);
            let mut room_keys = HashSet::new();
            for r in &d.rooms {
                ensure(is_key(&r.key), || r.key.clone())?;
                ensure(room_keys.insert(r.key.as_str()), || format!("duplicate room key {} in {}", r.key, d.key))?;
                names.push(&r.names);
            }
            for lang in LANGS {
                let unique: HashSet<String> = d.rooms.iter().map(|r| r.names.get(lang).to_lowercase()).collect();
                ensure(unique.len() == d.rooms.len(), || format!("room names unique per department ({lang}, {})", d.key))?;
            }
        }
    }
    let departments: Vec<&Department> = t.areas.iter().flat_map(|a| &a.departments).collect();
    for set in &t.sets {
        ensure(departments.iter().any(|d| d.sets.contains(set)), || format!("{set} is used"))?;
    }
    ensure(t.sets.iter().any(|s| departments.iter().all(|d| d.sets.contains(s))), || format!("one quick choice ticks every department: {sector:?}"))?;
    // the catalogue: every entry named in all 5 languages (a missing language does not even load:
    // the `Names` fields are required; an empty one fails below)
    let mut eq_keys = HashSet::new();
    for e in &t.equipment {
        ensure(is_key(&e.key), || e.key.clone())?;
        ensure(eq_keys.insert(e.key.as_str()), || format!("duplicate equipment key {}", e.key))?;
        ensure(!e.areas.is_empty() && e.areas.iter().all(|a| area_keys.contains(a.as_str())), || e.key.clone())?;
        names.push(&e.names);
    }
    for n in names {
        for name in [&n.it, &n.de, &n.en, &n.fr, &n.es] {
            let len = name.chars().count();
            // no control characters and no markup: names reach pages and PDF reports (packs bring their own)
            ensure(len > 0 && len <= 80 && name.trim() == name.as_str() && !name.chars().any(|c| c.is_control() || c == '<' || c == '>'), || format!("name '{name}'"))?;
        }
    }
    // department names are unique in each language (Settori_Aziendali.Nome is UNIQUE)
    for lang in LANGS {
        let all: Vec<&str> = departments.iter().map(|d| d.names.get(lang)).collect();
        let unique: HashSet<String> = all.iter().map(|n| n.to_lowercase()).collect();
        ensure(unique.len() == all.len(), || lang.to_string())?;
    }
    Ok(departments.len())
}

/// Most areas, departments, rooms per department and catalogue entries of a tailored template.
const PACK_LIMITS: (usize, usize, usize, usize) = (20, 200, 100, 300);

/// A tailored template of a pack for `sector`: the shipped rules, sizes within limits, and only
/// the sector's own area keys (stored departments keep a known area).
pub fn parse_pack_template(sector: Sector, bytes: &[u8]) -> Result<Template, String> {
    let t: Template = serde_json::from_slice(bytes).map_err(|_| "bad_json".to_string())?;
    let departments = validate(sector, &t)?;
    let (areas, depts, rooms, equipment) = PACK_LIMITS;
    let too_many_rooms = t.areas.iter().flat_map(|a| &a.departments).any(|d| d.rooms.len() > rooms);
    ensure(t.areas.len() <= areas && departments <= depts && !too_many_rooms && t.equipment.len() <= equipment, || "too_many_entries".into())?;
    let shipped = sector.template();
    ensure(t.areas.iter().all(|a| shipped.areas.iter().any(|s| s.key == a.key)), || "unknown_area".into())?;
    Ok(t)
}

/// The icon of a department created in an area (`Settori_Aziendali.Icona`).
fn area_icon(sector: Sector, area: &str) -> &'static str {
    match (sector, area) {
        (Sector::Hospital, "emergency") => "🚑",
        (Sector::Hospital, "wards") => "🛏️",
        (Sector::Hospital, "critical") => "💓",
        (Sector::Hospital, "surgery") => "🩺",
        (Sector::Hospital, "diagnostics") => "🩻",
        (Sector::Hospital, "outpatient") => "🏥",
        (Sector::Hospital, _) => "⚙️",
        (Sector::Logistics, "inbound") => "📥",
        (Sector::Logistics, "storage") => "🏬",
        (Sector::Logistics, "temperature_controlled") => "❄️",
        (Sector::Logistics, "outbound") => "📦",
        (Sector::Logistics, "yard") => "🚚",
        (Sector::Logistics, "handling") => "🔋",
        (Sector::Manufacturing, "production") => "🏭",
        (Sector::Manufacturing, "process") => "🧪",
        (Sector::Manufacturing, "stores") => "📦",
        (Sector::Manufacturing, "quality_maintenance") => "🔧",
        (Sector::Manufacturing, "utilities") => "⚡",
        (Sector::Manufacturing, "control_engineering") => "🖥️",
        (Sector::Corporate, "reception") => "🛎️",
        (Sector::Corporate, "workspaces") => "💼",
        (Sector::Corporate, "meeting") => "👥",
        (Sector::Corporate, "it_infrastructure") => "🗄️",
        (Sector::Corporate, "education") => "🎓",
        (Sector::Corporate, "access_parking") => "🚗",
        _ => "🏢",
    }
}

/// A supported language, else English.
pub fn lang_of(raw: Option<&str>) -> &'static str {
    let raw = raw.unwrap_or("").trim().to_lowercase();
    LANGS.iter().find(|l| raw.starts_with(*l)).copied().unwrap_or("en")
}

/// The template of a sector with every name in `lang` and every area key in its stored form.
pub fn localized(sector: Sector, lang: &str) -> Value {
    let t = sector.effective();
    let areas: Vec<Value> = t
        .areas
        .iter()
        .map(|a| {
            let departments: Vec<Value> = a
                .departments
                .iter()
                .map(|d| {
                    let rooms: Vec<Value> = d.rooms.iter().map(|r| json!({ "key": r.key, "name": r.names.get(lang) })).collect();
                    json!({ "key": d.key, "name": d.names.get(lang), "sets": d.sets, "rooms": rooms })
                })
                .collect();
            json!({ "key": sector.stored_area(&a.key), "name": a.names.get(lang), "icon": area_icon(sector, &a.key), "departments": departments })
        })
        .collect();
    let equipment: Vec<Value> = t
        .equipment
        .iter()
        .map(|e| {
            let areas: Vec<String> = e.areas.iter().map(|a| sector.stored_area(a)).collect();
            json!({ "key": e.key, "name": e.names.get(lang), "areas": areas, "networked": e.networked })
        })
        .collect();
    json!({ "status": "success", "version": t.version, "lang": lang, "sets": t.sets, "areas": areas, "equipment": equipment })
}

fn refused(status: StatusCode, text: &str, code: &str) -> Response {
    (status, Json(json!({ "detail": text, "code": code }))).into_response()
}

fn storage_error(sector: Sector, e: sqlx::Error) -> Response {
    tracing::warn!("{} template storage error: {e}", sector.key());
    refused(StatusCode::INTERNAL_SERVER_ERROR, "Storage error", "storage")
}

fn template_answer(sector: Sector, params: &HashMap<String, String>) -> Response {
    Json(localized(sector, lang_of(params.get("lang").map(String::as_str)))).into_response()
}

/// What an apply did, counted from the rows actually written.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Applied {
    pub sectors_created: u64,
    pub sectors_existing: u64,
    pub rooms_created: u64,
}

/// The selected departments of a template, in template order, with their area; None when a key
/// is unknown.
fn selected<'a>(t: &'a Template, keys: &[String]) -> Option<Vec<(&'a Area, &'a Department)>> {
    let all: Vec<(&Area, &Department)> = t.areas.iter().flat_map(|a| a.departments.iter().map(move |d| (a, d))).collect();
    if keys.iter().any(|k| !all.iter().any(|(_, d)| d.key == *k)) {
        return None;
    }
    Some(all.into_iter().filter(|(_, d)| keys.contains(&d.key)).collect())
}

/// Creates the missing departments and (with `rooms`) their rooms, in one transaction.
pub async fn apply(pool: &sqlx::SqlitePool, sector: Sector, lang: &str, keys: &[String], rooms: bool) -> Result<Option<Applied>, sqlx::Error> {
    let template = sector.effective();
    let Some(chosen) = selected(&template, keys) else { return Ok(None) };
    db::ensure_schema(pool).await?;
    let mut tx = pool.begin().await?;
    let mut done = Applied::default();
    for (area, dept) in chosen {
        let (name, code, area_key) = (dept.names.get(lang), dept.key.to_uppercase(), sector.stored_area(&area.key));
        let existing: Option<(i64, String, Option<String>)> = sqlx::query_as(
            "SELECT ID, Nome, area FROM Settori_Aziendali WHERE UPPER(TRIM(COALESCE(Codice, ''))) = ? OR LOWER(TRIM(Nome)) = LOWER(?) \
             ORDER BY (UPPER(TRIM(COALESCE(Codice, ''))) = ?) DESC, ID LIMIT 1",
        )
        .bind(&code)
        .bind(name)
        .bind(&code)
        .fetch_optional(&mut *tx)
        .await?;
        let (sector_id, sector_name) = match existing {
            Some((id, current, area_now)) => {
                done.sectors_existing += 1;
                if area_now.as_deref().map_or(true, |a| a.trim().is_empty()) {
                    sqlx::query("UPDATE Settori_Aziendali SET area = ? WHERE ID = ?").bind(&area_key).bind(id).execute(&mut *tx).await?;
                }
                (id, current)
            }
            None => {
                let inserted = sqlx::query(
                    "INSERT INTO Settori_Aziendali (Nome, Codice, Tipo, Descrizione, Icona, tenant_id, facility_type, area) VALUES (?, ?, ?, '', ?, 'default', ?, ?)",
                )
                .bind(name)
                .bind(&code)
                .bind(area.names.get(lang))
                .bind(area_icon(sector, &area.key))
                .bind(sector.facility())
                .bind(&area_key)
                .execute(&mut *tx)
                .await?;
                done.sectors_created += inserted.rows_affected();
                (inserted.last_insert_rowid(), name.to_string())
            }
        };
        sqlx::query("INSERT OR IGNORE INTO departments (name) VALUES (?)").bind(&sector_name).execute(&mut *tx).await?;
        if rooms {
            let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
            for (sort, room) in dept.rooms.iter().enumerate() {
                let added = sqlx::query("INSERT OR IGNORE INTO sector_rooms (sector_id, name, sort, created_at) VALUES (?, ?, ?, ?)")
                    .bind(sector_id)
                    .bind(room.names.get(lang))
                    .bind(sort as i64)
                    .bind(&now)
                    .execute(&mut *tx)
                    .await?;
                done.rooms_created += added.rows_affected();
            }
        }
    }
    sqlx::query("INSERT INTO system_settings (key, value) VALUES ('facility_type', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
        .bind(sector.facility())
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Some(done))
}

async fn apply_answer(sector: Sector, ctx: &AppContext, peer: SocketAddr, headers: &HeaderMap, body: &Bytes) -> Response {
    let Ok(body) = serde_json::from_slice::<Value>(body) else {
        return refused(StatusCode::BAD_REQUEST, "Invalid JSON body", "invalid_input");
    };
    let lang = match body.get("lang") {
        None | Some(Value::Null) => "it",
        Some(Value::String(l)) => match LANGS.iter().find(|x| **x == l.as_str()) {
            Some(lang) => *lang,
            None => return refused(StatusCode::BAD_REQUEST, "Unknown language", "invalid_lang"),
        },
        Some(_) => return refused(StatusCode::BAD_REQUEST, "Unknown language", "invalid_lang"),
    };
    let Some(list) = body.get("departments").and_then(Value::as_array) else {
        return refused(StatusCode::BAD_REQUEST, "departments must be a list of keys", "invalid_input");
    };
    let mut keys: Vec<String> = Vec::new();
    for item in list {
        let Some(key) = item.as_str() else {
            return refused(StatusCode::BAD_REQUEST, "departments must be a list of keys", "invalid_input");
        };
        if !keys.iter().any(|k| k == key) {
            keys.push(key.to_string());
        }
    }
    if keys.is_empty() {
        return refused(StatusCode::BAD_REQUEST, "Choose at least one department", "no_departments");
    }
    let rooms = match body.get("rooms") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return refused(StatusCode::BAD_REQUEST, "rooms must be true or false", "invalid_input"),
    };
    match apply(&ctx.pool, sector, lang, &keys, rooms).await {
        Ok(Some(done)) => {
            let text = format!(
                "{} template applied: {} departments created, {} existing, {} rooms created",
                sector.label(),
                done.sectors_created,
                done.sectors_existing,
                done.rooms_created
            );
            crate::vuln::routes::audit(ctx, peer, headers, sector.apply_path(), sector.audit_action(), &text).await;
            Json(json!({
                "status": "success",
                "sectors_created": done.sectors_created,
                "sectors_existing": done.sectors_existing,
                "rooms_created": done.rooms_created,
            }))
            .into_response()
        }
        Ok(None) => refused(StatusCode::BAD_REQUEST, "Unknown department key", "unknown_department"),
        Err(e) => storage_error(sector, e),
    }
}

/// The two handlers of a sector (literal routes in app.rs, one pair per sector).
macro_rules! sector_handlers {
    ($($sector:ident => $get:ident, $apply:ident;)*) => {$(
        /// `GET /api/fleet/vertical-presets/<sector>/template?lang=xx`
        pub async fn $get(Query(params): Query<HashMap<String, String>>) -> Response {
            template_answer(Sector::$sector, &params)
        }

        /// `POST /api/fleet/vertical-presets/<sector>/apply`
        pub async fn $apply(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
            apply_answer(Sector::$sector, &ctx, peer, &headers, &body).await
        }
    )*};
}

sector_handlers! {
    Hospital => get_hospital, apply_hospital;
    Logistics => get_logistics, apply_logistics;
    Manufacturing => get_manufacturing, apply_manufacturing;
    Corporate => get_corporate, apply_corporate;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    /// The rules every template follows; returns the department count.
    fn check_template(sector: Sector) -> usize {
        validate(sector, sector.template()).unwrap_or_else(|e| panic!("{sector:?}: {e}"))
    }

    #[test]
    fn hospital_template_as_in_19b() {
        let t = Sector::Hospital.template();
        let area_keys: Vec<&str> = t.areas.iter().map(|a| a.key.as_str()).collect();
        assert_eq!(area_keys, db::AREAS, "the 7 areas, in display order");
        assert_eq!(t.sets, ["full", "clinic", "polyclinic"]);
        let departments = check_template(Sector::Hospital);
        assert!((28..=40).contains(&departments), "about 30 departments, got {departments}");
        for d in t.areas.iter().flat_map(|a| &a.departments) {
            assert!(d.sets.iter().any(|s| s == "full"), "the full hospital has every department: {}", d.key);
            assert!(!d.rooms.is_empty(), "{}", d.key);
        }
        assert!(t.equipment.len() >= 30, "the equipment catalogue, got {}", t.equipment.len());
        assert!(t.equipment.iter().all(|e| e.networked));
        // the stored area keys of the hospital are the bare keys of 19b
        assert_eq!(known_area("emergency"), Some("emergency"));
        assert_eq!(known_area("hospital:emergency"), None);
    }

    #[test]
    fn the_other_three_sectors() {
        for (sector, sets) in [
            (Sector::Logistics, ["distribution_centre", "small_warehouse", "cross_dock"]),
            (Sector::Manufacturing, ["factory", "workshop", "process_plant"]),
            (Sector::Corporate, ["office_building", "small_office", "campus"]),
        ] {
            let t = sector.template();
            assert_eq!(t.sets, sets, "{sector:?}");
            assert!((5..=8).contains(&t.areas.len()), "5-8 areas: {sector:?} {}", t.areas.len());
            let departments = check_template(sector);
            assert!((15..=30).contains(&departments), "15-30 departments: {sector:?} {departments}");
            assert!((15..=35).contains(&t.equipment.len()), "15-35 device types: {sector:?} {}", t.equipment.len());
            assert!(t.areas.iter().flat_map(|a| &a.departments).any(|d| !d.rooms.is_empty()), "rooms where a site has them: {sector:?}");
            for a in &t.areas {
                let stored = sector.stored_area(&a.key);
                assert_eq!(stored, format!("{}:{}", sector.key(), a.key));
                assert_eq!(known_area(&stored), Some(stored.as_str()));
                assert_eq!(known_area(&a.key), None, "a bare key of another sector is not an area: {}", a.key);
            }
        }
    }

    #[test]
    fn templates_do_not_share_departments() {
        // two templates applied on one install never fold departments into each other
        let mut keys = HashSet::new();
        let mut names: HashMap<&str, HashSet<String>> = HashMap::new();
        for sector in Sector::ALL {
            for d in sector.template().areas.iter().flat_map(|a| &a.departments) {
                assert!(keys.insert(d.key.to_uppercase()), "department code {} in two templates", d.key);
                for lang in LANGS {
                    assert!(names.entry(lang).or_default().insert(d.names.get(lang).to_lowercase()), "{lang}: {} in two templates", d.key);
                }
            }
        }
        // the same device type has the same key in every sector, with the same names
        let mut seen: HashMap<&str, &Names> = HashMap::new();
        for sector in Sector::ALL {
            for e in &sector.template().equipment {
                if let Some(other) = seen.insert(e.key.as_str(), &e.names) {
                    assert_eq!(other.all(), e.names.all(), "{} named the same in every sector", e.key);
                }
            }
        }
    }

    #[test]
    fn localized_names_and_languages() {
        assert_eq!(lang_of(Some("de-DE")), "de");
        assert_eq!(lang_of(Some("xx")), "en");
        assert_eq!(lang_of(None), "en");
        let de = localized(Sector::Hospital, "de");
        assert_eq!(de["areas"][2]["key"], "critical");
        assert_eq!(de["areas"][2]["departments"][0]["name"], "Intensivstation");
        assert_eq!(de["sets"], json!(["full", "clinic", "polyclinic"]));
        assert_eq!(localized(Sector::Hospital, "es")["areas"][0]["departments"][0]["name"], "Urgencias / Triaje");
        // the terms really used in each country, not literal translations
        let dept = |sector: Sector, lang: &str, key: &str| -> String {
            let t = localized(sector, lang);
            let all = t["areas"].as_array().unwrap().iter().flat_map(|a| a["departments"].as_array().unwrap().clone());
            all.into_iter().find(|d| d["key"] == key).unwrap()["name"].as_str().unwrap().to_string()
        };
        let equipment = |sector: Sector, lang: &str, key: &str| -> String {
            localized(sector, lang)["equipment"].as_array().unwrap().iter().find(|e| e["key"] == key).unwrap()["name"].as_str().unwrap().to_string()
        };
        assert_eq!(dept(Sector::Hospital, "de", "operating_rooms"), "Zentral-OP");
        assert_eq!(dept(Sector::Hospital, "fr", "icu"), "Réanimation");
        assert_eq!(dept(Sector::Hospital, "fr", "operating_rooms"), "Bloc opératoire");
        assert_eq!(dept(Sector::Hospital, "es", "operating_rooms"), "Quirófanos");
        assert_eq!(dept(Sector::Hospital, "en", "operating_rooms"), "Operating theatres");
        for (lang, key, name) in [
            ("de", "ventilator", "Beatmungsgerät"), ("de", "infusion_pump", "Infusionspumpe"), ("de", "patient_monitor", "Patientenmonitor"),
            ("fr", "ventilator", "Respirateur"), ("fr", "syringe_pump", "Pousse-seringue"), ("fr", "ct", "Scanner (TDM)"),
            ("es", "ventilator", "Respirador"), ("es", "infusion_pump", "Bomba de infusión"), ("en", "ventilator", "Ventilator"),
        ] {
            assert_eq!(equipment(Sector::Hospital, lang, key), name, "{lang} {key}");
        }
        assert!(equipment(Sector::Hospital, "es", "ct").starts_with("TAC"));
        for (sector, lang, key, name) in [
            (Sector::Logistics, "de", "goods_receiving", "Wareneingang"),
            (Sector::Logistics, "de", "picking", "Kommissionierung"),
            (Sector::Logistics, "fr", "goods_receiving", "Réception marchandises"),
            (Sector::Logistics, "es", "goods_receiving", "Recepción de mercancías"),
            (Sector::Manufacturing, "de", "control_room", "Leitwarte"),
            (Sector::Corporate, "es", "corporate_server_room", "Sala de servidores (CPD)"),
        ] {
            assert_eq!(dept(sector, lang, key), name, "{lang} {key}");
        }
        for (sector, lang, key, name) in [
            (Sector::Logistics, "de", "label_printer", "Etikettendrucker"),
            (Sector::Logistics, "de", "handheld_terminal", "Mobiles Datenerfassungsgerät (MDE)"),
            (Sector::Manufacturing, "fr", "plc", "Automate programmable (API)"),
            (Sector::Manufacturing, "es", "plc", "Autómata (PLC)"),
            (Sector::Manufacturing, "it", "hmi_panel", "Pannello operatore (HMI)"),
            (Sector::Corporate, "es", "ups", "SAI (sistema de alimentación ininterrumpida)"),
        ] {
            assert_eq!(equipment(sector, lang, key), name, "{lang} {key}");
        }
        assert!(equipment(Sector::Manufacturing, "de", "plc").starts_with("SPS"));
        // the served template uses the stored area keys, in the catalogue too
        let logistics = localized(Sector::Logistics, "en");
        assert_eq!(logistics["areas"][0]["key"], "logistics:inbound");
        let printer = logistics["equipment"].as_array().unwrap().iter().find(|e| e["key"] == "label_printer").unwrap();
        assert!(printer["areas"].as_array().unwrap().iter().all(|a| a.as_str().unwrap().starts_with("logistics:")));
        assert_eq!(logistics["sets"], json!(["distribution_centre", "small_warehouse", "cross_dock"]));
        // selection: unknown keys refused, template order kept, no key from another sector
        assert!(selected(Sector::Hospital.template(), &["icu".into(), "nope".into()]).is_none());
        assert!(selected(Sector::Logistics.template(), &["icu".into()]).is_none());
        let picked = selected(Sector::Hospital.template(), &["server_room".into(), "er".into()]).unwrap();
        assert_eq!(picked.iter().map(|(_, d)| d.key.as_str()).collect::<Vec<_>>(), ["er", "server_room"], "template order");
        assert_eq!(Sector::from_key("corporate"), Some(Sector::Corporate));
        assert_eq!(Sector::from_key("healthcare"), None);
    }
}
