// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! `get_structure` (departments `Settori_Aziendali` with their hospital area and rooms, and the
//! places and rooms of `structure`), `list_reports`, `get_report` (stored digests, `ai_digests` behind
//! `/api/digests`), `list_scan_history` (`lan_scan_history`, without the device list or who
//! started the scan) and `list_automation_log` (`automation_log`, without the payloads and who
//! decided).

use super::args::Args;
use super::db::{self, Table};
use super::super::registry::{ToolError, ToolResult};
use serde_json::{json, Map, Value};
use sqlx::SqlitePool;

/// Rows of each structure table `get_structure` reads at most (the answer says when cut).
const MAX_STRUCTURE_ROWS: i64 = 1500;
/// Characters of a report text at most (a weekly report is a few thousand).
pub const MAX_REPORT_CHARS: usize = 48_000;

fn id_of(row: &Map<String, Value>, key: &str) -> Option<i64> {
    row.get(key).and_then(Value::as_i64)
}

async fn capped(pool: &SqlitePool, sql: &str, truncated: &mut bool) -> Result<Vec<Map<String, Value>>, ToolError> {
    let mut rows = db::rows(pool, &format!("{sql} LIMIT {}", MAX_STRUCTURE_ROWS + 1), &[]).await?;
    if rows.len() as i64 > MAX_STRUCTURE_ROWS {
        rows.truncate(MAX_STRUCTURE_ROWS as usize);
        *truncated = true;
    }
    Ok(rows)
}

/// Puts each child under `children_key` of the parent whose `id` is the child's `parent_key`.
fn nest(parents: &mut [Map<String, Value>], children: Vec<Map<String, Value>>, parent_key: &str, children_key: &str) {
    for parent in parents.iter_mut() {
        parent.insert(children_key.into(), json!([]));
    }
    for mut child in children {
        let Some(parent_id) = child.remove(parent_key).and_then(|v| v.as_i64()) else { continue };
        if let Some(parent) = parents.iter_mut().find(|p| id_of(p, "id") == Some(parent_id)) {
            if let Some(Value::Array(list)) = parent.get_mut(children_key) {
                list.push(Value::Object(child));
            }
        }
    }
}

pub async fn get_structure(pool: &SqlitePool) -> ToolResult {
    let mut truncated = false;
    let sectors = Table::load(pool, "Settori_Aziendali", "s").await?;
    let mut departments = if sectors.exists() {
        let select = sectors.select(&[("ID", "id"), ("Nome", "name"), ("Codice", "code"), ("Tipo", "type"), ("area", "area"), ("facility_type", "facility_type")]);
        capped(pool, &format!("SELECT {select} FROM Settori_Aziendali s ORDER BY s.Nome COLLATE NOCASE, s.ID"), &mut truncated).await?
    } else {
        Vec::new()
    };
    let rooms = if Table::load(pool, "sector_rooms", "r").await?.exists() {
        capped(pool, "SELECT r.id AS id, r.sector_id AS sector_id, r.name AS name FROM sector_rooms r ORDER BY r.sector_id, r.sort, r.name, r.id", &mut truncated).await?
    } else {
        Vec::new()
    };
    nest(&mut departments, rooms, "sector_id", "rooms");

    let mut sites = Vec::new();
    let zones_table = Table::load(pool, "structure_zones", "z").await?;
    if Table::load(pool, "structure_sites", "x").await?.exists() && zones_table.exists() {
        // places and their rooms (session 4p); before the conversion the label comes from the older levels
        sites = capped(pool, "SELECT id, name FROM structure_sites ORDER BY name COLLATE NOCASE, id", &mut truncated).await?;
        let zones = if zones_table.has("site_id") {
            capped(pool, &format!("SELECT id, site_id, name, label, department FROM structure_zones ORDER BY site_id, {}", crate::structure::store::ROOM_ORDER), &mut truncated).await?
        } else {
            capped(
                pool,
                "SELECT z.id AS id, b.site_id AS site_id, z.name AS name, b.name || ' · ' || f.name AS label, z.department AS department FROM structure_zones z \
                 JOIN structure_floors f ON f.id = z.floor_id JOIN structure_buildings b ON b.id = f.building_id ORDER BY b.site_id, label COLLATE NOCASE, z.name COLLATE NOCASE, z.id",
                &mut truncated,
            )
            .await?
        };
        nest(&mut sites, zones, "site_id", "zones");
    }
    let objects = |rows: Vec<Map<String, Value>>| rows.into_iter().map(Value::Object).collect::<Vec<_>>();
    Ok(json!({
        "areas": crate::biomed::db::AREAS,
        "departments": objects(departments),
        "sites": objects(sites),
        "truncated": truncated,
    }))
}

pub const REPORT_KINDS: [&str; 2] = ["morning", "weekly"];
const REPORT_COLUMNS: &str = "id, kind, period_start, period_end, created_at, language";

pub async fn list_reports(pool: &SqlitePool, args: &Args<'_>) -> ToolResult {
    let (limit, offset) = (args.limit(), args.offset()?);
    if !Table::load(pool, "ai_digests", "d").await?.exists() {
        return Ok(db::page("reports", Vec::new(), limit, offset));
    }
    let kind = args.text("kind");
    let sql = format!("SELECT {REPORT_COLUMNS} FROM ai_digests WHERE (?1 IS NULL OR kind = ?1) ORDER BY period_start DESC, id DESC LIMIT ?2 OFFSET ?3");
    let rows = db::rows(pool, &sql, &[json!(kind), json!(limit + 1), json!(offset)]).await?;
    Ok(db::page("reports", rows.into_iter().map(Value::Object).collect(), limit, offset))
}

pub async fn get_report(pool: &SqlitePool, args: &Args<'_>) -> ToolResult {
    let id = args.int("id").ok_or(ToolError::NotFound)?;
    if !Table::load(pool, "ai_digests", "d").await?.exists() {
        return Err(ToolError::NotFound);
    }
    let sql = format!("SELECT {REPORT_COLUMNS}, text FROM ai_digests WHERE id = ?");
    let mut row = db::rows(pool, &sql, &[json!(id)]).await?.into_iter().next().ok_or(ToolError::NotFound)?;
    if let Some(Value::String(text)) = row.get_mut("text") {
        if text.chars().count() > MAX_REPORT_CHARS {
            *text = text.chars().take(MAX_REPORT_CHARS).collect();
        }
    }
    Ok(json!({ "report": row }))
}

const SCAN_COLUMNS: [(&str, &str); 10] = [
    ("id", "id"),
    ("timestamp", "at"),
    ("trigger_type", "trigger"),
    ("subnet", "subnet"),
    ("scan_mode", "mode"),
    ("total_hosts", "total_hosts"),
    ("new_hosts", "new_hosts"),
    ("registered_hosts", "registered_hosts"),
    ("protected_hosts", "protected_hosts"),
    ("duration_seconds", "duration_seconds"),
];

pub async fn list_scan_history(pool: &SqlitePool, args: &Args<'_>) -> ToolResult {
    let (limit, offset) = (args.limit(), args.offset()?);
    let t = Table::load(pool, "lan_scan_history", "h").await?;
    if !t.exists() {
        return Ok(db::page("scans", Vec::new(), limit, offset));
    }
    let sql = format!("SELECT {} FROM lan_scan_history h ORDER BY h.id DESC LIMIT ? OFFSET ?", t.select(&SCAN_COLUMNS));
    let rows = db::rows(pool, &sql, &[json!(limit + 1), json!(offset)]).await?;
    Ok(db::page("scans", rows.into_iter().map(Value::Object).collect(), limit, offset))
}

const LOG_COLUMNS: &str = "id, created_at, activity, action, target, level, status, reason, actor, decided_at, undone_at";

pub async fn list_automation_log(pool: &SqlitePool, args: &Args<'_>) -> ToolResult {
    let (limit, offset) = (args.limit(), args.offset()?);
    if !Table::load(pool, "automation_log", "l").await?.exists() {
        return Ok(db::page("entries", Vec::new(), limit, offset));
    }
    let sql = format!(
        "SELECT {LOG_COLUMNS} FROM automation_log WHERE (?1 IS NULL OR status = ?1) AND (?2 IS NULL OR activity = ?2) \
         ORDER BY id DESC LIMIT ?3 OFFSET ?4"
    );
    let binds = [json!(args.text("status")), json!(args.text("activity")), json!(limit + 1), json!(offset)];
    let rows = db::rows(pool, &sql, &binds).await?;
    Ok(db::page("entries", rows.into_iter().map(Value::Object).collect(), limit, offset))
}
