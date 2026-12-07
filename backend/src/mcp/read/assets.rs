// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! `list_iot_devices` (Omnia IoT, `iot_devices` behind `GET /api/iot/devices`; the Admin-only
//! advice is left out), `list_ot_assets` (`ot_assets`, `GET /api/ot/assets`) and
//! `list_biomedical_assets` (`biomed::store::list`, `GET /api/biomed/assets`).

use super::args::{like, Args};
use super::db::{self, Table};
use super::super::registry::ToolResult;
use crate::iot;
use serde_json::{json, Map, Value};
use sqlx::SqlitePool;
use std::collections::HashMap;

fn text(row: &Map<String, Value>, key: &str) -> String {
    row.get(key).and_then(Value::as_str).unwrap_or("").to_string()
}

fn marks(n: usize) -> String {
    vec!["?"; n].join(", ")
}

/// `{total, kev, critical, high}` per asset id of `kind` among `ids`.
async fn finding_counts(pool: &SqlitePool, kind: &str, ids: &[Value]) -> Result<HashMap<i64, Value>, super::super::registry::ToolError> {
    if ids.is_empty() || !Table::load(pool, "vuln_findings", "f").await?.exists() {
        return Ok(HashMap::new());
    }
    let sql = format!(
        "SELECT asset_id AS id, COUNT(*) AS total, COALESCE(SUM(kev != 0), 0) AS kev, COALESCE(SUM(severity = 'CRITICAL'), 0) AS critical, \
         COALESCE(SUM(severity = 'HIGH'), 0) AS high FROM vuln_findings WHERE asset_kind = ? AND asset_id IN ({}) GROUP BY asset_id",
        marks(ids.len())
    );
    let binds: Vec<Value> = std::iter::once(json!(kind)).chain(ids.iter().cloned()).collect();
    Ok(db::rows(pool, &sql, &binds)
        .await?
        .into_iter()
        .filter_map(|mut r| {
            let id = r.remove("id")?.as_i64()?;
            Some((id, Value::Object(r)))
        })
        .collect())
}

const NO_FINDINGS: fn() -> Value = || json!({ "total": 0, "kev": 0, "critical": 0, "high": 0 });

pub async fn list_iot_devices(pool: &SqlitePool, args: &Args<'_>) -> ToolResult {
    let (limit, offset) = (args.limit(), args.offset()?);
    if !iot::db::schema_present(pool).await.map_err(db::storage)? {
        return Ok(db::page("devices", Vec::new(), limit, offset));
    }
    let mut filters = String::new();
    let mut binds = Vec::new();
    if let Some(category) = args.text("category") {
        filters.push_str(" AND category = ?");
        binds.push(json!(category));
    }
    if let Some(is_iot) = args.flag("iot_only") {
        filters.push_str(if is_iot { " AND is_iot = 1" } else { "" });
    }
    binds.push(json!(limit + 1));
    binds.push(json!(offset));
    let sql = format!(
        "SELECT rowid AS id, mac, ip, category, vendor, model, firmware, confidence, is_iot, first_seen, last_classified, asset_id, \
         evidence_json FROM iot_devices WHERE 1=1{filters} ORDER BY is_iot DESC, category, ip, rowid LIMIT ? OFFSET ?"
    );
    let mut rows = db::rows(pool, &sql, &binds).await?;
    let macs: Vec<Value> = rows.iter().map(|r| json!(text(r, "mac"))).collect();
    let mut ports: HashMap<String, Vec<u16>> = HashMap::new();
    if !macs.is_empty() {
        let sql = format!("SELECT mac, key FROM iot_observations WHERE source = 'ports' AND value = 'open' AND mac IN ({})", marks(macs.len()));
        for row in db::rows(pool, &sql, &macs).await? {
            if let Some(port) = text(&row, "key").strip_prefix("port.").and_then(|p| p.parse().ok()) {
                ports.entry(text(&row, "mac")).or_default().push(port);
            }
        }
    }
    let ids: Vec<Value> = rows.iter().filter_map(|r| r.get("id").cloned()).collect();
    let mut findings = finding_counts(pool, iot::VULN_ASSET_KIND, &ids).await?;
    for row in &mut rows {
        let (category, vendor, model) = (text(row, "category"), text(row, "vendor"), text(row, "model"));
        let evidence = row.remove("evidence_json").and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default();
        let kind = iot::kinds::kind(&category, &vendor, &model, &evidence);
        row.insert("kind".into(), json!(kind));
        row.insert("sector".into(), json!(iot::kinds::sector(&category, kind)));
        row.insert("medical_kind".into(), json!(iot::classify::medical_kind(&category, &vendor, &model, &evidence)));
        let is_iot = row.get("is_iot").and_then(Value::as_i64).unwrap_or(0) != 0;
        row.insert("is_iot".into(), json!(is_iot));
        let mut open = ports.remove(&text(row, "mac")).unwrap_or_default();
        open.sort_unstable();
        row.insert("exposure".into(), json!(iot::policy::exposure(&open)));
        row.insert("open_ports".into(), json!(open));
        let id = row.get("id").and_then(Value::as_i64).unwrap_or(0);
        row.insert("vulnerabilities".into(), findings.remove(&id).unwrap_or_else(NO_FINDINGS));
    }
    Ok(db::page("devices", rows.into_iter().map(Value::Object).collect(), limit, offset))
}

const OT_COLUMNS: [(&str, &str); 15] = [
    ("id", "id"),
    ("ip", "ip"),
    ("mac", "mac"),
    ("protocols", "protocols"),
    ("role", "role"),
    ("name", "name"),
    ("brand", "brand"),
    ("model", "model"),
    ("firmware", "firmware"),
    ("notes", "notes"),
    ("source", "source"),
    ("confirmed", "confirmed"),
    ("bytes", "bytes"),
    ("first_seen", "first_seen"),
    ("last_seen", "last_seen"),
];

pub async fn list_ot_assets(pool: &SqlitePool, args: &Args<'_>) -> ToolResult {
    let (limit, offset) = (args.limit(), args.offset()?);
    let t = Table::load(pool, "ot_assets", "o").await?;
    if !t.exists() {
        return Ok(db::page("assets", Vec::new(), limit, offset));
    }
    let mut filters = String::new();
    let mut binds = Vec::new();
    if let Some(role) = args.text("role") {
        filters.push_str(" AND o.role = ?");
        binds.push(json!(role));
    }
    if let Some(search) = args.text("search") {
        filters.push_str(" AND (o.ip LIKE ? ESCAPE '\\' OR o.name LIKE ? ESCAPE '\\' OR o.brand LIKE ? ESCAPE '\\' OR o.model LIKE ? ESCAPE '\\')");
        binds.extend(std::iter::repeat_n(json!(like(search)), 4));
    }
    binds.push(json!(limit + 1));
    binds.push(json!(offset));
    let sql = format!("SELECT {} FROM ot_assets o WHERE 1=1{filters} ORDER BY o.role = 'device' DESC, o.ip, o.id LIMIT ? OFFSET ?", t.select(&OT_COLUMNS));
    let mut rows = db::rows(pool, &sql, &binds).await?;
    let ids: Vec<Value> = rows.iter().filter_map(|r| r.get("id").cloned()).collect();
    let mut findings = finding_counts(pool, crate::ot_vulns::KIND, &ids).await?;
    for row in &mut rows {
        let protocols: Vec<String> = text(row, "protocols").split(',').map(str::trim).filter(|p| !p.is_empty()).map(str::to_string).collect();
        row.insert("protocols".into(), json!(protocols));
        let confirmed = row.get("confirmed").and_then(Value::as_i64).unwrap_or(0) != 0;
        row.insert("confirmed".into(), json!(confirmed));
        let id = row.get("id").and_then(Value::as_i64).unwrap_or(0);
        row.insert("vulnerabilities".into(), findings.remove(&id).unwrap_or_else(NO_FINDINGS));
    }
    Ok(db::page("assets", rows.into_iter().map(Value::Object).collect(), limit, offset))
}

pub async fn list_biomedical_assets(pool: &SqlitePool, args: &Args<'_>) -> ToolResult {
    let (limit, offset) = (args.limit(), args.offset()?);
    let filters = crate::biomed::routes::store::Filters {
        q: args.text("search").unwrap_or_default().to_string(),
        status: args.text("status").map(str::to_string),
        ..Default::default()
    };
    // every location, as a token is not tied to one (see docs/MCP.md)
    let all = crate::biomed::routes::store::list(pool, &crate::scope::Scope::unrestricted(), &filters).await.map_err(db::storage)?;
    let start = usize::try_from(offset).unwrap_or(usize::MAX);
    let end = start.saturating_add(usize::try_from(limit).unwrap_or(0) + 1);
    let rows: Vec<Value> = all.into_iter().skip(start).take(end - start).collect();
    Ok(db::page("assets", rows, limit, offset))
}
