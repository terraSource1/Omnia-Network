// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! `list_threats`, `get_threat` (Threat centre, `Network_Threats` behind `/api/security/threats`)
//! and `list_vulnerabilities`, `get_vulnerability` (the findings of the local `vuln` engine for
//! endpoint agents, SNMP devices, IoT devices, OT assets and biomedical products, with KEV and the
//! CISA ICS advisories).

use super::args::Args;
use super::db::{self, Table};
use super::super::registry::{ToolError, ToolResult};
use serde_json::{json, Value};
use sqlx::SqlitePool;

pub const THREAT_STATUSES: [&str; 5] = ["active", "isolated", "resolved", "dismissed", "any"];
pub const SEVERITIES: [&str; 5] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
/// `vuln_findings.asset_kind`: endpoint agents, SNMP devices, IoT, OT, biomedical products.
pub const ASSET_KINDS: [&str; 5] = ["agent", "snmp", "iot", "ot", "biomed"];
/// Assets `get_vulnerability` lists at most.
const MAX_AFFECTED: i64 = 100;
const SEVERITY_RANK: &str = "CASE f.severity WHEN 'CRITICAL' THEN 4 WHEN 'HIGH' THEN 3 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 1 ELSE 0 END";

const THREAT_COLUMNS: [(&str, &str); 12] = [
    ("id", "id"),
    ("threat_type", "type"),
    ("severity", "severity"),
    ("status", "status"),
    ("source_ip", "ip"),
    ("source_mac", "mac"),
    ("hostname", "hostname"),
    ("vendor", "vendor"),
    ("switch_port", "switch_port"),
    ("defense_action", "defense_action"),
    ("created_at", "created_at"),
    ("updated_at", "updated_at"),
];

fn with_attack(mut row: serde_json::Map<String, Value>) -> Value {
    let kind = row.get("type").and_then(Value::as_str).unwrap_or("").to_string();
    row.insert("attack".into(), crate::mitre::attack_technique(&kind));
    // "Unbekannt" (or any stored "unknown") says nothing: no vendor, as for Omnia's own threats
    let unknown = row.get("vendor").and_then(Value::as_str).is_some_and(|v| matches!(&*crate::stored_text::english(v.trim()), "" | "Unknown" | "Unknown vendor"));
    if unknown {
        row.insert("vendor".into(), Value::Null);
    }
    Value::Object(row)
}

pub async fn list_threats(pool: &SqlitePool, args: &Args<'_>) -> ToolResult {
    let (limit, offset) = (args.limit(), args.offset()?);
    let t = Table::load(pool, "Network_Threats", "t").await?;
    if !t.exists() {
        return Ok(db::page("threats", Vec::new(), limit, offset));
    }
    let mut filters = String::new();
    let mut binds = Vec::new();
    match args.text("status").unwrap_or("active") {
        "any" => {}
        status => {
            filters.push_str(" AND t.status = ?");
            binds.push(json!(status));
        }
    }
    if let Some(severity) = args.text("severity") {
        filters.push_str(" AND UPPER(t.severity) = ?");
        binds.push(json!(severity));
    }
    if let Some(kind) = args.text("type") {
        filters.push_str(" AND t.threat_type = ?");
        binds.push(json!(kind));
    }
    if let Some(ip) = args.text("ip") {
        filters.push_str(" AND t.source_ip = ?");
        binds.push(json!(ip));
    }
    binds.push(json!(limit + 1));
    binds.push(json!(offset));
    let sql = format!("SELECT {} FROM Network_Threats t WHERE 1=1{filters} ORDER BY t.id DESC LIMIT ? OFFSET ?", t.select(&THREAT_COLUMNS));
    let rows = db::rows(pool, &sql, &binds).await?;
    Ok(db::page("threats", rows.into_iter().map(with_attack).collect(), limit, offset))
}

pub async fn get_threat(pool: &SqlitePool, args: &Args<'_>) -> ToolResult {
    let id = args.int("id").ok_or(ToolError::NotFound)?;
    let t = Table::load(pool, "Network_Threats", "t").await?;
    if !t.exists() {
        return Err(ToolError::NotFound);
    }
    let sql = format!("SELECT {}, {} FROM Network_Threats t WHERE t.id = ?", t.select(&THREAT_COLUMNS), t.col("details", "details"));
    let row = db::rows(pool, &sql, &[json!(id)]).await?.into_iter().next().ok_or(ToolError::NotFound)?;
    Ok(json!({ "threat": with_attack(row) }))
}

/// `(SELECT ...)` of the CISA advisory ids of `f.cve_id`, or `NULL` while none was imported.
async fn advisories_column(pool: &SqlitePool) -> Result<&'static str, ToolError> {
    Ok(if Table::load(pool, "vuln_cisa_advisory_cves", "c").await?.exists() {
        "(SELECT GROUP_CONCAT(advisory_id, ',') FROM vuln_cisa_advisory_cves WHERE cve_id = f.cve_id) AS cisa_advisories"
    } else {
        "NULL AS cisa_advisories"
    })
}

fn split_advisories(mut row: serde_json::Map<String, Value>) -> Value {
    let ids: Vec<String> = row.get("cisa_advisories").and_then(Value::as_str).map(|s| s.split(',').map(str::to_string).collect()).unwrap_or_default();
    row.insert("cisa_advisories".into(), json!(ids));
    let kev = row.get("kev").and_then(Value::as_i64).unwrap_or(0) != 0;
    row.insert("kev".into(), json!(kev));
    Value::Object(row)
}

const FINDING_COLUMNS: &str = "f.cve_id AS cve_id, f.severity AS severity, f.cvss AS cvss, f.kev AS kev, f.asset_kind AS asset_kind, \
     f.asset_id AS asset_id, va.name AS asset, f.product AS product, f.version AS version, f.fixed AS fixed_version, \
     datetime(f.found_at, 'unixepoch') AS found_at";

/// `vuln_assets` exists with the findings (same `ensure_tables`); joined for the asset name.
const FINDING_JOIN: &str = "LEFT JOIN vuln_assets va ON va.asset_kind = f.asset_kind AND va.asset_id = f.asset_id";

pub async fn list_vulnerabilities(pool: &SqlitePool, args: &Args<'_>) -> ToolResult {
    let (limit, offset) = (args.limit(), args.offset()?);
    if !Table::load(pool, "vuln_findings", "f").await?.exists() {
        return Ok(db::page("vulnerabilities", Vec::new(), limit, offset));
    }
    let mut filters = String::new();
    let mut binds = Vec::new();
    if let Some(severity) = args.text("severity") {
        filters.push_str(" AND f.severity = ?");
        binds.push(json!(severity));
    }
    if let Some(kev) = args.flag("kev") {
        filters.push_str(if kev { " AND f.kev != 0" } else { " AND f.kev = 0" });
    }
    if let Some(kind) = args.text("asset_kind") {
        filters.push_str(" AND f.asset_kind = ?");
        binds.push(json!(kind));
    }
    if let Some(cve) = args.text("cve_id") {
        filters.push_str(" AND f.cve_id = ? COLLATE NOCASE");
        binds.push(json!(cve));
    }
    binds.push(json!(limit + 1));
    binds.push(json!(offset));
    let sql = format!(
        "SELECT {FINDING_COLUMNS}, {} FROM vuln_findings f {FINDING_JOIN} WHERE 1=1{filters} \
         ORDER BY f.kev DESC, {SEVERITY_RANK} DESC, f.cvss DESC, f.cve_id, f.asset_kind, f.asset_id LIMIT ? OFFSET ?",
        advisories_column(pool).await?
    );
    let rows = db::rows(pool, &sql, &binds).await?;
    Ok(db::page("vulnerabilities", rows.into_iter().map(split_advisories).collect(), limit, offset))
}

/// A CVE: its record, KEV entry, CISA advisories and the assets it was found on.
pub async fn get_vulnerability(pool: &SqlitePool, args: &Args<'_>) -> ToolResult {
    let cve = args.text("cve_id").ok_or(ToolError::NotFound)?.to_ascii_uppercase();
    let findings = Table::load(pool, "vuln_findings", "f").await?;
    let cves = Table::load(pool, "vuln_cves", "c").await?;
    let record = if cves.exists() {
        let select = cves.select(&[("id", "cve_id"), ("severity", "severity"), ("cvss", "cvss"), ("published", "published"), ("summary", "summary")]);
        db::rows(pool, &format!("SELECT {select} FROM vuln_cves c WHERE c.id = ?"), &[json!(cve)]).await?.into_iter().next()
    } else {
        None
    };
    let affected: Vec<Value> = if findings.exists() {
        let sql = format!("SELECT {FINDING_COLUMNS} FROM vuln_findings f {FINDING_JOIN} WHERE f.cve_id = ? ORDER BY f.asset_kind, f.asset_id LIMIT ?");
        db::rows(pool, &sql, &[json!(cve), json!(MAX_AFFECTED)]).await?.into_iter().map(split_advisories).collect()
    } else {
        Vec::new()
    };
    if record.is_none() && affected.is_empty() {
        return Err(ToolError::NotFound);
    }
    let kev_table = Table::load(pool, "vuln_kev", "k").await?;
    let kev = if kev_table.exists() {
        let select = kev_table.select(&[("vendor", "vendor"), ("product", "product"), ("name", "name"), ("date_added", "date_added"), ("due_date", "due_date"), ("ransomware", "ransomware")]);
        db::rows(pool, &format!("SELECT {select} FROM vuln_kev k WHERE k.cve_id = ?"), &[json!(cve)]).await?.into_iter().next().map(Value::Object)
    } else {
        None
    };
    let advisories: Vec<Value> = if Table::load(pool, "vuln_cisa_advisory_cves", "x").await?.exists() && Table::load(pool, "vuln_cisa_advisories", "a").await?.exists() {
        let sql = "SELECT a.id AS id, a.title AS title, a.published AS published FROM vuln_cisa_advisory_cves x \
                   JOIN vuln_cisa_advisories a ON a.id = x.advisory_id WHERE x.cve_id = ? ORDER BY a.published DESC, a.id LIMIT 20";
        db::rows(pool, sql, &[json!(cve)]).await?.into_iter().map(Value::Object).collect()
    } else {
        Vec::new()
    };
    Ok(json!({
        "cve_id": cve,
        "record": record.map(Value::Object),
        "kev": kev,
        "cisa_advisories": advisories,
        "affected_assets": affected,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn an_unknown_vendor_is_left_out() {
        for stored in ["Unbekannt", "Unbekannter Hersteller", "sconosciuto", ""] {
            let row = json!({ "type": "SERVER_OFFLINE", "vendor": stored }).as_object().unwrap().clone();
            assert_eq!(with_attack(row)["vendor"], Value::Null, "{stored}");
        }
        let row = json!({ "type": "UNAUTHORIZED_DEVICE", "vendor": "Apple" }).as_object().unwrap().clone();
        assert_eq!(with_attack(row)["vendor"], "Apple");
    }
}
