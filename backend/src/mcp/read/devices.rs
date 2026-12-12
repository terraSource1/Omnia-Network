// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! `omnia_overview`, `list_devices`, `get_device` and `network_status`: the hardware inventory
//! (`Asset_Hardware`, the tables behind `/api/it-assets/*`), with the room of `sector_rooms`, the
//! label of the IoT classifier (`iot_devices`) and the counts of open threats and findings.

use super::args::{like, Args};
use super::db::{self, Table};
use super::super::registry::{ToolError, ToolResult};
use crate::iot;
use serde_json::{json, Map, Value};
use sqlx::SqlitePool;
use std::collections::HashMap;

/// Disconnections `network_status` lists at most.
pub const MAX_DISCONNECTIONS: i64 = 100;
/// Devices `network_status` names as down at most (the count covers all of them).
const MAX_DOWN_LISTED: i64 = 100;

fn marks(n: usize) -> String {
    vec!["?"; n].join(", ")
}

fn text(row: &Map<String, Value>, key: &str) -> String {
    row.get(key).and_then(Value::as_str).unwrap_or("").to_string()
}

// ---------- overview ----------

pub async fn overview(pool: &SqlitePool) -> ToolResult {
    let hw = Table::load(pool, "Asset_Hardware", "a").await?;
    let devices = if hw.exists() && hw.has("Stato_Connessione") {
        let rows = db::rows(
            pool,
            "SELECT COUNT(*) AS total, COALESCE(SUM(a.Stato_Connessione = 'Connesso'), 0) AS online, \
             COALESCE(SUM(a.Stato_Connessione = 'Disconnesso'), 0) AS offline FROM Asset_Hardware a",
            &[],
        )
        .await?;
        Value::Object(rows.into_iter().next().unwrap_or_default())
    } else if hw.exists() {
        json!({ "total": db::count(pool, "SELECT COUNT(*) FROM Asset_Hardware", &[]).await?, "online": 0, "offline": 0 })
    } else {
        json!({ "total": 0, "online": 0, "offline": 0 })
    };

    let mut threats = json!({ "total": 0, "CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0 });
    if Table::load(pool, "Network_Threats", "t").await?.exists() {
        let rows = db::rows(pool, "SELECT COALESCE(severity, 'HIGH') AS severity, COUNT(*) AS n FROM Network_Threats WHERE status = 'active' GROUP BY 1", &[]).await?;
        let mut total = 0;
        for row in rows {
            let n = row.get("n").and_then(Value::as_i64).unwrap_or(0);
            total += n;
            let severity = text(&row, "severity").to_ascii_uppercase();
            if let Some(slot) = threats.get_mut(severity.as_str()) {
                *slot = json!(slot.as_i64().unwrap_or(0) + n);
            }
        }
        threats["total"] = json!(total);
    }

    let mut vulns = json!({ "total": 0, "kev": 0, "critical": 0, "high": 0 });
    if Table::load(pool, "vuln_findings", "f").await?.exists() {
        let rows = db::rows(
            pool,
            "SELECT COUNT(*) AS total, COALESCE(SUM(kev != 0), 0) AS kev, COALESCE(SUM(severity = 'CRITICAL'), 0) AS critical, \
             COALESCE(SUM(severity = 'HIGH'), 0) AS high FROM vuln_findings",
            &[],
        )
        .await?;
        vulns = Value::Object(rows.into_iter().next().unwrap_or_default());
    }
    // with no CVE list stored, "0 vulnerabilities" means "not checked", not "safe"
    vulns["cve_lists_downloaded"] = json!(crate::vuln::store::cve_lists_downloaded(pool).await);

    let awaiting = if Table::load(pool, "automation_log", "l").await?.exists() {
        // stale ones expire when the log is next read: never count them as waiting
        db::count(pool, "SELECT COUNT(*) FROM automation_log WHERE status = 'awaiting_confirmation' AND created_at >= ?", &[json!(crate::automation_log::open_since())]).await?
    } else {
        0
    };
    let last_scan: Value = if Table::load(pool, "lan_scan_history", "s").await?.has("timestamp") {
        db::rows(pool, "SELECT MAX(timestamp) AS at FROM lan_scan_history", &[]).await?.into_iter().next().and_then(|mut r| r.remove("at")).unwrap_or(Value::Null)
    } else {
        Value::Null
    };
    Ok(json!({
        "devices": devices,
        "open_threats": threats,
        "open_vulnerabilities": vulns,
        "requests_awaiting_approval": awaiting,
        "last_scan_at": last_scan,
    }))
}

// ---------- the inventory ----------

const DEVICE_COLUMNS: [(&str, &str); 9] = [
    ("ID", "id"),
    ("Nome", "name"),
    ("Tipo_Dispositivo", "type"),
    ("Reparto", "department"),
    ("IP_Address", "ip"),
    ("MAC_Address", "mac"),
    ("Stato_Connessione", "connection"),
    ("Stato_Manutenzione", "maintenance"),
    ("Ultimo_Ping", "last_ping"),
];
const DETAIL_COLUMNS: [(&str, &str); 9] = [
    ("Latenza_ms", "latency_ms"),
    ("Fallimenti_Ping", "failed_pings"),
    ("Porta_Servizio_Stato", "service_state"),
    ("Dettaglio_Servizio", "service_detail"),
    ("Conflitto_IP_Rilevato", "ip_conflict"),
    ("Conteggio_Disconnessioni", "disconnections"),
    ("Ultima_Disconnessione", "last_disconnection"),
    ("Note", "notes"),
    ("created_at", "created_at"),
];

/// The select list and joins of the inventory, the room included when Omnia stores rooms.
async fn device_query(pool: &SqlitePool, detail: bool) -> Result<Option<(String, &'static str)>, ToolError> {
    let hw = Table::load(pool, "Asset_Hardware", "a").await?;
    if !hw.exists() {
        return Ok(None);
    }
    let mut select = hw.select(&DEVICE_COLUMNS);
    if detail {
        select.push_str(", ");
        select.push_str(&hw.select(&DETAIL_COLUMNS));
    }
    let rooms = hw.has("room_id") && Table::load(pool, "sector_rooms", "r").await?.exists();
    if rooms {
        select.push_str(", r.name AS room");
        Ok(Some((select, " LEFT JOIN sector_rooms r ON r.id = a.room_id")))
    } else {
        select.push_str(", NULL AS room");
        Ok(Some((select, "")))
    }
}

/// Adds `status` (online/offline/unknown), the classifier's label and kind and the counts of open
/// threats and findings to each device row.
async fn enrich(pool: &SqlitePool, devices: &mut [Map<String, Value>]) -> Result<(), ToolError> {
    if devices.is_empty() {
        return Ok(());
    }
    let ids: Vec<Value> = devices.iter().filter_map(|d| d.get("id").cloned()).collect();
    let macs: Vec<Value> = devices.iter().map(|d| json!(text(d, "mac").to_uppercase())).collect();
    let ips: Vec<Value> = devices.iter().map(|d| json!(text(d, "ip"))).collect();

    // the classifier: by the link to the inventory row, else by MAC
    let mut classified: HashMap<i64, (i64, Value)> = HashMap::new();
    if iot::db::schema_present(pool).await.map_err(db::storage)? {
        let sql = format!(
            "SELECT rowid AS iot_id, UPPER(mac) AS mac, asset_id, category, vendor, model, confidence, evidence_json FROM iot_devices \
             WHERE asset_id IN ({}) OR UPPER(mac) IN ({})",
            marks(ids.len()),
            marks(macs.len())
        );
        let binds: Vec<Value> = ids.iter().chain(&macs).cloned().collect();
        for row in db::rows(pool, &sql, &binds).await? {
            let device = devices.iter().find(|d| {
                d.get("id") == row.get("asset_id") || (!text(d, "mac").is_empty() && text(d, "mac").to_uppercase() == text(&row, "mac"))
            });
            let Some(id) = device.and_then(|d| d.get("id")).and_then(Value::as_i64) else { continue };
            let (category, vendor, model) = (text(&row, "category"), text(&row, "vendor"), text(&row, "model"));
            let kind = iot::kinds::kind(&category, &vendor, &model, &text(&row, "evidence_json"));
            let label = json!({ "label": category, "kind": kind, "vendor": vendor, "model": model, "confidence": row.get("confidence") });
            classified.insert(id, (row.get("iot_id").and_then(Value::as_i64).unwrap_or(0), label));
        }
    }

    let threats = threat_counts(pool, &macs, &ips).await?;
    let vulns = vuln_counts(pool, &ids, &ips, &classified).await?;
    for device in devices.iter_mut() {
        let id = device.get("id").and_then(Value::as_i64).unwrap_or(0);
        let state = db::online_state(device.get("connection").and_then(Value::as_str));
        device.insert("status".into(), json!(state));
        let (mac, ip) = (text(device, "mac").to_uppercase(), text(device, "ip"));
        let open_threats: i64 = threats.iter().filter(|(t_mac, t_ip, _)| (!mac.is_empty() && *t_mac == mac) || (t_mac.is_empty() && !ip.is_empty() && *t_ip == ip)).map(|t| t.2).sum();
        device.insert("open_threats".into(), json!(open_threats));
        device.insert("open_vulnerabilities".into(), json!(vulns.get(&id).copied().unwrap_or(0)));
        device.insert("classifier".into(), classified.remove(&id).map_or(Value::Null, |(_, label)| label));
    }
    Ok(())
}

/// Active threats per (MAC, IP) of the listed devices.
async fn threat_counts(pool: &SqlitePool, macs: &[Value], ips: &[Value]) -> Result<Vec<(String, String, i64)>, ToolError> {
    if !Table::load(pool, "Network_Threats", "t").await?.exists() {
        return Ok(Vec::new());
    }
    let sql = format!(
        "SELECT UPPER(COALESCE(source_mac, '')) AS mac, COALESCE(source_ip, '') AS ip, COUNT(*) AS n FROM Network_Threats \
         WHERE status = 'active' AND (UPPER(source_mac) IN ({}) OR source_ip IN ({})) GROUP BY 1, 2",
        marks(macs.len()),
        marks(ips.len())
    );
    let binds: Vec<Value> = macs.iter().chain(ips).cloned().collect();
    Ok(db::rows(pool, &sql, &binds).await?.into_iter().map(|r| (text(&r, "mac"), text(&r, "ip"), r.get("n").and_then(Value::as_i64).unwrap_or(0))).collect())
}

/// Findings per inventory id: as an IoT device, as the networked device of a biomedical product,
/// as an OT asset at the same address.
async fn vuln_counts(pool: &SqlitePool, ids: &[Value], ips: &[Value], classified: &HashMap<i64, (i64, Value)>) -> Result<HashMap<i64, i64>, ToolError> {
    let mut out: HashMap<i64, i64> = HashMap::new();
    if !Table::load(pool, "vuln_findings", "f").await?.exists() {
        return Ok(out);
    }
    for (id, (iot_id, _)) in classified {
        let n = db::count(pool, "SELECT COUNT(*) FROM vuln_findings WHERE asset_kind = ? AND asset_id = ?", &[json!(iot::VULN_ASSET_KIND), json!(iot_id)]).await?;
        *out.entry(*id).or_default() += n;
    }
    if Table::load(pool, "biomed_assets", "b").await?.exists() {
        let sql = format!(
            "SELECT b.hardware_id AS id, COUNT(*) AS n FROM vuln_findings f JOIN biomed_assets b ON b.id = f.asset_id \
             WHERE f.asset_kind = 'biomed' AND b.hardware_id IN ({}) GROUP BY b.hardware_id",
            marks(ids.len())
        );
        for row in db::rows(pool, &sql, ids).await? {
            let (Some(id), Some(n)) = (row.get("id").and_then(Value::as_i64), row.get("n").and_then(Value::as_i64)) else { continue };
            *out.entry(id).or_default() += n;
        }
    }
    if Table::load(pool, "ot_assets", "o").await?.exists() {
        let sql = format!(
            "SELECT o.ip AS ip, COUNT(*) AS n FROM vuln_findings f JOIN ot_assets o ON o.id = f.asset_id \
             WHERE f.asset_kind = 'ot' AND o.ip IN ({}) GROUP BY o.ip",
            marks(ips.len())
        );
        for row in db::rows(pool, &sql, ips).await? {
            let n = row.get("n").and_then(Value::as_i64).unwrap_or(0);
            for (id, ip) in ids.iter().zip(ips) {
                if ip.as_str().is_some_and(|ip| !ip.is_empty() && Some(ip) == row.get("ip").and_then(Value::as_str)) {
                    *out.entry(id.as_i64().unwrap_or(0)).or_default() += n;
                }
            }
        }
    }
    Ok(out)
}

pub async fn list_devices(pool: &SqlitePool, args: &Args<'_>) -> ToolResult {
    let (limit, offset) = (args.limit(), args.offset()?);
    let Some((select, join)) = device_query(pool, false).await? else {
        return Ok(db::page("devices", Vec::new(), limit, offset));
    };
    let mut filters = String::new();
    let mut binds: Vec<Value> = Vec::new();
    if let Some(department) = args.text("department") {
        filters.push_str(" AND a.Reparto = ? COLLATE NOCASE");
        binds.push(json!(department));
    }
    match args.text("status") {
        Some("online") => filters.push_str(" AND a.Stato_Connessione = 'Connesso'"),
        Some("offline") => filters.push_str(" AND a.Stato_Connessione = 'Disconnesso'"),
        _ => {}
    }
    if let Some(search) = args.text("search") {
        filters.push_str(" AND (a.Nome LIKE ? ESCAPE '\\' OR a.IP_Address LIKE ? ESCAPE '\\' OR a.MAC_Address LIKE ? ESCAPE '\\' OR a.Tipo_Dispositivo LIKE ? ESCAPE '\\')");
        binds.extend(std::iter::repeat_n(json!(like(search)), 4));
    }
    binds.push(json!(limit + 1));
    binds.push(json!(offset));
    let sql = format!("SELECT {select} FROM Asset_Hardware a{join} WHERE 1=1{filters} ORDER BY a.Nome COLLATE NOCASE, a.ID LIMIT ? OFFSET ?");
    let mut devices = db::rows(pool, &sql, &binds).await?;
    enrich(pool, &mut devices).await?;
    Ok(db::page("devices", devices.into_iter().map(Value::Object).collect(), limit, offset))
}

/// The device given by `id`, `mac` or `ip` (exactly one).
pub async fn get_device(pool: &SqlitePool, args: &Args<'_>) -> ToolResult {
    let (column, value) = match (args.int("id"), args.text("mac"), args.text("ip")) {
        (Some(id), None, None) => ("a.ID = ?", json!(id)),
        (None, Some(mac), None) => {
            let mac = crate::device_triage::normalize_mac(mac).ok_or_else(|| ToolError::InvalidArgs("argument 'mac' is not valid".into()))?;
            ("UPPER(a.MAC_Address) = ?", json!(mac))
        }
        (None, None, Some(ip)) => {
            let ip: std::net::IpAddr = ip.parse().map_err(|_| ToolError::InvalidArgs("argument 'ip' is not valid".into()))?;
            ("a.IP_Address = ?", json!(ip.to_string()))
        }
        _ => return Err(ToolError::InvalidArgs("give exactly one of 'id', 'mac', 'ip'".into())),
    };
    let Some((select, join)) = device_query(pool, true).await? else {
        return Err(ToolError::NotFound);
    };
    let sql = format!("SELECT {select} FROM Asset_Hardware a{join} WHERE {column} ORDER BY a.ID LIMIT 1");
    let mut devices = db::rows(pool, &sql, &[value]).await?;
    if devices.is_empty() {
        return Err(ToolError::NotFound);
    }
    enrich(pool, &mut devices).await?;
    Ok(json!({ "device": devices.remove(0) }))
}

// ---------- network monitor ----------

pub async fn network_status(pool: &SqlitePool, args: &Args<'_>) -> ToolResult {
    let limit = args.int("disconnections").unwrap_or(20);
    let hw = Table::load(pool, "Asset_Hardware", "a").await?;
    let (mut up, mut down, mut unknown, mut down_devices) = (0, 0, 0, Vec::new());
    if hw.exists() && hw.has("Stato_Connessione") {
        let not_retired = if hw.has("Stato_Manutenzione") { " AND COALESCE(a.Stato_Manutenzione, '') != 'Dismesso'" } else { "" };
        let rows = db::rows(pool, &format!("SELECT a.Stato_Connessione AS state, COUNT(*) AS n FROM Asset_Hardware a WHERE 1=1{not_retired} GROUP BY 1"), &[]).await?;
        for row in rows {
            let n = row.get("n").and_then(Value::as_i64).unwrap_or(0);
            match db::online_state(row.get("state").and_then(Value::as_str)) {
                "online" => up += n,
                "offline" => down += n,
                _ => unknown += n,
            }
        }
        let select = hw.select(&[("ID", "id"), ("Nome", "name"), ("Reparto", "department"), ("IP_Address", "ip"), ("MAC_Address", "mac"), ("Ultima_Disconnessione", "since")]);
        let sql = format!("SELECT {select} FROM Asset_Hardware a WHERE a.Stato_Connessione = 'Disconnesso'{not_retired} ORDER BY a.Nome COLLATE NOCASE LIMIT ?");
        down_devices = db::rows(pool, &sql, &[json!(MAX_DOWN_LISTED)]).await?.into_iter().map(Value::Object).collect();
    }
    let log = Table::load(pool, "Log_Disconnessioni_Muletti", "l").await?;
    let disconnections: Vec<Value> = if log.exists() {
        let select = log.select(&[
            ("ID", "id"),
            ("Nome_Mezzo", "name"),
            ("Reparto_Corsia", "department"),
            ("IP_Address", "ip"),
            ("MAC_Address", "mac"),
            ("Nome_AP", "access_point"),
            ("Data_Disconnessione", "disconnected_at"),
            ("Durata_Online_Secondi", "online_seconds"),
            ("Causa_Rilevata", "cause"),
        ]);
        db::rows(pool, &format!("SELECT {select} FROM Log_Disconnessioni_Muletti l ORDER BY l.ID DESC LIMIT ?"), &[json!(limit)]).await?.into_iter().map(Value::Object).collect()
    } else {
        Vec::new()
    };
    Ok(json!({
        "devices_up": up,
        "devices_down": down,
        "devices_unknown": unknown,
        "down": down_devices,
        "recent_disconnections": disconnections,
    }))
}
