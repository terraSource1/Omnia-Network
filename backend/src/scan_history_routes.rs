// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! LAN scan history and its multi-platform exports (`/api/it-assets/scan-history*`),
//! ported from src/routers/it_assets.py.

use crate::auth_routes::detail;
use crate::context::AppContext;
use crate::db_json::row_to_object;
use crate::py_compat::{csv_row, float_repr, internal_server_error, py_str, truthy};
use crate::py_json;
use crate::validation::{parse_params, Field};
use axum::extract::{Path, Query, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Map, Value};
use std::collections::HashMap;

const DETAIL_COLUMNS: &str = "id, timestamp, trigger_type, triggered_by, subnet, scan_mode, total_hosts, new_hosts, \
                              registered_hosts, protected_hosts, duration_seconds, devices_json";
const LIST_COLUMNS: &str = "id, timestamp, trigger_type, triggered_by, subnet, scan_mode, total_hosts, new_hosts, \
                            registered_hosts, protected_hosts, duration_seconds";
const EXPORT_FORMATS: [&str; 6] = ["windows_csv", "windows_ps1", "linux_hosts", "linux_json", "macos_csv", "macos_json"];
const FORMAT_PATTERN: &str = "^(windows_csv|windows_ps1|linux_hosts|linux_json|macos_csv|macos_json)$";

fn unprocessable(kind: &str, loc: Value, msg: &str, input: &str) -> Response {
    let error = json!([{ "type": kind, "loc": loc, "msg": msg, "input": input }]);
    (StatusCode::UNPROCESSABLE_ENTITY, Json(json!({ "detail": error }))).into_response()
}

/// `scan_id: int` from the path.
fn scan_id(raw: &str) -> Result<i64, Response> {
    raw.parse().map_err(|_| unprocessable("int_parsing", json!(["path", "scan_id"]), "Input should be a valid integer, unable to parse string as an integer", raw))
}

/// `json.loads(devices_json)`, or `[]` when it is missing or broken.
fn devices(row: &mut Map<String, Value>) -> Value {
    row.remove("devices_json")
        .and_then(|v| v.as_str().and_then(|s| serde_json::from_str::<Value>(s).ok()))
        .unwrap_or_else(|| json!([]))
}

/// The scan with its devices and the two aliases the frontend reads.
fn with_devices(mut row: Map<String, Value>) -> Map<String, Value> {
    let list = devices(&mut row);
    let count = list.as_array().map_or(0, Vec::len);
    let total = row.get("total_hosts").cloned().unwrap_or(json!(count));
    let new = row.get("new_hosts").cloned().unwrap_or(json!(0));
    row.insert("devices".into(), list);
    row.insert("total_discovered".into(), total);
    row.insert("new_count".into(), new);
    row
}

async fn fetch_scan(ctx: &AppContext, id: i64) -> Result<Option<Map<String, Value>>, sqlx::Error> {
    let row = sqlx::query(&format!("SELECT {DETAIL_COLUMNS} FROM lan_scan_history WHERE id = ?;")).bind(id).fetch_optional(&ctx.pool).await?;
    Ok(row.as_ref().map(row_to_object))
}

pub async fn latest(State(ctx): State<AppContext>) -> Response {
    match sqlx::query(&format!("SELECT {DETAIL_COLUMNS} FROM lan_scan_history ORDER BY id DESC LIMIT 1;")).fetch_optional(&ctx.pool).await {
        Ok(Some(row)) => Json(json!({ "status": "success", "found": true, "scan": with_devices(row_to_object(&row)) })).into_response(),
        Ok(None) => Json(json!({ "status": "empty", "found": false, "message": "Nessuna scansione presente nella cronologia." })).into_response(),
        Err(_) => internal_server_error(),
    }
}

pub async fn list(State(ctx): State<AppContext>, Query(params): Query<HashMap<String, String>>) -> Response {
    // `offset` (session 9) pages further back; without it the answer is the old one
    let fields = [Field::int("limit").or("50").ge(1).le(200), Field::int("offset").or("null").nullable().ge(0).le(crate::paging::MAX_OFFSET)];
    let query = match parse_params(&params, &fields, "query") {
        Ok(q) => q,
        Err(response) => return response,
    };
    let offset = query["offset"].as_i64();
    let sql = format!("SELECT {LIST_COLUMNS} FROM lan_scan_history ORDER BY id DESC LIMIT ? OFFSET ?;");
    let limit = query["limit"].as_i64().unwrap_or(50);
    let Ok(rows) = sqlx::query(&sql).bind(limit).bind(offset.unwrap_or(0)).fetch_all(&ctx.pool).await else {
        return internal_server_error();
    };
    let total = match offset {
        Some(_) => match sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM lan_scan_history;").fetch_one(&ctx.pool).await {
            Ok(n) => Some(n),
            Err(_) => return internal_server_error(),
        },
        None => None,
    };
    let scans: Vec<Value> = rows
        .iter()
        .map(|row| {
            let mut d = row_to_object(row);
            let total = d.get("total_hosts").cloned().unwrap_or(json!(0));
            let new = d.get("new_hosts").cloned().unwrap_or(json!(0));
            d.insert("total_discovered".into(), total);
            d.insert("new_count".into(), new);
            Value::Object(d)
        })
        .collect();
    let mut body = json!({ "status": "success", "total_count": scans.len(), "scans": scans, "history": scans });
    if let Some(total) = total {
        body["total"] = json!(total);
        body["limit"] = json!(limit);
        body["offset"] = json!(offset);
    }
    Json(body).into_response()
}

pub async fn get_one(State(ctx): State<AppContext>, Path(raw): Path<String>) -> Response {
    let id = match scan_id(&raw) {
        Ok(id) => id,
        Err(response) => return response,
    };
    match fetch_scan(&ctx, id).await {
        Ok(Some(row)) => Json(json!({ "status": "success", "scan": with_devices(row) })).into_response(),
        Ok(None) => detail(StatusCode::NOT_FOUND, "Scansione non trovata."),
        Err(_) => internal_server_error(),
    }
}

pub async fn delete_one(State(ctx): State<AppContext>, Path(raw): Path<String>) -> Response {
    let id = match scan_id(&raw) {
        Ok(id) => id,
        Err(response) => return response,
    };
    match sqlx::query("DELETE FROM lan_scan_history WHERE id = ?;").bind(id).execute(&ctx.pool).await {
        Ok(_) => Json(json!({ "status": "success", "message": format!("Scansione #{id} eliminata.") })).into_response(),
        Err(_) => internal_server_error(),
    }
}

pub async fn clear(State(ctx): State<AppContext>) -> Response {
    match sqlx::query("DELETE FROM lan_scan_history;").execute(&ctx.pool).await {
        Ok(_) => Json(json!({ "status": "success", "message": "Cronologia scansioni azzerata con successo." })).into_response(),
        Err(_) => internal_server_error(),
    }
}

/// `d.get(a) or d.get(b)`
fn either(d: &Value, a: &str, b: &str) -> Value {
    match d.get(a) {
        Some(v) if truthy(v) => v.clone(),
        _ => d.get(b).cloned().unwrap_or(Value::Null),
    }
}

/// `d.get(key) or ""`
fn text_or_empty(d: &Value, key: &str) -> String {
    d.get(key).filter(|v| truthy(v)).map(py_str).unwrap_or_default()
}

fn flag(d: &Value, key: &str) -> bool {
    d.get(key).is_some_and(truthy)
}

/// What `csv.writer` writes for a JSON value (`str()` of the Python object).
fn cell(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::Bool(b) => if *b { "True" } else { "False" }.into(),
        Value::Number(n) => n.as_i64().map(|i| i.to_string()).unwrap_or_else(|| float_repr(n.as_f64().unwrap_or(0.0))),
        other => py_str(other),
    }
}

/// The key `json.dumps` writes for a dict key (None becomes "null").
fn json_key(v: &Value) -> String {
    match v {
        Value::Null => "null".into(),
        Value::Bool(b) => b.to_string(),
        other => cell(other),
    }
}

fn file(content: Vec<u8>, media: &str, name: String) -> Response {
    ([(header::CONTENT_TYPE, media.to_string()), (header::CONTENT_DISPOSITION, format!("attachment; filename={name}"))], content).into_response()
}

fn windows_csv(id: i64, ts: &str, clean_ts: &str, devices: &[Value]) -> Response {
    // one byte-order mark: Python wrote one by hand and encoded with utf-8-sig, giving two
    let mut out = String::from("\u{feff}");
    let header = ["Indirizzo IP", "Indirizzo MAC", "Hostname", "Produttore / Scheda", "Tipo Dispositivo", "Stato Registrazione", "Servizi Rilevati", "Data Scansione"];
    out.push_str(&csv_row(&header.map(String::from), ';'));
    for d in devices {
        let status = if flag(d, "is_registered") {
            "Registrato nel Sistema"
        } else if flag(d, "is_host_server") {
            "Host Omnia (Protetto)"
        } else if flag(d, "is_default_gateway") {
            "Gateway Rete (Protetto)"
        } else if flag(d, "is_manual_exception") {
            "In Eccezione"
        } else {
            "Nuovo Dispositivo"
        };
        let open = d.get("open_services").cloned().unwrap_or(json!({}));
        let mut services = Vec::new();
        if open.get("raw_printer_port_9100").is_some_and(truthy) {
            services.push("RAW 9100 (Printer)");
        }
        if open.get("web_management_port_80").is_some_and(truthy) {
            services.push("HTTP 80 (Web GUI)");
        }
        let row = [
            cell(&either(d, "ip", "ip_address")),
            cell(&either(d, "mac", "mac_address")),
            text_or_empty(d, "hostname"),
            text_or_empty(d, "vendor"),
            text_or_empty(d, "suggested_type"),
            status.to_string(),
            if services.is_empty() { "Nessun servizio standard".to_string() } else { services.join(", ") },
            ts.to_string(),
        ];
        out.push_str(&csv_row(&row, ';'));
    }
    file(out.into_bytes(), "text/csv; charset=utf-8", format!("omnia_lan_scan_{id}_{clean_ts}_windows.csv"))
}

fn windows_ps1(id: i64, ts: &str, subnet: &str, devices: &[Value]) -> Response {
    let rule = "# ==========================================================================";
    let mut lines = vec![
        rule.to_string(),
        "# Omnia-Network Scan Verification Script (Windows PowerShell)".to_string(),
        format!("# Generato il: {ts} | Subnet: {subnet}"),
        format!("{rule}\n"),
        "$ScannedHosts = @(".to_string(),
    ];
    for d in devices {
        let ip = py_str(&either(d, "ip", "ip_address"));
        let host = text_or_empty(d, "hostname").replace('\'', "");
        let mac = py_str(&either(d, "mac", "mac_address"));
        let vendor = text_or_empty(d, "vendor").replace('\'', "");
        lines.push(format!("    [PSCustomObject]@{{ IP = '{ip}'; Hostname = '{host}'; MAC = '{mac}'; Vendor = '{vendor}' }}"));
    }
    lines.extend(
        [
            ")\n",
            "Write-Host \"Verifica connettivita nodi LAN Omnia-Network...\" -ForegroundColor Cyan",
            "foreach ($h in $ScannedHosts) {",
            "    $ping = Test-Connection -ComputerName $h.IP -Count 1 -Quiet",
            "    if ($ping) {",
            "        Write-Host \"[ONLINE] $($h.IP) ($($h.Hostname)) - $($h.Vendor)\" -ForegroundColor Green",
            "    } else {",
            "        Write-Host \"[OFFLINE] $($h.IP) ($($h.Hostname))\" -ForegroundColor Red",
            "    }",
            "}\n",
        ]
        .map(String::from),
    );
    file(lines.join("\r\n").into_bytes(), "application/x-powershell; charset=utf-8", format!("verify_omnia_scan_{id}.ps1"))
}

fn linux_hosts(id: i64, ts: &str, subnet: &str, devices: &[Value]) -> Result<Response, ()> {
    let mut lines = vec![
        "# Omnia-Network LAN Discovery Mapping (/etc/hosts format)".to_string(),
        format!("# Generato il: {ts} | Subnet: {subnet}"),
        "# Indirizzo IP\t\tHostname\t\t# Dettagli Hardware & Data Rilevamento".to_string(),
    ];
    for d in devices {
        let ip = either(d, "ip", "ip_address");
        let host = match d.get("hostname").filter(|v| truthy(v)) {
            Some(h) => py_str(h),
            // Python calls ip.replace(): a device without an address fails the export
            None => format!("device-{}", ip.as_str().ok_or(())?.replace('.', "-")),
        };
        let mac = py_str(&either(d, "mac", "mac_address"));
        let vendor = d.get("vendor").filter(|v| truthy(v)).map(py_str).unwrap_or_else(|| "Unknown".into());
        lines.push(format!("{}\t\t{host}\t\t# MAC: {mac} | {vendor} | Data: {ts}", py_str(&ip)));
    }
    Ok(file(lines.join("\n").into_bytes(), "text/plain; charset=utf-8", format!("omnia_hosts_scan_{id}.txt")))
}

fn linux_json(id: i64, ts: &Value, subnet: &Value, devices: &[Value]) -> Response {
    let (mut hosts, mut hostvars) = (Vec::new(), Map::new());
    let (mut gateways, mut printers, mut workstations, mut unmanaged) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for d in devices {
        let ip = either(d, "ip", "ip_address");
        hosts.push(ip.clone());
        hostvars.insert(json_key(&ip), json!({
            "mac": either(d, "mac", "mac_address"),
            "hostname": d.get("hostname").cloned().unwrap_or(Value::Null),
            "vendor": d.get("vendor").cloned().unwrap_or(Value::Null),
            "suggested_type": d.get("suggested_type").cloned().unwrap_or(Value::Null),
        }));
        let kind = text_or_empty(d, "suggested_type").to_lowercase();
        if flag(d, "is_default_gateway") || kind.contains("router") || kind.contains("gateway") {
            gateways.push(ip);
        } else if kind.contains("stampante") || kind.contains("printer") {
            printers.push(ip);
        } else if kind.contains("pc") || kind.contains("terminal") {
            workstations.push(ip);
        } else {
            unmanaged.push(ip);
        }
    }
    let inventory = json!({
        "_meta": { "scan_id": id, "timestamp": ts, "subnet": subnet, "hostvars": hostvars },
        "all": { "hosts": hosts },
        "gateways": gateways, "printers": printers, "workstations": workstations, "unmanaged": unmanaged,
    });
    file(py_json::dumps_indent(&inventory).into_bytes(), "application/json; charset=utf-8", format!("ansible_inventory_scan_{id}.json"))
}

fn macos_csv(id: i64, ts: &str, devices: &[Value]) -> Response {
    let mut out = csv_row(&["IP Address", "MAC Address", "Hostname", "Vendor", "Device Type", "Status", "Timestamp"].map(String::from), ',');
    for d in devices {
        let row = [
            cell(&either(d, "ip", "ip_address")),
            cell(&either(d, "mac", "mac_address")),
            text_or_empty(d, "hostname"),
            text_or_empty(d, "vendor"),
            text_or_empty(d, "suggested_type"),
            if flag(d, "is_registered") { "Registered" } else { "New Device" }.to_string(),
            ts.to_string(),
        ];
        out.push_str(&csv_row(&row, ','));
    }
    file(out.into_bytes(), "text/csv; charset=utf-8", format!("omnia_scan_{id}_macos.csv"))
}

pub async fn export(State(ctx): State<AppContext>, Path(raw): Path<String>, Query(params): Query<HashMap<String, String>>) -> Response {
    let id = match scan_id(&raw) {
        Ok(id) => id,
        Err(response) => return response,
    };
    let format = params.get("format").cloned().unwrap_or_else(|| "windows_csv".into());
    if !EXPORT_FORMATS.contains(&format.as_str()) {
        return unprocessable("string_pattern_mismatch", json!(["query", "format"]), &format!("String should match pattern '{FORMAT_PATTERN}'"), &format);
    }
    let mut meta = match sqlx::query("SELECT id, timestamp, trigger_type, subnet, devices_json FROM lan_scan_history WHERE id = ?;").bind(id).fetch_optional(&ctx.pool).await {
        Ok(Some(row)) => row_to_object(&row),
        Ok(None) => return detail(StatusCode::NOT_FOUND, "Scansione non trovata."),
        Err(_) => return internal_server_error(),
    };
    let devices_value = devices(&mut meta);
    let devices: Vec<Value> = devices_value.as_array().cloned().unwrap_or_default();
    // Python calls .replace() on the timestamp and fails when it is missing
    let Some(ts) = meta["timestamp"].as_str().map(str::to_string) else { return internal_server_error() };
    let clean_ts = ts.replace(' ', "_").replace(':', "-");
    let subnet = py_str(&meta["subnet"]);
    match format.as_str() {
        "windows_csv" => windows_csv(id, &ts, &clean_ts, &devices),
        "windows_ps1" => windows_ps1(id, &ts, &subnet, &devices),
        "linux_hosts" => linux_hosts(id, &ts, &subnet, &devices).unwrap_or_else(|()| internal_server_error()),
        "linux_json" => linux_json(id, &meta["timestamp"], &meta["subnet"], &devices),
        "macos_csv" => macos_csv(id, &ts, &devices),
        _ => {
            let export = json!({ "omnia_network_scan_export": {
                "scan_id": id, "timestamp": meta["timestamp"], "subnet": meta["subnet"], "total_devices": devices.len(), "devices": devices_value,
            }});
            file(py_json::dumps_indent(&export).into_bytes(), "application/json; charset=utf-8", format!("omnia_scan_{id}_macos.json"))
        }
    }
}
