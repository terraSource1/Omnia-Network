// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Vertical facility presets, batch onboarding, IP fingerprinting and CSV import/export of
//! assets (`/api/fleet/vertical-presets*`, `/api/fleet/assets/*`), ported from
//! src/routers/it_assets.py and src/core/vertical_presets.py. The preset data is generated
//! from Python (`generated_tables::VERTICAL_PRESETS_JSON`).

use crate::auth_routes::{detail, sanitize};
use crate::context::AppContext;
use crate::generated_tables::VERTICAL_PRESETS_JSON;
use crate::it_assets_routes::{out_of_scope_device, reached_in};
use crate::py_compat::{csv_row, internal_server_error, py_str, validate_ipv4, validate_mac};
use crate::scope::Scope;
use crate::py_csv;
use crate::validation::{parse_body, required, text};
use axum::extract::{Multipart, Query, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::sync::LazyLock;

const MAX_BATCH: i64 = 254;
/// Rows one CSV import may hold (s20t M7): a site's inventory fits, a file of 100 000 rows does not.
const MAX_IMPORT_ROWS: usize = 5000;
/// The tenant form field is read up to this size, never buffered whole.
const MAX_TENANT_BYTES: usize = 256;
const DEFAULT_CSV_HEADERS: [&str; 6] = ["Nome", "Tipo_Dispositivo", "Reparto", "IP_Address", "MAC_Address", "Note"];

static PRESETS: LazyLock<Map<String, Value>> =
    LazyLock::new(|| serde_json::from_str(VERTICAL_PRESETS_JSON).expect("generated presets are valid JSON"));

/// `get_available_presets`
pub async fn list_presets() -> Response {
    let presets: Vec<Value> = PRESETS
        .values()
        .map(|v| {
            let or = |key: &str, fallback: &str| v.get(key).cloned().unwrap_or_else(|| v[fallback].clone());
            let list = |key: &str| v.get(key).cloned().unwrap_or_else(|| json!([]));
            json!({
                "id": v["id"], "name": v["name"], "name_de": v["name_de"], "name_en": v["name_en"], "icon": v["icon"],
                "compliance": v["compliance"], "compliance_de": or("compliance_de", "compliance"),
                "description": v["description"], "description_de": or("description_de", "description"),
                "sectors_count": v["sectors"].as_array().map_or(0, Vec::len), "sectors": v["sectors"],
                "device_types": list("device_types"), "special_fields": list("special_fields"),
                "csv_sample_headers": list("csv_sample_headers"),
            })
        })
        .collect();
    Json(json!({ "status": "success", "presets": presets })).into_response()
}

/// Python's `repr()` of the preset names list.
fn preset_names() -> String {
    format!("[{}]", PRESETS.keys().map(|k| format!("'{k}'")).collect::<Vec<_>>().join(", "))
}

/// `apply_vertical_preset`: missing sectors and departments are added, never duplicated.
pub async fn apply_preset(State(ctx): State<AppContext>, body: axum::body::Bytes) -> Response {
    let p = match parse_body(&body, &[required("preset_id"), required("tenant_id").or("\"default\"").nullable()]) {
        Ok(p) => p,
        Err(response) => return response,
    };
    let preset_id = text(&p, "preset_id");
    let Some(preset) = PRESETS.get(&preset_id) else {
        return detail(StatusCode::BAD_REQUEST, format!("Preset '{preset_id}' non valido. Valori ammessi: {}", preset_names()));
    };
    let tenant = p["tenant_id"].clone();
    let Ok(mut tx) = ctx.pool.begin().await else { return internal_server_error() };
    let mut inserted = Vec::new();
    for s in preset["sectors"].as_array().cloned().unwrap_or_default() {
        // an ignored INSERT (the name exists already) creates nothing and is not counted
        let added = async {
            let done = sqlx::query("INSERT OR IGNORE INTO Settori_Aziendali (Nome, Codice, Tipo, Descrizione, Icona, tenant_id, facility_type) VALUES (?, ?, ?, ?, ?, ?, ?);")
                .bind(s["Nome"].as_str()).bind(s["Codice"].as_str()).bind(s["Tipo"].as_str()).bind(s["Descrizione"].as_str()).bind(s["Icona"].as_str())
                .bind(tenant.as_str()).bind(&preset_id)
                .execute(&mut *tx)
                .await?;
            sqlx::query("INSERT OR IGNORE INTO departments (name) VALUES (?);").bind(s["Nome"].as_str()).execute(&mut *tx).await?;
            Ok::<u64, sqlx::Error>(done.rows_affected())
        }
        .await;
        if matches!(added, Ok(n) if n > 0) {
            inserted.push(s["Nome"].clone());
        }
    }
    let _ = sqlx::query("INSERT INTO system_settings (key, value) VALUES ('facility_type', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value;")
        .bind(&preset_id)
        .execute(&mut *tx)
        .await;
    if tx.commit().await.is_err() {
        return internal_server_error();
    }
    Json(json!({
        "status": "success", "applied_preset": preset_id, "facility_name": preset["name"], "compliance": preset["compliance"],
        "sectors_created": inserted, "total_sectors": inserted.len(),
    }))
    .into_response()
}

/// `int(text)` as Python reads an octet, with its error message.
fn py_int(text: &str) -> Result<i64, String> {
    text.trim().replace('_', "").parse().map_err(|_| format!("invalid literal for int() with base 10: '{text}'"))
}

/// `f"{n:02X}"`, sign first like Python.
fn hex2(n: i64) -> String {
    if n < 0 { format!("-{:X}", -n) } else { format!("{n:02X}") }
}

/// `batch_create_assets`: one asset per address of a /24 range, synthetic MAC addresses.
pub async fn batch_create(State(ctx): State<AppContext>, scope: Scope, body: axum::body::Bytes) -> Response {
    let fields = [
        required("ip_start"), required("ip_end"), required("name_prefix"), required("device_type"), required("reparto"),
        required("tenant_id").or("\"default\"").nullable(), required("facility_type").or("\"corporate\"").nullable(),
    ];
    let p = match parse_body(&body, &fields) {
        Ok(p) => p,
        Err(response) => return response,
    };
    let start: Vec<String> = text(&p, "ip_start").trim().split('.').map(str::to_string).collect();
    let end: Vec<String> = text(&p, "ip_end").trim().split('.').map(str::to_string).collect();
    if start.len() != 4 || end.len() != 4 || start[..3] != end[..3] {
        return detail(StatusCode::BAD_REQUEST, "Gli IP di inizio e fine devono appartenere alla stessa subnet /24.");
    }
    let (mut first, mut last) = match (py_int(&start[3]), py_int(&end[3])) {
        (Ok(a), Ok(b)) => (a, b),
        (Err(e), _) | (_, Err(e)) => return detail(StatusCode::BAD_REQUEST, e),
    };
    if first > last {
        std::mem::swap(&mut first, &mut last);
    }
    if last - first + 1 > MAX_BATCH {
        return detail(StatusCode::BAD_REQUEST, "Il range massimo consentito per singola operazione è di 254 apparati.");
    }
    let prefix = start[..3].join(".");
    // the endpoint passes `tenant_id or "default"` and `facility_type or "corporate"`
    let tenant = p["tenant_id"].as_str().filter(|t| !t.is_empty()).unwrap_or("default").to_string();
    let facility = p["facility_type"].as_str().filter(|f| !f.is_empty()).unwrap_or("corporate").to_string();
    let Ok(mut tx) = ctx.pool.begin().await else { return internal_server_error() };
    let (mut created, mut skipped) = (Vec::new(), Vec::new());
    for (idx, host) in (first..=last).enumerate() {
        let idx = idx as i64 + 1;
        let ip = format!("{prefix}.{host}");
        let mac = format!("02:AA:{}:{:02X}:{:02X}:{:02X}", hex2(host), idx % 250, first.rem_euclid(250), last.rem_euclid(250));
        let name = format!("{}{idx:02}", text(&p, "name_prefix"));
        let exists = sqlx::query("SELECT ID FROM Asset_Hardware WHERE IP_Address = ?;").bind(&ip).fetch_optional(&mut *tx).await;
        match exists {
            Ok(Some(_)) => {
                skipped.push(json!(ip));
                continue;
            }
            Ok(None) => {}
            Err(e) => return detail(StatusCode::INTERNAL_SERVER_ERROR, crate::backup_routes::sqlite_text(e)),
        }
        let inserted = sqlx::query(
            "INSERT INTO Asset_Hardware (Nome, Tipo_Dispositivo, Reparto, MAC_Address, IP_Address, Stato_Manutenzione, Stato_Connessione, tenant_id) \
             VALUES (?, ?, ?, ?, ?, 'Operativo', 'Connesso', ?);",
        )
        .bind(&name).bind(text(&p, "device_type")).bind(text(&p, "reparto")).bind(&mac).bind(&ip).bind(&tenant)
        .execute(&mut *tx)
        .await;
        let id = match inserted {
            Ok(done) => done.last_insert_rowid(),
            Err(_) => {
                skipped.push(json!(ip));
                continue;
            }
        };
        // a restricted scope creates devices only in its own site and department (s20t M7): the
        // whole batch shares one department, so one device outside it refuses the batch
        match reached_in(&mut tx, &scope, id).await {
            Ok(true) => created.push(json!({ "ip": ip, "nome": name, "mac": mac })),
            Ok(false) => return out_of_scope_device(),
            Err(e) => return detail(StatusCode::INTERNAL_SERVER_ERROR, crate::backup_routes::sqlite_text(e)),
        }
    }
    if tx.commit().await.is_err() {
        return internal_server_error();
    }
    Json(json!({
        "status": "success", "created_count": created.len(), "skipped_count": skipped.len(), "created_assets": created,
        "reparto": text(&p, "reparto"), "facility_type": facility,
    }))
    .into_response()
}

/// `POST /api/fleet/assets/fingerprint-ip`: what Omnia's fixed recognition rules know about the
/// device at this address (session 19e), with their confidence and the evidence they used, or
/// "not recognised". No port is opened: the answer comes from what the IoT classifier already
/// stored (probe answers, the OUI and hostname of the last LAN scan, the SNMP identity). The old
/// fixed table ("port 502 = PLC Siemens, 98%") is gone: an open port says little about a device,
/// and the percentages were invented.
pub async fn fingerprint_ip(State(ctx): State<AppContext>, body: axum::body::Bytes) -> Response {
    let p = match parse_body(&body, &[required("ip")]) {
        Ok(p) => p,
        Err(response) => return response,
    };
    let ip = text(&p, "ip").trim().to_string();
    let target = { let host = ip.clone(); tokio::task::spawn_blocking(move || crate::network_audit::resolve_ipv4(&host)).await.ok().and_then(Result::ok) };
    // no port check inside a sensitive (medical or industrial) network (sessions 19b, 19e)
    if let Some(addr) = target {
        if crate::sensitive_networks::load(&ctx.pool).await.contains(&addr.to_string()) {
            let body = json!({ "detail": "The address is in a sensitive network: Omnia does not probe its ports.", "code": "sensitive_network" });
            return (StatusCode::CONFLICT, Json(body)).into_response();
        }
    }
    let found = match target {
        Some(addr) => crate::iot::classify::recognised_at(&ctx.pool, &addr.to_string()).await,
        None => None,
    };
    let Some(r) = found else {
        return Json(json!({ "ip": ip, "recognised": false, "category": "unknown", "kind": null, "sector": null, "vendor": "", "model": "", "confidence": 0, "evidence": [] })).into_response();
    };
    Json(json!({
        "ip": ip, "recognised": true, "category": r.category, "kind": r.kind, "sector": r.sector, "vendor": r.vendor, "model": r.model,
        "confidence": r.confidence, "evidence": r.evidence,
    }))
    .into_response()
}

/// `str()` of a CSV cell taken from the preset data.
fn cell(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::Bool(b) => if *b { "True" } else { "False" }.into(),
        other => py_str(other),
    }
}

/// `generate_sample_csv`, as a download.
pub async fn template_csv(Query(params): Query<HashMap<String, String>>) -> Response {
    let preset_id = params.get("preset_id").cloned().unwrap_or_else(|| "corporate".into());
    let preset = PRESETS.get(&preset_id).unwrap_or(&PRESETS["corporate"]);
    let headers: Vec<String> = match preset.get("csv_sample_headers").and_then(Value::as_array) {
        Some(h) => h.iter().map(cell).collect(),
        None => DEFAULT_CSV_HEADERS.map(String::from).to_vec(),
    };
    let mut out = csv_row(&headers, ',');
    for row in preset.get("csv_sample_rows").and_then(Value::as_array).cloned().unwrap_or_default() {
        let cells: Vec<String> = row.as_array().map(|r| r.iter().map(cell).collect()).unwrap_or_default();
        out.push_str(&csv_row(&cells, ','));
    }
    let disposition = format!("attachment; filename=template_omnia_{preset_id}.csv");
    match axum::http::HeaderValue::from_str(&disposition) {
        Ok(value) => ([(header::CONTENT_TYPE, axum::http::HeaderValue::from_static("text/csv; charset=utf-8")), (header::CONTENT_DISPOSITION, value)], out).into_response(),
        Err(_) => internal_server_error(),
    }
}

/// `(row.get(a) or row.get(b) or ... or default).strip()`
fn first_of(row: &[(String, Option<String>)], keys: &[&str], default: &str) -> String {
    keys.iter().filter_map(|k| py_csv::get(row, k)).find(|v| !v.is_empty()).unwrap_or(default).trim().to_string()
}

/// `bytes.decode("utf-8-sig", errors="ignore")`
fn decode_ignoring(bytes: &[u8]) -> String {
    let body = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    let mut out = String::new();
    for chunk in body.utf8_chunks() {
        out.push_str(chunk.valid());
    }
    out
}

/// One imported row: written when the scope reaches the device it updates and the device it
/// leaves (s20t M7). False: nothing of the row is kept.
async fn import_row(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    scope: &Scope,
    row: &ImportRow,
    tenant: &str,
) -> Result<bool, sqlx::Error> {
    let ImportRow { name, kind, dept, ip, mac, note } = row;
    // every device the row names by MAC or IP must be the scope's: an IP match must not take
    // another site's device
    let matched: Vec<i64> = sqlx::query_scalar("SELECT ID FROM Asset_Hardware WHERE MAC_Address = ? OR (IP_Address = ? AND IP_Address != '') ORDER BY ID;")
        .bind(mac).bind(ip).fetch_all(&mut **tx).await?;
    for id in &matched {
        if !reached_in(tx, scope, *id).await? {
            return Ok(false);
        }
    }
    let mut row_tx = sqlx::Acquire::begin(&mut **tx).await?;
    let id = match matched.first() {
        Some(id) => {
            sqlx::query("UPDATE Asset_Hardware SET Nome = ?, Tipo_Dispositivo = ?, Reparto = ?, IP_Address = ?, Note = COALESCE(?, Note) WHERE ID = ?;")
                .bind(name).bind(kind).bind(dept).bind(ip).bind(note).bind(id).execute(&mut *row_tx).await?;
            *id
        }
        None => sqlx::query(
            "INSERT INTO Asset_Hardware (Nome, Tipo_Dispositivo, Reparto, MAC_Address, IP_Address, Stato_Manutenzione, Stato_Connessione, Note, tenant_id) \
             VALUES (?, ?, ?, ?, ?, 'Operativo', 'Connesso', ?, ?);",
        )
        .bind(name).bind(kind).bind(dept).bind(mac).bind(ip).bind(note).bind(tenant).execute(&mut *row_tx).await?
        .last_insert_rowid(),
    };
    // the device stays in the scope's site and department once written (a new one, or a moved one)
    if !reached_in(&mut row_tx, scope, id).await? {
        row_tx.rollback().await?;
        return Ok(false);
    }
    sqlx::query("INSERT OR IGNORE INTO departments (name) VALUES (?);").bind(dept).execute(&mut *row_tx).await?;
    row_tx.commit().await?;
    Ok(true)
}

/// The fields of one CSV row, checked as `POST /api/it-assets/devices` checks them.
struct ImportRow {
    name: String,
    kind: String,
    dept: String,
    ip: String,
    mac: String,
    note: Option<String>,
}

/// None for a row that names no device or carries an IP or MAC address that is not valid.
fn checked_row(row: &[(String, Option<String>)]) -> Option<ImportRow> {
    let name = sanitize(&first_of(row, &["Nome", "nome", "Device"], ""));
    let kind = first_of(row, &["Tipo_Dispositivo", "Tipo", "type"], "Dispositivo Rete");
    let dept = first_of(row, &["Reparto", "reparto", "Department"], "Generale");
    let ip = first_of(row, &["IP_Address", "IP", "ip"], "");
    let mac = first_of(row, &["MAC_Address", "MAC", "mac"], "").to_uppercase();
    let note = sanitize(&first_of(row, &["Note", "note"], ""));
    if (ip.is_empty() && mac.is_empty()) || (!ip.is_empty() && !validate_ipv4(&ip)) || (!mac.is_empty() && !validate_mac(&mac)) {
        return None;
    }
    let mac = if mac.is_empty() {
        let digits = ip.replace('.', "");
        let tail: String = digits.chars().rev().take(6).collect::<Vec<_>>().into_iter().rev().collect();
        format!("CSV-{tail}")
    } else {
        mac
    };
    let name = if name.is_empty() { format!("Asset-{}", if ip.is_empty() { &mac } else { &ip }) } else { name };
    Some(ImportRow { name, kind, dept, ip, mac, note: Some(note).filter(|n| !n.is_empty()) })
}

/// Imports the rows; Err(None) for a file with more than `MAX_IMPORT_ROWS` rows (nothing written).
async fn import_rows(ctx: &AppContext, scope: &Scope, text: &str, tenant: &str) -> Result<(usize, usize), Option<sqlx::Error>> {
    let rows = py_csv::dict_rows(text);
    if rows.len() > MAX_IMPORT_ROWS {
        return Err(None);
    }
    let mut tx = ctx.pool.begin().await?;
    let (mut imported, mut skipped) = (0, 0);
    for row in rows {
        match checked_row(&row) {
            Some(row) if import_row(&mut tx, scope, &row, tenant).await? => imported += 1,
            _ => skipped += 1,
        }
    }
    tx.commit().await?;
    Ok((imported, skipped))
}

pub async fn import_csv(
    State(ctx): State<AppContext>,
    scope: Scope,
    multipart: Result<Multipart, axum::extract::multipart::MultipartRejection>,
) -> Response {
    let missing = || {
        let error = json!([{ "type": "missing", "loc": ["body", "file"], "msg": "Field required", "input": null }]);
        (StatusCode::UNPROCESSABLE_ENTITY, Json(json!({ "detail": error }))).into_response()
    };
    let Ok(mut multipart) = multipart else { return missing() };
    let (mut file, mut tenant) = (None::<(Option<String>, Vec<u8>)>, "default".to_string());
    while let Ok(Some(field)) = multipart.next_field().await {
        match field.name() {
            Some("file") => {
                let name = field.file_name().map(str::to_string);
                match field.bytes().await {
                    Ok(bytes) => file = Some((name, bytes.to_vec())),
                    Err(e) => return detail(StatusCode::BAD_REQUEST, e.to_string()),
                }
            }
            Some("tenant_id") => tenant = crate::directory_scanner_routes::read_capped(&mut { field }, MAX_TENANT_BYTES).await,
            _ => {}
        }
    }
    let Some((filename, bytes)) = file else { return missing() };
    match import_rows(&ctx, &scope, &decode_ignoring(&bytes), &tenant).await {
        Ok((imported, skipped)) => Json(json!({ "status": "success", "imported_count": imported, "skipped_count": skipped, "filename": filename })).into_response(),
        Err(None) => {
            let body = json!({ "detail": "too_many_rows", "max_rows": MAX_IMPORT_ROWS });
            (StatusCode::BAD_REQUEST, Json(body)).into_response()
        }
        Err(Some(e)) => {
            tracing::error!("Errore importazione CSV apparati: {e}");
            detail(StatusCode::BAD_REQUEST, format!("Errore parsing CSV: {}", crate::backup_routes::sqlite_text(e)))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presets_and_synthetic_macs() {
        assert_eq!(PRESETS.keys().collect::<Vec<_>>(), ["healthcare", "logistics", "manufacturing", "corporate"]);
        assert_eq!(hex2(10), "0A");
        assert_eq!(hex2(-5), "-5");
        assert_eq!(py_int(" 7 "), Ok(7));
        assert_eq!(py_int("x"), Err("invalid literal for int() with base 10: 'x'".into()));
        assert_eq!(decode_ignoring(b"\xEF\xBB\xBFa\xFFb"), "ab");
    }
}
