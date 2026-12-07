// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Inventory routes of src/routers/it_assets.py that only read and write the database:
//! overview, devices, access points, exceptions, scan settings, CSV export, alarms,
//! reliability. Scanning, pinging and telemetry stay in Python until the monitors move.

use crate::auth_routes::{detail, sanitize};
use crate::context::AppContext;
use crate::db_json::{bind_values as bind_all, row_to_object};
use crate::py_compat::{self, internal_server_error, validate_ipv4, validate_mac};
use crate::response_cache;
use crate::scope::Scope;
use crate::validation::{optional, parse_body, parse_body_set, parse_params, required, text, Field, Kind};
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Map, Value};
use sqlx::sqlite::SqliteRow;
use sqlx::Row;
use std::collections::HashMap;

/// Python caches the overview for 5 seconds, under the same key.
const OVERVIEW_KEY: &str = "it_assets:overview";
const DEVICE_LIMIT_MAX: i64 = 15000;
/// Alarm list: one page holds at most this many; an unpaged call (the old one) stops at
/// `ALARMS_UNPAGED_MAX`, newest first, so a year of alarms is never sent in one answer.
const ALARMS_PAGE_DEFAULT: i64 = 100;
const ALARMS_PAGE_MAX: i64 = 500;
const ALARMS_UNPAGED_MAX: i64 = 5000;
const CRITICAL_RSSI: i64 = -81;
const DEFAULT_RSSI: i64 = -60;
/// A retired device ('Dismesso') is no longer pinged by the network monitor: its last state is
/// stale, so it counts neither as online nor as offline (same rule as `network_monitor::cycle`).
const NOT_RETIRED: &str = " AND COALESCE(a.Stato_Manutenzione, '') != 'Dismesso'";
/// The reliability ranking weighs the alarms and disconnections of this many recent days: an
/// old, solved problem no longer marks a device as needing action.
const RELIABILITY_WINDOW_DAYS: i64 = 30;

const ASSET_CREATE: [Field; 13] = [
    required("Nome"),
    required("Tipo_Dispositivo"),
    required("Reparto"),
    required("MAC_Address"),
    required("IP_Address"),
    required("Stato_Manutenzione").or("\"Operativo\"").nullable(),
    required("Stato_Connessione").or("\"Connesso\"").nullable(),
    optional("Ultimo_MAC_AP"),
    Field::int("Ultimo_RSSI").or("-60").nullable(),
    optional("Stampante_Associata"),
    optional("Stampante_IP"),
    Field::int("Stampante_Porta").or("9100").nullable(),
    optional("Note"),
];
const ASSET_UPDATE: [Field; 12] = [
    optional("Nome"),
    optional("Tipo_Dispositivo"),
    optional("Reparto"),
    optional("IP_Address"),
    optional("Stato_Manutenzione"),
    optional("Stato_Connessione"),
    optional("Ultimo_MAC_AP"),
    Field::int("Ultimo_RSSI").or("null").nullable(),
    optional("Stampante_Associata"),
    optional("Stampante_IP"),
    Field::int("Stampante_Porta").or("null").nullable(),
    optional("Note"),
];
const AP_CREATE: [Field; 5] =
    [required("MAC_AP"), required("Nome_Fisico"), required("Zona"), required("Stato").or("\"Online\"").nullable(), optional("Note")];
const AP_UPDATE: [Field; 4] = [optional("Nome_Fisico"), optional("Zona"), optional("Stato"), optional("Note")];
const EXCEPTION_CREATE: [Field; 4] = [optional("MAC_Address"), optional("IP_Address"), optional("Hostname"), optional("Motivo")];
const SCAN_CONFIG: [Field; 4] = [
    Field::int("auto_enabled").kind(Kind::Bool),
    Field::int("interval_minutes").or("60"),
    Field::int("ignore_smartphones").kind(Kind::Bool).or("false").nullable(),
    required("subnet_filter").or("\"\"").nullable(),
];
const ALARM_CREATE: [Field; 7] = [
    optional("MAC_Address"),
    required("Asset_Nome"),
    optional("Reparto"),
    required("Tipo_Allarme"),
    required("Severita").or("\"Warning\"").nullable(),
    required("Messaggio"),
    optional("Dettagli"),
];
const DEVICE_QUERY: [Field; 5] = [
    optional("reparto"),
    optional("stato"),
    optional("search"),
    Field::int("limit").or("null").nullable().ge(1).le(DEVICE_LIMIT_MAX),
    Field::int("offset").or("0").nullable().ge(0),
];

fn objects(rows: &[SqliteRow]) -> Vec<Value> {
    rows.iter().map(|r| Value::Object(row_to_object(r))).collect()
}

fn ok_message(message: impl Into<String>) -> Response {
    Json(json!({ "status": "success", "message": message.into() })).into_response()
}

// ---------- overview ----------

pub async fn overview(State(ctx): State<AppContext>, scope: Scope) -> Response {
    // the cache holds the unrestricted answer only
    let cacheable = !scope.is_restricted();
    if let Some(cached) = response_cache::get(OVERVIEW_KEY).filter(|_| cacheable) {
        return Json(cached).into_response();
    }
    match build_overview(&ctx, &scope).await {
        Ok(result) => {
            if cacheable {
                response_cache::set(OVERVIEW_KEY, result.clone(), response_cache::DEFAULT_TTL);
            }
            Json(result).into_response()
        }
        Err(e) => {
            tracing::error!("overview failed: {e}");
            internal_server_error()
        }
    }
}

async fn build_overview(ctx: &AppContext, scope: &Scope) -> Result<Value, sqlx::Error> {
    let hw = scope.hardware("a");
    let sql = format!(
        "SELECT COUNT(*) as total_assets, \
         SUM(CASE WHEN Stato_Connessione = 'Connesso' THEN 1 ELSE 0 END) as online_assets, \
         SUM(CASE WHEN Stato_Connessione = 'Disconnesso' THEN 1 ELSE 0 END) as offline_assets, \
         SUM(CASE WHEN Ultimo_RSSI <= -81 AND Stato_Connessione = 'Connesso' THEN 1 ELSE 0 END) as critical_signal_assets, \
         SUM(CASE WHEN Stato_Manutenzione != 'Operativo' THEN 1 ELSE 0 END) as maintenance_assets FROM Asset_Hardware a WHERE 1=1{NOT_RETIRED}{}",
        hw.sql
    );
    let stats = hw.bind(sqlx::query(&sql)).fetch_one(&ctx.pool).await?;
    let sql = format!(
        "SELECT Reparto, COUNT(*) as count, SUM(CASE WHEN Stato_Connessione = 'Connesso' THEN 1 ELSE 0 END) as online, \
         SUM(CASE WHEN Stato_Connessione = 'Disconnesso' THEN 1 ELSE 0 END) as offline FROM Asset_Hardware a WHERE 1=1{NOT_RETIRED}{} GROUP BY Reparto",
        hw.sql
    );
    let departments = hw.bind(sqlx::query(&sql)).fetch_all(&ctx.pool).await?;
    // a restricted scope sees the access points its devices last used
    let ap_filter = if scope.is_restricted() {
        format!(" AND MAC_AP IN (SELECT a.Ultimo_MAC_AP FROM Asset_Hardware a WHERE 1=1{})", hw.sql)
    } else {
        String::new()
    };
    let sql = format!("SELECT MAC_AP, Nome_Fisico, Zona, Stato, Note FROM Access_Points WHERE 1=1{ap_filter} ORDER BY Nome_Fisico ASC");
    let aps = if scope.is_restricted() { hw.bind(sqlx::query(&sql)) } else { sqlx::query(&sql) }.fetch_all(&ctx.pool).await?;
    let sql = format!(
        "SELECT a.ID, a.Nome, a.Tipo_Dispositivo, a.Reparto, a.MAC_Address, a.IP_Address, a.Stato_Manutenzione, \
         a.Stato_Connessione, a.Ultimo_MAC_AP, a.Ultimo_RSSI, a.Ultimo_Ping, a.Latenza_ms, a.Fallimenti_Ping, a.Note, \
         p.Nome_Fisico as Nome_AP, p.Zona as Zona_AP \
         FROM Asset_Hardware a LEFT JOIN Access_Points p ON a.Ultimo_MAC_AP = p.MAC_AP WHERE 1=1{NOT_RETIRED}{} ORDER BY a.Nome ASC",
        hw.sql
    );
    let assets = hw.bind(sqlx::query(&sql)).fetch_all(&ctx.pool).await?;
    let by_mac = scope.by_mac("l.MAC_Address");
    let sql = format!(
        "SELECT l.ID, l.MAC_Address, l.MAC_AP, l.Potenza_Segnale, l.Timestamp, l.Stato, a.Nome as Asset_Nome, a.Reparto, \
         p.Nome_Fisico as AP_Nome FROM Log_Rete_Terminali l LEFT JOIN Asset_Hardware a ON l.MAC_Address = a.MAC_Address \
         LEFT JOIN Access_Points p ON l.MAC_AP = p.MAC_AP WHERE 1=1{} ORDER BY l.ID DESC LIMIT 25",
        by_mac.sql
    );
    let logs = by_mac.bind(sqlx::query(&sql)).fetch_all(&ctx.pool).await?;

    // Access points keyed by MAC, each with its devices, in name order
    let mut ap_order: Vec<String> = Vec::new();
    let mut ap_map: HashMap<String, Map<String, Value>> = HashMap::new();
    for row in &aps {
        let mut ap = row_to_object(row);
        let mac = ap.get("MAC_AP").and_then(Value::as_str).unwrap_or("").to_string();
        ap.insert("devices".into(), json!([]));
        ap.insert("device_count".into(), json!(0));
        ap.insert("problem_count".into(), json!(0));
        if !ap_map.contains_key(&mac) {
            ap_order.push(mac.clone());
        }
        ap_map.insert(mac, ap);
    }
    let mut unassigned = Vec::new();
    for row in &assets {
        let asset = row_to_object(row);
        let ap_mac = asset.get("Ultimo_MAC_AP").and_then(Value::as_str).filter(|m| !m.is_empty());
        match ap_mac.and_then(|m| ap_map.get_mut(m)) {
            Some(ap) => {
                let rssi = asset.get("Ultimo_RSSI").and_then(Value::as_i64).filter(|r| *r != 0).unwrap_or(DEFAULT_RSSI);
                let problem = asset.get("Stato_Connessione").and_then(Value::as_str) == Some("Disconnesso") || rssi <= CRITICAL_RSSI;
                let bump = |ap: &mut Map<String, Value>, key: &str| {
                    let n = ap.get(key).and_then(Value::as_i64).unwrap_or(0) + 1;
                    ap.insert(key.into(), json!(n));
                };
                bump(ap, "device_count");
                if problem {
                    bump(ap, "problem_count");
                }
                if let Some(Value::Array(devices)) = ap.get_mut("devices") {
                    devices.push(Value::Object(asset));
                }
            }
            None => unassigned.push(Value::Object(asset)),
        }
    }
    let access_points: Vec<Value> = ap_order.iter().filter_map(|m| ap_map.remove(m)).map(Value::Object).collect();
    Ok(json!({
        "status": "success",
        "timestamp": chrono::Local::now().format("%Y-%m-%dT%H:%M:%S%.6f").to_string(),
        "stats": row_to_object(&stats),
        "departments_summary": objects(&departments),
        "access_points": access_points,
        "unassigned_devices": unassigned,
        "recent_logs": objects(&logs),
    }))
}

// ---------- devices ----------

pub async fn list_devices(State(ctx): State<AppContext>, scope: Scope, Query(params): Query<HashMap<String, String>>) -> Response {
    let query = match parse_params(&params, &DEVICE_QUERY, "query") {
        Ok(q) => q,
        Err(response) => return response,
    };
    match devices_page(&ctx, &query, &scope).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => {
            tracing::error!("device list failed: {e}");
            internal_server_error()
        }
    }
}

async fn devices_page(ctx: &AppContext, query: &Value, scope: &Scope) -> Result<Value, sqlx::Error> {
    let (reparto, stato, search) = (text(query, "reparto"), text(query, "stato"), text(query, "search"));
    let hw = scope.hardware("a");
    let mut filters = hw.sql.clone();
    let mut binds: Vec<Value> = hw.json_binds().collect();
    if !reparto.is_empty() && reparto != "Tutti" {
        filters.push_str(" AND a.Reparto LIKE ?");
        binds.push(json!(format!("%{reparto}%")));
    }
    if !stato.is_empty() && stato != "Tutti" {
        filters.push_str(" AND a.Stato_Connessione = ?");
        binds.push(json!(stato));
    }
    if !search.is_empty() {
        filters.push_str(" AND (a.Nome LIKE ? OR a.MAC_Address LIKE ? OR a.IP_Address LIKE ? OR a.Tipo_Dispositivo LIKE ?)");
        let s = json!(format!("%{}%", search.trim()));
        binds.extend([s.clone(), s.clone(), s.clone(), s]);
    }
    let limit = query["limit"].as_i64();
    let offset = query["offset"].clone();
    let total = match limit {
        Some(_) => {
            let sql = format!("SELECT COUNT(*) FROM Asset_Hardware a WHERE 1=1{filters}");
            let row = bind_all(sqlx::query(&sql), &binds).fetch_one(&ctx.pool).await?;
            Some(sqlx::Row::try_get::<i64, _>(&row, 0)?)
        }
        None => None,
    };
    let mut sql = format!(
        "SELECT a.ID, a.Nome, a.Tipo_Dispositivo, a.Reparto, a.MAC_Address, a.IP_Address, a.Stato_Manutenzione, \
         a.Stato_Connessione, a.Ultimo_MAC_AP, a.Ultimo_RSSI, a.Fallimenti_Ping, a.Ultimo_Ping, a.Latenza_ms, \
         a.Porta_Servizio_Stato, a.Dettaglio_Servizio, a.Conflitto_IP_Rilevato, a.Stampante_Associata, a.Stampante_IP, \
         a.Stampante_Porta, a.Stampante_Modello, a.Note, a.created_at, p.Nome_Fisico as Nome_AP, p.Zona as Zona_AP \
         FROM Asset_Hardware a LEFT JOIN Access_Points p ON a.Ultimo_MAC_AP = p.MAC_AP WHERE 1=1{filters} ORDER BY a.Reparto ASC, a.Nome ASC"
    );
    if let Some(limit) = limit {
        sql.push_str(" LIMIT ? OFFSET ?");
        binds.push(json!(limit));
        binds.push(json!(offset.as_i64().unwrap_or(0)));
    } else {
        sql.push_str(&format!(" LIMIT {DEVICE_LIMIT_MAX}"));
    }
    let rows = bind_all(sqlx::query(&sql), &binds).fetch_all(&ctx.pool).await?;
    let devices = objects(&rows);
    Ok(json!({
        "status": "success",
        "total": total.unwrap_or(devices.len() as i64),
        "limit": limit,
        "offset": offset,
        "devices": devices,
    }))
}

/// A checked new device of `POST /api/it-assets/devices`: the values of `ASSET_INSERT`, in order.
pub(crate) struct NewAsset {
    pub name: String,
    pub ip: String,
    pub mac: String,
    values: Vec<Value>,
}

const ASSET_INSERT: &str = "INSERT INTO Asset_Hardware (Nome, Tipo_Dispositivo, Reparto, MAC_Address, IP_Address, Stato_Manutenzione, \
                            Stato_Connessione, Ultimo_MAC_AP, Ultimo_RSSI, Stampante_Associata, Stampante_IP, Stampante_Porta, Note) \
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";

/// The new device of a JSON body in the `POST /api/it-assets/devices` shape (fields, defaults and
/// checks of that route). Shared with the sorting of new hardware (`hardware_triage`).
pub(crate) fn new_asset(ctx: &AppContext, body: &Bytes) -> Result<NewAsset, Response> {
    let p = parse_body(body, &ASSET_CREATE)?;
    let ip = text(&p, "IP_Address").trim().to_string();
    let mac = text(&p, "MAC_Address").trim().to_uppercase();
    let name = sanitize(&text(&p, "Nome"));
    if !validate_ipv4(&ip) {
        ctx.audit.record("INVALID_INPUT_ATTEMPT", &format!("Invalid IPv4: '{ip}'"), "unknown");
        return Err(detail(StatusCode::BAD_REQUEST, "Formato Indirizzo IP non valido (richiesto IPv4 es. 192.0.2.100)."));
    }
    if !validate_mac(&mac) {
        ctx.audit.record("INVALID_INPUT_ATTEMPT", &format!("Invalid MAC: '{mac}'"), "unknown");
        return Err(detail(StatusCode::BAD_REQUEST, "Formato MAC Address non valido (richiesto formato es. AA:BB:CC:DD:EE:FF)."));
    }
    let printer_ip = Some(text(&p, "Stampante_IP").trim().to_string()).filter(|s| !s.is_empty());
    if printer_ip.as_deref().is_some_and(|ip| !validate_ipv4(ip)) {
        return Err(detail(StatusCode::BAD_REQUEST, "Formato Indirizzo IP Stampante non valido."));
    }
    let port = p["Stampante_Porta"].as_i64().filter(|n| *n != 0).unwrap_or(9100);
    let values = vec![
        json!(name), p["Tipo_Dispositivo"].clone(), p["Reparto"].clone(), json!(mac), json!(ip),
        p["Stato_Manutenzione"].clone(), p["Stato_Connessione"].clone(), p["Ultimo_MAC_AP"].clone(), p["Ultimo_RSSI"].clone(),
        p["Stampante_Associata"].clone(), json!(printer_ip), json!(port), json!(sanitize(&text(&p, "Note"))),
    ];
    Ok(NewAsset { name, ip, mac, values })
}

/// Inserts a checked new device; the id of its `Asset_Hardware` row.
pub(crate) async fn insert_asset<'e, E>(executor: E, asset: &NewAsset) -> Result<i64, sqlx::Error>
where
    E: sqlx::Executor<'e, Database = sqlx::Sqlite>,
{
    bind_all(sqlx::query(ASSET_INSERT), &asset.values).execute(executor).await.map(|done| done.last_insert_rowid())
}

/// Whether the hardware row `id` is reached by `scope`, read on the caller's connection (inside its
/// transaction, so a row written there and not committed yet counts).
pub(crate) async fn reached_in(conn: &mut sqlx::SqliteConnection, scope: &Scope, id: i64) -> Result<bool, sqlx::Error> {
    if !scope.is_restricted() {
        return Ok(true);
    }
    let filter = scope.hardware("a");
    let sql = format!("SELECT COUNT(*) FROM Asset_Hardware a WHERE a.ID = ?{}", filter.sql);
    let row = filter.bind(sqlx::query(&sql).bind(id)).fetch_one(&mut *conn).await?;
    Ok(sqlx::Row::try_get::<i64, _>(&row, 0)? > 0)
}

/// The answer to a restricted scope whose new device would land outside its site or department
/// (s20t M7): the device is not created, and nothing is said about the other site.
pub(crate) fn out_of_scope_device() -> Response {
    (StatusCode::FORBIDDEN, Json(json!({ "detail": "Device not created.", "code": "device_out_of_scope" }))).into_response()
}

/// Inserts a checked new device that the scope reaches once written; Ok(None) when it would not
/// (nothing is kept).
async fn insert_reached(ctx: &AppContext, scope: &Scope, asset: &NewAsset) -> Result<Option<i64>, sqlx::Error> {
    let mut tx = ctx.pool.begin().await?;
    let id = insert_asset(&mut *tx, asset).await?;
    if !reached_in(&mut tx, scope, id).await? {
        tx.rollback().await?;
        return Ok(None);
    }
    tx.commit().await?;
    Ok(Some(id))
}

pub async fn create_device(State(ctx): State<AppContext>, scope: Scope, body: Bytes) -> Response {
    let asset = match new_asset(&ctx, &body) {
        Ok(asset) => asset,
        Err(response) => return response,
    };
    let NewAsset { name, ip, mac, .. } = &asset;
    // a restricted scope creates devices only in its own site and department (s20t M7)
    match insert_reached(&ctx, &scope, &asset).await {
        Ok(None) => out_of_scope_device(),
        Ok(Some(_)) => {
            ctx.audit.record("ASSET_CREATED", &format!("Created hardware: Name='{name}', IP={ip}, MAC={mac}"), "unknown");
            ok_message(format!("Asset {name} created successfully"))
        }
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() || e.is_foreign_key_violation() || e.is_check_violation() => {
            // a restricted scope is not told that a device of another site exists (s20o B8)
            if scope.is_restricted() && !scope.reaches_hardware(&ctx.pool, mac).await.unwrap_or(false) {
                return (StatusCode::BAD_REQUEST, Json(json!({ "detail": "Device not created.", "code": "device_not_created" }))).into_response();
            }
            detail(StatusCode::BAD_REQUEST, format!("MAC Address {mac} already registered in the system."))
        }
        Err(e) => {
            tracing::error!("create device failed: {e}");
            internal_server_error()
        }
    }
}

/// Python's `str(value)` for the fields it validates: None becomes "None".
fn py_str(value: &Value) -> String {
    match value {
        Value::Null => "None".into(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// A restricted scope may change only the devices it reaches; the others do not exist for it.
async fn out_of_scope(ctx: &AppContext, scope: &Scope, key: &str) -> Option<Response> {
    match scope.reaches_hardware(&ctx.pool, key).await {
        Ok(true) => None,
        Ok(false) => Some(detail(StatusCode::NOT_FOUND, "Asset not found.")),
        Err(_) => Some(internal_server_error()),
    }
}

pub async fn update_device(State(ctx): State<AppContext>, scope: Scope, Path(key): Path<String>, body: Bytes) -> Response {
    if let Some(refusal) = out_of_scope(&ctx, &scope, &key).await {
        return refusal;
    }
    let mut changes = match parse_body_set(&body, &ASSET_UPDATE) {
        Ok(c) => c,
        Err(response) => return response,
    };
    let row: Option<(i64, String)> = match sqlx::query_as("SELECT ID, MAC_Address FROM Asset_Hardware WHERE MAC_Address = ? OR ID = ?")
        .bind(&key)
        .bind(&key)
        .fetch_optional(&ctx.pool)
        .await
    {
        Ok(r) => r,
        Err(_) => return internal_server_error(),
    };
    let Some((_, mac)) = row else {
        return detail(StatusCode::NOT_FOUND, "Asset not found.");
    };
    if let Some(ip) = changes.get("IP_Address").map(py_str) {
        let ip = ip.trim().to_string();
        if !validate_ipv4(&ip) {
            ctx.audit.record("INVALID_INPUT_ATTEMPT", &format!("Invalid IPv4 on update: '{ip}'"), "unknown");
            return detail(StatusCode::BAD_REQUEST, "Invalid IP address format.");
        }
        changes.insert("IP_Address".into(), json!(ip));
    }
    if let Some(printer) = changes.get("Stampante_IP").cloned() {
        let printer = printer.as_str().map(str::trim).unwrap_or("").to_string();
        if !printer.is_empty() && !validate_ipv4(&printer) {
            return detail(StatusCode::BAD_REQUEST, "Invalid Printer IP address format.");
        }
        changes.insert("Stampante_IP".into(), if printer.is_empty() { Value::Null } else { json!(printer) });
    }
    if let Some(name) = changes.get("Nome").cloned() {
        changes.insert("Nome".into(), json!(sanitize(name.as_str().unwrap_or(""))));
    }
    if changes.is_empty() {
        return ok_message("Nessuna modifica richiesta");
    }
    let moved = changes.contains_key("Reparto");
    // Column names come from the fixed field list, never from the request
    let assignments: Vec<String> = changes.keys().map(|k| format!("{k} = ?")).collect();
    let mut values: Vec<Value> = changes.into_iter().map(|(_, v)| v).collect();
    values.push(json!(mac));
    let sql = format!("UPDATE Asset_Hardware SET {} WHERE MAC_Address = ?", assignments.join(", "));
    match bind_all(sqlx::query(&sql), &values).execute(&ctx.pool).await {
        Ok(_) => {
            // a device moved to another department leaves the room of the old one (session 19b)
            if moved {
                if let Err(e) = crate::sector_rooms::drop_stale_room(&ctx.pool, &mac).await {
                    tracing::warn!("stale room not cleared: {e}");
                }
            }
            ctx.audit.record("ASSET_UPDATED", &format!("Updated hardware asset MAC={mac}"), "unknown");
            ok_message("Asset updated successfully")
        }
        Err(e) => {
            tracing::error!("update device failed: {e}");
            internal_server_error()
        }
    }
}

// `DELETE /api/it-assets/devices/:mac_or_id` with its linked rows: `it_assets_delete.rs`

// ---------- access points ----------

pub async fn list_access_points(State(ctx): State<AppContext>, scope: Scope) -> Response {
    // a restricted scope sees the access points its devices last used, counting only those devices
    let hw = scope.hardware("a");
    let sql = if scope.is_restricted() {
        format!(
            "SELECT p.MAC_AP, p.Nome_Fisico, p.Zona, p.Stato, p.Note, COUNT(a.ID) as Total_Devices, \
             SUM(CASE WHEN a.Stato_Connessione = 'Connesso' THEN 1 ELSE 0 END) as Online_Devices, \
             SUM(CASE WHEN a.Stato_Connessione = 'Disconnesso' THEN 1 ELSE 0 END) as Offline_Devices \
             FROM Access_Points p JOIN Asset_Hardware a ON p.MAC_AP = a.Ultimo_MAC_AP WHERE 1=1{} GROUP BY p.MAC_AP ORDER BY p.Nome_Fisico ASC",
            hw.sql
        )
    } else {
        "SELECT p.MAC_AP, p.Nome_Fisico, p.Zona, p.Stato, p.Note, COUNT(a.ID) as Total_Devices, \
         SUM(CASE WHEN a.Stato_Connessione = 'Connesso' THEN 1 ELSE 0 END) as Online_Devices, \
         SUM(CASE WHEN a.Stato_Connessione = 'Disconnesso' THEN 1 ELSE 0 END) as Offline_Devices \
         FROM Access_Points p LEFT JOIN Asset_Hardware a ON p.MAC_AP = a.Ultimo_MAC_AP GROUP BY p.MAC_AP ORDER BY p.Nome_Fisico ASC"
            .to_string()
    };
    let rows = hw.bind(sqlx::query(&sql)).fetch_all(&ctx.pool).await;
    match rows {
        Ok(rows) => Json(json!({ "status": "success", "access_points": objects(&rows) })).into_response(),
        Err(_) => internal_server_error(),
    }
}

pub async fn create_access_point(State(ctx): State<AppContext>, body: Bytes) -> Response {
    let p = match parse_body(&body, &AP_CREATE) {
        Ok(p) => p,
        Err(response) => return response,
    };
    let values = vec![p["MAC_AP"].clone(), p["Nome_Fisico"].clone(), p["Zona"].clone(), p["Stato"].clone(), p["Note"].clone()];
    match bind_all(sqlx::query("INSERT INTO Access_Points (MAC_AP, Nome_Fisico, Zona, Stato, Note) VALUES (?, ?, ?, ?, ?)"), &values)
        .execute(&ctx.pool)
        .await
    {
        Ok(_) => ok_message(format!("Access Point {} added", text(&p, "Nome_Fisico"))),
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() => {
            detail(StatusCode::BAD_REQUEST, format!("MAC AP {} already exists.", text(&p, "MAC_AP")))
        }
        Err(_) => internal_server_error(),
    }
}

pub async fn update_access_point(State(ctx): State<AppContext>, Path(mac_ap): Path<String>, body: Bytes) -> Response {
    let changes = match parse_body_set(&body, &AP_UPDATE) {
        Ok(c) => c,
        Err(response) => return response,
    };
    if changes.is_empty() {
        return ok_message("No data to update");
    }
    let assignments: Vec<String> = changes.keys().map(|k| format!("{k} = ?")).collect();
    let mut values: Vec<Value> = changes.into_iter().map(|(_, v)| v).collect();
    values.push(json!(mac_ap));
    let sql = format!("UPDATE Access_Points SET {} WHERE MAC_AP = ?", assignments.join(", "));
    match bind_all(sqlx::query(&sql), &values).execute(&ctx.pool).await {
        Ok(_) => ok_message(format!("Access Point {mac_ap} updated")),
        Err(_) => internal_server_error(),
    }
}

pub async fn delete_access_point(State(ctx): State<AppContext>, Path(mac_ap): Path<String>) -> Response {
    match sqlx::query("DELETE FROM Access_Points WHERE MAC_AP = ?").bind(&mac_ap).execute(&ctx.pool).await {
        Ok(_) => ok_message(format!("Access Point {mac_ap} deleted")),
        Err(_) => internal_server_error(),
    }
}

// ---------- exceptions ----------

pub async fn list_exceptions(State(ctx): State<AppContext>) -> Response {
    match sqlx::query("SELECT ID, MAC_Address, IP_Address, Hostname, Motivo, created_at FROM Network_Exceptions ORDER BY ID DESC")
        .fetch_all(&ctx.pool)
        .await
    {
        Ok(rows) => {
            let list = objects(&rows);
            Json(json!({ "status": "success", "total": list.len(), "exceptions": list })).into_response()
        }
        Err(_) => internal_server_error(),
    }
}

/// A checked new exception of `POST /api/it-assets/exceptions`.
pub(crate) struct NewException {
    mac: Option<String>,
    ip: Option<String>,
    hostname: Option<String>,
    reason: String,
}

/// The new exception of a JSON body in the `POST /api/it-assets/exceptions` shape. Shared with the
/// sorting of new hardware (`hardware_triage`).
pub(crate) fn new_exception(body: &Bytes) -> Result<NewException, Response> {
    let p = parse_body(body, &EXCEPTION_CREATE)?;
    let (mac, ip) = (text(&p, "MAC_Address"), text(&p, "IP_Address"));
    if mac.is_empty() && ip.is_empty() {
        return Err(detail(StatusCode::BAD_REQUEST, "Specificare almeno un MAC Address o un Indirizzo IP."));
    }
    let mac = Some(mac).filter(|m| !m.is_empty() && m != "N/D (Pending ARP)").map(|m| m.to_uppercase().trim().to_string());
    let ip = Some(ip.trim().to_string()).filter(|i| !i.is_empty());
    let reason = Some(text(&p, "Motivo").trim().to_string())
        .filter(|m| !m.is_empty())
        .unwrap_or_else(|| "Device manually excluded from monitoring".into());
    Ok(NewException { mac, ip, hostname: p["Hostname"].as_str().map(str::to_string), reason })
}

/// Inserts a checked new exception; the id of its `Network_Exceptions` row.
pub(crate) async fn insert_exception<'e, E>(executor: E, exception: &NewException) -> Result<i64, sqlx::Error>
where
    E: sqlx::Executor<'e, Database = sqlx::Sqlite>,
{
    sqlx::query("INSERT INTO Network_Exceptions (MAC_Address, IP_Address, Hostname, Motivo) VALUES (?, ?, ?, ?)")
        .bind(&exception.mac)
        .bind(&exception.ip)
        .bind(&exception.hostname)
        .bind(&exception.reason)
        .execute(executor)
        .await
        .map(|done| done.last_insert_rowid())
}

pub async fn create_exception(State(ctx): State<AppContext>, body: Bytes) -> Response {
    let exception = match new_exception(&body) {
        Ok(exception) => exception,
        Err(response) => return response,
    };
    let result = insert_exception(&ctx.pool, &exception).await;
    match result {
        Ok(id) => Json(json!({ "status": "success", "message": "Device added to exceptions", "id": id })).into_response(),
        Err(_) => internal_server_error(),
    }
}

/// `PUT /api/it-assets/exceptions/:id`: replaces MAC, IP, name and reason of one exception (same
/// body and checks as the POST); 404 `{detail}` when no exception has that id.
pub async fn update_exception(State(ctx): State<AppContext>, Path(raw): Path<String>, body: Bytes) -> Response {
    let Some(id) = raw.parse::<i64>().ok().filter(|id| *id > 0) else {
        return detail(StatusCode::NOT_FOUND, "Exception not found");
    };
    let exception = match new_exception(&body) {
        Ok(exception) => exception,
        Err(response) => return response,
    };
    let done = sqlx::query("UPDATE Network_Exceptions SET MAC_Address = ?, IP_Address = ?, Hostname = ?, Motivo = ? WHERE ID = ?")
        .bind(&exception.mac)
        .bind(&exception.ip)
        .bind(&exception.hostname)
        .bind(&exception.reason)
        .bind(id)
        .execute(&ctx.pool)
        .await;
    match done {
        Ok(done) if done.rows_affected() == 0 => detail(StatusCode::NOT_FOUND, "Exception not found"),
        Ok(_) => Json(json!({ "status": "success", "message": "Exception updated", "id": id })).into_response(),
        Err(_) => internal_server_error(),
    }
}

pub async fn delete_exception(State(ctx): State<AppContext>, Path(key): Path<String>) -> Response {
    match sqlx::query("DELETE FROM Network_Exceptions WHERE ID = ? OR MAC_Address = ? OR IP_Address = ?")
        .bind(&key)
        .bind(key.to_uppercase())
        .bind(&key)
        .execute(&ctx.pool)
        .await
    {
        Ok(_) => ok_message("Exception removed successfully"),
        Err(_) => internal_server_error(),
    }
}

// ---------- scan automation settings ----------

pub async fn get_scan_config(State(ctx): State<AppContext>) -> Response {
    let rows: Vec<(String, String)> = match sqlx::query_as(
        "SELECT key, value FROM system_settings WHERE key IN ('scan_auto_enabled', 'scan_auto_interval', 'scan_last_run', 'scan_ignore_smartphones', 'scan_subnet_filter')",
    )
    .fetch_all(&ctx.pool)
    .await
    {
        Ok(rows) => rows,
        Err(_) => return internal_server_error(),
    };
    let get = |k: &str| rows.iter().find(|(key, _)| key == k).map(|(_, v)| v.clone());
    let Ok(interval) = get("scan_auto_interval").unwrap_or_else(|| "60".into()).trim().parse::<i64>() else {
        return internal_server_error();
    };
    let mut last_run = get("scan_last_run").filter(|v| !v.is_empty());
    if last_run.is_none() {
        last_run = sqlx::query_scalar::<_, Option<String>>("SELECT timestamp FROM lan_scan_history ORDER BY id DESC LIMIT 1")
            .fetch_optional(&ctx.pool)
            .await
            .ok()
            .flatten()
            .flatten();
    }
    Json(json!({
        "status": "success",
        "auto_enabled": get("scan_auto_enabled").unwrap_or_else(|| "false".into()).to_lowercase() == "true",
        "interval_minutes": interval,
        "last_run": last_run,
        "ignore_smartphones": get("scan_ignore_smartphones").unwrap_or_else(|| "false".into()).to_lowercase() == "true",
        "subnet_filter": get("scan_subnet_filter").unwrap_or_default(),
    }))
    .into_response()
}

/// Python's `str(value).lower()` for booleans and None.
fn py_lower(value: &Value) -> String {
    match value {
        Value::Bool(b) => b.to_string(),
        Value::Null => "none".into(),
        other => other.to_string().to_lowercase(),
    }
}

pub async fn set_scan_config(State(ctx): State<AppContext>, body: Bytes) -> Response {
    let p = match parse_body(&body, &SCAN_CONFIG) {
        Ok(p) => p,
        Err(response) => return response,
    };
    let entries = [
        ("scan_auto_enabled", py_lower(&p["auto_enabled"])),
        ("scan_auto_interval", p["interval_minutes"].to_string()),
        ("scan_ignore_smartphones", py_lower(&p["ignore_smartphones"])),
        ("scan_subnet_filter", text(&p, "subnet_filter").trim().to_string()),
    ];
    for (key, value) in entries {
        let saved = sqlx::query("INSERT INTO system_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value")
            .bind(key)
            .bind(value)
            .execute(&ctx.pool)
            .await;
        if saved.is_err() {
            return internal_server_error();
        }
    }
    Json(json!({
        "status": "success",
        "message": "Scan configuration saved successfully",
        "auto_enabled": p["auto_enabled"],
        "interval_minutes": p["interval_minutes"],
        "ignore_smartphones": p["ignore_smartphones"],
        "subnet_filter": p["subnet_filter"],
    }))
    .into_response()
}

// ---------- CSV export ----------

pub async fn export_csv(State(ctx): State<AppContext>, scope: Scope) -> Response {
    let hw = scope.hardware("a");
    let sql = format!(
        "SELECT ID, Nome, Tipo_Dispositivo, Reparto, IP_Address, MAC_Address, Stato_Connessione, Stato_Manutenzione, \
         Ultimo_MAC_AP, Note, created_at FROM Asset_Hardware a WHERE 1=1{} ORDER BY ID ASC",
        hw.sql
    );
    let Ok(rows) = hw.bind(sqlx::query(&sql)).fetch_all(&ctx.pool).await
    else {
        return internal_server_error();
    };
    let header_row: Vec<String> = [
        "ID", "Device Name", "Device Type", "Department", "IP Address", "MAC Address", "Connection Status",
        "Maintenance Status", "Last Access Point", "Notes", "Creation Date",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    // Python writes a BOM into the text and encodes it as utf-8-sig, which adds another
    let mut out = String::from("\u{feff}\u{feff}");
    out.push_str(&py_compat::csv_row(&header_row, ';'));
    for row in &rows {
        let r = row_to_object(row);
        let field = |k: &str| match r.get(k) {
            Some(Value::String(s)) => s.clone(),
            Some(Value::Null) | None => String::new(),
            Some(other) => other.to_string(),
        };
        let mut fields: Vec<String> = ["ID", "Nome", "Tipo_Dispositivo", "Reparto", "IP_Address", "MAC_Address",
            "Stato_Connessione", "Stato_Manutenzione", "Ultimo_MAC_AP"].iter().map(|k| field(k)).collect();
        fields.push(field("Note").replace(['\n', '\r'], " "));
        fields.push(field("created_at"));
        out.push_str(&py_compat::csv_row(&fields, ';'));
    }
    let filename = format!("omnia_hardware_inventory_{}.csv", chrono::Local::now().format("%Y%m%d_%H%M%S"));
    (
        [
            (header::CONTENT_TYPE, "text/csv; charset=utf-8".to_string()),
            (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{filename}\"")),
        ],
        out,
    )
        .into_response()
}

// ---------- alarms ----------

pub async fn list_alarms(State(ctx): State<AppContext>, scope: Scope, Query(params): Query<HashMap<String, String>>) -> Response {
    let page = match crate::paging::from_params(&params, ALARMS_PAGE_DEFAULT, ALARMS_PAGE_MAX) {
        Ok(page) => page,
        Err(response) => return response,
    };
    let get = |k: &str| params.get(k).cloned();
    let in_scope = scope.by_mac("MAC_Address");
    let mut sql = format!(" WHERE 1=1{}", in_scope.sql);
    let mut binds: Vec<Value> = in_scope.json_binds().collect();
    if let Some(tipo) = get("tipo").filter(|t| !t.is_empty() && t != "Tutti") {
        sql.push_str(" AND Tipo_Allarme LIKE ?");
        binds.push(json!(format!("%{tipo}%")));
    }
    if let Some(sev) = get("severita").filter(|s| !s.is_empty() && s != "Tutti") {
        sql.push_str(" AND Severita = ?");
        binds.push(json!(sev));
    }
    if let Some(risolto) = get("risolto").filter(|r| r != "Tutti") {
        // Python's int(risolto) raises on anything else, which becomes a 500
        let Ok(n) = risolto.trim().parse::<i64>() else {
            return internal_server_error();
        };
        sql.push_str(" AND Risolto = ?");
        binds.push(json!(n));
    }
    if let Some(search) = get("search").filter(|s| !s.is_empty()) {
        sql.push_str(" AND (Asset_Nome LIKE ? OR MAC_Address LIKE ? OR Messaggio LIKE ? OR Reparto LIKE ?)");
        let s = json!(format!("%{}%", search.trim()));
        binds.extend([s.clone(), s.clone(), s.clone(), s]);
    }
    let filters = sql;
    let (limit, offset) = page.map_or((ALARMS_UNPAGED_MAX, 0), |p| (p.limit, p.offset));
    let list_sql = format!(
        "SELECT ID, MAC_Address, Asset_Nome, Reparto, Tipo_Allarme, Severita, Messaggio, Dettagli, Timestamp, Risolto FROM Allarmi_Rete{filters} \
         ORDER BY Timestamp DESC, ID DESC LIMIT {limit} OFFSET {offset}"
    );
    let result = async {
        let rows = bind_all(sqlx::query(&list_sql), &binds).fetch_all(&ctx.pool).await?;
        let count = format!("SELECT COUNT(*) FROM Allarmi_Rete WHERE Risolto = 0{}", in_scope.sql);
        let unresolved: i64 = sqlx::Row::try_get(&in_scope.bind(sqlx::query(&count)).fetch_one(&ctx.pool).await?, 0)?;
        let total = match page {
            Some(_) => {
                let row = bind_all(sqlx::query(&format!("SELECT COUNT(*) FROM Allarmi_Rete{filters}")), &binds).fetch_one(&ctx.pool).await?;
                Some(sqlx::Row::try_get::<i64, _>(&row, 0)?)
            }
            None => None,
        };
        Ok::<_, sqlx::Error>((objects(&rows), unresolved, total))
    }
    .await;
    match result {
        Ok((alarms, unresolved, total)) => {
            let mut body = json!({
                "status": "success",
                "total": total.unwrap_or(alarms.len() as i64),
                "unresolved_count": unresolved,
                "alarms": alarms,
            });
            if page.is_some() {
                body["limit"] = json!(limit);
                body["offset"] = json!(offset);
            }
            Json(body).into_response()
        }
        Err(_) => internal_server_error(),
    }
}

/// A device the caller's scope reaches, by MAC address (`-` or `:`, any case): its registered
/// MAC address, name and department.
async fn reached_device(ctx: &AppContext, scope: &Scope, mac: &str) -> Result<Option<(String, Option<String>, Option<String>)>, sqlx::Error> {
    let filter = scope.hardware("a");
    let sql = format!(
        "SELECT a.MAC_Address, a.Nome, a.Reparto FROM Asset_Hardware a WHERE UPPER(REPLACE(TRIM(a.MAC_Address), '-', ':')) = ?{} LIMIT 1",
        filter.sql
    );
    let row = filter.bind(sqlx::query(&sql).bind(mac)).fetch_optional(&ctx.pool).await?;
    Ok(row.map(|row| (row.get::<Option<String>, _>(0).unwrap_or_default(), row.get(1), row.get(2))))
}

/// `POST /api/it-assets/alarms`: an alarm about a device names it as registered (name and
/// department come from the device, s20o B8). A restricted scope raises alarms only for the
/// devices it reaches; any other MAC address, or none, is answered as an unknown device.
pub async fn create_alarm(State(ctx): State<AppContext>, scope: Scope, body: Bytes) -> Response {
    let mut p = match parse_body(&body, &ALARM_CREATE) {
        Ok(p) => p,
        Err(response) => return response,
    };
    let mac = text(&p, "MAC_Address").trim().replace('-', ":").to_uppercase();
    let device = if mac.is_empty() { Ok(None) } else { reached_device(&ctx, &scope, &mac).await };
    match device {
        Ok(Some((registered_mac, name, department))) => {
            p["MAC_Address"] = json!(registered_mac);
            if let Some(name) = name.filter(|n| !n.trim().is_empty()) {
                p["Asset_Nome"] = json!(name);
            }
            p["Reparto"] = json!(department);
        }
        Ok(None) if scope.is_restricted() => return detail(StatusCode::NOT_FOUND, "Asset not found."),
        // an unregistered device, for a scope that reaches everything: as sent
        Ok(None) => {}
        Err(_) => return internal_server_error(),
    }
    let values: Vec<Value> = ["MAC_Address", "Asset_Nome", "Reparto", "Tipo_Allarme", "Severita", "Messaggio", "Dettagli"]
        .iter()
        .map(|k| p[*k].clone())
        .collect();
    let sql = "INSERT INTO Allarmi_Rete (MAC_Address, Asset_Nome, Reparto, Tipo_Allarme, Severita, Messaggio, Dettagli, Risolto) \
               VALUES (?, ?, ?, ?, ?, ?, ?, 0)";
    match bind_all(sqlx::query(sql), &values).execute(&ctx.pool).await {
        Ok(done) => Json(json!({ "status": "success", "message": "Allarme registrato", "id": done.last_insert_rowid() })).into_response(),
        Err(_) => internal_server_error(),
    }
}

pub async fn resolve_alarm(State(ctx): State<AppContext>, scope: Scope, Path(raw_id): Path<String>) -> Response {
    let params = HashMap::from([("alarm_id".to_string(), raw_id)]);
    let id = match parse_params(&params, &[Field::int("alarm_id")], "path") {
        Ok(v) => v["alarm_id"].as_i64().unwrap_or_default(),
        Err(response) => return response,
    };
    // a restricted scope resolves only the alarms of the devices it reaches
    let in_scope = scope.by_mac("MAC_Address");
    let sql = format!("UPDATE Allarmi_Rete SET Risolto = 1 WHERE ID = ?{}", in_scope.sql);
    match in_scope.bind(sqlx::query(&sql).bind(id)).execute(&ctx.pool).await {
        Ok(done) if done.rows_affected() == 0 && scope.is_restricted() => detail(StatusCode::NOT_FOUND, "Alarm not found."),
        Ok(_) => ok_message(format!("Allarme #{id} contrassegnato come risolto")),
        Err(_) => internal_server_error(),
    }
}

// ---------- reliability ----------

pub async fn reliability(State(ctx): State<AppContext>, scope: Scope) -> Response {
    match build_reliability(&ctx, &scope).await {
        Ok(v) => Json(v).into_response(),
        Err(_) => internal_server_error(),
    }
}

async fn build_reliability(ctx: &AppContext, scope: &Scope) -> Result<Value, sqlx::Error> {
    let hw = scope.hardware("a");
    let sql = format!(
        "SELECT a.ID, a.Nome, a.Tipo_Dispositivo, a.Reparto, a.MAC_Address, a.IP_Address, a.Stato_Manutenzione, a.Stato_Connessione, \
         a.Ultimo_MAC_AP, a.Ultimo_RSSI, a.Fallimenti_Ping, p.Nome_Fisico as Nome_AP, p.Zona as Zona_AP \
         FROM Asset_Hardware a LEFT JOIN Access_Points p ON a.Ultimo_MAC_AP = p.MAC_AP WHERE 1=1{NOT_RETIRED}{} ORDER BY a.Nome ASC",
        hw.sql
    );
    let assets = hw.bind(sqlx::query(&sql)).fetch_all(&ctx.pool).await?;
    // recent alarms and disconnections only; an unresolved alarm counts whatever its age
    let since = format!("-{RELIABILITY_WINDOW_DAYS} days");
    let alarms: Vec<(Option<String>, i64, Option<i64>)> = sqlx::query_as(
        "SELECT MAC_Address, COUNT(*), SUM(CASE WHEN Risolto = 0 THEN 1 ELSE 0 END) FROM Allarmi_Rete \
         WHERE MAC_Address IS NOT NULL AND (Risolto = 0 OR datetime(Timestamp) >= datetime('now', ?)) GROUP BY MAC_Address",
    )
    .bind(&since)
    .fetch_all(&ctx.pool)
    .await?;
    let logs: Vec<(Option<String>, Option<i64>)> = sqlx::query_as(
        "SELECT MAC_Address, COUNT(*) FROM Log_Rete_Terminali WHERE Stato = 'Disconnesso' \
         AND datetime(Timestamp) >= datetime('now', ?) GROUP BY MAC_Address",
    )
    .bind(&since)
    .fetch_all(&ctx.pool)
    .await?;
    let alarm_map: HashMap<String, (i64, i64)> =
        alarms.into_iter().filter_map(|(m, t, u)| m.map(|m| (m, (t, u.unwrap_or(0))))).collect();
    let log_map: HashMap<String, i64> = logs.into_iter().filter_map(|(m, d)| m.map(|m| (m, d.unwrap_or(0)))).collect();

    let mut list: Vec<(i64, i64, Value)> = Vec::new();
    for row in &assets {
        let a = row_to_object(row);
        let mac = a.get("MAC_Address").and_then(Value::as_str).unwrap_or("").to_string();
        let (total_alarms, unresolved) = alarm_map.get(&mac).copied().unwrap_or((0, 0));
        let disconnects = log_map.get(&mac).copied().unwrap_or(0);
        let ping_failures = a.get("Fallimenti_Ping").and_then(Value::as_i64).unwrap_or(0);
        let rssi = a.get("Ultimo_RSSI").and_then(Value::as_i64).filter(|r| *r != 0).unwrap_or(DEFAULT_RSSI);
        let mut penalty = disconnects * 6 + total_alarms * 8 + ping_failures * 10;
        if a.get("Stato_Connessione").and_then(Value::as_str) == Some("Disconnesso") {
            penalty += 25;
        }
        if rssi <= CRITICAL_RSSI {
            penalty += 15;
        }
        let score = (100 - penalty).clamp(5, 100);
        let (level, color, advice) = match score {
            88.. => ("Excellent", "#16a34a", "Stable hardware. No issues detected."),
            70.. => ("Good", "#2563eb", "Operational with minor oscillations. Monitor radio signal."),
            50.. => ("Warning", "#d97706", "Frequent disconnections detected. Check roaming and antennas."),
            _ => ("Critical", "#dc2626", "Persistent issues! Priority hardware replacement or recabling recommended."),
        };
        let ap_name = [a.get("Nome_AP"), a.get("Ultimo_MAC_AP")]
            .into_iter()
            .flatten()
            .find(|v| v.as_str().is_some_and(|s| !s.is_empty()))
            .cloned()
            .unwrap_or_else(|| json!("N/D"));
        let entry = json!({
            "id": a.get("ID"), "nome": a.get("Nome"), "tipo": a.get("Tipo_Dispositivo"), "reparto": a.get("Reparto"),
            "mac": mac, "ip": a.get("IP_Address"), "stato_connessione": a.get("Stato_Connessione"),
            "stato_manutenzione": a.get("Stato_Manutenzione"), "nome_ap": ap_name, "rssi": rssi,
            "stability_score": score, "status_level": level, "status_color": color, "recommendation": advice,
            "total_alarms": total_alarms, "unresolved_alarms": unresolved, "disconnect_events": disconnects,
            "has_continuous_issues": score < 70 || total_alarms >= 2 || unresolved > 0,
        });
        list.push((score, total_alarms, entry));
    }
    // Lowest score first, then most alarms; stable like Python's sort
    list.sort_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)));
    let critical = list.iter().filter(|(s, ..)| *s < 70).count();
    // no device, no average: null instead of an invented 0 %
    let average = (!list.is_empty()).then(|| py_compat::round(list.iter().map(|(s, ..)| *s as f64).sum::<f64>() / list.len() as f64, 1));
    Ok(json!({
        "status": "success",
        "average_score": average,
        "critical_count": critical,
        "total_evaluated": list.len(),
        "devices": list.into_iter().map(|(.., v)| v).collect::<Vec<_>>(),
    }))
}
