// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The OT inventory: production machines (PLCs, drives, HMIs, OPC UA servers) recognised
//! passively, kept apart from the IT inventory in `ot_assets`.
//!
//! Sources, all read-only: flows (`flow_collector`, an endpoint talking Modbus/TCP 502, S7 102,
//! OPC UA 4840 or EtherNet/IP 44818/2222), the vendor Omnia's own OUI table gives the MAC of
//! the latest LAN scan, and SNMP sysDescr (`note_snmp_identity`, for the SNMP poller). Omnia
//! never sends anything to an OT port: there is no code here that opens a connection.
//!
//! Every text that comes from a device (sysDescr) is attacker data: control characters are
//! removed, it is cut to `MAX_TEXT` characters, only ever fills an empty field, and decides
//! nothing. An Admin can edit name, brand, model, firmware, notes and the "confirmed" mark, or
//! delete an entry. Rows are capped (`MAX_ROWS`, halved under Lite): beyond it new endpoints
//! are not added.

use crate::auth_routes::detail;
use crate::context::AppContext;
use crate::flow_collector::aggregate::{OtProtocol, OtSighting};
use crate::py_compat::internal_server_error;
use crate::scope::Scope;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use sqlx::SqlitePool;
use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};

const MAX_ROWS: i64 = 2_000;
const MAX_TEXT: usize = 128;
const MAX_NOTES: usize = 1_000;
/// The fields an Admin may edit, and their length limits.
const EDITABLE: [(&str, usize); 5] = [("name", MAX_TEXT), ("brand", MAX_TEXT), ("model", MAX_TEXT), ("firmware", MAX_TEXT), ("notes", MAX_NOTES)];

/// Vendors of industrial automation, matched in the vendor name Omnia's OUI table gives a MAC.
const OT_VENDORS: [&str; 30] = [
    "siemens", "rockwell", "allen-bradley", "schneider", "beckhoff", "phoenix contact", "wago", "omron", "mitsubishi electric",
    "b&r industrial", "moxa", "hirschmann", "pilz", "bosch rexroth", "yokogawa", "festo", "sick ag", "turck", "lenze",
    "sew-eurodrive", "danfoss", "keba", "red lion", "hms industrial", "ifm electronic", "weidm", "murrelektronik", "balluff",
    "yaskawa", "fanuc",
];

pub async fn ensure_table(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS ot_assets (id INTEGER PRIMARY KEY AUTOINCREMENT, ip TEXT NOT NULL UNIQUE, mac TEXT, \
         protocols TEXT NOT NULL DEFAULT '', role TEXT NOT NULL DEFAULT 'client', name TEXT NOT NULL DEFAULT '', \
         brand TEXT NOT NULL DEFAULT '', model TEXT NOT NULL DEFAULT '', firmware TEXT NOT NULL DEFAULT '', notes TEXT NOT NULL DEFAULT '', \
         source TEXT NOT NULL, confirmed INTEGER NOT NULL DEFAULT 0, bytes INTEGER NOT NULL DEFAULT 0, \
         first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, edited_by TEXT, edited_at TEXT)",
    )
    .execute(pool)
    .await?;
    // session 19h B: the device type a person chose when sorting a discovered device into OT
    let has_kind: Option<i64> = sqlx::query_scalar("SELECT 1 FROM pragma_table_info('ot_assets') WHERE name = 'kind'").fetch_optional(pool).await?;
    if has_kind.is_none() {
        match sqlx::query("ALTER TABLE ot_assets ADD COLUMN kind TEXT NOT NULL DEFAULT ''").execute(pool).await {
            Ok(_) => {}
            // another request added it meanwhile
            Err(e) if e.to_string().contains("duplicate column") => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn max_rows(lite: bool) -> i64 {
    if lite {
        MAX_ROWS / 2
    } else {
        MAX_ROWS
    }
}

/// Bidirectional and zero-width formatting characters: they can make a name read differently
/// from what it is ("\u{202e}" reverses the rest of the line).
fn is_format_char(c: char) -> bool {
    matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')
}

/// Device text for storage: no control or formatting characters, at most `max` characters, trimmed.
pub fn clean_text(text: &str, max: usize) -> String {
    text.chars().filter(|c| !c.is_control() && !is_format_char(*c)).take(max).collect::<String>().trim().to_string()
}

fn merge_protocols(stored: &str, added: OtProtocol) -> String {
    let mut set: BTreeSet<&str> = stored.split(',').filter(|p| OtProtocol::from_id(p).is_some()).collect();
    set.insert(added.id());
    set.into_iter().collect::<Vec<_>>().join(",")
}

async fn count(pool: &SqlitePool) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT COUNT(*) FROM ot_assets").fetch_one(pool).await
}

/// Adds the endpoints a minute of flows showed talking an industrial protocol. A server side
/// makes the row a `device`; a client never downgrades it.
pub async fn note_sightings(pool: &SqlitePool, sightings: &[OtSighting], lite: bool) -> Result<(), sqlx::Error> {
    if sightings.is_empty() {
        return Ok(());
    }
    ensure_table(pool).await?;
    let now = crate::util_time::now_iso();
    let mut rows = count(pool).await?;
    for s in sightings {
        let ip = s.ip.to_string();
        let stored: Option<(i64, String)> = sqlx::query_as("SELECT id, protocols FROM ot_assets WHERE ip = ?").bind(&ip).fetch_optional(pool).await?;
        match stored {
            Some((id, protocols)) => {
                sqlx::query(
                    "UPDATE ot_assets SET protocols = ?, role = CASE WHEN ? THEN 'device' ELSE role END, bytes = bytes + ?, last_seen = ? WHERE id = ?",
                )
                .bind(merge_protocols(&protocols, s.protocol))
                .bind(s.server)
                .bind(s.bytes.min(i64::MAX as u64) as i64)
                .bind(&now)
                .bind(id)
                .execute(pool)
                .await?;
            }
            None if rows < max_rows(lite) => {
                sqlx::query("INSERT INTO ot_assets (ip, protocols, role, source, bytes, first_seen, last_seen) VALUES (?, ?, ?, 'flow', ?, ?, ?)")
                    .bind(&ip)
                    .bind(s.protocol.id())
                    .bind(if s.server { "device" } else { "client" })
                    .bind(s.bytes.min(i64::MAX as u64) as i64)
                    .bind(&now)
                    .bind(&now)
                    .execute(pool)
                    .await?;
                rows += 1;
            }
            None => {}
        }
    }
    Ok(())
}

pub fn is_ot_vendor(vendor: &str) -> bool {
    let v = vendor.to_lowercase();
    OT_VENDORS.iter().any(|known| v.contains(known))
}

/// From the latest LAN scan: devices whose MAC belongs to an industrial vendor become
/// candidates (or get their MAC and brand filled in). Returns how many rows were added.
pub async fn refresh_from_scan(pool: &SqlitePool, lite: bool) -> Result<usize, sqlx::Error> {
    ensure_table(pool).await?;
    let latest: Option<String> = sqlx::query_scalar("SELECT devices_json FROM lan_scan_history ORDER BY id DESC LIMIT 1").fetch_optional(pool).await.unwrap_or(None);
    let devices: Vec<Value> = latest.and_then(|j| serde_json::from_str(&j).ok()).unwrap_or_default();
    let now = crate::util_time::now_iso();
    let mut rows = count(pool).await?;
    let mut added = 0;
    for device in &devices {
        let Some(ip) = device["ip_address"].as_str().and_then(|ip| ip.trim().parse::<IpAddr>().ok()) else { continue };
        let Some(mac) = device["mac_address"].as_str().and_then(crate::device_assignment::valid_mac) else { continue };
        // the scanner wrote the vendor from Omnia's OUI table, keyed by the MAC
        let vendor = clean_text(device["vendor"].as_str().unwrap_or_default(), MAX_TEXT);
        if !is_ot_vendor(&vendor) {
            continue;
        }
        let ip = ip.to_string();
        let updated = sqlx::query(
            "UPDATE ot_assets SET mac = COALESCE(NULLIF(mac, ''), ?), brand = CASE WHEN brand = '' THEN ? ELSE brand END, last_seen = ? WHERE ip = ?",
        )
        .bind(&mac)
        .bind(&vendor)
        .bind(&now)
        .bind(&ip)
        .execute(pool)
        .await?
        .rows_affected();
        if updated == 0 && rows < max_rows(lite) {
            sqlx::query("INSERT INTO ot_assets (ip, mac, brand, role, source, first_seen, last_seen) VALUES (?, ?, ?, 'device', 'scan', ?, ?)")
                .bind(&ip)
                .bind(&mac)
                .bind(&vendor)
                .bind(&now)
                .bind(&now)
                .execute(pool)
                .await?;
            rows += 1;
            added += 1;
        }
    }
    Ok(added)
}

/// (brand, model, firmware) read from a sysDescr such as "Siemens, SIMATIC S7, CPU-1500, ... V2.8.3".
pub fn parse_sys_descr(sys_descr: &str) -> (String, String, String) {
    let text = clean_text(sys_descr, 255);
    let parts: Vec<&str> = text.split([',', ';']).map(str::trim).filter(|p| !p.is_empty()).collect();
    let firmware = text
        .split(|c: char| c.is_whitespace() || c == ',' || c == ';')
        .find(|w| {
            let w = w.trim_start_matches(['V', 'v']);
            w.contains('.') && w.chars().next().is_some_and(|c| c.is_ascii_digit()) && w.chars().all(|c| c.is_ascii_digit() || c == '.')
        })
        .unwrap_or_default();
    let brand = parts.first().map(|b| b.split_whitespace().next().unwrap_or_default()).unwrap_or_default();
    let model = if parts.len() > 1 { parts[1..parts.len().min(3)].join(" ") } else { parts.first().map(|p| p.split_whitespace().skip(1).collect::<Vec<_>>().join(" ")).unwrap_or_default() };
    (clean_text(brand, MAX_TEXT), clean_text(&model, MAX_TEXT), clean_text(firmware, MAX_TEXT))
}

/// For the SNMP poller: fills the empty brand/model/firmware of a known OT endpoint from its
/// sysDescr. Rows are never created here.
pub async fn note_snmp_identity(pool: &SqlitePool, ip: IpAddr, sys_descr: &str) -> Result<bool, sqlx::Error> {
    ensure_table(pool).await?;
    let (brand, model, firmware) = parse_sys_descr(sys_descr);
    let updated = sqlx::query(
        "UPDATE ot_assets SET brand = CASE WHEN brand = '' THEN ? ELSE brand END, model = CASE WHEN model = '' THEN ? ELSE model END, \
         firmware = CASE WHEN firmware = '' THEN ? ELSE firmware END WHERE ip = ?",
    )
    .bind(brand)
    .bind(model)
    .bind(firmware)
    .bind(ip.to_string())
    .execute(pool)
    .await?;
    Ok(updated.rows_affected() > 0)
}

// --- a discovered device added by a person (session 19h B) --------------------------------------

/// `source` of an entry added from the IoT detail ("Add to the OT inventory").
pub const SOURCE_IOT: &str = "iot";
/// `source` of an entry a person sorted into OT from the "New hardware" window (session 19h A).
pub const SOURCE_TRIAGE: &str = "triage";
/// Characters of a device type key.
const MAX_KIND: usize = 64;

/// What is known of a discovered device. Every text may come from the device (attacker data):
/// it is cleaned and cut here. `name` empty: "vendor model".
#[derive(Debug, Clone, Default)]
pub struct DiscoveredDevice<'a> {
    pub ip: &'a str,
    pub mac: &'a str,
    pub vendor: &'a str,
    pub name: &'a str,
    /// The device type key (e.g. `plc`); the caller checks it against its own list.
    pub kind: &'a str,
    pub model: &'a str,
    pub firmware: &'a str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OtAdded {
    /// A new entry, with its id.
    Created(i64),
    /// The address was already listed (its empty fields were filled in, nothing else changed).
    Existing(i64),
}

impl OtAdded {
    pub fn id(self) -> i64 {
        match self {
            OtAdded::Created(id) | OtAdded::Existing(id) => id,
        }
    }
}

#[derive(Debug)]
pub enum OtAddError {
    InvalidIp,
    InvalidMac,
    Storage(sqlx::Error),
}

impl OtAddError {
    /// The fixed refusal code.
    pub fn code(&self) -> &'static str {
        match self {
            OtAddError::InvalidIp => "invalid_ip",
            OtAddError::InvalidMac => "invalid_mac",
            OtAddError::Storage(_) => "storage",
        }
    }
}

impl From<sqlx::Error> for OtAddError {
    fn from(e: sqlx::Error) -> Self {
        OtAddError::Storage(e)
    }
}

/// Adds a discovered device to the OT inventory as a person asked (never by itself): a `device`
/// entry, not confirmed (confirming stays an Admin edit). Whether the device sits in an industrial
/// network is only a proposal (`iot::kinds::ot_inventory`), never checked here.
pub async fn add_discovered(pool: &SqlitePool, device: &DiscoveredDevice<'_>, source: &'static str) -> Result<OtAdded, OtAddError> {
    ensure_table(pool).await?;
    let mut conn = pool.acquire().await?;
    add_discovered_in(&mut conn, device, source).await
}

/// `add_discovered` on a connection or inside a transaction (`&mut *tx`); call `ensure_table`
/// before the transaction starts.
pub async fn add_discovered_in(conn: &mut sqlx::SqliteConnection, device: &DiscoveredDevice<'_>, source: &'static str) -> Result<OtAdded, OtAddError> {
    let ip = device.ip.trim().parse::<IpAddr>().map_err(|_| OtAddError::InvalidIp)?.to_string();
    let mac = crate::iot::probe::normalize_mac(device.mac).ok_or(OtAddError::InvalidMac)?;
    let (vendor, model, firmware) = (clean_text(device.vendor, MAX_TEXT), clean_text(device.model, MAX_TEXT), clean_text(device.firmware, MAX_TEXT));
    let name = match clean_text(device.name, MAX_TEXT) {
        name if name.is_empty() => format!("{vendor} {model}").trim().to_string(),
        name => name,
    };
    let kind = clean_text(device.kind, MAX_KIND);
    let now = crate::util_time::now_iso();
    let inserted = sqlx::query(
        "INSERT INTO ot_assets (ip, mac, name, brand, model, firmware, kind, role, source, first_seen, last_seen) \
         VALUES (?, ?, ?, ?, ?, ?, ?, 'device', ?, ?, ?) ON CONFLICT (ip) DO NOTHING",
    )
    .bind(&ip)
    .bind(&mac)
    .bind(&name)
    .bind(&vendor)
    .bind(&model)
    .bind(&firmware)
    .bind(&kind)
    .bind(source)
    .bind(&now)
    .bind(&now)
    .execute(&mut *conn)
    .await?;
    if inserted.rows_affected() == 1 {
        return Ok(OtAdded::Created(inserted.last_insert_rowid()));
    }
    // already listed (seen in the flows or the scan, or added before): only empty fields are filled
    sqlx::query(
        "UPDATE ot_assets SET mac = COALESCE(NULLIF(mac, ''), ?), name = CASE WHEN name = '' THEN ? ELSE name END, \
         brand = CASE WHEN brand = '' THEN ? ELSE brand END, model = CASE WHEN model = '' THEN ? ELSE model END, \
         firmware = CASE WHEN firmware = '' THEN ? ELSE firmware END, kind = CASE WHEN kind = '' THEN ? ELSE kind END WHERE ip = ?",
    )
    .bind(&mac)
    .bind(&name)
    .bind(&vendor)
    .bind(&model)
    .bind(&firmware)
    .bind(&kind)
    .bind(&ip)
    .execute(&mut *conn)
    .await?;
    let id: i64 = sqlx::query_scalar("SELECT id FROM ot_assets WHERE ip = ?").bind(&ip).fetch_one(&mut *conn).await?;
    Ok(OtAdded::Existing(id))
}

// --- routes ------------------------------------------------------------------------------------

fn row_json(r: &sqlx::sqlite::SqliteRow) -> Value {
    use sqlx::Row as _;
    let text = |name: &str| r.try_get::<Option<String>, _>(name).ok().flatten();
    let int = |name: &str| r.try_get::<i64, _>(name).unwrap_or_default();
    let stored = text("protocols").unwrap_or_default();
    let protocols: Vec<&str> = stored.split(',').filter(|p| OtProtocol::from_id(p).is_some()).collect();
    json!({
        "id": int("id"), "ip": text("ip"), "mac": text("mac"), "protocols": protocols, "role": text("role"), "name": text("name"),
        "brand": text("brand"), "model": text("model"), "firmware": text("firmware"), "notes": text("notes"), "source": text("source"),
        "confirmed": int("confirmed") != 0, "bytes": int("bytes"), "first_seen": text("first_seen"), "last_seen": text("last_seen"),
        "edited_by": text("edited_by"), "edited_at": text("edited_at"), "kind": text("kind").unwrap_or_default(),
    })
}

const SELECT: &str = "SELECT id, ip, mac, protocols, role, name, brand, model, firmware, notes, source, confirmed, bytes, first_seen, last_seen, edited_by, edited_at, kind FROM ot_assets";

/// `GET /api/ot/assets`: every OT entry, devices first.
pub async fn list(State(ctx): State<AppContext>, scope: Scope) -> Response {
    // a restricted scope sees the OT entries placed in its site
    let in_scope = scope.ot("ot_assets");
    let sql = format!("{SELECT} WHERE 1=1{} ORDER BY role = 'device' DESC, ip LIMIT ?", in_scope.sql);
    let rows: Result<Vec<sqlx::sqlite::SqliteRow>, sqlx::Error> = async {
        ensure_table(&ctx.pool).await?;
        in_scope.bind(sqlx::query(&sql)).bind(MAX_ROWS).fetch_all(&ctx.pool).await
    }
    .await;
    match rows {
        Ok(rows) => Json(json!({ "assets": rows.iter().map(row_json).collect::<Vec<_>>(), "max_rows": max_rows(ctx.settings.lite), "protocols": OtProtocol::ALL.map(|p| p.id()) })).into_response(),
        Err(e) => {
            tracing::error!("OT assets not read: {e}");
            internal_server_error()
        }
    }
}

/// The Admin's changes from a PUT body; `Err(code)` names what was refused.
pub fn parse_update(body: &Value) -> Result<Vec<(&'static str, Value)>, &'static str> {
    let object = body.as_object().ok_or("invalid_body")?;
    let mut out = Vec::new();
    for (field, max) in EDITABLE {
        match object.get(field) {
            None => {}
            Some(Value::String(s)) => out.push((field, Value::String(clean_text(s, max)))),
            Some(_) => return Err("invalid_field"),
        }
    }
    match object.get("confirmed") {
        None => {}
        Some(Value::Bool(b)) => out.push(("confirmed", Value::from(i64::from(*b)))),
        Some(_) => return Err("invalid_field"),
    }
    if out.is_empty() {
        return Err("nothing_to_change");
    }
    Ok(out)
}

/// `PUT /api/ot/assets/:id` (Admin): name, brand, model, firmware, notes, confirmed.
pub async fn update(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(id): Path<String>, body: Bytes) -> Response {
    let id = match crate::util_parse::int_path("asset_id", id) {
        Ok(id) => id,
        Err(response) => return response,
    };
    let Ok(body) = serde_json::from_slice::<Value>(&body) else { return detail(StatusCode::BAD_REQUEST, "invalid_body") };
    let changes = match parse_update(&body) {
        Ok(changes) => changes,
        Err(code) => return detail(StatusCode::BAD_REQUEST, code),
    };
    let user = crate::security_routes::current_user(&ctx, peer, &headers, "/api/ot/assets").await;
    let result: Result<u64, sqlx::Error> = async {
        ensure_table(&ctx.pool).await?;
        let mut tx = ctx.pool.begin().await?;
        let mut affected = 0;
        for (field, value) in &changes {
            // `field` is one of the fixed names above, never request text
            let sql = format!("UPDATE ot_assets SET {field} = ?, edited_by = ?, edited_at = ? WHERE id = ?");
            let q = sqlx::query(&sql);
            let q = match value {
                Value::String(s) => q.bind(s.clone()),
                other => q.bind(other.as_i64().unwrap_or_default()),
            };
            affected = q.bind(&user).bind(crate::util_time::now_iso()).bind(id).execute(&mut *tx).await?.rows_affected();
        }
        tx.commit().await?;
        Ok(affected)
    }
    .await;
    match result {
        Ok(0) => detail(StatusCode::NOT_FOUND, "not_found"),
        Ok(_) => {
            let ip = crate::firewall::client_ip(peer.ip(), &headers);
            ctx.audit.record("OT_ASSET_UPDATED", &format!("OT asset {id} edited by '{user}'"), &ip);
            // session 19e: brand, model or firmware may have changed, so the asset is matched again
            crate::ot_vulns::check_asset(&ctx, id);
            one(&ctx, id).await
        }
        Err(e) => {
            tracing::error!("OT asset {id} not updated: {e}");
            internal_server_error()
        }
    }
}

async fn one(ctx: &AppContext, id: i64) -> Response {
    match sqlx::query(&format!("{SELECT} WHERE id = ?")).bind(id).fetch_optional(&ctx.pool).await {
        Ok(Some(row)) => Json(row_json(&row)).into_response(),
        Ok(None) => detail(StatusCode::NOT_FOUND, "not_found"),
        Err(e) => {
            tracing::error!("OT asset {id} not read: {e}");
            internal_server_error()
        }
    }
}

/// `DELETE /api/ot/assets/:id` (Admin). A deleted endpoint comes back if it talks again.
pub async fn delete(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let id = match crate::util_parse::int_path("asset_id", id) {
        Ok(id) => id,
        Err(response) => return response,
    };
    let result = async {
        ensure_table(&ctx.pool).await?;
        sqlx::query("DELETE FROM ot_assets WHERE id = ?").bind(id).execute(&ctx.pool).await
    }
    .await;
    match result {
        Ok(r) if r.rows_affected() == 0 => detail(StatusCode::NOT_FOUND, "not_found"),
        Ok(_) => {
            let user = crate::security_routes::current_user(&ctx, peer, &headers, "/api/ot/assets").await;
            let ip = crate::firewall::client_ip(peer.ip(), &headers);
            ctx.audit.record("OT_ASSET_DELETED", &format!("OT asset {id} deleted by '{user}'"), &ip);
            // session 19e: its findings and notices go with it
            if let Err(e) = crate::ot_vulns::forget_asset(&ctx.pool, id).await {
                tracing::warn!("OT asset {id}: vulnerability results not removed: {e}");
            }
            Json(json!({ "deleted": id })).into_response()
        }
        Err(e) => {
            tracing::error!("OT asset {id} not deleted: {e}");
            internal_server_error()
        }
    }
}

/// `POST /api/ot/refresh` (Admin): reads the latest LAN scan again (nothing is sent anywhere).
pub async fn refresh(State(ctx): State<AppContext>) -> Response {
    match refresh_from_scan(&ctx.pool, ctx.settings.lite).await {
        Ok(added) => Json(json!({ "added": added })).into_response(),
        Err(e) => {
            tracing::error!("OT refresh failed: {e}");
            internal_server_error()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_text_is_cleaned_and_cut() {
        assert_eq!(clean_text(" a\u{0}b\nc\u{202e} ", 10), "abc");
        assert_eq!(clean_text(&"x".repeat(500), MAX_TEXT).len(), MAX_TEXT);
    }

    #[test]
    fn reads_brand_model_and_firmware_from_sys_descr() {
        let (brand, model, firmware) = parse_sys_descr("Siemens, SIMATIC S7, CPU-1500, 6ES7 511-1AK02-0AB0, HW: 2, FW: V2.8.3");
        assert_eq!((brand.as_str(), model.as_str(), firmware.as_str()), ("Siemens", "SIMATIC S7 CPU-1500", "V2.8.3"));
        let (_, _, fw) = parse_sys_descr("<script>alert(1)</script>\u{7}");
        assert_eq!(fw, "");
    }

    #[test]
    fn vendors_and_updates() {
        assert!(is_ot_vendor("Siemens AG"));
        assert!(is_ot_vendor("WAGO Kontakttechnik GmbH"));
        assert!(!is_ot_vendor("Apple, Inc."));
        let changes = parse_update(&json!({ "name": "Press 3\u{0}", "confirmed": true, "ignored": 1 })).unwrap();
        assert_eq!(changes, vec![("name", json!("Press 3")), ("confirmed", json!(1))]);
        assert_eq!(parse_update(&json!({ "name": 5 })), Err("invalid_field"));
        assert_eq!(parse_update(&json!({})), Err("nothing_to_change"));
        assert_eq!(merge_protocols("s7comm,bogus", OtProtocol::ModbusTcp), "modbus_tcp,s7comm");
    }

    #[tokio::test]
    async fn sightings_fill_the_inventory_up_to_the_cap() {
        let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
        let s = |ip: &str, server| OtSighting { ip: ip.parse().unwrap(), protocol: OtProtocol::ModbusTcp, server, bytes: 10 };
        note_sightings(&pool, &[s("10.0.0.9", false), s("10.0.0.10", true)], false).await.unwrap();
        note_sightings(&pool, &[s("10.0.0.9", true)], false).await.unwrap();
        let rows: Vec<(String, String, i64)> = sqlx::query_as("SELECT ip, role, bytes FROM ot_assets ORDER BY ip").fetch_all(&pool).await.unwrap();
        assert_eq!(rows, vec![("10.0.0.10".into(), "device".into(), 10), ("10.0.0.9".into(), "device".into(), 20)]);
        let many: Vec<OtSighting> = (0..1100).map(|i| s(&format!("10.1.{}.{}", i / 250, i % 250 + 1), true)).collect();
        note_sightings(&pool, &many, true).await.unwrap();
        assert_eq!(count(&pool).await.unwrap(), MAX_ROWS / 2);
        assert!(note_snmp_identity(&pool, "10.0.0.10".parse().unwrap(), "Schneider Electric, BMX P34 2020, V3.10").await.unwrap());
        let brand: String = sqlx::query_scalar("SELECT brand FROM ot_assets WHERE ip = '10.0.0.10'").fetch_one(&pool).await.unwrap();
        assert_eq!(brand, "Schneider");
        assert!(!note_snmp_identity(&pool, "10.9.9.9".parse().unwrap(), "x").await.unwrap(), "never creates rows");
    }
}
