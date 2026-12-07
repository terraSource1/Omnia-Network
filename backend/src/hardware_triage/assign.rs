// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! `POST /api/hardware/new/:mac/assign`: sorts one device into an area with that area's own create
//! code, and records the decision.
//!
//! Body `{area, type, name, department_id?, room_id?, department?, notes?, ip?}`; `department` (session
//! 4i) is the name of a department made in Configurazione › Sedi e reparti, used when no
//! Structure Monitor sector (`department_id`) or room is chosen. The device may be in the list
//! of new devices or typed by hand (then `ip` is its address); MAC and IP are checked. The caller
//! needs the level and area of the target area's own route (`target`), checked by the same access
//! control as that route. A device already in the inventory, in the exceptions or sorted into IoT,
//! OT or SNMP is refused with 409 `{"detail": "already_registered", "area": ...}` (session 4g: where
//! it is, one of `REGISTERED_AREAS`, so the window can say "already among the smart devices").
//!
//! - `it` / `printer` / `biomed`: an `Asset_Hardware` row (`it_assets_routes::new_asset`), its room
//!   (`sector_rooms::set_device_room`) and the decision in one transaction; `id` is the row id (the
//!   biomedical card links it as `hardware_id`).
//! - `exception`: a `Network_Exceptions` row (`it_assets_routes::new_exception`) and the decision in
//!   one transaction; `id` is the exception id.
//! - `snmp`: the decision only; `prefill` `{address, name}` for the SNMP form (credentials are typed
//!   there).
//! - `iot`: the decision (part B's `PUT /api/iot/devices/:mac/category` set the category; a type
//!   sent here is confirmed when no person set one yet); `id` null.
//! - `ot`: an OT inventory entry (`ot_assets::add_discovered_in`) and the decision in one
//!   transaction; `id` is the `ot_assets` id.

use super::{catalogue, listing, AREAS};
use crate::access_control::{self, Access};
use crate::context::AppContext;
use crate::device_triage::{normalize_mac, shown_text};
use axum::body::Bytes;
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use std::net::{Ipv4Addr, SocketAddr};

/// Characters of a name and of the notes at most.
const MAX_NAME_CHARS: usize = 120;
const MAX_NOTES_CHARS: usize = 500;
/// The department of a device sorted without one (the fleet scanner's register window did the same).
const NO_DEPARTMENT: &str = "Generale";
const AUDIT_PATH: &str = "/api/hardware/new/assign";

pub fn refuse(status: StatusCode, code: &str) -> Response {
    (status, Json(json!({ "detail": code, "code": code, "error": code }))).into_response()
}

/// Where an already registered device is: the inventory (`Asset_Hardware`), the exceptions
/// (`Network_Exceptions`) or the earlier IoT / OT / SNMP decision.
pub const REGISTERED_AREAS: [&str; 5] = ["inventory", "exception", "iot", "ot", "snmp"];

/// 409 `already_registered` naming where the device is (`REGISTERED_AREAS`).
pub fn already_registered(area: &'static str) -> Response {
    let code = "already_registered";
    (StatusCode::CONFLICT, Json(json!({ "detail": code, "code": code, "error": code, "area": area }))).into_response()
}

pub fn storage_error(e: sqlx::Error) -> Response {
    tracing::warn!("hardware triage storage error: {e}");
    refuse(StatusCode::INTERNAL_SERVER_ERROR, "storage")
}

/// A checked assign body.
#[derive(Debug, Clone, PartialEq)]
pub struct Assign {
    pub area: &'static str,
    pub kind: String,
    pub name: String,
    pub department_id: Option<i64>,
    pub room_id: Option<i64>,
    pub department: String,
    pub notes: String,
    pub ip: Option<String>,
}

fn text_field(body: &Value, key: &str, max: usize) -> Result<String, &'static str> {
    match body.get(key) {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(s)) => {
            let bidi = |c: char| matches!(c, '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}');
            let clean: String = s.chars().filter(|c| !c.is_control() && !bidi(*c)).collect::<String>().trim().to_string();
            if clean.chars().count() > max {
                Err("invalid_input")
            } else {
                Ok(clean)
            }
        }
        Some(_) => Err("invalid_input"),
    }
}

fn id_field(body: &Value, key: &str) -> Result<Option<i64>, &'static str> {
    match body.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v.as_i64().filter(|id| *id > 0).map(Some).ok_or("invalid_input"),
    }
}

/// The body checked against the area and the catalogue; the error is a refusal code.
pub fn parse(raw: &[u8]) -> Result<Assign, &'static str> {
    let body: Value = serde_json::from_slice(raw).ok().filter(Value::is_object).ok_or("invalid_input")?;
    let area = body["area"].as_str().and_then(|a| AREAS.iter().find(|known| **known == a)).copied().ok_or("invalid_area")?;
    let kind = text_field(&body, "type", MAX_NAME_CHARS)?;
    let type_ok = if catalogue::type_required(area) {
        catalogue::is_type_of(area, &kind)
    } else {
        kind.is_empty() || catalogue::is_type_of(area, &kind)
    };
    if !type_ok {
        return Err("invalid_type");
    }
    let name = text_field(&body, "name", MAX_NAME_CHARS)?;
    if name.is_empty() && matches!(area, "it" | "printer" | "biomed" | "ot") {
        return Err("name_required");
    }
    let (department_id, room_id) = (id_field(&body, "department_id")?, id_field(&body, "room_id")?);
    if area == "biomed" && department_id.is_none() && room_id.is_none() {
        return Err("department_required");
    }
    let department = text_field(&body, "department", MAX_NAME_CHARS)?;
    let notes = text_field(&body, "notes", MAX_NOTES_CHARS)?;
    let ip = match body.get("ip") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if s.trim().is_empty() => None,
        Some(Value::String(s)) => Some(valid_ip(s).ok_or("invalid_ip")?),
        Some(_) => return Err("invalid_ip"),
    };
    Ok(Assign { area, kind, name, department_id, room_id, department, notes, ip })
}

/// A unicast IPv4 address, as `POST /api/it-assets/devices` accepts it.
fn valid_ip(raw: &str) -> Option<String> {
    let ip: Ipv4Addr = raw.trim().parse().ok()?;
    (crate::py_compat::validate_ipv4(&ip.to_string()) && !ip.is_unspecified() && !ip.is_broadcast()).then(|| ip.to_string())
}

/// The route whose level and area the caller needs for `area`: the target area's own create route.
pub fn target(area: &str, mac: &str) -> (Method, String) {
    match area {
        "exception" => (Method::POST, "/api/it-assets/exceptions".into()),
        "snmp" => (Method::POST, "/api/snmp/devices".into()),
        "iot" => (Method::PUT, format!("/api/iot/devices/{mac}/category")),
        "ot" => (Method::POST, format!("/api/iot/devices/{mac}/ot-inventory")),
        _ => (Method::POST, "/api/it-assets/devices".into()),
    }
}

async fn may_sort_into(ctx: &AppContext, peer: SocketAddr, headers: &HeaderMap, area: &str, mac: &str) -> bool {
    let (method, path) = target(area, mac);
    matches!(access_control::check(&ctx.pool, &ctx.settings, &method, &path, peer.ip(), headers).await, Access::Allowed(_))
}

/// Where the device already is (`REGISTERED_AREAS`): the inventory, the exceptions or the IoT, OT
/// or SNMP decision; `None` when it is new.
async fn registered_area(ctx: &AppContext, mac: &str) -> Result<Option<&'static str>, sqlx::Error> {
    let found: Option<String> = sqlx::query_scalar(
        "SELECT 'inventory' FROM Asset_Hardware WHERE UPPER(TRIM(MAC_Address)) = ?1 \
         UNION ALL SELECT 'exception' FROM Network_Exceptions WHERE UPPER(TRIM(MAC_Address)) = ?1 LIMIT 1",
    )
    .bind(mac)
    .fetch_optional(&ctx.pool)
    .await?;
    if let Some(area) = found.and_then(|f| REGISTERED_AREAS.into_iter().find(|known| *known == f)) {
        return Ok(Some(area));
    }
    Ok(super::area_elsewhere(&ctx.pool, mac).await)
}

/// What the network told about the device: its address, name and vendor (cleaned).
#[derive(Debug, Default)]
pub struct Seen {
    pub ip: Option<String>,
    pub hostname: String,
    pub vendor: String,
}

async fn seen(ctx: &AppContext, mac: &str) -> Result<Seen, sqlx::Error> {
    let listed = listing::new_devices(ctx, Some(mac)).await?;
    let Some(item) = listed.first() else { return Ok(Seen::default()) };
    let field = |k: &str| item[k].as_str().map(shown_text).unwrap_or_default();
    Ok(Seen { ip: valid_ip(&field("ip")), hostname: field("hostname"), vendor: field("vendor") })
}

/// The department name and room of an inventory device; the error is a refusal.
async fn place(ctx: &AppContext, a: &Assign) -> Result<(String, Option<i64>), Response> {
    if a.department_id.is_none() && a.room_id.is_none() && !a.department.is_empty() {
        // a department of Sedi e reparti: it must exist (it has no rooms)
        let known: Option<String> = sqlx::query_scalar("SELECT name FROM departments WHERE name = ?")
            .bind(&a.department)
            .fetch_optional(&ctx.pool)
            .await
            .map_err(storage_error)?;
        return known.map(|name| (name, None)).ok_or_else(|| refuse(StatusCode::NOT_FOUND, "not_found"));
    }
    let resolved = crate::biomed::routes::store::resolve_location(&ctx.pool, a.department_id, a.room_id).await.map_err(storage_error)?;
    match resolved {
        Ok(location) => Ok((location.sector.map_or_else(|| NO_DEPARTMENT.to_string(), |(_, name)| name), location.room_id)),
        Err("room_mismatch") => Err(refuse(StatusCode::BAD_REQUEST, "invalid_room")),
        Err(_) => Err(refuse(StatusCode::NOT_FOUND, "not_found")),
    }
}

fn is_unique_violation(e: &sqlx::Error) -> bool {
    matches!(e, sqlx::Error::Database(d) if d.is_unique_violation())
}

/// `it` / `printer` / `biomed`: the inventory row, its room and the decision, in one transaction.
async fn into_inventory(ctx: &AppContext, mac: &str, ip: &str, a: &Assign, by: &str) -> Result<i64, Response> {
    let (department, room) = place(ctx, a).await?;
    let body = json!({ "Nome": a.name, "Tipo_Dispositivo": a.kind, "Reparto": department, "MAC_Address": mac, "IP_Address": ip, "Note": a.notes });
    let asset = crate::it_assets_routes::new_asset(ctx, &Bytes::from(body.to_string())).map_err(|_| refuse(StatusCode::BAD_REQUEST, "invalid_input"))?;
    let write = async {
        super::ensure_schema(&ctx.pool).await?;
        if room.is_some() {
            crate::biomed::db::ensure_schema(&ctx.pool).await?;
        }
        let mut tx = ctx.pool.begin().await?;
        let id = crate::it_assets_routes::insert_asset(&mut *tx, &asset).await?;
        if room.is_some() {
            crate::sector_rooms::set_device_room(&mut *tx, id, room).await?;
        }
        super::record(&mut *tx, mac, ip, a.area, by).await?;
        tx.commit().await?;
        Ok::<_, sqlx::Error>(id)
    };
    match write.await {
        Ok(id) => Ok(id),
        Err(e) if is_unique_violation(&e) => Err(already_registered("inventory")),
        Err(e) => Err(storage_error(e)),
    }
}

/// `exception`: the exception row and the decision, in one transaction.
async fn into_exceptions(ctx: &AppContext, mac: &str, ip: &str, a: &Assign, by: &str) -> Result<i64, Response> {
    let body = json!({ "MAC_Address": mac, "IP_Address": ip, "Hostname": a.name, "Motivo": a.notes });
    let exception = crate::it_assets_routes::new_exception(&Bytes::from(body.to_string())).map_err(|_| refuse(StatusCode::BAD_REQUEST, "invalid_input"))?;
    let write = async {
        super::ensure_schema(&ctx.pool).await?;
        let mut tx = ctx.pool.begin().await?;
        let id = crate::it_assets_routes::insert_exception(&mut *tx, &exception).await?;
        super::record(&mut *tx, mac, ip, a.area, by).await?;
        tx.commit().await?;
        Ok::<_, sqlx::Error>(id)
    };
    match write.await {
        Ok(id) => Ok(id),
        Err(e) if is_unique_violation(&e) => Err(already_registered("exception")),
        Err(e) => Err(storage_error(e)),
    }
}

async fn record_only(ctx: &AppContext, mac: &str, ip: &str, area: &str, by: &str) -> Result<(), Response> {
    let write = async {
        super::ensure_schema(&ctx.pool).await?;
        super::record(&ctx.pool, mac, ip, area, by).await
    };
    write.await.map_err(storage_error)
}

/// `POST /api/hardware/new/:mac/assign`
pub async fn assign(ctx: &AppContext, peer: SocketAddr, headers: &HeaderMap, raw_mac: &str, body: &[u8]) -> Response {
    let Some(mac) = normalize_mac(raw_mac) else { return refuse(StatusCode::BAD_REQUEST, "invalid_mac") };
    let a = match parse(body) {
        Ok(a) => a,
        Err(code) => return refuse(if code == "invalid_ip" || code == "invalid_input" { StatusCode::BAD_REQUEST } else { StatusCode::UNPROCESSABLE_ENTITY }, code),
    };
    if !may_sort_into(ctx, peer, headers, a.area, &mac).await {
        return refuse(StatusCode::FORBIDDEN, "forbidden");
    }
    match registered_area(ctx, &mac).await {
        Ok(Some(area)) => return already_registered(area),
        Ok(None) => {}
        Err(e) => return storage_error(e),
    }
    let seen = match seen(ctx, &mac).await {
        Ok(seen) => seen,
        Err(e) => return storage_error(e),
    };
    let ip = a.ip.clone().or(seen.ip.clone());
    let ip_needed = a.area != "exception" && a.area != "iot";
    if ip_needed && ip.is_none() {
        return refuse(StatusCode::BAD_REQUEST, "invalid_ip");
    }
    let ip = ip.unwrap_or_default();
    let by = crate::security_routes::current_user(ctx, peer, headers, AUDIT_PATH).await;
    let done: Result<(Option<i64>, Option<Value>), Response> = match a.area {
        "it" | "printer" | "biomed" => into_inventory(ctx, &mac, &ip, &a, &by).await.map(|id| (Some(id), None)),
        "exception" => into_exceptions(ctx, &mac, &ip, &a, &by).await.map(|id| (Some(id), None)),
        "snmp" => {
            let name = if a.name.is_empty() { seen.hostname.clone() } else { a.name.clone() };
            record_only(ctx, &mac, &ip, "snmp", &by).await.map(|()| (None, Some(json!({ "address": ip, "name": name }))))
        }
        "iot" => into_iot(ctx, &mac, &ip, &a, &by).await,
        _ => into_ot(ctx, &mac, &ip, &a, &seen, &by).await,
    };
    let (id, prefill) = match done {
        Ok(done) => done,
        Err(refusal) => return refusal,
    };
    // a registration Omnia proposed for this device no longer waits in the action log (4h V1-15)
    if let Err(e) = crate::automation_log::close_open(ctx, crate::device_triage::ACTIVITY, crate::device_triage::ACTION, &mac, "already registered", &by).await {
        tracing::warn!("hardware triage: proposals of {mac} not closed: {e}");
    }
    let text = format!("Device {mac} ({ip}) sorted into {}", a.area);
    crate::vuln::routes::audit(ctx, peer, headers, AUDIT_PATH, "HARDWARE_SORTED", &text).await;
    Json(json!({ "status": "assigned", "area": a.area, "id": id, "prefill": prefill })).into_response()
}

/// `iot`: the decision; the window set the category through part B's route first. When it sent a
/// type and no person set the category yet, the category is confirmed here (`iot::manual`), in the
/// same transaction. `id` stays null.
async fn into_iot(ctx: &AppContext, mac: &str, ip: &str, a: &Assign, by: &str) -> Result<(Option<i64>, Option<Value>), Response> {
    // the category chosen in the window is the newest decision, confirmed with the sorting
    let confirm = !a.kind.is_empty();
    let prepare = async {
        super::ensure_schema(&ctx.pool).await?;
        if confirm {
            crate::iot::db::ensure_manual_columns(&ctx.pool).await?;
        }
        Ok::<_, sqlx::Error>(())
    };
    prepare.await.map_err(storage_error)?;
    let mut tx = ctx.pool.begin().await.map_err(storage_error)?;
    if confirm {
        crate::iot::manual::confirm_in(&mut *tx, mac, ip, &a.kind, true, by).await.map_err(IntoResponse::into_response)?;
    }
    super::record(&mut *tx, mac, ip, "iot", by).await.map_err(storage_error)?;
    tx.commit().await.map_err(storage_error)?;
    Ok((None, None))
}

/// `ot`: the OT inventory entry (`ot_assets::add_discovered_in`, an address already listed keeps
/// its entry) and the decision, in one transaction; `id` is the `ot_assets` id.
async fn into_ot(ctx: &AppContext, mac: &str, ip: &str, a: &Assign, seen: &Seen, by: &str) -> Result<(Option<i64>, Option<Value>), Response> {
    let verdict = crate::iot::manual::verdict(&ctx.pool, mac).await.map_err(IntoResponse::into_response)?;
    let (model, vendor) = match &verdict {
        Some(v) => (v.model.clone(), if v.vendor.is_empty() { seen.vendor.clone() } else { v.vendor.clone() }),
        None => (String::new(), seen.vendor.clone()),
    };
    let device = crate::ot_assets::DiscoveredDevice { ip, mac, vendor: &vendor, name: &a.name, kind: &a.kind, model: &model, firmware: "" };
    let prepare = async {
        super::ensure_schema(&ctx.pool).await?;
        crate::ot_assets::ensure_table(&ctx.pool).await
    };
    prepare.await.map_err(storage_error)?;
    let ot_refusal = |e: crate::ot_assets::OtAddError| match e {
        crate::ot_assets::OtAddError::Storage(e) => storage_error(e),
        other => refuse(StatusCode::BAD_REQUEST, other.code()),
    };
    let mut tx = ctx.pool.begin().await.map_err(storage_error)?;
    let added = crate::ot_assets::add_discovered_in(&mut *tx, &device, crate::ot_assets::SOURCE_TRIAGE).await.map_err(ot_refusal)?;
    super::record(&mut *tx, mac, ip, "ot", by).await.map_err(storage_error)?;
    tx.commit().await.map_err(storage_error)?;
    Ok((Some(added.id()), None))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(v: Value) -> Result<Assign, &'static str> {
        parse(v.to_string().as_bytes())
    }

    #[test]
    fn bodies_are_checked_against_the_area_and_the_catalogue() {
        let ok = body(json!({ "area": "it", "type": "PC Fisso", "name": " PC 1\u{7} ", "department_id": 3, "ip": "192.0.2.4" })).unwrap();
        assert_eq!((ok.area, ok.kind.as_str(), ok.name.as_str(), ok.department_id, ok.ip.as_deref()), ("it", "PC Fisso", "PC 1", Some(3), Some("192.0.2.4")));
        assert_eq!(body(json!({ "area": "garage", "type": "", "name": "x" })), Err("invalid_area"));
        assert_eq!(body(json!({ "type": "PC Fisso", "name": "x" })), Err("invalid_area"));
        assert_eq!(body(json!({ "area": "it", "type": "camera", "name": "x" })), Err("invalid_type"), "an IoT category is no inventory type");
        assert_eq!(body(json!({ "area": "it", "type": "", "name": "x" })), Err("invalid_type"));
        assert_eq!(body(json!({ "area": "snmp", "type": "PC Fisso" })), Err("invalid_type"));
        assert_eq!(body(json!({ "area": "it", "type": "PC Fisso", "name": "" })), Err("name_required"));
        assert_eq!(body(json!({ "area": "biomed", "type": "Pompa Infusionale", "name": "P" })), Err("department_required"));
        assert_eq!(body(json!({ "area": "it", "type": "PC Fisso", "name": "x", "ip": "300.1.1.1" })), Err("invalid_ip"));
        assert_eq!(body(json!({ "area": "it", "type": "PC Fisso", "name": "x", "ip": "224.0.0.1" })), Err("invalid_ip"));
        assert_eq!(body(json!({ "area": "it", "type": "PC Fisso", "name": "x", "room_id": -1 })), Err("invalid_input"));
        assert_eq!(body(json!({ "area": "it", "type": "PC Fisso", "name": "x".repeat(121) })), Err("invalid_input"));
        assert_eq!(parse(b"[1]"), Err("invalid_input"));
        // SNMP, exception and IoT take no type (IoT's category goes through part B's route)
        for area in ["snmp", "exception", "iot"] {
            assert!(body(json!({ "area": area, "type": "" })).is_ok(), "{area}");
        }
        assert!(body(json!({ "area": "iot", "type": "camera" })).is_ok());
        assert!(body(json!({ "area": "ot", "type": "plc", "name": "PLC 1" })).is_ok());
    }

    #[test]
    fn each_area_is_checked_as_its_own_create_route() {
        assert_eq!(target("it", "M").1, "/api/it-assets/devices");
        assert_eq!(target("biomed", "M").1, "/api/it-assets/devices");
        assert_eq!(target("exception", "M").1, "/api/it-assets/exceptions");
        assert_eq!(target("snmp", "M").1, "/api/snmp/devices");
        assert_eq!(target("iot", "M"), (Method::PUT, "/api/iot/devices/M/category".into()));
        assert_eq!(target("ot", "M").1, "/api/iot/devices/M/ot-inventory");
    }
}
