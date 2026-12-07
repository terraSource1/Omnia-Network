// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! `/api/structure/*`. Reads answer within the caller's `Scope`. Rooms and device placements are
//! Management level (`is_room_write`, decision 4A of session 4p) and refused to restricted
//! (Local) scopes, because a placement changes what other sites see (`scope_rules`); places
//! (sites) and kits are Admin level. Writes go to the security audit log by id only (names are
//! user text).
//!
//! - `GET /api/structure/tree`: `Tree` (sites with their rooms)
//! - `GET /api/structure/sites/:id/devices`: `{site_id, zones: {<zone id>: [ZoneDevice]}, truncated,
//!   limit}` (404 outside the scope)
//! - `GET /api/structure/zones/:id/devices`: `{zone_id, devices}` (404 outside the scope)
//! - `GET /api/structure/legacy-locations`: `{locations: [{location, site_id}]}` (Admin roles)
//! - `GET /api/structure/unplaced?q=`: `{devices, total, limit}`, devices placed in no room with
//!   `suggested_zone_id` (Management roles that see every site)
//! - `POST /api/structure/sites` `{name, legacy_location}`, `POST /api/structure/sites/:id/zones`
//!   `{name, label?, department?}`: 201 `{id}`
//! - `PUT`/`DELETE /api/structure/{sites,zones}/:id`; a room that holds devices is deleted only
//!   with `?devices=unplace` (they stay in the inventory, in no room) or
//!   `?devices=move&to=<zone id>`, otherwise 409 `has_devices`
//! - `POST /api/structure/zones/:id/move` `{parent_id?: <site id>, position?}`,
//!   `POST /api/structure/sites/:id/move` `{position}` (`moves`)
//! - `PUT /api/structure/devices/:kind/:id` `{zone_id: <id> | null}` (kind `hardware` or `ot`)
//! - `PUT /api/structure/devices` `{items: [{kind, id, zone_id}]}`: at most 200, all or none
//! - the building and floor routes of the older hierarchy answer 410 `levels_removed`
//!
//! Until the conversion of the older shape is done (`convert`), every route here answers 503
//! `conversion_pending`. Refusals are `{"detail": <English text>, "code": <fixed code>}`.

use super::moves;
use super::scope::Scope;
use super::store::{self, DeviceKind, Node, WriteError, ZoneDevices};
use crate::access_control::{self, role_level, Access, Level};
use crate::context::AppContext;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::net::SocketAddr;

const BASE: &str = "/api/structure/tree";

fn refused(status: StatusCode, text: &str, code: &str) -> Response {
    (status, Json(json!({ "detail": text, "code": code }))).into_response()
}

fn storage_error(e: sqlx::Error) -> Response {
    tracing::warn!("structure storage error: {e}");
    refused(StatusCode::INTERNAL_SERVER_ERROR, "Storage error", "storage")
}

fn not_found() -> Response {
    refused(StatusCode::NOT_FOUND, "Not found", "not_found")
}

fn write_error(e: WriteError) -> Response {
    match e {
        WriteError::NotFound => not_found(),
        WriteError::Full => refused(StatusCode::CONFLICT, "Limit reached", "limit_reached"),
        WriteError::Duplicate => refused(StatusCode::CONFLICT, "Name already in use", "duplicate"),
        WriteError::HasChildren => refused(StatusCode::CONFLICT, "Remove the rooms of the place first", "has_children"),
        WriteError::HasDevices => refused(StatusCode::CONFLICT, "Say what happens to the devices of the room", "has_devices"),
        WriteError::BadMove => refused(StatusCode::BAD_REQUEST, "This move is not possible", "bad_move"),
        WriteError::Db(e) => storage_error(e),
    }
}

fn parse_id(raw: &str) -> Result<i64, Response> {
    raw.parse::<i64>().ok().filter(|id| *id > 0).ok_or_else(not_found)
}

/// Whether `method path` writes rooms or placements (Management level, decision 4A):
/// `POST /api/structure/sites/:id/zones`, `PUT`/`DELETE /api/structure/zones/:id`,
/// `POST /api/structure/zones/:id/move`, `PUT /api/structure/devices` and
/// `PUT /api/structure/devices/:kind/:id`.
pub fn is_room_write(method: &Method, path: &str) -> bool {
    let Some(rest) = path.strip_prefix("/api/structure/") else { return false };
    let parts: Vec<&str> = rest.trim_end_matches('/').split('/').collect();
    let id = |s: &str| !s.is_empty() && !s.contains(['?', '#']);
    match (method.as_str(), parts.as_slice()) {
        ("POST", ["sites", s, "zones"]) => id(s),
        ("PUT" | "DELETE", ["zones", z]) => id(z),
        ("POST", ["zones", z, "move"]) => id(z),
        ("PUT", ["devices"]) => true,
        ("PUT", ["devices", k, d]) => id(k) && id(d),
        _ => false,
    }
}

/// The scope of the request: the session user's, everything for the local console, nothing
/// when no user can be told.
pub async fn request_scope(ctx: &AppContext, peer: SocketAddr, headers: &HeaderMap) -> Result<Scope, sqlx::Error> {
    match access_control::check(&ctx.pool, &ctx.settings, &Method::GET, BASE, peer.ip(), headers).await {
        Access::Allowed(Some(session)) => Scope::of_user(&ctx.pool, &session.username, &session.role).await,
        Access::Allowed(None) => Ok(Scope::admin()),
        _ => Ok(Scope::nobody()),
    }
}

async fn user(ctx: &AppContext, peer: SocketAddr, headers: &HeaderMap) -> String {
    crate::security_routes::current_user(ctx, peer, headers, BASE).await
}

async fn audit(ctx: &AppContext, peer: SocketAddr, headers: &HeaderMap, action: &str, text: &str) {
    crate::vuln::routes::audit(ctx, peer, headers, BASE, action, text).await;
}

/// The tables exist and are converted (503 `conversion_pending` before).
pub async fn ready(ctx: &AppContext) -> Result<(), Response> {
    store::ensure_tables(&ctx.pool).await.map_err(storage_error)?;
    match super::convert::is_pending(&ctx.pool).await {
        Ok(false) => Ok(()),
        Ok(true) => Err(refused(StatusCode::SERVICE_UNAVAILABLE, "Places and rooms are being converted: try again after the next restart", "conversion_pending")),
        Err(e) => Err(storage_error(e)),
    }
}

/// `GET /api/structure/tree`
pub async fn get_tree(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap) -> Response {
    if let Err(r) = ready(&ctx).await {
        return r;
    }
    let scope = match request_scope(&ctx, peer, &headers).await {
        Ok(s) => s,
        Err(e) => return storage_error(e),
    };
    match super::tree(&ctx.pool, &scope).await {
        Ok(t) => Json(t).into_response(),
        Err(e) => storage_error(e),
    }
}

/// `GET /api/structure/zones/:id/devices`
pub async fn get_zone_devices(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(raw): Path<String>) -> Response {
    let id = match parse_id(&raw) {
        Ok(id) => id,
        Err(r) => return r,
    };
    if let Err(r) = ready(&ctx).await {
        return r;
    }
    let scope = match request_scope(&ctx, peer, &headers).await {
        Ok(s) => s,
        Err(e) => return storage_error(e),
    };
    match super::zone_devices(&ctx.pool, &scope, id).await {
        Ok(Some(devices)) => Json(json!({ "zone_id": id, "devices": devices })).into_response(),
        Ok(None) => not_found(),
        Err(e) => storage_error(e),
    }
}

/// `GET /api/structure/sites/:id/devices`
pub async fn get_site_devices(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(raw): Path<String>) -> Response {
    let id = match parse_id(&raw) {
        Ok(id) => id,
        Err(r) => return r,
    };
    if let Err(r) = ready(&ctx).await {
        return r;
    }
    let scope = match request_scope(&ctx, peer, &headers).await {
        Ok(s) => s,
        Err(e) => return storage_error(e),
    };
    match super::site_devices(&ctx.pool, &scope, id).await {
        Ok(Some((zones, truncated))) => {
            let zones: Map<String, Value> = zones.into_iter().map(|(z, devices)| (z.to_string(), json!(devices))).collect();
            Json(json!({ "site_id": id, "zones": zones, "truncated": truncated, "limit": super::tree::SITE_DEVICES_LIMIT })).into_response()
        }
        Ok(None) => not_found(),
        Err(e) => storage_error(e),
    }
}

/// `GET /api/structure/legacy-locations` (Admin-level roles: it lists every location in use)
pub async fn get_legacy_locations(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap) -> Response {
    let scope = match request_scope(&ctx, peer, &headers).await {
        Ok(s) => s,
        Err(e) => return storage_error(e),
    };
    if role_level(&scope.role) != Level::Admin {
        return refused(StatusCode::FORBIDDEN, "Administrators only", "forbidden");
    }
    if let Err(r) = ready(&ctx).await {
        return r;
    }
    match store::legacy_locations(&ctx.pool).await {
        Ok(rows) => Json(json!({ "locations": rows.iter().map(|(l, s)| json!({ "location": l, "site_id": s })).collect::<Vec<Value>>() })).into_response(),
        Err(e) => storage_error(e),
    }
}

/// Longest search text for `GET /api/structure/unplaced` (characters).
const SEARCH_MAX_CHARS: usize = 80;

/// `GET /api/structure/unplaced?q=` (Management-level roles that see every site: they place
/// devices, and it lists devices of every site)
pub async fn get_unplaced(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Query(params): Query<HashMap<String, String>>) -> Response {
    let scope = match request_scope(&ctx, peer, &headers).await {
        Ok(s) => s,
        Err(e) => return storage_error(e),
    };
    if role_level(&scope.role) < Level::Management || !scope.sees_everything() {
        return refused(StatusCode::FORBIDDEN, "Managers of every site only", "forbidden");
    }
    if let Err(r) = ready(&ctx).await {
        return r;
    }
    let search: String = params.get("q").map(String::as_str).unwrap_or("").chars().take(SEARCH_MAX_CHARS).collect();
    match super::unplaced_devices(&ctx.pool, &scope, &search).await {
        Ok((devices, total)) => Json(json!({ "devices": devices, "total": total, "limit": super::tree::UNPLACED_LIMIT })).into_response(),
        Err(e) => storage_error(e),
    }
}

async fn create(ctx: AppContext, peer: SocketAddr, headers: HeaderMap, node: Node, parent: Option<&str>, body: Bytes) -> Response {
    let parent = match parent.map(parse_id).transpose() {
        Ok(p) => p,
        Err(r) => return r,
    };
    let draft = match store::parse_draft(node, &body) {
        Ok(d) => d,
        Err(code) => return refused(StatusCode::BAD_REQUEST, "Invalid structure data", code),
    };
    if let Err(r) = ready(&ctx).await {
        return r;
    }
    let by = user(&ctx, peer, &headers).await;
    match store::create(&ctx.pool, node, parent, &draft, &by, ctx.settings.lite).await {
        Ok(id) => {
            let under = parent.map(|p| format!(" under #{p}")).unwrap_or_default();
            audit(&ctx, peer, &headers, "STRUCTURE_NODE_CREATED", &format!("Structure {} #{id} created{under}", node.word())).await;
            (StatusCode::CREATED, Json(json!({ "id": id }))).into_response()
        }
        Err(e) => write_error(e),
    }
}

async fn update(ctx: AppContext, peer: SocketAddr, headers: HeaderMap, node: Node, raw: &str, body: Bytes) -> Response {
    let id = match parse_id(raw) {
        Ok(id) => id,
        Err(r) => return r,
    };
    let draft = match store::parse_draft(node, &body) {
        Ok(d) => d,
        Err(code) => return refused(StatusCode::BAD_REQUEST, "Invalid structure data", code),
    };
    if let Err(r) = ready(&ctx).await {
        return r;
    }
    let by = user(&ctx, peer, &headers).await;
    match store::update(&ctx.pool, node, id, &draft, &by).await {
        Ok(()) => {
            audit(&ctx, peer, &headers, "STRUCTURE_NODE_UPDATED", &format!("Structure {} #{id} changed", node.word())).await;
            Json(json!({ "id": id })).into_response()
        }
        Err(e) => write_error(e),
    }
}

/// What `?devices=` says about the devices of a deleted zone (Err: a malformed choice).
fn zone_devices_choice(params: &HashMap<String, String>) -> Result<ZoneDevices, Response> {
    let bad = || refused(StatusCode::BAD_REQUEST, "Expected devices=unplace or devices=move&to=<zone id>", "bad_move");
    match params.get("devices").map(String::as_str) {
        None => Ok(ZoneDevices::Ask),
        Some("unplace") => Ok(ZoneDevices::Unplace),
        Some("move") => params.get("to").and_then(|t| t.parse::<i64>().ok()).filter(|t| *t > 0).map(ZoneDevices::MoveTo).ok_or_else(bad),
        Some(_) => Err(bad()),
    }
}

async fn delete(ctx: AppContext, peer: SocketAddr, headers: HeaderMap, node: Node, raw: &str, params: HashMap<String, String>) -> Response {
    let id = match parse_id(raw) {
        Ok(id) => id,
        Err(r) => return r,
    };
    let devices = match zone_devices_choice(&params) {
        Ok(d) => d,
        Err(r) => return r,
    };
    if let Err(r) = ready(&ctx).await {
        return r;
    }
    match store::delete(&ctx.pool, node, id, devices).await {
        Ok(()) => {
            let devices = match devices {
                ZoneDevices::MoveTo(z) if node == Node::Zone => format!(", its devices moved to zone #{z}"),
                ZoneDevices::Unplace if node == Node::Zone => ", its devices taken out of any zone".to_string(),
                _ => String::new(),
            };
            audit(&ctx, peer, &headers, "STRUCTURE_NODE_DELETED", &format!("Structure {} #{id} deleted{devices}", node.word())).await;
            Json(json!({ "deleted": id })).into_response()
        }
        Err(e) => write_error(e),
    }
}

async fn move_node(ctx: AppContext, peer: SocketAddr, headers: HeaderMap, node: Node, raw: &str, body: Bytes) -> Response {
    let id = match parse_id(raw) {
        Ok(id) => id,
        Err(r) => return r,
    };
    let wanted = match moves::parse_move(&body) {
        Ok(m) => m,
        Err(code) => return refused(StatusCode::BAD_REQUEST, "Expected {parent_id?, position?}", code),
    };
    if let Err(r) = ready(&ctx).await {
        return r;
    }
    let by = user(&ctx, peer, &headers).await;
    match moves::move_node(&ctx.pool, node, id, wanted, &by, ctx.settings.lite).await {
        Ok(()) => {
            let under = wanted.parent.map(|p| format!(" under #{p}")).unwrap_or_default();
            let at = wanted.position.map(|p| format!(" to position {p}")).unwrap_or_default();
            audit(&ctx, peer, &headers, "STRUCTURE_NODE_MOVED", &format!("Structure {} #{id} moved{under}{at}", node.word())).await;
            Json(json!({ "id": id })).into_response()
        }
        Err(e) => write_error(e),
    }
}

type Peer = ConnectInfo<SocketAddr>;

pub async fn create_site(State(ctx): State<AppContext>, ConnectInfo(peer): Peer, headers: HeaderMap, body: Bytes) -> Response {
    create(ctx, peer, headers, Node::Site, None, body).await
}

/// `POST /api/structure/sites/:id/zones`
pub async fn create_zone(State(ctx): State<AppContext>, ConnectInfo(peer): Peer, headers: HeaderMap, Path(parent): Path<String>, body: Bytes) -> Response {
    create(ctx, peer, headers, Node::Zone, Some(&parent), body).await
}

pub async fn update_site(State(ctx): State<AppContext>, ConnectInfo(peer): Peer, headers: HeaderMap, Path(id): Path<String>, body: Bytes) -> Response {
    update(ctx, peer, headers, Node::Site, &id, body).await
}

pub async fn update_zone(State(ctx): State<AppContext>, ConnectInfo(peer): Peer, headers: HeaderMap, Path(id): Path<String>, body: Bytes) -> Response {
    update(ctx, peer, headers, Node::Zone, &id, body).await
}

pub async fn delete_site(State(ctx): State<AppContext>, ConnectInfo(peer): Peer, headers: HeaderMap, Path(id): Path<String>, Query(params): Query<HashMap<String, String>>) -> Response {
    delete(ctx, peer, headers, Node::Site, &id, params).await
}

pub async fn move_site(State(ctx): State<AppContext>, ConnectInfo(peer): Peer, headers: HeaderMap, Path(id): Path<String>, body: Bytes) -> Response {
    move_node(ctx, peer, headers, Node::Site, &id, body).await
}

pub async fn delete_zone(State(ctx): State<AppContext>, ConnectInfo(peer): Peer, headers: HeaderMap, Path(id): Path<String>, Query(params): Query<HashMap<String, String>>) -> Response {
    delete(ctx, peer, headers, Node::Zone, &id, params).await
}

pub async fn move_zone(State(ctx): State<AppContext>, ConnectInfo(peer): Peer, headers: HeaderMap, Path(id): Path<String>, body: Bytes) -> Response {
    move_node(ctx, peer, headers, Node::Zone, &id, body).await
}

/// The building and floor routes of the older hierarchy (removed in session 4p; an open old tab
/// learns to reload). To be deleted one release later.
pub async fn levels_removed() -> Response {
    refused(StatusCode::GONE, "Buildings and floors are now labels of rooms: reload the page", "levels_removed")
}

/// `{zone_id: <id> | null}` (Err: the refusal code).
fn zone_field(map: &Map<String, Value>) -> Result<Option<i64>, &'static str> {
    match map.get("zone_id") {
        Some(Value::Null) => Ok(None),
        Some(v) => v.as_i64().filter(|z| *z > 0).map(Some).ok_or("bad_zone"),
        None => Err("bad_zone"),
    }
}

/// `PUT /api/structure/devices/:kind/:id` `{zone_id: <id> | null}`
pub async fn assign_device(State(ctx): State<AppContext>, ConnectInfo(peer): Peer, headers: HeaderMap, Path((kind, raw)): Path<(String, String)>, body: Bytes) -> Response {
    let Some(kind) = DeviceKind::parse(&kind) else { return not_found() };
    let id = match parse_id(&raw) {
        Ok(id) => id,
        Err(r) => return r,
    };
    let zone = match serde_json::from_slice::<Value>(&body) {
        Ok(Value::Object(map)) => match zone_field(&map) {
            Ok(z) => z,
            Err(code) => return refused(StatusCode::BAD_REQUEST, "Expected {zone_id: <id> | null}", code),
        },
        _ => return refused(StatusCode::BAD_REQUEST, "Expected {zone_id: <id> | null}", "bad_json"),
    };
    if let Err(r) = ready(&ctx).await {
        return r;
    }
    let by = user(&ctx, peer, &headers).await;
    match store::assign(&ctx.pool, kind, id, zone, &by).await {
        Ok(()) => {
            let text = match zone {
                Some(z) => format!("Device {} #{id} placed in zone #{z}", kind.as_str()),
                None => format!("Device {} #{id} taken out of its zone", kind.as_str()),
            };
            audit(&ctx, peer, &headers, "STRUCTURE_DEVICE_PLACED", &text).await;
            Json(json!({ "kind": kind, "id": id, "zone_id": zone })).into_response()
        }
        Err(e) => write_error(e),
    }
}

/// `{items: [{kind, id, zone_id}]}`, 1 to `MAX_BULK_PLACEMENTS` items (Err: the refusal code).
pub fn parse_bulk(body: &[u8]) -> Result<Vec<(DeviceKind, i64, Option<i64>)>, &'static str> {
    let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(body) else { return Err("bad_json") };
    let Some(Value::Array(items)) = map.get("items") else { return Err("bad_items") };
    if items.is_empty() || items.len() > store::MAX_BULK_PLACEMENTS {
        return Err("bad_items");
    }
    items
        .iter()
        .map(|item| {
            let Value::Object(item) = item else { return Err("bad_items") };
            let kind = item.get("kind").and_then(Value::as_str).and_then(DeviceKind::parse).ok_or("bad_items")?;
            let id = item.get("id").and_then(Value::as_i64).filter(|id| *id > 0).ok_or("bad_items")?;
            Ok((kind, id, zone_field(item)?))
        })
        .collect()
}

/// `PUT /api/structure/devices` `{items: [{kind, id, zone_id}]}`: every placement or none, one
/// audit line.
pub async fn assign_devices(State(ctx): State<AppContext>, ConnectInfo(peer): Peer, headers: HeaderMap, body: Bytes) -> Response {
    let items = match parse_bulk(&body) {
        Ok(items) => items,
        Err(code) => return refused(StatusCode::BAD_REQUEST, "Expected {items: [{kind, id, zone_id}]} with 1 to 200 items", code),
    };
    if let Err(r) = ready(&ctx).await {
        return r;
    }
    let by = user(&ctx, peer, &headers).await;
    match store::assign_many(&ctx.pool, &items, &by).await {
        Ok(()) => {
            let placed = items.iter().filter(|i| i.2.is_some()).count();
            let text = format!("{} devices placed at once ({placed} in a zone, {} taken out of their zone)", items.len(), items.len() - placed);
            audit(&ctx, peer, &headers, "STRUCTURE_DEVICES_PLACED", &text).await;
            Json(json!({ "placed": items.len() })).into_response()
        }
        Err(e) => write_error(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn room_writes_are_told_by_whole_segments() {
        for (m, p) in [
            ("POST", "/api/structure/sites/3/zones"),
            ("PUT", "/api/structure/zones/3"),
            ("DELETE", "/api/structure/zones/3"),
            ("POST", "/api/structure/zones/3/move"),
            ("PUT", "/api/structure/devices"),
            ("PUT", "/api/structure/devices/hardware/4"),
        ] {
            assert!(is_room_write(&m.parse().unwrap(), p), "{m} {p}");
        }
        for (m, p) in [
            ("POST", "/api/structure/sites"),
            ("PUT", "/api/structure/sites/3"),
            ("POST", "/api/structure/sites/3/move"),
            ("POST", "/api/structure/sites/3/zones/x"),
            ("POST", "/api/structure/zones/3"),
            ("GET", "/api/structure/zones/3"),
            ("POST", "/api/structure/kits/office/apply"),
            ("PUT", "/api/structure/devices/hardware/4/x"),
            ("PUT", "/api/structure/sites//zones"),
            ("POST", "/api/structure/sites//zones"),
        ] {
            assert!(!is_room_write(&m.parse().unwrap(), p), "{m} {p}");
        }
    }

    #[test]
    fn bulk_bodies_are_checked() {
        let ok = parse_bulk(br#"{"items":[{"kind":"hardware","id":1,"zone_id":2},{"kind":"ot","id":3,"zone_id":null}]}"#).unwrap();
        assert_eq!(ok, vec![(DeviceKind::Hardware, 1, Some(2)), (DeviceKind::Ot, 3, None)]);
        assert_eq!(parse_bulk(b"[]").unwrap_err(), "bad_json");
        assert_eq!(parse_bulk(br#"{"items":[]}"#).unwrap_err(), "bad_items");
        assert_eq!(parse_bulk(br#"{"items":[{"kind":"printer","id":1,"zone_id":2}]}"#).unwrap_err(), "bad_items");
        assert_eq!(parse_bulk(br#"{"items":[{"kind":"ot","id":1}]}"#).unwrap_err(), "bad_zone");
        let many = json!({ "items": (0..201).map(|i| json!({ "kind": "hardware", "id": i + 1, "zone_id": 1 })).collect::<Vec<_>>() });
        assert_eq!(parse_bulk(many.to_string().as_bytes()).unwrap_err(), "bad_items");
    }
}
