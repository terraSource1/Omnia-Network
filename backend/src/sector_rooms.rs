// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Rooms of a department (session 19b, part A) and the room of a networked device.
//!
//! - `GET /api/fleet/sectors/:sector_id/rooms`: `{sector_id, rooms: [{id, name, sort}]}`
//! - `POST /api/fleet/sectors/:sector_id/rooms` `{name}`: 201 `{id}`
//! - `PUT /api/fleet/sector-rooms/:id` `{name, sort?}`, `DELETE /api/fleet/sector-rooms/:id`
//!   (deleting a room takes it off its devices and products: their `room_id` becomes NULL)
//! - `PUT /api/it-assets/devices/:mac_or_id/room` `{room_id: <id> | null}`: the room must belong to
//!   the device's department (`Asset_Hardware.Reparto` = the department's name or code)
//!
//! Names are 1-80 characters, unique per department (any case). Writes are Management level
//! (`access_control`) and go to the security audit log by id only. Refusals are
//! `{"detail": <English text>, "code": <fixed code>}`.

use crate::biomed::db;
use crate::context::AppContext;
use crate::scope::Scope;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use std::net::SocketAddr;

pub const MAX_NAME_CHARS: usize = 80;
/// Rooms one department may hold (a bound on what one form can create).
pub const MAX_ROOMS_PER_SECTOR: i64 = 500;
const AUDIT_PATH: &str = "/api/fleet/sector-rooms/";

fn refused(status: StatusCode, text: &str, code: &str) -> Response {
    (status, Json(json!({ "detail": text, "code": code }))).into_response()
}

fn storage_error(e: sqlx::Error) -> Response {
    tracing::warn!("sector rooms storage error: {e}");
    refused(StatusCode::INTERNAL_SERVER_ERROR, "Storage error", "storage")
}

fn not_found() -> Response {
    refused(StatusCode::NOT_FOUND, "Not found", "not_found")
}

fn parse_id(raw: &str) -> Result<i64, Response> {
    raw.parse::<i64>().ok().filter(|id| *id > 0).ok_or_else(not_found)
}

/// A room name: trimmed, 1-80 characters, no control characters.
pub fn clean_name(raw: Option<&Value>) -> Result<String, Response> {
    let Some(Value::String(raw)) = raw else {
        return Err(refused(StatusCode::BAD_REQUEST, "A name is required", "name_required"));
    };
    let name = raw.trim();
    if name.is_empty() {
        return Err(refused(StatusCode::BAD_REQUEST, "A name is required", "name_required"));
    }
    if name.chars().count() > MAX_NAME_CHARS || name.chars().any(char::is_control) {
        return Err(refused(StatusCode::BAD_REQUEST, "The name is too long or holds control characters", "invalid_name"));
    }
    Ok(name.to_string())
}

fn body_json(body: &Bytes) -> Result<Value, Response> {
    serde_json::from_slice::<Value>(body)
        .ok()
        .filter(Value::is_object)
        .ok_or_else(|| refused(StatusCode::BAD_REQUEST, "Invalid JSON body", "invalid_input"))
}

async fn audit(ctx: &AppContext, peer: SocketAddr, headers: &HeaderMap, action: &str, text: &str) {
    crate::vuln::routes::audit(ctx, peer, headers, AUDIT_PATH, action, text).await;
}

async fn sector_exists(pool: &sqlx::SqlitePool, id: i64) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query_scalar::<_, i64>("SELECT ID FROM Settori_Aziendali WHERE ID = ?").bind(id).fetch_optional(pool).await?.is_some())
}

/// Whether another room of `sector_id` already has `name` (any case).
async fn name_taken(pool: &sqlx::SqlitePool, sector_id: i64, name: &str, except: i64) -> Result<bool, sqlx::Error> {
    let found: Option<i64> = sqlx::query_scalar("SELECT id FROM sector_rooms WHERE sector_id = ? AND LOWER(name) = LOWER(?) AND id != ? LIMIT 1")
        .bind(sector_id)
        .bind(name)
        .bind(except)
        .fetch_optional(pool)
        .await?;
    Ok(found.is_some())
}

/// `GET /api/fleet/sectors/:sector_id/rooms`
pub async fn list_rooms(State(ctx): State<AppContext>, Path(raw): Path<String>) -> Response {
    let sector_id = match parse_id(&raw) {
        Ok(id) => id,
        Err(r) => return r,
    };
    let result = async {
        if !sector_exists(&ctx.pool, sector_id).await? {
            return Ok(None);
        }
        if !db::table_exists(&ctx.pool, "sector_rooms").await? {
            return Ok(Some(Vec::new()));
        }
        let rows: Vec<(i64, String, i64)> = sqlx::query_as("SELECT id, name, sort FROM sector_rooms WHERE sector_id = ? ORDER BY sort, id")
            .bind(sector_id)
            .fetch_all(&ctx.pool)
            .await?;
        Ok::<_, sqlx::Error>(Some(rows.into_iter().map(|(id, name, sort)| json!({ "id": id, "name": name, "sort": sort })).collect::<Vec<_>>()))
    }
    .await;
    match result {
        Ok(Some(rooms)) => Json(json!({ "status": "success", "sector_id": sector_id, "rooms": rooms })).into_response(),
        Ok(None) => not_found(),
        Err(e) => storage_error(e),
    }
}

/// `POST /api/fleet/sectors/:sector_id/rooms`
pub async fn create_room(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(raw): Path<String>, body: Bytes) -> Response {
    let sector_id = match parse_id(&raw) {
        Ok(id) => id,
        Err(r) => return r,
    };
    let name = match body_json(&body).and_then(|b| clean_name(b.get("name"))) {
        Ok(name) => name,
        Err(r) => return r,
    };
    let result = async {
        if !sector_exists(&ctx.pool, sector_id).await? {
            return Ok(Err(not_found()));
        }
        db::ensure_schema(&ctx.pool).await?;
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sector_rooms WHERE sector_id = ?").bind(sector_id).fetch_one(&ctx.pool).await?;
        if count >= MAX_ROOMS_PER_SECTOR {
            return Ok(Err(refused(StatusCode::CONFLICT, "Limit reached", "limit_reached")));
        }
        if name_taken(&ctx.pool, sector_id, &name, 0).await? {
            return Ok(Err(refused(StatusCode::CONFLICT, "Name already in use", "duplicate")));
        }
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let done = sqlx::query("INSERT INTO sector_rooms (sector_id, name, sort, created_at) VALUES (?, ?, ?, ?)")
            .bind(sector_id)
            .bind(&name)
            .bind(count)
            .bind(&now)
            .execute(&ctx.pool)
            .await?;
        Ok::<_, sqlx::Error>(Ok(done.last_insert_rowid()))
    }
    .await;
    match result {
        Ok(Ok(id)) => {
            audit(&ctx, peer, &headers, "SECTOR_ROOM_CREATED", &format!("Room {id} created in sector {sector_id}")).await;
            (StatusCode::CREATED, Json(json!({ "status": "success", "id": id }))).into_response()
        }
        Ok(Err(refusal)) => refusal,
        Err(e) => storage_error(e),
    }
}

async fn room_sector(pool: &sqlx::SqlitePool, id: i64) -> Result<Option<i64>, sqlx::Error> {
    if !db::table_exists(pool, "sector_rooms").await? {
        return Ok(None);
    }
    sqlx::query_scalar("SELECT sector_id FROM sector_rooms WHERE id = ?").bind(id).fetch_optional(pool).await
}

/// `PUT /api/fleet/sector-rooms/:id`
pub async fn update_room(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(raw): Path<String>, body: Bytes) -> Response {
    let id = match parse_id(&raw) {
        Ok(id) => id,
        Err(r) => return r,
    };
    let body = match body_json(&body) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let name = match clean_name(body.get("name")) {
        Ok(name) => name,
        Err(r) => return r,
    };
    let sort = match body.get("sort") {
        None | Some(Value::Null) => None,
        Some(v) => match v.as_i64().filter(|s| (0..=10_000).contains(s)) {
            Some(s) => Some(s),
            None => return refused(StatusCode::BAD_REQUEST, "sort must be a number from 0 to 10000", "invalid_input"),
        },
    };
    let result = async {
        let Some(sector_id) = room_sector(&ctx.pool, id).await? else { return Ok(Err(not_found())) };
        if name_taken(&ctx.pool, sector_id, &name, id).await? {
            return Ok(Err(refused(StatusCode::CONFLICT, "Name already in use", "duplicate")));
        }
        sqlx::query("UPDATE sector_rooms SET name = ?, sort = COALESCE(?, sort) WHERE id = ?").bind(&name).bind(sort).bind(id).execute(&ctx.pool).await?;
        Ok::<_, sqlx::Error>(Ok(()))
    }
    .await;
    match result {
        Ok(Ok(())) => {
            audit(&ctx, peer, &headers, "SECTOR_ROOM_UPDATED", &format!("Room {id} updated")).await;
            Json(json!({ "status": "success", "id": id })).into_response()
        }
        Ok(Err(refusal)) => refusal,
        Err(e) => storage_error(e),
    }
}

/// `DELETE /api/fleet/sector-rooms/:id`: the room's devices and products stay in the department,
/// without a room.
pub async fn delete_room(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(raw): Path<String>) -> Response {
    let id = match parse_id(&raw) {
        Ok(id) => id,
        Err(r) => return r,
    };
    let result = async {
        if room_sector(&ctx.pool, id).await?.is_none() {
            return Ok(false);
        }
        let mut tx = ctx.pool.begin().await?;
        sqlx::query("UPDATE Asset_Hardware SET room_id = NULL WHERE room_id = ?").bind(id).execute(&mut *tx).await?;
        sqlx::query("UPDATE biomed_assets SET room_id = NULL WHERE room_id = ?").bind(id).execute(&mut *tx).await?;
        sqlx::query("DELETE FROM sector_rooms WHERE id = ?").bind(id).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok::<_, sqlx::Error>(true)
    }
    .await;
    match result {
        Ok(true) => {
            audit(&ctx, peer, &headers, "SECTOR_ROOM_DELETED", &format!("Room {id} deleted")).await;
            Json(json!({ "status": "success", "id": id })).into_response()
        }
        Ok(false) => not_found(),
        Err(e) => storage_error(e),
    }
}

/// Whether `room_id` is a room of the department named `department` (its name or its code, any
/// case, trimmed).
pub async fn room_in_department(pool: &sqlx::SqlitePool, room_id: i64, department: &str) -> Result<bool, sqlx::Error> {
    let found: Option<i64> = sqlx::query_scalar(
        "SELECT r.id FROM sector_rooms r JOIN Settori_Aziendali s ON s.ID = r.sector_id WHERE r.id = ? \
         AND TRIM(?) != '' AND (LOWER(TRIM(s.Nome)) = LOWER(TRIM(?)) OR LOWER(TRIM(COALESCE(s.Codice, ''))) = LOWER(TRIM(?)))",
    )
    .bind(room_id)
    .bind(department)
    .bind(department)
    .bind(department)
    .fetch_optional(pool)
    .await?;
    Ok(found.is_some())
}

/// After a device changed department: a room of the old department is taken off it.
pub async fn drop_stale_room(pool: &sqlx::SqlitePool, mac: &str) -> Result<(), sqlx::Error> {
    if !db::table_exists(pool, "sector_rooms").await? {
        return Ok(());
    }
    let row: Option<(Option<i64>, String)> =
        sqlx::query_as("SELECT room_id, COALESCE(Reparto, '') FROM Asset_Hardware WHERE MAC_Address = ?").bind(mac).fetch_optional(pool).await?;
    if let Some((Some(room), department)) = row {
        if !room_in_department(pool, room, &department).await? {
            sqlx::query("UPDATE Asset_Hardware SET room_id = NULL WHERE MAC_Address = ?").bind(mac).execute(pool).await?;
        }
    }
    Ok(())
}

/// Places the device `device_id` in `room_id` (or in none), already checked against its
/// department. Shared with the sorting of new hardware (`hardware_triage`).
pub async fn set_device_room<'e, E>(executor: E, device_id: i64, room_id: Option<i64>) -> Result<(), sqlx::Error>
where
    E: sqlx::Executor<'e, Database = sqlx::Sqlite>,
{
    sqlx::query("UPDATE Asset_Hardware SET room_id = ? WHERE ID = ?").bind(room_id).bind(device_id).execute(executor).await.map(|_| ())
}

/// `PUT /api/it-assets/devices/:mac_or_id/room`
pub async fn place_device(
    State(ctx): State<AppContext>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    scope: Scope,
    Path(key): Path<String>,
    body: Bytes,
) -> Response {
    let body = match body_json(&body) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let room_id = match body.get("room_id") {
        Some(Value::Null) => None,
        Some(v) => match v.as_i64().filter(|id| *id > 0) {
            Some(id) => Some(id),
            None => return refused(StatusCode::BAD_REQUEST, "room_id must be a room id or null", "invalid_input"),
        },
        None => return refused(StatusCode::BAD_REQUEST, "room_id is required (a room id or null)", "invalid_input"),
    };
    let result = async {
        if !scope.reaches_hardware(&ctx.pool, &key).await? {
            return Ok(Err(refused(StatusCode::NOT_FOUND, "Asset not found.", "not_found")));
        }
        let device: Option<(i64, String)> = sqlx::query_as("SELECT ID, COALESCE(Reparto, '') FROM Asset_Hardware WHERE MAC_Address = ? OR CAST(ID AS TEXT) = ? LIMIT 1")
            .bind(&key)
            .bind(&key)
            .fetch_optional(&ctx.pool)
            .await?;
        let Some((device_id, department)) = device else {
            return Ok(Err(refused(StatusCode::NOT_FOUND, "Asset not found.", "not_found")));
        };
        db::ensure_schema(&ctx.pool).await?;
        if let Some(room) = room_id {
            if room_sector(&ctx.pool, room).await?.is_none() {
                return Ok(Err(refused(StatusCode::NOT_FOUND, "Room not found", "room_not_found")));
            }
            if !room_in_department(&ctx.pool, room, &department).await? {
                return Ok(Err(refused(StatusCode::BAD_REQUEST, "The room belongs to another department", "room_not_in_department")));
            }
        }
        set_device_room(&ctx.pool, device_id, room_id).await?;
        Ok::<_, sqlx::Error>(Ok(device_id))
    }
    .await;
    match result {
        Ok(Ok(device_id)) => {
            let shown = room_id.map_or_else(|| "none".to_string(), |r| r.to_string());
            audit(&ctx, peer, &headers, "DEVICE_ROOM_SET", &format!("Device {device_id} placed in room {shown}")).await;
            Json(json!({ "status": "success", "id": device_id, "room_id": room_id })).into_response()
        }
        Ok(Err(refusal)) => refusal,
        Err(e) => storage_error(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn room_names_are_checked() {
        assert_eq!(clean_name(Some(&json!("  Sala TAC "))).ok(), Some("Sala TAC".to_string()));
        assert!(clean_name(Some(&json!(""))).is_err());
        assert!(clean_name(Some(&json!("   "))).is_err());
        assert!(clean_name(None).is_err());
        assert!(clean_name(Some(&json!(7))).is_err());
        assert!(clean_name(Some(&json!("a\nb"))).is_err());
        assert!(clean_name(Some(&json!("x".repeat(80)))).is_ok());
        assert!(clean_name(Some(&json!("x".repeat(81)))).is_err());
        assert!(clean_name(Some(&json!("è".repeat(80)))).is_ok(), "characters, not bytes");
    }
}
