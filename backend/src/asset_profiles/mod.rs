// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Professional technical cards of inventory devices (session 4e A), in the style of NetBox and
//! GLPI: one card per `Asset_Hardware` row, with the fields of its kind (`fields.rs`).
//!
//! - `GET /api/asset-types`: the kinds and their fields (reference data).
//! - `GET /api/asset-profiles/:asset_id`: the card; `kind` null and a `suggested_kind` (from the
//!   device type and the SNMP template category) while the device has none.
//! - `GET /api/asset-profiles/lifecycle`: warranty and end of support of every card the scope
//!   reaches, in one query (the inventory list's badges).
//! - `PUT /api/asset-profiles/:asset_id` `{kind, values}`: replaces the card. Every key checked
//!   against the kind (400 with `code` and `field`); a key not sent (or null, "") is removed; a
//!   value sent changed is `manual`, one sent back unchanged keeps its SNMP or scan source.
//! - `POST /api/asset-profiles/:asset_id/autofill`: fills the fields that are empty or not
//!   `manual` from SNMP and the scan (`autofill.rs`), answers the card with `filled` and `snmp`.
//!
//! Reads at the inventory's read level, writes at the level of editing a device (Management);
//! a device outside the user's scope is a 404, as for the device itself. Deleting a device deletes
//! its card (`it_assets_delete.rs`). Every change is audited, naming the keys, never the values.

pub mod autofill;
pub mod fields;
pub mod sys_descr;

use crate::auth_routes::detail;
use crate::context::AppContext;
use crate::py_compat::internal_server_error;
use crate::scope::Scope;
use autofill::{Candidate, SnmpOutcome};
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Map, Value};
use sqlx::{Row, SqliteConnection, SqlitePool};
use std::collections::HashSet;

pub const SOURCE_MANUAL: &str = "manual";

/// A checked value of a PUT: the field and its value, None when cleared.
type SentValue = (&'static str, Option<Value>);
/// kind, values_json, sources_json, updated_at, updated_by
type CardRow = (String, String, String, Option<f64>, Option<String>);

const TABLE: &str = "CREATE TABLE IF NOT EXISTS asset_profiles (asset_id INTEGER PRIMARY KEY REFERENCES Asset_Hardware(ID), \
     kind TEXT NOT NULL, values_json TEXT NOT NULL, sources_json TEXT NOT NULL, updated_at REAL, updated_by TEXT)";

/// Creates the table if it is missing (idempotent, cheap).
pub async fn ensure_table(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query(TABLE).execute(pool).await.map(|_| ())
}

/// Startup: the table exists before the first request; a failure is logged, startup goes on.
pub async fn ensure_table_at_startup(pool: &SqlitePool) {
    if let Err(e) = ensure_table(pool).await {
        tracing::error!("asset_profiles table not created: {e}");
    }
}

/// A stored card.
#[derive(Debug, Clone, Default, PartialEq)]
struct Card {
    kind: String,
    values: Map<String, Value>,
    sources: Map<String, Value>,
    updated_at: Option<f64>,
    updated_by: Option<String>,
}

impl Card {
    fn new(kind: &str) -> Self {
        Self { kind: kind.to_string(), ..Self::default() }
    }

    /// The card a PUT leaves: exactly the values sent (a key not sent is gone). A value sent back
    /// unchanged keeps its SNMP or scan source, so saving the form does not freeze the automatic
    /// values; every other value sent is `manual`.
    fn replaced(&self, kind: &str, sent: &[SentValue]) -> Card {
        let mut card = Card::new(kind);
        for (key, value) in sent {
            let Some(value) = value else { continue };
            let unchanged = self.kind == kind && self.values.get(*key) == Some(value);
            let source = self.sources.get(*key).filter(|_| unchanged).cloned().unwrap_or_else(|| json!(SOURCE_MANUAL));
            card.values.insert(key.to_string(), value.clone());
            card.sources.insert(key.to_string(), source);
        }
        card
    }

    fn is_manual(&self, key: &str) -> bool {
        self.values.contains_key(key) && self.sources.get(key).and_then(Value::as_str) == Some(SOURCE_MANUAL)
    }
}

fn object(text: &str) -> Map<String, Value> {
    match serde_json::from_str(text) {
        Ok(Value::Object(map)) => map,
        _ => Map::new(),
    }
}

async fn load(conn: &mut SqliteConnection, asset_id: i64) -> Result<Option<Card>, sqlx::Error> {
    let row: Option<CardRow> =
        sqlx::query_as("SELECT kind, values_json, sources_json, updated_at, updated_by FROM asset_profiles WHERE asset_id = ?")
            .bind(asset_id)
            .fetch_optional(&mut *conn)
            .await?;
    Ok(row.map(|(kind, values, sources, updated_at, updated_by)| Card { kind, values: object(&values), sources: object(&sources), updated_at, updated_by }))
}

async fn save(conn: &mut SqliteConnection, asset_id: i64, card: &Card) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO asset_profiles (asset_id, kind, values_json, sources_json, updated_at, updated_by) VALUES (?, ?, ?, ?, ?, ?) \
         ON CONFLICT(asset_id) DO UPDATE SET kind = excluded.kind, values_json = excluded.values_json, sources_json = excluded.sources_json, \
         updated_at = excluded.updated_at, updated_by = excluded.updated_by",
    )
    .bind(asset_id)
    .bind(&card.kind)
    .bind(Value::Object(card.values.clone()).to_string())
    .bind(Value::Object(card.sources.clone()).to_string())
    .bind(card.updated_at)
    .bind(&card.updated_by)
    .execute(&mut *conn)
    .await
    .map(|_| ())
}

/// The card of the device being deleted goes with it (inside the caller's transaction).
pub async fn delete_card(conn: &mut SqliteConnection, asset_id: i64) -> Result<u64, sqlx::Error> {
    let exists: Option<i64> = sqlx::query_scalar("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'asset_profiles'").fetch_optional(&mut *conn).await?;
    if exists.is_none() {
        return Ok(0);
    }
    Ok(sqlx::query("DELETE FROM asset_profiles WHERE asset_id = ?").bind(asset_id).execute(&mut *conn).await?.rows_affected())
}

/// The kind a device type names (`Tipo_Dispositivo`, any of the five languages), if any.
pub fn kind_from_type(device_type: &str) -> Option<&'static str> {
    let lower = device_type.to_lowercase();
    let words: Vec<&str> = lower.split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty()).collect();
    let word = |w: &str| words.contains(&w);
    let any = |parts: &[&str]| parts.iter().any(|p| lower.contains(p));
    let kind = if word("ups") || word("usv") || word("sai") || any(&["continuità", "continuita"]) {
        "ups"
    } else if word("plc") || word("sps") {
        "plc"
    } else if any(&["firewall"]) {
        "firewall"
    } else if any(&["switch"]) {
        "switch"
    } else if any(&["router", "gateway"]) {
        "router"
    } else if word("ap") || any(&["access point", "accesspoint"]) {
        "access_point"
    } else if any(&["stampante", "printer", "drucker", "imprimante", "impresora"]) {
        "printer"
    } else if any(&["server"]) {
        "server"
    } else if word("pc") || any(&["notebook", "laptop", "workstation", "desktop", "computer"]) {
        "pc"
    } else {
        return None;
    };
    Some(kind)
}

/// The kind an SNMP template category names (`snmp/templates.rs`); sensors and generic none.
pub fn kind_from_category(category: &str) -> Option<&'static str> {
    ["switch", "router", "printer", "ups"].into_iter().find(|k| *k == category)
}

/// An inventory device the scope reaches.
struct Asset {
    id: i64,
    device_type: String,
    ip: String,
    mac: String,
}

fn not_found() -> Response {
    detail(StatusCode::NOT_FOUND, "Asset not found.")
}

async fn reached_asset(ctx: &AppContext, scope: &Scope, raw_id: &str) -> Result<Asset, Response> {
    let Ok(id) = raw_id.trim().parse::<i64>() else { return Err(not_found()) };
    // a device of another site or department does not exist for a restricted scope
    match scope.reaches_hardware(&ctx.pool, &id.to_string()).await {
        Ok(true) => {}
        Ok(false) => return Err(not_found()),
        Err(_) => return Err(internal_server_error()),
    }
    let row: Option<(i64, String, String, String)> = sqlx::query_as(
        "SELECT ID, COALESCE(Tipo_Dispositivo, ''), COALESCE(IP_Address, ''), COALESCE(MAC_Address, '') FROM Asset_Hardware WHERE ID = ?",
    )
    .bind(id)
    .fetch_optional(&ctx.pool)
    .await
    .map_err(|_| internal_server_error())?;
    let (id, device_type, ip, mac) = row.ok_or_else(not_found)?;
    if let Err(e) = ensure_table(&ctx.pool).await {
        tracing::error!("asset_profiles table not created: {e}");
        return Err(internal_server_error());
    }
    Ok(Asset { id, device_type, ip, mac })
}

/// The kind to propose for a device without a card: its type first, then its SNMP template.
async fn suggested_kind(ctx: &AppContext, asset: &Asset) -> Option<&'static str> {
    if let Some(kind) = kind_from_type(&asset.device_type) {
        return Some(kind);
    }
    let device = autofill::snmp_device_at(&ctx.pool, &asset.ip).await.ok().flatten()?;
    let templates = crate::snmp::templates::current(&ctx.settings.project_root);
    let category = templates.get(&device.template_id).map(|t| t.category.clone())?;
    kind_from_category(&category)
}

fn card_json(asset_id: i64, card: Option<&Card>, suggested: Option<&str>) -> Value {
    match card {
        Some(c) => json!({
            "asset_id": asset_id, "kind": c.kind, "suggested_kind": null, "values": c.values, "sources": c.sources,
            "updated_at": c.updated_at, "updated_by": c.updated_by,
        }),
        None => json!({
            "asset_id": asset_id, "kind": null, "suggested_kind": suggested, "values": {}, "sources": {},
            "updated_at": null, "updated_by": null,
        }),
    }
}

fn user_of(scope: &Scope) -> String {
    if scope.username.is_empty() { "local console".into() } else { scope.username.clone() }
}

/// A refused write: `{detail, code, field?, reason?}` (the frontend translates `code`/`reason`).
fn refuse(code: &str, field: Option<&str>, reason: Option<&str>, message: &str) -> Response {
    let mut body = json!({ "detail": message, "code": code });
    if let Some(field) = field {
        body["field"] = json!(field);
    }
    if let Some(reason) = reason {
        body["reason"] = json!(reason);
    }
    (StatusCode::BAD_REQUEST, Json(body)).into_response()
}

// ---------- routes ----------

pub async fn list_types() -> Response {
    Json(fields::types_json()).into_response()
}

/// `GET /api/asset-profiles/lifecycle`: `[{asset_id, warranty_end, end_of_support}]` of the cards
/// of the devices the scope reaches, one query.
pub async fn lifecycle(State(ctx): State<AppContext>, scope: Scope) -> Response {
    if let Err(e) = ensure_table(&ctx.pool).await {
        tracing::error!("asset_profiles table not created: {e}");
        return internal_server_error();
    }
    let hw = scope.hardware("a");
    // a damaged values_json reads as empty instead of failing the whole list
    let sql = format!(
        "SELECT p.asset_id, \
         CASE WHEN json_valid(p.values_json) THEN json_extract(p.values_json, '$.warranty_end') END, \
         CASE WHEN json_valid(p.values_json) THEN json_extract(p.values_json, '$.end_of_support') END \
         FROM asset_profiles p JOIN Asset_Hardware a ON a.ID = p.asset_id WHERE 1=1{} ORDER BY p.asset_id",
        hw.sql
    );
    let rows = hw.bind(sqlx::query(&sql)).fetch_all(&ctx.pool).await.and_then(|rows| {
        rows.iter()
            .map(|r| {
                let (id, warranty, eos): (i64, Option<String>, Option<String>) = (r.try_get(0)?, r.try_get(1)?, r.try_get(2)?);
                Ok(json!({ "asset_id": id, "warranty_end": warranty, "end_of_support": eos }))
            })
            .collect::<Result<Vec<Value>, sqlx::Error>>()
    });
    match rows {
        Ok(rows) => Json(Value::Array(rows)).into_response(),
        Err(e) => {
            tracing::error!("asset lifecycle list failed: {e}");
            internal_server_error()
        }
    }
}

pub async fn get_profile(State(ctx): State<AppContext>, scope: Scope, Path(raw_id): Path<String>) -> Response {
    let asset = match reached_asset(&ctx, &scope, &raw_id).await {
        Ok(a) => a,
        Err(response) => return response,
    };
    let mut conn = match ctx.pool.acquire().await {
        Ok(c) => c,
        Err(_) => return internal_server_error(),
    };
    match load(&mut conn, asset.id).await {
        Ok(Some(card)) => Json(card_json(asset.id, Some(&card), None)).into_response(),
        Ok(None) => {
            drop(conn);
            Json(card_json(asset.id, None, suggested_kind(&ctx, &asset).await)).into_response()
        }
        Err(e) => {
            tracing::error!("asset profile read failed: {e}");
            internal_server_error()
        }
    }
}

/// The checked `{kind, values}` of a PUT: values None = cleared.
fn parse_put(body: &Bytes) -> Result<(&'static str, Vec<SentValue>), Response> {
    let invalid = || refuse("invalid_body", None, None, "Expected a JSON object {kind, values}.");
    let Ok(Value::Object(body)) = serde_json::from_slice::<Value>(body) else { return Err(invalid()) };
    let kind = body.get("kind").and_then(Value::as_str).unwrap_or("");
    let Some(kind) = fields::KINDS.iter().copied().find(|k| *k == kind) else {
        return Err(refuse("unknown_kind", Some("kind"), None, "Unknown device kind."));
    };
    let values = match body.get("values") {
        None | Some(Value::Null) => Map::new(),
        Some(Value::Object(map)) => map.clone(),
        Some(_) => return Err(invalid()),
    };
    let mut checked = Vec::with_capacity(values.len());
    for (key, raw) in &values {
        let Some(field) = fields::field_of(kind, key) else {
            return Err(refuse("unknown_field", Some(key), None, "This field does not belong to the device kind."));
        };
        match fields::check(field, raw) {
            Ok(value) => checked.push((field.key, value)),
            Err(reason) => return Err(refuse("invalid_value", Some(field.key), Some(reason.code()), "Invalid value.")),
        }
    }
    Ok((kind, checked))
}

pub async fn put_profile(State(ctx): State<AppContext>, scope: Scope, Path(raw_id): Path<String>, body: Bytes) -> Response {
    let asset = match reached_asset(&ctx, &scope, &raw_id).await {
        Ok(a) => a,
        Err(response) => return response,
    };
    let (kind, changes) = match parse_put(&body) {
        Ok(parsed) => parsed,
        Err(response) => return response,
    };
    let user = user_of(&scope);
    let result = async {
        let mut tx = ctx.pool.begin().await?;
        let mut card = load(&mut tx, asset.id).await?.unwrap_or_default().replaced(kind, &changes);
        card.updated_at = Some(crate::util_time::now_secs());
        card.updated_by = Some(user.clone());
        save(&mut tx, asset.id, &card).await?;
        tx.commit().await?;
        Ok::<_, sqlx::Error>(card)
    }
    .await;
    match result {
        Ok(card) => {
            let keys: Vec<&str> = changes.iter().map(|(k, _)| *k).collect();
            ctx.audit.record(
                "ASSET_PROFILE_UPDATED",
                &format!("Technical card of asset ID={} saved by '{user}': kind={kind}, fields [{}]", asset.id, keys.join(", ")),
                "unknown",
            );
            Json(card_json(asset.id, Some(&card), None)).into_response()
        }
        Err(e) => {
            tracing::error!("asset profile write failed: {e}");
            internal_server_error()
        }
    }
}

/// Applies `candidates` (best first; the first one of each key counts) to `card`: a manual value
/// is never touched. The keys whose value changed, and whether anything (value or source) did.
fn apply(card: &mut Card, candidates: &[Candidate]) -> (Vec<&'static str>, bool) {
    let mut seen = HashSet::new();
    let mut filled = Vec::new();
    let mut changed = false;
    for c in candidates {
        let Some(field) = fields::field_of(&card.kind, c.key) else { continue };
        if seen.contains(c.key) || card.is_manual(c.key) {
            continue;
        }
        // device values pass the same checks as typed ones (an odd one gives way to the next source)
        let Ok(Some(value)) = fields::check(field, &c.value) else { continue };
        seen.insert(c.key);
        if card.values.get(c.key) != Some(&value) {
            card.values.insert(c.key.to_string(), value);
            filled.push(c.key);
            changed = true;
        }
        if card.sources.get(c.key).and_then(Value::as_str) != Some(c.source) {
            card.sources.insert(c.key.to_string(), json!(c.source));
            changed = true;
        }
    }
    (filled, changed)
}

pub async fn autofill(State(ctx): State<AppContext>, scope: Scope, Path(raw_id): Path<String>) -> Response {
    let asset = match reached_asset(&ctx, &scope, &raw_id).await {
        Ok(a) => a,
        Err(response) => return response,
    };
    // the device reads happen before the transaction, which only merges what they found
    let gathered = async {
        let snmp = autofill::from_snmp(&ctx.pool, &asset.ip).await?;
        let scan = autofill::from_scan(&ctx, &asset.ip, &asset.mac).await?;
        Ok::<_, sqlx::Error>((snmp, scan))
    }
    .await;
    let (snmp, scan): (SnmpOutcome, Vec<Candidate>) = match gathered {
        Ok(found) => found,
        Err(e) => {
            tracing::error!("asset profile autofill read failed: {e}");
            return internal_server_error();
        }
    };
    let candidates: Vec<Candidate> = snmp.candidates.iter().cloned().chain(scan).collect();
    let fallback_kind = suggested_kind(&ctx, &asset).await.unwrap_or("other");
    let user = user_of(&scope);
    let result = async {
        let mut tx = ctx.pool.begin().await?;
        let existing = load(&mut tx, asset.id).await?;
        let created = existing.is_none();
        let mut card = existing.unwrap_or_else(|| Card::new(fallback_kind));
        let (filled, changed) = apply(&mut card, &candidates);
        if changed || created {
            card.updated_at = Some(crate::util_time::now_secs());
            card.updated_by = Some(user.clone());
            save(&mut tx, asset.id, &card).await?;
        }
        tx.commit().await?;
        Ok::<_, sqlx::Error>((card, filled))
    }
    .await;
    match result {
        Ok((card, filled)) => {
            if !filled.is_empty() {
                ctx.audit.record(
                    "ASSET_PROFILE_AUTOFILLED",
                    &format!("Technical card of asset ID={} filled for '{user}' (SNMP: {}): fields [{}]", asset.id, snmp.status, filled.join(", ")),
                    "unknown",
                );
            }
            let mut body = card_json(asset.id, Some(&card), None);
            body["filled"] = json!(filled);
            body["snmp"] = json!(snmp.status);
            if let Some(error) = snmp.error {
                body["snmp_error"] = json!(error);
            }
            Json(body).into_response()
        }
        Err(e) => {
            tracing::error!("asset profile autofill failed: {e}");
            internal_server_error()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_types_suggest_a_kind() {
        let cases = [
            ("Switch", Some("switch")),
            ("Core Switch PoE", Some("switch")),
            ("Router", Some("router")),
            ("Firewall", Some("firewall")),
            ("Access Point", Some("access_point")),
            ("AP Medical Grade", Some("access_point")),
            ("Stampante Etichette", Some("printer")),
            ("Drucker", Some("printer")),
            ("Server", Some("server")),
            ("PC Fisso", Some("pc")),
            ("PC Industriale", Some("pc")),
            ("Notebook", Some("pc")),
            ("PLC", Some("plc")),
            ("UPS", Some("ups")),
            ("Gruppo di continuità", Some("ups")),
            ("Terminale Rugged", None),
            ("Smartphone", None),
            ("Capacitor", None),
            ("", None),
        ];
        for (device_type, kind) in cases {
            assert_eq!(kind_from_type(device_type), kind, "{device_type}");
        }
        assert_eq!(kind_from_category("switch"), Some("switch"));
        assert_eq!(kind_from_category("ups"), Some("ups"));
        assert_eq!(kind_from_category("sensor"), None);
        assert_eq!(kind_from_category("generic"), None);
    }

    #[test]
    fn a_put_replaces_the_card_and_keeps_the_source_of_unchanged_values() {
        let mut card = Card::new("switch");
        for (key, value, source) in [("model", "C2960X", "snmp"), ("hostname", "sw-core", "scan"), ("rack", "R1", "manual")] {
            card.values.insert(key.into(), json!(value));
            card.sources.insert(key.into(), json!(source));
        }
        let sent = vec![("model", Some(json!("C2960X"))), ("hostname", Some(json!("sw-edge"))), ("serial", None), ("port_count", Some(json!(48)))];
        let next = card.replaced("switch", &sent);
        assert_eq!(Value::Object(next.values.clone()), json!({ "model": "C2960X", "hostname": "sw-edge", "port_count": 48 }));
        assert_eq!(Value::Object(next.sources.clone()), json!({ "model": "snmp", "hostname": "manual", "port_count": "manual" }));
        // another kind: every value sent is the person's
        let other = card.replaced("router", &[("model", Some(json!("C2960X")))]);
        assert_eq!((other.kind.as_str(), &other.sources["model"]), ("router", &json!("manual")));
    }

    #[test]
    fn autofill_never_touches_a_manual_value_and_takes_the_best_source() {
        let mut card = Card::new("switch");
        card.values.insert("model".into(), json!("typed by hand"));
        card.sources.insert("model".into(), json!(SOURCE_MANUAL));
        card.values.insert("hostname".into(), json!("old-name"));
        card.sources.insert("hostname".into(), json!("scan"));
        let candidates = vec![
            Candidate { key: "model", value: json!("WS-C2960X"), source: "snmp" },
            Candidate { key: "hostname", value: json!("sw-core"), source: "snmp" },
            Candidate { key: "hostname", value: json!("from-scan"), source: "scan" },
            Candidate { key: "mgmt_ip", value: json!("not an ip"), source: "scan" },
            Candidate { key: "mgmt_ip", value: json!("10.0.0.2"), source: "scan" },
            Candidate { key: "page_count", value: json!(5), source: "snmp" },
        ];
        let (filled, changed) = apply(&mut card, &candidates);
        assert_eq!(filled, vec!["hostname", "mgmt_ip"]);
        assert!(changed);
        assert_eq!(card.values["model"], json!("typed by hand"));
        assert_eq!(card.values["hostname"], json!("sw-core"));
        assert_eq!(card.sources["hostname"], json!("snmp"));
        // an unusable value gives way to the next source
        assert_eq!((&card.values["mgmt_ip"], &card.sources["mgmt_ip"]), (&json!("10.0.0.2"), &json!("scan")));
        // a field of another kind is not added
        assert!(!card.values.contains_key("page_count"));
        assert_eq!(apply(&mut card, &candidates), (vec![], false));
    }
}
