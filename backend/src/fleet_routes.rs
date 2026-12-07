// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Fleet routes of src/routers/it_assets.py that only touch the database and files:
//! the hardware discovery log, sectors and operator evaluations.

use crate::auth_routes::detail;
use crate::context::AppContext;
use crate::db_json::{bind_values, row_to_object};
use crate::presence;
use crate::scope::Scope;
use crate::py_compat::internal_server_error;
use crate::validation::{optional, parse_body, parse_params, parse_bool_text, required, text, Field};
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Map, Value};
use std::collections::HashMap;

const DISCOVERY_LOG: &str = "hardware_scoperti.log";

const SECTOR_FIELDS: [Field; 5] = [
    required("Nome"),
    optional("Codice"),
    required("Tipo").or("\"\"").nullable(),
    optional("Descrizione"),
    required("Icona").or("\"\"").nullable(),
];
const EVALUATION_FIELDS: [Field; 8] = [
    optional("MAC_Address"),
    required("Nome_Asset"),
    optional("Tipo_Asset"),
    // anonymous evaluations (the default in the form) store no name: an empty operator (session 19l)
    required("Operatore").or("\"\"").nullable(),
    optional("Reparto"),
    Field::int("Punteggio_Stabilita").or("4"),
    optional("Note_Problema"),
    required("Stato_Manutenzione").or("\"Voll einsatzbereit\"").nullable(),
];
fn ok(message: &str) -> Response {
    Json(json!({ "status": "success", "message": message })).into_response()
}

use crate::util_parse::int_path;

// ---------- discovery log ----------

pub async fn discovery_log(State(ctx): State<AppContext>, Query(params): Query<HashMap<String, String>>) -> Response {
    let download = match params.get("download") {
        None => false,
        Some(raw) => match parse_bool_text(raw) {
            Some(b) => b,
            None => return parse_params(&params, &[Field::int("download").kind(crate::validation::Kind::Bool)], "query").err().unwrap(),
        },
    };
    let dir = ctx.settings.project_root.join("logs");
    let path = dir.join(DISCOVERY_LOG);
    if !path.exists() {
        let header_text = format!(
            "# === OMNIA FLEET MONITOR - LOG AUTO-DISCOVERY NUOVO HARDWARE ===\n# Creato il: {}\n#\n",
            chrono::Local::now().format("%Y-%m-%d %H:%M:%S")
        );
        if std::fs::create_dir_all(&dir).and_then(|_| std::fs::write(&path, header_text)).is_err() {
            return internal_server_error();
        }
    }
    let Ok(content) = std::fs::read_to_string(&path) else {
        return internal_server_error();
    };
    if download {
        return (
            [
                (header::CONTENT_TYPE, "text/plain; charset=utf-8".to_string()),
                (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{DISCOVERY_LOG}\"")),
            ],
            content,
        )
            .into_response();
    }
    Json(json!({
        "status": "success",
        "file_name": DISCOVERY_LOG,
        "file_path": path.to_string_lossy(),
        "size_bytes": content.len(),
        "content": content,
    }))
    .into_response()
}

// ---------- sectors ----------

/// Column of the sector query that marks a retired device; removed before the device is sent.
const RETIRED_FLAG: &str = "omnia_retired";

pub async fn list_sectors(State(ctx): State<AppContext>, scope: Scope) -> Response {
    // the sectors are shared master data; their member devices are narrowed to the scope
    let hw = scope.hardware("a");
    let result = async {
        // the room of each device, once rooms exist (session 19b); absent before, as in Python
        let room = if crate::biomed::db::table_exists(&ctx.pool, "sector_rooms").await? { ", room_id" } else { "" };
        let sql = format!(
            "SELECT ID, Nome, Tipo_Dispositivo, Reparto, MAC_Address, IP_Address, Stato_Connessione, Ultimo_MAC_AP{room}, \
             COALESCE(Stato_Manutenzione, '') = 'Dismesso' AS {RETIRED_FLAG} FROM Asset_Hardware a WHERE 1=1{}",
            hw.sql
        );
        let sectors = sqlx::query("SELECT * FROM Settori_Aziendali ORDER BY ID ASC").fetch_all(&ctx.pool).await?;
        let assets = hw.bind(sqlx::query(&sql)).fetch_all(&ctx.pool).await?;
        // The network summary counts each device once: a device can match two sectors (by name or
        // code) or none, so the sum of the sector counts is not the number of devices. A retired
        // device ('Dismesso') is no longer pinged, its last state is stale: it is left out.
        let totals_sql = format!(
            "SELECT COUNT(*), COALESCE(SUM(CASE WHEN a.Stato_Connessione IN (?, ?) THEN 1 ELSE 0 END), 0) FROM Asset_Hardware a \
             WHERE COALESCE(a.Stato_Manutenzione, '') != 'Dismesso'{}",
            hw.sql
        );
        let row = hw
            .bind(sqlx::query(&totals_sql).bind(presence::ASSET_ONLINE).bind(presence::ASSET_ONLINE_ALIAS))
            .fetch_one(&ctx.pool)
            .await?;
        let totals: (i64, i64) = (sqlx::Row::try_get(&row, 0)?, sqlx::Row::try_get(&row, 1)?);
        Ok::<_, sqlx::Error>((sectors, assets, totals))
    }
    .await;
    let Ok((sectors, assets, (total_devices, online_devices))) = result else {
        return internal_server_error();
    };
    // (device, retired): a retired device stays listed in its sector but is not counted
    let assets: Vec<(Map<String, Value>, bool)> = assets
        .iter()
        .map(|row| {
            let mut device = row_to_object(row);
            let retired = device.remove(RETIRED_FLAG).and_then(|v| v.as_i64()).unwrap_or(0) != 0;
            (device, retired)
        })
        .collect();
    let lower = |m: &Map<String, Value>, k: &str| m.get(k).and_then(Value::as_str).unwrap_or("").trim().to_lowercase();
    let list: Vec<Value> = sectors
        .iter()
        .map(|row| {
            let mut sector = row_to_object(row);
            let (name, code) = (lower(&sector, "Nome"), lower(&sector, "Codice"));
            let members: Vec<&(Map<String, Value>, bool)> = assets
                .iter()
                .filter(|(a, _)| {
                    let dept = lower(a, "Reparto");
                    !dept.is_empty()
                        && (dept == name || (!code.is_empty() && dept == code) || (!name.is_empty() && (name.contains(&dept) || dept.contains(&name))))
                })
                .collect();
            let monitored: Vec<&Map<String, Value>> = members.iter().filter(|(_, retired)| !retired).map(|(a, _)| a).collect();
            let online = monitored
                .iter()
                .filter(|a| matches!(a.get("Stato_Connessione").and_then(Value::as_str), Some(presence::ASSET_ONLINE | presence::ASSET_ONLINE_ALIAS)))
                .count();
            sector.insert("devices".into(), json!(members.iter().map(|(a, _)| a).collect::<Vec<_>>()));
            sector.insert("device_count".into(), json!(monitored.len()));
            sector.insert("online_count".into(), json!(online));
            Value::Object(sector)
        })
        .collect();
    Json(json!({ "status": "success", "sectors": list, "totals": { "devices": total_devices, "online": online_devices } })).into_response()
}

pub async fn create_sector(State(ctx): State<AppContext>, body: Bytes) -> Response {
    let p = match parse_body(&body, &SECTOR_FIELDS) {
        Ok(p) => p,
        Err(response) => return response,
    };
    let values: Vec<Value> = ["Nome", "Codice", "Tipo", "Descrizione", "Icona"].iter().map(|k| p[*k].clone()).collect();
    let sql = "INSERT INTO Settori_Aziendali (Nome, Codice, Tipo, Descrizione, Icona) VALUES (?, ?, ?, ?, ?)";
    match bind_values(sqlx::query(sql), &values).execute(&ctx.pool).await {
        Ok(done) => Json(json!({
            "status": "success",
            "message": format!("Settore '{}' creato con successo", text(&p, "Nome")),
            "id": done.last_insert_rowid(),
        }))
        .into_response(),
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() || e.is_check_violation() => {
            detail(StatusCode::BAD_REQUEST, format!("Settore con nome '{}' già esistente.", text(&p, "Nome")))
        }
        Err(_) => internal_server_error(),
    }
}

pub async fn delete_sector(State(ctx): State<AppContext>, Path(raw): Path<String>) -> Response {
    let id = match int_path("sector_id", raw) {
        Ok(id) => id,
        Err(response) => return response,
    };
    match sqlx::query("DELETE FROM Settori_Aziendali WHERE ID = ?").bind(id).execute(&ctx.pool).await {
        Ok(_) => ok("Settore eliminato"),
        Err(_) => internal_server_error(),
    }
}

pub async fn update_sector(State(ctx): State<AppContext>, Path(raw): Path<String>, body: Bytes) -> Response {
    let id = match int_path("sector_id", raw) {
        Ok(id) => id,
        Err(response) => return response,
    };
    let p = match parse_body(&body, &SECTOR_FIELDS) {
        Ok(p) => p,
        Err(response) => return response,
    };
    let area = match sector_area(&body) {
        Ok(area) => area,
        Err(response) => return response,
    };
    match sqlx::query_scalar::<_, i64>("SELECT ID FROM Settori_Aziendali WHERE ID = ?").bind(id).fetch_optional(&ctx.pool).await {
        Ok(Some(_)) => {}
        Ok(None) => return detail(StatusCode::NOT_FOUND, "Sector not found."),
        Err(_) => return internal_server_error(),
    }
    let code = Some(text(&p, "Codice")).filter(|c| !c.is_empty()).map(|c| json!(c.trim()));
    let values = vec![
        json!(text(&p, "Nome").trim()), code.unwrap_or(Value::Null), p["Tipo"].clone(), p["Descrizione"].clone(), p["Icona"].clone(), json!(id),
    ];
    let sql = "UPDATE Settori_Aziendali SET Nome = ?, Codice = COALESCE(?, Codice), Tipo = COALESCE(?, Tipo), \
               Descrizione = COALESCE(?, Descrizione), Icona = COALESCE(?, Icona) WHERE ID = ?";
    match bind_values(sqlx::query(sql), &values).execute(&ctx.pool).await {
        Ok(_) => {
            if let Some(area) = area {
                if let Err(e) = set_sector_area(&ctx.pool, id, area).await {
                    tracing::warn!("sector area not saved: {e}");
                    return internal_server_error();
                }
            }
            ok(&format!("Sector '{}' updated successfully", text(&p, "Nome")))
        }
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() || e.is_check_violation() => {
            detail(StatusCode::BAD_REQUEST, format!("Another sector named '{}' already exists.", text(&p, "Nome")))
        }
        Err(e) => detail(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

/// The optional `area` of a sector update (sessions 19b, 19e): absent = unchanged, null or "" = no
/// area, else an area of a sector template in its stored form (`emergency`, `logistics:inbound`).
fn sector_area(body: &Bytes) -> Result<Option<Option<&'static str>>, Response> {
    let parsed: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    match parsed.get("area") {
        None => Ok(None),
        Some(Value::Null) => Ok(Some(None)),
        Some(Value::String(a)) if a.trim().is_empty() => Ok(Some(None)),
        Some(Value::String(a)) => match crate::sector_templates::known_area(a.trim()) {
            Some(key) => Ok(Some(Some(key))),
            None => Err(detail(StatusCode::BAD_REQUEST, "Unknown area.")),
        },
        Some(_) => Err(detail(StatusCode::BAD_REQUEST, "Unknown area.")),
    }
}

async fn set_sector_area(pool: &sqlx::SqlitePool, id: i64, area: Option<&str>) -> Result<(), sqlx::Error> {
    crate::biomed::db::ensure_schema(pool).await?;
    sqlx::query("UPDATE Settori_Aziendali SET area = ? WHERE ID = ?").bind(area).bind(id).execute(pool).await?;
    Ok(())
}

// ---------- operator evaluations ----------

/// Operator evaluations: an unpaged call (the old one) lists the newest 5000; a page at most 500.
const EVALUATIONS_UNPAGED_MAX: i64 = 5000;
const EVALUATIONS_PAGE_DEFAULT: i64 = 100;
const EVALUATIONS_PAGE_MAX: i64 = 500;

pub async fn list_evaluations(State(ctx): State<AppContext>, scope: Scope, Query(params): Query<HashMap<String, String>>) -> Response {
    let page = match crate::paging::from_params(&params, EVALUATIONS_PAGE_DEFAULT, EVALUATIONS_PAGE_MAX) {
        Ok(page) => page,
        Err(response) => return response,
    };
    let (limit, offset) = page.map_or((EVALUATIONS_UNPAGED_MAX, 0), |p| (p.limit, p.offset));
    let in_scope = scope.by_mac("v.MAC_Address");
    let sql = format!(
        "SELECT v.*, a.IP_Address, a.Stato_Connessione FROM Valutazioni_Operative_Hardware v \
         LEFT JOIN Asset_Hardware a ON v.MAC_Address = a.MAC_Address WHERE 1=1{} ORDER BY v.ID DESC LIMIT ? OFFSET ?",
        in_scope.sql
    );
    let count_sql = format!("SELECT COUNT(*) FROM Valutazioni_Operative_Hardware v WHERE 1=1{}", in_scope.sql);
    let result = async {
        let rows = in_scope.bind(sqlx::query(&sql)).bind(limit).bind(offset).fetch_all(&ctx.pool).await?;
        let total = match page {
            Some(_) => Some(sqlx::Row::try_get::<i64, _>(&in_scope.bind(sqlx::query(&count_sql)).fetch_one(&ctx.pool).await?, 0)?),
            None => None,
        };
        Ok::<_, sqlx::Error>((rows, total))
    }
    .await;
    match result {
        Ok((rows, total)) => {
            let list: Vec<Value> = rows.iter().map(|r| Value::Object(row_to_object(r))).collect();
            let mut body = json!({ "status": "success", "evaluations": list });
            if let Some(total) = total {
                body["total"] = json!(total);
                body["limit"] = json!(limit);
                body["offset"] = json!(offset);
            }
            Json(body).into_response()
        }
        Err(_) => internal_server_error(),
    }
}

pub async fn create_evaluation(State(ctx): State<AppContext>, body: Bytes) -> Response {
    let p = match parse_body(&body, &EVALUATION_FIELDS) {
        Ok(p) => p,
        Err(response) => return response,
    };
    let operator = text(&p, "Operatore").trim().to_string();
    let values = vec![
        p["MAC_Address"].clone(), p["Nome_Asset"].clone(), p["Tipo_Asset"].clone(), json!(operator), p["Reparto"].clone(),
        p["Punteggio_Stabilita"].clone(), p["Note_Problema"].clone(), p["Stato_Manutenzione"].clone(),
    ];
    let sql = "INSERT INTO Valutazioni_Operative_Hardware (MAC_Address, Nome_Asset, Tipo_Asset, Operatore, Reparto, \
               Punteggio_Stabilita, Note_Problema, Stato_Manutenzione) VALUES (?, ?, ?, ?, ?, ?, ?, ?)";
    match bind_values(sqlx::query(sql), &values).execute(&ctx.pool).await {
        Ok(done) => Json(json!({ "status": "success", "message": "Hardware evaluation saved successfully", "id": done.last_insert_rowid() }))
            .into_response(),
        Err(_) => internal_server_error(),
    }
}

pub async fn delete_evaluation(State(ctx): State<AppContext>, scope: Scope, Path(raw): Path<String>) -> Response {
    let id = match int_path("eval_id", raw) {
        Ok(id) => id,
        Err(response) => return response,
    };
    let in_scope = scope.by_mac("MAC_Address");
    let sql = format!("DELETE FROM Valutazioni_Operative_Hardware WHERE ID = ?{}", in_scope.sql);
    match in_scope.bind(sqlx::query(&sql).bind(id)).execute(&ctx.pool).await {
        Ok(done) if done.rows_affected() == 0 && scope.is_restricted() => detail(StatusCode::NOT_FOUND, "Evaluation not found."),
        Ok(_) => ok("Evaluation removed"),
        Err(_) => internal_server_error(),
    }
}
