// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Telemetry from remote Omnia Edge Probes (`POST /api/fleet/probe-ingest`), ported from
//! src/routers/it_assets.py. Reached with the agent token (access_control's agent paths).

use crate::auth_routes::detail;
use crate::context::AppContext;
use crate::py_compat::{internal_server_error, py_str};
use crate::validation::{check_items, optional, parse_body, required, unprocessable_errors, validate_items, Field};
use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Map, Value};

const SITE_CODE_CHARS: usize = 10;

const DEVICE_FIELDS: [Field; 8] = [
    required("ip"),
    optional("mac"),
    optional("hostname"),
    required("type").or("\"Dispositivo Rete\"").nullable(),
    optional("department"),
    required("status").or("\"Connesso\"").nullable(),
    Field::float("latency_ms").or("null").nullable(),
    Field::list("ports").or("[]").nullable(),
];

/// `value.strip() if value else default`
fn stripped_or(device: &Map<String, Value>, key: &str, default: String) -> String {
    match device.get(key).and_then(Value::as_str).filter(|v| !v.is_empty()) {
        Some(v) => v.trim().to_string(),
        None => default,
    }
}

/// `value or default`
fn or_default(device: &Map<String, Value>, key: &str, default: &str) -> String {
    device.get(key).and_then(Value::as_str).filter(|v| !v.is_empty()).unwrap_or(default).to_string()
}

/// The last six characters of the address without dots, for a synthetic MAC.
fn tail6(ip: &str) -> String {
    let digits: Vec<char> = ip.replace('.', "").chars().collect();
    digits[digits.len().saturating_sub(6)..].iter().collect()
}

async fn register_site(ctx: &AppContext, tenant: &str, site: &Value, probe: &str) -> Result<(), sqlx::Error> {
    let (count,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM Settori_Aziendali WHERE tenant_id = ?;").bind(tenant).fetch_one(&ctx.pool).await?;
    if count > 0 {
        return Ok(());
    }
    let name = site.as_str().filter(|s| !s.is_empty()).unwrap_or(tenant);
    let code: String = tenant.chars().take(SITE_CODE_CHARS).collect::<String>().to_uppercase();
    sqlx::query("INSERT OR IGNORE INTO Settori_Aziendali (Nome, Codice, Tipo, Descrizione, Icona, tenant_id) VALUES (?, ?, 'Sede Remota', ?, '🏢', ?);")
        .bind(name).bind(code).bind(format!("Sede Remota monitorata da probe {probe}")).bind(tenant)
        .execute(&ctx.pool)
        .await?;
    Ok(())
}

pub async fn probe_ingest(State(ctx): State<AppContext>, body: Bytes) -> Response {
    let fields = [
        required("probe_id"),
        required("tenant_id").or("\"default\"").nullable(),
        required("facility_type").or("\"universal\"").nullable(),
        required("site_name").or("\"Remote Edge Site\"").nullable(),
        Field::list("devices").or("[]"),
    ];
    let p = match parse_body(&body, &fields) {
        Ok(p) => p,
        Err(response) => return response,
    };
    let mut errors = Vec::new();
    let mut devices = validate_items(&p["devices"], &DEVICE_FIELDS, &[json!("body"), json!("devices")], &mut errors);
    for (i, device) in devices.iter_mut() {
        if let Some(ports) = device.get("ports").cloned().filter(|v| !v.is_null()) {
            let checked = check_items(&ports, &Field::int("port"), &[json!("body"), json!("devices"), json!(*i), json!("ports")], &mut errors);
            device.insert("ports".into(), checked);
        }
    }
    if !errors.is_empty() {
        return unprocessable_errors(errors);
    }
    let probe = p["probe_id"].as_str().unwrap_or_default().to_string();
    let tenant = p["tenant_id"].as_str().map(str::to_string);
    if let Some(t) = tenant.as_deref().filter(|t| !t.is_empty() && *t != "default") {
        if let Err(e) = register_site(&ctx, t, &p["site_name"], &probe).await {
            return detail(StatusCode::INTERNAL_SERVER_ERROR, crate::backup_routes::sqlite_text(e));
        }
    }

    let Ok(mut tx) = ctx.pool.begin().await else { return internal_server_error() };
    let (mut ingested, mut updated) = (0, 0);
    for (_, device) in &devices {
        let ip = device.get("ip").and_then(Value::as_str).unwrap_or_default().trim().to_string();
        if ip.is_empty() {
            continue;
        }
        let mac = match device.get("mac").and_then(Value::as_str).filter(|m| !m.is_empty()) {
            Some(m) => m.trim().to_uppercase(),
            None => format!("EDGE-{}", tail6(&ip)),
        };
        let name = stripped_or(device, "hostname", format!("Device-{ip}"));
        let kind = or_default(device, "type", "Dispositivo Rete");
        let dept = or_default(device, "department", "Generale");
        let status = or_default(device, "status", "Connesso");
        let existing: Result<Option<(i64,)>, _> =
            sqlx::query_as("SELECT ID FROM Asset_Hardware WHERE MAC_Address = ? OR IP_Address = ?;").bind(&mac).bind(&ip).fetch_optional(&mut *tx).await;
        match existing {
            Ok(Some((id,))) => {
                let done = sqlx::query("UPDATE Asset_Hardware SET Stato_Connessione = ?, Ultimo_Ping = CURRENT_TIMESTAMP, tenant_id = COALESCE(?, tenant_id) WHERE ID = ?;")
                    .bind(&status).bind(tenant.as_deref()).bind(id).execute(&mut *tx).await;
                if let Err(e) = done {
                    return detail(StatusCode::INTERNAL_SERVER_ERROR, crate::backup_routes::sqlite_text(e));
                }
                updated += 1;
            }
            Ok(None) => {
                let inserted = sqlx::query(
                    "INSERT INTO Asset_Hardware (Nome, Tipo_Dispositivo, Reparto, MAC_Address, IP_Address, Stato_Manutenzione, Stato_Connessione, tenant_id) \
                     VALUES (?, ?, ?, ?, ?, 'Operativo', ?, ?);",
                )
                .bind(&name).bind(&kind).bind(&dept).bind(&mac).bind(&ip).bind(&status).bind(tenant.as_deref())
                .execute(&mut *tx)
                .await;
                match inserted {
                    Ok(_) => ingested += 1,
                    Err(e) => tracing::warn!("Errore inserimento asset da probe {probe}: {e}"),
                }
            }
            Err(e) => return detail(StatusCode::INTERNAL_SERVER_ERROR, crate::backup_routes::sqlite_text(e)),
        }
    }
    if tx.commit().await.is_err() {
        return internal_server_error();
    }
    tracing::info!("Probe '{probe}' (Tenant: {}): Ingested {ingested}, Updated {updated}", py_str(&p["tenant_id"]));
    Json(json!({
        "status": "success", "probe_id": probe, "site_name": p["site_name"],
        "new_assets": ingested, "updated_assets": updated, "total_processed": devices.len(),
    }))
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthetic_mac_uses_the_address_tail() {
        assert_eq!(tail6("192.168.10.25"), "681025");
        assert_eq!(tail6("10.0.0.1"), "10001");
    }
}
