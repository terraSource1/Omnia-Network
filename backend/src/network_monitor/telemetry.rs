// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The telemetry receiver: a reading from an on-device agent or AP controller.

use crate::context::AppContext;
use crate::correlation;
use crate::db_json::row_to_object;
use crate::presence;
use crate::py_compat::{isoformat, truthy};
use chrono::Local;
use serde_json::{json, Value};

/// `process_telemetry`: a reading from an on-device agent or AP controller.
/// `Ok(None)` means the MAC is not in the inventory.
pub async fn process_telemetry(
    ctx: &AppContext,
    mac: &str,
    mac_ap: Option<&str>,
    signal: Option<i64>,
    state: Option<&str>,
) -> Result<Option<Value>, sqlx::Error> {
    let row = sqlx::query("SELECT Ultimo_MAC_AP, Ultimo_RSSI, Stato_Connessione, Nome FROM Asset_Hardware WHERE MAC_Address = ?")
        .bind(mac)
        .fetch_optional(&ctx.pool)
        .await?
        .map(|r| row_to_object(&r));
    let Some(row) = row else { return Ok(None) };
    let name = row.get("Nome").cloned().unwrap_or(Value::Null);
    let shown_name = crate::py_compat::py_str(&name);
    let access_point = match mac_ap.filter(|s| !s.is_empty()) {
        Some(ap) => json!(ap),
        None => row.get("Ultimo_MAC_AP").cloned().unwrap_or(Value::Null),
    };
    let rssi = match signal {
        Some(s) => json!(s),
        None => row.get("Ultimo_RSSI").filter(|v| truthy(v)).cloned().unwrap_or(json!(-65)),
    };
    let level = rssi.as_f64().unwrap_or(-65.0);
    let state = state.filter(|s| !s.is_empty()).map(str::to_string).unwrap_or_else(|| presence::telemetry_state(level).to_string());

    let mut tx = ctx.pool.begin().await?;
    let values = [json!(mac), access_point.clone(), rssi.clone(), json!(state)];
    crate::db_json::bind_values(sqlx::query("INSERT INTO Log_Rete_Terminali (MAC_Address, MAC_AP, Potenza_Segnale, Stato) VALUES (?, ?, ?, ?)"), &values)
        .execute(&mut *tx)
        .await?;
    let values = [access_point.clone(), rssi.clone(), json!(state), json!(isoformat(Local::now().naive_local())), json!(mac)];
    crate::db_json::bind_values(
        sqlx::query("UPDATE Asset_Hardware SET Ultimo_MAC_AP = ?, Ultimo_RSSI = ?, Stato_Connessione = ?, Ultimo_Ping = ? WHERE MAC_Address = ?"),
        &values,
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    let alert = if state == "Disconnesso" {
        let host = ctx.threats.host_identity().await;
        let mut conn = ctx.pool.acquire().await?;
        let analysis = correlation::analyze_disconnection(&mut conn, &host, mac).await?;
        if analysis.broadcast {
            ctx.hub.publish(&json!({ "event": "alert", "data": &analysis.alert }).to_string());
        }
        analysis.alert
    } else if level <= -81.0 {
        let ap_text = crate::py_compat::py_str(&access_point);
        let rssi_text = crate::py_compat::py_display(&rssi);
        let alert = json!({
            "type": "DEVICE_ALERT",
            "severity": "warning",
            "timestamp": isoformat(Local::now().naive_local()),
            "mac_address": mac,
            "terminal_name": name,
            "mac_ap": access_point,
            "rssi": rssi,
            "title": format!("⚠️ Critical Signal: {shown_name} ({rssi_text} dBm)"),
            "message": format!("Degraded signal strength detected ({rssi_text} dBm) on {shown_name} connected to AP {ap_text}."),
            "action_required": "Inspect physical obstacles, antenna orientation, or potential RF interference.",
        });
        ctx.hub.publish(&json!({ "event": "alert", "data": &alert }).to_string());
        alert
    } else {
        Value::Null
    };
    ctx.hub.publish(
        &json!({ "event": "telemetry_update", "data": {
            "mac_address": mac, "terminal_name": name, "mac_ap": access_point, "rssi": rssi, "stato": state,
        }})
        .to_string(),
    );
    Ok(Some(json!({ "status": "success", "mac_address": mac, "stato": state, "rssi": rssi, "mac_ap": access_point, "alert": alert })))
}
