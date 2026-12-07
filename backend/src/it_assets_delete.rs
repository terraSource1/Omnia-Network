// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! `DELETE /api/it-assets/devices/:mac_or_id` (session 20x C): removes an inventory device and
//! everything that belongs only to it, in one transaction, so no row is left pointing at a device
//! that no longer exists.
//!
//! - **Removed:** the `Asset_Hardware` row; its disconnection log, network log and alarms (by MAC;
//!   an alarm stored without a MAC only by name, and only when no other device has that name);
//!   its maintenance (the checks and due items of its key `it:<MAC>`, the plans made for that one
//!   device), its rows in the old maintenance register and its technical card (`asset_profiles`).
//! - **Unlinked, kept:** a biomedical product (`hardware_id`), an IoT record (`asset_id`) and a
//!   network device whose configuration is backed up (`netconfig_devices.asset_id`) that pointed at
//!   it keep their own data and lose only the link.
//! - **Answers:** 200 `{status, message}`; 404 `Asset not found.` when the device does not exist or
//!   is outside the user's scope (nothing is said about another site); 500 on a database error.
//!   Optional tables (maintenance, biomedical, IoT, old register, technical cards) are skipped
//!   when they were never created, never created here.

use crate::auth_routes::detail;
use crate::context::AppContext;
use crate::maintenance::assets::{format_key, Kind};
use crate::py_compat::internal_server_error;
use crate::scope::Scope;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;
use sqlx::SqliteConnection;

/// What a deletion removed, counted per kind of linked row (the audit line and the answer).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Removed {
    pub logs: u64,
    pub alarms: u64,
    pub maintenance: u64,
    pub unlinked: u64,
    /// The device's technical card (session 4e A).
    pub profiles: u64,
}

async fn table_exists(conn: &mut SqliteConnection, name: &str) -> Result<bool, sqlx::Error> {
    let found: Option<i64> = sqlx::query_scalar("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?").bind(name).fetch_optional(&mut *conn).await?;
    Ok(found.is_some())
}

async fn run(conn: &mut SqliteConnection, sql: &str, binds: &[&str]) -> Result<u64, sqlx::Error> {
    let mut query = sqlx::query(sql);
    for b in binds {
        query = query.bind(*b);
    }
    Ok(query.execute(&mut *conn).await?.rows_affected())
}

/// Deletes the device row `id` (MAC `mac`, name `name`) and its linked rows on `conn` (the
/// caller's transaction).
pub async fn delete_with_links(conn: &mut SqliteConnection, id: i64, mac: &str, name: &str) -> Result<Removed, sqlx::Error> {
    let mut removed = Removed::default();
    let id_text = id.to_string();
    removed.profiles += crate::asset_profiles::delete_card(conn, id).await?;
    sqlx::query("DELETE FROM Asset_Hardware WHERE ID = ?").bind(id).execute(&mut *conn).await?;
    if !mac.is_empty() {
        removed.logs += run(conn, "DELETE FROM Log_Disconnessioni_Muletti WHERE MAC_Address = ?", &[mac]).await?;
        removed.logs += run(conn, "DELETE FROM Log_Rete_Terminali WHERE MAC_Address = ?", &[mac]).await?;
        removed.alarms += run(conn, "DELETE FROM Allarmi_Rete WHERE MAC_Address = ?", &[mac]).await?;
    }
    // an alarm without a MAC names its device only; another device with the same name keeps it
    let shared: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM Asset_Hardware WHERE Nome = ?").bind(name).fetch_one(&mut *conn).await?;
    if !name.is_empty() && shared == 0 {
        removed.alarms += run(conn, "DELETE FROM Allarmi_Rete WHERE COALESCE(MAC_Address, '') = '' AND Asset_Nome = ?", &[name]).await?;
    }
    let key = format_key(Kind::It, if mac.is_empty() { &id_text } else { mac });
    if table_exists(conn, "maintenance_checks").await? {
        removed.maintenance += run(conn, "DELETE FROM maintenance_checks WHERE asset_key = ?", &[&key]).await?;
    }
    if table_exists(conn, "maintenance_due").await? {
        removed.maintenance += run(conn, "DELETE FROM maintenance_due WHERE asset_key = ?", &[&key]).await?;
    }
    if table_exists(conn, "maintenance_plans").await? {
        removed.maintenance += run(conn, "DELETE FROM maintenance_plans WHERE scope_kind = 'asset' AND scope_value = ?", &[&key]).await?;
    }
    if !mac.is_empty() && table_exists(conn, "Valutazioni_Operative_Hardware").await? {
        removed.maintenance += run(conn, "DELETE FROM Valutazioni_Operative_Hardware WHERE MAC_Address = ?", &[mac]).await?;
    }
    if table_exists(conn, "biomed_assets").await? {
        removed.unlinked += run(conn, "UPDATE biomed_assets SET hardware_id = NULL WHERE hardware_id = ?", &[&id_text]).await?;
    }
    if table_exists(conn, "iot_devices").await? {
        removed.unlinked += run(conn, "UPDATE iot_devices SET asset_id = NULL WHERE asset_id = ?", &[&id_text]).await?;
    }
    // a network device whose configuration is backed up keeps its versions, only the link goes
    if table_exists(conn, "netconfig_devices").await? {
        removed.unlinked += sqlx::query("UPDATE netconfig_devices SET asset_id = NULL WHERE asset_id = ?").bind(id).execute(&mut *conn).await?.rows_affected();
    }
    Ok(removed)
}

pub async fn delete_device(State(ctx): State<AppContext>, scope: Scope, Path(key): Path<String>) -> Response {
    // a restricted scope may delete only the devices it reaches; the others do not exist for it
    match scope.reaches_hardware(&ctx.pool, &key).await {
        Ok(true) => {}
        Ok(false) => return detail(StatusCode::NOT_FOUND, "Asset not found."),
        Err(_) => return internal_server_error(),
    }
    let result = async {
        let mut tx = ctx.pool.begin().await?;
        let found: Option<(i64, Option<String>, Option<String>)> =
            sqlx::query_as("SELECT ID, Nome, MAC_Address FROM Asset_Hardware WHERE MAC_Address = ? OR ID = ? LIMIT 1")
                .bind(&key)
                .bind(&key)
                .fetch_optional(&mut *tx)
                .await?;
        let Some((id, name, mac)) = found else { return Ok(None) };
        let (name, mac) = (name.unwrap_or_default(), mac.unwrap_or_default());
        let removed = delete_with_links(&mut tx, id, &mac, &name).await?;
        tx.commit().await?;
        Ok::<_, sqlx::Error>(Some((name, removed)))
    }
    .await;
    match result {
        Ok(Some((name, removed))) => {
            crate::maintenance::assets::invalidate();
            ctx.audit.record(
                "ASSET_DELETED",
                &format!(
                    "Deleted hardware asset: '{name}' (Target={key}); removed {} log rows, {} alarms, {} maintenance rows; {} links cleared; {} technical card(s) removed",
                    removed.logs, removed.alarms, removed.maintenance, removed.unlinked, removed.profiles
                ),
                "unknown",
            );
            Json(json!({ "status": "success", "message": "Asset and associated logs removed" })).into_response()
        }
        Ok(None) => detail(StatusCode::NOT_FOUND, "Asset not found."),
        Err(e) => {
            tracing::error!("delete device failed: {e}");
            internal_server_error()
        }
    }
}
