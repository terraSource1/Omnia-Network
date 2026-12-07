// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 19e part C: vulnerabilities of the OT assets (`ot_assets`: PLCs, HMIs, drives,
//! gateways), matched with the local `vuln` engine, and their Threat centre notices.
//!
//! - Matching: each OT asset with a brand or a model is one asset of kind `ot` (asset id = the
//!   `ot_assets` id) in the `vuln` tables, checked by `vuln::matcher::check_asset` with one item:
//!   brand, model and firmware, through the industrial vendor names of `identify_device`. The
//!   candidates are those of the biomedical products (`biomed::vulns::vuln_match::candidates`):
//!   with a readable firmware the firmware and software at that version; without one every part
//!   at any version, so the findings are "probable — check the version". A vendor Omnia knows by
//!   name (`identify_device::is_known_vendor`) whose model the lists do not hold is identified
//!   with no known vulnerability, never "not identified". An asset with neither brand nor model
//!   has nothing to look up and stores nothing.
//! - When: after an Admin edits an asset (`check_asset`, in the background) and after every list
//!   update (`check_all`, from `vuln::refresh`). The match is local: nothing is ever sent to the
//!   machine (Omnia never opens a connection to an OT port).
//! - Notices: each new (asset, CVE) raises one Threat centre threat `OT_DEVICE_VULNERABILITY`
//!   (KEV first, at most `MAX_NOTICES_PER_CHECK` per check, the rest at the next check), claimed
//!   in `ot_vuln_notified` (created on first use) first so it is raised once. The threat carries
//!   no source address: there is no quarantine proposal and no automatic action for a machine;
//!   the address is only named in the text.
//! - `GET /api/ot/assets/:asset_id/vulns`: the findings of one asset, each with the CISA ICS
//!   advisories that name its CVE, scoped like the OT list (`Scope::ot`).
//!
//! Brand, model and firmware may come from a device (sysDescr, OUI table): they are only turned
//! into candidate names looked up locally, and every text is escaped by the frontend.

use crate::biomed::vulns::vuln_match::{self, Product};
use crate::context::AppContext;
use crate::scope::Scope;
use crate::server_msg::Msg;
use crate::threats::NewThreat;
use crate::vuln::matcher;
use crate::vuln::{store, Caps};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use sqlx::SqlitePool;

/// `vuln_findings.asset_kind` of the OT assets.
pub const KIND: &str = "ot";
pub const THREAT_TYPE: &str = "OT_DEVICE_VULNERABILITY";
/// Threats raised by one check at most; the others wait for the next check (not yet claimed).
pub const MAX_NOTICES_PER_CHECK: usize = 20;
const MAX_NAME_CHARS: usize = 120;

const NOTIFIED_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS ot_vuln_notified (asset_id INTEGER NOT NULL, cve_id TEXT NOT NULL, \
     notified_at TEXT NOT NULL, PRIMARY KEY (asset_id, cve_id))";

/// One check or removal at a time: an asset's notices are claimed once, and a deleted asset is
/// never written back by a check that was already running.
static CHECK_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// The fields of an OT asset the matching reads.
#[derive(Debug, Clone, sqlx::FromRow)]
struct Asset {
    ip: String,
    name: String,
    brand: String,
    model: String,
    firmware: String,
}

impl Asset {
    fn has_identity(&self) -> bool {
        !(self.brand.trim().is_empty() && self.model.trim().is_empty())
    }

    /// The name shown in notices: the Admin's name, else brand and model, else the address.
    fn shown_name(&self) -> String {
        let label = vuln_match::label(&self.brand, &self.model);
        let name = [self.name.trim(), label.as_str(), self.ip.trim()].into_iter().find(|n| !n.is_empty()).unwrap_or_default();
        name.chars().filter(|c| !c.is_control()).take(MAX_NAME_CHARS).collect()
    }

    fn product(&self) -> Product {
        Product { name: self.shown_name(), vendor: self.brand.clone(), model: self.model.clone(), firmware: self.firmware.clone(), ..Default::default() }
    }
}

async fn table_exists(pool: &SqlitePool, table: &str) -> Result<bool, sqlx::Error> {
    crate::biomed::db::table_exists(pool, table).await
}

async fn load(pool: &SqlitePool, id: i64) -> Result<Option<Asset>, sqlx::Error> {
    if !table_exists(pool, "ot_assets").await? {
        return Ok(None);
    }
    sqlx::query_as("SELECT ip, name, brand, model, firmware FROM ot_assets WHERE id = ?").bind(id).fetch_optional(pool).await
}

/// Matches one asset after an Admin edited it, in the background; raises the Threat centre
/// notices for new findings. Never fails the caller.
pub fn check_asset(ctx: &AppContext, asset_id: i64) {
    let ctx = ctx.clone();
    tokio::spawn(async move {
        if let Err(e) = check_asset_now(&ctx, asset_id).await {
            tracing::warn!("OT asset {asset_id}: vulnerability check failed: {e}");
        }
    });
}

/// Removes the findings and notices of a deleted asset.
pub async fn forget_asset(pool: &SqlitePool, asset_id: i64) -> Result<(), sqlx::Error> {
    let _one = CHECK_LOCK.lock().await;
    remove_results(pool, asset_id).await
}

/// Re-checks every OT asset (after the lists changed). Returns how many were checked.
pub async fn check_all(ctx: &AppContext) -> Result<usize, sqlx::Error> {
    if !table_exists(&ctx.pool, "ot_assets").await? {
        return Ok(0);
    }
    let ids: Vec<i64> = sqlx::query_scalar("SELECT id FROM ot_assets ORDER BY id").fetch_all(&ctx.pool).await?;
    for id in &ids {
        check_asset_now(ctx, *id).await?;
    }
    // assets deleted without `forget_asset` leave no results behind
    let _one = CHECK_LOCK.lock().await;
    for table in ["vuln_findings", "vuln_unidentified", "vuln_assets"] {
        if table_exists(&ctx.pool, table).await? {
            sqlx::query(&format!("DELETE FROM {table} WHERE asset_kind = ? AND asset_id NOT IN (SELECT id FROM ot_assets)"))
                .bind(KIND)
                .execute(&ctx.pool)
                .await?;
        }
    }
    if table_exists(&ctx.pool, "ot_vuln_notified").await? {
        sqlx::query("DELETE FROM ot_vuln_notified WHERE asset_id NOT IN (SELECT id FROM ot_assets)").execute(&ctx.pool).await?;
    }
    Ok(ids.len())
}

/// The check itself: matches the asset and raises its new notices. Returns the threats raised.
pub async fn check_asset_now(ctx: &AppContext, asset_id: i64) -> Result<usize, sqlx::Error> {
    let pool = &ctx.pool;
    let _one = CHECK_LOCK.lock().await;
    let asset = match load(pool, asset_id).await? {
        Some(asset) if asset.has_identity() => asset,
        // deleted, or nothing to look up (an address seen talking Modbus, no brand or model yet)
        _ => {
            remove_results(pool, asset_id).await?;
            return Ok(0);
        }
    };
    store::ensure_tables(pool).await?;
    sqlx::query(NOTIFIED_SCHEMA).execute(pool).await?;
    let (item, by_name) = crate::biomed::vulns::item(pool, &asset.brand, &asset.model, &asset.firmware, crate::vuln::identify_device::is_known_vendor).await?;
    let label = item.label.clone();
    let name = asset.shown_name();
    matcher::check_asset(pool, &Caps::new(ctx.settings.lite), KIND, asset_id, &name, vec![item], false).await?;
    if by_name {
        // a vendor Omnia knows by name whose model the lists do not hold: identified, no finding
        matcher::mark_recognised(pool, KIND, asset_id, &[label]).await?;
    }
    notify(ctx, asset_id, &asset).await
}

type FindingRow = (String, String, Option<f64>, bool);

/// Raises one threat per new (asset, CVE), exploited and highest scores first.
async fn notify(ctx: &AppContext, asset_id: i64, asset: &Asset) -> Result<usize, sqlx::Error> {
    let pool = &ctx.pool;
    let rows: Vec<FindingRow> = sqlx::query_as(
        "SELECT cve_id, severity, cvss, kev FROM vuln_findings WHERE asset_kind = ? AND asset_id = ? \
         ORDER BY kev DESC, COALESCE(cvss, -1) DESC, cve_id",
    )
    .bind(KIND)
    .bind(asset_id)
    .fetch_all(pool)
    .await?;
    let name = asset.shown_name();
    let ip: String = asset.ip.chars().filter(|c| !c.is_control()).take(64).collect();
    let mut raised = 0;
    for (cve, severity, cvss, kev) in rows {
        if raised >= MAX_NOTICES_PER_CHECK {
            break;
        }
        let claimed = sqlx::query("INSERT OR IGNORE INTO ot_vuln_notified (asset_id, cve_id, notified_at) VALUES (?, ?, ?)")
            .bind(asset_id)
            .bind(&cve)
            .bind(chrono::Utc::now().to_rfc3339())
            .execute(pool)
            .await?
            .rows_affected();
        if claimed == 0 {
            continue;
        }
        let threat = NewThreat {
            threat_type: THREAT_TYPE.into(),
            details: format!("OT asset {name} ({ip}): vulnerability {cve}"),
            details_msg: Some(Msg::new("ot.notice.vulnerability").with("asset", name.as_str()).with("ip", ip.as_str()).with("cve", cve.as_str())),
            severity: vuln_match::threat_severity(kev, cvss, &severity).into(),
            hostname: Some(name.clone()),
            // a finding of Omnia's own check, not an attacker: the safe-list does not apply
            scan_finding: true,
            ..Default::default()
        };
        if let Err(e) = ctx.threats.record_threat(threat).await {
            // not raised: free the claim so the next check tries again
            let _ = sqlx::query("DELETE FROM ot_vuln_notified WHERE asset_id = ? AND cve_id = ?").bind(asset_id).bind(&cve).execute(pool).await;
            return Err(e);
        }
        raised += 1;
    }
    Ok(raised)
}

/// Deletes what the vulnerability check stored about one asset (the caller holds the lock).
async fn remove_results(pool: &SqlitePool, asset_id: i64) -> Result<(), sqlx::Error> {
    for table in ["vuln_findings", "vuln_unidentified", "vuln_assets", "vuln_advisories"] {
        if table_exists(pool, table).await? {
            sqlx::query(&format!("DELETE FROM {table} WHERE asset_kind = ? AND asset_id = ?")).bind(KIND).bind(asset_id).execute(pool).await?;
        }
    }
    if table_exists(pool, "ot_vuln_notified").await? {
        sqlx::query("DELETE FROM ot_vuln_notified WHERE asset_id = ?").bind(asset_id).execute(pool).await?;
    }
    Ok(())
}

fn refused(status: StatusCode, code: &str) -> Response {
    (status, Json(json!({ "detail": code }))).into_response()
}

type ItemRow = (String, String, String, String, Option<f64>, bool, String, f64);

/// `GET /api/ot/assets/:asset_id/vulns`: `{identified, missing, items, not_identified,
/// lists_downloaded, checked_at}`, items exploited (KEV) first, then by CVSS score, each with its
/// CISA advisories.
pub async fn asset_vulns(State(ctx): State<AppContext>, scope: Scope, Path(raw_id): Path<String>) -> Response {
    let id = match crate::util_parse::int_path("asset_id", raw_id) {
        Ok(id) => id,
        Err(r) => return r,
    };
    match load_vulns(&ctx.pool, &scope, id).await {
        Ok(Some(body)) => Json(body).into_response(),
        Ok(None) => refused(StatusCode::NOT_FOUND, "not_found"),
        Err(e) => {
            tracing::error!("OT vulnerabilities of asset {id} not read: {e}");
            refused(StatusCode::INTERNAL_SERVER_ERROR, "storage_error")
        }
    }
}

async fn load_vulns(pool: &SqlitePool, scope: &Scope, id: i64) -> Result<Option<Value>, sqlx::Error> {
    if !table_exists(pool, "ot_assets").await? {
        return Ok(None);
    }
    let filter = scope.ot("o");
    let sql = format!("SELECT ip, name, brand, model, firmware FROM ot_assets o WHERE o.id = ?{}", filter.sql);
    let mut query = sqlx::query_as::<_, Asset>(&sql).bind(id);
    for value in &filter.binds {
        query = query.bind(value.as_str());
    }
    let Some(asset) = query.fetch_optional(pool).await? else { return Ok(None) };
    let missing: Vec<&str> = vuln_match::missing(&asset.product());
    if !table_exists(pool, "vuln_findings").await? {
        return Ok(Some(json!({ "identified": false, "missing": missing, "items": [], "not_identified": [], "lists_downloaded": false, "checked_at": null })));
    }
    let checked: Option<(i64, f64)> = sqlx::query_as("SELECT identified, checked_at FROM vuln_assets WHERE asset_kind = ? AND asset_id = ?")
        .bind(KIND)
        .bind(id)
        .fetch_optional(pool)
        .await?;
    let rows: Vec<ItemRow> = sqlx::query_as(
        "SELECT cve_id, product, version, severity, cvss, kev, fixed, found_at FROM vuln_findings WHERE asset_kind = ? AND asset_id = ? \
         ORDER BY kev DESC, COALESCE(cvss, -1) DESC, cve_id",
    )
    .bind(KIND)
    .bind(id)
    .fetch_all(pool)
    .await?;
    let mut items: Vec<Value> = rows
        .into_iter()
        .map(|(cve_id, product, version, severity, cvss, kev, fixed, found_at)| {
            json!({ "cve_id": cve_id, "severity": severity, "cvss": cvss, "kev": kev, "fixed": fixed,
                    "probable": version.is_empty(), "product": product, "version": version, "found_at": found_at })
        })
        .collect();
    crate::vuln::cisa::attach(pool, &mut items).await?;
    let unidentified: Vec<(String, String)> = sqlx::query_as("SELECT item, reason FROM vuln_unidentified WHERE asset_kind = ? AND asset_id = ? ORDER BY item")
        .bind(KIND)
        .bind(id)
        .fetch_all(pool)
        .await?;
    // a CVE list (NVD / OSV): with the KEV catalogue alone nothing is checked
    let downloaded = crate::vuln::store::cve_lists_downloaded(pool).await;
    Ok(Some(json!({
        "identified": checked.is_some_and(|(identified, _)| identified > 0),
        "missing": missing,
        "items": items,
        "not_identified": unidentified.into_iter().map(|(item, reason)| json!({ "item": item, "reason": reason })).collect::<Vec<_>>(),
        "lists_downloaded": downloaded,
        "checked_at": checked.map(|(_, at)| at),
    })))
}
