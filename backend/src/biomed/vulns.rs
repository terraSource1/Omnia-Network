// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Part C: vulnerabilities of the biomedical products under `/api/biomed/` (see
//! `session19b-spec.md`): matching with the local `vuln` engine and the Threat centre notices.
//!
//! - Matching: each product is one asset of kind `biomed` (asset id = product id) in the
//!   `vuln` tables, checked by `vuln::matcher::check_asset` with up to two items: the device
//!   (vendor, model, firmware/software version) and its communication module (comm_*). Which
//!   part a finding belongs to is told by its product name (`vuln_match`). Without a readable
//!   version the finding has an empty version: "probable — check the version". A part whose
//!   manufacturer Omnia knows by name (`identify_device::is_medical_vendor`) but the lists do not
//!   hold (many medical vendors have no NVD entry) counts as identified with no known
//!   vulnerability, never "not identified".
//! - When: after B saves a product (`check_product`, in the background) and after every list
//!   update (`check_all_products`, from `vuln::refresh`). Manual and networked products alike:
//!   the match is local, nothing is sent to the device.
//! - Notices: each new (product, CVE, part) raises one Threat centre threat
//!   `MEDICAL_DEVICE_VULNERABILITY` (KEV first, at most `MAX_NOTICES_PER_CHECK` per check, the rest
//!   at the next check), claimed in `biomed_vuln_notified` first so it is raised once. The threat
//!   names no address (a product may have none, and an address would merge the notices of one
//!   device into one row): Omnia never proposes a quarantine for it, and the Threat centre list
//!   of a Local user (narrowed by device address) does not show it. The usual threat alert and
//!   the vulnerability advice job (`iot::advice_job`, any asset kind) send it through the channels
//!   the user enabled.
//! - Scope of `GET /api/biomed/assets/:id/vulns`: a networked product as its device
//!   (`Scope::hardware`); a manual product, which has no address, as shared master data (like the
//!   sectors list): every user of the hospital. Threat news relevance follows the same rule
//!   (`threat_news::relevance`).

#[path = "vuln_match.rs"]
pub mod vuln_match;

use self::vuln_match::Product;
use super::db;
use crate::context::AppContext;
use crate::scope::Scope;
use crate::server_msg::Msg;
use crate::threats::NewThreat;
use crate::vuln::identify::Candidate;
use crate::vuln::matcher::{self, Item};
use crate::vuln::{store, Caps};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::json;
use sqlx::SqlitePool;

/// `vuln_findings.asset_kind` of the biomedical products.
pub const KIND: &str = "biomed";
pub const THREAT_TYPE: &str = "MEDICAL_DEVICE_VULNERABILITY";
/// Threats raised by one check at most; the others wait for the next check (not yet claimed).
pub const MAX_NOTICES_PER_CHECK: usize = 20;
const MAX_NAME_CHARS: usize = 120;

/// One check or removal at a time: a product's notices are claimed once, and a deleted product
/// is never written back by a check that was already running.
static CHECK_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub fn routes() -> Router<AppContext> {
    Router::new().route("/api/biomed/assets/:id/vulns", get(product_vulns))
}

/// Matches one product (and its communication module) after B saved it, in the background; raises
/// the Threat centre notices for new findings. Never fails the caller.
pub fn check_product(ctx: &AppContext, biomed_id: i64) {
    let ctx = ctx.clone();
    tokio::spawn(async move {
        if let Err(e) = check_product_now(&ctx, biomed_id).await {
            tracing::warn!("biomedical product {biomed_id}: vulnerability check failed: {e}");
        }
    });
}

/// Removes the findings and notices of a deleted product.
pub async fn forget_product(pool: &SqlitePool, biomed_id: i64) -> Result<(), sqlx::Error> {
    let _one = CHECK_LOCK.lock().await;
    remove_results(pool, biomed_id).await
}

/// Re-checks every product (after the lists changed). Returns how many were checked.
pub async fn check_all_products(ctx: &AppContext) -> Result<usize, sqlx::Error> {
    if !db::schema_present(&ctx.pool).await? {
        return Ok(0);
    }
    let ids: Vec<i64> = sqlx::query_scalar("SELECT id FROM biomed_assets ORDER BY id").fetch_all(&ctx.pool).await?;
    for id in &ids {
        check_product_now(ctx, *id).await?;
    }
    // products deleted without `forget_product` leave no results behind
    let _one = CHECK_LOCK.lock().await;
    if db::table_exists(&ctx.pool, "vuln_findings").await? {
        for table in ["vuln_findings", "vuln_unidentified", "vuln_assets"] {
            sqlx::query(&format!("DELETE FROM {table} WHERE asset_kind = ? AND asset_id NOT IN (SELECT id FROM biomed_assets)"))
                .bind(KIND)
                .execute(&ctx.pool)
                .await?;
        }
    }
    Ok(ids.len())
}

/// The check itself: matches the product and raises its new notices. Returns the threats raised.
pub async fn check_product_now(ctx: &AppContext, biomed_id: i64) -> Result<usize, sqlx::Error> {
    let pool = &ctx.pool;
    let _one = CHECK_LOCK.lock().await;
    if !db::schema_present(pool).await? {
        return Ok(0);
    }
    let product: Option<Product> = sqlx::query_as(
        "SELECT name, vendor, model, firmware, comm_vendor, comm_model, comm_firmware FROM biomed_assets WHERE id = ?",
    )
    .bind(biomed_id)
    .fetch_optional(pool)
    .await?;
    let Some(product) = product else {
        remove_results(pool, biomed_id).await?;
        return Ok(0);
    };
    db::ensure_schema(pool).await?;
    store::ensure_tables(pool).await?;
    let mut items = Vec::new();
    let mut recognised = Vec::new();
    let parts = [(&product.vendor, &product.model, &product.firmware, !(product.vendor.trim().is_empty() && product.model.trim().is_empty())),
        (&product.comm_vendor, &product.comm_model, &product.comm_firmware, product.has_comm())];
    for (vendor, model, version, present) in parts {
        if !present {
            continue;
        }
        let (part_item, by_name) = item(pool, vendor, model, version, crate::vuln::identify_device::is_medical_vendor).await?;
        if by_name {
            recognised.push(part_item.label.clone());
        }
        items.push(part_item);
    }
    let name: String = product.name.chars().take(MAX_NAME_CHARS).collect();
    matcher::check_asset(pool, &Caps::new(ctx.settings.lite), KIND, biomed_id, &name, items, false).await?;
    // a part of a manufacturer Omnia knows by name that the lists do not hold: identified, no finding
    matcher::mark_recognised(pool, KIND, biomed_id, &recognised).await?;
    notify(ctx, biomed_id, &product).await
}

/// One part as a matcher item: the first candidate whose names the lists hold, else the first one
/// (so the "not identified" reason stays), or the reason when nothing can be looked up. The flag:
/// the lists hold none of its names but `known(vendor)` says Omnia knows the manufacturer by name.
/// Also used for the OT assets (session 19e, `ot_vulns`).
pub(crate) async fn item(pool: &SqlitePool, vendor: &str, model: &str, version: &str, known: fn(&str) -> bool) -> Result<(Item, bool), sqlx::Error> {
    let label = vuln_match::label(vendor, model);
    let version_text = version.trim().to_string();
    let candidates = match vuln_match::candidates(vendor, model, version) {
        Ok(c) => c,
        Err(reason) => return Ok((Item { label, version: version_text, candidate: Err(reason) }, false)),
    };
    let mut chosen: Option<Candidate> = None;
    for c in &candidates {
        if listed(pool, c).await? {
            chosen = Some(c.clone());
            break;
        }
    }
    let by_name = chosen.is_none() && known(vendor);
    let candidate = chosen.unwrap_or_else(|| candidates[0].clone());
    Ok((Item { label, version: version_text, candidate: Ok(candidate) }, by_name))
}

/// Whether the lists hold any (vendor, product) pair of `c` for its part.
async fn listed(pool: &SqlitePool, c: &Candidate) -> Result<bool, sqlx::Error> {
    for (vendor, product) in &c.pairs {
        let found: Option<i64> = sqlx::query_scalar("SELECT 1 FROM vuln_affected WHERE product = ? AND vendor = ? AND part = ? LIMIT 1")
            .bind(product)
            .bind(vendor)
            .bind(c.part)
            .fetch_optional(pool)
            .await?;
        if found.is_some() {
            return Ok(true);
        }
    }
    Ok(false)
}

type FindingRow = (String, String, String, Option<f64>, bool);

/// Raises one threat per new (product, CVE, part), exploited and highest scores first.
async fn notify(ctx: &AppContext, biomed_id: i64, product: &Product) -> Result<usize, sqlx::Error> {
    let pool = &ctx.pool;
    let (device, comm) = vuln_match::parts(product);
    let rows: Vec<FindingRow> = sqlx::query_as(
        "SELECT cve_id, product, severity, cvss, kev FROM vuln_findings WHERE asset_kind = ? AND asset_id = ? \
         ORDER BY kev DESC, COALESCE(cvss, -1) DESC, cve_id",
    )
    .bind(KIND)
    .bind(biomed_id)
    .fetch_all(pool)
    .await?;
    let name: String = product.name.chars().filter(|c| !c.is_control()).take(MAX_NAME_CHARS).collect();
    let mut raised = 0;
    for (cve, found_product, severity, cvss, kev) in rows {
        if raised >= MAX_NOTICES_PER_CHECK {
            break;
        }
        let part = vuln_match::part_of(&found_product, &device, &comm);
        let claimed = sqlx::query("INSERT OR IGNORE INTO biomed_vuln_notified (biomed_id, cve_id, part, notified_at) VALUES (?, ?, ?, ?)")
            .bind(biomed_id)
            .bind(&cve)
            .bind(part)
            .bind(chrono::Utc::now().to_rfc3339())
            .execute(pool)
            .await?
            .rows_affected();
        if claimed == 0 {
            continue;
        }
        let (part_msg, part_text) =
            if part == vuln_match::COMM { (Msg::new("biomed.part.comm"), "communication module") } else { (Msg::new("biomed.part.device"), "device") };
        let threat = NewThreat {
            threat_type: THREAT_TYPE.into(),
            details: format!("Biomedical product {name}: vulnerability {cve} ({part_text})"),
            details_msg: Some(Msg::new("biomed.notice.vulnerability").with("product", name.as_str()).with("cve", cve.as_str()).with("part", part_msg)),
            severity: vuln_match::threat_severity(kev, cvss, &severity).into(),
            hostname: Some(name.clone()),
            // a finding of Omnia's own check, not an attacker: the safe-list does not apply
            scan_finding: true,
            ..Default::default()
        };
        if let Err(e) = ctx.threats.record_threat(threat).await {
            // not raised: free the claim so the next check tries again
            let _ = sqlx::query("DELETE FROM biomed_vuln_notified WHERE biomed_id = ? AND cve_id = ? AND part = ?")
                .bind(biomed_id)
                .bind(&cve)
                .bind(part)
                .execute(pool)
                .await;
            return Err(e);
        }
        raised += 1;
    }
    Ok(raised)
}

/// Deletes what the vulnerability check stored about one product (the caller holds the lock).
async fn remove_results(pool: &SqlitePool, biomed_id: i64) -> Result<(), sqlx::Error> {
    for table in ["vuln_findings", "vuln_unidentified", "vuln_assets", "vuln_advisories"] {
        if db::table_exists(pool, table).await? {
            sqlx::query(&format!("DELETE FROM {table} WHERE asset_kind = ? AND asset_id = ?")).bind(KIND).bind(biomed_id).execute(pool).await?;
        }
    }
    if db::table_exists(pool, "biomed_vuln_notified").await? {
        sqlx::query("DELETE FROM biomed_vuln_notified WHERE biomed_id = ?").bind(biomed_id).execute(pool).await?;
    }
    Ok(())
}

fn refused(status: StatusCode, code: &str) -> Response {
    (status, Json(json!({ "detail": code }))).into_response()
}

fn storage_error(e: sqlx::Error) -> Response {
    tracing::error!("biomedical vulnerabilities: {e}");
    refused(StatusCode::INTERNAL_SERVER_ERROR, "storage_error")
}

/// Whether the scope reaches the product: a networked one through its device, a manual one always.
async fn reaches(pool: &SqlitePool, scope: &Scope, hardware_id: Option<i64>) -> Result<bool, sqlx::Error> {
    let Some(hardware_id) = hardware_id.filter(|_| scope.is_restricted()) else { return Ok(true) };
    let filter = scope.hardware("h");
    let sql = format!("SELECT 1 FROM Asset_Hardware h WHERE h.ID = ?{}", filter.sql);
    Ok(filter.bind(sqlx::query(&sql).bind(hardware_id)).fetch_optional(pool).await?.is_some())
}

type ItemRow = (String, String, String, String, Option<f64>, bool, String, f64);

/// `GET /api/biomed/assets/:id/vulns`: `{identified, missing, items, lists_downloaded, checked_at}`,
/// items exploited (KEV) first, then by CVSS score.
async fn product_vulns(State(ctx): State<AppContext>, scope: Scope, Path(raw_id): Path<String>) -> Response {
    let id = match crate::util_parse::int_path("id", raw_id) {
        Ok(id) => id,
        Err(r) => return r,
    };
    match load_vulns(&ctx.pool, &scope, id).await {
        Ok(Some(body)) => Json(body).into_response(),
        Ok(None) => refused(StatusCode::NOT_FOUND, "not_found"),
        Err(e) => storage_error(e),
    }
}

async fn load_vulns(pool: &SqlitePool, scope: &Scope, id: i64) -> Result<Option<serde_json::Value>, sqlx::Error> {
    if !db::schema_present(pool).await? {
        return Ok(None);
    }
    type ProductRow = (Option<i64>, String, String, String, String, String, String, String);
    let row: Option<ProductRow> = sqlx::query_as(
        "SELECT hardware_id, name, vendor, model, firmware, comm_vendor, comm_model, comm_firmware FROM biomed_assets WHERE id = ?",
    )
    .bind(id)
    .fetch_optional(pool)
    .await?;
    let Some((hardware_id, name, vendor, model, firmware, comm_vendor, comm_model, comm_firmware)) = row else { return Ok(None) };
    if !reaches(pool, scope, hardware_id).await? {
        return Ok(None);
    }
    let product = Product { name, vendor, model, firmware, comm_vendor, comm_model, comm_firmware };
    let missing = vuln_match::missing(&product);
    if !db::table_exists(pool, "vuln_findings").await? {
        return Ok(Some(json!({ "identified": false, "missing": missing, "items": [], "lists_downloaded": false, "checked_at": null })));
    }
    let asset: Option<(i64, f64)> = sqlx::query_as("SELECT identified, checked_at FROM vuln_assets WHERE asset_kind = ? AND asset_id = ?")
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
    let (device, comm) = vuln_match::parts(&product);
    let mut items: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|(cve_id, found_product, version, severity, cvss, kev, fixed, found_at)| {
            let part = vuln_match::part_of(&found_product, &device, &comm);
            json!({ "cve_id": cve_id, "part": part, "severity": severity, "cvss": cvss, "kev": kev, "fixed": fixed,
                    "probable": version.is_empty(), "product": found_product, "version": version, "found_at": found_at })
        })
        .collect();
    // session 19e: the CISA ICS / ICSMA advisories naming each CVE
    crate::vuln::cisa::attach(pool, &mut items).await?;
    // a CVE list (NVD / OSV): with the KEV catalogue alone nothing is checked
    let downloaded = crate::vuln::store::cve_lists_downloaded(pool).await;
    Ok(Some(json!({
        "identified": asset.is_some_and(|(identified, _)| identified > 0),
        "missing": missing,
        "items": items,
        "lists_downloaded": downloaded,
        "checked_at": asset.map(|(_, at)| at),
    })))
}
