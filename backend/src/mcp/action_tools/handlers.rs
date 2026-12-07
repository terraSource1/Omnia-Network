// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The handlers `automation_log::run_handler` runs when a person confirms a request of an external
//! AI agent that today's handlers do not cover. Each reads only the fields `validate` wrote and
//! checks them again now: the device, the list or the threat may have changed since the request.
//! The wake and block-port requests reuse `wake_device` and `shield_block_port`.

use super::validate::{self, OPEN_THREAT_STATUSES, THREAT_STATUSES};
use crate::automation_log::HandlerOutcome;
use crate::context::AppContext;
use crate::quarantine_proposal::{self, valid_ip};
use crate::scan_subnets;
use crate::security_routes::{isolate, ENFORCEMENT_FIREWALL};
use serde_json::{json, Value};

/// `Quarantined_Devices.isolated_by` of the isolations a confirmed request makes.
pub const ISOLATED_BY: &str = "mcp_request";
const ISOLATION_REASON: &str = "Richiesta di un agente AI esterno, confermata da un amministratore in Omnia";
const SCAN_MODE: &str = "standard";
const TRIGGER: &str = "mcp_request";

fn failed(reason: &str) -> HandlerOutcome {
    HandlerOutcome::Failed(reason.into())
}

fn database_error(what: &str, e: sqlx::Error) -> HandlerOutcome {
    tracing::warn!("{what}: {e}");
    failed("database error")
}

/// `(asset_id, ip)` of the payload, with the IP parsed again.
fn device(payload: &Value) -> Option<(i64, String)> {
    let asset_id = payload["asset_id"].as_i64().filter(|id| *id >= 1)?;
    let ip = payload["ip"].as_str().and_then(valid_ip)?.to_string();
    Some((asset_id, ip))
}

/// Whether asset `asset_id` is still registered at `ip`.
async fn still_registered(ctx: &AppContext, asset_id: i64, ip: &str) -> Result<bool, sqlx::Error> {
    let found: Option<i64> =
        sqlx::query_scalar("SELECT 1 FROM Asset_Hardware WHERE ID = ? AND IP_Address = ?").bind(asset_id).bind(ip).fetch_optional(&ctx.pool).await?;
    Ok(found.is_some())
}

/// `mcp_quarantine_device` (payload `{asset_id, ip}`): the device must still be registered at the
/// address and every refusal is checked again; then it is isolated in this host's firewall. An
/// isolation that would block nothing (no firewall permission) is taken back and fails.
pub async fn quarantine_device(ctx: &AppContext, payload: &Value) -> HandlerOutcome {
    match quarantine_in(ctx, payload).await {
        Ok(outcome) => outcome,
        Err(e) => database_error("mcp_quarantine_device", e),
    }
}

async fn quarantine_in(ctx: &AppContext, payload: &Value) -> Result<HandlerOutcome, sqlx::Error> {
    let Some((asset_id, ip)) = device(payload) else {
        return Ok(failed("invalid payload"));
    };
    if !still_registered(ctx, asset_id, &ip).await? {
        return Ok(failed("changed since"));
    }
    if let Some(code) = validate::quarantine_refusal(ctx, &ip).await? {
        return Ok(failed(code));
    }
    let result = isolate(ctx, &ip, "", ISOLATION_REASON, "firewall_drop", None, ISOLATED_BY).await;
    if result["success"] != json!(true) {
        return Ok(failed("isolation failed"));
    }
    let mac = result["mac"].as_str().unwrap_or_default();
    let key = if mac.is_empty() { format!("IP-{ip}") } else { mac.to_string() };
    if result["enforcement"] != json!(ENFORCEMENT_FIREWALL) {
        quarantine_proposal::withdraw(ctx, &ip, &key, ISOLATED_BY).await?;
        return Ok(failed("firewall not available"));
    }
    Ok(HandlerOutcome::DoneWithUndo(json!({ "ip": ip, "key": key })))
}

/// `undo:mcp_quarantine_device` (payload `{ip, key}`): only while the quarantine row is still the
/// one the confirmed request wrote.
pub async fn undo_quarantine_device(ctx: &AppContext, payload: &Value) -> HandlerOutcome {
    quarantine_proposal::undo_isolation(ctx, payload, ISOLATED_BY).await
}

/// `mcp_release_device` (payload `{asset_id, ip}`): the device must still be registered at the
/// address and quarantined; then the isolation ends as with the Threat centre's unblock.
pub async fn release_device(ctx: &AppContext, payload: &Value) -> HandlerOutcome {
    match release_in(ctx, payload).await {
        Ok(outcome) => outcome,
        Err(e) => database_error("mcp_release_device", e),
    }
}

async fn release_in(ctx: &AppContext, payload: &Value) -> Result<HandlerOutcome, sqlx::Error> {
    let Some((asset_id, ip)) = device(payload) else {
        return Ok(failed("invalid payload"));
    };
    if !still_registered(ctx, asset_id, &ip).await? || !validate::is_quarantined(ctx, &ip).await? {
        return Ok(failed("changed since"));
    }
    crate::security_routes::unblock(ctx, &ip, "").await?;
    Ok(HandlerOutcome::Done)
}

/// `mcp_lan_scan` (payload `{subnet}`): the subnet must still be in the saved scan list; it is
/// swept within the list's host cap, unless a scan is already running. A scan has no undo.
pub async fn lan_scan(ctx: &AppContext, payload: &Value) -> HandlerOutcome {
    let Some(cidr) = payload["subnet"].as_str().and_then(|s| scan_subnets::parse_cidr(s).ok()) else {
        return failed("invalid payload");
    };
    let saved = scan_subnets::load(ctx).await;
    if !saved.blocks.contains(&cidr) {
        return failed("subnet no longer configured");
    }
    let plan = scan_subnets::plan(&[cidr], scan_subnets::effective_max_hosts(saved.max_hosts, ctx.settings.lite));
    if plan.chunks.is_empty() {
        return failed("subnet over the host cap");
    }
    let scan = crate::scan_subnets_routes::scan_plan(ctx, plan, SCAN_MODE, TRIGGER, TRIGGER, false).await;
    match scan["status"].as_str() {
        Some("success") => HandlerOutcome::Done,
        Some("already_in_progress") => failed("a scan is already running"),
        _ => failed("scan failed"),
    }
}

/// `mcp_threat_status` (payload `{threat_id, status}`): one threat, still `active` or
/// `isolated`, becomes `dismissed` or `resolved`. An isolation stays as it is.
pub async fn threat_status(ctx: &AppContext, payload: &Value) -> HandlerOutcome {
    let (Some(id), Some(status)) = (payload["threat_id"].as_i64(), payload["status"].as_str().filter(|s| THREAT_STATUSES.contains(s))) else {
        return failed("invalid payload");
    };
    let sql = format!(
        "UPDATE Network_Threats SET status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND status IN ('{}', '{}')",
        OPEN_THREAT_STATUSES[0], OPEN_THREAT_STATUSES[1]
    );
    match sqlx::query(&sql).bind(status).bind(id).execute(&ctx.pool).await {
        Ok(done) if done.rows_affected() == 1 => HandlerOutcome::Done,
        Ok(_) => failed("changed since"),
        Err(e) => database_error("mcp_threat_status", e),
    }
}
