// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Omnia Autopilot `virtual_patch`: for an exploited (KEV) finding whose port Omnia saw open and
//! whose catalogue measure is `block_port`, Omnia proposes blocking that port in this host's
//! firewall. The catalogue caps the activity at `confirm`: an Admin always decides in the action
//! log, there is no automatic branch. A `restrict_port` measure is never proposed here: its allowed
//! sources are the Admin's choice.
//!
//! The entry's target and payload hold only validated values (asset kind, integer id, CVE id,
//! catalogue measure id, IPv4); the handler looks the finding up again before acting.

use super::proposals::{self, kind_str, ProposalRequest};
use super::protections as store;
use super::rules;
use super::MeasureKind;
use crate::anomaly_incident::status_for;
use crate::automation::{self, AutomationLevel};
use crate::automation_log::{self, HandlerOutcome, NewEntry};
use crate::context::AppContext;
use serde_json::{json, Value};

pub const ACTIVITY: &str = "virtual_patch";
pub const ACTION: &str = "shield_block_port";
pub const ACTOR: &str = "omnia_autopilot";
const REASON: &str = "kev_reachable";
const REJECT_COOLDOWN_DAYS: i64 = 30;
/// Entries one pass writes at most.
const PER_PASS: usize = 20;

/// Writes the entries the level asks for; returns how many.
pub async fn consider(ctx: &AppContext) -> Result<usize, sqlx::Error> {
    let level = automation::level(ctx, ACTIVITY).await;
    // `confirm` is the most this activity may do: `auto` has no branch here
    let Some(status) = status_for(level).filter(|_| level <= AutomationLevel::Confirm) else {
        return Ok(0);
    };
    let mut written = 0;
    for c in super::candidates(&ctx.pool, &crate::scope::Scope::unrestricted(), ctx.settings.lite).await? {
        if written >= PER_PASS {
            break;
        }
        let (true, Some(true)) = (c.kev, c.reachable) else { continue };
        let Some(measure) = c.measures.iter().find(|m| m.kind == MeasureKind::BlockPort && !m.ports.is_empty()) else { continue };
        let Some(ip) = c.ip.as_deref().and_then(rules::target_ip) else { continue };
        if store::current_for(&ctx.pool, &c.asset_kind, c.asset_id, &c.cve).await?.is_some() {
            continue;
        }
        let target = format!("{}:{}:{}:{}", c.asset_kind, c.asset_id, c.cve, measure.id);
        if automation_log::has_open(ctx, ACTIVITY, ACTION, &target).await
            || automation_log::recently_rejected(ctx, ACTIVITY, ACTION, &target, REJECT_COOLDOWN_DAYS).await
        {
            continue;
        }
        let ports: Vec<Value> = measure.ports.iter().map(|(p, port)| json!([p, port])).collect();
        let details = json!({
            "asset_kind": c.asset_kind, "asset_id": c.asset_id, "cve": c.cve, "measure_id": measure.id,
            "measure_kind": kind_str(measure.kind), "ip": ip.to_string(), "ports": ports, "kev": true, "reachable": true,
        });
        let entry = NewEntry {
            activity: ACTIVITY.into(),
            action: ACTION.into(),
            target,
            level: level.as_str().into(),
            status: status.into(),
            reason: REASON.into(),
            actor: "omnia".into(),
            details,
            undo: None,
        };
        automation_log::record(ctx, entry).await?;
        written += 1;
    }
    Ok(written)
}

/// `shield_block_port` (payload: the entry's details), run when an Admin confirms the entry:
/// creates the protection and applies it in this host's firewall. When the firewall cannot be
/// changed nothing would be blocked: the protection is taken back and the entry fails.
pub async fn block_port(ctx: &AppContext, payload: &Value) -> HandlerOutcome {
    let (Some(kind), Some(id), Some(cve), Some(measure)) =
        (payload["asset_kind"].as_str(), payload["asset_id"].as_i64(), payload["cve"].as_str(), payload["measure_id"].as_str())
    else {
        return HandlerOutcome::Failed("invalid payload".into());
    };
    let request = ProposalRequest {
        asset_kind: kind.into(),
        asset_id: id,
        cve: cve.into(),
        measure_id: measure.into(),
        allowed_sources: Vec::new(),
        expires_days: None,
    };
    let row = match proposals::create(ctx, &request, ACTOR).await {
        Ok(row) if row.measure_kind == kind_str(MeasureKind::BlockPort) => row,
        Ok(row) => {
            let _ = store::delete_proposal(&ctx.pool, row.id).await;
            return HandlerOutcome::Failed("measure changed since".into());
        }
        Err(refusal) => return HandlerOutcome::Failed(refusal.1.into()),
    };
    match proposals::apply(ctx, row.id, None, ACTOR).await {
        Ok(done) if done.row.enforcement == store::ENFORCEMENT_FIREWALL => {
            ctx.audit.record("SHIELD_PROTECTION_APPLIED", &format!("Shield protection {} applied in this host's firewall (Autopilot, confirmed)", row.id), "omnia");
            HandlerOutcome::DoneWithUndo(json!({ "protection_id": row.id }))
        }
        Ok(done) => {
            // never report a protection that blocks nothing
            let _ = proposals::remove(ctx, row.id, store::REMOVED_BY_ADMIN).await;
            HandlerOutcome::Failed(format!("firewall not available ({})", done.reason))
        }
        Err(refusal) => {
            let _ = store::delete_proposal(&ctx.pool, row.id).await;
            HandlerOutcome::Failed(refusal.1.into())
        }
    }
}

/// `undo:shield_block_port` (payload `{protection_id}`): removes the protection, only while it is
/// still the one Omnia Autopilot created.
pub async fn undo_block_port(ctx: &AppContext, payload: &Value) -> HandlerOutcome {
    let Some(id) = payload["protection_id"].as_i64() else {
        return HandlerOutcome::Failed("invalid payload".into());
    };
    match store::get(&ctx.pool, id).await {
        Ok(Some(row)) if row.created_by == ACTOR && row.state != store::REMOVED => match proposals::remove(ctx, id, store::REMOVED_BY_ADMIN).await {
            Ok(_) => HandlerOutcome::Done,
            Err(refusal) => HandlerOutcome::Failed(refusal.1.into()),
        },
        Ok(_) => HandlerOutcome::Failed("changed since".into()),
        Err(e) => {
            tracing::warn!("undo:shield_block_port: {e}");
            HandlerOutcome::Failed("database error".into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_activity_never_goes_above_confirm() {
        assert_eq!(automation::find(ACTIVITY).map(|a| (a.max_level, a.default_level)), Some((AutomationLevel::Confirm, AutomationLevel::Off)));
        assert_eq!(status_for(AutomationLevel::Auto), None);
    }
}
