// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Part A (hand-off piece): the integrity job, every 10 minutes while runs exist. Contract: spec §Vault.
//!
//! Each active run's `app/` folder is re-hashed against its version's signed manifest. A
//! difference kills the agent (`sandbox::kill_agent`, reason `integrity_failed`), raises an
//! `AGENT_TAMPERED` threat and writes `integrity_failed` to the audit chain; the agent stays
//! `killed` until an Admin re-enables it. With no run, a pass is one small query.

use super::{audit_chain, inventory, tokens, vault};
use crate::context::AppContext;
use crate::threats::NewThreat;
use serde_json::json;
use std::time::Duration;

pub const CHECK_EVERY: Duration = Duration::from_secs(600);
pub const THREAT_TYPE: &str = "AGENT_TAMPERED";
const KILL_REASON: &str = "integrity_failed";

/// Records an integrity failure of `agent_id` (`scope`: `vault` or `app_dir`): audit row,
/// `integrity = failed`, an `AGENT_TAMPERED` threat and, with `kill`, the kill of the agent.
/// Never fails: each step logs its own error.
pub async fn report_failure(ctx: &AppContext, agent_id: i64, scope: &str, reason: &str, kill: bool) {
    let reason: String = reason.chars().take(300).collect();
    if let Err(e) = audit_chain::record(&ctx.pool, Some(agent_id), "integrity_failed", "system", &json!({"scope": scope, "reason": reason})).await {
        tracing::error!("Agent Shield audit not written: {e}");
    }
    let name = mark(ctx, agent_id, false).await;
    if kill {
        if let Err(e) = super::sandbox::kill_agent(ctx, agent_id, KILL_REASON).await {
            // the kill switch is not there or failed: cut the agent's network and guard access at least
            tracing::error!("Agent Shield: agent {agent_id} not killed after an integrity failure: {e}");
            tokens::revoke_agent(agent_id);
        }
        // whatever the kill did, the agent stays killed until an Admin re-enables it
        mark(ctx, agent_id, true).await;
    }
    tracing::warn!("Agent Shield: integrity of agent {agent_id} failed ({scope}): {reason}");
    let threat = NewThreat {
        threat_type: THREAT_TYPE.into(),
        details: format!("Agent Shield: the agent \"{name}\" (id {agent_id}) no longer matches its signed version ({scope}: {reason})."),
        severity: "HIGH".into(),
        hostname: Some(format!("Agent Shield: {name}")),
        // found on this host by Omnia itself: no safe-list, no merging with other kinds of threat
        scan_finding: true,
        ..Default::default()
    };
    ctx.threats.record_quietly(threat).await;
}

/// Sets `integrity = failed` (and `killed` with `kill`); returns the agent's name for the messages.
async fn mark(ctx: &AppContext, agent_id: i64, kill: bool) -> String {
    if let Err(e) = inventory::ensure_schema(&ctx.pool).await {
        tracing::error!("Agent Shield schema: {e}");
    }
    let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let sql = if kill {
        "UPDATE shield_agents SET integrity = 'failed', status = 'killed', killed = 1, updated_at = ? WHERE id = ?"
    } else {
        "UPDATE shield_agents SET integrity = 'failed', updated_at = ? WHERE id = ?"
    };
    if let Err(e) = sqlx::query(sql).bind(&now).bind(agent_id).execute(&ctx.pool).await {
        tracing::error!("Agent Shield: integrity of agent {agent_id} not stored: {e}");
    }
    sqlx::query_as::<_, (String,)>("SELECT name FROM shield_agents WHERE id = ?")
        .bind(agent_id)
        .fetch_optional(&ctx.pool)
        .await
        .ok()
        .flatten()
        .map_or_else(|| format!("#{agent_id}"), |(name,)| name)
}

/// Sets `integrity = ok` after a manual verification that passed.
pub async fn mark_ok(ctx: &AppContext, agent_id: i64) -> Result<(), sqlx::Error> {
    inventory::ensure_schema(&ctx.pool).await?;
    sqlx::query("UPDATE shield_agents SET integrity = 'ok' WHERE id = ?").bind(agent_id).execute(&ctx.pool).await?;
    Ok(())
}

/// The active run of an agent: (run id, version id), when there is one.
pub async fn active_run(ctx: &AppContext, agent_id: i64) -> Result<Option<(i64, i64)>, sqlx::Error> {
    super::db::ensure_schema(&ctx.pool).await?;
    sqlx::query_as("SELECT id, version_id FROM shield_runs WHERE agent_id = ? AND stopped_at IS NULL ORDER BY id DESC LIMIT 1")
        .bind(agent_id)
        .fetch_optional(&ctx.pool)
        .await
}

/// Re-hashes the app folder of one run against its signed manifest. `Ok(None)` when it
/// matches, `Ok(Some(reason))` on a difference.
pub async fn check_run(ctx: &AppContext, agent_id: i64, run_id: i64, version_id: i64) -> Result<Option<String>, sqlx::Error> {
    let Some(row) = vault::load_version(&ctx.pool, agent_id, version_id).await? else { return Ok(Some("version_not_found".into())) };
    let manifest_json = match vault::check_manifest(&ctx.settings.project_root, &row) {
        Ok(_) => row.manifest_json,
        Err(code) if vault::is_tamper(code) => return Ok(Some(code.into())),
        Err(code) => {
            tracing::warn!("Agent Shield: run {run_id} not verified: {code}");
            return Ok(None);
        }
    };
    let app = vault::run_dir(&ctx.settings, agent_id, run_id).join("app");
    let result = tokio::task::spawn_blocking(move || vault::verify_dir(&manifest_json, &app)).await;
    Ok(match result {
        Ok(Ok(())) => None,
        Ok(Err(reason)) => Some(reason),
        Err(e) => {
            tracing::warn!("Agent Shield: run {run_id} not verified: {e}");
            None
        }
    })
}

/// One pass over the active runs; returns how many failed.
pub async fn check_runs(ctx: &AppContext) -> Result<usize, sqlx::Error> {
    if !super::db::schema_present(&ctx.pool).await? {
        return Ok(0);
    }
    let runs: Vec<(i64, i64, i64)> = sqlx::query_as(
        "SELECT r.id, r.agent_id, r.version_id FROM shield_runs r JOIN shield_agents a ON a.id = r.agent_id \
         WHERE r.stopped_at IS NULL AND a.status = 'running' ORDER BY r.id",
    )
    .fetch_all(&ctx.pool)
    .await?;
    let mut failed = 0;
    for (run_id, agent_id, version_id) in runs {
        let Some(reason) = check_run(ctx, agent_id, run_id, version_id).await? else { continue };
        // the run may have ended (and its folder been removed) while it was being checked
        let still_active: Option<(i64,)> =
            sqlx::query_as("SELECT id FROM shield_runs WHERE id = ? AND stopped_at IS NULL").bind(run_id).fetch_optional(&ctx.pool).await?;
        if still_active.is_none() {
            continue;
        }
        failed += 1;
        report_failure(ctx, agent_id, "app_dir", &reason, true).await;
    }
    Ok(failed)
}

/// Starts the periodic job (server start).
pub fn spawn(ctx: AppContext) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(CHECK_EVERY).await;
            match check_runs(&ctx).await {
                Ok(0) => {}
                Ok(n) => tracing::warn!("Agent Shield integrity: {n} run(s) failed and were killed"),
                Err(e) => tracing::warn!("Agent Shield integrity check not run: {e}"),
            }
        }
    });
}
