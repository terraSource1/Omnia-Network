// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The expiry job (VP3): the one automatic action of Omnia Shield is taking a protection away.
//! Every `CHECK_EVERY` it removes the protections whose expiry passed or whose finding is gone
//! (patched: no `vuln_findings` row for the device and CVE any more), and puts the rules of the
//! applied ones back in this host's firewall when a reboot dropped them; then it lets the
//! Autopilot activity `virtual_patch` write its proposals. `OMNIA_SHIELD_EXPIRY=off` stops it.

use super::proposals;
use super::protections::{self as store, Protection};
use crate::context::AppContext;
use std::time::Duration;

pub const ENABLE_ENV: &str = "OMNIA_SHIELD_EXPIRY";
const FIRST_CHECK: Duration = Duration::from_secs(60);
const CHECK_EVERY: Duration = Duration::from_secs(600);

pub fn enabled() -> bool {
    crate::util_parse::switch_is_on(std::env::var(ENABLE_ENV).ok().as_deref())
}

/// What one pass did.
#[derive(Debug, Default, PartialEq)]
pub struct Pass {
    pub expired: usize,
    pub finding_gone: usize,
    pub reapplied_failed: usize,
}

/// Whether the finding still exists; `None` when it cannot be read (then nothing is removed for it).
async fn finding_exists(ctx: &AppContext, row: &Protection) -> Option<bool> {
    sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM vuln_findings WHERE asset_kind = ? AND asset_id = ? AND cve_id = ?")
        .bind(&row.asset_kind)
        .bind(row.asset_id)
        .bind(&row.cve)
        .fetch_one(&ctx.pool)
        .await
        .map(|n| n > 0)
        .map_err(|e| tracing::warn!("shield expiry: findings unreadable: {e}"))
        .ok()
}

pub async fn check_once(ctx: &AppContext, now: f64) -> Result<Pass, sqlx::Error> {
    let mut pass = Pass::default();
    let mut firewall_checked = None;
    for row in store::not_removed(&ctx.pool).await? {
        let reason = if row.expires_at <= now {
            Some(store::REMOVED_EXPIRED)
        } else if finding_exists(ctx, &row).await == Some(false) {
            Some(store::REMOVED_FINDING_GONE)
        } else {
            None
        };
        if let Some(reason) = reason {
            if proposals::remove(ctx, row.id, reason).await.is_ok() {
                ctx.audit.record("SHIELD_PROTECTION_REMOVED", &format!("Shield protection {} removed automatically ({reason})", row.id), "omnia");
                if reason == store::REMOVED_EXPIRED {
                    pass.expired += 1;
                } else {
                    pass.finding_gone += 1;
                }
            }
            continue;
        }
        let in_firewall = row.enforcement == store::ENFORCEMENT_FIREWALL && matches!(row.state.as_str(), store::APPLIED | store::VERIFIED);
        if in_firewall {
            if firewall_checked.is_none() {
                firewall_checked = Some(crate::host_firewall::probe().await.0);
            }
            if firewall_checked == Some(true) && !proposals::ensure_in_place(&row).await {
                tracing::warn!("shield protection {}: rules could not be put back in this host's firewall", row.id);
                pass.reapplied_failed += 1;
            }
        }
    }
    Ok(pass)
}

/// Starts the job unless `OMNIA_SHIELD_EXPIRY=off`.
pub fn spawn(ctx: AppContext) {
    if !enabled() {
        tracing::info!("Omnia Shield expiry job off ({ENABLE_ENV}=off)");
        return;
    }
    tokio::spawn(async move {
        tokio::time::sleep(FIRST_CHECK).await;
        loop {
            match check_once(&ctx, crate::util_time::now_secs()).await {
                Ok(pass) if pass == Pass::default() => {}
                Ok(pass) => tracing::info!("Omnia Shield expiry: {pass:?}"),
                Err(e) => tracing::warn!("Omnia Shield expiry not checked: {e}"),
            }
            // Autopilot proposals (off by default, at most `confirm`)
            if let Err(e) = super::autopilot::consider(&ctx).await {
                tracing::warn!("Omnia Shield Autopilot proposals not checked: {e}");
            }
            tokio::time::sleep(CHECK_EVERY).await;
        }
    });
}
