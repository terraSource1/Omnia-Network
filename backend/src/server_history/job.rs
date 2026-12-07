// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The server history job: every 30 seconds it raises the silence alert of the server agents that
//! stopped calling in (`silent::check`), marks offline the servers that missed their
//! readings (`store::mark_offline`) and raises their offline alert; once an hour it prunes old
//! uptime intervals and forgets the history left by deleted endpoint agents. Off in test runs and
//! with `OMNIA_SERVER_HISTORY=off`; costs one query a tick until a server has sent a reading.

use super::{alerts, silent, store};
use crate::context::AppContext;
use crate::util_parse::switch_is_on;
use std::sync::OnceLock;
use std::time::Duration;

pub const ENABLE_ENV: &str = "OMNIA_SERVER_HISTORY";
const TICK: Duration = Duration::from_secs(30);
const PRUNE_EVERY_TICKS: u64 = 120;

/// When this process started watching (the job's start); 0 when the job does not run.
static WATCH_START: OnceLock<f64> = OnceLock::new();

pub fn watch_start() -> f64 {
    WATCH_START.get().copied().unwrap_or(0.0)
}

pub fn enabled() -> bool {
    !crate::threats::is_test_env() && switch_is_on(std::env::var(ENABLE_ENV).ok().as_deref())
}

/// One pass: alerts on the silent server agents, marks the silent servers offline and alerts;
/// returns how many were marked offline.
pub async fn check_offline(ctx: &AppContext, now: f64) -> Result<usize, sqlx::Error> {
    // first, so a dead agent's server raises its silence alert and not also the offline one
    if let Err(e) = silent::check(ctx, now, watch_start()).await {
        tracing::warn!("server history: agent silence check failed: {e}");
    }
    let marked = store::mark_offline(&ctx.pool, now, watch_start()).await?;
    for (source, id, since) in &marked {
        tracing::info!("server history: {} offline since {since}", super::target(*source, id));
        if let Err(e) = alerts::offline_fired(ctx, *source, id, *since, now).await {
            tracing::warn!("server history: offline alert of {} not raised: {e}", super::target(*source, id));
        }
    }
    Ok(marked.len())
}

/// Starts the job (called once from main).
pub fn spawn(ctx: AppContext) {
    if !enabled() {
        tracing::info!("Server history job off (test run or {ENABLE_ENV}=off)");
        return;
    }
    let _ = WATCH_START.set(crate::util_time::now_secs());
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(TICK);
        let mut ticks: u64 = 0;
        loop {
            ticker.tick().await;
            let now = crate::util_time::now_secs();
            if let Err(e) = check_offline(&ctx, now).await {
                tracing::warn!("server history: offline check failed: {e}");
            }
            if ticks % PRUNE_EVERY_TICKS == 0 {
                match store::prune(&ctx.pool, now, ctx.settings.lite).await {
                    Ok(0) => {}
                    Ok(n) => tracing::info!("server history: {n} old uptime intervals pruned"),
                    Err(e) => tracing::warn!("server history: prune failed: {e}"),
                }
                match store::forget_deleted_agents(&ctx.pool).await {
                    Ok(0) => {}
                    Ok(n) => tracing::info!("server history: history of {n} deleted agents forgotten"),
                    Err(e) => tracing::warn!("server history: deleted agents not forgotten: {e}"),
                }
            }
            ticks = ticks.wrapping_add(1);
        }
    });
}
