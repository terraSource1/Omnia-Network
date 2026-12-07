// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Silent server agents (session 4f, D8): a server running the Omnia agent that stops contacting
//! Omnia.
//!
//! Every call of an agent (its heartbeat: every 60 s by default, 30-600 s by its configuration)
//! updates its `last_seen`. A server's agent is silent after `max(3 heartbeats, 3 min)` without
//! contact ([`silent_after`]); while a changed configuration has not reached the agent yet, the
//! longest heartbeat counts (it may still run the old one); an agent that never sent a heartbeat
//! (only its 5-minute status) after `endpoint_inventory::ONLINE_SECS`.
//!
//! Servers only: Linux agents and Windows agents whose OS name says "Server"
//! (`servers_overview::agent_kind`). PCs and laptops sleep and keep the 15-minute rule of the
//! endpoint pages; they are never alerted here. Revoked agents (uninstalled, replaced) and agents
//! asked to uninstall are never alerted, nor any agent while the agents are switched off (they
//! cannot call in).
//!
//! The server history job runs [`check`] every 30 s: a server silent past its window raises one
//! `SERVER_AGENT_SILENT` threat (`alerts::silent_fired`), not repeated while it stays silent; its
//! next contact resolves it and sends the "back online" message (`alerts::silent_resolved`). The
//! silence counts only from Omnia's own start (`job::watch_start`): Omnia being stopped is not an
//! agent's silence.

use super::alerts;
use crate::context::AppContext;
use sqlx::{Row, SqlitePool};

/// Missed heartbeats before an agent is silent...
pub const MISSED_HEARTBEATS: f64 = 3.0;
/// ...and never before this.
pub const MIN_SILENT_SECS: f64 = 180.0;
const MAX_AGENTS: i64 = 5_000;

/// The silence window of an agent with heartbeat interval `heartbeat_secs`; `None`: an agent that
/// sends no heartbeat (the endpoint pages' online window).
pub fn silent_after(heartbeat_secs: Option<u64>) -> f64 {
    match heartbeat_secs {
        Some(secs) => (MISSED_HEARTBEATS * secs as f64).max(MIN_SILENT_SECS),
        None => crate::endpoint_inventory::ONLINE_SECS,
    }
}

/// The silence window of agent `agent_id`; `sends_heartbeat`: it has sent at least one (`health_at`).
pub async fn window(pool: &SqlitePool, agent_id: i64, sends_heartbeat: bool) -> f64 {
    if !sends_heartbeat {
        return silent_after(None);
    }
    silent_after(Some(crate::endpoint_agent_config::heartbeat_secs(pool, agent_id).await))
}

/// A server agent as the check sees it.
#[derive(Debug, Clone, PartialEq)]
pub struct ServerAgent {
    pub id: i64,
    pub hostname: String,
    pub last_seen: Option<f64>,
    pub sends_heartbeat: bool,
}

async fn table_present(pool: &SqlitePool, name: &str) -> bool {
    sqlx::query_scalar::<_, i64>("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?").bind(name).fetch_optional(pool).await.ok().flatten().is_some()
}

/// The agents (not revoked) whose row is a server.
pub async fn server_agents(pool: &SqlitePool) -> Result<Vec<ServerAgent>, sqlx::Error> {
    if !table_present(pool, "endpoint_agents").await {
        return Ok(Vec::new());
    }
    let os_name = if table_present(pool, "endpoint_inventory").await {
        "(SELECT json_extract(data_json, '$.os.name') FROM endpoint_inventory i WHERE i.agent_id = a.id)"
    } else {
        "NULL"
    };
    let sql = format!(
        "SELECT a.id, a.hostname, a.os, a.last_seen, a.health_at IS NOT NULL AS heartbeat, {os_name} AS os_name FROM endpoint_agents a \
         WHERE a.revoked = 0 ORDER BY a.id LIMIT {MAX_AGENTS}"
    );
    let mut out = Vec::new();
    for row in sqlx::query(&sql).fetch_all(pool).await? {
        let family: String = row.try_get("os")?;
        let os_name: Option<String> = row.try_get("os_name").unwrap_or(None);
        if crate::servers_overview::agent_kind(&family, os_name.as_deref().unwrap_or("")) != "server" {
            continue;
        }
        out.push(ServerAgent {
            id: row.try_get("id")?,
            hostname: row.try_get("hostname")?,
            last_seen: row.try_get::<Option<f64>, _>("last_seen")?.filter(|t| t.is_finite()),
            sends_heartbeat: row.try_get::<bool, _>("heartbeat")?,
        });
    }
    Ok(out)
}

/// How long the agent has been silent at `now`, counted from Omnia's start at the earliest.
pub fn silent_for(last_seen: f64, now: f64, watch_start: f64) -> f64 {
    now - last_seen.max(watch_start)
}

/// What one pass does with a server agent.
#[derive(Debug, PartialEq, Eq)]
pub enum Step {
    /// silent past its window: raise the alert (once)
    Fire,
    /// really in contact within its window: resolve an open alert
    Resolve,
    /// silent, but not yet for a whole window since Omnia started: neither raise nor resolve
    Wait,
}

/// The step for an agent last seen at `last_seen`. A silence counts from Omnia's start at the
/// earliest, so a restart never raises an alert at once; but only a real contact within the window
/// resolves one (a restart used to send a false "back online" for a server still switched off).
pub fn step(last_seen: f64, now: f64, watch_start: f64, window: f64) -> Step {
    if silent_for(last_seen, now, watch_start) > window {
        Step::Fire
    } else if now - last_seen <= window {
        Step::Resolve
    } else {
        Step::Wait
    }
}

/// One pass: raises the alert of the server agents silent past their window, resolves the ones in
/// contact again. Returns (raised, resolved).
pub async fn check(ctx: &AppContext, now: f64, watch_start: f64) -> Result<(usize, usize), sqlx::Error> {
    if !crate::endpoint_agents::enabled(&ctx.pool).await {
        return Ok((0, 0));
    }
    let agents = server_agents(&ctx.pool).await?;
    if agents.is_empty() {
        return Ok((0, 0));
    }
    let leaving = crate::endpoint_agent_config::pending_uninstalls(&ctx.pool).await?;
    let (mut raised, mut resolved) = (0, 0);
    for agent in agents {
        let Some(last_seen) = agent.last_seen else { continue };
        if leaving.contains_key(&agent.id) {
            continue;
        }
        let silent = silent_for(last_seen, now, watch_start);
        match step(last_seen, now, watch_start, window(&ctx.pool, agent.id, agent.sends_heartbeat).await) {
            Step::Fire => {
                if alerts::silent_fired(ctx, agent.id, &agent.hostname, silent, now).await? {
                    tracing::warn!("server agent {} ({}): no contact for {:.0} s", agent.id, agent.hostname, silent);
                    raised += 1;
                }
            }
            Step::Resolve => {
                if alerts::silent_resolved(ctx, agent.id, &agent.hostname, now).await? {
                    tracing::info!("server agent {} ({}): in contact again", agent.id, agent.hostname);
                    resolved += 1;
                }
            }
            Step::Wait => {}
        }
    }
    Ok((raised, resolved))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_window_is_three_heartbeats_and_at_least_three_minutes() {
        assert_eq!(silent_after(Some(60)), 180.0);
        assert_eq!(silent_after(Some(30)), 180.0);
        assert_eq!(silent_after(Some(120)), 360.0);
        assert_eq!(silent_after(Some(600)), 1800.0);
        assert_eq!(silent_after(None), crate::endpoint_inventory::ONLINE_SECS);
    }

    #[test]
    fn a_silence_counts_from_omnias_start() {
        assert_eq!(silent_for(1000.0, 1300.0, 0.0), 300.0);
        assert_eq!(silent_for(1000.0, 1300.0, 1200.0), 100.0, "Omnia was stopped until 1200");
    }

    #[test]
    fn a_restart_neither_raises_nor_resolves_a_server_still_off() {
        // last contact at 1000, Omnia restarted at 5000, window 180 s
        assert_eq!(step(1000.0, 5010.0, 5000.0, 180.0), Step::Wait, "no false 'back online' right after a restart");
        assert_eq!(step(1000.0, 5200.0, 5000.0, 180.0), Step::Fire, "a whole window after the restart it is silent again");
        assert_eq!(step(5100.0, 5200.0, 5000.0, 180.0), Step::Resolve, "a real contact after the restart resolves");
        assert_eq!(step(1000.0, 1100.0, 0.0, 180.0), Step::Resolve);
        assert_eq!(step(1000.0, 1300.0, 0.0, 180.0), Step::Fire);
    }
}
