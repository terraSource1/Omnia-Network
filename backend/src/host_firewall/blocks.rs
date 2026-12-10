// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The one block path (threat model T-003). Canary hits, failed-login bans, quarantines and the
//! re-apply at boot all call [`block`], which:
//! - always records an app-level block: Omnia answers 403 to the address until it expires
//!   (`host_firewall_blocks`, kept in memory for the request guard);
//! - in `propose` mode stores the exact command for the host's own tool (`host_firewall_proposals`);
//! - in `own_chain` mode adds a drop rule to `OMNIA-INPUT` only (`host_firewall_rules`);
//! - in `off` mode does nothing more.
//!
//! Everything expires (default 24 h): [`sweep`] runs every minute and takes out expired blocks,
//! proposals, chain rules and quarantines. The one exception: a quarantine without an end
//! (`expires_at` NULL, an Admin's quarantine from before 0.3.0) stays until an Admin lifts it, and
//! its block is re-applied at boot with the end [`OPEN_ENDED`]. The address is parsed once, here, by
//! `addr::parse_target`.

use super::addr;
use super::chain::{self, Runner, SystemRunner};
use super::mode::{self, Mode};
use super::proposal;
use crate::security_stack::Tool;
use crate::util_time::now_secs;
use serde::Serialize;
use serde_json::json;
use sqlx::SqlitePool;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, RwLock};

/// Blocks held in memory for the request guard, at most.
const MAX_BLOCKS: usize = 10_000;
/// Live drop rules in Omnia's chain, at most: beyond it a block is app-level only, so a flood of
/// rotating (IPv6) addresses cannot grow the host firewall without limit.
pub const MAX_CHAIN_RULES: i64 = 1000;
/// Whether the cap was reported since the chain was last below it (one log line per episode).
static CAP_REPORTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// Rows listed by the API, at most.
pub const LIST_LIMIT: i64 = 500;
const HOUR: f64 = 3600.0;
/// The end of the block of a quarantine without an end: 9999-12-31 23:59:59 UTC.
pub const OPEN_ENDED: f64 = 253_402_300_799.0;

/// Who asked for a block (stored, shown in the UI).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Canary,
    Login,
    Quarantine,
    Boot,
}

impl Source {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Canary => "canary",
            Self::Login => "login",
            Self::Quarantine => "quarantine",
            Self::Boot => "boot",
        }
    }
}

/// One block to record.
pub struct BlockRequest<'a> {
    pub ip: &'a str,
    pub reason: &'a str,
    pub source: Source,
    /// When it ends; None: now plus the configured hours.
    pub expires_at: Option<f64>,
    /// False when the address may come from `X-Forwarded-For` (trusted proxy, B10): the host
    /// firewall is never changed for it, the refusal and a proposal still are recorded.
    pub firewall_allowed: bool,
}

/// What [`block`] did.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct BlockOutcome {
    pub ip: Option<String>,
    /// Why the address was refused (`addr::AddrRefusal::code`); nothing else was done then.
    pub refused: Option<&'static str>,
    pub mode: &'static str,
    pub app_block: bool,
    pub expires_at: f64,
    pub proposal: Option<serde_json::Value>,
    pub in_chain: bool,
    pub log: String,
}

/// What a block needs from the outside world: the command runner, this server's addresses and
/// the host's tools (read only in `propose` mode when None).
pub struct Deps {
    pub runner: Arc<dyn Runner>,
    pub own: Vec<IpAddr>,
    /// The gateway, DNS servers and Admin addresses (`addr::Protected`), never blocked.
    pub protected: addr::Protected,
    pub tools: Option<Vec<Tool>>,
}

impl Deps {
    fn system() -> Self {
        Self::with_runner(Arc::new(SystemRunner), None)
    }

    fn with_runner(runner: Arc<dyn Runner>, tools: Option<Vec<Tool>>) -> Self {
        Self { runner, own: addr::own_addresses(), protected: addr::Protected::system(), tools }
    }
}

static BLOCKED: RwLock<Option<HashMap<IpAddr, f64>>> = RwLock::new(None);

fn remember(ip: IpAddr, until: f64) {
    let mut guard = BLOCKED.write().unwrap_or_else(|e| e.into_inner());
    let map = guard.get_or_insert_with(HashMap::new);
    if map.len() >= MAX_BLOCKS && !map.contains_key(&ip) {
        tracing::warn!("host firewall: {MAX_BLOCKS} blocks in memory, {ip} is refused by the database row only after a restart");
        return;
    }
    let entry = map.entry(ip).or_insert(until);
    *entry = entry.max(until);
}

fn forget(ip: IpAddr) {
    if let Some(map) = BLOCKED.write().unwrap_or_else(|e| e.into_inner()).as_mut() {
        map.remove(&ip);
    }
}

/// Whether Omnia refuses this client address (an app-level block not yet expired).
pub fn is_blocked(client: &str) -> bool {
    let Ok(ip) = client.trim().parse::<IpAddr>().map(|ip| ip.to_canonical()) else { return false };
    let guard = BLOCKED.read().unwrap_or_else(|e| e.into_inner());
    guard.as_ref().and_then(|m| m.get(&ip)).is_some_and(|until| *until > now_secs())
}

pub async fn ensure_tables(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    for sql in [
        "CREATE TABLE IF NOT EXISTS host_firewall_blocks (ip TEXT PRIMARY KEY, reason TEXT NOT NULL, source TEXT NOT NULL, \
         created_at REAL NOT NULL, expires_at REAL NOT NULL)",
        "CREATE TABLE IF NOT EXISTS host_firewall_proposals (ip TEXT NOT NULL, tool TEXT NOT NULL, argv TEXT NOT NULL, command TEXT NOT NULL, \
         reason TEXT NOT NULL, created_at REAL NOT NULL, expires_at REAL NOT NULL, PRIMARY KEY (ip, tool))",
        "CREATE TABLE IF NOT EXISTS host_firewall_rules (ip TEXT PRIMARY KEY, added_at REAL NOT NULL, expires_at REAL NOT NULL)",
    ] {
        sqlx::query(sql).execute(pool).await?;
    }
    Ok(())
}

/// [`block_with`] with the real runner, this server's addresses and the detected tools.
pub async fn block(pool: &SqlitePool, req: BlockRequest<'_>) -> BlockOutcome {
    block_with(pool, req, Deps::system()).await
}

pub async fn block_with(pool: &SqlitePool, req: BlockRequest<'_>, deps: Deps) -> BlockOutcome {
    let mode = mode::load(pool).await;
    let now = now_secs();
    let mut outcome = BlockOutcome {
        ip: None,
        refused: None,
        mode: mode.as_str(),
        app_block: false,
        expires_at: now,
        proposal: None,
        in_chain: false,
        log: String::new(),
    };
    let parsed = addr::parse_target(req.ip, &deps.own).and_then(|ip| deps.protected.refusal(ip).map_or(Ok(ip), Err));
    let ip = match parsed {
        Ok(ip) => ip,
        Err(refusal) => {
            outcome.refused = Some(refusal.code());
            outcome.log = format!("not blocked: address refused ({})", refusal.code());
            tracing::warn!("host firewall: block of {:?} refused ({}, {})", req.ip.chars().take(64).collect::<String>(), refusal.code(), req.source.as_str());
            return outcome;
        }
    };
    let text = ip.to_string();
    outcome.ip = Some(text.clone());
    let hours = mode::block_hours(pool).await;
    let expires_at = req.expires_at.filter(|e| *e > now).unwrap_or(now + f64::from(hours) * HOUR);
    outcome.expires_at = expires_at;
    if let Err(e) = ensure_tables(pool).await {
        tracing::error!("host firewall: tables not ready: {e}");
    }
    remember(ip, expires_at);
    outcome.app_block = true;
    let stored = sqlx::query(
        "INSERT INTO host_firewall_blocks (ip, reason, source, created_at, expires_at) VALUES (?, ?, ?, ?, ?) \
         ON CONFLICT(ip) DO UPDATE SET reason = excluded.reason, source = excluded.source, expires_at = MAX(expires_at, excluded.expires_at)",
    )
    .bind(&text)
    .bind(req.reason)
    .bind(req.source.as_str())
    .bind(now)
    .bind(expires_at)
    .execute(pool)
    .await;
    if let Err(e) = stored {
        tracing::error!("host firewall: block of {text} not stored (refused until restart): {e}");
    }
    let use_chain = mode == Mode::OwnChain && req.firewall_allowed;
    if mode == Mode::Propose || (mode == Mode::OwnChain && !req.firewall_allowed) {
        let tools = match deps.tools {
            Some(tools) => tools,
            None => crate::security_stack::detected().await,
        };
        let hours_left = ((expires_at - now) / HOUR).ceil().max(1.0) as u32;
        let p = proposal::build(&tools, ip, hours_left, req.reason);
        let command = proposal::shell_text(&p.argv);
        let saved = sqlx::query(
            "INSERT INTO host_firewall_proposals (ip, tool, argv, command, reason, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT(ip, tool) DO UPDATE SET argv = excluded.argv, command = excluded.command, reason = excluded.reason, \
             expires_at = MAX(expires_at, excluded.expires_at)",
        )
        .bind(&text)
        .bind(p.tool)
        .bind(json!(p.argv).to_string())
        .bind(&command)
        .bind(req.reason)
        .bind(now)
        .bind(expires_at)
        .execute(pool)
        .await;
        if let Err(e) = saved {
            tracing::error!("host firewall: proposal for {text} not stored: {e}");
        }
        outcome.log = format!("app-level block; proposal for {}: {command}", p.tool);
        outcome.proposal = Some(json!({ "tool": p.tool, "argv": p.argv, "command": command }));
    } else if use_chain && chain_full(pool, &text, now).await {
        outcome.log = format!("app-level block only: Omnia's chain holds {MAX_CHAIN_RULES} rules already");
    } else if use_chain {
        let runner = deps.runner.clone();
        let result = tokio::task::spawn_blocking(move || apply_rule(runner.as_ref(), ip)).await.unwrap_or_else(|e| Err(format!("firewall task failed: {e}")));
        match result {
            Ok(log) => {
                outcome.in_chain = true;
                outcome.log = log;
                let saved = sqlx::query(
                    "INSERT INTO host_firewall_rules (ip, added_at, expires_at) VALUES (?, ?, ?) \
                     ON CONFLICT(ip) DO UPDATE SET expires_at = MAX(expires_at, excluded.expires_at)",
                )
                .bind(&text)
                .bind(now)
                .bind(expires_at)
                .execute(pool)
                .await;
                if let Err(e) = saved {
                    tracing::error!("host firewall: rule of {text} not stored, it will not expire by itself: {e}");
                }
            }
            Err(log) => outcome.log = format!("app-level block only, chain rule not added: {log}"),
        }
    } else {
        outcome.log = format!("app-level block only (mode {})", mode.as_str());
    }
    tracing::warn!("host firewall: {text} blocked until {expires_at:.0} ({}, {}): {}", req.source.as_str(), mode.as_str(), outcome.log);
    outcome
}

/// Whether the chain is at [`MAX_CHAIN_RULES`] live rules and `ip` has none of them (renewing an
/// existing rule is always allowed). Logs once each time the cap is reached.
async fn chain_full(pool: &SqlitePool, ip: &str, now: f64) -> bool {
    use std::sync::atomic::Ordering;
    let live: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM host_firewall_rules WHERE expires_at > ? AND ip <> ?").bind(now).bind(ip).fetch_one(pool).await.unwrap_or(0);
    let full = live >= MAX_CHAIN_RULES;
    if !full {
        CAP_REPORTED.store(false, Ordering::Relaxed);
    } else if !CAP_REPORTED.swap(true, Ordering::Relaxed) {
        tracing::warn!("host firewall: Omnia's chain holds {MAX_CHAIN_RULES} rules; further blocks are app-level only until rules expire");
    }
    full
}

/// The rule of `ip` in Omnia's own space: `OMNIA-INPUT` on Linux; on Windows and macOS the
/// existing Omnia-named rule or pf table entry (IPv4 only there).
fn apply_rule(runner: &dyn Runner, ip: IpAddr) -> Result<String, String> {
    if super::BACKEND == super::Backend::Iptables {
        return chain::add_drop(runner, ip).map(|()| format!("{} {} -s {ip} -j DROP", chain::Family::of(ip).program(), chain::CHAIN));
    }
    match ip {
        IpAddr::V4(_) => match super::apply_drop(&ip.to_string()) {
            (true, log) => Ok(log),
            (false, log) => Err(log),
        },
        IpAddr::V6(_) => Err("IPv6 rules are not supported by this system's firewall backend".into()),
    }
}

fn remove_rule(runner: &dyn Runner, ip: IpAddr) {
    if super::BACKEND == super::Backend::Iptables {
        chain::remove_drop(runner, ip);
    } else if ip.is_ipv4() {
        super::remove_drop(&ip.to_string());
    }
}

/// Ends the block of `raw`: the refusal, the proposals and the chain rule (if any).
pub async fn unblock(pool: &SqlitePool, raw: &str) {
    unblock_with(pool, raw, Arc::new(SystemRunner)).await
}

pub async fn unblock_with(pool: &SqlitePool, raw: &str, runner: Arc<dyn Runner>) {
    let Ok(ip) = raw.trim().parse::<IpAddr>().map(|ip| ip.to_canonical()) else { return };
    forget(ip);
    if ensure_tables(pool).await.is_err() {
        return;
    }
    let text = ip.to_string();
    let _ = sqlx::query("DELETE FROM host_firewall_blocks WHERE ip = ?").bind(&text).execute(pool).await;
    let _ = sqlx::query("DELETE FROM host_firewall_proposals WHERE ip = ?").bind(&text).execute(pool).await;
    let had_rule = sqlx::query("DELETE FROM host_firewall_rules WHERE ip = ?").bind(&text).execute(pool).await.map(|r| r.rows_affected() > 0).unwrap_or(false);
    if had_rule {
        let _ = tokio::task::spawn_blocking(move || remove_rule(runner.as_ref(), ip)).await;
    }
}

/// What a sweep removed.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Swept {
    pub blocks: u64,
    pub proposals: u64,
    pub rules: usize,
    pub quarantines: u64,
}

/// Takes out everything expired at `now`. Quarantines without an end (rows of older versions) are
/// left alone; an expired quarantine is lifted like an Admin lifts one: the threats it isolated
/// become `resolved`.
pub async fn sweep(pool: &SqlitePool, runner: Arc<dyn Runner>, now: f64) -> Swept {
    let mut swept = Swept::default();
    if ensure_tables(pool).await.is_err() {
        return swept;
    }
    let expired_rules: Vec<String> = sqlx::query_scalar("SELECT ip FROM host_firewall_rules WHERE expires_at <= ?").bind(now).fetch_all(pool).await.unwrap_or_default();
    let ips: Vec<IpAddr> = expired_rules.iter().filter_map(|ip| ip.parse().ok()).collect();
    if !ips.is_empty() {
        let worker = runner.clone();
        let done = ips.clone();
        let _ = tokio::task::spawn_blocking(move || done.into_iter().for_each(|ip| remove_rule(worker.as_ref(), ip))).await;
        swept.rules = ips.len();
        let _ = sqlx::query("DELETE FROM host_firewall_rules WHERE expires_at <= ?").bind(now).execute(pool).await;
    }
    swept.blocks = sqlx::query("DELETE FROM host_firewall_blocks WHERE expires_at <= ?").bind(now).execute(pool).await.map(|r| r.rows_affected()).unwrap_or(0);
    swept.proposals = sqlx::query("DELETE FROM host_firewall_proposals WHERE expires_at <= ?").bind(now).execute(pool).await.map(|r| r.rows_affected()).unwrap_or(0);
    if let Some(map) = BLOCKED.write().unwrap_or_else(|e| e.into_inner()).as_mut() {
        map.retain(|_, until| *until > now);
    }
    if ensure_quarantine_expiry(pool).await.unwrap_or(false) {
        swept.quarantines = lift_expired_quarantines(pool, now).await;
    }
    if swept != Swept::default() {
        tracing::info!("host firewall sweep: {swept:?} expired");
    }
    swept
}

/// Deletes the quarantines that ended at `now` (never one without an end) and marks the threats
/// they isolated `resolved`, as `security_routes::unblock` does. Returns the rows deleted.
async fn lift_expired_quarantines(pool: &SqlitePool, now: f64) -> u64 {
    let ended: Vec<(Option<String>, Option<String>)> =
        match sqlx::query_as("SELECT mac_address, ip_address FROM Quarantined_Devices WHERE expires_at IS NOT NULL AND expires_at <= ?").bind(now).fetch_all(pool).await {
            Ok(rows) => rows,
            Err(e) => {
                tracing::warn!("host firewall: expired quarantines not readable: {e}");
                return 0;
            }
        };
    if ended.is_empty() {
        return 0;
    }
    let lifted = sqlx::query("DELETE FROM Quarantined_Devices WHERE expires_at IS NOT NULL AND expires_at <= ?").bind(now).execute(pool).await.map(|r| r.rows_affected()).unwrap_or(0);
    let resolve = "UPDATE Network_Threats SET status = 'resolved', updated_at = CURRENT_TIMESTAMP WHERE {col} = ? AND status = 'isolated'";
    for (mac, ip) in ended {
        let ip = ip.map(|ip| ip.trim().to_string()).filter(|ip| !ip.is_empty());
        // rows without a MAC are keyed `IP-<address>`
        let mac = mac.filter(|m| !m.is_empty() && !m.starts_with("IP-"));
        for (col, value) in [("source_ip", ip), ("source_mac", mac)] {
            let Some(value) = value else { continue };
            if let Err(e) = sqlx::query(&resolve.replace("{col}", col)).bind(&value).execute(pool).await {
                tracing::warn!("host firewall: threats of the lifted quarantine {value} not resolved: {e}");
            }
        }
    }
    lifted
}

/// Adds `Quarantined_Devices.expires_at` when missing; false when the table does not exist.
pub async fn ensure_quarantine_expiry(pool: &SqlitePool) -> Result<bool, sqlx::Error> {
    let columns: Vec<String> = sqlx::query_scalar("SELECT name FROM pragma_table_info('Quarantined_Devices')").fetch_all(pool).await?;
    if columns.is_empty() {
        return Ok(false);
    }
    if !columns.iter().any(|c| c == "expires_at") {
        if let Err(e) = sqlx::query("ALTER TABLE Quarantined_Devices ADD COLUMN expires_at REAL").execute(pool).await {
            let again: Option<i64> = sqlx::query_scalar("SELECT 1 FROM pragma_table_info('Quarantined_Devices') WHERE name = 'expires_at'").fetch_optional(pool).await?;
            if again.is_none() {
                return Err(e);
            }
        }
    }
    Ok(true)
}

/// Loads the blocks still valid into memory (at boot, before the guard answers anything).
pub async fn load_blocks(pool: &SqlitePool, now: f64) {
    if ensure_tables(pool).await.is_err() {
        return;
    }
    let rows: Vec<(String, f64)> = sqlx::query_as("SELECT ip, expires_at FROM host_firewall_blocks WHERE expires_at > ?").bind(now).fetch_all(pool).await.unwrap_or_default();
    for (ip, until) in rows {
        if let Ok(ip) = ip.parse::<IpAddr>() {
            remember(ip, until);
        }
    }
}

/// The re-apply at boot: expired quarantines are swept first, then every quarantine still valid
/// goes through [`block`] again (a chain rule does not survive a reboot). Behind a trusted proxy
/// the canary's own quarantines never reach the host firewall (B10).
pub async fn reapply_at_boot(pool: &SqlitePool, runner: Arc<dyn Runner>, tools: Option<Vec<Tool>>) -> serde_json::Value {
    let now = now_secs();
    sweep(pool, runner.clone(), now).await;
    load_blocks(pool, now).await;
    let header_free = crate::firewall::host_firewall_bans_allowed();
    let rows: Vec<(Option<String>, Option<String>, Option<f64>)> = match ensure_quarantine_expiry(pool).await {
        Ok(true) => sqlx::query_as("SELECT ip_address, reason, expires_at FROM Quarantined_Devices WHERE expires_at IS NULL OR expires_at > ?")
            .bind(now)
            .fetch_all(pool)
            .await
            .unwrap_or_default(),
        _ => Vec::new(),
    };
    let mut seen = std::collections::BTreeSet::new();
    let (mut devices, mut in_chain, mut proposals) = (0, 0, 0);
    let mut mode = mode::load(pool).await.as_str();
    for (ip, reason, expires_at) in rows {
        let Some(ip) = ip.map(|ip| ip.trim().to_string()).filter(|ip| !ip.is_empty() && seen.insert(ip.clone())) else { continue };
        let reason = reason.unwrap_or_default();
        let firewall_allowed = header_free || !reason.starts_with(crate::canary::AUTO_CONTAINMENT_REASON);
        // a quarantine without an end keeps its block until an Admin lifts it
        let expires_at = Some(expires_at.unwrap_or(OPEN_ENDED));
        let req = BlockRequest { ip: &ip, reason: &reason, source: Source::Boot, expires_at, firewall_allowed };
        let outcome = block_with(pool, req, Deps::with_runner(runner.clone(), tools.clone())).await;
        if outcome.app_block {
            devices += 1;
            in_chain += usize::from(outcome.in_chain);
            proposals += usize::from(outcome.proposal.is_some());
        }
        mode = outcome.mode;
    }
    let enforcement = match (devices, in_chain) {
        (0, _) => "none",
        (d, c) if c == d => "firewall",
        (_, 0) => "recorded_only",
        _ => "partial",
    };
    if devices > 0 {
        tracing::info!("host firewall: {devices} quarantines re-applied at boot (mode {mode}): {in_chain} chain rules, {proposals} proposals");
    }
    json!({ "devices": devices, "mode": mode, "enforcement": enforcement, "rules_in_place": in_chain, "proposals": proposals })
}

/// `firewall clear` and switching away from `own_chain`: removes the chain and its jump (on
/// Windows and macOS the stored rules one by one) and deletes the stored rules.
pub async fn clear(pool: &SqlitePool, runner: Arc<dyn Runner>) -> Vec<String> {
    let stored: Vec<String> = match ensure_tables(pool).await {
        Ok(()) => sqlx::query_scalar("SELECT ip FROM host_firewall_rules").fetch_all(pool).await.unwrap_or_default(),
        Err(_) => Vec::new(),
    };
    let ips: Vec<IpAddr> = stored.iter().filter_map(|ip| ip.parse().ok()).collect();
    let mut lines = tokio::task::spawn_blocking(move || {
        if super::BACKEND == super::Backend::Iptables {
            chain::clear(runner.as_ref())
        } else {
            ips.iter().for_each(|ip| remove_rule(runner.as_ref(), *ip));
            vec![format!("{} Omnia rules removed", ips.len())]
        }
    })
    .await
    .unwrap_or_default();
    let deleted = sqlx::query("DELETE FROM host_firewall_rules").execute(pool).await.map(|r| r.rows_affected()).unwrap_or(0);
    lines.push(format!("{deleted} stored rule(s) deleted"));
    lines
}

#[cfg(test)]
#[path = "blocks_tests.rs"]
mod tests;
