// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
use crate::audit::AuditLog;
use crate::branding::Branding;
use crate::brute_force::BruteForceProtector;
use crate::config::Settings;
use crate::network_monitor::NetworkMonitor;
use crate::realtime::Hub;
use crate::threats::ThreatEngine;
use sqlx::SqlitePool;
use std::sync::Arc;

/// State shared by the routes Rust serves natively.
#[derive(Clone)]
pub struct AppContext {
    pub pool: SqlitePool,
    pub settings: Arc<Settings>,
    pub hub: Hub,
    pub threats: Arc<ThreatEngine>,
    pub audit: AuditLog,
    pub brute_force: Arc<BruteForceProtector>,
    pub branding: Arc<Branding>,
    /// Pinger state (cycle lock, flap history, hostname cache) and the LAN scan lock.
    pub monitor: Arc<NetworkMonitor>,
    /// Switches of the WAF, the canary block and the decoy ports (session 19k), kept in memory.
    pub traps: Arc<crate::self_defense_traps::TrapSwitches>,
    /// Firewall bans, account locks and the new-address alert after logins (session 19k).
    pub login_defense: Arc<crate::login_defense::LoginDefense>,
    /// Build id of this install, computed once at start (`build_id.rs`, session 20a-ssh).
    pub build_id: Arc<str>,
}
