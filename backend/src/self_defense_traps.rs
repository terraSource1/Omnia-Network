// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Switches of the traps Omnia already had before session 19k (section `traps` of
//! `self_defense_store`): the WAF of `firewall.rs`, the automatic block of a canary hit
//! (`canary.rs`, the hit is still recorded when blocking is off) and the decoy TCP ports of
//! `port_scan_detector.rs` (closed when off, opened again when on).
//!
//! - `GET /api/security/self-defense/traps` → `{waf_enabled, canary_block_enabled, decoy_ports_enabled}`
//! - `PUT /api/security/self-defense/traps` with any of those booleans → the saved section
//!
//! The WAF runs on every request: the section is read from the database once, kept in memory and
//! refreshed by the PUT.

use crate::context::AppContext;
use crate::port_scan_detector::{self, PortScanDetector};
use axum::body::Bytes;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::SqlitePool;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tokio::task::JoinHandle;

pub const SECTION: &str = "traps";
const PATH: &str = "/api/security/self-defense/traps";

/// The stored section; the WAF and the automatic block are on by default, the decoy ports are
/// not (release 0.3.0: a fresh install opens no port besides its own).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Traps {
    pub waf_enabled: bool,
    pub canary_block_enabled: bool,
    pub decoy_ports_enabled: bool,
    /// Addresses the decoys bind to; empty means the address the server listens on.
    pub decoy_ports_bind: Vec<String>,
}

impl Default for Traps {
    fn default() -> Self {
        Self { waf_enabled: true, canary_block_enabled: true, decoy_ports_enabled: false, decoy_ports_bind: Vec::new() }
    }
}

/// The addresses the decoys bind to: the chosen ones (unreadable entries dropped), else the
/// address the server listens on. `0.0.0.0` only when it was chosen or the server listens there.
pub fn decoy_bind_addresses(chosen: &[String], listen: IpAddr) -> Vec<IpAddr> {
    let mut addrs: Vec<IpAddr> = chosen.iter().filter_map(|a| a.trim().parse().ok()).collect();
    if addrs.is_empty() {
        addrs.push(listen);
    }
    addrs.dedup();
    addrs
}

/// The decoy listeners started at boot, so the switch can close and reopen them.
struct Decoys {
    detector: Arc<PortScanDetector>,
    ports: Vec<u16>,
    tasks: Vec<JoinHandle<()>>,
}

/// The section in memory (one per app context).
pub struct TrapSwitches {
    loaded: tokio::sync::OnceCell<()>,
    waf: AtomicBool,
    canary_block: AtomicBool,
    decoy_ports: AtomicBool,
    decoy_bind: Mutex<Vec<String>>,
    decoys: Mutex<Option<Decoys>>,
}

impl Default for TrapSwitches {
    fn default() -> Self {
        let on = Traps::default();
        Self {
            loaded: tokio::sync::OnceCell::new(),
            waf: AtomicBool::new(on.waf_enabled),
            canary_block: AtomicBool::new(on.canary_block_enabled),
            decoy_ports: AtomicBool::new(on.decoy_ports_enabled),
            decoy_bind: Mutex::new(on.decoy_ports_bind),
            decoys: Mutex::new(None),
        }
    }
}

impl TrapSwitches {
    async fn ensure_loaded(&self, pool: &SqlitePool) {
        self.loaded
            .get_or_init(|| async {
                let traps: Traps = crate::self_defense_store::load(pool, SECTION).await;
                self.keep(&traps);
            })
            .await;
    }

    fn keep(&self, traps: &Traps) {
        *self.decoy_bind.lock().unwrap_or_else(|e| e.into_inner()) = traps.decoy_ports_bind.clone();
        self.waf.store(traps.waf_enabled, Ordering::Relaxed);
        self.canary_block.store(traps.canary_block_enabled, Ordering::Relaxed);
        self.decoy_ports.store(traps.decoy_ports_enabled, Ordering::Relaxed);
    }

    fn snapshot(&self) -> Traps {
        Traps {
            waf_enabled: self.waf.load(Ordering::Relaxed),
            canary_block_enabled: self.canary_block.load(Ordering::Relaxed),
            decoy_ports_enabled: self.decoy_ports.load(Ordering::Relaxed),
            decoy_ports_bind: self.decoy_bind.lock().unwrap_or_else(|e| e.into_inner()).clone(),
        }
    }

    pub async fn current(&self, pool: &SqlitePool) -> Traps {
        self.ensure_loaded(pool).await;
        self.snapshot()
    }

    pub async fn waf_enabled(&self, pool: &SqlitePool) -> bool {
        self.current(pool).await.waf_enabled
    }

    pub async fn canary_block_enabled(&self, pool: &SqlitePool) -> bool {
        self.current(pool).await.canary_block_enabled
    }

    /// At start: keeps the detector and the ports of the decoy listeners and opens them when the
    /// switch is on.
    pub async fn start_decoys(&self, ctx: &AppContext, detector: Arc<PortScanDetector>, ports: Vec<u16>) {
        let open = self.current(&ctx.pool).await.decoy_ports_enabled;
        *self.decoys.lock().unwrap_or_else(|e| e.into_inner()) = Some(Decoys { detector, ports, tasks: Vec::new() });
        self.set_decoys_open(ctx, open);
        if !open {
            tracing::info!("Decoy ports closed (the default): an admin can open them in the self-defence settings");
        }
    }

    /// Opens or closes the decoy listeners (nothing to do when they were never started, e.g. with
    /// the startup tasks off).
    fn set_decoys_open(&self, ctx: &AppContext, open: bool) {
        let mut guard = self.decoys.lock().unwrap_or_else(|e| e.into_inner());
        let Some(decoys) = guard.as_mut() else { return };
        if open && decoys.tasks.is_empty() {
            let chosen = self.decoy_bind.lock().unwrap_or_else(|e| e.into_inner()).clone();
            let listen = crate::config::listen_addr().map_or(IpAddr::from([127, 0, 0, 1]), |a| a.ip());
            let addrs = decoy_bind_addresses(&chosen, listen);
            decoys.tasks = port_scan_detector::start_canary_listeners(ctx.clone(), decoys.detector.clone(), &decoys.ports, &addrs);
        } else if !open {
            // an aborted task drops its listener, which closes the port
            decoys.tasks.drain(..).for_each(|task| task.abort());
        }
    }

    /// How many decoy listeners are open now.
    pub fn open_decoys(&self) -> usize {
        self.decoys.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map_or(0, |d| d.tasks.iter().filter(|t| !t.is_finished()).count())
    }
}

fn refused(status: StatusCode, code: &str) -> Response {
    (status, Json(json!({ "detail": code, "code": code, "error": code }))).into_response()
}

/// Applies `{waf_enabled?, canary_block_enabled?, decoy_ports_enabled?}` (booleans) and
/// `{decoy_ports_bind?}` (a list of IP addresses) to `current`; any other key or value is refused.
pub fn parse_update(current: Traps, body: &[u8]) -> Result<Traps, ()> {
    let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(body) else { return Err(()) };
    let mut traps = current;
    for (key, value) in &map {
        if key == "decoy_ports_bind" {
            let list = value.as_array().ok_or(())?;
            let mut addrs = Vec::new();
            for item in list {
                let addr: IpAddr = item.as_str().ok_or(())?.trim().parse().map_err(|_| ())?;
                addrs.push(addr.to_string());
            }
            traps.decoy_ports_bind = addrs;
            continue;
        }
        let on = value.as_bool().ok_or(())?;
        match key.as_str() {
            "waf_enabled" => traps.waf_enabled = on,
            "canary_block_enabled" => traps.canary_block_enabled = on,
            "decoy_ports_enabled" => traps.decoy_ports_enabled = on,
            _ => return Err(()),
        }
    }
    Ok(traps)
}

/// "waf_enabled: true -> false, ..." for the audit trail (empty when nothing changed).
fn changes(before: &Traps, after: &Traps) -> String {
    let bind = (before.decoy_ports_bind != after.decoy_ports_bind).then(|| format!("decoy_ports_bind: {:?} -> {:?}", before.decoy_ports_bind, after.decoy_ports_bind));
    [
        ("waf_enabled", before.waf_enabled, after.waf_enabled),
        ("canary_block_enabled", before.canary_block_enabled, after.canary_block_enabled),
        ("decoy_ports_enabled", before.decoy_ports_enabled, after.decoy_ports_enabled),
    ]
    .iter()
    .filter(|(_, old, new)| old != new)
    .map(|(name, old, new)| format!("{name}: {old} -> {new}"))
    .chain(bind)
    .collect::<Vec<_>>()
    .join(", ")
}

/// `GET /api/security/self-defense/traps`
pub async fn get_traps(State(ctx): State<AppContext>) -> Response {
    Json(ctx.traps.current(&ctx.pool).await).into_response()
}

/// `PUT /api/security/self-defense/traps`
pub async fn put_traps(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    let before = ctx.traps.current(&ctx.pool).await;
    let Ok(after) = parse_update(before.clone(), &body) else { return refused(StatusCode::BAD_REQUEST, "invalid_request") };
    if let Err(e) = crate::self_defense_store::save(&ctx.pool, SECTION, &after).await {
        tracing::warn!("Could not save the traps' switches: {e}");
        return refused(StatusCode::INTERNAL_SERVER_ERROR, "storage_failed");
    }
    ctx.traps.keep(&after);
    ctx.traps.set_decoys_open(&ctx, after.decoy_ports_enabled);
    let user = crate::security_routes::current_user(&ctx, peer, &headers, PATH).await;
    let ip = crate::firewall::client_ip(peer.ip(), &headers);
    crate::audit_chain::record(&ctx.pool, &user, &ip, "settings_changed:traps", &changes(&before, &after)).await;
    Json(after).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decoys_are_off_by_default_and_a_partial_update_keeps_the_rest() {
        let base = Traps::default();
        assert!(base.waf_enabled && base.canary_block_enabled && !base.decoy_ports_enabled && base.decoy_ports_bind.is_empty());
        let off = parse_update(base.clone(), br#"{"waf_enabled": false}"#).unwrap();
        assert_eq!(off, Traps { waf_enabled: false, ..base.clone() });
        assert_eq!(changes(&base, &off), "waf_enabled: true -> false");
        assert_eq!(changes(&base, &base), "");
    }

    #[test]
    fn anything_but_the_known_keys_and_values_is_refused() {
        let base = Traps::default();
        for body in [&b"[]"[..], b"not json", br#"{"waf_enabled": "no"}"#, br#"{"waf_enabled": 0}"#, br#"{"other": true}"#, br#"{"decoy_ports_bind": ["x"]}"#, br#"{"decoy_ports_bind": "127.0.0.1"}"#] {
            assert!(parse_update(base.clone(), body).is_err(), "{}", String::from_utf8_lossy(body));
        }
    }

    #[test]
    fn decoys_bind_to_the_chosen_addresses_else_the_listen_address_never_everything_by_default() {
        let listen: IpAddr = "127.0.0.1".parse().unwrap();
        assert_eq!(decoy_bind_addresses(&[], listen), vec![listen]);
        assert_eq!(decoy_bind_addresses(&["junk".into()], listen), vec![listen], "unreadable entries are dropped");
        let chosen = vec!["192.0.2.5".to_string(), "::1".to_string()];
        assert_eq!(decoy_bind_addresses(&chosen, listen), ["192.0.2.5".parse::<IpAddr>().unwrap(), "::1".parse().unwrap()]);
        let updated = parse_update(Traps::default(), br#"{"decoy_ports_bind": ["0.0.0.0"]}"#).unwrap();
        assert_eq!(updated.decoy_ports_bind, ["0.0.0.0"], "0.0.0.0 only when chosen");
    }
}
