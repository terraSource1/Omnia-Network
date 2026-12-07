// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The UDP listeners and the minute ticker. Nothing binds until an Admin enables a listener
//! (and `OMNIA_FLOWS` is not "off"); disabling it closes the socket. Only datagrams from the
//! listed exporters are decoded; the others are counted and dropped, as are datagrams beyond
//! the per-second budget. Nothing is ever sent back.

use super::settings::FlowSettings;
use super::{collector, store, FlowCollector, Kind};
use crate::context::AppContext;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;

/// The largest UDP payload: one receive buffer per open listener.
const MAX_DATAGRAM: usize = 65_535;
/// Datagrams decoded per second and listener at most (halved under Lite).
const DATAGRAMS_PER_SECOND: u32 = 5_000;
const TICK: Duration = Duration::from_secs(10);

struct Running {
    addr: SocketAddr,
    task: JoinHandle<()>,
}

#[derive(Default)]
struct Listeners {
    netflow: Option<Running>,
    sflow: Option<Running>,
    ticker: Option<JoinHandle<()>>,
    netflow_error: Option<String>,
    sflow_error: Option<String>,
}

static LISTENERS: LazyLock<tokio::sync::Mutex<Listeners>> = LazyLock::new(|| tokio::sync::Mutex::new(Listeners::default()));

fn addr_from_env(name: &str, default: &str) -> String {
    std::env::var(name).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty()).unwrap_or_else(|| default.to_string())
}

/// Where the listeners bind: the documented ports unless overridden.
pub fn bind_addrs() -> (String, String) {
    (addr_from_env(super::NETFLOW_ADDR_ENV, super::DEFAULT_NETFLOW_ADDR), addr_from_env(super::SFLOW_ADDR_ENV, super::DEFAULT_SFLOW_ADDR))
}

/// Opens or closes the listeners to match `settings`.
pub async fn apply(ctx: &AppContext, settings: &FlowSettings) {
    let collector = collector(ctx.settings.lite);
    collector.set_exporters(&settings.exporters);
    let allowed = super::env_allows();
    let (netflow_addr, sflow_addr) = bind_addrs();
    let mut l = LISTENERS.lock().await;
    let want_netflow = allowed && settings.netflow_enabled;
    let want_sflow = allowed && settings.sflow_enabled;
    let Listeners { netflow, sflow, netflow_error, sflow_error, .. } = &mut *l;
    switch(ctx, &collector, Kind::Netflow, want_netflow, &netflow_addr, netflow, netflow_error).await;
    switch(ctx, &collector, Kind::Sflow, want_sflow, &sflow_addr, sflow, sflow_error).await;
    let any = l.netflow.is_some() || l.sflow.is_some();
    match (any, l.ticker.is_some()) {
        (true, false) => l.ticker = Some(tokio::spawn(tick(ctx.clone(), collector.clone()))),
        (false, true) => {
            if let Some(t) = l.ticker.take() {
                t.abort();
            }
        }
        _ => {}
    }
}

async fn switch(ctx: &AppContext, collector: &Arc<FlowCollector>, kind: Kind, want: bool, addr: &str, slot: &mut Option<Running>, error: &mut Option<String>) {
    if !want {
        if let Some(running) = slot.take() {
            running.task.abort();
            tracing::info!("Flow listener {kind:?} on {} closed", running.addr);
        }
        *error = None;
        return;
    }
    if slot.is_some() {
        return;
    }
    match UdpSocket::bind(addr).await {
        Ok(socket) => {
            let bound = socket.local_addr().unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
            tracing::info!("Flow listener {kind:?} receiving on {bound}/udp");
            let task = tokio::spawn(receive(ctx.clone(), collector.clone(), kind, socket));
            *slot = Some(Running { addr: bound, task });
            *error = None;
        }
        Err(e) => {
            tracing::warn!("Flow listener {kind:?} could not bind {addr}: {e}");
            *error = Some(e.kind().to_string());
        }
    }
}

async fn receive(ctx: AppContext, collector: Arc<FlowCollector>, kind: Kind, socket: UdpSocket) {
    let mut buf = vec![0u8; MAX_DATAGRAM];
    let budget = if ctx.settings.lite { DATAGRAMS_PER_SECOND / 2 } else { DATAGRAMS_PER_SECOND };
    let (mut window, mut used) = (0i64, 0u32);
    loop {
        let (n, peer) = match socket.recv_from(&mut buf).await {
            Ok(received) => received,
            Err(e) => {
                tracing::debug!("flow listener {kind:?}: {e}");
                continue;
            }
        };
        let stats = collector.stats(kind);
        if !collector.is_exporter(peer.ip()) {
            stats.unlisted.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        let now = crate::util_time::now_secs() as i64;
        if now != window {
            (window, used) = (now, 0);
        }
        used += 1;
        if used > budget {
            stats.rate_limited.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        let exporter = super::canonical(peer.ip());
        if let Some(summary) = collector.ingest(kind, exporter, &buf[..n], now) {
            tokio::spawn(store::after_minute(ctx.clone(), collector.clone(), summary));
        }
    }
}

/// Ends the minute when traffic stops, so the last minute is not left open.
async fn tick(ctx: AppContext, collector: Arc<FlowCollector>) {
    let mut interval = tokio::time::interval(TICK);
    loop {
        interval.tick().await;
        if let Some(summary) = collector.roll(crate::util_time::now_secs() as i64) {
            store::after_minute(ctx.clone(), collector.clone(), summary).await;
        }
    }
}

/// The listeners' state for the status route.
pub async fn status() -> Value {
    let l = LISTENERS.lock().await;
    let one = |r: &Option<Running>, error: &Option<String>| json!({ "listening": r.is_some(), "addr": r.as_ref().map(|r| r.addr.to_string()), "error": error });
    json!({ "netflow": one(&l.netflow, &l.netflow_error), "sflow": one(&l.sflow, &l.sflow_error) })
}

/// The bound address of a listener (tests send to it).
pub async fn bound_addr(kind: Kind) -> Option<SocketAddr> {
    let l = LISTENERS.lock().await;
    match kind {
        Kind::Netflow => l.netflow.as_ref().map(|r| r.addr),
        Kind::Sflow => l.sflow.as_ref().map(|r| r.addr),
    }
}

/// At startup: opens what the saved settings enable.
pub async fn start(ctx: AppContext) {
    let settings = FlowSettings::load(&ctx.pool).await;
    if !super::env_allows() {
        tracing::info!("Flow collector off ({}=off): no flow listener", super::ENV);
        return;
    }
    if settings.netflow_enabled || settings.sflow_enabled {
        apply(&ctx, &settings).await;
    }
}
