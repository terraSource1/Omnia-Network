// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The pinger cycle: load the inventory, probe every device (ping, service port, neighbour
//! cache), reconcile DHCP and NIC roaming, then hand each device to the state transitions.

use super::asset::{hostname_matches_asset, py_text, Asset};
use super::transitions::{offline, reconnected, Probe};
use super::now_secs;
use crate::context::AppContext;
use crate::correlation::{self, FlapHistory};
use crate::db_json::row_to_object;
use crate::sensitive_networks::{self, SensitiveNets};
use crate::net_probe::{self, PingOutcome};
use crate::presence;
use crate::py_compat::isoformat;
use chrono::{Local, NaiveDateTime};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::sync::Arc;
use tokio::sync::Semaphore;

/// `MAX_SUPPORTED_IPS`
const MAX_ASSETS: i64 = 15000;
const PROBE_CONCURRENCY: usize = 150;
/// Latency Python reports for devices that answer on TCP or in the neighbour cache but not to ping.
const ASSUMED_LATENCY_MS: f64 = 12.0;

#[derive(Default)]
pub(super) struct CycleResults {
    pub(super) scanned: usize,
    pub(super) online: usize,
    pub(super) offline: usize,
    pub(super) alerts: Vec<Value>,
}

impl CycleResults {
    pub(super) fn to_json(&self) -> Value {
        json!({ "scanned": self.scanned, "online": self.online, "offline": self.offline, "alerts_triggered": self.alerts })
    }
}

/// Timestamps of one cycle, taken once after the probes as Python does.
pub(super) struct CycleClock {
    pub(super) now: NaiveDateTime,
    pub(super) epoch: f64,
    pub(super) iso: String,
    pub(super) log: String,
}

impl CycleClock {
    pub(super) fn now() -> Self {
        let now = Local::now().naive_local();
        Self { now, epoch: now_secs(), iso: isoformat(now), log: now.format("%Y-%m-%d %H:%M:%S").to_string() }
    }
}
/// `run_pinger_cycle(force_check)`: one pass over every asset that is not decommissioned.
/// The cycle runs as its own task: a client that disconnects (or a panic) cannot stop it
/// between a database write and the log line and events that go with it.
pub async fn run_pinger_cycle(ctx: &AppContext, force_check: bool) -> Value {
    let ctx = ctx.clone();
    let task = tokio::spawn(async move {
        let mut flaps = ctx.monitor.cycle.lock().await;
        let mut results = CycleResults::default();
        if let Err(e) = cycle(&ctx, &mut flaps, force_check, &mut results).await {
            tracing::error!("Error during network monitor ping cycle: {e}");
        }
        results.to_json()
    });
    task.await.unwrap_or_else(|e| {
        tracing::error!("Network monitor ping cycle aborted: {e}");
        CycleResults::default().to_json()
    })
}

async fn load_assets(ctx: &AppContext) -> Result<Vec<Asset>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT ID, Nome, Tipo_Dispositivo, Reparto, MAC_Address, IP_Address, Stato_Manutenzione, Stato_Connessione, \
         Ultimo_MAC_AP, Fallimenti_Ping, Connesso_Da, Tempo_Online_Pre_Errore, Conteggio_Disconnessioni \
         FROM Asset_Hardware WHERE Stato_Manutenzione != 'Dismesso' LIMIT ?",
    )
    .bind(MAX_ASSETS)
    .fetch_all(&ctx.pool)
    .await?;
    Ok(rows.iter().map(|r| Asset::from_row(&row_to_object(r))).collect())
}

/// Pings and service checks for every asset, at most 150 of each at a time. An asset of a sensitive
/// (medical or industrial) network is pinged one at a time, `HOST_GAP` apart, and gets no
/// service-port check (sessions 19b, 19e).
async fn probe_all(assets: &[Asset], sensitive: &SensitiveNets) -> (Vec<PingOutcome>, Vec<(String, String)>) {
    let gentle: Vec<bool> = assets.iter().map(|a| sensitive.contains(a.ip())).collect();
    let (ping_gate, service_gate) = (Arc::new(Semaphore::new(PROBE_CONCURRENCY)), Arc::new(Semaphore::new(PROBE_CONCURRENCY)));
    let pings = assets.iter().zip(&gentle).filter(|(_, g)| !**g).map(|(a, _)| {
        let (gate, ip) = (ping_gate.clone(), a.ip().to_string());
        async move {
            let _permit = gate.acquire().await;
            net_probe::ping_host(&ip).await
        }
    });
    let gentle_ips: Vec<String> = assets.iter().zip(&gentle).filter(|(_, g)| **g).map(|(a, _)| a.ip().to_string()).collect();
    let one_by_one = sensitive_networks::one_at_a_time(&gentle_ips, sensitive_networks::HOST_GAP, |ip| async move { net_probe::ping_host(&ip).await });
    let services = assets.iter().zip(&gentle).map(|(a, g)| {
        let (gate, ip, kind, gentle) = (service_gate.clone(), a.ip().to_string(), a.kind.clone().unwrap_or_default(), *g);
        async move {
            if gentle {
                return ("N/A".to_string(), "ICMP Ping".to_string());
            }
            let _permit = gate.acquire().await;
            net_probe::check_service_port(&ip, &kind).await
        }
    });
    let (fast, slow, services) = tokio::join!(net_probe::join_all_ordered(pings), one_by_one, net_probe::join_all_ordered(services));
    let (mut fast, mut slow) = (fast.into_iter(), slow.into_iter());
    let offline = PingOutcome { online: false, rtt_ms: 0.0 };
    let pings = gentle.iter().map(|g| if *g { slow.next() } else { fast.next() }.unwrap_or(offline)).collect();
    (pings, services)
}

async fn cycle(ctx: &AppContext, flaps: &mut FlapHistory, force_check: bool, results: &mut CycleResults) -> Result<(), sqlx::Error> {
    let mut assets = load_assets(ctx).await?;
    if assets.is_empty() {
        return Ok(());
    }
    results.scanned = assets.len();
    let arp = net_probe::read_arp_table().await;
    let host = ctx.threats.host_identity().await;
    {
        let mut conn = ctx.pool.acquire().await?;
        for culprit in correlation::inspect_network_culprits(&mut conn, &host, &arp, flaps, now_secs()).await? {
            ctx.hub.publish(&json!({ "event": "network_culprit_detected", "data": &culprit }).to_string());
            results.alerts.push(culprit);
        }
    }
    let neighbours = net_probe::kernel_neighbours().await;
    let sensitive = sensitive_networks::load(&ctx.pool).await;
    let (pings, services) = probe_all(&assets, &sensitive).await;
    let clock = CycleClock::now();
    let initially_online: Vec<bool> = assets.iter().map(|a| presence::asset_state_is_connected(a.state.as_deref())).collect();
    let mut ping_results: Vec<crate::metrics_jobs::PingResult> = Vec::with_capacity(assets.len());

    for index in 0..assets.len() {
        let mut asset = assets[index].clone();
        let mut ping = pings[index];
        let (service, service_detail) = services[index].clone();
        let previous = asset.previous_state();
        let arp_mac = arp.get(asset.ip()).map(str::to_string);
        let ip_conflict = i64::from(arp_mac.as_ref().is_some_and(|m| *m != asset.mac.to_uppercase()));
        let corridor = asset.dept.clone().filter(|s| !s.is_empty()).unwrap_or_default();
        let access_point = asset.ap.clone().filter(|s| !s.is_empty()).unwrap_or_else(|| "AP-WLAN".into());
        let mobile = asset.is_mobile();
        let neighbour_active = neighbours
            .get(asset.ip())
            .is_some_and(|n| n.active && n.mac.as_deref() == Some(asset.mac.to_uppercase().as_str()));

        // DHCP roaming: same MAC, new address
        if !ping.online && !asset.mac.is_empty() {
            let mac = asset.mac.to_uppercase();
            for (arp_ip, table_mac) in arp.iter() {
                if table_mac != mac || arp_ip == asset.ip() {
                    continue;
                }
                let retry = net_probe::ping_host(arp_ip).await;
                if retry.online {
                    tracing::info!("DHCP address reconciled for {}: {} -> {arp_ip}", py_text(&asset.name), asset.ip());
                    sqlx::query("UPDATE Asset_Hardware SET IP_Address = ? WHERE MAC_Address = ?").bind(arp_ip).bind(&asset.mac).execute(&ctx.pool).await?;
                    asset.ip = Some(arp_ip.to_string());
                    ping = retry;
                    break;
                }
            }
        }

        // NIC roaming: a new adapter (new MAC) whose hostname names this asset
        if !ping.online {
            let online_elsewhere: HashSet<String> = assets
                .iter()
                .zip(&initially_online)
                .filter(|(a, online)| **online && a.id != asset.id)
                .map(|(a, _)| a.ip().to_string())
                .collect();
            let candidates: Vec<(String, String)> =
                arp.iter().filter(|(ip, _)| !online_elsewhere.contains(*ip)).map(|(ip, mac)| (ip.to_string(), mac.to_string())).collect();
            ctx.monitor.prefetch_hostnames(candidates.iter().map(|(ip, _)| ip.clone()).collect()).await;
            for (arp_ip, table_mac) in candidates {
                if is_own_nic_and_address(&asset, &arp_ip, &table_mac) {
                    continue;
                }
                let hostname = ctx.monitor.resolve_hostname(&arp_ip).await;
                if !hostname_matches_asset(hostname.as_deref(), asset.name.as_deref().unwrap_or("")) {
                    continue;
                }
                let retry = net_probe::ping_host(&arp_ip).await;
                if retry.online {
                    tracing::info!(
                        "Hardware/NIC reconciled for {} (hostname '{}'): {} [{}] -> {arp_ip} [{table_mac}]",
                        py_text(&asset.name), py_text(&hostname), asset.ip(), asset.mac
                    );
                    update_by_id(ctx, &arp_ip, &table_mac, &asset.id).await?;
                    asset.ip = Some(arp_ip);
                    asset.mac = table_mac;
                    ping = retry;
                    break;
                }
            }
        }
        assets[index] = asset.clone();

        // Online when it answers ping, its service port, or (phones and tablets) the neighbour cache
        let online = presence::asset_answers(ping.online, service == "Aktiv", mobile, neighbour_active);
        let rtt = if ping.online { ping.rtt_ms } else if online { ASSUMED_LATENCY_MS } else { ping.rtt_ms };
        // metric history: presence, and the round trip only when ping itself answered
        ping_results.push((asset.id.as_i64(), asset.ip().to_string(), online, if ping.online { ping.rtt_ms } else { f64::NAN }));
        let probe = Probe { rtt, service, service_detail, ip_conflict, arp_mac, corridor, access_point, mobile, previous };
        if online {
            results.online += 1;
            reconnected(ctx, flaps, &asset, &probe, &clock).await?;
        } else {
            offline(ctx, flaps, &asset, &probe, &clock, force_check, &host, results).await?;
        }
    }

    crate::metrics_jobs::record_ping_cycle(ctx, ping_results);
    ctx.hub.publish(
        &json!({
            "event": "pinger_cycle_complete",
            "data": { "timestamp": clock.iso, "scanned": results.scanned, "online": results.online, "offline": results.offline },
        })
        .to_string(),
    );
    Ok(())
}

fn is_own_nic_and_address(asset: &Asset, arp_ip: &str, table_mac: &str) -> bool {
    asset.ip() == arp_ip && table_mac.eq_ignore_ascii_case(&asset.mac)
}

async fn update_by_id(ctx: &AppContext, ip: &str, mac: &str, id: &Value) -> Result<(), sqlx::Error> {
    let query = sqlx::query("UPDATE Asset_Hardware SET IP_Address = ?, MAC_Address = ?, Conflitto_IP_Rilevato = 0 WHERE ID = ?").bind(ip).bind(mac);
    crate::db_json::bind_values(query, std::slice::from_ref(id)).execute(&ctx.pool).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cycle_results_json_shape() {
        let results = CycleResults { scanned: 3, online: 2, offline: 1, alerts: vec![json!({"a": 1})] };
        assert_eq!(results.to_json(), json!({ "scanned": 3, "online": 2, "offline": 1, "alerts_triggered": [{"a": 1}] }));
        assert_eq!(CycleResults::default().to_json(), json!({ "scanned": 0, "online": 0, "offline": 0, "alerts_triggered": [] }));
    }

    #[test]
    fn nic_roaming_skips_the_assets_own_address_and_mac() {
        let asset = Asset::from_row(
            json!({"ID": 1, "Nome": "iPhone2", "MAC_Address": "A8:00:00:00:00:10", "IP_Address": "192.0.2.10"})
                .as_object()
                .unwrap(),
        );
        assert!(is_own_nic_and_address(&asset, "192.0.2.10", "a8:00:00:00:00:10"));
        assert!(!is_own_nic_and_address(&asset, "192.0.2.10", "A8:00:00:00:00:11"));
        assert!(!is_own_nic_and_address(&asset, "192.0.2.11", "A8:00:00:00:00:10"));
    }
}
