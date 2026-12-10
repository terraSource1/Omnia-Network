// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The background loop: the monitor lease, the pinger every 3 seconds, the retention prune,
//! the ARP integrity check and the scheduled LAN scan.

use super::cycle::run_pinger_cycle;
use super::{now_secs, ENABLE_ENV, LEASE_KEY, LEASE_OWNER};
use crate::context::AppContext;
use crate::py_compat::isoformat;
use chrono::Local;
use serde_json::json;
use std::collections::HashMap;
use std::time::{Duration, Instant};

const INTERVAL: Duration = Duration::from_secs(3);
/// The wait while there is nothing to monitor: no ping cycle and no lease write (release 0.3.0).
const IDLE_INTERVAL: Duration = Duration::from_secs(30);
/// Disconnection history rows older than this are deleted (`prune`); the page says so.
pub const RETENTION_DAYS: i64 = 60;
const MAX_SCAN_INTERVAL_MINUTES: i64 = 366 * 24 * 60;
const PRUNE_EVERY_CYCLES: u32 = 1000;
const HOUSEKEEPING_EVERY_CYCLES: u64 = 5;
/// Renewed every cycle; another process may take over only after this long without renewal.
const LEASE_SECS: f64 = 120.0;

/// `_auto_prune_database`: drops disconnection records older than the retention.
async fn prune(ctx: &AppContext) {
    let cutoff = isoformat((Local::now() - chrono::Duration::days(RETENTION_DAYS)).naive_local());
    match sqlx::query("DELETE FROM Log_Disconnessioni_Muletti WHERE Data_Disconnessione < ?").bind(cutoff).execute(&ctx.pool).await {
        Ok(done) if done.rows_affected() > 0 => {
            tracing::info!("Auto-pruned {} disconnection records older than {RETENTION_DAYS} days.", done.rows_affected())
        }
        Ok(_) => {}
        Err(e) => tracing::warn!("Auto-prune logs warning: {e}"),
    }
}

/// `_get_auto_scan_config`: (enabled, interval in minutes, subnet filter).
async fn auto_scan_config(ctx: &AppContext) -> (bool, u64, String) {
    let rows: Result<Vec<(String, String)>, _> = sqlx::query_as(
        "SELECT key, value FROM system_settings WHERE key IN ('scan_auto_enabled', 'scan_auto_interval', 'scan_subnet_filter')",
    )
    .fetch_all(&ctx.pool)
    .await;
    let Ok(rows) = rows else { return (false, 30, String::new()) };
    let settings: HashMap<String, String> = rows.into_iter().collect();
    let enabled = settings.get("scan_auto_enabled").map(|v| v.to_lowercase() == "true").unwrap_or(false);
    let Ok(interval) = settings.get("scan_auto_interval").map(String::as_str).unwrap_or("30").trim().parse::<i64>() else {
        return (false, 30, String::new());
    };
    let subnet = settings.get("scan_subnet_filter").map(|s| s.trim().to_string()).unwrap_or_default();
    // Python's integers do not overflow: a year is longer than any real interval
    (enabled, interval.clamp(1, MAX_SCAN_INTERVAL_MINUTES) as u64, subnet)
}

/// Whether any asset would be pinged (the pinger skips only the decommissioned ones).
pub async fn has_assets(pool: &sqlx::SqlitePool) -> bool {
    // an unreadable table counts as "has assets": the cycle then reports the real error
    sqlx::query_scalar::<_, i64>("SELECT EXISTS(SELECT 1 FROM Asset_Hardware WHERE Stato_Manutenzione != 'Dismesso')").fetch_one(pool).await.map_or(true, |n| n != 0)
}

/// The scheduled LAN scan, every `HOUSEKEEPING_EVERY_CYCLES` cycles or idle waits.
async fn housekeeping(ctx: &AppContext, last_lan_scan: &mut Instant) {
    crate::arp_guard::check_arp_integrity(ctx).await;
    let (enabled, minutes, subnet) = auto_scan_config(ctx).await;
    if enabled && last_lan_scan.elapsed() >= Duration::from_secs(minutes * 60) {
        *last_lan_scan = Instant::now();
        tokio::spawn(scheduled_scan(ctx.clone(), subnet));
    }
}

/// Claims or renews the monitor lease for `owner`; false while another owner holds it.
pub async fn claim_lease(pool: &sqlx::SqlitePool, owner: &str) -> Result<bool, sqlx::Error> {
    let now = now_secs();
    let value = json!({ "owner": owner, "expires": now + LEASE_SECS }).to_string();
    let done = sqlx::query(
        "INSERT INTO system_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value \
         WHERE CASE WHEN json_valid(system_settings.value) \
               THEN json_extract(system_settings.value, '$.owner') IS ? \
                    OR COALESCE(json_extract(system_settings.value, '$.expires'), 0) < ? \
               ELSE 1 END",
    )
    .bind(LEASE_KEY)
    .bind(value)
    .bind(owner)
    .bind(now)
    .execute(pool)
    .await?;
    Ok(done.rows_affected() > 0)
}

/// Whether this process runs the background loop (`OMNIA_NETWORK_MONITOR`, on by default).
pub fn loop_enabled() -> bool {
    switch_is_on(std::env::var(ENABLE_ENV).ok().as_deref())
}

use crate::util_parse::switch_is_on;

/// Starts the background loop (`NetworkMonitor._loop`).
pub fn spawn_background_loop(ctx: AppContext) {
    tokio::spawn(background_loop(ctx));
}

async fn background_loop(ctx: AppContext) {
    tracing::info!("Starting NetworkMonitor background monitoring loop...");
    let (mut cycles, mut prune_ticks) = (0u64, 0u32);
    let mut last_lan_scan = Instant::now();
    let mut holding: Option<bool> = None;
    let mut idle_ticks = 0u64;
    loop {
        // zero assets: no ping loop, no lease writes; the checks of the housekeeping go on, slowly
        if !has_assets(&ctx.pool).await {
            if holding.is_some() || idle_ticks == 0 {
                tracing::info!("Network monitor idle: no assets to monitor, no ping cycles until one is added.");
            }
            holding = None;
            idle_ticks += 1;
            if idle_ticks.is_multiple_of(HOUSEKEEPING_EVERY_CYCLES) {
                housekeeping(&ctx, &mut last_lan_scan).await;
            }
            tokio::time::sleep(IDLE_INTERVAL).await;
            continue;
        }
        idle_ticks = 0;
        match claim_lease(&ctx.pool, LEASE_OWNER).await {
            Ok(true) => {
                if holding != Some(true) {
                    tracing::info!("Network monitor lease acquired: this process runs the pinger.");
                }
                holding = Some(true);
                if prune_ticks == 0 || prune_ticks >= PRUNE_EVERY_CYCLES {
                    prune_ticks = 1;
                    prune(&ctx).await;
                } else {
                    prune_ticks += 1;
                }
                run_pinger_cycle(&ctx, false).await;
                // renewed again after the cycle: one longer than the lease must not let it lapse
                if let Err(e) = claim_lease(&ctx.pool, LEASE_OWNER).await {
                    tracing::warn!("Could not renew the network monitor lease: {e}");
                }
                cycles += 1;
                if cycles % HOUSEKEEPING_EVERY_CYCLES == 0 {
                    housekeeping(&ctx, &mut last_lan_scan).await;
                }
            }
            Ok(false) => {
                if holding != Some(false) {
                    tracing::warn!(
                        "Network monitor lease '{LEASE_KEY}' is held by another process (the Python backend?): \
                         not pinging. Set NETWORK_MONITOR_ENABLED=false for Python."
                    );
                }
                holding = Some(false);
            }
            Err(e) => tracing::error!("Error in NetworkMonitor background cycle: {e}"),
        }
        tokio::time::sleep(INTERVAL).await;
    }
}

async fn scheduled_scan(ctx: AppContext, subnet: String) {
    let filter = (!subnet.is_empty()).then_some(subnet.as_str());
    // no filter: the Admin's subnet list when one is saved, the detected /24 otherwise
    let result = crate::scan_subnets_routes::scan_or_list(&ctx, filter, "standard", "scheduled", "Omnia Auto-Scheduler", false).await;
    if result["status"] != "success" {
        // another scan was running: nothing new to record or announce
        return;
    }
    let done = sqlx::query("INSERT INTO system_settings (key, value) VALUES ('scan_last_run', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value")
        .bind(isoformat(Local::now().naive_local()))
        .execute(&ctx.pool)
        .await;
    if let Err(e) = done {
        tracing::warn!("Background LAN scan error: {e}");
    }
    if crate::threats::is_test_env() {
        return;
    }
    let found = result["devices"].as_array().map(Vec::len).unwrap_or(0);
    let shown_subnet = if subnet.is_empty() { result["subnet"].clone() } else { json!(subnet) };
    ctx.hub.publish(
        &json!({ "event": "scheduled_scan_completed", "type": "scheduled_scan_completed", "data": {
            "status": "success", "scan_id": result["scan_id"], "subnet": shown_subnet, "total_ips": result["scanned_count"],
            "total_discovered": found, "devices_found": found, "new_count": result["new_count"], "threats_count": 0,
            "timestamp": result["timestamp"],
        }})
        .to_string(),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn switch_reads_common_spellings() {
        assert!(!switch_is_on(Some("OFF")) && !switch_is_on(Some(" false ")) && !switch_is_on(Some("0")));
        assert!(switch_is_on(Some("on")) && switch_is_on(None));
    }

    #[tokio::test]
    async fn no_assets_means_nothing_to_ping_and_a_decommissioned_one_does_not_count() {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::query("CREATE TABLE Asset_Hardware (ID INTEGER PRIMARY KEY, Stato_Manutenzione TEXT)").execute(&pool).await.unwrap();
        assert!(!has_assets(&pool).await);
        sqlx::query("INSERT INTO Asset_Hardware (Stato_Manutenzione) VALUES ('Dismesso')").execute(&pool).await.unwrap();
        assert!(!has_assets(&pool).await);
        sqlx::query("INSERT INTO Asset_Hardware (Stato_Manutenzione) VALUES ('Operativo')").execute(&pool).await.unwrap();
        assert!(has_assets(&pool).await);
        assert!(IDLE_INTERVAL >= Duration::from_secs(30) && INTERVAL < IDLE_INTERVAL);
    }

    #[tokio::test]
    async fn lease_has_one_owner_until_it_expires() {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::query("CREATE TABLE system_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)").execute(&pool).await.unwrap();
        assert!(claim_lease(&pool, "rust").await.unwrap());
        assert!(claim_lease(&pool, "rust").await.unwrap());
        assert!(!claim_lease(&pool, "python:1").await.unwrap());
        sqlx::query("UPDATE system_settings SET value = json_set(value, '$.expires', 0)").execute(&pool).await.unwrap();
        assert!(claim_lease(&pool, "python:1").await.unwrap());
        assert!(!claim_lease(&pool, "rust").await.unwrap());
        sqlx::query("UPDATE system_settings SET value = 'garbage'").execute(&pool).await.unwrap();
        assert!(claim_lease(&pool, "rust").await.unwrap());
        sqlx::query("UPDATE system_settings SET value = '{}'").execute(&pool).await.unwrap();
        assert!(claim_lease(&pool, "python:1").await.unwrap());
    }
}
