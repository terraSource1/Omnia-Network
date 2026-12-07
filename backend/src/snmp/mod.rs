// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Read-only SNMP monitoring (session 7): a v2c / v3 (USM authPriv, SHA or SHA-256 with
//! AES-128) client that only knows GET, GETNEXT, GETBULK and WALK, a poller that turns the
//! answers into metric samples through signed built-in templates, the switch MAC tables
//! (BRIDGE-MIB / Q-BRIDGE-MIB) and a trap receiver on 10162/udp with a source allow-list.
//! Omnia never writes to a device: there is no SET anywhere in this module.
//!
//! Off by default; an Admin switches polling and traps on (`/api/snmp/settings`).
//! `OMNIA_SNMP=off` and `OMNIA_SNMP_TRAPS=off` keep the jobs from starting at all.

pub mod ber;
pub mod bridge;
pub mod client;
pub mod pdu;
pub mod poller;
pub mod prefill;
pub mod routes;
pub mod store;
pub mod templates;
pub mod trap;
pub mod usm;

#[cfg(test)]
mod tests;

use sqlx::SqlitePool;

/// Rows older than this are not used to answer `switch_port_of`.
const MAC_PORT_MAX_AGE_SECS: f64 = 24.0 * 3600.0;

/// Where a MAC was last seen on a monitored switch.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct SwitchPort {
    pub switch_device_id: i64,
    /// The name an Admin gave the switch in Omnia.
    pub switch_name: String,
    pub switch_ip: String,
    pub port_index: i64,
    /// From the switch (ifName/ifDescr): attacker data, escape before showing.
    pub port_name: String,
    pub vlan: Option<i64>,
    pub seen_at: f64,
}

/// The switch port `mac` is connected to, if a monitored switch learned it in the last 24 hours.
/// A MAC seen on several ports (uplinks see every MAC behind them) gives the port with the
/// fewest MACs, the access port. `mac` in any case, with `:` or `-`.
pub async fn switch_port_of(pool: &SqlitePool, mac: &str) -> Option<SwitchPort> {
    let mac = crate::device_assignment::valid_mac(&mac.replace('-', ":"))?;
    store::ensure_tables(pool).await.ok()?;
    let since = crate::util_time::now_secs() - MAC_PORT_MAX_AGE_SECS;
    let row: Option<(i64, String, String, i64, String, Option<i64>, f64)> = sqlx::query_as(
        "SELECT p.switch_device_id, d.name, d.ip, p.port_index, p.port_name, p.vlan, p.seen_at FROM snmp_mac_ports p \
         JOIN snmp_devices d ON d.id = p.switch_device_id WHERE p.mac = ? AND p.seen_at >= ? \
         ORDER BY (SELECT COUNT(*) FROM snmp_mac_ports q WHERE q.switch_device_id = p.switch_device_id AND q.port_index = p.port_index) ASC, \
         p.seen_at DESC LIMIT 1",
    )
    .bind(&mac)
    .bind(since)
    .fetch_optional(pool)
    .await
    .ok()?;
    row.map(|(switch_device_id, switch_name, switch_ip, port_index, port_name, vlan, seen_at)| SwitchPort {
        switch_device_id,
        switch_name,
        switch_ip,
        port_index,
        port_name,
        vlan,
        seen_at,
    })
}
