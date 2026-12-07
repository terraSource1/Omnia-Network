// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! SNMP tables (created by this module, `IF NOT EXISTS`, on first use) and settings.
//!
//! - `snmp_devices`: what an Admin registered. Communities and v3 passwords are sealed with
//!   `secret_box`; the API only says whether they are set.
//! - `snmp_mac_ports(switch_device_id, mac, port_index, port_name, vlan, seen_at)`: the switch
//!   forwarding tables (BRIDGE-MIB / Q-BRIDGE-MIB), replaced per switch at every read.
//! - `snmp_traps`: received traps, capped (`trap_row_cap`).
//!
//! Settings in `system_settings`: `snmp_poll_enabled`, `snmp_poll_interval`,
//! `snmp_trap_enabled`, `snmp_trap_allow` (JSON list of IPs/CIDRs), `snmp_trap_community`
//! (sealed, optional). Everything is off until an Admin switches it on.

use super::client::Credentials;
use super::usm::AuthProto;
use crate::secret_box;
use serde_json::{json, Value};
use sqlx::SqlitePool;

pub const POLL_ENABLED_KEY: &str = "snmp_poll_enabled";
pub const POLL_INTERVAL_KEY: &str = "snmp_poll_interval";
pub const TRAP_ENABLED_KEY: &str = "snmp_trap_enabled";
pub const TRAP_ALLOW_KEY: &str = "snmp_trap_allow";
pub const TRAP_COMMUNITY_KEY: &str = "snmp_trap_community";

pub const DEFAULT_POLL_INTERVAL: i64 = 300;
pub const MIN_POLL_INTERVAL: i64 = 60;
pub const MAX_POLL_INTERVAL: i64 = 3600;
const TRAP_ROW_CAP: i64 = 2000;
const MAC_ROWS_PER_SWITCH: usize = 4096;
const MAX_DEVICES: i64 = 256;

/// Lite halves the caps.
pub fn trap_row_cap(lite: bool) -> i64 {
    if lite { TRAP_ROW_CAP / 2 } else { TRAP_ROW_CAP }
}

pub fn mac_rows_per_switch(lite: bool) -> usize {
    if lite { MAC_ROWS_PER_SWITCH / 2 } else { MAC_ROWS_PER_SWITCH }
}

pub fn max_devices(lite: bool) -> i64 {
    if lite { MAX_DEVICES / 2 } else { MAX_DEVICES }
}

pub async fn ensure_tables(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS snmp_devices (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, ip TEXT NOT NULL, \
         port INTEGER NOT NULL DEFAULT 161, version TEXT NOT NULL, community_enc TEXT NOT NULL DEFAULT '', v3_user TEXT NOT NULL DEFAULT '', \
         v3_auth_proto TEXT NOT NULL DEFAULT 'sha', v3_auth_enc TEXT NOT NULL DEFAULT '', v3_priv_enc TEXT NOT NULL DEFAULT '', \
         template_override TEXT, mac_table INTEGER NOT NULL DEFAULT 1, enabled INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL, \
         last_poll_at REAL, last_status TEXT NOT NULL DEFAULT 'never', sys_descr TEXT NOT NULL DEFAULT '', sys_object_id TEXT NOT NULL DEFAULT '', \
         sys_name TEXT NOT NULL DEFAULT '', template_id TEXT NOT NULL DEFAULT '', last_values_json TEXT NOT NULL DEFAULT '{}');",
    )
    .execute(pool)
    .await?;
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS snmp_mac_ports (switch_device_id INTEGER NOT NULL, mac TEXT NOT NULL, port_index INTEGER NOT NULL, \
         port_name TEXT NOT NULL DEFAULT '', vlan INTEGER, seen_at REAL NOT NULL);",
    )
    .execute(pool)
    .await?;
    sqlx::query("CREATE INDEX IF NOT EXISTS idx_snmp_mac_ports_mac ON snmp_mac_ports (mac);").execute(pool).await?;
    sqlx::query("CREATE INDEX IF NOT EXISTS idx_snmp_mac_ports_switch ON snmp_mac_ports (switch_device_id, port_index);").execute(pool).await?;
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS snmp_traps (id INTEGER PRIMARY KEY AUTOINCREMENT, received_at REAL NOT NULL, source_ip TEXT NOT NULL, \
         version TEXT NOT NULL, trap_oid TEXT NOT NULL, device_id INTEGER, varbinds_json TEXT NOT NULL DEFAULT '[]');",
    )
    .execute(pool)
    .await?;
    sqlx::query("CREATE INDEX IF NOT EXISTS idx_snmp_traps_received ON snmp_traps (received_at);").execute(pool).await?;
    Ok(())
}

pub async fn get_setting(pool: &SqlitePool, key: &str) -> Option<String> {
    sqlx::query_scalar("SELECT value FROM system_settings WHERE key = ?").bind(key).fetch_optional(pool).await.ok().flatten()
}

pub async fn set_setting(pool: &SqlitePool, key: &str, value: &str) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO system_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
        .bind(key)
        .bind(value)
        .execute(pool)
        .await
        .map(|_| ())
}

pub async fn flag(pool: &SqlitePool, key: &str) -> bool {
    get_setting(pool, key).await.is_some_and(|v| v == "1")
}

pub async fn poll_interval(pool: &SqlitePool) -> i64 {
    get_setting(pool, POLL_INTERVAL_KEY).await.and_then(|v| v.parse().ok()).unwrap_or(DEFAULT_POLL_INTERVAL).clamp(MIN_POLL_INTERVAL, MAX_POLL_INTERVAL)
}

/// The trap allow-list as saved (already validated by the route).
pub async fn trap_allow(pool: &SqlitePool) -> Vec<String> {
    get_setting(pool, TRAP_ALLOW_KEY).await.and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_default()
}

pub async fn trap_community(pool: &SqlitePool) -> Option<String> {
    let sealed = get_setting(pool, TRAP_COMMUNITY_KEY).await.filter(|v| !v.is_empty())?;
    secret_box::open(&sealed).ok()
}

/// A registered device as the poller and the API see it (secrets still sealed).
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct DeviceRow {
    pub id: i64,
    pub name: String,
    pub ip: String,
    pub port: i64,
    pub version: String,
    pub community_enc: String,
    pub v3_user: String,
    pub v3_auth_proto: String,
    pub v3_auth_enc: String,
    pub v3_priv_enc: String,
    pub template_override: Option<String>,
    pub mac_table: i64,
    pub enabled: i64,
    pub created_at: String,
    pub last_poll_at: Option<f64>,
    pub last_status: String,
    pub sys_descr: String,
    pub sys_object_id: String,
    pub sys_name: String,
    pub template_id: String,
    pub last_values_json: String,
}

const DEVICE_COLUMNS: &str = "id, name, ip, port, version, community_enc, v3_user, v3_auth_proto, v3_auth_enc, v3_priv_enc, template_override, \
     mac_table, enabled, created_at, last_poll_at, last_status, sys_descr, sys_object_id, sys_name, template_id, last_values_json";

impl DeviceRow {
    /// The credentials, opened; None when a secret is missing or cannot be opened.
    pub fn credentials(&self) -> Option<Credentials> {
        let open = |sealed: &str| (!sealed.is_empty()).then(|| secret_box::open(sealed).ok()).flatten();
        match self.version.as_str() {
            "v2c" => Some(Credentials::V2c { community: open(&self.community_enc)? }),
            "v3" => Some(Credentials::V3 {
                user: self.v3_user.clone(),
                auth: AuthProto::parse(&self.v3_auth_proto)?,
                auth_password: open(&self.v3_auth_enc)?,
                priv_password: open(&self.v3_priv_enc)?,
            }),
            _ => None,
        }
    }

    /// What the API returns: never a secret, only whether each one is set.
    pub fn public_json(&self) -> Value {
        let values: Value = serde_json::from_str(&self.last_values_json).unwrap_or_else(|_| json!({}));
        json!({
            "id": self.id,
            "name": self.name,
            "ip": self.ip,
            "port": self.port,
            "version": self.version,
            "community": { "set": !self.community_enc.is_empty() },
            "v3_user": self.v3_user,
            "v3_auth_proto": self.v3_auth_proto,
            "v3_auth_password": { "set": !self.v3_auth_enc.is_empty() },
            "v3_priv_password": { "set": !self.v3_priv_enc.is_empty() },
            "v3_priv_proto": "aes128",
            "template_override": self.template_override,
            "mac_table": self.mac_table != 0,
            "enabled": self.enabled != 0,
            "created_at": self.created_at,
            "last_poll_at": self.last_poll_at,
            "last_status": self.last_status,
            "sys_descr": self.sys_descr,
            "sys_object_id": self.sys_object_id,
            "sys_name": self.sys_name,
            "template_id": self.template_id,
            "last_values": values,
        })
    }
}

pub async fn list_devices(pool: &SqlitePool) -> Result<Vec<DeviceRow>, sqlx::Error> {
    ensure_tables(pool).await?;
    sqlx::query_as(&format!("SELECT {DEVICE_COLUMNS} FROM snmp_devices ORDER BY id")).fetch_all(pool).await
}

pub async fn device(pool: &SqlitePool, id: i64) -> Result<Option<DeviceRow>, sqlx::Error> {
    ensure_tables(pool).await?;
    sqlx::query_as(&format!("SELECT {DEVICE_COLUMNS} FROM snmp_devices WHERE id = ?")).bind(id).fetch_optional(pool).await
}

pub async fn device_count(pool: &SqlitePool) -> Result<i64, sqlx::Error> {
    ensure_tables(pool).await?;
    sqlx::query_scalar("SELECT COUNT(*) FROM snmp_devices").fetch_one(pool).await
}

/// Validated fields of a new or changed device; secrets already sealed (`None` keeps the stored one).
pub struct DeviceFields {
    pub name: String,
    pub ip: String,
    pub port: i64,
    pub version: String,
    pub community_enc: Option<String>,
    pub v3_user: String,
    pub v3_auth_proto: String,
    pub v3_auth_enc: Option<String>,
    pub v3_priv_enc: Option<String>,
    pub template_override: Option<String>,
    pub mac_table: bool,
    pub enabled: bool,
}

pub async fn insert_device(pool: &SqlitePool, f: &DeviceFields) -> Result<i64, sqlx::Error> {
    ensure_tables(pool).await?;
    let result = sqlx::query(
        "INSERT INTO snmp_devices (name, ip, port, version, community_enc, v3_user, v3_auth_proto, v3_auth_enc, v3_priv_enc, template_override, \
         mac_table, enabled, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&f.name)
    .bind(&f.ip)
    .bind(f.port)
    .bind(&f.version)
    .bind(f.community_enc.clone().unwrap_or_default())
    .bind(&f.v3_user)
    .bind(&f.v3_auth_proto)
    .bind(f.v3_auth_enc.clone().unwrap_or_default())
    .bind(f.v3_priv_enc.clone().unwrap_or_default())
    .bind(&f.template_override)
    .bind(i64::from(f.mac_table))
    .bind(i64::from(f.enabled))
    .bind(crate::util_time::now_iso())
    .execute(pool)
    .await?;
    Ok(result.last_insert_rowid())
}

pub async fn update_device(pool: &SqlitePool, id: i64, f: &DeviceFields) -> Result<bool, sqlx::Error> {
    ensure_tables(pool).await?;
    let result = sqlx::query(
        "UPDATE snmp_devices SET name = ?, ip = ?, port = ?, version = ?, community_enc = COALESCE(?, community_enc), v3_user = ?, \
         v3_auth_proto = ?, v3_auth_enc = COALESCE(?, v3_auth_enc), v3_priv_enc = COALESCE(?, v3_priv_enc), template_override = ?, \
         mac_table = ?, enabled = ?, last_status = 'never' WHERE id = ?",
    )
    .bind(&f.name)
    .bind(&f.ip)
    .bind(f.port)
    .bind(&f.version)
    .bind(&f.community_enc)
    .bind(&f.v3_user)
    .bind(&f.v3_auth_proto)
    .bind(&f.v3_auth_enc)
    .bind(&f.v3_priv_enc)
    .bind(&f.template_override)
    .bind(i64::from(f.mac_table))
    .bind(i64::from(f.enabled))
    .bind(id)
    .execute(pool)
    .await?;
    Ok(result.rows_affected() > 0)
}

pub async fn delete_device(pool: &SqlitePool, id: i64) -> Result<bool, sqlx::Error> {
    ensure_tables(pool).await?;
    sqlx::query("DELETE FROM snmp_mac_ports WHERE switch_device_id = ?").bind(id).execute(pool).await?;
    let result = sqlx::query("DELETE FROM snmp_devices WHERE id = ?").bind(id).execute(pool).await?;
    Ok(result.rows_affected() > 0)
}

/// What one poll found about a device.
pub struct PollOutcome<'a> {
    pub status: &'a str,
    pub sys_descr: Option<String>,
    pub sys_object_id: Option<String>,
    pub sys_name: Option<String>,
    pub template_id: Option<String>,
    pub last_values: Option<Value>,
}

pub async fn record_poll(pool: &SqlitePool, id: i64, now: f64, outcome: &PollOutcome<'_>) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE snmp_devices SET last_poll_at = ?, last_status = ?, sys_descr = COALESCE(?, sys_descr), sys_object_id = COALESCE(?, sys_object_id), \
         sys_name = COALESCE(?, sys_name), template_id = COALESCE(?, template_id), last_values_json = COALESCE(?, last_values_json) WHERE id = ?",
    )
    .bind(now)
    .bind(outcome.status)
    .bind(&outcome.sys_descr)
    .bind(&outcome.sys_object_id)
    .bind(&outcome.sys_name)
    .bind(&outcome.template_id)
    .bind(outcome.last_values.as_ref().map(Value::to_string))
    .bind(id)
    .execute(pool)
    .await
    .map(|_| ())
}

/// One forwarding-table entry.
#[derive(Debug, Clone, PartialEq)]
pub struct MacEntry {
    pub mac: String,
    pub port_index: i64,
    pub port_name: String,
    pub vlan: Option<i64>,
}

/// Replaces the table of `switch_id` with `entries` (already capped) in one transaction.
pub async fn replace_mac_table(pool: &SqlitePool, switch_id: i64, entries: &[MacEntry], now: f64) -> Result<(), sqlx::Error> {
    ensure_tables(pool).await?;
    let mut tx = pool.begin().await?;
    sqlx::query("DELETE FROM snmp_mac_ports WHERE switch_device_id = ?").bind(switch_id).execute(&mut *tx).await?;
    for e in entries {
        sqlx::query("INSERT INTO snmp_mac_ports (switch_device_id, mac, port_index, port_name, vlan, seen_at) VALUES (?, ?, ?, ?, ?, ?)")
            .bind(switch_id)
            .bind(&e.mac)
            .bind(e.port_index)
            .bind(&e.port_name)
            .bind(e.vlan)
            .bind(now)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await
}

pub struct NewTrap {
    pub received_at: f64,
    pub source_ip: String,
    pub version: &'static str,
    pub trap_oid: String,
    pub varbinds: Value,
}

pub async fn insert_trap(pool: &SqlitePool, trap: &NewTrap, cap: i64) -> Result<(), sqlx::Error> {
    ensure_tables(pool).await?;
    let device_id: Option<i64> = sqlx::query_scalar("SELECT id FROM snmp_devices WHERE ip = ? ORDER BY id LIMIT 1").bind(&trap.source_ip).fetch_optional(pool).await?;
    sqlx::query("INSERT INTO snmp_traps (received_at, source_ip, version, trap_oid, device_id, varbinds_json) VALUES (?, ?, ?, ?, ?, ?)")
        .bind(trap.received_at)
        .bind(&trap.source_ip)
        .bind(trap.version)
        .bind(&trap.trap_oid)
        .bind(device_id)
        .bind(trap.varbinds.to_string())
        .execute(pool)
        .await?;
    sqlx::query("DELETE FROM snmp_traps WHERE id <= (SELECT MAX(id) FROM snmp_traps) - ?").bind(cap).execute(pool).await?;
    Ok(())
}

pub async fn recent_traps(pool: &SqlitePool, limit: i64) -> Result<Vec<Value>, sqlx::Error> {
    ensure_tables(pool).await?;
    let rows: Vec<(i64, f64, String, String, String, Option<i64>, String)> = sqlx::query_as(
        "SELECT id, received_at, source_ip, version, trap_oid, device_id, varbinds_json FROM snmp_traps ORDER BY id DESC LIMIT ?",
    )
    .bind(limit)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, at, ip, version, oid, device_id, vbs)| {
            json!({ "id": id, "received_at": at, "source_ip": ip, "version": version, "trap_oid": oid,
                    "trap_name": super::trap::trap_name(&oid), "device_id": device_id,
                    "varbinds": serde_json::from_str::<Value>(&vbs).unwrap_or_else(|_| json!([])) })
        })
        .collect())
}
