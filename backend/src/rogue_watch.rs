// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Unauthorized devices in real time (session 7, part D).
//!
//! Every 30-60 s (Admin setting, off by default) the kernel's neighbour table is read:
//! `/proc/net/arp` and `ip -j neigh show` (elsewhere `platform::arp_table`). Nothing is sent on the network. A MAC that no
//! registry knows (inventory and IT assets, access points, exceptions, quarantine, the server
//! agents, the Omnia host and gateway, earlier triage decisions and the rejected registrations)
//! and that the watcher never saw before raises "dispositivo non autorizzato": a threat in the
//! threat centre (which also alerts by e-mail / Telegram / webhook through
//! `notifier` → `alert_channels::dispatch`) and two proposals in the Autopilot log, "register"
//! (`device_triage`'s `register_device`) and "quarantine" (`quarantine_proposal`'s
//! `quarantine_device`). Both wait for a person: nothing is ever blocked or registered by itself.
//!
//! Rules that keep it quiet and bounded:
//! - a MAC must be seen on two reads in a row (the second read comes 15 s after the first);
//! - a MAC alerts once; it alerts again only after it was absent for 7 days;
//! - the first read after the watcher is switched on for the first time learns what is already
//!   there without alerting (listed as "present at start");
//! - randomised (locally administered) MACs are flagged and alert at most a few times an hour,
//!   the rest are recorded without push; multicast / zero MACs are not devices and are skipped;
//! - hard caps on the table read, the in-memory pending map, alerts per cycle and stored rows,
//!   halved or tighter under `Settings.lite`.
//!
//! Vendor (OUI registry) and hostname (last LAN scan) are attacker data: stored cleaned and cut
//! (`device_triage::shown_text`), escaped where shown, never used to decide anything. Decisions
//! use only the MAC, the IP and Omnia's own tables.
//!
//! `OMNIA_ROGUE_WATCH=off` keeps the loop from starting at all (tests, smoke server).

use crate::automation::AutomationLevel;
use crate::automation_log::{self, NewEntry};
use crate::context::AppContext;
use crate::device_triage::{self, normalize_mac, shown_text};
use crate::server_msg::Msg;
use crate::threats::NewThreat;
use crate::util_time::now_secs;
use serde::Serialize;
use serde_json::{json, Value};
use sqlx::SqlitePool;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::process::Stdio;
use std::sync::Mutex;
use std::time::Duration;

pub const ENABLE_ENV: &str = "OMNIA_ROGUE_WATCH";
pub const ENABLED_KEY: &str = "rogue_watch_enabled";
pub const INTERVAL_KEY: &str = "rogue_watch_interval_secs";
pub const BASELINE_KEY: &str = "rogue_watch_baseline_at";
pub const MIN_INTERVAL_SECS: u32 = 30;
pub const MAX_INTERVAL_SECS: u32 = 60;
pub const DEFAULT_INTERVAL_SECS: u32 = 30;
pub const THREAT_TYPE: &str = "UNAUTHORIZED_DEVICE";
/// A MAC that alerted alerts again only after it was absent this long.
pub const REALERT_AFTER_SECS: f64 = 7.0 * 86_400.0;
/// Set in the proposals' details, so the log and the watcher can tell them apart.
pub const SOURCE: &str = "rogue_watch";
const QUARANTINE_REASON: &str = "rogue_device";
const ACTOR: &str = "omnia";
/// A MAC seen once is read again after this delay, so a new device alerts within ~1 minute.
const CONFIRM_DELAY: Duration = Duration::from_secs(15);
/// While switched off, the loop looks at the setting this often (one SQLite read).
const IDLE_POLL: Duration = Duration::from_secs(30);
/// Neighbour table text above this size is cut (read) or skipped (JSON).
const MAX_TABLE_BYTES: usize = 1 << 20;
/// The last LAN scan is read for hostnames only up to this size.
const MAX_SCAN_JSON_BYTES: usize = 2 << 20;
const RANDOMISED_WINDOW_SECS: f64 = 3600.0;
const IP_NEIGH_TIMEOUT: Duration = Duration::from_secs(2);
/// `/proc/net/arp` flag of a complete entry (ATF_COM).
const ATF_COM: u32 = 0x2;
/// `ip neigh` states of a neighbour that answered.
const LIVE_STATES: [&str; 5] = ["REACHABLE", "STALE", "DELAY", "PROBE", "PERMANENT"];

/// Hard limits; `CAPS_LITE` under `OMNIA_PROFILE=lite`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct Caps {
    /// Neighbour entries read per cycle.
    pub neighbours: usize,
    /// Unregistered MACs kept in memory between two reads.
    pub pending: usize,
    /// Rows of `rogue_devices` (oldest `last_seen` removed first).
    pub rows: i64,
    /// New alerts per cycle; the rest wait for the next cycle.
    pub alerts_per_cycle: usize,
    /// Pushed alerts for randomised MACs per hour; the rest are recorded without push.
    pub randomised_per_hour: usize,
}

pub const CAPS: Caps = Caps { neighbours: 4096, pending: 1024, rows: 5000, alerts_per_cycle: 10, randomised_per_hour: 6 };
pub const CAPS_LITE: Caps = Caps { neighbours: 1024, pending: 256, rows: 1000, alerts_per_cycle: 5, randomised_per_hour: 3 };

pub fn caps(lite: bool) -> Caps {
    if lite {
        CAPS_LITE
    } else {
        CAPS
    }
}

pub fn env_enabled() -> bool {
    crate::util_parse::switch_env(ENABLE_ENV, true)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Neighbour {
    pub ip: IpAddr,
    /// Normalised (`AA:BB:CC:DD:EE:FF`).
    pub mac: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MacKind {
    /// A burned-in (globally administered) address.
    Global,
    /// Locally administered: phones and laptops randomise these per network.
    Randomised,
    /// Multicast, broadcast or all-zero: not a device.
    NotADevice,
}

pub fn mac_kind(mac: &str) -> MacKind {
    let Ok(first) = u8::from_str_radix(mac.get(..2).unwrap_or(""), 16) else {
        return MacKind::NotADevice;
    };
    if first & 0x01 != 0 || mac.chars().all(|c| c == '0' || c == ':') {
        MacKind::NotADevice
    } else if first & 0x02 != 0 {
        MacKind::Randomised
    } else {
        MacKind::Global
    }
}

/// `/proc/net/arp` rows that are complete (flag 0x2) and carry a valid MAC.
pub fn parse_proc_arp(text: &str, cap: usize) -> Vec<Neighbour> {
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let parts: Vec<&str> = line.split_whitespace().collect();
            let flags = u32::from_str_radix(parts.get(2)?.trim_start_matches("0x"), 16).ok()?;
            if flags & ATF_COM == 0 {
                return None;
            }
            Some(Neighbour { ip: parts[0].parse().ok()?, mac: normalize_mac(parts.get(3)?)? })
        })
        .take(cap)
        .collect()
}

/// `ip -j neigh show` entries in a live state with a valid MAC (IPv4 and IPv6).
pub fn parse_ip_neigh_json(text: &str, cap: usize) -> Vec<Neighbour> {
    if text.len() > MAX_TABLE_BYTES {
        return Vec::new();
    }
    let Ok(Value::Array(items)) = serde_json::from_str::<Value>(text) else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|n| {
            let live = n["state"].as_array()?.iter().any(|s| s.as_str().is_some_and(|s| LIVE_STATES.contains(&s)));
            if !live {
                return None;
            }
            Some(Neighbour { ip: n["dst"].as_str()?.parse().ok()?, mac: normalize_mac(n["lladdr"].as_str()?)? })
        })
        .take(cap)
        .collect()
}

/// One entry per MAC (first-seen order), its IPv4 address preferred; non-device MACs dropped.
pub fn merge(entries: impl IntoIterator<Item = Neighbour>, cap: usize) -> Vec<Neighbour> {
    let mut out: Vec<Neighbour> = Vec::new();
    let mut index: HashMap<String, usize> = HashMap::new();
    for n in entries {
        if mac_kind(&n.mac) == MacKind::NotADevice {
            continue;
        }
        match index.get(&n.mac) {
            Some(&at) => {
                if out[at].ip.is_ipv6() && n.ip.is_ipv4() {
                    out[at].ip = n.ip;
                }
            }
            None if out.len() < cap => {
                index.insert(n.mac.clone(), out.len());
                out.push(n);
            }
            None => {}
        }
    }
    out
}

fn cut(mut text: String) -> String {
    if text.len() > MAX_TABLE_BYTES {
        let mut end = MAX_TABLE_BYTES;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    text
}

async fn ip_neigh_json() -> Option<String> {
    let child = tokio::process::Command::new("ip")
        .args(["-j", "neigh", "show"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .ok()?;
    match tokio::time::timeout(IP_NEIGH_TIMEOUT, child.wait_with_output()).await {
        Ok(Ok(out)) if out.stdout.len() <= MAX_TABLE_BYTES => Some(String::from_utf8_lossy(&out.stdout).into_owned()),
        _ => None,
    }
}

/// Reads the neighbour table. With `OMNIA_ARP_TABLE_FILE` set (tests, diagnostics) only that
/// file (the `/proc/net/arp` format) is read and `ip` is not run.
/// Without Linux's `/proc` and `ip`, the platform neighbour table (IPv4) is read instead.
pub async fn read_neighbours(cap: usize) -> Vec<Neighbour> {
    let stub = std::env::var_os(crate::net_probe::ARP_TABLE_FILE_ENV);
    if stub.is_none() && !cfg!(target_os = "linux") {
        let entries = tokio::task::spawn_blocking(crate::platform::arp_table).await.unwrap_or_default();
        let all = entries.into_iter().filter_map(|e| Some(Neighbour { ip: IpAddr::V4(e.ip), mac: normalize_mac(&e.mac)? }));
        return merge(all.take(cap).collect::<Vec<_>>(), cap);
    }
    let path = stub.clone().unwrap_or_else(|| "/proc/net/arp".into());
    let text = tokio::task::spawn_blocking(move || std::fs::read_to_string(path).map(cut).unwrap_or_default()).await.unwrap_or_default();
    let mut all = parse_proc_arp(&text, cap);
    if stub.is_none() {
        if let Some(json) = ip_neigh_json().await {
            all.extend(parse_ip_neigh_json(&json, cap));
        }
    }
    merge(all, cap)
}

/// MACs and IPs Omnia already knows; a neighbour matching either is never a rogue device.
#[derive(Debug, Default, Clone)]
pub struct Known {
    pub macs: HashSet<String>,
    pub ips: HashSet<String>,
}

impl Known {
    pub fn knows(&self, n: &Neighbour) -> bool {
        self.macs.contains(&n.mac) || self.ips.contains(&n.ip.to_string())
    }
}

fn clean_mac(raw: &str) -> String {
    raw.trim().to_uppercase().replace('-', ":")
}

async fn table_exists(pool: &SqlitePool, table: &str) -> Result<bool, sqlx::Error> {
    let found: Option<i64> = sqlx::query_scalar("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?").bind(table).fetch_optional(pool).await?;
    Ok(found.is_some())
}

async fn texts(pool: &SqlitePool, sql: &str) -> Result<Vec<String>, sqlx::Error> {
    let rows: Vec<Option<String>> = sqlx::query_scalar(sql).fetch_all(pool).await?;
    Ok(rows.into_iter().flatten().filter(|v| !v.trim().is_empty()).collect())
}

/// Every registry, read once per cycle. An unreadable inventory fails the cycle (it would make
/// every device look unknown); tables a fresh install may not have yet count as empty.
pub async fn load_known(ctx: &AppContext) -> Result<Known, sqlx::Error> {
    let pool = &ctx.pool;
    let host = ctx.threats.host_identity().await;
    let mut known = Known { macs: host.local_macs.iter().map(|m| clean_mac(m)).collect(), ips: host.local_ips.clone() };
    known.ips.insert(host.gateway_ip.clone());
    known.macs.extend(host.gateway_mac.as_deref().map(clean_mac));
    known.macs.extend(texts(pool, "SELECT MAC_Address FROM Asset_Hardware").await?.iter().map(|m| clean_mac(m)));
    known.macs.extend(texts(pool, "SELECT MAC_Address FROM Network_Exceptions").await?.iter().map(|m| clean_mac(m)));
    known.ips.extend(texts(pool, "SELECT IP_Address FROM Network_Exceptions").await?.iter().map(|ip| ip.trim().to_string()));
    for (table, sql) in [("Access_Points", "SELECT MAC_AP FROM Access_Points"), ("Quarantined_Devices", "SELECT mac_address FROM Quarantined_Devices")] {
        if table_exists(pool, table).await? {
            known.macs.extend(texts(pool, sql).await?.iter().map(|m| clean_mac(m)));
        }
    }
    if table_exists(pool, "automation_log").await? {
        // a triage proposal from a LAN scan, or any decision a person took on a registration
        // (rejected = the rejected-registration list); only the watcher's own open or lapsed
        // proposals do not count, so a device that comes back after a long absence alerts again
        let sql = format!(
            "SELECT DISTINCT target FROM automation_log WHERE activity = '{}' AND action = '{}' \
             AND (COALESCE(json_extract(details_json, '$.source'), '') != '{SOURCE}' OR status IN ('rejected', 'confirmed', 'done', 'undone'))",
            device_triage::ACTIVITY,
            device_triage::ACTION
        );
        known.macs.extend(texts(pool, &sql).await?.iter().map(|m| clean_mac(m)));
    }
    known.ips.extend(crate::server_monitor_routes::agent_ips());
    Ok(known)
}

/// Unregistered MACs present on the last read. A MAC is confirmed when it is present on two
/// reads in a row; one missing read starts it over.
#[derive(Debug, Default)]
pub struct Debouncer {
    pending: HashMap<String, f64>,
}

impl Debouncer {
    /// Returns the MACs of `present` that were already present on the previous read. At most
    /// `cap` MACs are remembered (the ones beyond it are seen again on the next read).
    pub fn observe(&mut self, present: &[String], now: f64, cap: usize) -> Vec<String> {
        let confirmed: Vec<String> = present.iter().filter(|m| self.pending.contains_key(*m)).cloned().collect();
        let mut next = HashMap::with_capacity(present.len().min(cap));
        for mac in present.iter().take(cap) {
            next.insert(mac.clone(), self.pending.get(mac).copied().unwrap_or(now));
        }
        self.pending = next;
        confirmed
    }

    pub fn clear(&mut self) {
        self.pending.clear();
    }

    pub fn len(&self) -> usize {
        self.pending.len()
    }

    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }
}

/// Pushed alerts for randomised MACs in the last hour.
#[derive(Debug, Default)]
pub struct RateLimit {
    times: VecDeque<f64>,
}

impl RateLimit {
    pub fn take(&mut self, now: f64, per_hour: usize) -> bool {
        while self.times.front().is_some_and(|t| now - t >= RANDOMISED_WINDOW_SECS) {
            self.times.pop_front();
        }
        if self.times.len() >= per_hour {
            return false;
        }
        self.times.push_back(now);
        true
    }
}

/// What the loop keeps between cycles (bounded by `Caps.pending`).
#[derive(Debug, Default)]
pub struct Watcher {
    pub debouncer: Debouncer,
    pub randomised: RateLimit,
    /// MACs seen for the first time on the last read: the next read comes sooner.
    pub fresh: usize,
}

/// A stored row as the decision needs it.
#[derive(Debug, Clone, PartialEq)]
pub struct Seen {
    pub status: String,
    pub alerted_at: Option<f64>,
    pub last_seen: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Alert,
    Touch,
}

/// The fixed rule: a MAC without a row, or whose alert was re-armed, alerts; an ignored or
/// "present at start" MAC never does.
pub fn verdict(row: Option<&Seen>) -> Verdict {
    match row {
        None => Verdict::Alert,
        Some(r) if r.status == "new" && r.alerted_at.is_none() => Verdict::Alert,
        Some(_) => Verdict::Touch,
    }
}

/// Whether a row that alerted is re-armed: the MAC is back after `REALERT_AFTER_SECS` away.
pub fn rearm(row: &Seen, now: f64) -> bool {
    row.status == "new" && row.alerted_at.is_some() && now - row.last_seen >= REALERT_AFTER_SECS
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct CycleReport {
    pub at: f64,
    pub neighbours: usize,
    pub unregistered: usize,
    pub alerted: usize,
    pub deferred: usize,
    pub baseline: bool,
}

static LAST_CYCLE: Mutex<Option<CycleReport>> = Mutex::new(None);

pub fn last_cycle() -> Option<CycleReport> {
    LAST_CYCLE.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

pub async fn ensure_table(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS rogue_devices (mac TEXT PRIMARY KEY, ip TEXT NOT NULL, vendor TEXT NOT NULL DEFAULT '', \
         hostname TEXT NOT NULL DEFAULT '', risk TEXT NOT NULL DEFAULT 'unknown', randomised INTEGER NOT NULL DEFAULT 0, \
         first_seen REAL NOT NULL, last_seen REAL NOT NULL, alerted_at REAL, alert_count INTEGER NOT NULL DEFAULT 0, \
         status TEXT NOT NULL DEFAULT 'new', muted INTEGER NOT NULL DEFAULT 0, threat_id INTEGER, switch_port TEXT, \
         register_entry INTEGER, quarantine_entry INTEGER, ignored_by TEXT, ignored_at REAL);",
    )
    .execute(pool)
    .await?;
    sqlx::query("CREATE INDEX IF NOT EXISTS idx_rogue_devices_last_seen ON rogue_devices (last_seen);").execute(pool).await?;
    Ok(())
}

async fn setting(pool: &SqlitePool, key: &str) -> Option<String> {
    sqlx::query_scalar("SELECT value FROM system_settings WHERE key = ?").bind(key).fetch_optional(pool).await.ok().flatten()
}

pub async fn store_setting(pool: &SqlitePool, key: &str, value: &str) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO system_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
        .bind(key)
        .bind(value)
        .execute(pool)
        .await
        .map(|_| ())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Config {
    pub enabled: bool,
    pub interval_secs: u32,
}

pub async fn config(ctx: &AppContext) -> Config {
    let enabled = setting(&ctx.pool, ENABLED_KEY).await.is_some_and(|v| v.trim() == "true");
    let interval_secs = crate::digest_schedule::int_setting(ctx, INTERVAL_KEY, DEFAULT_INTERVAL_SECS, MIN_INTERVAL_SECS, MAX_INTERVAL_SECS).await;
    Config { enabled, interval_secs }
}

pub async fn baseline_at(pool: &SqlitePool) -> Option<f64> {
    setting(pool, BASELINE_KEY).await.and_then(|v| v.trim().parse().ok())
}

async fn rows(pool: &SqlitePool) -> Result<HashMap<String, Seen>, sqlx::Error> {
    let rows: Vec<(String, String, Option<f64>, f64)> = sqlx::query_as("SELECT mac, status, alerted_at, last_seen FROM rogue_devices").fetch_all(pool).await?;
    Ok(rows.into_iter().map(|(mac, status, alerted_at, last_seen)| (mac, Seen { status, alerted_at, last_seen })).collect())
}

async fn touch(pool: &SqlitePool, n: &Neighbour, now: f64, rearmed: bool) -> Result<(), sqlx::Error> {
    let sql = if rearmed {
        "UPDATE rogue_devices SET ip = ?, last_seen = ?, alerted_at = NULL WHERE mac = ?"
    } else {
        "UPDATE rogue_devices SET ip = ?, last_seen = ? WHERE mac = ?"
    };
    sqlx::query(sql).bind(n.ip.to_string()).bind(now).bind(&n.mac).execute(pool).await.map(|_| ())
}

async fn insert_baseline(pool: &SqlitePool, n: &Neighbour, vendor: &str, now: f64) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO rogue_devices (mac, ip, vendor, randomised, first_seen, last_seen, status) VALUES (?, ?, ?, ?, ?, ?, 'baseline') \
         ON CONFLICT(mac) DO UPDATE SET ip = excluded.ip, last_seen = excluded.last_seen",
    )
    .bind(&n.mac)
    .bind(n.ip.to_string())
    .bind(vendor)
    .bind(mac_kind(&n.mac) == MacKind::Randomised)
    .bind(now)
    .bind(now)
    .execute(pool)
    .await
    .map(|_| ())
}

async fn enforce_row_cap(pool: &SqlitePool, cap: i64) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM rogue_devices WHERE mac IN (SELECT mac FROM rogue_devices ORDER BY last_seen DESC LIMIT -1 OFFSET ?)")
        .bind(cap)
        .execute(pool)
        .await
        .map(|_| ())
}

/// One look at the table: what is unregistered, what is confirmed, what alerts.
pub async fn run_cycle(ctx: &AppContext, watcher: &mut Watcher, neighbours: Vec<Neighbour>, now: f64) -> Result<CycleReport, sqlx::Error> {
    let caps = caps(ctx.settings.lite);
    let pool = &ctx.pool;
    ensure_table(pool).await?;
    let known = load_known(ctx).await?;
    let unregistered: Vec<&Neighbour> = neighbours.iter().filter(|n| !known.knows(n)).collect();
    let mut report = CycleReport { at: now, neighbours: neighbours.len(), unregistered: unregistered.len(), ..CycleReport::default() };
    if baseline_at(pool).await.is_none() {
        for n in &unregistered {
            insert_baseline(pool, n, &shown_text(&ctx.threats.resolve_vendor(&n.mac).await), now).await?;
        }
        store_setting(pool, BASELINE_KEY, &now.to_string()).await?;
        watcher.debouncer.clear();
        report.baseline = true;
        enforce_row_cap(pool, caps.rows).await?;
        return Ok(report);
    }
    let macs: Vec<String> = unregistered.iter().map(|n| n.mac.clone()).collect();
    let confirmed: HashSet<String> = watcher.debouncer.observe(&macs, now, caps.pending).into_iter().collect();
    watcher.fresh = watcher.debouncer.len().saturating_sub(confirmed.len());
    let stored = rows(pool).await?;
    for n in unregistered {
        let row = stored.get(&n.mac);
        let rearmed = row.is_some_and(|r| rearm(r, now));
        let effective = row.map(|r| Seen { alerted_at: if rearmed { None } else { r.alerted_at }, ..r.clone() });
        let alerts = confirmed.contains(&n.mac) && verdict(effective.as_ref()) == Verdict::Alert;
        if alerts && report.alerted < caps.alerts_per_cycle {
            alert(ctx, watcher, n, now, caps).await?;
            report.alerted += 1;
        } else {
            if alerts {
                report.deferred += 1;
            }
            if row.is_some() {
                touch(pool, n, now, rearmed).await?;
            }
        }
    }
    enforce_row_cap(pool, caps.rows).await?;
    Ok(report)
}

/// The hostname the last LAN scan saw for `mac` (attacker data: cleaned, shown only).
async fn last_scan_hostname(pool: &SqlitePool, mac: &str) -> String {
    let json: Option<String> = sqlx::query_scalar("SELECT devices_json FROM lan_scan_history ORDER BY id DESC LIMIT 1").fetch_optional(pool).await.ok().flatten();
    let Some(json) = json.filter(|j| j.len() <= MAX_SCAN_JSON_BYTES) else {
        return String::new();
    };
    let devices: Vec<Value> = serde_json::from_str(&json).unwrap_or_default();
    devices
        .iter()
        .find(|d| d["mac_address"].as_str().and_then(normalize_mac).as_deref() == Some(mac))
        .and_then(|d| d["hostname"].as_str())
        .map(shown_text)
        .unwrap_or_default()
}

/// The switch and port the MAC is behind, as "switch / port" (attacker data: the caller cleans it).
async fn switch_port_of(pool: &SqlitePool, mac: &str) -> Option<String> {
    crate::snmp::switch_port_of(pool, mac)
        .await
        .map(|p| format!("{} / {}", p.switch_name, p.port_name))
}

/// A phone or tablet with a private (randomised) Wi-Fi address is LOW: iOS and Android use one
/// by default. It stays HIGH when the device is risky for more than its MAC (an IP of another
/// registered device, a quarantined MAC). Other devices: HIGH when suspicious, else MEDIUM.
fn severity(risk: &str, randomised: bool, risky_beyond_mac: bool) -> &'static str {
    match (randomised, risky_beyond_mac, risk) {
        (true, true, _) => "HIGH",
        (true, false, _) => "LOW",
        (false, _, "suspicious") => "HIGH",
        _ => "MEDIUM",
    }
}

/// The details text (stored as before, Italian like the other detectors) and its code.
fn details(n: &Neighbour, vendor: &str, port: Option<&str>, randomised: bool) -> (String, Msg) {
    let place = port.map(|p| format!(", porta switch {p}")).unwrap_or_default();
    let flag = if randomised { " MAC casuale (amministrato localmente)." } else { "" };
    let text = format!("Dispositivo non autorizzato in rete: IP {}, MAC {}, produttore {vendor}{place}.{flag}", n.ip, n.mac);
    // two literal codes: the locale test finds every code the server sends by its literal
    let msg = (if randomised { Msg::new("rogue.private_address_device") } else { Msg::new("rogue.unauthorized_device") })
        .with("ip", n.ip.to_string())
        .with("mac", n.mac.as_str())
        .with("vendor", vendor)
        .with("port", port.map_or_else(|| Msg::new("rogue.port_unknown").to_value(), Value::from))
        .with("randomised", randomised);
    (text, msg)
}

/// The threat (which alerts), the two proposals and the row of a confirmed rogue device.
async fn alert(ctx: &AppContext, watcher: &mut Watcher, n: &Neighbour, now: f64, caps: Caps) -> Result<(), sqlx::Error> {
    let pool = &ctx.pool;
    let randomised = mac_kind(&n.mac) == MacKind::Randomised;
    let vendor = shown_text(&ctx.threats.resolve_vendor(&n.mac).await);
    let hostname = last_scan_hostname(pool, &n.mac).await;
    let port = switch_port_of(pool, &n.mac).await.map(|p| shown_text(&p));
    let muted = randomised && !watcher.randomised.take(now, caps.randomised_per_hour);
    let device = json!({ "mac_address": n.mac, "ip_address": n.ip.to_string(), "hostname": hostname, "open_services": {} });
    // IPv4 only: the register and quarantine actions take an IPv4 address
    let triaged = device_triage::triage(ctx, &device, None, AutomationLevel::Confirm).await;
    let risk = triaged.as_ref().map_or(if randomised { "suspicious" } else { "unknown" }, |(r, _)| r.as_str());
    let (text, msg) = details(n, &vendor, port.as_deref(), randomised);
    let risky = randomised && device_triage::risky_beyond_mac(ctx, &n.ip.to_string(), &n.mac).await;
    let threat = ctx
        .threats
        .record_threat(NewThreat {
            threat_type: THREAT_TYPE.into(),
            source_ip: n.ip.to_string(),
            source_mac: Some(n.mac.clone()),
            details: text,
            details_msg: Some(msg),
            severity: severity(risk, randomised, risky).into(),
            switch_port: port.clone(),
            hostname: Some(hostname.clone()).filter(|h| !h.is_empty()),
            broadcast: muted.then_some(false),
            ..Default::default()
        })
        .await?;
    let register_entry = match triaged {
        Some((_, mut entry)) => {
            entry.details["source"] = json!(SOURCE);
            Some(automation_log::record(ctx, entry).await?)
        }
        None => None,
    };
    let threat_id = threat.id.filter(|_| threat.status == "active");
    let quarantine_entry = match threat_id {
        Some(id) => propose_quarantine(ctx, id, n, &vendor, &hostname).await?,
        None => None,
    };
    sqlx::query(
        "INSERT INTO rogue_devices (mac, ip, vendor, hostname, risk, randomised, first_seen, last_seen, alerted_at, alert_count, status, muted, \
         threat_id, switch_port, register_entry, quarantine_entry) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 'new', ?, ?, ?, ?, ?) \
         ON CONFLICT(mac) DO UPDATE SET ip = excluded.ip, vendor = excluded.vendor, hostname = excluded.hostname, risk = excluded.risk, \
         last_seen = excluded.last_seen, alerted_at = excluded.alerted_at, alert_count = alert_count + 1, muted = excluded.muted, \
         threat_id = excluded.threat_id, switch_port = excluded.switch_port, \
         register_entry = COALESCE(excluded.register_entry, register_entry), quarantine_entry = COALESCE(excluded.quarantine_entry, quarantine_entry)",
    )
    .bind(&n.mac)
    .bind(n.ip.to_string())
    .bind(&vendor)
    .bind(&hostname)
    .bind(risk)
    .bind(randomised)
    .bind(now)
    .bind(now)
    .bind(now)
    .bind(muted)
    .bind(threat_id)
    .bind(&port)
    .bind(register_entry)
    .bind(quarantine_entry)
    .execute(pool)
    .await?;
    tracing::warn!("unauthorized device on the LAN: {} ({}), risk {risk}{}", n.mac, n.ip, if muted { ", alert not pushed (randomised MAC cap)" } else { "" });
    Ok(())
}

/// A `quarantine_device` proposal for an active threat, waiting for a person (the handler checks
/// the refusals again on confirm). `None` when one is open or was rejected in the last 30 days.
pub async fn propose_quarantine(ctx: &AppContext, threat_id: i64, n: &Neighbour, vendor: &str, hostname: &str) -> Result<Option<i64>, sqlx::Error> {
    use crate::quarantine_proposal::{valid_ip, ACTION, ACTIVITY};
    let Some(ip) = valid_ip(&n.ip.to_string()).map(|ip| ip.to_string()) else {
        return Ok(None);
    };
    if automation_log::has_open(ctx, ACTIVITY, ACTION, &ip).await || automation_log::recently_rejected(ctx, ACTIVITY, ACTION, &ip, 30).await {
        return Ok(None);
    }
    let entry = NewEntry {
        activity: ACTIVITY.into(),
        action: ACTION.into(),
        target: ip.clone(),
        level: AutomationLevel::Confirm.as_str().into(),
        status: "awaiting_confirmation".into(),
        reason: QUARANTINE_REASON.into(),
        actor: ACTOR.into(),
        details: json!({
            "threat_id": threat_id, "threat_type": THREAT_TYPE, "ip": ip, "mac": n.mac,
            "hostname": hostname, "vendor": vendor, "source": SOURCE,
        }),
        undo: None,
    };
    automation_log::record(ctx, entry).await.map(Some)
}

/// The background loop: costs one SQLite read every 30 s while switched off.
pub async fn run_loop(ctx: AppContext) {
    let mut watcher = Watcher::default();
    loop {
        let cfg = config(&ctx).await;
        if !cfg.enabled {
            watcher.debouncer.clear();
            tokio::time::sleep(IDLE_POLL).await;
            continue;
        }
        let neighbours = read_neighbours(caps(ctx.settings.lite).neighbours).await;
        match run_cycle(&ctx, &mut watcher, neighbours, now_secs()).await {
            Ok(report) => *LAST_CYCLE.lock().unwrap_or_else(|e| e.into_inner()) = Some(report),
            Err(e) => tracing::warn!("rogue watch cycle failed: {e}"),
        }
        let wait = if watcher.fresh > 0 { CONFIRM_DELAY } else { Duration::from_secs(cfg.interval_secs.into()) };
        tokio::time::sleep(wait).await;
    }
}

/// Starts the loop unless `OMNIA_ROGUE_WATCH=off`.
pub fn spawn(ctx: AppContext) {
    if !env_enabled() {
        tracing::info!("Rogue device watch off ({ENABLE_ENV}=off)");
        return;
    }
    tokio::spawn(run_loop(ctx));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nb(ip: &str, mac: &str) -> Neighbour {
        Neighbour { ip: ip.parse().unwrap(), mac: mac.into() }
    }

    const PROC_ARP: &str = "IP address       HW type     Flags       HW address            Mask     Device\n\
        192.168.1.1      0x1         0x2         aa:bb:cc:00:00:01     *        eth0\n\
        192.168.1.20     0x1         0x2         00:1b:63:11:22:33     *        eth0\n\
        192.168.1.21     0x1         0x0         00:00:00:00:00:00     *        eth0\n\
        192.168.1.22     0x1         0x6         02:1b:63:44:55:66     *        eth0\n\
        not-an-ip        0x1         0x2         00:1b:63:77:88:99     *        eth0\n\
        192.168.1.23     0x1         0x2         <script>              *        eth0\n";

    #[test]
    fn proc_arp_keeps_complete_entries_with_a_valid_mac() {
        let got = parse_proc_arp(PROC_ARP, 100);
        assert_eq!(got, vec![nb("192.168.1.1", "AA:BB:CC:00:00:01"), nb("192.168.1.20", "00:1B:63:11:22:33"), nb("192.168.1.22", "02:1B:63:44:55:66")]);
        assert_eq!(parse_proc_arp(PROC_ARP, 1).len(), 1, "capped");
        assert!(parse_proc_arp("", 10).is_empty());
    }

    #[test]
    fn ip_neigh_json_keeps_live_entries() {
        let json = r#"[
            {"dst":"192.168.1.30","dev":"eth0","lladdr":"00:1b:63:aa:bb:cc","state":["REACHABLE"]},
            {"dst":"192.168.1.31","dev":"eth0","state":["FAILED"]},
            {"dst":"192.168.1.32","dev":"eth0","lladdr":"00:1b:63:aa:bb:cd","state":["INCOMPLETE"]},
            {"dst":"fe80::1","dev":"eth0","lladdr":"00:1b:63:aa:bb:ce","router":null,"state":["STALE"]},
            {"dst":"192.168.1.33","dev":"eth0","lladdr":"zz","state":["STALE"]}
        ]"#;
        assert_eq!(parse_ip_neigh_json(json, 100), vec![nb("192.168.1.30", "00:1B:63:AA:BB:CC"), nb("fe80::1", "00:1B:63:AA:BB:CE")]);
        assert!(parse_ip_neigh_json("not json", 100).is_empty());
        assert!(parse_ip_neigh_json(&" ".repeat(MAX_TABLE_BYTES + 1), 100).is_empty());
    }

    #[test]
    fn mac_kinds() {
        assert_eq!(mac_kind("00:1B:63:11:22:33"), MacKind::Global);
        assert_eq!(mac_kind("DA:A1:19:00:00:01"), MacKind::Randomised);
        assert_eq!(mac_kind("02:00:00:00:00:01"), MacKind::Randomised);
        for not_a_device in ["01:00:5E:00:00:01", "FF:FF:FF:FF:FF:FF", "00:00:00:00:00:00", "33:33:00:00:00:01", ""] {
            assert_eq!(mac_kind(not_a_device), MacKind::NotADevice, "{not_a_device}");
        }
    }

    #[test]
    fn merge_prefers_ipv4_and_drops_non_devices() {
        let merged = merge(
            vec![nb("fe80::5", "00:1B:63:11:22:33"), nb("192.168.1.20", "00:1B:63:11:22:33"), nb("192.168.1.40", "01:00:5E:00:00:01"), nb("192.168.1.41", "00:1B:63:11:22:44")],
            10,
        );
        assert_eq!(merged, vec![nb("192.168.1.20", "00:1B:63:11:22:33"), nb("192.168.1.41", "00:1B:63:11:22:44")]);
        assert_eq!(merge(vec![nb("10.0.0.1", "00:1B:63:00:00:01"), nb("10.0.0.2", "00:1B:63:00:00:02")], 1).len(), 1);
    }

    #[test]
    fn known_by_mac_or_ip() {
        let known = Known { macs: HashSet::from(["00:1B:63:11:22:33".to_string()]), ips: HashSet::from(["192.168.1.9".to_string()]) };
        assert!(known.knows(&nb("10.0.0.1", "00:1B:63:11:22:33")));
        assert!(known.knows(&nb("192.168.1.9", "00:1B:63:99:99:99")));
        assert!(!known.knows(&nb("192.168.1.10", "00:1B:63:99:99:99")));
    }

    #[test]
    fn a_mac_is_confirmed_on_the_second_read_in_a_row() {
        let mut d = Debouncer::default();
        let a = "00:1B:63:00:00:0A".to_string();
        let b = "00:1B:63:00:00:0B".to_string();
        assert!(d.observe(&[a.clone()], 0.0, 10).is_empty());
        assert_eq!(d.observe(&[a.clone(), b.clone()], 15.0, 10), vec![a.clone()]);
        // b missing once: it starts over
        assert!(d.observe(&[a.clone()], 45.0, 10) == vec![a.clone()]);
        assert!(d.observe(&[b.clone()], 75.0, 10).is_empty());
        assert_eq!(d.observe(&[b.clone()], 90.0, 10), vec![b]);
    }

    #[test]
    fn the_pending_map_is_capped() {
        let mut d = Debouncer::default();
        let macs: Vec<String> = (0..50).map(|i| format!("00:1B:63:00:00:{i:02X}")).collect();
        d.observe(&macs, 0.0, 8);
        assert_eq!(d.len(), 8);
    }

    #[test]
    fn verdict_and_rearm_follow_the_fixed_rules() {
        let row = |status: &str, alerted: Option<f64>, last: f64| Seen { status: status.into(), alerted_at: alerted, last_seen: last };
        assert_eq!(verdict(None), Verdict::Alert);
        assert_eq!(verdict(Some(&row("new", None, 0.0))), Verdict::Alert);
        assert_eq!(verdict(Some(&row("new", Some(1.0), 0.0))), Verdict::Touch);
        assert_eq!(verdict(Some(&row("ignored", None, 0.0))), Verdict::Touch);
        assert_eq!(verdict(Some(&row("baseline", None, 0.0))), Verdict::Touch);
        assert!(!rearm(&row("new", Some(1.0), 100.0), 100.0 + REALERT_AFTER_SECS - 1.0));
        assert!(rearm(&row("new", Some(1.0), 100.0), 100.0 + REALERT_AFTER_SECS));
        assert!(!rearm(&row("ignored", Some(1.0), 100.0), 100.0 + REALERT_AFTER_SECS * 2.0));
        assert!(!rearm(&row("baseline", None, 100.0), 100.0 + REALERT_AFTER_SECS * 2.0));
    }

    #[test]
    fn randomised_alerts_are_rate_limited_per_hour() {
        let mut r = RateLimit::default();
        assert!(r.take(0.0, 2));
        assert!(r.take(10.0, 2));
        assert!(!r.take(20.0, 2));
        assert!(r.take(RANDOMISED_WINDOW_SECS + 1.0, 2));
    }

    #[test]
    fn lite_caps_are_at_most_half() {
        assert!(CAPS_LITE.neighbours * 2 <= CAPS.neighbours);
        assert!(CAPS_LITE.pending * 2 <= CAPS.pending);
        assert!(CAPS_LITE.rows * 2 <= CAPS.rows);
        assert!(CAPS_LITE.alerts_per_cycle * 2 <= CAPS.alerts_per_cycle);
        assert!(CAPS_LITE.randomised_per_hour * 2 <= CAPS.randomised_per_hour);
        assert_eq!(caps(true), CAPS_LITE);
    }

    #[test]
    fn details_carry_the_fixed_code_and_the_data() {
        let (text, msg) = details(&nb("192.168.1.50", "00:1B:63:11:22:33"), "Apple", None, false);
        assert!(text.starts_with("Dispositivo non autorizzato"));
        assert_eq!(msg.code, "rogue.unauthorized_device");
        assert_eq!(msg.params["port"]["code"], "rogue.port_unknown");
        let (_, msg) = details(&nb("192.168.1.50", "02:1B:63:11:22:33"), "x", Some("sw1 / Gi0/7"), true);
        assert_eq!(msg.params["port"], "sw1 / Gi0/7");
        assert_eq!(msg.code, "rogue.private_address_device");
        assert_eq!(msg.params["randomised"], true);
    }

    #[test]
    fn a_phone_with_a_private_address_is_low_unless_risky_for_more() {
        assert_eq!(severity("suspicious", true, false), "LOW");
        assert_eq!(severity("suspicious", true, true), "HIGH");
        assert_eq!(severity("suspicious", false, false), "HIGH");
        assert_eq!(severity("unknown", false, false), "MEDIUM");
        assert_eq!(severity("low", false, false), "MEDIUM");
    }
}
