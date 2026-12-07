// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Gentle identification (session 19e, part D): opt-in per medical range, never inside an
//! industrial range. At most one DICOM C-ECHO (`dicom::echo`) per host per day, only to hosts whose
//! DICOM port (104 or 11112) was
//! - seen open in the flows (the host answered from that port, `note_flow_servers`), or
//! - announced: a biomedical card network card with that service port, or an mDNS `_dicom`
//!   service (port 104, the registered one, since the stored mDNS answer has no port);
//!
//! one host at a time, `HOST_GAP` apart, `dicom::TIMEOUT` each, `MAX_HOSTS_PER_RUN` per hourly run.
//! A host is claimed in `dicom_gentle_log` before the connection, so a crash or a second run
//! cannot contact it again within the day. A host with no known MAC is not contacted (the evidence
//! store is keyed by MAC).
//!
//! The answer is evidence for the classifier: `iot_observations` rows of source `dicom`
//! (`iot::evidence::DICOM`) with keys `verification`, `ae_title`, `implementation_class_uid` and
//! `implementation_version`, cleaned and capped by `iot::db::record_observation`.
//!
//! Tables (created on first use): `dicom_gentle_seen (ip, port, seen_at)` and
//! `dicom_gentle_log (ip, last_at, result)`.

use super::{dicom, load, SensitiveNets, HOST_GAP};
use crate::context::AppContext;
use crate::iot::evidence;
use sqlx::SqlitePool;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

pub const DICOM_PORTS: [u16; 2] = [104, 11112];
/// The smallest time between two verifications of one host.
pub const PER_HOST_HOURS: i64 = 24;
const MAX_HOSTS_PER_RUN: usize = 64;
const TICK: Duration = Duration::from_secs(3600);
const FIRST_DELAY: Duration = Duration::from_secs(600);
/// Rows of `dicom_gentle_seen` kept, and for how long.
const MAX_SEEN_ROWS: i64 = 4096;
const SEEN_DAYS: i64 = 30;

const SCHEMA: [&str; 2] = [
    "CREATE TABLE IF NOT EXISTS dicom_gentle_seen (ip TEXT NOT NULL, port INTEGER NOT NULL, seen_at INTEGER NOT NULL, PRIMARY KEY (ip, port))",
    "CREATE TABLE IF NOT EXISTS dicom_gentle_log (ip TEXT PRIMARY KEY, last_at INTEGER NOT NULL, result TEXT NOT NULL DEFAULT '')",
];

static RUNNING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn ensure_schema(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    for statement in SCHEMA {
        sqlx::query(statement).execute(pool).await?;
    }
    Ok(())
}

async fn table_exists(pool: &SqlitePool, name: &str) -> bool {
    sqlx::query_scalar::<_, i64>("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?")
        .bind(name)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten()
        .is_some()
}

fn now_secs() -> i64 {
    chrono::Utc::now().timestamp()
}

/// The rate limit: a host is due when it was never verified, or last verified at least
/// `PER_HOST_HOURS` ago. A last time in the future (the clock went back) is not due.
pub fn due(last_at: Option<i64>, now: i64) -> bool {
    last_at.map_or(true, |t| now - t >= PER_HOST_HOURS * 3600)
}

/// Remembers the hosts the flows saw answering from a DICOM port, only inside medical ranges with
/// the gentle identification on (nothing is kept otherwise).
pub async fn note_flow_servers(pool: &SqlitePool, servers: &[(IpAddr, u16)]) -> Result<(), sqlx::Error> {
    if servers.is_empty() {
        return Ok(());
    }
    let nets = load(pool).await;
    let kept: Vec<(String, u16)> = servers
        .iter()
        .filter(|(ip, port)| ip.is_ipv4() && DICOM_PORTS.contains(port))
        .map(|(ip, port)| (ip.to_string(), *port))
        .filter(|(ip, _)| nets.gentle_identification(ip))
        .collect();
    if kept.is_empty() {
        return Ok(());
    }
    ensure_schema(pool).await?;
    let now = now_secs();
    for (ip, port) in kept {
        sqlx::query("INSERT INTO dicom_gentle_seen (ip, port, seen_at) VALUES (?, ?, ?) ON CONFLICT (ip, port) DO UPDATE SET seen_at = excluded.seen_at")
            .bind(ip)
            .bind(port)
            .bind(now)
            .execute(pool)
            .await?;
    }
    sqlx::query("DELETE FROM dicom_gentle_seen WHERE seen_at < ?").bind(now - SEEN_DAYS * 86_400).execute(pool).await?;
    sqlx::query("DELETE FROM dicom_gentle_seen WHERE rowid NOT IN (SELECT rowid FROM dicom_gentle_seen ORDER BY seen_at DESC LIMIT ?)")
        .bind(MAX_SEEN_ROWS)
        .execute(pool)
        .await?;
    Ok(())
}

/// A host the gentle identification may verify.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidate {
    pub ip: Ipv4Addr,
    pub port: u16,
    pub mac: Option<String>,
}

async fn rows(pool: &SqlitePool, table: &str, sql: &str) -> Vec<(String, i64, Option<String>)> {
    if !table_exists(pool, table).await {
        return Vec::new();
    }
    sqlx::query_as(sql).fetch_all(pool).await.unwrap_or_else(|e| {
        tracing::warn!("gentle identification: {table} unreadable: {e}");
        Vec::new()
    })
}

/// The hosts with a DICOM port seen open or announced, inside the ranges that allow it, once per
/// address (flows first, then the biomedical cards, then mDNS).
pub async fn candidates(pool: &SqlitePool, nets: &SensitiveNets) -> Vec<Candidate> {
    let mut found = rows(pool, "dicom_gentle_seen", "SELECT ip, port, NULL FROM dicom_gentle_seen ORDER BY seen_at DESC").await;
    found.extend(rows(pool, "biomed_nics", "SELECT ip, service_port, mac FROM biomed_nics WHERE service_port IN (104, 11112) AND ip IS NOT NULL AND ip != '' ORDER BY id").await);
    found.extend(rows(pool, "iot_observations", "SELECT ip, 104, mac FROM iot_observations WHERE source = 'mdns' AND key = 'service' AND lower(value) LIKE '%\\_dicom%' ESCAPE '\\' ORDER BY mac").await);
    let mut out: Vec<Candidate> = Vec::new();
    for (ip, port, mac) in found {
        let Ok(addr) = ip.trim().parse::<Ipv4Addr>() else { continue };
        let Ok(port) = u16::try_from(port) else { continue };
        if !DICOM_PORTS.contains(&port) || !nets.gentle_identification(&ip) || out.iter().any(|c| c.ip == addr) {
            continue;
        }
        let mac = mac.as_deref().and_then(crate::iot::probe::normalize_mac);
        out.push(Candidate { ip: addr, port, mac });
    }
    out
}

/// The MAC of `ip`: the known IoT device, the inventory, then the neighbour table.
async fn mac_of(pool: &SqlitePool, ip: &str, arp: &crate::net_probe::ArpTable) -> Option<String> {
    for (table, sql) in [
        ("iot_devices", "SELECT mac FROM iot_devices WHERE ip = ? ORDER BY last_classified DESC LIMIT 1"),
        ("Asset_Hardware", "SELECT MAC_Address FROM Asset_Hardware WHERE IP_Address = ? AND MAC_Address IS NOT NULL ORDER BY ID LIMIT 1"),
    ] {
        if !table_exists(pool, table).await {
            continue;
        }
        let mac: Option<String> = sqlx::query_scalar(sql).bind(ip).fetch_optional(pool).await.ok().flatten();
        if let Some(mac) = mac.as_deref().and_then(crate::iot::probe::normalize_mac) {
            return Some(mac);
        }
    }
    arp.get(ip).and_then(crate::iot::probe::normalize_mac)
}

async fn last_at(pool: &SqlitePool, ip: &str) -> Option<i64> {
    sqlx::query_scalar("SELECT last_at FROM dicom_gentle_log WHERE ip = ?").bind(ip).fetch_optional(pool).await.ok().flatten()
}

async fn log(pool: &SqlitePool, ip: &str, at: i64, result: &str) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO dicom_gentle_log (ip, last_at, result) VALUES (?, ?, ?) ON CONFLICT (ip) DO UPDATE SET last_at = excluded.last_at, result = excluded.result")
        .bind(ip)
        .bind(at)
        .bind(result)
        .execute(pool)
        .await
        .map(|_| ())
}

/// Stores what the device answered as classifier evidence.
async fn record(pool: &SqlitePool, mac: &str, ip: &str, answer: &dicom::EchoAnswer) -> Result<(), sqlx::Error> {
    let fields = [
        ("verification", Some(answer.verification())),
        ("ae_title", answer.ae_title.as_deref()),
        ("implementation_class_uid", answer.implementation_class_uid.as_deref()),
        ("implementation_version", answer.implementation_version.as_deref()),
    ];
    for (key, value) in fields {
        if let Some(value) = value {
            crate::iot::db::record_observation(pool, mac, ip, evidence::DICOM, key, value).await?;
        }
    }
    Ok(())
}

/// One run: verifies the due candidates one at a time with `echo` (the real `dicom::echo`, or a
/// test double). Answers how many hosts were contacted. Never two runs at once.
pub async fn run_once<F, Fut>(pool: &SqlitePool, nets: &SensitiveNets, arp: &crate::net_probe::ArpTable, echo: F) -> usize
where
    F: Fn(SocketAddr) -> Fut,
    Fut: Future<Output = Result<dicom::EchoAnswer, String>>,
{
    let Ok(_running) = RUNNING.try_lock() else { return 0 };
    if !nets.any_gentle() {
        return 0;
    }
    if let Err(e) = ensure_schema(pool).await {
        tracing::warn!("gentle identification: schema not created: {e}");
        return 0;
    }
    let mut contacted = 0;
    for candidate in candidates(pool, nets).await {
        if contacted >= MAX_HOSTS_PER_RUN {
            break;
        }
        let ip = candidate.ip.to_string();
        let now = now_secs();
        if !due(last_at(pool, &ip).await, now) {
            continue;
        }
        let mac = match candidate.mac.clone() {
            Some(mac) => Some(mac),
            None => mac_of(pool, &ip, arp).await,
        };
        let Some(mac) = mac else { continue };
        // claimed before the connection: at most one per host per day, whatever happens next
        if let Err(e) = log(pool, &ip, now, "pending").await {
            tracing::warn!("gentle identification: {ip} not claimed: {e}");
            continue;
        }
        if contacted > 0 {
            tokio::time::sleep(HOST_GAP).await;
        }
        contacted += 1;
        let result = match echo(SocketAddr::new(IpAddr::V4(candidate.ip), candidate.port)).await {
            Ok(answer) => {
                if let Err(e) = record(pool, &mac, &ip, &answer).await {
                    tracing::warn!("gentle identification: evidence of {ip} not stored: {e}");
                }
                answer.verification().to_string()
            }
            Err(e) => format!("no answer: {}", evidence::clean(&e)),
        };
        if let Err(e) = log(pool, &ip, now, &result).await {
            tracing::warn!("gentle identification: result of {ip} not stored: {e}");
        }
    }
    if contacted > 0 {
        tracing::info!("Gentle identification: {contacted} DICOM verifications");
    }
    contacted
}

/// Starts the hourly run (not in test runs). Idle while no medical range has it on.
pub fn spawn(ctx: AppContext) {
    if crate::threats::is_test_env() {
        return;
    }
    tokio::spawn(async move {
        tokio::time::sleep(FIRST_DELAY).await;
        loop {
            let nets = load(&ctx.pool).await;
            if nets.any_gentle() {
                let arp = crate::net_probe::read_arp_table().await;
                run_once(&ctx.pool, &nets, &arp, dicom::echo).await;
            }
            tokio::time::sleep(TICK).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::super::{Kind, Range};
    use super::*;
    use std::sync::atomic::Ordering;
    use std::sync::Arc;

    #[test]
    fn one_verification_per_host_per_day() {
        let now = 1_800_000_000;
        assert!(due(None, now));
        assert!(!due(Some(now), now));
        assert!(!due(Some(now - 23 * 3600), now));
        assert!(due(Some(now - 24 * 3600), now));
        assert!(!due(Some(now + 3600), now), "a clock that went back never makes a host due early");
    }

    fn nets(gentle: bool) -> SensitiveNets {
        SensitiveNets::from_ranges(&[
            Range { network: "127.0.0.0/8".into(), kind: Kind::Medical, gentle_identification: gentle },
            Range { network: "127.9.0.0/16".into(), kind: Kind::Industrial, gentle_identification: false },
        ])
    }

    async fn pool() -> SqlitePool {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::query("CREATE TABLE system_settings (key TEXT PRIMARY KEY, value TEXT)").execute(&pool).await.unwrap();
        sqlx::query("CREATE TABLE biomed_nics (id INTEGER PRIMARY KEY, biomed_id INTEGER, ip TEXT, mac TEXT, service_port INTEGER)").execute(&pool).await.unwrap();
        pool
    }

    async fn nic(pool: &SqlitePool, ip: &str, mac: &str, port: i64) {
        sqlx::query("INSERT INTO biomed_nics (biomed_id, ip, mac, service_port) VALUES (1, ?, ?, ?)").bind(ip).bind(mac).bind(port).execute(pool).await.unwrap();
    }

    #[tokio::test]
    async fn verifies_announced_medical_hosts_once_a_day_against_a_loopback_mock() {
        let pool = pool().await;
        let mock = dicom::mock::start(dicom::mock::accept_pdu("US_ROOM_3", b"1.2.276.0.7230010.3.0.3.6.4", b"OFFIS_DCMTK_364")).await;
        nic(&pool, "127.0.0.2", "aa-bb-cc-00-00-02", 104).await;
        nic(&pool, "127.0.0.3", "aa:bb:cc:00:00:03", 11112).await;
        nic(&pool, "127.0.0.4", "aa:bb:cc:00:00:04", 443).await; // not a DICOM port
        nic(&pool, "127.9.0.5", "aa:bb:cc:00:00:05", 104).await; // industrial: never
        nic(&pool, "127.0.0.6", "", 104).await; // no MAC: never
        let ports = Arc::new(std::sync::Mutex::new(Vec::new()));
        let to_mock = |target: SocketAddr| {
            ports.lock().unwrap().push(target);
            dicom::echo(mock.addr)
        };
        let arp = crate::net_probe::ArpTable::default();

        assert_eq!(run_once(&pool, &nets(false), &arp, to_mock).await, 0, "off unless switched on");
        assert_eq!(mock.connections.load(Ordering::SeqCst), 0);

        let started = std::time::Instant::now();
        assert_eq!(run_once(&pool, &nets(true), &arp, to_mock).await, 2);
        assert!(started.elapsed() >= HOST_GAP, "one host at a time, with the gap");
        assert_eq!(*ports.lock().unwrap(), ["127.0.0.2:104".parse().unwrap(), "127.0.0.3:11112".parse::<SocketAddr>().unwrap()]);
        assert_eq!(mock.connections.load(Ordering::SeqCst), 2);
        let evidence: Vec<(String, String, String)> = sqlx::query_as("SELECT mac, key, value FROM iot_observations WHERE source = 'dicom' ORDER BY mac, key").fetch_all(&pool).await.unwrap();
        assert!(evidence.contains(&("AA:BB:CC:00:00:02".into(), "ae_title".into(), "US_ROOM_3".into())), "{evidence:?}");
        assert!(evidence.contains(&("AA:BB:CC:00:00:03".into(), "implementation_version".into(), "OFFIS_DCMTK_364".into())));
        assert!(evidence.contains(&("AA:BB:CC:00:00:02".into(), "verification".into(), "success".into())));

        // the same day: nobody again
        assert_eq!(run_once(&pool, &nets(true), &arp, to_mock).await, 0);
        assert_eq!(mock.connections.load(Ordering::SeqCst), 2);
        // a day later: due again
        sqlx::query("UPDATE dicom_gentle_log SET last_at = last_at - 86400").execute(&pool).await.unwrap();
        assert_eq!(run_once(&pool, &nets(true), &arp, to_mock).await, 2);
    }

    #[tokio::test]
    async fn flows_keep_only_dicom_servers_of_gentle_ranges() {
        let pool = pool().await;
        sqlx::query("INSERT INTO system_settings (key, value) VALUES (?, ?)")
            .bind(super::super::SETTING_KEY)
            .bind(r#"[{"network":"127.0.0.0/8","kind":"medical","gentle_identification":true},{"network":"10.0.0.0/8","kind":"industrial"}]"#)
            .execute(&pool)
            .await
            .unwrap();
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        note_flow_servers(&pool, &[(ip("127.0.0.7"), 11112), (ip("127.0.0.8"), 443), (ip("10.1.1.1"), 104), (ip("192.0.2.1"), 104)]).await.unwrap();
        let seen: Vec<(String, i64)> = sqlx::query_as("SELECT ip, port FROM dicom_gentle_seen").fetch_all(&pool).await.unwrap();
        assert_eq!(seen, [("127.0.0.7".to_string(), 11112)]);
        let found = candidates(&pool, &load(&pool).await).await;
        assert_eq!(found, [Candidate { ip: "127.0.0.7".parse().unwrap(), port: 11112, mac: None }]);
    }
}
