// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The trap receiver: v1, v2c and v3 traps (and informs, recorded but never answered: Omnia
//! sends nothing back) on UDP 10162 (`OMNIA_SNMP_TRAP_ADDR` overrides `0.0.0.0:10162`; the
//! service runs unprivileged, so not 162). Bound only while an Admin has switched it on
//! (`snmp_trap_enabled`) and never with `OMNIA_SNMP_TRAPS=off`.
//!
//! Only sources in the Admin's allow-list (`snmp_trap_allow`, IPs or CIDRs) are read; the
//! others are counted and dropped before decoding. When a trap community is set, v1/v2c traps
//! must carry it. Authenticated v3 traps are checked with the credentials of the registered v3
//! device that has the source IP. Received traps go through a bounded queue
//! (`queue_cap`) to `snmp_traps`; a full queue drops and counts. Varbind text is attacker data:
//! at most `MAX_TRAP_VARBINDS` values of `MAX_VALUE_CHARS` characters, control characters
//! removed, shown escaped and never used to decide anything.

use super::ber::Value;
use super::pdu::{self, Received};
use super::store::{self, NewTrap};
use super::usm::{self, AuthProto, UsmUser};
use crate::context::AppContext;
use ipnet::IpNet;
use serde_json::{json, Value as Json};
use sqlx::SqlitePool;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use tokio::net::UdpSocket;

pub const ENV: &str = "OMNIA_SNMP_TRAPS";
pub const ADDR_ENV: &str = "OMNIA_SNMP_TRAP_ADDR";
pub const DEFAULT_ADDR: &str = "0.0.0.0:10162";
pub const MAX_TRAP_VARBINDS: usize = 32;
pub const MAX_VALUE_CHARS: usize = 256;
const QUEUE_CAP: usize = 256;
const MAX_ALLOW_ENTRIES: usize = 64;
const BIND_RETRY: Duration = Duration::from_secs(60);
const IDLE_RECHECK: Duration = Duration::from_secs(60);
const KEY_CACHE_CAP: usize = 64;
const SNMP_TRAP_OID: &str = "1.3.6.1.6.3.1.1.4.1.0";
const SNMP_TRAPS: &str = "1.3.6.1.6.3.1.1.5";

pub static WAKE: LazyLock<tokio::sync::Notify> = LazyLock::new(tokio::sync::Notify::new);

pub fn env_enabled() -> bool {
    crate::util_parse::switch_is_on(std::env::var(ENV).ok().as_deref())
}

pub fn queue_cap(lite: bool) -> usize {
    if lite { QUEUE_CAP / 2 } else { QUEUE_CAP }
}

/// Counters since the start (shown in the settings).
#[derive(Default)]
pub struct Stats {
    pub accepted: AtomicU64,
    pub dropped_source: AtomicU64,
    pub dropped_malformed: AtomicU64,
    pub dropped_auth: AtomicU64,
    pub dropped_queue: AtomicU64,
}

impl Stats {
    pub fn json(&self) -> Json {
        let get = |c: &AtomicU64| c.load(Ordering::Relaxed);
        json!({
            "accepted": get(&self.accepted),
            "dropped_source": get(&self.dropped_source),
            "dropped_malformed": get(&self.dropped_malformed),
            "dropped_auth": get(&self.dropped_auth),
            "dropped_queue": get(&self.dropped_queue),
        })
    }
}

pub static STATS: LazyLock<Arc<Stats>> = LazyLock::new(|| Arc::new(Stats::default()));
static LISTENING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn listening() -> bool {
    LISTENING.load(Ordering::Relaxed)
}

/// An allow-list entry: an IP (as a /32 or /128) or a CIDR. None for anything else.
pub fn parse_allow_entry(text: &str) -> Option<IpNet> {
    let text = text.trim();
    if let Ok(ip) = text.parse::<IpAddr>() {
        return Some(IpNet::from(ip));
    }
    text.parse::<IpNet>().ok().map(|n| n.trunc())
}

/// The validated allow-list (at most `MAX_ALLOW_ENTRIES`), or the first bad entry.
pub fn parse_allow_list(entries: &[String]) -> Result<Vec<IpNet>, String> {
    if entries.len() > MAX_ALLOW_ENTRIES {
        return Err(format!("at most {MAX_ALLOW_ENTRIES} entries"));
    }
    entries.iter().map(|e| parse_allow_entry(e).ok_or_else(|| e.chars().take(64).collect())).collect()
}

pub fn allowed(list: &[IpNet], ip: IpAddr) -> bool {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    };
    list.iter().any(|net| net.contains(&ip))
}

/// The friendly name of the standard traps (`snmp.trap.<name>` in the UI); "" for the others.
pub fn trap_name(oid: &str) -> &'static str {
    match oid {
        "1.3.6.1.6.3.1.1.5.1" => "coldStart",
        "1.3.6.1.6.3.1.1.5.2" => "warmStart",
        "1.3.6.1.6.3.1.1.5.3" => "linkDown",
        "1.3.6.1.6.3.1.1.5.4" => "linkUp",
        "1.3.6.1.6.3.1.1.5.5" => "authenticationFailure",
        "1.3.6.1.6.3.1.1.5.6" => "egpNeighborLoss",
        _ => "",
    }
}

/// A v3 user that may send traps: the registered v3 device with that IP.
#[derive(Clone)]
pub struct TrapUser {
    pub device_id: i64,
    pub ip: IpAddr,
    pub user: String,
    pub auth: AuthProto,
    pub auth_password: String,
    pub priv_password: String,
}

#[derive(Clone, Default)]
pub struct TrapConfig {
    pub allow: Vec<IpNet>,
    pub community: Option<String>,
    pub users: Vec<TrapUser>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct DecodedTrap {
    pub version: &'static str,
    pub trap_oid: String,
    pub varbinds: Vec<(String, String)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropReason {
    Malformed,
    Auth,
}

fn clean_varbinds(varbinds: &[(super::ber::Oid, Value)]) -> Vec<(String, String)> {
    varbinds.iter().take(MAX_TRAP_VARBINDS).map(|(o, v)| (o.to_string(), v.display(MAX_VALUE_CHARS))).collect()
}

fn from_pdu(version: &'static str, received: Received) -> Result<DecodedTrap, DropReason> {
    match received {
        Received::Pdu(p) if p.tag == pdu::TAG_TRAP_V2 || p.tag == pdu::TAG_INFORM => {
            let trap_oid = p
                .varbinds
                .iter()
                .find(|(o, _)| o.to_string() == SNMP_TRAP_OID)
                .and_then(|(_, v)| match v {
                    Value::Oid(o) => Some(o.to_string()),
                    _ => None,
                })
                .ok_or(DropReason::Malformed)?;
            Ok(DecodedTrap { version, trap_oid, varbinds: clean_varbinds(&p.varbinds) })
        }
        Received::TrapV1(t) if version == "v1" => {
            // RFC 3584 3.1: generic traps map to snmpTraps.N, enterprise ones to enterprise.0.specific
            let trap_oid = match t.generic_trap {
                0..=5 => format!("{SNMP_TRAPS}.{}", t.generic_trap + 1),
                _ => format!("{}.0.{}", t.enterprise, t.specific_trap.max(0)),
            };
            Ok(DecodedTrap { version, trap_oid, varbinds: clean_varbinds(&t.varbinds) })
        }
        _ => Err(DropReason::Malformed),
    }
}

/// Localised keys of trap users, per (device, sender engine id): two 1 MiB hashes each.
static KEYS: LazyLock<Mutex<HashMap<(i64, Vec<u8>), UsmUser>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

fn trap_user(user: &TrapUser, engine_id: &[u8]) -> UsmUser {
    let key = (user.device_id, engine_id.to_vec());
    if let Some(found) = KEYS.lock().ok().and_then(|k| k.get(&key).cloned()) {
        return found;
    }
    let localized = UsmUser::localize(&user.user, user.auth, &user.auth_password, &user.priv_password, engine_id);
    if let Ok(mut keys) = KEYS.lock() {
        if keys.len() >= KEY_CACHE_CAP {
            keys.clear();
        }
        keys.insert(key, localized.clone());
    }
    localized
}

/// Decodes a datagram from an allowed `source`.
pub fn decode(buf: &[u8], source: IpAddr, config: &TrapConfig) -> Result<DecodedTrap, DropReason> {
    let version = pdu::message_version(buf).map_err(|_| DropReason::Malformed)?;
    match version {
        pdu::VERSION_1 | pdu::VERSION_2C => {
            let msg = pdu::decode_community_message(buf).map_err(|_| DropReason::Malformed)?;
            if let Some(expected) = &config.community {
                let same = msg.community.len() == expected.len() && msg.community.iter().zip(expected.as_bytes()).fold(0u8, |a, (x, y)| a | (x ^ y)) == 0;
                if !same {
                    return Err(DropReason::Auth);
                }
            }
            from_pdu(if version == pdu::VERSION_1 { "v1" } else { "v2c" }, msg.pdu)
        }
        pdu::VERSION_3 => {
            let msg = usm::decode_message(buf).map_err(|_| DropReason::Malformed)?;
            if msg.flags & usm::FLAG_AUTH == 0 {
                // noAuthNoPriv: like v2c without a community check, only from an allowed source
                if config.community.is_some() {
                    return Err(DropReason::Auth);
                }
                let received = usm::open(buf, &msg, None).map_err(|_| DropReason::Malformed)?;
                return from_pdu("v3", received);
            }
            let user = config
                .users
                .iter()
                .find(|u| u.ip == source && u.user.as_bytes() == msg.security.user.as_slice())
                .ok_or(DropReason::Auth)?;
            let localized = trap_user(user, &msg.security.engine_id);
            let received = usm::open(buf, &msg, Some(&localized)).map_err(|_| DropReason::Auth)?;
            from_pdu("v3", received)
        }
        _ => Err(DropReason::Malformed),
    }
}

/// Reads `socket` until `stop` is notified. Public for the tests (they bind 127.0.0.1:0).
pub async fn serve(socket: UdpSocket, config: TrapConfig, pool: SqlitePool, row_cap: i64, queue: usize, stats: Arc<Stats>, stop: Arc<tokio::sync::Notify>) {
    let (tx, mut rx) = tokio::sync::mpsc::channel::<NewTrap>(queue.max(1));
    let writer_pool = pool.clone();
    let writer = tokio::spawn(async move {
        while let Some(trap) = rx.recv().await {
            if let Err(e) = store::insert_trap(&writer_pool, &trap, row_cap).await {
                tracing::warn!("SNMP traps: cannot store a trap: {e}");
            }
        }
    });
    let mut buf = vec![0u8; 65_535];
    loop {
        let (n, from): (usize, SocketAddr) = tokio::select! {
            _ = stop.notified() => break,
            got = socket.recv_from(&mut buf) => match got {
                Ok(got) => got,
                Err(_) => continue,
            },
        };
        let source = from.ip();
        if !allowed(&config.allow, source) {
            stats.dropped_source.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        match decode(&buf[..n], source, &config) {
            Ok(trap) => {
                let varbinds: Vec<Json> = trap.varbinds.iter().map(|(o, v)| json!({ "oid": o, "value": v })).collect();
                let source_ip = match source {
                    IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(source, IpAddr::V4),
                    v4 => v4,
                };
                let record = NewTrap { received_at: crate::util_time::now_secs(), source_ip: source_ip.to_string(), version: trap.version, trap_oid: trap.trap_oid, varbinds: Json::Array(varbinds) };
                if tx.try_send(record).is_ok() {
                    stats.accepted.fetch_add(1, Ordering::Relaxed);
                } else {
                    stats.dropped_queue.fetch_add(1, Ordering::Relaxed);
                }
            }
            Err(DropReason::Malformed) => {
                stats.dropped_malformed.fetch_add(1, Ordering::Relaxed);
            }
            Err(DropReason::Auth) => {
                stats.dropped_auth.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
    drop(tx);
    let _ = writer.await;
}

/// The configuration as saved now.
pub async fn load_config(pool: &SqlitePool) -> TrapConfig {
    let allow = parse_allow_list(&store::trap_allow(pool).await).unwrap_or_default();
    let community = store::trap_community(pool).await;
    let users = store::list_devices(pool)
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|d| d.version == "v3")
        .filter_map(|d| {
            let ip = d.ip.parse().ok()?;
            match d.credentials()? {
                super::client::Credentials::V3 { user, auth, auth_password, priv_password } => {
                    Some(TrapUser { device_id: d.id, ip, user, auth, auth_password, priv_password })
                }
                super::client::Credentials::V2c { .. } => None,
            }
        })
        .collect();
    TrapConfig { allow, community, users }
}

/// Binds the receiver while the setting is on; rebinds with the new settings after a change.
pub fn spawn(ctx: AppContext) {
    if !env_enabled() {
        tracing::info!("SNMP trap receiver off ({ENV}=off)");
        return;
    }
    let addr = std::env::var(ADDR_ENV).unwrap_or_else(|_| DEFAULT_ADDR.to_string());
    tokio::spawn(async move {
        loop {
            if !store::flag(&ctx.pool, store::TRAP_ENABLED_KEY).await {
                tokio::select! {
                    _ = tokio::time::sleep(IDLE_RECHECK) => {}
                    _ = WAKE.notified() => {}
                }
                continue;
            }
            let socket = match UdpSocket::bind(addr.as_str()).await {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!("SNMP trap receiver cannot bind {addr}: {e}");
                    tokio::select! {
                        _ = tokio::time::sleep(BIND_RETRY) => {}
                        _ = WAKE.notified() => {}
                    }
                    continue;
                }
            };
            tracing::info!("SNMP trap receiver listening on udp {addr}");
            let config = load_config(&ctx.pool).await;
            let stop = Arc::new(tokio::sync::Notify::new());
            let relay = stop.clone();
            let waker = tokio::spawn(async move {
                WAKE.notified().await;
                relay.notify_one();
            });
            LISTENING.store(true, Ordering::Relaxed);
            let lite = ctx.settings.lite;
            serve(socket, config, ctx.pool.clone(), store::trap_row_cap(lite), queue_cap(lite), STATS.clone(), stop).await;
            LISTENING.store(false, Ordering::Relaxed);
            waker.abort();
            tracing::info!("SNMP trap receiver stopped to apply new settings");
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::snmp::ber::{self, Oid, TAG_OCTET_STRING, TAG_SEQUENCE};

    pub(crate) fn v2c_trap(community: &[u8], trap_oid: &str, extra: &[(Oid, Value)]) -> Vec<u8> {
        let mut list = Vec::new();
        let mut vbs = vec![
            (Oid::parse("1.3.6.1.2.1.1.3.0").unwrap(), Value::TimeTicks(42)),
            (Oid::parse(SNMP_TRAP_OID).unwrap(), Value::Oid(Oid::parse(trap_oid).unwrap())),
        ];
        vbs.extend_from_slice(extra);
        for (o, v) in &vbs {
            let mut vb = Vec::new();
            ber::encode_oid(&mut vb, o);
            ber::encode_value(&mut vb, v);
            ber::encode_tlv(&mut list, TAG_SEQUENCE, &vb);
        }
        let mut body = Vec::new();
        ber::encode_integer(&mut body, 77);
        ber::encode_integer(&mut body, 0);
        ber::encode_integer(&mut body, 0);
        ber::encode_tlv(&mut body, TAG_SEQUENCE, &list);
        let mut msg = Vec::new();
        ber::encode_integer(&mut msg, pdu::VERSION_2C);
        ber::encode_tlv(&mut msg, TAG_OCTET_STRING, community);
        ber::encode_tlv(&mut msg, pdu::TAG_TRAP_V2, &body);
        let mut out = Vec::new();
        ber::encode_tlv(&mut out, TAG_SEQUENCE, &msg);
        out
    }

    #[test]
    fn allow_list_takes_ips_and_cidrs_only() {
        let list = parse_allow_list(&["10.0.0.5".into(), "192.168.1.0/24".into(), "fd00::1".into()]).unwrap();
        assert!(allowed(&list, "10.0.0.5".parse().unwrap()));
        assert!(!allowed(&list, "10.0.0.6".parse().unwrap()));
        assert!(allowed(&list, "192.168.1.200".parse().unwrap()));
        assert!(allowed(&list, "::ffff:192.168.1.7".parse().unwrap()));
        assert!(allowed(&list, "fd00::1".parse().unwrap()));
        assert!(!allowed(&[], "10.0.0.5".parse().unwrap()));
        assert!(parse_allow_list(&["switch.lan".into()]).is_err());
        assert!(parse_allow_list(&["10.0.0.0/33".into()]).is_err());
        assert!(parse_allow_list(&vec!["10.0.0.1".to_string(); MAX_ALLOW_ENTRIES + 1]).is_err());
    }

    #[test]
    fn v2c_trap_decodes_with_capped_clean_varbinds() {
        let long = Value::OctetString([b"evil\x1b[31m".as_slice(), &[b'x'; 400]].concat());
        let bytes = v2c_trap(b"traps", "1.3.6.1.6.3.1.1.5.3", &[(Oid::parse("1.3.6.1.2.1.2.2.1.1.3").unwrap(), long)]);
        let config = TrapConfig { community: Some("traps".into()), ..TrapConfig::default() };
        let trap = decode(&bytes, "10.0.0.1".parse().unwrap(), &config).unwrap();
        assert_eq!((trap.version, trap.trap_oid.as_str(), trap_name(&trap.trap_oid)), ("v2c", "1.3.6.1.6.3.1.1.5.3", "linkDown"));
        let value = &trap.varbinds[2].1;
        assert!(value.starts_with("evil[31m") && value.chars().count() == MAX_VALUE_CHARS);
        let wrong = TrapConfig { community: Some("other".into()), ..TrapConfig::default() };
        assert_eq!(decode(&bytes, "10.0.0.1".parse().unwrap(), &wrong), Err(DropReason::Auth));
        assert_eq!(decode(b"\x30\x03\x02\x01\x01", "10.0.0.1".parse().unwrap(), &TrapConfig::default()), Err(DropReason::Malformed));
    }

    #[test]
    fn authenticated_v3_trap_needs_the_device_credentials() {
        let engine = usm::Engine { id: b"\x80\x00\x1f\x88\x04sender".to_vec(), boots: 1, time: 5 };
        let ip: IpAddr = "10.0.0.9".parse().unwrap();
        let tu = TrapUser { device_id: 9, ip, user: "omnia".into(), auth: AuthProto::Sha1, auth_password: "authpassword".into(), priv_password: "privpassword".into() };
        let localized = UsmUser::localize("omnia", AuthProto::Sha1, "authpassword", "privpassword", &engine.id);
        let vbs = [(Oid::parse(SNMP_TRAP_OID).unwrap(), Value::Oid(Oid::parse("1.3.6.1.6.3.1.1.5.1").unwrap()))];
        let bytes = usm::encode_agent_reply(3, &engine, Some(&localized), pdu::TAG_TRAP_V2, 1, &vbs, *b"abcdefgh");
        let config = TrapConfig { users: vec![tu], ..TrapConfig::default() };
        assert_eq!(decode(&bytes, ip, &config).unwrap().trap_oid, "1.3.6.1.6.3.1.1.5.1");
        // same message from another address: no user for it
        assert_eq!(decode(&bytes, "10.0.0.10".parse().unwrap(), &config), Err(DropReason::Auth));
    }

    #[tokio::test]
    async fn receiver_drops_sources_outside_the_allow_list() {
        let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
        store::ensure_tables(&pool).await.unwrap();
        sqlx::query("CREATE TABLE system_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)").execute(&pool).await.unwrap();
        let run = |allow: Vec<IpNet>| {
            let pool = pool.clone();
            async move {
                let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let addr = socket.local_addr().unwrap();
                let stats = Arc::new(Stats::default());
                let stop = Arc::new(tokio::sync::Notify::new());
                let task = tokio::spawn(serve(socket, TrapConfig { allow, ..TrapConfig::default() }, pool, 10, 4, stats.clone(), stop.clone()));
                let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                for _ in 0..3 {
                    sender.send_to(&v2c_trap(b"public", "1.3.6.1.6.3.1.1.5.4", &[]), addr).await.unwrap();
                }
                sender.send_to(b"garbage", addr).await.unwrap();
                tokio::time::sleep(Duration::from_millis(200)).await;
                stop.notify_one();
                task.await.unwrap();
                stats
            }
        };
        let refused = run(vec![parse_allow_entry("10.9.9.9").unwrap()]).await;
        assert_eq!(refused.dropped_source.load(Ordering::Relaxed), 4);
        assert_eq!(refused.accepted.load(Ordering::Relaxed), 0);
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM snmp_traps").fetch_one(&pool).await.unwrap();
        assert_eq!(count, 0);
        let accepted = run(vec![parse_allow_entry("127.0.0.1").unwrap()]).await;
        assert_eq!(accepted.accepted.load(Ordering::Relaxed), 3);
        assert_eq!(accepted.dropped_malformed.load(Ordering::Relaxed), 1);
        let traps = store::recent_traps(&pool, 10).await.unwrap();
        assert_eq!(traps.len(), 3);
        assert_eq!(traps[0]["trap_name"], "linkUp");
        assert_eq!(traps[0]["source_ip"], "127.0.0.1");
    }
}
