// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The syslog receiver: RFC 3164 / 5424 over UDP on 10514 (`OMNIA_SYSLOG_ADDR` overrides
//! `0.0.0.0:10514`; the service runs unprivileged, so not 514). Bound only while an Admin has
//! switched it on (`syslog_enabled`), never with `OMNIA_LOGS=off` or `OMNIA_SYSLOG=off`.
//! TCP syslog is not offered.
//!
//! Only sources in the Admin's allow-list (IPs or CIDRs, like the SNMP trap receiver) are read;
//! the others are counted and dropped before parsing. Accepted lines go through a bounded queue
//! (1024, 512 in Lite; a full queue drops and counts) to a writer that stores them in batches.

use super::parse;
use super::rules;
use super::store::{self, LogSettings, NewEvent, Origin};
use crate::context::AppContext;
use ipnet::IpNet;
use serde_json::{json, Value};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use tokio::net::UdpSocket;

pub use crate::snmp::trap::{allowed, parse_allow_list};

pub const ADDR_ENV: &str = "OMNIA_SYSLOG_ADDR";
pub const DEFAULT_ADDR: &str = "0.0.0.0:10514";
pub const DEFAULT_PORT: u16 = 10514;
const QUEUE_CAP: usize = 1024;
const BATCH: usize = 200;
const BATCH_WAIT: Duration = Duration::from_millis(500);
const MAX_DATAGRAM: usize = 8192;
const BIND_RETRY: Duration = Duration::from_secs(60);
const IDLE_RECHECK: Duration = Duration::from_secs(60);

pub static WAKE: LazyLock<tokio::sync::Notify> = LazyLock::new(tokio::sync::Notify::new);
static LISTENING: AtomicBool = AtomicBool::new(false);

pub fn listening() -> bool {
    LISTENING.load(Ordering::Relaxed)
}

pub fn queue_cap(lite: bool) -> usize {
    if lite { QUEUE_CAP / 2 } else { QUEUE_CAP }
}

pub fn bind_addr() -> String {
    std::env::var(ADDR_ENV).unwrap_or_else(|_| DEFAULT_ADDR.to_string())
}

/// An allow-list entry as shown and stored: a bare IP for /32 and /128.
pub fn show_net(net: &IpNet) -> String {
    if net.prefix_len() == net.max_prefix_len() { net.addr().to_string() } else { net.to_string() }
}

#[derive(Default)]
pub struct Stats {
    pub accepted: AtomicU64,
    pub dropped_source: AtomicU64,
    pub dropped_empty: AtomicU64,
    pub dropped_queue: AtomicU64,
}

impl Stats {
    pub fn json(&self) -> Value {
        let get = |c: &AtomicU64| c.load(Ordering::Relaxed);
        json!({
            "accepted": get(&self.accepted),
            "dropped_source": get(&self.dropped_source),
            "dropped_empty": get(&self.dropped_empty),
            "dropped_queue": get(&self.dropped_queue),
        })
    }
}

pub static STATS: LazyLock<Arc<Stats>> = LazyLock::new(|| Arc::new(Stats::default()));

/// A parsed line as an event, with its rule.
pub fn event_of(line: parse::SyslogLine, source: IpAddr, now: f64) -> NewEvent {
    let matched = rules::match_text(&line.app, &line.message);
    let host = if line.host.is_empty() { source.to_string() } else { line.host };
    let mut event = NewEvent::new(Origin::Syslog, now, host, line.message);
    event.event_ts = line.event_ts;
    event.facility = Some(line.facility);
    event.severity = line.severity;
    event.app = line.app;
    if let Some(m) = matched {
        event.rule_id = Some(m.rule_id.to_string());
        event.failure = m.failure;
        event.severity = event.severity.min(m.severity);
        event.src_ip = rules::source_ip_of(&event.message);
        event.user_name = rules::user_of(&event.message);
    }
    event
}

/// Reads `socket` until `stop` is notified. Public for the tests (they bind 127.0.0.1:0).
pub async fn serve(socket: UdpSocket, allow: Vec<IpNet>, ctx: AppContext, stats: Arc<Stats>, stop: Arc<tokio::sync::Notify>) {
    let lite = ctx.settings.lite;
    let (tx, mut rx) = tokio::sync::mpsc::channel::<NewEvent>(queue_cap(lite));
    let writer_ctx = ctx.clone();
    let writer = tokio::spawn(async move {
        while let Some(first) = rx.recv().await {
            let mut batch = vec![first];
            let deadline = tokio::time::Instant::now() + BATCH_WAIT;
            while batch.len() < BATCH {
                match tokio::time::timeout_at(deadline, rx.recv()).await {
                    Ok(Some(event)) => batch.push(event),
                    Ok(None) | Err(_) => break,
                }
            }
            if let Err(e) = rules::accept(&writer_ctx, batch).await {
                tracing::warn!("syslog: cannot store a batch: {e}");
            }
        }
    });
    let mut buf = vec![0u8; MAX_DATAGRAM];
    let max_message = super::max_message_chars(lite);
    loop {
        let (n, from): (usize, SocketAddr) = tokio::select! {
            _ = stop.notified() => break,
            got = socket.recv_from(&mut buf) => match got {
                Ok(got) => got,
                Err(_) => continue,
            },
        };
        let source = from.ip().to_canonical();
        if !allowed(&allow, source) {
            stats.dropped_source.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        let Some(line) = parse::parse(&buf[..n], max_message) else {
            stats.dropped_empty.fetch_add(1, Ordering::Relaxed);
            continue;
        };
        if tx.try_send(event_of(line, source, crate::util_time::now_secs())).is_ok() {
            stats.accepted.fetch_add(1, Ordering::Relaxed);
        } else {
            stats.dropped_queue.fetch_add(1, Ordering::Relaxed);
        }
    }
    drop(tx);
    let _ = writer.await;
}

/// Binds the receiver while the setting is on; rebinds with the new settings after a change.
pub fn spawn(ctx: AppContext) {
    if !super::syslog_env_on() {
        tracing::info!("syslog receiver off ({} or {}=off)", super::LOGS_ENV, super::SYSLOG_ENV);
        return;
    }
    let addr = bind_addr();
    tokio::spawn(async move {
        loop {
            let settings = LogSettings::load(&ctx.pool).await;
            if !settings.syslog_enabled {
                tokio::select! {
                    _ = tokio::time::sleep(IDLE_RECHECK) => {}
                    _ = WAKE.notified() => {}
                }
                continue;
            }
            let socket = match UdpSocket::bind(addr.as_str()).await {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!("syslog receiver cannot bind {addr}: {e}");
                    tokio::select! {
                        _ = tokio::time::sleep(BIND_RETRY) => {}
                        _ = WAKE.notified() => {}
                    }
                    continue;
                }
            };
            if let Err(e) = store::ensure_tables(&ctx.pool).await {
                tracing::warn!("syslog receiver: log tables not ready: {e}");
            }
            tracing::info!("syslog receiver listening on udp {addr}");
            let allow = parse_allow_list(&settings.syslog_allow).unwrap_or_default();
            let stop = Arc::new(tokio::sync::Notify::new());
            let relay = stop.clone();
            let waker = tokio::spawn(async move {
                WAKE.notified().await;
                relay.notify_one();
            });
            LISTENING.store(true, Ordering::Relaxed);
            serve(socket, allow, ctx.clone(), STATS.clone(), stop).await;
            LISTENING.store(false, Ordering::Relaxed);
            waker.abort();
            tracing::info!("syslog receiver stopped to apply new settings");
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_get_their_rule_and_parsed_source() {
        let line = parse::parse(b"<38>Nov  5 10:01:02 web01 sshd[1]: Failed password for root from 203.0.113.9 port 2 ssh2", 1024).unwrap();
        let e = event_of(line, "10.0.0.2".parse().unwrap(), 5.0);
        assert_eq!(e.rule_id.as_deref(), Some("linux.ssh_failed_password"));
        assert!(e.failure);
        assert_eq!(e.src_ip, Some("203.0.113.9".parse().unwrap()));
        assert_eq!(e.user_name.as_deref(), Some("root"));
        assert_eq!(e.severity, rules::SEV_WARNING);
        let plain = event_of(parse::parse(b"no header at all", 1024).unwrap(), "10.0.0.2".parse().unwrap(), 5.0);
        assert_eq!((plain.host.as_str(), plain.rule_id.clone(), plain.failure), ("10.0.0.2", None, false));
    }

    #[test]
    fn allow_list_display() {
        let nets = parse_allow_list(&["10.0.0.5".into(), "10.0.0.0/8".into()]).unwrap();
        assert_eq!(nets.iter().map(show_net).collect::<Vec<_>>(), ["10.0.0.5", "10.0.0.0/8"]);
    }
}
