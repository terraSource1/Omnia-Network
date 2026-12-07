// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Firewall logs received by the log collector (syslog, agents): netfilter lines
//! (`SRC=a DST=b ... PROTO=TCP ... DPT=n`, as iptables/nftables/UFW write them on routers and
//! hosts) towards a watched service. The line is attacker-influenced text: only addresses that
//! parse, a TCP/UDP protocol and a port number are taken from it.
//!
//! Bounded: rows after a cursor, received in the last `WINDOW_SECS`, at most `ROWS_PER_TICK`.

use super::{Sighting, Via, Watch, TCP, UDP};
use sqlx::SqlitePool;
use std::net::IpAddr;

const ROWS_PER_TICK: i64 = 2_000;
const WINDOW_SECS: f64 = 600.0;
/// Longer lines are not netfilter lines.
const MAX_LINE: usize = 2_048;

/// (source, destination, protocol, destination port) of a netfilter line.
pub fn parse_netfilter(line: &str) -> Option<(IpAddr, IpAddr, u8, u16)> {
    if line.len() > MAX_LINE {
        return None;
    }
    let (mut src, mut dst, mut proto, mut port) = (None, None, None, None);
    for field in line.split_ascii_whitespace() {
        let Some((key, value)) = field.split_once('=') else { continue };
        match key {
            "SRC" => src = value.parse::<IpAddr>().ok(),
            "DST" => dst = value.parse::<IpAddr>().ok(),
            "PROTO" => {
                proto = match value.to_ascii_uppercase().as_str() {
                    "TCP" | "6" => Some(TCP),
                    "UDP" | "17" => Some(UDP),
                    _ => None,
                }
            }
            "DPT" => port = value.parse::<u16>().ok().filter(|p| *p > 0),
            _ => {}
        }
    }
    Some((src?, dst?, proto?, port?))
}

/// Reads the new netfilter lines and notes those towards a watched service.
pub async fn scan(pool: &SqlitePool, watch: &Watch, cursor: &mut Option<i64>, now: i64) -> Result<(), sqlx::Error> {
    let exists: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'log_events'").fetch_one(pool).await?;
    if exists == 0 {
        return Ok(());
    }
    // the newest row first: rows written while this runs are read next time
    let newest: i64 = sqlx::query_scalar::<_, Option<i64>>("SELECT MAX(id) FROM log_events").fetch_one(pool).await?.unwrap_or(0);
    // a restored database can start again from lower ids
    let after = cursor.filter(|c| *c <= newest).unwrap_or(0);
    let rows: Vec<(i64, String)> = sqlx::query_as(
        "SELECT id, message FROM log_events WHERE id > ? AND id <= ? AND received_at >= ? AND message LIKE '%DPT=%' ORDER BY id LIMIT ?",
    )
    .bind(after)
    .bind(newest)
    .bind(now as f64 - WINDOW_SECS)
    .bind(ROWS_PER_TICK)
    .fetch_all(pool)
    .await?;
    // a full page stops at its last row, otherwise everything up to the newest row was looked at
    let next = if (rows.len() as i64) < ROWS_PER_TICK { newest } else { rows.last().map_or(after, |(id, _)| *id) };
    for (_, message) in &rows {
        let Some((src, dst, proto, port)) = parse_netfilter(message) else { continue };
        if src != dst && watch.watches(dst, proto, port) {
            watch.note(Sighting { src, dst: crate::flow_collector::canonical(dst), proto, port, via: Via::Log }, now);
        }
    }
    *cursor = Some(next);
    Ok(())
}
