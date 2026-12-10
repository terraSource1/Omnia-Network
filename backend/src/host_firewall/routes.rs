// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! `GET /api/security/firewall` (admin): the mode, the block hours, the active blocks and the
//! proposals. `PUT` (admin, CSRF like every admin write) sets the mode and the hours; leaving
//! `own_chain` takes Omnia's chain out of the host firewall at once.
//! `omnia_backend_rust firewall clear`: removes the chain and the jump and deletes the stored rules.

use super::blocks::{self, LIST_LIMIT};
use super::chain::SystemRunner;
use super::mode::{self, Mode, MAX_HOURS};
use crate::context::AppContext;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Map, Value};
use sqlx::SqlitePool;
use std::net::SocketAddr;
use std::sync::Arc;

pub const PATH: &str = "/api/security/firewall";

fn refused(status: StatusCode, code: &str) -> Response {
    (status, Json(json!({ "detail": code }))).into_response()
}

async fn rows(pool: &SqlitePool, sql: &str) -> Vec<Value> {
    match sqlx::query(sql).bind(crate::util_time::now_secs()).bind(LIST_LIMIT).fetch_all(pool).await {
        Ok(rows) => rows.iter().map(|r| Value::Object(crate::db_json::row_to_object(r))).collect(),
        Err(e) => {
            tracing::warn!("host firewall: list not readable: {e}");
            Vec::new()
        }
    }
}

/// The state shown by the settings card.
pub async fn state(pool: &SqlitePool) -> Value {
    let _ = blocks::ensure_tables(pool).await;
    let blocks = rows(pool, "SELECT b.ip, b.reason, b.source, b.created_at, b.expires_at, (r.ip IS NOT NULL) AS in_chain FROM host_firewall_blocks b \
         LEFT JOIN host_firewall_rules r ON r.ip = b.ip WHERE b.expires_at > ? ORDER BY b.created_at DESC LIMIT ?").await;
    let mut proposals = rows(pool, "SELECT ip, tool, argv, command, reason, created_at, expires_at FROM host_firewall_proposals WHERE expires_at > ? ORDER BY created_at DESC LIMIT ?").await;
    for p in &mut proposals {
        let argv = p["argv"].as_str().and_then(|a| serde_json::from_str::<Value>(a).ok()).unwrap_or(json!([]));
        p["argv"] = argv;
    }
    json!({
        "mode": mode::load(pool).await.as_str(),
        "block_hours": mode::block_hours(pool).await,
        "chain": super::chain::CHAIN,
        "blocks": blocks,
        "proposals": proposals,
    })
}

pub async fn get_firewall(State(ctx): State<AppContext>) -> Response {
    Json(state(&ctx.pool).await).into_response()
}

/// `{mode, block_hours?}`: anything else is refused.
pub fn parse_update(body: &[u8], current_hours: u32) -> Option<(Mode, u32)> {
    let value: Map<String, Value> = serde_json::from_slice(body).ok()?;
    if value.keys().any(|k| k != "mode" && k != "block_hours") {
        return None;
    }
    let mode = Mode::parse(value.get("mode")?.as_str()?)?;
    let hours = match value.get("block_hours") {
        None => current_hours,
        Some(v) => u32::try_from(v.as_u64()?).ok().filter(|h| (1..=MAX_HOURS).contains(h))?,
    };
    Some((mode, hours))
}

pub async fn put_firewall(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    let before = (mode::load(&ctx.pool).await, mode::block_hours(&ctx.pool).await);
    let Some(after) = parse_update(&body, before.1) else { return refused(StatusCode::BAD_REQUEST, "invalid_request") };
    if let Err(e) = mode::save(&ctx.pool, after.0, after.1).await {
        tracing::warn!("host firewall mode not saved: {e}");
        return refused(StatusCode::INTERNAL_SERVER_ERROR, "storage_failed");
    }
    let ip = crate::firewall::client_ip(peer.ip(), &headers);
    // the Admin changing the firewall is never locked out by it
    super::addr::remember_admin(&ip);
    let mut details = format!("mode: {} -> {}, block_hours: {} -> {}", before.0.as_str(), after.0.as_str(), before.1, after.1);
    if before.0 == Mode::OwnChain && after.0 != Mode::OwnChain {
        let lines = blocks::clear(&ctx.pool, Arc::new(SystemRunner)).await;
        details.push_str(&format!("; chain removed: {}", lines.join("; ")));
    }
    if before.0 != after.0 {
        follow_mode(&ctx.pool, after.0).await;
    }
    let user = crate::security_routes::current_user(&ctx, peer, &headers, PATH).await;
    crate::audit_chain::record(&ctx.pool, &user, &ip, "settings_changed:host_firewall", &details).await;
    tracing::info!("host firewall settings changed by {user}: {details}");
    Json(state(&ctx.pool).await).into_response()
}

/// What a mode change means for the protections already recorded: outside `own_chain` Omnia
/// Shield's protections are marked not enforced (their rules left with the chains); back in it they
/// and the quarantines still valid are put in Omnia's chains again.
async fn follow_mode(pool: &SqlitePool, mode: Mode) {
    crate::shield::proposals::follow_mode(pool, mode).await;
    if mode == Mode::OwnChain {
        blocks::reapply_at_boot(pool, Arc::new(SystemRunner), None).await;
    } else {
        super::mark_quarantines_not_enforced(pool).await;
    }
}

const SUBCOMMAND: &str = "firewall";
const USAGE: &str = "usage: omnia_backend_rust firewall clear\n  removes Omnia's chain OMNIA-INPUT and its jump from INPUT (iptables and ip6tables)\n  and deletes the stored rules. Needs the permission to change the firewall (root).";

/// `firewall clear`; None when the binary was started for something else.
pub async fn run_if_requested() -> Option<i32> {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.first().map(String::as_str) != Some(SUBCOMMAND) {
        return None;
    }
    if argv.get(1).map(String::as_str) != Some("clear") || argv.len() != 2 {
        eprintln!("{USAGE}");
        return Some(2);
    }
    let db_path = crate::config::Settings::load().db_path;
    let lines = match crate::db::open(&db_path).await {
        Ok(pool) => blocks::clear(&pool, Arc::new(SystemRunner)).await,
        Err(e) => {
            eprintln!("[!] database {} not opened ({e}): only the chain is removed", db_path.display());
            tokio::task::spawn_blocking(|| super::chain::clear(&SystemRunner)).await.unwrap_or_default()
        }
    };
    for line in lines {
        println!("[*] {line}");
    }
    Some(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_known_mode_and_hours_in_range_are_accepted() {
        assert_eq!(parse_update(br#"{"mode":"off"}"#, 24), Some((Mode::Off, 24)));
        assert_eq!(parse_update(br#"{"mode":"own_chain","block_hours":4}"#, 24), Some((Mode::OwnChain, 4)));
        for bad in [
            &br#"{"mode":"OWN_CHAIN"}"#[..],
            br#"{"mode":"iptables"}"#,
            br#"{"block_hours":4}"#,
            br#"{"mode":"off","block_hours":0}"#,
            br#"{"mode":"off","block_hours":8761}"#,
            br#"{"mode":"off","block_hours":"4"}"#,
            br#"{"mode":"off","other":1}"#,
            b"[]",
            b"nope",
        ] {
            assert_eq!(parse_update(bad, 24), None, "{}", String::from_utf8_lossy(bad));
        }
    }
}
