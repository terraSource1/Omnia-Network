// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! `GET /api/host-inventory/hosts/:kind/:id/extras` (session 20b-srv, part D, Admin like the
//! host detail): what the server page shows next to the inventory.
//!
//! - `certificates`: the TLS certificate checks (`service_checks`, kind `tls`) whose host is one of
//!   the server's names or addresses (case-insensitive; a short host name also matches its FQDN),
//!   with the days left the last check measured (`null`: not checked yet).
//! - `port_events`: the newest opened / closed listening ports (`port_watch`), at most
//!   `MAX_EVENTS_SHOWN`.
//! - `log_terms`: the names and addresses to search the log collector for (the page links them).
//! - `perf` (SSH hosts): whether the performance reading runs and how often.
//!
//! The server's names and addresses come from the stored host (`ssh_hosts` / `endpoint_agents`)
//! and its latest snapshot: shown escaped, never used to reach anything.

use super::{perf_job, AGENT, SSH};
use crate::context::AppContext;
use crate::service_checks::{self, Kind, StoredCheck};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use sqlx::SqlitePool;

pub const MAX_EVENTS_SHOWN: i64 = 50;
const MAX_TERMS: usize = 4;

fn refused(status: StatusCode, code: &str) -> Response {
    (status, Json(json!({ "detail": code, "code": code }))).into_response()
}

async fn table_exists(pool: &SqlitePool, table: &str) -> Result<bool, sqlx::Error> {
    let found: Option<i64> = sqlx::query_scalar("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?").bind(table).fetch_optional(pool).await?;
    Ok(found.is_some())
}

/// A host name or address in one comparable form.
fn norm(value: &str) -> String {
    value.trim().trim_start_matches('[').trim_end_matches(']').trim_end_matches('.').to_ascii_lowercase()
}

/// Whether a check's host names this server: equal to one of its names or addresses, or the FQDN
/// of one of its short names.
pub fn names_server(check_host: &str, terms: &[String]) -> bool {
    let host = norm(check_host);
    !host.is_empty()
        && terms.iter().map(|t| norm(t)).filter(|t| !t.is_empty()).any(|t| host == t || (!t.contains('.') && !t.contains(':') && host.starts_with(&format!("{t}."))))
}

/// The server's names and addresses, distinct, at most `MAX_TERMS`. `None`: no such server.
pub async fn terms_of(pool: &SqlitePool, kind: &str, id: i64) -> Result<Option<(String, Vec<String>)>, sqlx::Error> {
    let row: Option<(String, String)> = match kind {
        SSH if table_exists(pool, "ssh_hosts").await? => sqlx::query_as("SELECT name, address FROM ssh_hosts WHERE id = ?").bind(id).fetch_optional(pool).await?,
        AGENT if table_exists(pool, "endpoint_agents").await? => {
            sqlx::query_as("SELECT hostname, last_ip FROM endpoint_agents WHERE id = ?").bind(id).fetch_optional(pool).await?
        }
        _ => None,
    };
    let Some((name, address)) = row else { return Ok(None) };
    let mut candidates = vec![name.clone(), address];
    if table_exists(pool, "host_inventory_meta").await? {
        let reported: Option<String> =
            sqlx::query_scalar("SELECT hostname FROM host_inventory_meta WHERE source_kind = ? AND source_id = ?").bind(kind).bind(id).fetch_optional(pool).await?;
        candidates.extend(reported);
    }
    let mut terms: Vec<String> = Vec::new();
    for c in candidates {
        let c = super::parse::clean(&c, 253);
        if !c.is_empty() && !terms.iter().any(|t| norm(t) == norm(&c)) && terms.len() < MAX_TERMS {
            terms.push(c);
        }
    }
    Ok(Some((name, terms)))
}

fn certificate(check: &StoredCheck) -> Value {
    let last = check.last.as_ref();
    json!({
        "id": check.id,
        "name": check.input.name,
        "host": check.input.host,
        "port": check.input.port,
        "enabled": check.input.enabled,
        "days_left": last.and_then(|l| l.days_left),
        "error": last.and_then(|l| l.error),
        "last_checked_at": check.last_checked_at,
    })
}

async fn port_events(pool: &SqlitePool, kind: &str, id: i64) -> Result<Vec<Value>, sqlx::Error> {
    if !table_exists(pool, "host_port_events").await? {
        return Ok(Vec::new());
    }
    let rows: Vec<(String, i64, String, Option<String>, String, bool)> = sqlx::query_as(
        "SELECT proto, port, event, process, at, alerted FROM host_port_events WHERE source_kind = ? AND source_id = ? ORDER BY id DESC LIMIT ?",
    )
    .bind(kind)
    .bind(id)
    .bind(MAX_EVENTS_SHOWN)
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().map(|(proto, port, event, process, at, alerted)| json!({ "proto": proto, "port": port, "event": event, "process": process, "at": at, "alerted": alerted })).collect())
}

pub async fn extras_body(ctx: &AppContext, kind: &str, id: i64) -> Result<Option<Value>, sqlx::Error> {
    let Some((name, terms)) = terms_of(&ctx.pool, kind, id).await? else { return Ok(None) };
    let certificates: Vec<Value> =
        service_checks::list(&ctx.pool).await?.iter().filter(|c| c.input.kind == Kind::Tls && names_server(&c.input.host, &terms)).map(certificate).collect();
    let perf = if kind == SSH {
        json!({ "enabled": perf_job::enabled(&ctx.pool).await, "interval_minutes": perf_job::interval_minutes(&ctx.pool).await })
    } else {
        Value::Null
    };
    Ok(Some(json!({
        "kind": kind,
        "id": id,
        "name": name,
        "log_terms": terms,
        "certificates": certificates,
        "port_events": port_events(&ctx.pool, kind, id).await?,
        "perf": perf,
    })))
}

/// `GET /api/host-inventory/hosts/:kind/:id/extras`
pub async fn host_extras(State(ctx): State<AppContext>, Path((kind, raw_id)): Path<(String, String)>) -> Response {
    let kind = match kind.as_str() {
        SSH => SSH,
        AGENT => AGENT,
        _ => return refused(StatusCode::BAD_REQUEST, "bad_kind"),
    };
    let id = match crate::util_parse::int_path("id", raw_id) {
        Ok(id) => id,
        Err(r) => return r,
    };
    match extras_body(&ctx, kind, id).await {
        Ok(Some(body)) => Json(body).into_response(),
        Ok(None) => refused(StatusCode::NOT_FOUND, "not_found"),
        Err(e) => {
            tracing::warn!("host extras {kind} {id}: {e}");
            refused(StatusCode::INTERNAL_SERVER_ERROR, "storage")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_check_names_the_server_by_name_address_or_fqdn() {
        let terms = vec!["web1".to_string(), "192.0.2.10".to_string(), "Mail.Example.org".to_string()];
        for host in ["web1", "WEB1.", "web1.example.org", "192.0.2.10", "mail.example.org", " mail.example.org. "] {
            assert!(names_server(host, &terms), "{host}");
        }
        for host in ["web10", "web1example.org", "192.0.2.100", "example.org", "x.mail.example.org", ""] {
            assert!(!names_server(host, &terms), "{host}");
        }
        // an address is never taken as a short name
        assert!(!names_server("192.0.2.10.example.org", &terms));
        assert!(!names_server("anything", &[String::new()]));
    }
}
