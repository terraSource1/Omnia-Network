// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Read API of the server inventory (part C, Operational; never creates the inventory tables).
//!
//! - `GET /api/host-inventory/hosts`: `{hosts, total}`, every SSH host and every agent that sent
//!   inventory data, each flat: `kind, id, name, os_name, os_id, os_version, collected_at,
//!   last_error` (null before the first collection), the counts `packages, ports, connections,
//!   security_updates, findings, kev, critical, possible_false_positives`, plus `address, port,
//!   enabled, last_collected_at` (SSH) or `os, last_seen, revoked` (agent).
//! - `GET /api/host-inventory/hosts/:kind/:id?page=&limit=&q=` (`kind`: `ssh` | `agent`; 404
//!   `not_found` when the host does not exist or was never collected): `name`, `host`, `meta`,
//!   `packages` paged `{items, total, page, per_page}` (pages from 1, `limit` at most 100, `q` a
//!   name search), and the whole lists, already capped by the collection: `ports`,
//!   `connections`, `security_updates`, `findings` (KEV first, each with
//!   `distro_may_have_patched`), with `vuln` the vulnerability summary (null before the first
//!   check). A process the account could not see is `null`. An agent's packages are its
//!   software list. `server_checks` (session 20a-net): `{to_fix: [{check, severity, subject,
//!   fix}], not_checked: [..]}` from `server_checks::report_json`, `null` before the first read.
//!
//! Every value is untrusted text from a server: the UI escapes it. Refusals are
//! `{"detail": <English text>, "code": <fixed code>}`: `bad_kind`, `not_found`, `storage`.

use super::{db, AGENT, SSH};
use crate::context::AppContext;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Map, Value};
use sqlx::sqlite::SqliteRow;
use sqlx::{Row, SqlitePool};
use std::collections::HashMap;

pub const PER_PAGE: i64 = 100;
/// Findings kept per asset at most (`vuln::Caps::findings_per_asset`, full profile).
const MAX_FINDINGS: usize = 500;
const MAX_PAGE: i64 = 10_000;
const MAX_SEARCH_CHARS: usize = 64;
/// Hosts listed at most per kind (SSH hosts are capped at 500 by part A).
const MAX_LISTED: i64 = 2000;

fn refused(status: StatusCode, text: &str, code: &str) -> Response {
    (status, Json(json!({ "detail": text, "code": code }))).into_response()
}

fn storage_error(e: sqlx::Error) -> Response {
    tracing::warn!("host inventory read failed: {e}");
    refused(StatusCode::INTERNAL_SERVER_ERROR, "Storage error", "storage")
}

async fn table_exists(pool: &SqlitePool, table: &str) -> Result<bool, sqlx::Error> {
    let found: Option<i64> = sqlx::query_scalar("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?").bind(table).fetch_optional(pool).await?;
    Ok(found.is_some())
}

/// The vulnerability tables with their session 19f columns, when they exist (they are created by
/// the vulnerability module, not by a read).
async fn vuln_ready(pool: &SqlitePool) -> Result<bool, sqlx::Error> {
    if !table_exists(pool, "vuln_assets").await? {
        return Ok(false);
    }
    crate::vuln::store::ensure_tables(pool).await?;
    Ok(true)
}

#[derive(Clone, Copy)]
enum Col {
    Text,
    OptText,
    Int,
    OptInt,
    OptReal,
    Bool,
}

fn row_json(row: &SqliteRow, cols: &[(&str, Col)]) -> Value {
    let mut map = Map::new();
    for (i, (name, col)) in cols.iter().enumerate() {
        let value = match col {
            Col::Text => json!(row.try_get::<Option<String>, _>(i).ok().flatten().unwrap_or_default()),
            Col::OptText => json!(row.try_get::<Option<String>, _>(i).ok().flatten()),
            Col::Int => json!(row.try_get::<Option<i64>, _>(i).ok().flatten().unwrap_or(0)),
            Col::OptInt => json!(row.try_get::<Option<i64>, _>(i).ok().flatten()),
            Col::OptReal => json!(row.try_get::<Option<f64>, _>(i).ok().flatten()),
            Col::Bool => json!(row.try_get::<Option<bool>, _>(i).ok().flatten().unwrap_or(false)),
        };
        map.insert((*name).to_string(), value);
    }
    Value::Object(map)
}

/// `(kind, id) → n` from a `SELECT kind, id, n ... GROUP BY` query.
async fn grouped(pool: &SqlitePool, sql: &str) -> Result<HashMap<(String, i64), i64>, sqlx::Error> {
    let rows: Vec<(String, i64, i64)> = sqlx::query_as(sql).fetch_all(pool).await?;
    Ok(rows.into_iter().map(|(kind, id, n)| ((kind, id), n)).collect())
}

const SSH_HOST_COLS: &[(&str, Col)] = &[
    ("id", Col::Int),
    ("name", Col::Text),
    ("address", Col::Text),
    ("port", Col::Int),
    ("enabled", Col::Bool),
    ("last_collected_at", Col::OptText),
    ("last_error", Col::OptText),
];
const AGENT_HOST_COLS: &[(&str, Col)] = &[("id", Col::Int), ("name", Col::Text), ("os", Col::Text), ("last_seen", Col::OptReal), ("revoked", Col::Bool)];
const META_COLS: &[(&str, Col)] = &[
    ("hostname", Col::Text),
    ("os_id", Col::Text),
    ("os_version", Col::Text),
    ("os_name", Col::Text),
    ("collected_at", Col::Text),
    ("packages_truncated", Col::Bool),
    ("ports_truncated", Col::Bool),
    ("connections_truncated", Col::Bool),
    ("updates_truncated", Col::Bool),
    ("last_error", Col::OptText),
];
const META_FIELDS: &str = "hostname, os_id, os_version, os_name, collected_at, packages_truncated, ports_truncated, connections_truncated, \
     updates_truncated, last_error";
const SSH_HOSTS_SELECT: &str = "SELECT id, name, address, port, enabled, last_collected_at, last_error FROM ssh_hosts";
/// Agents that sent inventory data (part B) and still exist.
const AGENT_HOSTS_SELECT: &str = "SELECT id, hostname, os, last_seen, revoked FROM endpoint_agents WHERE id IN (\
     SELECT source_id FROM host_inventory_meta WHERE source_kind = 'agent' UNION SELECT source_id FROM host_ports WHERE source_kind = 'agent' \
     UNION SELECT source_id FROM host_connections WHERE source_kind = 'agent' UNION SELECT source_id FROM host_security_updates WHERE source_kind = 'agent')";

/// Counts of every host, by (kind, id).
struct Counts {
    by_name: Vec<(&'static str, HashMap<(String, i64), i64>)>,
}

impl Counts {
    async fn read(pool: &SqlitePool) -> Result<Counts, sqlx::Error> {
        let mut by_name = Vec::new();
        for (name, table) in [("packages", "host_packages"), ("ports", "host_ports"), ("connections", "host_connections"), ("security_updates", "host_security_updates")] {
            let mut counts = grouped(pool, &format!("SELECT source_kind, source_id, COUNT(*) FROM {table} GROUP BY source_kind, source_id")).await?;
            if name == "packages" && table_exists(pool, "endpoint_software").await? {
                counts.extend(grouped(pool, "SELECT 'agent', agent_id, COUNT(*) FROM endpoint_software GROUP BY agent_id").await?);
            }
            by_name.push((name, counts));
        }
        if vuln_ready(pool).await? {
            for column in ["findings", "kev", "critical"] {
                let sql = format!("SELECT asset_kind, asset_id, {column} FROM vuln_assets WHERE asset_kind IN ('ssh', 'agent')");
                by_name.push((column, grouped(pool, &sql).await?));
            }
            let flagged = "SELECT asset_kind, asset_id, COUNT(*) FROM vuln_findings WHERE distro_may_have_patched = 1 \
                           AND asset_kind IN ('ssh', 'agent') GROUP BY asset_kind, asset_id";
            by_name.push(("possible_false_positives", grouped(pool, flagged).await?));
        }
        Ok(Counts { by_name })
    }

    fn of(&self, kind: &str, id: i64) -> Map<String, Value> {
        let key = (kind.to_string(), id);
        let mut map = Map::new();
        for name in ["packages", "ports", "connections", "security_updates", "findings", "kev", "critical", "possible_false_positives"] {
            let n = self.by_name.iter().find(|(n, _)| *n == name).and_then(|(_, counts)| counts.get(&key)).copied().unwrap_or(0);
            map.insert(name.to_string(), json!(n));
        }
        map
    }
}

/// The snapshot meta of every host, by (kind, id).
async fn metas(pool: &SqlitePool) -> Result<HashMap<(String, i64), Value>, sqlx::Error> {
    let mut out = HashMap::new();
    for row in sqlx::query(&format!("SELECT {META_FIELDS}, source_kind, source_id FROM host_inventory_meta")).fetch_all(pool).await? {
        let n = META_COLS.len();
        let key = (row.try_get::<String, _>(n).unwrap_or_default(), row.try_get::<i64, _>(n + 1).unwrap_or_default());
        out.insert(key, row_json(&row, META_COLS));
    }
    Ok(out)
}

async fn hosts_body(pool: &SqlitePool) -> Result<Value, sqlx::Error> {
    if !db::schema_present(pool).await? {
        return Ok(json!({ "hosts": [], "total": 0 }));
    }
    let counts = Counts::read(pool).await?;
    let metas = metas(pool).await?;
    let mut hosts = Vec::new();
    let ssh_rows = sqlx::query(&format!("{SSH_HOSTS_SELECT} ORDER BY name, id LIMIT ?")).bind(MAX_LISTED).fetch_all(pool).await?;
    let agent_rows = if table_exists(pool, "endpoint_agents").await? {
        sqlx::query(&format!("{AGENT_HOSTS_SELECT} ORDER BY hostname, id LIMIT ?")).bind(MAX_LISTED).fetch_all(pool).await?
    } else {
        Vec::new()
    };
    for (kind, rows, cols) in [(SSH, &ssh_rows, SSH_HOST_COLS), (AGENT, &agent_rows, AGENT_HOST_COLS)] {
        for row in rows {
            let Value::Object(mut host) = row_json(row, cols) else { continue };
            let id = host.get("id").and_then(Value::as_i64).unwrap_or_default();
            let meta = metas.get(&(kind.to_string(), id));
            let field = |name: &str| meta.map_or(Value::Null, |m| m[name].clone());
            host.insert("kind".into(), json!(kind));
            for name in ["os_name", "os_id", "os_version", "collected_at"] {
                host.insert(name.into(), field(name));
            }
            // the SSH host's own error code (last attempt) first, else the snapshot's
            if host.get("last_error").map_or(true, Value::is_null) {
                host.insert("last_error".into(), field("last_error"));
            }
            host.extend(counts.of(kind, id));
            hosts.push(Value::Object(host));
        }
    }
    Ok(json!({ "total": hosts.len(), "hosts": hosts }))
}

/// `GET /api/host-inventory/hosts`
pub async fn list_hosts(State(ctx): State<AppContext>) -> Response {
    match hosts_body(&ctx.pool).await {
        Ok(body) => Json(body).into_response(),
        Err(e) => storage_error(e),
    }
}

/// One paged list of a host. `from` holds two placeholders, bound to the kind and the id.
struct Section {
    select: &'static str,
    from: &'static str,
    order: &'static str,
    cols: &'static [(&'static str, Col)],
}

const PACKAGES: Section = Section {
    select: "SELECT name, version, kind",
    from: "FROM host_packages WHERE source_kind = ? AND source_id = ?",
    order: "ORDER BY name, version",
    cols: &[("name", Col::Text), ("version", Col::Text), ("kind", Col::Text)],
};
/// An agent's packages are its software list (`? = 'agent'` keeps the two placeholders).
const AGENT_PACKAGES: Section = Section {
    select: "SELECT name, version, kind",
    from: "FROM endpoint_software WHERE ? = 'agent' AND agent_id = ?",
    order: "ORDER BY name, version",
    cols: PACKAGES.cols,
};
const PORTS: Section = Section {
    select: "SELECT proto, addr, port, process, pid",
    from: "FROM host_ports WHERE source_kind = ? AND source_id = ?",
    order: "ORDER BY port, proto, addr",
    cols: &[("proto", Col::Text), ("addr", Col::Text), ("port", Col::Int), ("process", Col::OptText), ("pid", Col::OptInt)],
};
const CONNECTIONS: Section = Section {
    select: "SELECT proto, local_addr, local_port, remote_addr, remote_port, state, process, pid",
    from: "FROM host_connections WHERE source_kind = ? AND source_id = ?",
    order: "ORDER BY local_port, remote_addr, remote_port",
    cols: &[
        ("proto", Col::Text),
        ("local_addr", Col::Text),
        ("local_port", Col::Int),
        ("remote_addr", Col::Text),
        ("remote_port", Col::Int),
        ("state", Col::Text),
        ("process", Col::OptText),
        ("pid", Col::OptInt),
    ],
};
const UPDATES: Section = Section {
    select: "SELECT package, installed, available, origin",
    from: "FROM host_security_updates WHERE source_kind = ? AND source_id = ?",
    order: "ORDER BY package, origin",
    cols: &[("package", Col::Text), ("installed", Col::Text), ("available", Col::Text), ("origin", Col::Text)],
};
const FINDINGS: Section = Section {
    select: "SELECT f.cve_id, f.product, f.version, f.severity, f.cvss, f.kev, f.fixed, f.source, f.distro_may_have_patched, c.summary",
    from: "FROM vuln_findings f LEFT JOIN vuln_cves c ON c.id = f.cve_id WHERE f.asset_kind = ? AND f.asset_id = ?",
    order: "ORDER BY f.kev DESC, CASE f.severity WHEN 'CRITICAL' THEN 4 WHEN 'HIGH' THEN 3 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 1 ELSE 0 END DESC, \
            f.cvss DESC, f.cve_id",
    cols: &[
        ("cve_id", Col::Text),
        ("product", Col::Text),
        ("version", Col::Text),
        ("severity", Col::Text),
        ("cvss", Col::OptReal),
        ("kev", Col::Bool),
        ("fixed", Col::Text),
        ("source", Col::Text),
        ("distro_may_have_patched", Col::Bool),
        ("summary", Col::Text),
    ],
};

/// `%`, `_` and `\` matched literally in a `LIKE ... ESCAPE '\'` pattern.
fn like_pattern(search: &str) -> String {
    let escaped: String = search.chars().flat_map(|c| if matches!(c, '%' | '_' | '\\') { vec!['\\', c] } else { vec![c] }).collect();
    format!("%{escaped}%")
}

fn empty_page(page: i64, per_page: i64) -> Value {
    json!({ "items": [], "total": 0, "page": page, "per_page": per_page })
}

/// One page of `s`, optionally filtered by a `LIKE` search on one column.
async fn page_of(pool: &SqlitePool, s: &Section, kind: &str, id: i64, page: i64, per_page: i64, search: Option<(&str, &str)>) -> Result<Value, sqlx::Error> {
    let (filter, pattern) = match search {
        Some((column, text)) if !text.is_empty() => (format!(" AND {column} LIKE ? ESCAPE '\\'"), Some(like_pattern(text))),
        _ => (String::new(), None),
    };
    let count_sql = format!("SELECT COUNT(*) {}{filter}", s.from);
    let mut count = sqlx::query_scalar::<_, i64>(&count_sql).bind(kind).bind(id);
    if let Some(p) = &pattern {
        count = count.bind(p);
    }
    let total = count.fetch_one(pool).await?;
    let rows_sql = format!("{} {}{filter} {} LIMIT ? OFFSET ?", s.select, s.from, s.order);
    let mut rows = sqlx::query(&rows_sql).bind(kind).bind(id);
    if let Some(p) = &pattern {
        rows = rows.bind(p);
    }
    let rows = rows.bind(per_page).bind((page - 1) * per_page).fetch_all(pool).await?;
    let items: Vec<Value> = rows.iter().map(|row| row_json(row, s.cols)).collect();
    Ok(json!({ "items": items, "total": total, "page": page, "per_page": per_page }))
}

/// Every row of `s` up to `max` (the cap the collection already applied).
async fn all_of(pool: &SqlitePool, s: &Section, kind: &str, id: i64, max: usize) -> Result<Value, sqlx::Error> {
    let sql = format!("{} {} {} LIMIT ?", s.select, s.from, s.order);
    let rows = sqlx::query(&sql).bind(kind).bind(id).bind(max as i64).fetch_all(pool).await?;
    Ok(Value::Array(rows.iter().map(|row| row_json(row, s.cols)).collect()))
}

fn page_param(params: &HashMap<String, String>, name: &str) -> i64 {
    params.get(name).and_then(|v| v.trim().parse::<i64>().ok()).filter(|p| *p >= 1).unwrap_or(1).min(MAX_PAGE)
}

/// Whether the host has a snapshot: its meta row, or for an agent any ports, connections or
/// security updates it sent (part B may store those without a meta row).
async fn collected(pool: &SqlitePool, kind: &str, id: i64) -> Result<bool, sqlx::Error> {
    let tables: &[&str] = if kind == AGENT { &["host_inventory_meta", "host_ports", "host_connections", "host_security_updates"] } else { &["host_inventory_meta"] };
    for table in tables {
        let found: Option<i64> =
            sqlx::query_scalar(&format!("SELECT 1 FROM {table} WHERE source_kind = ? AND source_id = ? LIMIT 1")).bind(kind).bind(id).fetch_optional(pool).await?;
        if found.is_some() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The host row (`None`: no such host).
async fn host_row(pool: &SqlitePool, kind: &str, id: i64) -> Result<Option<Value>, sqlx::Error> {
    let (table, select, cols) = if kind == SSH { ("ssh_hosts", SSH_HOSTS_SELECT, SSH_HOST_COLS) } else { ("endpoint_agents", "SELECT id, hostname, os, last_seen, revoked FROM endpoint_agents", AGENT_HOST_COLS) };
    if !table_exists(pool, table).await? {
        return Ok(None);
    }
    let row = sqlx::query(&format!("{select} WHERE id = ?")).bind(id).fetch_optional(pool).await?;
    Ok(row.map(|row| row_json(&row, cols)))
}

async fn vuln_summary(pool: &SqlitePool, kind: &str, id: i64) -> Result<Value, sqlx::Error> {
    let row = sqlx::query(
        "SELECT items, identified, not_identified, findings, kev, critical, security_updates, truncated, checked_at FROM vuln_assets \
         WHERE asset_kind = ? AND asset_id = ?",
    )
    .bind(kind)
    .bind(id)
    .fetch_optional(pool)
    .await?;
    let cols = [
        ("items", Col::Int),
        ("identified", Col::Int),
        ("not_identified", Col::Int),
        ("findings", Col::Int),
        ("kev", Col::Int),
        ("critical", Col::Int),
        ("security_updates", Col::Int),
        ("truncated", Col::Bool),
        ("checked_at", Col::OptReal),
    ];
    Ok(row.map_or(Value::Null, |row| row_json(&row, &cols)))
}

/// `None`: no such host, or never collected.
async fn detail_body(pool: &SqlitePool, kind: &str, id: i64, params: &HashMap<String, String>) -> Result<Option<Value>, sqlx::Error> {
    if !db::schema_present(pool).await? || !collected(pool, kind, id).await? {
        return Ok(None);
    }
    let Some(host) = host_row(pool, kind, id).await? else { return Ok(None) };
    let search: String = params.get("q").map(|q| crate::host_inventory::parse::clean(q, MAX_SEARCH_CHARS)).unwrap_or_default();
    let page = page_param(params, "page");
    let per_page = params.get("limit").and_then(|v| v.trim().parse::<i64>().ok()).filter(|n| *n >= 1).map_or(PER_PAGE, |n| n.min(PER_PAGE));
    let (packages_section, packages_ready) = if kind == AGENT { (&AGENT_PACKAGES, table_exists(pool, "endpoint_software").await?) } else { (&PACKAGES, true) };
    let packages = if packages_ready {
        page_of(pool, packages_section, kind, id, page, per_page, Some(("name", &search))).await?
    } else {
        empty_page(page, per_page)
    };
    let caps = super::Caps::FULL;
    let sql = format!("SELECT {META_FIELDS} FROM host_inventory_meta WHERE source_kind = ? AND source_id = ?");
    let meta = sqlx::query(&sql).bind(kind).bind(id).fetch_optional(pool).await?.map_or(Value::Null, |row| row_json(&row, META_COLS));
    let (vuln, findings) = if vuln_ready(pool).await? {
        (vuln_summary(pool, kind, id).await?, all_of(pool, &FINDINGS, kind, id, MAX_FINDINGS).await?)
    } else {
        (Value::Null, json!([]))
    };
    let mut body = Map::new();
    body.insert("kind".into(), json!(kind));
    body.insert("id".into(), json!(id));
    body.insert("name".into(), host["name"].clone());
    body.insert("host".into(), host);
    body.insert("meta".into(), meta);
    body.insert("q".into(), json!(search));
    body.insert("packages".into(), packages);
    body.insert("ports".into(), all_of(pool, &PORTS, kind, id, caps.ports).await?);
    body.insert("connections".into(), all_of(pool, &CONNECTIONS, kind, id, caps.connections).await?);
    body.insert("security_updates".into(), all_of(pool, &UPDATES, kind, id, caps.security_updates).await?);
    body.insert("vuln".into(), vuln);
    body.insert("findings".into(), findings);
    let ssh_port = if kind == SSH { body["host"]["port"].as_u64().and_then(|p| u16::try_from(p).ok()) } else { None };
    body.insert("server_checks".into(), super::server_checks::report_json(pool, kind, id, ssh_port).await?);
    Ok(Some(Value::Object(body)))
}

/// `GET /api/host-inventory/hosts/:kind/:id`
pub async fn host_detail(State(ctx): State<AppContext>, Path((kind, raw_id)): Path<(String, String)>, Query(params): Query<HashMap<String, String>>) -> Response {
    if kind != SSH && kind != AGENT {
        return refused(StatusCode::BAD_REQUEST, "Unknown host kind", "bad_kind");
    }
    let id = match crate::util_parse::int_path("id", raw_id) {
        Ok(id) => id,
        Err(r) => return r,
    };
    match detail_body(&ctx.pool, &kind, id, &params).await {
        Ok(Some(body)) => Json(body).into_response(),
        Ok(None) => refused(StatusCode::NOT_FOUND, "Host not found", "not_found"),
        Err(e) => storage_error(e),
    }
}
