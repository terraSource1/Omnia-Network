// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Omnia Autopilot `device_assignment`: subnet rules (`/api/automations/assignment-rules`) that
//! propose the department (`Reparto`) of a registered device from its IPv4 address.
//!
//! The rules live in a Rust-only table, created lazily. The decision is fixed: the most specific
//! rule whose subnet holds the device's IP names the department. The activity goes at most to
//! `confirm`, so a person always approves the change; the handler re-reads the asset and the rule
//! and uses only the values it read and validated itself.

use crate::automation::{self, AutomationLevel};
use crate::automation_log::{self, HandlerOutcome, NewEntry};
use crate::context::AppContext;
use crate::py_compat::internal_server_error;
use crate::security_routes::current_user;
use crate::server_msg::Msg;
use crate::validation::{parse_body, required, text, Field};
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use sqlx::SqlitePool;
use std::fmt;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::LazyLock;

pub const ACTIVITY: &str = "device_assignment";
pub const ACTION: &str = "assign_department";
const REASON: &str = "subnet_rule";
const ACTOR: &str = "omnia";
const MIN_PREFIX: u8 = 8;
const MAX_PREFIX: u8 = 32;
const MAX_CIDR_CHARS: usize = 64;
const MAX_DEPARTMENT_CHARS: usize = 128;
/// Text shown in an entry's details (it may come from people or scans) is cut to this length.
const MAX_SHOWN_CHARS: usize = 128;
const RULES_PATH: &str = "/api/automations/assignment-rules";

const RULE_FIELDS: [Field; 2] = [required("cidr").max(MAX_CIDR_CHARS), required("department").max(MAX_DEPARTMENT_CHARS)];

/// Sweeps run one at a time, so two of them cannot both find no open entry and write one each.
static SWEEP_LOCK: LazyLock<tokio::sync::Mutex<()>> = LazyLock::new(|| tokio::sync::Mutex::new(()));

/// An IPv4 subnet with its host bits cleared.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    network: Ipv4Addr,
    prefix: u8,
}

impl Cidr {
    /// `a.b.c.d/p` with `p` in 8-32; host bits set are cleared (`10.1.2.3/16` → `10.1.0.0/16`).
    /// Anything else (no prefix, IPv6, spaces inside, signs) is `None`.
    pub fn parse(text: &str) -> Option<Self> {
        let (address, prefix) = text.trim().split_once('/')?;
        if prefix.is_empty() || prefix.len() > 2 || !prefix.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let prefix: u8 = prefix.parse().ok()?;
        if !(MIN_PREFIX..=MAX_PREFIX).contains(&prefix) {
            return None;
        }
        let address: Ipv4Addr = address.parse().ok()?;
        Some(Self { network: Ipv4Addr::from(u32::from(address) & mask(prefix)), prefix })
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        u32::from(ip) & mask(self.prefix) == u32::from(self.network)
    }

    pub fn prefix(&self) -> u8 {
        self.prefix
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix)
    }
}

fn mask(prefix: u8) -> u32 {
    u32::MAX.checked_shl(u32::from(MAX_PREFIX - prefix)).unwrap_or(0)
}

#[derive(Debug, Clone)]
struct Rule {
    id: i64,
    cidr: Cidr,
    department: String,
}

/// The most specific rule holding `ip` (CIDRs are unique, so prefixes of matches never tie).
fn best_match(rules: &[Rule], ip: Ipv4Addr) -> Option<&Rule> {
    rules.iter().filter(|r| r.cidr.contains(ip)).max_by_key(|r| r.cidr.prefix())
}

/// `AA:BB:CC:DD:EE:FF` after upper-casing, or `None`.
pub(crate) fn valid_mac(raw: &str) -> Option<String> {
    let mac = raw.trim().to_ascii_uppercase();
    let ok = mac.len() == 17
        && mac.split(':').count() == 6
        && mac.split(':').all(|part| part.len() == 2 && part.bytes().all(|b| b.is_ascii_hexdigit()));
    ok.then_some(mac)
}

/// Text for display only: control characters removed, at most 128 characters.
fn shown(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).take(MAX_SHOWN_CHARS).collect()
}

use crate::util_time::now_iso;

async fn ensure_table(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS device_assignment_rules (id INTEGER PRIMARY KEY AUTOINCREMENT, cidr TEXT NOT NULL UNIQUE, \
         department TEXT NOT NULL, created_at TEXT NOT NULL, created_by TEXT NOT NULL);",
    )
    .execute(pool)
    .await
    .map(|_| ())
}

/// The stored rules; a row whose CIDR no longer parses is skipped (it can only come from outside
/// the API).
async fn load_rules(pool: &SqlitePool) -> Result<Vec<Rule>, sqlx::Error> {
    ensure_table(pool).await?;
    let rows: Vec<(i64, String, String)> = sqlx::query_as("SELECT id, cidr, department FROM device_assignment_rules ORDER BY id;").fetch_all(pool).await?;
    Ok(rows.into_iter().filter_map(|(id, cidr, department)| Some(Rule { id, cidr: Cidr::parse(&cidr)?, department })).collect())
}

/// Whether `name` is a department, as `/api/departments` lists them (`departments` and the older
/// `Settori_Aziendali`, either of which may be missing).
async fn department_exists(pool: &SqlitePool, name: &str) -> bool {
    if name.trim().is_empty() {
        return false;
    }
    for sql in ["SELECT 1 FROM departments WHERE TRIM(name) = ? LIMIT 1", "SELECT 1 FROM Settori_Aziendali WHERE TRIM(Nome) = ? LIMIT 1"] {
        if let Ok(Some(_)) = sqlx::query_scalar::<_, i64>(sql).bind(name.trim()).fetch_optional(pool).await {
            return true;
        }
    }
    false
}

/// The department the most specific rule gives `ip`, if that department still exists.
pub async fn department_for(ctx: &AppContext, ip: Ipv4Addr) -> Option<String> {
    let rules = load_rules(&ctx.pool).await.map_err(|e| tracing::warn!("assignment rules not readable: {e}")).ok()?;
    let department = best_match(&rules, ip)?.department.clone();
    department_exists(&ctx.pool, &department).await.then_some(department)
}

/// Proposes the department of every registered device whose IP a rule covers and whose `Reparto`
/// differs: `suggest` → `proposed`, `confirm` → `awaiting_confirmation` (the activity never runs
/// by itself). At most one open entry per device.
pub async fn sweep(ctx: &AppContext) {
    if let Err(e) = sweep_once(ctx).await {
        tracing::warn!("device assignment sweep failed: {e}");
    }
}

async fn sweep_once(ctx: &AppContext) -> Result<(), sqlx::Error> {
    let level = automation::level(ctx, ACTIVITY).await;
    let status = match level {
        AutomationLevel::Off => return Ok(()),
        AutomationLevel::Suggest => "proposed",
        AutomationLevel::Confirm | AutomationLevel::Auto => "awaiting_confirmation",
    };
    let _guard = SWEEP_LOCK.lock().await;
    let rules = load_rules(&ctx.pool).await?;
    if rules.is_empty() {
        return Ok(());
    }
    let assets: Vec<(i64, Option<String>, Option<String>, Option<String>)> =
        sqlx::query_as("SELECT ID, MAC_Address, IP_Address, Reparto FROM Asset_Hardware;").fetch_all(&ctx.pool).await?;
    for (asset_id, mac, ip, reparto) in assets {
        let (Some(mac), Some(ip)) = (mac.as_deref().and_then(valid_mac), ip.and_then(|ip| ip.trim().parse::<Ipv4Addr>().ok())) else {
            continue;
        };
        let Some(rule) = best_match(&rules, ip) else { continue };
        let from = reparto.unwrap_or_default();
        if from.trim() == rule.department || !department_exists(&ctx.pool, &rule.department).await {
            continue;
        }
        if automation_log::has_open(ctx, ACTIVITY, ACTION, &mac).await {
            continue;
        }
        let entry = NewEntry {
            activity: ACTIVITY.into(),
            action: ACTION.into(),
            target: mac.clone(),
            level: level.as_str().into(),
            status: status.into(),
            reason: REASON.into(),
            actor: ACTOR.into(),
            details: json!({
                "asset_id": asset_id, "mac": mac, "ip": ip.to_string(), "from": shown(&from),
                "to": shown(&rule.department), "rule_id": rule.id, "cidr": rule.cidr.to_string(),
            }),
            undo: None,
        };
        automation_log::record(ctx, entry).await?;
    }
    Ok(())
}

/// `assign_department` (payload: an entry's details). Re-reads the asset (same MAC, IP still
/// covered) and the rule (still there, still the most specific match, department still existing)
/// and sets `Reparto` only if it is unchanged since read. Undo restores the previous value.
pub async fn assign_department(ctx: &AppContext, payload: &Value) -> HandlerOutcome {
    match assign(ctx, payload).await {
        Ok(outcome) => outcome,
        Err(e) => {
            tracing::warn!("assign_department: {e}");
            HandlerOutcome::Failed("database error".into())
        }
    }
}

async fn assign(ctx: &AppContext, payload: &Value) -> Result<HandlerOutcome, sqlx::Error> {
    let failed = |reason: &str| Ok(HandlerOutcome::Failed(reason.into()));
    let (Some(asset_id), Some(rule_id), Some(mac)) = (payload["asset_id"].as_i64(), payload["rule_id"].as_i64(), payload["mac"].as_str().and_then(valid_mac)) else {
        return failed("invalid payload");
    };
    let asset: Option<(Option<String>, Option<String>, Option<String>)> =
        sqlx::query_as("SELECT MAC_Address, IP_Address, Reparto FROM Asset_Hardware WHERE ID = ?;").bind(asset_id).fetch_optional(&ctx.pool).await?;
    let Some((asset_mac, asset_ip, from)) = asset else {
        return failed("asset not found");
    };
    if asset_mac.as_deref().and_then(valid_mac).as_deref() != Some(mac.as_str()) {
        return failed("changed since");
    }
    let Some(ip) = asset_ip.and_then(|ip| ip.trim().parse::<Ipv4Addr>().ok()) else {
        return failed("changed since");
    };
    let rules = load_rules(&ctx.pool).await?;
    let Some(rule) = best_match(&rules, ip).filter(|r| r.id == rule_id) else {
        return failed("rule no longer applies");
    };
    if !department_exists(&ctx.pool, &rule.department).await {
        return failed("department not found");
    }
    let from = from.unwrap_or_default();
    if from.trim() == rule.department {
        return failed("already assigned");
    }
    let updated = sqlx::query("UPDATE Asset_Hardware SET Reparto = ? WHERE ID = ? AND COALESCE(Reparto, '') = ?;")
        .bind(&rule.department)
        .bind(asset_id)
        .bind(&from)
        .execute(&ctx.pool)
        .await?
        .rows_affected();
    if updated == 0 {
        return failed("changed since");
    }
    Ok(HandlerOutcome::DoneWithUndo(json!({ "asset_id": asset_id, "from": from, "to": rule.department })))
}

/// `undo:assign_department` (payload written by `assign_department`): puts `from` back only while
/// `Reparto` is still `to`.
pub async fn undo_assign_department(ctx: &AppContext, payload: &Value) -> HandlerOutcome {
    let (Some(asset_id), Some(from), Some(to)) = (payload["asset_id"].as_i64(), payload["from"].as_str(), payload["to"].as_str()) else {
        return HandlerOutcome::Failed("invalid payload".into());
    };
    let result = sqlx::query("UPDATE Asset_Hardware SET Reparto = ? WHERE ID = ? AND Reparto = ?;").bind(from).bind(asset_id).bind(to).execute(&ctx.pool).await;
    match result {
        Ok(done) if done.rows_affected() > 0 => HandlerOutcome::Done,
        Ok(_) => HandlerOutcome::Failed("changed since".into()),
        Err(e) => {
            tracing::warn!("undo:assign_department: {e}");
            HandlerOutcome::Failed("database error".into())
        }
    }
}

fn rule_json(row: (i64, String, String, String, String)) -> Value {
    let (id, cidr, department, created_at, created_by) = row;
    json!({ "id": id, "cidr": cidr, "department": department, "created_at": created_at, "created_by": created_by })
}

const RULE_COLUMNS: &str = "id, cidr, department, created_at, created_by";

fn storage_error(e: sqlx::Error) -> Response {
    tracing::warn!("assignment rules not readable or writable: {e}");
    internal_server_error()
}

pub async fn list_rules(State(ctx): State<AppContext>) -> Response {
    if let Err(e) = ensure_table(&ctx.pool).await {
        return storage_error(e);
    }
    match sqlx::query_as(&format!("SELECT {RULE_COLUMNS} FROM device_assignment_rules ORDER BY id;")).fetch_all(&ctx.pool).await {
        Ok(rows) => Json(json!({ "rules": rows.into_iter().map(rule_json).collect::<Vec<_>>() })).into_response(),
        Err(e) => storage_error(e),
    }
}

/// A refusal: the English `detail` as before, and the same as a code in `detail_msg`.
fn refused(status: StatusCode, text: &str, msg: Msg) -> Response {
    (status, Json(json!({ "detail": text, "detail_msg": msg }))).into_response()
}

/// Adds a rule (`{cidr, department}`), stored normalised, then sweeps so the devices it covers get
/// their proposals at once.
pub async fn create_rule(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    let input = match parse_body(&body, &RULE_FIELDS) {
        Ok(input) => input,
        Err(response) => return response,
    };
    let Some(cidr) = Cidr::parse(&text(&input, "cidr")) else {
        return refused(StatusCode::BAD_REQUEST, "Invalid CIDR: use an IPv4 subnet like 192.168.1.0/24 (prefix 8-32)", Msg::new("assignment.invalid_cidr"));
    };
    let department = text(&input, "department").trim().to_string();
    if !department_exists(&ctx.pool, &department).await {
        return refused(StatusCode::BAD_REQUEST, "Unknown department", Msg::new("assignment.unknown_department"));
    }
    let user = current_user(&ctx, peer, &headers, RULES_PATH).await;
    if let Err(e) = ensure_table(&ctx.pool).await {
        return storage_error(e);
    }
    let inserted = sqlx::query("INSERT INTO device_assignment_rules (cidr, department, created_at, created_by) VALUES (?, ?, ?, ?) ON CONFLICT(cidr) DO NOTHING;")
        .bind(cidr.to_string())
        .bind(&department)
        .bind(now_iso())
        .bind(&user)
        .execute(&ctx.pool)
        .await;
    let id = match inserted {
        Ok(done) if done.rows_affected() == 0 => return refused(StatusCode::BAD_REQUEST, "A rule for this subnet already exists", Msg::new("assignment.rule_exists")),
        Ok(done) => done.last_insert_rowid(),
        Err(e) => return storage_error(e),
    };
    let row = sqlx::query_as(&format!("SELECT {RULE_COLUMNS} FROM device_assignment_rules WHERE id = ?;")).bind(id).fetch_one(&ctx.pool).await;
    let rule = match row {
        Ok(row) => rule_json(row),
        Err(e) => return storage_error(e),
    };
    sweep(&ctx).await;
    (StatusCode::CREATED, Json(rule)).into_response()
}

pub async fn delete_rule(State(ctx): State<AppContext>, Path(raw): Path<String>) -> Response {
    let Ok(id) = raw.parse::<i64>() else {
        let error = json!([{ "type": "int_parsing", "loc": ["path", "id"], "msg": "Input should be a valid integer", "input": raw }]);
        return (StatusCode::UNPROCESSABLE_ENTITY, Json(json!({ "detail": error }))).into_response();
    };
    if let Err(e) = ensure_table(&ctx.pool).await {
        return storage_error(e);
    }
    match sqlx::query("DELETE FROM device_assignment_rules WHERE id = ?;").bind(id).execute(&ctx.pool).await {
        Ok(done) if done.rows_affected() == 0 => refused(StatusCode::NOT_FOUND, "Rule not found", Msg::new("assignment.rule_not_found")),
        Ok(_) => Json(json!({ "status": "success" })).into_response(),
        Err(e) => storage_error(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(id: i64, cidr: &str) -> Rule {
        Rule { id, cidr: Cidr::parse(cidr).unwrap(), department: format!("dept{id}") }
    }

    #[test]
    fn cidr_parsing_accepts_ipv4_prefixes_8_to_32_and_normalises() {
        assert_eq!(Cidr::parse("192.168.1.0/24").unwrap().to_string(), "192.168.1.0/24");
        assert_eq!(Cidr::parse(" 10.1.2.3/16 ").unwrap().to_string(), "10.1.0.0/16");
        assert_eq!(Cidr::parse("10.255.255.255/8").unwrap().to_string(), "10.0.0.0/8");
        assert_eq!(Cidr::parse("10.0.0.7/32").unwrap().to_string(), "10.0.0.7/32");
        assert_eq!(Cidr::parse("172.16.5.130/25").unwrap().to_string(), "172.16.5.128/25");
    }

    #[test]
    fn cidr_parsing_refuses_anything_else() {
        for bad in [
            "", "/", "garbage", "10.0.0.0", "10.0.0.0/", "10.0.0.0/0", "10.0.0.0/7", "10.0.0.0/33", "10.0.0.0/+24", "10.0.0.0/-1",
            "10.0.0.0/024", "10.0.0.0/2 4", "10.0.0/24", "10.0.0.256/24", "10.0.0.0/24/8", "::1/64", "fe80::/10",
            "::ffff:10.0.0.0/104", "10.0.0.0 /24", "10.0.0.0/24; DROP TABLE x", "<b>10.0.0.0</b>/24",
        ] {
            assert_eq!(Cidr::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn contains_respects_the_prefix() {
        let net = Cidr::parse("192.168.1.0/24").unwrap();
        assert!(net.contains("192.168.1.0".parse().unwrap()));
        assert!(net.contains("192.168.1.255".parse().unwrap()));
        assert!(!net.contains("192.168.2.1".parse().unwrap()));
        let host = Cidr::parse("10.0.0.7/32").unwrap();
        assert!(host.contains("10.0.0.7".parse().unwrap()) && !host.contains("10.0.0.8".parse().unwrap()));
        let wide = Cidr::parse("10.0.0.0/8").unwrap();
        assert!(wide.contains("10.200.3.4".parse().unwrap()) && !wide.contains("11.0.0.0".parse().unwrap()));
    }

    #[test]
    fn the_most_specific_rule_wins_whatever_the_order() {
        let rules = [rule(1, "10.0.0.0/8"), rule(2, "10.1.2.0/24"), rule(3, "10.1.0.0/16"), rule(4, "192.168.0.0/16")];
        let pick = |ip: &str| best_match(&rules, ip.parse().unwrap()).map(|r| r.id);
        assert_eq!(pick("10.1.2.3"), Some(2));
        assert_eq!(pick("10.1.3.3"), Some(3));
        assert_eq!(pick("10.9.9.9"), Some(1));
        assert_eq!(pick("192.168.5.5"), Some(4));
        assert_eq!(pick("172.16.0.1"), None);
    }

    #[test]
    fn macs_are_validated_and_upper_cased() {
        assert_eq!(valid_mac("aa:bb:cc:dd:ee:0f").as_deref(), Some("AA:BB:CC:DD:EE:0F"));
        for bad in ["", "AA-BB-CC-DD-EE-FF", "AA:BB:CC:DD:EE", "AA:BB:CC:DD:EE:GG", "AA:BB:CC:DD:EE:FF:00", "AAA:B:CC:DD:EE:FF"] {
            assert_eq!(valid_mac(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn shown_text_loses_control_characters_and_is_capped() {
        assert_eq!(shown("Uff\u{1b}[31mici\n"), "Uff[31mici");
        assert_eq!(shown(&"x".repeat(500)).chars().count(), MAX_SHOWN_CHARS);
    }
}
