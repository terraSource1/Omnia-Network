// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Part A: the inventory of the company's AI agents (`shield_agents`), managed and external, and
//! the rule-based risk level. Contract: spec §Inventory.
//!
//! Risk rules (fixed, no scoring model): each finding is a reason id; the level is
//! - `high` with any of `financial_data`, `health_data`, `credentials_access`,
//!   `payments_permission`, `admin_permission`; with data access (any of the data reasons)
//!   together with `internet_access` or `wildcard_egress`; or with three or more medium reasons;
//! - `unknown` when nothing was declared (no data access or no permissions) and it is not high;
//! - `medium` with any of `no_owner`, `review_overdue`, `personal_data`, `write_permissions`,
//!   `internet_access`, `wildcard_egress`, `external_unmanaged`;
//! - `low` otherwise (`review_missing` and `no_version` are reported but do not raise the level).

use chrono::NaiveDate;
use serde_json::{json, Map, Value};
use sqlx::SqlitePool;
use std::collections::HashMap;

pub const DATA_ACCESS: [&str; 7] = ["none", "internal", "personal", "financial", "health", "credentials", "source_code"];
pub const PERMISSIONS: [&str; 7] = ["read", "write", "execute", "internet", "email", "payments", "admin"];
pub const KINDS: [&str; 2] = ["managed", "external"];
/// Interpreters an entry command may start with (resolved by part B in /usr/bin or /usr/local/bin).
pub const INTERPRETERS: [&str; 5] = ["python3", "node", "java", "bun", "deno"];
pub const MEM_LIMIT_MB: (i64, i64) = (64, 2048);
pub const NPROC_LIMIT: (i64, i64) = (4, 256);
/// 0 = no limit; at most a week.
pub const MAX_RUNTIME_MIN: (i64, i64) = (0, 10_080);
pub const MAX_NAME_CHARS: usize = 100;
pub const MAX_SHORT_CHARS: usize = 200;
pub const MAX_DESCRIPTION_CHARS: usize = 2000;
pub const MAX_COMMAND_ARGS: usize = 32;
pub const MAX_COMMAND_ARG_CHARS: usize = 1024;

const HIGH_REASONS: [&str; 5] = ["financial_data", "health_data", "credentials_access", "payments_permission", "admin_permission"];
const MEDIUM_REASONS: [&str; 7] = ["no_owner", "review_overdue", "personal_data", "write_permissions", "internet_access", "wildcard_egress", "external_unmanaged"];
const DATA_REASONS: [&str; 4] = ["personal_data", "financial_data", "health_data", "credentials_access"];

/// Adds the column part A owns (`integrity`: ok | failed | unknown). Idempotent.
pub async fn ensure_schema(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    super::db::ensure_schema(pool).await?;
    let (present,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM pragma_table_info('shield_agents') WHERE name = 'integrity'").fetch_one(pool).await?;
    if present == 0 {
        if let Err(e) = sqlx::query("ALTER TABLE shield_agents ADD COLUMN integrity TEXT NOT NULL DEFAULT 'unknown'").execute(pool).await {
            // another task added it in the meantime
            if !e.to_string().contains("duplicate column") {
                return Err(e);
            }
        }
    }
    Ok(())
}

/// What the risk rules look at.
#[derive(Debug, Clone, Default)]
pub struct RiskInput<'a> {
    pub kind: &'a str,
    pub owner: &'a str,
    pub review_due: Option<&'a str>,
    pub data_access: &'a [String],
    pub permissions: &'a [String],
    pub has_version: bool,
    /// Egress entries or upstreams exist (the agent can reach the network).
    pub has_egress: bool,
    /// An egress entry is a `*.` suffix.
    pub wildcard_egress: bool,
}

/// The level and the reason ids, in a fixed order.
pub fn assess(input: &RiskInput, today: NaiveDate) -> (&'static str, Vec<&'static str>) {
    let has = |list: &[String], value: &str| list.iter().any(|v| v == value);
    let mut reasons = Vec::new();
    if input.owner.trim().is_empty() {
        reasons.push("no_owner");
    }
    match input.review_due.and_then(|d| NaiveDate::parse_from_str(d, "%Y-%m-%d").ok()) {
        None => reasons.push("review_missing"),
        Some(due) if due < today => reasons.push("review_overdue"),
        Some(_) => {}
    }
    for (value, reason) in [("personal", "personal_data"), ("financial", "financial_data"), ("health", "health_data"), ("credentials", "credentials_access")] {
        if has(input.data_access, value) {
            reasons.push(reason);
        }
    }
    if ["write", "execute", "email"].iter().any(|p| has(input.permissions, p)) {
        reasons.push("write_permissions");
    }
    if has(input.permissions, "payments") {
        reasons.push("payments_permission");
    }
    if has(input.permissions, "admin") {
        reasons.push("admin_permission");
    }
    if has(input.permissions, "internet") || input.has_egress {
        reasons.push("internet_access");
    }
    if input.wildcard_egress {
        reasons.push("wildcard_egress");
    }
    if input.kind == "external" {
        reasons.push("external_unmanaged");
    } else if !input.has_version {
        reasons.push("no_version");
    }
    let any = |set: &[&str]| reasons.iter().any(|r| set.contains(r));
    let mediums = reasons.iter().filter(|r| MEDIUM_REASONS.contains(r)).count();
    let exposed = any(&["internet_access", "wildcard_egress"]);
    let level = if any(&HIGH_REASONS) || (any(&DATA_REASONS) && exposed) || mediums >= 3 {
        "high"
    } else if input.data_access.is_empty() || input.permissions.is_empty() {
        "unknown"
    } else if mediums > 0 {
        "medium"
    } else {
        "low"
    };
    (level, reasons)
}

pub fn split_list(stored: &str) -> Vec<String> {
    stored.split(',').map(str::trim).filter(|s| !s.is_empty()).map(str::to_string).collect()
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct AgentRow {
    pub id: i64,
    pub name: String,
    pub kind: String,
    pub owner: String,
    pub vendor: String,
    pub description: String,
    pub runs_where: String,
    pub data_access: String,
    pub permissions: String,
    pub risk: String,
    pub review_due: Option<String>,
    pub current_version_id: Option<i64>,
    pub entry_command: String,
    pub mem_limit_mb: i64,
    pub nproc_limit: i64,
    pub max_runtime_min: i64,
    pub status: String,
    pub killed: i64,
    pub created_at: String,
    pub created_by: String,
    pub updated_at: String,
    pub integrity: String,
    pub version_no: Option<i64>,
    pub version_created_at: Option<String>,
}

const SELECT_AGENTS: &str = "SELECT a.id, a.name, a.kind, a.owner, a.vendor, a.description, a.runs_where, a.data_access, a.permissions, a.risk, \
     a.review_due, a.current_version_id, a.entry_command, a.mem_limit_mb, a.nproc_limit, a.max_runtime_min, a.status, a.killed, \
     a.created_at, a.created_by, a.updated_at, a.integrity, v.version_no, v.created_at AS version_created_at \
     FROM shield_agents a LEFT JOIN shield_versions v ON v.id = a.current_version_id";

/// Network reach of each agent: (has any egress entry or upstream, has a `*.` egress entry).
async fn reach(pool: &SqlitePool) -> Result<HashMap<i64, (bool, bool)>, sqlx::Error> {
    let mut map: HashMap<i64, (bool, bool)> = HashMap::new();
    let egress: Vec<(i64, String)> = sqlx::query_as("SELECT agent_id, host FROM shield_egress").fetch_all(pool).await?;
    for (agent, host) in egress {
        let entry = map.entry(agent).or_default();
        entry.0 = true;
        entry.1 |= host.starts_with("*.") || host == "*";
    }
    let upstreams: Vec<(i64,)> = sqlx::query_as("SELECT DISTINCT agent_id FROM shield_upstreams").fetch_all(pool).await?;
    for (agent,) in upstreams {
        map.entry(agent).or_default().0 = true;
    }
    Ok(map)
}

/// One agent as the API returns it (spec §API part A), risk computed now.
pub fn to_json(row: &AgentRow, reach: (bool, bool), today: NaiveDate) -> Value {
    let data_access = split_list(&row.data_access);
    let permissions = split_list(&row.permissions);
    let input = RiskInput {
        kind: &row.kind,
        owner: &row.owner,
        review_due: row.review_due.as_deref(),
        data_access: &data_access,
        permissions: &permissions,
        has_version: row.current_version_id.is_some(),
        has_egress: reach.0,
        wildcard_egress: reach.1,
    };
    let (risk, reasons) = assess(&input, today);
    let entry_command: Value = serde_json::from_str(&row.entry_command).unwrap_or_else(|_| json!([]));
    let current_version = match (row.current_version_id, row.version_no) {
        (Some(id), Some(no)) => json!({"id": id, "version_no": no, "created_at": row.version_created_at}),
        _ => Value::Null,
    };
    let integrity = if ["ok", "failed"].contains(&row.integrity.as_str()) { row.integrity.as_str() } else { "unknown" };
    json!({
        "id": row.id, "name": row.name, "kind": row.kind, "owner": row.owner, "vendor": row.vendor,
        "description": row.description, "runs_where": row.runs_where, "data_access": data_access, "permissions": permissions,
        "review_due": row.review_due, "risk": risk, "risk_reasons": reasons, "current_version": current_version,
        "status": row.status, "killed": row.killed != 0, "integrity": integrity, "updated_at": row.updated_at,
        "entry_command": entry_command, "mem_limit_mb": row.mem_limit_mb, "nproc_limit": row.nproc_limit,
        "max_runtime_min": row.max_runtime_min, "created_at": row.created_at, "created_by": row.created_by,
    })
}

pub fn today() -> NaiveDate {
    chrono::Local::now().date_naive()
}

/// Every agent, by name.
pub async fn list(pool: &SqlitePool) -> Result<Vec<Value>, sqlx::Error> {
    ensure_schema(pool).await?;
    let rows: Vec<AgentRow> = sqlx::query_as(&format!("{SELECT_AGENTS} ORDER BY a.name COLLATE NOCASE")).fetch_all(pool).await?;
    let reach = reach(pool).await?;
    let today = today();
    Ok(rows.iter().map(|r| to_json(r, reach.get(&r.id).copied().unwrap_or_default(), today)).collect())
}

pub async fn load(pool: &SqlitePool, id: i64) -> Result<Option<AgentRow>, sqlx::Error> {
    ensure_schema(pool).await?;
    sqlx::query_as(&format!("{SELECT_AGENTS} WHERE a.id = ?")).bind(id).fetch_optional(pool).await
}

pub async fn get_json(pool: &SqlitePool, id: i64) -> Result<Option<Value>, sqlx::Error> {
    let Some(row) = load(pool, id).await? else { return Ok(None) };
    let reach = reach(pool).await?;
    Ok(Some(to_json(&row, reach.get(&id).copied().unwrap_or_default(), today())))
}

/// Validated fields of a POST (all) or PUT (only those given).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct AgentInput {
    pub name: Option<String>,
    pub kind: Option<String>,
    pub owner: Option<String>,
    pub vendor: Option<String>,
    pub description: Option<String>,
    pub runs_where: Option<String>,
    pub data_access: Option<Vec<String>>,
    pub permissions: Option<Vec<String>>,
    /// `Some(None)` clears the date.
    pub review_due: Option<Option<String>>,
    pub entry_command: Option<Vec<String>>,
    pub mem_limit_mb: Option<i64>,
    pub nproc_limit: Option<i64>,
    pub max_runtime_min: Option<i64>,
}

fn text(body: &Map<String, Value>, key: &str, max: usize, multiline: bool) -> Result<Option<String>, &'static str> {
    match body.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            let s = s.trim();
            if s.chars().count() > max {
                return Err("field_too_long");
            }
            if s.chars().any(|c| c.is_control() && !(multiline && (c == '\n' || c == '\t'))) {
                return Err("invalid_text");
            }
            Ok(Some(s.to_string()))
        }
        Some(_) => Err("invalid_text"),
    }
}

fn choices(body: &Map<String, Value>, key: &str, allowed: &[&str], error: &'static str) -> Result<Option<Vec<String>>, &'static str> {
    let Some(value) = body.get(key) else { return Ok(None) };
    let Value::Array(items) = value else { return Err(error) };
    let mut out: Vec<String> = Vec::new();
    for item in items {
        let Some(s) = item.as_str().filter(|s| allowed.contains(s)) else { return Err(error) };
        if !out.iter().any(|o| o == s) {
            out.push(s.to_string());
        }
    }
    // keep the order of the fixed list
    out.sort_by_key(|s| allowed.iter().position(|a| a == s));
    Ok(Some(out))
}

fn number(body: &Map<String, Value>, key: &str, range: (i64, i64), error: &'static str) -> Result<Option<i64>, &'static str> {
    match body.get(key) {
        None => Ok(None),
        Some(v) => v.as_i64().filter(|n| (range.0..=range.1).contains(n)).map(Some).ok_or(error),
    }
}

/// An entry command: an argument list (never a shell line) whose first element is an
/// interpreter from `INTERPRETERS` or a relative path inside `app/` (a leading `./` is dropped).
pub fn check_entry_command(value: &Value) -> Result<Vec<String>, &'static str> {
    const ERR: &str = "invalid_entry_command";
    let Value::Array(items) = value else { return Err(ERR) };
    if items.len() > MAX_COMMAND_ARGS {
        return Err(ERR);
    }
    let mut args = Vec::with_capacity(items.len());
    for item in items {
        let Some(arg) = item.as_str() else { return Err(ERR) };
        if arg.contains('\0') || arg.chars().count() > MAX_COMMAND_ARG_CHARS {
            return Err(ERR);
        }
        args.push(arg.to_string());
    }
    if let Some(first) = args.first_mut() {
        if !INTERPRETERS.contains(&first.as_str()) {
            let relative = first.strip_prefix("./").unwrap_or(first).to_string();
            super::vault::archive::check_path(&relative).map_err(|_| ERR)?;
            *first = relative;
        }
    }
    Ok(args)
}

/// The fields of a request body; `creating` requires `name` and `kind`.
pub fn parse_input(body: &Value, creating: bool) -> Result<AgentInput, &'static str> {
    let Value::Object(body) = body else { return Err("invalid_json") };
    let mut input = AgentInput {
        name: text(body, "name", MAX_NAME_CHARS, false)?,
        kind: match body.get("kind") {
            None => None,
            Some(v) => Some(v.as_str().filter(|k| KINDS.contains(k)).ok_or("invalid_kind")?.to_string()),
        },
        owner: text(body, "owner", MAX_SHORT_CHARS, false)?,
        vendor: text(body, "vendor", MAX_SHORT_CHARS, false)?,
        description: text(body, "description", MAX_DESCRIPTION_CHARS, true)?,
        runs_where: text(body, "runs_where", MAX_SHORT_CHARS, false)?,
        data_access: choices(body, "data_access", &DATA_ACCESS, "invalid_data_access")?,
        permissions: choices(body, "permissions", &PERMISSIONS, "invalid_permissions")?,
        review_due: None,
        entry_command: body.get("entry_command").map(check_entry_command).transpose()?,
        mem_limit_mb: number(body, "mem_limit_mb", MEM_LIMIT_MB, "invalid_mem_limit")?,
        nproc_limit: number(body, "nproc_limit", NPROC_LIMIT, "invalid_nproc_limit")?,
        max_runtime_min: number(body, "max_runtime_min", MAX_RUNTIME_MIN, "invalid_max_runtime")?,
    };
    if let Some(value) = body.get("review_due") {
        input.review_due = Some(match value {
            Value::Null => None,
            Value::String(s) if s.trim().is_empty() => None,
            Value::String(s) => Some(NaiveDate::parse_from_str(s.trim(), "%Y-%m-%d").map_err(|_| "invalid_review_due")?.format("%Y-%m-%d").to_string()),
            _ => return Err("invalid_review_due"),
        });
    }
    if input.data_access.as_ref().is_some_and(|d| d.len() > 1 && d.iter().any(|v| v == "none")) {
        return Err("invalid_data_access");
    }
    if input.name.as_deref() == Some("") {
        return Err("name_required");
    }
    if creating {
        if input.name.is_none() {
            return Err("name_required");
        }
        if input.kind.is_none() {
            return Err("invalid_kind");
        }
    }
    Ok(input)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(values: &[&str]) -> Vec<String> {
        values.iter().map(|s| s.to_string()).collect()
    }

    fn day(s: &str) -> NaiveDate {
        NaiveDate::parse_from_str(s, "%Y-%m-%d").unwrap()
    }

    #[test]
    fn risk_rules() {
        let today = day("2026-11-09");
        let data = strings(&["internal"]);
        let perms = strings(&["read"]);
        let base = RiskInput { kind: "managed", owner: "IT", review_due: Some("2027-01-01"), data_access: &data, permissions: &perms, has_version: true, ..Default::default() };
        assert_eq!(assess(&base, today), ("low", vec![]));

        let undeclared = RiskInput { data_access: &[], ..base.clone() };
        assert_eq!(assess(&undeclared, today).0, "unknown");

        let orphan = RiskInput { owner: " ", review_due: None, has_version: false, ..base.clone() };
        assert_eq!(assess(&orphan, today), ("medium", vec!["no_owner", "review_missing", "no_version"]));

        let overdue = RiskInput { review_due: Some("2026-11-08"), ..base.clone() };
        assert_eq!(assess(&overdue, today), ("medium", vec!["review_overdue"]));

        let personal = strings(&["personal"]);
        let offline = RiskInput { data_access: &personal, ..base.clone() };
        assert_eq!(assess(&offline, today), ("medium", vec!["personal_data"]));
        let online = RiskInput { data_access: &personal, has_egress: true, ..base.clone() };
        assert_eq!(assess(&online, today), ("high", vec!["personal_data", "internet_access"]));

        let pay = strings(&["read", "payments"]);
        assert_eq!(assess(&RiskInput { permissions: &pay, ..base.clone() }, today), ("high", vec!["payments_permission"]));
        let admin = strings(&["admin"]);
        assert_eq!(assess(&RiskInput { permissions: &admin, ..base.clone() }, today).0, "high");
        let creds = strings(&["credentials"]);
        assert_eq!(assess(&RiskInput { data_access: &creds, ..base.clone() }, today), ("high", vec!["credentials_access"]));

        let write = strings(&["write", "internet"]);
        let wild = RiskInput { permissions: &write, has_egress: true, wildcard_egress: true, ..base.clone() };
        assert_eq!(assess(&wild, today), ("high", vec!["write_permissions", "internet_access", "wildcard_egress"]), "three medium reasons");

        let external = RiskInput { kind: "external", has_version: false, ..base.clone() };
        assert_eq!(assess(&external, today), ("medium", vec!["external_unmanaged"]));
    }

    #[test]
    fn input_is_validated() {
        let ok = json!({"name": " Bot ", "kind": "managed", "data_access": ["personal", "internal", "personal"], "permissions": ["internet", "read"],
            "review_due": "2027-01-31", "entry_command": ["./main", "--x"], "mem_limit_mb": 256, "nproc_limit": 16, "max_runtime_min": 0});
        let input = parse_input(&ok, true).unwrap();
        assert_eq!(input.name.as_deref(), Some("Bot"));
        assert_eq!(input.data_access, Some(strings(&["internal", "personal"])));
        assert_eq!(input.permissions, Some(strings(&["read", "internet"])));
        assert_eq!(input.entry_command, Some(strings(&["main", "--x"])));
        assert_eq!(input.review_due, Some(Some("2027-01-31".into())));

        let cases = [
            (json!({"kind": "managed"}), "name_required"),
            (json!({"name": "a", "kind": "cloud"}), "invalid_kind"),
            (json!({"name": "a", "kind": "managed", "data_access": ["everything"]}), "invalid_data_access"),
            (json!({"name": "a", "kind": "managed", "data_access": ["none", "personal"]}), "invalid_data_access"),
            (json!({"name": "a", "kind": "managed", "permissions": "read"}), "invalid_permissions"),
            (json!({"name": "a", "kind": "managed", "mem_limit_mb": 4096}), "invalid_mem_limit"),
            (json!({"name": "a", "kind": "managed", "nproc_limit": 2}), "invalid_nproc_limit"),
            (json!({"name": "a", "kind": "managed", "max_runtime_min": -1}), "invalid_max_runtime"),
            (json!({"name": "a", "kind": "managed", "review_due": "31.01.2027"}), "invalid_review_due"),
            (json!({"name": "a", "kind": "managed", "entry_command": "python3 main.py"}), "invalid_entry_command"),
            (json!({"name": "a", "kind": "managed", "entry_command": ["/bin/sh", "-c", "x"]}), "invalid_entry_command"),
            (json!({"name": "a", "kind": "managed", "entry_command": ["../x"]}), "invalid_entry_command"),
            (json!({"name": "a\u{7}", "kind": "managed"}), "invalid_text"),
            (json!({"name": "x".repeat(101), "kind": "managed"}), "field_too_long"),
        ];
        for (body, code) in cases {
            assert_eq!(parse_input(&body, true).map(|_| ()), Err(code), "{body}");
        }
        assert_eq!(parse_input(&json!({"owner": "IT"}), false).unwrap().owner.as_deref(), Some("IT"));
        assert_eq!(parse_input(&json!({"review_due": null}), false).unwrap().review_due, Some(None));
        assert_eq!(check_entry_command(&json!(["python3", "main.py"])).unwrap(), strings(&["python3", "main.py"]));
    }
}
