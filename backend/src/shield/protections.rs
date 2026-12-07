// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! `shield_protections` (session 12, VP3): one row per temporary protection of one finding
//! (device + CVE + catalogue measure). Created on first use; Rust-only.
//!
//! Lifecycle (`state`): `proposed` -> `copied` (the Admin says the rules were put on another
//! firewall: Omnia cannot see them) | `applied` (in this host's firewall) | `recorded_only` (the
//! Admin asked to apply, this host's firewall could not be changed: nothing is blocked) ->
//! `verified` (a later check no longer sees the port reachable) -> `removed` (expired, finding gone
//! or removed by an Admin). `enforcement` says where the rules are: `none`, `copy`, `firewall`,
//! `recorded_only`. Never call a protection effective unless `enforcement == firewall` or it was
//! verified.
//!
//! Every value stored here that ends up in a rule (`ip`, `ports`, `allowed_sources`) was validated
//! (plain IPv4, IPv4/CIDR, port 1-65535, protocol tcp|udp) before it was written.

use serde_json::{json, Value};
use sqlx::SqlitePool;

pub const TABLE: &str = "shield_protections";

/// Values of `state`.
pub const PROPOSED: &str = "proposed";
pub const COPIED: &str = "copied";
pub const APPLIED: &str = "applied";
pub const RECORDED_ONLY: &str = "recorded_only";
pub const VERIFIED: &str = "verified";
pub const REMOVED: &str = "removed";
/// States of a protection the Admin acted on and that is not removed yet.
pub const ACTIVE_STATES: [&str; 4] = [COPIED, APPLIED, RECORDED_ONLY, VERIFIED];

/// Values of `enforcement`.
pub const ENFORCEMENT_NONE: &str = "none";
pub const ENFORCEMENT_COPY: &str = "copy";
pub const ENFORCEMENT_FIREWALL: &str = "firewall";
pub const ENFORCEMENT_RECORDED_ONLY: &str = "recorded_only";

/// Values of `removed_reason`.
pub const REMOVED_EXPIRED: &str = "expired";
pub const REMOVED_FINDING_GONE: &str = "finding_gone";
pub const REMOVED_BY_ADMIN: &str = "admin";

pub const DEFAULT_EXPIRY_DAYS: i64 = 14;
pub const MAX_EXPIRY_DAYS: i64 = 90;
pub const DAY_SECS: f64 = 86_400.0;
/// Rows a list returns at most.
pub const LIST_CAP: i64 = 500;

pub async fn ensure_table(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    for sql in [
        "CREATE TABLE IF NOT EXISTS shield_protections (id INTEGER PRIMARY KEY AUTOINCREMENT, asset_kind TEXT NOT NULL, \
         asset_id INTEGER NOT NULL, cve TEXT NOT NULL, measure_id TEXT NOT NULL, measure_kind TEXT NOT NULL DEFAULT '', \
         state TEXT NOT NULL, ip TEXT NOT NULL DEFAULT '', ports TEXT NOT NULL DEFAULT '[]', allowed_sources TEXT NOT NULL DEFAULT '[]', \
         rule_text TEXT NOT NULL DEFAULT '{}', host_chain TEXT NOT NULL DEFAULT '', created_by TEXT NOT NULL DEFAULT '', \
         applied_by TEXT NOT NULL DEFAULT '', created_at REAL NOT NULL, expires_at REAL NOT NULL, verified_at REAL, removed_at REAL, \
         removed_reason TEXT NOT NULL DEFAULT '', enforcement TEXT NOT NULL DEFAULT 'none')",
        "CREATE INDEX IF NOT EXISTS idx_shield_protections_asset ON shield_protections (asset_kind, asset_id, cve)",
        "CREATE INDEX IF NOT EXISTS idx_shield_protections_state ON shield_protections (state)",
    ] {
        sqlx::query(sql).execute(pool).await?;
    }
    Ok(())
}

/// One row. `ports`, `allowed_sources` and `rule_text` are JSON texts (see `to_json`).
#[derive(Debug, Clone, PartialEq, sqlx::FromRow)]
pub struct Protection {
    pub id: i64,
    pub asset_kind: String,
    pub asset_id: i64,
    pub cve: String,
    pub measure_id: String,
    /// `restrict_port` | `block_port` | `disable_feature` | `segment` | `monitor_only`.
    pub measure_kind: String,
    pub state: String,
    /// The device's IPv4 address when the proposal was made ("" when unknown).
    pub ip: String,
    /// JSON `[["tcp", 445], ...]`.
    pub ports: String,
    /// JSON `["10.0.0.0/24", ...]`: the only sources allowed to reach the ports.
    pub allowed_sources: String,
    /// JSON object, firewall type -> rule text to copy.
    pub rule_text: String,
    /// `INPUT` (the device is this host) or `FORWARD` (routed through it); "" until applied.
    pub host_chain: String,
    pub created_by: String,
    pub applied_by: String,
    pub created_at: f64,
    pub expires_at: f64,
    pub verified_at: Option<f64>,
    pub removed_at: Option<f64>,
    pub removed_reason: String,
    pub enforcement: String,
}

const COLUMNS: &str = "id, asset_kind, asset_id, cve, measure_id, measure_kind, state, ip, ports, allowed_sources, rule_text, host_chain, \
     created_by, applied_by, created_at, expires_at, verified_at, removed_at, removed_reason, enforcement";

impl Protection {
    pub fn is_active(&self) -> bool {
        ACTIVE_STATES.contains(&self.state.as_str())
    }

    /// The ports as (protocol, port); rows with anything else stored are skipped.
    pub fn port_list(&self) -> Vec<(String, u16)> {
        serde_json::from_str::<Vec<(String, u16)>>(&self.ports)
            .unwrap_or_default()
            .into_iter()
            .filter(|(proto, port)| (proto == "tcp" || proto == "udp") && *port > 0)
            .collect()
    }

    pub fn source_list(&self) -> Vec<String> {
        serde_json::from_str(&self.allowed_sources).unwrap_or_default()
    }

    pub fn to_json(&self) -> Value {
        let parse = |text: &str, empty: Value| serde_json::from_str::<Value>(text).unwrap_or(empty);
        json!({
            "id": self.id,
            "asset_kind": self.asset_kind,
            "asset_id": self.asset_id,
            "cve": self.cve,
            "measure_id": self.measure_id,
            "measure_kind": self.measure_kind,
            "state": self.state,
            "ip": self.ip,
            "ports": parse(&self.ports, json!([])),
            "allowed_sources": parse(&self.allowed_sources, json!([])),
            "rule_packs": parse(&self.rule_text, json!({})),
            "host_chain": self.host_chain,
            "created_by": self.created_by,
            "applied_by": self.applied_by,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "verified_at": self.verified_at,
            "removed_at": self.removed_at,
            "removed_reason": self.removed_reason,
            "enforcement": self.enforcement,
        })
    }
}

pub async fn get(pool: &SqlitePool, id: i64) -> Result<Option<Protection>, sqlx::Error> {
    ensure_table(pool).await?;
    sqlx::query_as(&format!("SELECT {COLUMNS} FROM shield_protections WHERE id = ?")).bind(id).fetch_optional(pool).await
}

/// Protections not removed yet that an Admin acted on (`ACTIVE_STATES`), oldest first.
pub async fn active(pool: &SqlitePool) -> Result<Vec<Protection>, sqlx::Error> {
    ensure_table(pool).await?;
    let sql = format!(
        "SELECT {COLUMNS} FROM shield_protections WHERE state IN ('{COPIED}', '{APPLIED}', '{RECORDED_ONLY}', '{VERIFIED}') ORDER BY id LIMIT ?"
    );
    sqlx::query_as(&sql).bind(LIST_CAP).fetch_all(pool).await
}

/// Every protection not removed (proposals included), oldest first: what the expiry job checks.
pub async fn not_removed(pool: &SqlitePool) -> Result<Vec<Protection>, sqlx::Error> {
    ensure_table(pool).await?;
    sqlx::query_as(&format!("SELECT {COLUMNS} FROM shield_protections WHERE state <> '{REMOVED}' ORDER BY id"))
        .fetch_all(pool)
        .await
}

/// The protections of the devices `scope` reaches (by `ip`), newest first, capped at `LIST_CAP`.
/// Removed ones only when `include_removed`.
pub async fn list(pool: &SqlitePool, scope: &crate::scope::Scope, include_removed: bool) -> Result<Vec<Protection>, sqlx::Error> {
    ensure_table(pool).await?;
    let in_scope = scope.by_ip("ip");
    let removed = if include_removed { String::new() } else { format!(" AND state <> '{REMOVED}'") };
    let sql = format!("SELECT {COLUMNS} FROM shield_protections WHERE 1=1{removed}{} ORDER BY id DESC LIMIT ?", in_scope.sql);
    let mut query = sqlx::query_as(&sql);
    for value in &in_scope.binds {
        query = query.bind(value.as_str());
    }
    query.bind(LIST_CAP).fetch_all(pool).await
}

/// The newest protection of one finding that is not removed, if any.
pub async fn current_for(pool: &SqlitePool, asset_kind: &str, asset_id: i64, cve: &str) -> Result<Option<Protection>, sqlx::Error> {
    ensure_table(pool).await?;
    let sql = format!(
        "SELECT {COLUMNS} FROM shield_protections WHERE asset_kind = ? AND asset_id = ? AND cve = ? AND state <> '{REMOVED}' ORDER BY id DESC LIMIT 1"
    );
    sqlx::query_as(&sql).bind(asset_kind).bind(asset_id).bind(cve).fetch_optional(pool).await
}

/// A new proposal (state `proposed`, enforcement `none`); the values must be validated already.
pub struct NewProposal<'a> {
    pub asset_kind: &'a str,
    pub asset_id: i64,
    pub cve: &'a str,
    pub measure_id: &'a str,
    pub measure_kind: &'a str,
    pub ip: &'a str,
    pub ports: &'a [(String, u16)],
    pub allowed_sources: &'a [String],
    pub rule_text: &'a Value,
    pub created_by: &'a str,
    pub created_at: f64,
    pub expires_at: f64,
}

pub async fn insert(pool: &SqlitePool, p: &NewProposal<'_>) -> Result<i64, sqlx::Error> {
    ensure_table(pool).await?;
    let done = sqlx::query(
        "INSERT INTO shield_protections (asset_kind, asset_id, cve, measure_id, measure_kind, state, ip, ports, allowed_sources, \
         rule_text, created_by, created_at, expires_at, enforcement) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(p.asset_kind)
    .bind(p.asset_id)
    .bind(p.cve)
    .bind(p.measure_id)
    .bind(p.measure_kind)
    .bind(PROPOSED)
    .bind(p.ip)
    .bind(json!(p.ports).to_string())
    .bind(json!(p.allowed_sources).to_string())
    .bind(p.rule_text.to_string())
    .bind(p.created_by)
    .bind(p.created_at)
    .bind(p.expires_at)
    .bind(ENFORCEMENT_NONE)
    .execute(pool)
    .await?;
    Ok(done.last_insert_rowid())
}

/// Stores the rule packs of a row (they name the row id, so they are written after the insert).
pub async fn set_rule_text(pool: &SqlitePool, id: i64, rule_text: &Value) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE shield_protections SET rule_text = ? WHERE id = ?").bind(rule_text.to_string()).bind(id).execute(pool).await.map(|_| ())
}

/// Takes a proposal out again (only while it is still `proposed`): used when an action that
/// created it could not complete.
pub async fn delete_proposal(pool: &SqlitePool, id: i64) -> Result<bool, sqlx::Error> {
    let done = sqlx::query(&format!("DELETE FROM shield_protections WHERE id = ? AND state = '{PROPOSED}'")).bind(id).execute(pool).await?;
    Ok(done.rows_affected() == 1)
}

/// Moves a row from one of `from` to `state`; false when it was in none of them (changed since).
pub struct Change<'a> {
    pub state: &'a str,
    pub enforcement: &'a str,
    pub host_chain: &'a str,
    pub applied_by: &'a str,
    pub expires_at: f64,
}

pub async fn transition(pool: &SqlitePool, id: i64, from: &[&str], to: &Change<'_>) -> Result<bool, sqlx::Error> {
    let placeholders = vec!["?"; from.len()].join(", ");
    let sql = format!(
        "UPDATE shield_protections SET state = ?, enforcement = ?, host_chain = ?, applied_by = ?, expires_at = ? WHERE id = ? AND state IN ({placeholders})"
    );
    let mut query = sqlx::query(&sql).bind(to.state).bind(to.enforcement).bind(to.host_chain).bind(to.applied_by).bind(to.expires_at).bind(id);
    for f in from {
        query = query.bind(*f);
    }
    Ok(query.execute(pool).await?.rows_affected() == 1)
}

/// Marks a row removed (`reason`: `REMOVED_*`); false when it already was.
pub async fn mark_removed(pool: &SqlitePool, id: i64, reason: &str, at: f64) -> Result<bool, sqlx::Error> {
    let done = sqlx::query(&format!("UPDATE shield_protections SET state = '{REMOVED}', removed_at = ?, removed_reason = ? WHERE id = ? AND state <> '{REMOVED}'"))
        .bind(at)
        .bind(reason)
        .bind(id)
        .execute(pool)
        .await?;
    Ok(done.rows_affected() == 1)
}

/// For the verification (VP5): marks an active protection `verified` at `at`; false when the row
/// is not in `copied`, `applied` or `recorded_only` (or already verified).
pub async fn mark_verified(pool: &SqlitePool, id: i64, at: f64) -> Result<bool, sqlx::Error> {
    ensure_table(pool).await?;
    let done = sqlx::query(&format!(
        "UPDATE shield_protections SET state = '{VERIFIED}', verified_at = ? WHERE id = ? AND state IN ('{COPIED}', '{APPLIED}', '{RECORDED_ONLY}')"
    ))
    .bind(at)
    .bind(id)
    .execute(pool)
    .await?;
    Ok(done.rows_affected() == 1)
}

/// The expiry chosen by the Admin, in days: default 14, between 1 and 90.
pub fn expiry_days(requested: Option<i64>) -> Result<i64, &'static str> {
    match requested {
        None => Ok(DEFAULT_EXPIRY_DAYS),
        Some(days) if (1..=MAX_EXPIRY_DAYS).contains(&days) => Ok(days),
        Some(_) => Err("expiry_out_of_range"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn pool() -> SqlitePool {
        sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap()
    }

    fn proposal<'a>(ports: &'a [(String, u16)], sources: &'a [String], rules: &'a Value) -> NewProposal<'a> {
        NewProposal {
            asset_kind: "snmp",
            asset_id: 3,
            cve: "CVE-2017-0144",
            measure_id: "smb_restrict",
            measure_kind: "restrict_port",
            ip: "10.0.0.5",
            ports,
            allowed_sources: sources,
            rule_text: rules,
            created_by: "admin",
            created_at: 1000.0,
            expires_at: 1000.0 + 14.0 * DAY_SECS,
        }
    }

    #[tokio::test]
    async fn a_proposal_moves_through_its_states_and_is_removed_once() {
        let pool = pool().await;
        let ports = vec![("tcp".to_string(), 445)];
        let sources = vec!["10.0.1.0/24".to_string()];
        let rules = json!({ "generic": "x" });
        let id = insert(&pool, &proposal(&ports, &sources, &rules)).await.unwrap();
        let row = get(&pool, id).await.unwrap().unwrap();
        assert_eq!((row.state.as_str(), row.enforcement.as_str()), (PROPOSED, ENFORCEMENT_NONE));
        assert_eq!(row.port_list(), ports);
        assert_eq!(row.source_list(), sources);
        assert!(!row.is_active());
        assert!(active(&pool).await.unwrap().is_empty());
        assert!(!mark_verified(&pool, id, 5.0).await.unwrap(), "a proposal cannot be verified");

        let applied = Change { state: APPLIED, enforcement: ENFORCEMENT_FIREWALL, host_chain: "FORWARD", applied_by: "admin", expires_at: 9.0 };
        assert!(transition(&pool, id, &[PROPOSED], &applied).await.unwrap());
        let copied = Change { state: COPIED, enforcement: ENFORCEMENT_COPY, host_chain: "", applied_by: "admin", expires_at: 9.0 };
        assert!(!transition(&pool, id, &[PROPOSED], &copied).await.unwrap(), "changed since");
        assert_eq!(active(&pool).await.unwrap().len(), 1);
        assert!(mark_verified(&pool, id, 5.0).await.unwrap());
        assert_eq!(current_for(&pool, "snmp", 3, "CVE-2017-0144").await.unwrap().map(|p| p.state), Some(VERIFIED.to_string()));

        assert!(mark_removed(&pool, id, REMOVED_EXPIRED, 20.0).await.unwrap());
        assert!(!mark_removed(&pool, id, REMOVED_BY_ADMIN, 21.0).await.unwrap());
        let row = get(&pool, id).await.unwrap().unwrap();
        assert_eq!((row.state.as_str(), row.removed_reason.as_str(), row.removed_at), (REMOVED, REMOVED_EXPIRED, Some(20.0)));
        assert!(not_removed(&pool).await.unwrap().is_empty());
        assert_eq!(current_for(&pool, "snmp", 3, "CVE-2017-0144").await.unwrap(), None);
        let listed = list(&pool, &crate::scope::Scope::unrestricted(), true).await.unwrap();
        assert_eq!(listed.len(), 1);
        assert!(list(&pool, &crate::scope::Scope::unrestricted(), false).await.unwrap().is_empty());
        assert_eq!(listed[0].to_json()["ports"], json!([["tcp", 445]]));
    }

    #[test]
    fn expiry_defaults_to_14_days_and_stays_within_90() {
        assert_eq!(expiry_days(None), Ok(14));
        assert_eq!(expiry_days(Some(90)), Ok(90));
        assert_eq!(expiry_days(Some(1)), Ok(1));
        for bad in [0, -3, 91, 10_000] {
            assert!(expiry_days(Some(bad)).is_err(), "{bad}");
        }
    }
}
