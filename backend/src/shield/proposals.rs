// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Protection proposals (VP3): create one for a finding, mark its rules copied, apply it on this
//! host (Admin, confirmed), remove it. Nothing here runs on its own except removal (expiry job).
//!
//! The finding and the measure are looked up again through `super::candidates`: a proposal can
//! only name a finding Omnia knows and a measure of the fixed catalogue. The rules are built from
//! the validated device address, the catalogue's ports and the Admin's sources (`rules`).

use super::protections::{self as store, Change, NewProposal, Protection};
use super::rules::{self, Chain, Plan, Proto};
use super::{Candidate, Measure, MeasureKind};
use crate::context::AppContext;
use axum::http::StatusCode;
use serde_json::{json, Value};
use std::net::Ipv4Addr;

/// One firewall change at a time (apply, remove, expiry), so two requests never race on the
/// same rules.
static FIREWALL_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Why a request was refused: HTTP status and a fixed code the UI translates (`shield.error.<code>`).
#[derive(Debug, PartialEq)]
pub struct Refusal(pub StatusCode, pub &'static str);

impl From<sqlx::Error> for Refusal {
    fn from(e: sqlx::Error) -> Self {
        tracing::warn!("shield storage error: {e}");
        Refusal(StatusCode::INTERNAL_SERVER_ERROR, "storage")
    }
}

pub fn kind_str(kind: MeasureKind) -> &'static str {
    match kind {
        MeasureKind::RestrictPort => "restrict_port",
        MeasureKind::BlockPort => "block_port",
        MeasureKind::DisableFeature => "disable_feature",
        MeasureKind::Segment => "segment",
        MeasureKind::MonitorOnly => "monitor_only",
    }
}

/// Only these measures become firewall rules.
fn has_rules(kind: &str) -> bool {
    kind == "restrict_port" || kind == "block_port"
}

pub struct ProposalRequest {
    pub asset_kind: String,
    pub asset_id: i64,
    pub cve: String,
    pub measure_id: String,
    pub allowed_sources: Vec<String>,
    pub expires_days: Option<i64>,
}

fn valid_cve(cve: &str) -> bool {
    let mut parts = cve.split('-');
    matches!(
        (parts.next(), parts.next(), parts.next(), parts.next()),
        (Some("CVE"), Some(year), Some(num), None) if year.len() == 4 && year.bytes().all(|b| b.is_ascii_digit())
            && (4..=8).contains(&num.len()) && num.bytes().all(|b| b.is_ascii_digit())
    )
}

fn valid_measure_id(id: &str) -> bool {
    (1..=64).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-' || b == b'.')
}

/// The catalogue's ports as validated (protocol, port); None when one is not tcp/udp 1-65535.
fn measure_ports(measure: &Measure) -> Option<Vec<(Proto, u16)>> {
    measure.ports.iter().map(|(p, port)| Proto::parse(p).filter(|_| *port > 0).map(|proto| (proto, *port))).collect()
}

async fn find(ctx: &AppContext, req: &ProposalRequest) -> Result<(Candidate, Measure), Refusal> {
    let all = super::candidates(&ctx.pool, &crate::scope::Scope::unrestricted(), ctx.settings.lite).await?;
    let candidate = all
        .into_iter()
        .find(|c| c.asset_kind == req.asset_kind && c.asset_id == req.asset_id && c.cve.eq_ignore_ascii_case(&req.cve))
        .ok_or(Refusal(StatusCode::NOT_FOUND, "finding_not_found"))?;
    let measure = candidate.measures.iter().find(|m| m.id == req.measure_id).cloned().ok_or(Refusal(StatusCode::NOT_FOUND, "measure_not_found"))?;
    Ok((candidate, measure))
}

/// The rule plan of a stored row; None for measures without rules or a row whose values no
/// longer validate.
pub fn plan_of(row: &Protection) -> Option<Plan> {
    if !has_rules(&row.measure_kind) {
        return None;
    }
    let ip = rules::target_ip(&row.ip)?;
    let ports: Option<Vec<(Proto, u16)>> = row.port_list().iter().map(|(p, port)| Proto::parse(p).map(|proto| (proto, *port))).collect();
    let ports = ports.filter(|p| !p.is_empty())?;
    let sources = rules::parse_sources(&row.source_list()).ok()?;
    let block = row.measure_kind == "block_port";
    if !block && sources.is_empty() {
        return None;
    }
    Some(Plan { id: row.id, ip, ports, sources, block })
}

/// `POST /api/shield/proposals`: a new `proposed` row with its rule packs.
pub async fn create(ctx: &AppContext, req: &ProposalRequest, by: &str) -> Result<Protection, Refusal> {
    if !matches!(req.asset_kind.as_str(), "agent" | "snmp") || req.asset_id <= 0 || !valid_cve(&req.cve) || !valid_measure_id(&req.measure_id) {
        return Err(Refusal(StatusCode::UNPROCESSABLE_ENTITY, "invalid_request"));
    }
    let days = store::expiry_days(req.expires_days).map_err(|code| Refusal(StatusCode::UNPROCESSABLE_ENTITY, code))?;
    let sources = rules::parse_sources(&req.allowed_sources).map_err(|_| Refusal(StatusCode::UNPROCESSABLE_ENTITY, "invalid_source"))?;
    let (candidate, measure) = find(ctx, req).await?;
    if store::current_for(&ctx.pool, &candidate.asset_kind, candidate.asset_id, &candidate.cve).await?.is_some() {
        return Err(Refusal(StatusCode::CONFLICT, "protection_exists"));
    }
    let kind = kind_str(measure.kind);
    let ports = measure_ports(&measure).ok_or(Refusal(StatusCode::UNPROCESSABLE_ENTITY, "invalid_measure"))?;
    let ip = candidate.ip.as_deref().and_then(rules::target_ip);
    let sources: Vec<rules::Net> = if measure.kind == MeasureKind::RestrictPort { sources } else { Vec::new() };
    if has_rules(kind) {
        if ip.is_none() {
            return Err(Refusal(StatusCode::UNPROCESSABLE_ENTITY, "device_ip_unknown"));
        }
        if ports.is_empty() {
            return Err(Refusal(StatusCode::UNPROCESSABLE_ENTITY, "invalid_measure"));
        }
        if measure.kind == MeasureKind::RestrictPort && sources.is_empty() {
            return Err(Refusal(StatusCode::UNPROCESSABLE_ENTITY, "sources_required"));
        }
    }
    let now = crate::util_time::now_secs();
    let stored_ports: Vec<(String, u16)> = ports.iter().map(|(p, port)| (p.as_str().to_string(), *port)).collect();
    let stored_sources: Vec<String> = sources.iter().map(ToString::to_string).collect();
    let ip_text = ip.map(|ip| ip.to_string()).unwrap_or_default();
    let new = NewProposal {
        asset_kind: &candidate.asset_kind,
        asset_id: candidate.asset_id,
        cve: &candidate.cve,
        measure_id: &measure.id,
        measure_kind: kind,
        ip: &ip_text,
        ports: &stored_ports,
        allowed_sources: &stored_sources,
        rule_text: &json!({}),
        created_by: by,
        created_at: now,
        expires_at: now + days as f64 * store::DAY_SECS,
    };
    let id = store::insert(&ctx.pool, &new).await?;
    if let Some(ip) = ip.filter(|_| has_rules(kind)) {
        let plan = Plan { id, ip, ports, sources, block: measure.kind == MeasureKind::BlockPort };
        store::set_rule_text(&ctx.pool, id, &rules::packs(&plan)).await?;
    }
    store::get(&ctx.pool, id).await?.ok_or(Refusal(StatusCode::INTERNAL_SERVER_ERROR, "storage"))
}

/// The chain this host filters the device's traffic in: its own address -> INPUT, else FORWARD
/// (effective only for traffic routed through this host; the UI says so).
pub async fn chain_for(ctx: &AppContext, ip: Ipv4Addr) -> Chain {
    if ctx.threats.host_identity().await.local_ips.contains(&ip.to_string()) {
        Chain::Input
    } else {
        Chain::Forward
    }
}

/// Rules on this host must not cut Omnia's own web port: the Admins would lock themselves out.
fn touches_omnia_port(plan: &Plan, chain: Chain) -> bool {
    let port = crate::config::listen_addr().map(|a| a.port()).unwrap_or(8000);
    chain == Chain::Input && plan.ports.iter().any(|(proto, p)| *proto == Proto::Tcp && *p == port)
}

/// Whether "apply on this server" can be offered for a row, with the reason and the chain.
pub async fn availability(ctx: &AppContext, row: &Protection) -> Value {
    let Some(plan) = plan_of(row) else {
        return json!({ "available": false, "reason": "no_rules" });
    };
    let chain = chain_for(ctx, plan.ip).await;
    if touches_omnia_port(&plan, chain) {
        return json!({ "available": false, "reason": "omnia_port", "chain": chain.as_str() });
    }
    let (firewall, reason) = crate::host_firewall::probe_for(&ctx.pool).await;
    // without the permission the Admin may still record it: the answer then says nothing is blocked
    json!({ "available": true, "firewall_available": firewall, "reason": reason, "chain": chain.as_str() })
}

fn expiry(days: Option<i64>) -> Result<f64, Refusal> {
    let days = store::expiry_days(days).map_err(|code| Refusal(StatusCode::UNPROCESSABLE_ENTITY, code))?;
    Ok(crate::util_time::now_secs() + days as f64 * store::DAY_SECS)
}

/// What an apply did: the row after it and, when nothing is blocked, why.
pub struct Applied {
    pub row: Protection,
    pub reason: &'static str,
}

/// `POST /api/shield/protections/:id/apply` after the Admin confirmed. Without the firewall
/// permission the row becomes `recorded_only` (nothing is blocked, and the answer says so).
pub async fn apply(ctx: &AppContext, id: i64, days: Option<i64>, by: &str) -> Result<Applied, Refusal> {
    let _guard = FIREWALL_LOCK.lock().await;
    let row = store::get(&ctx.pool, id).await?.ok_or(Refusal(StatusCode::NOT_FOUND, "not_found"))?;
    let from = [store::PROPOSED, store::RECORDED_ONLY];
    if !from.contains(&row.state.as_str()) {
        return Err(Refusal(StatusCode::CONFLICT, "wrong_state"));
    }
    let plan = plan_of(&row).ok_or(Refusal(StatusCode::UNPROCESSABLE_ENTITY, "no_rules"))?;
    let chain = chain_for(ctx, plan.ip).await;
    if touches_omnia_port(&plan, chain) {
        return Err(Refusal(StatusCode::UNPROCESSABLE_ENTITY, "omnia_port"));
    }
    let expires_at = expiry(days)?;
    let (available, probe_reason) = crate::host_firewall::probe_for(&ctx.pool).await;
    let (applied, reason) = if available {
        let host_rules = rules::host_rules(&plan, chain);
        match tokio::task::spawn_blocking(move || super::host::apply(&host_rules, chain)).await {
            Ok((true, _)) => (true, crate::host_firewall::AVAILABLE),
            Ok((false, log)) => {
                tracing::warn!("shield protection {id}: firewall rules not applied: {log}");
                (false, "apply_failed")
            }
            Err(e) => {
                tracing::warn!("shield protection {id}: firewall task failed: {e}");
                (false, "apply_failed")
            }
        }
    } else {
        (false, probe_reason)
    };
    let change = if applied {
        Change { state: store::APPLIED, enforcement: store::ENFORCEMENT_FIREWALL, host_chain: chain.as_str(), applied_by: by, expires_at }
    } else {
        Change { state: store::RECORDED_ONLY, enforcement: store::ENFORCEMENT_RECORDED_ONLY, host_chain: "", applied_by: by, expires_at }
    };
    if !store::transition(&ctx.pool, id, &from, &change).await? {
        if applied {
            let host_rules = rules::host_rules(&plan, chain);
            let _ = tokio::task::spawn_blocking(move || super::host::remove(&host_rules, chain)).await;
        }
        return Err(Refusal(StatusCode::CONFLICT, "wrong_state"));
    }
    let row = store::get(&ctx.pool, id).await?.ok_or(Refusal(StatusCode::INTERNAL_SERVER_ERROR, "storage"))?;
    Ok(Applied { row, reason })
}

/// `POST /api/shield/protections/:id/mark-copied`: the Admin put the rules on another firewall.
/// Omnia cannot see them: the state says `copied`, never protected.
pub async fn mark_copied(ctx: &AppContext, id: i64, days: Option<i64>, by: &str) -> Result<Protection, Refusal> {
    let row = store::get(&ctx.pool, id).await?.ok_or(Refusal(StatusCode::NOT_FOUND, "not_found"))?;
    if row.state != store::PROPOSED {
        return Err(Refusal(StatusCode::CONFLICT, "wrong_state"));
    }
    let change = Change { state: store::COPIED, enforcement: store::ENFORCEMENT_COPY, host_chain: "", applied_by: by, expires_at: expiry(days)? };
    if !store::transition(&ctx.pool, id, &[store::PROPOSED], &change).await? {
        return Err(Refusal(StatusCode::CONFLICT, "wrong_state"));
    }
    store::get(&ctx.pool, id).await?.ok_or(Refusal(StatusCode::INTERNAL_SERVER_ERROR, "storage"))
}

/// Takes a row's rules out of this host's firewall, when it put any there.
async fn take_out_rules(row: &Protection) {
    let in_firewall = row.enforcement == store::ENFORCEMENT_FIREWALL && matches!(row.state.as_str(), store::APPLIED | store::VERIFIED);
    if let (true, Some(plan), Some(chain)) = (in_firewall, plan_of(row), Chain::parse(&row.host_chain)) {
        let host_rules = rules::host_rules(&plan, chain);
        let _ = tokio::task::spawn_blocking(move || super::host::remove(&host_rules, chain)).await;
    }
}

/// Removes a protection (Admin `DELETE`, expiry, finding gone): its rules leave this host's
/// firewall (restoring what was there before) and the row becomes `removed`.
pub async fn remove(ctx: &AppContext, id: i64, reason: &str) -> Result<Protection, Refusal> {
    let _guard = FIREWALL_LOCK.lock().await;
    let row = store::get(&ctx.pool, id).await?.ok_or(Refusal(StatusCode::NOT_FOUND, "not_found"))?;
    if row.state == store::REMOVED {
        return Err(Refusal(StatusCode::CONFLICT, "already_removed"));
    }
    take_out_rules(&row).await;
    if !store::mark_removed(&ctx.pool, id, reason, crate::util_time::now_secs()).await? {
        return Err(Refusal(StatusCode::CONFLICT, "already_removed"));
    }
    store::get(&ctx.pool, id).await?.ok_or(Refusal(StatusCode::INTERNAL_SERVER_ERROR, "storage"))
}

/// Puts the rules of an applied row back when any is missing (after a reboot). Returns false
/// when they could not be put back.
pub async fn ensure_in_place(row: &Protection) -> bool {
    let _guard = FIREWALL_LOCK.lock().await;
    let (Some(plan), Some(chain)) = (plan_of(row), Chain::parse(&row.host_chain)) else {
        return false;
    };
    let host_rules = rules::host_rules(&plan, chain);
    tokio::task::spawn_blocking(move || super::host::ensure(&host_rules, chain).0).await.unwrap_or(false)
}

/// Leaving `own_chain` takes Omnia's chains out of the host firewall: protections whose rules
/// were there keep their state but get `enforcement = recorded_only`, so they are shown as not
/// blocking (`applied`/`verified` with anything but `firewall` only arises here). Returns the rows.
pub async fn suspend_in_firewall(pool: &sqlx::SqlitePool) -> Result<u64, sqlx::Error> {
    store::ensure_table(pool).await?;
    let done = sqlx::query(&format!(
        "UPDATE shield_protections SET enforcement = '{}' WHERE state IN ('{}', '{}') AND enforcement = '{}'",
        store::ENFORCEMENT_RECORDED_ONLY,
        store::APPLIED,
        store::VERIFIED,
        store::ENFORCEMENT_FIREWALL
    ))
    .execute(pool)
    .await?;
    Ok(done.rows_affected())
}

/// Back in `own_chain`: the rules of every protection [`suspend_in_firewall`] marked are put in
/// place again ([`ensure_in_place`]); the ones that are get `enforcement = firewall` back.
/// Returns (put back, still not enforced).
pub async fn resume_in_firewall(pool: &sqlx::SqlitePool) -> Result<(usize, usize), sqlx::Error> {
    resume_with(pool, |row| async move { ensure_in_place(&row).await }).await
}

async fn resume_with<F, Fut>(pool: &sqlx::SqlitePool, ensure: F) -> Result<(usize, usize), sqlx::Error>
where
    F: Fn(Protection) -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let mut counts = (0, 0);
    for row in store::not_removed(pool).await? {
        let suspended = matches!(row.state.as_str(), store::APPLIED | store::VERIFIED) && row.enforcement == store::ENFORCEMENT_RECORDED_ONLY && !row.host_chain.is_empty();
        if !suspended {
            continue;
        }
        let id = row.id;
        if ensure(row).await {
            sqlx::query("UPDATE shield_protections SET enforcement = ? WHERE id = ? AND enforcement = ?")
                .bind(store::ENFORCEMENT_FIREWALL)
                .bind(id)
                .bind(store::ENFORCEMENT_RECORDED_ONLY)
                .execute(pool)
                .await?;
            counts.0 += 1;
        } else {
            counts.1 += 1;
        }
    }
    Ok(counts)
}

/// The protections follow the host firewall mode (startup and mode change): suspended outside
/// `own_chain`, put back in it. Logs what changed.
pub async fn follow_mode(pool: &sqlx::SqlitePool, mode: crate::host_firewall::mode::Mode) {
    if mode == crate::host_firewall::mode::Mode::OwnChain {
        match resume_in_firewall(pool).await {
            Ok((0, 0)) => {}
            Ok((back, failed)) => tracing::info!("Omnia Shield: {back} protection(s) back in Omnia's chains, {failed} could not be put back (not enforced)"),
            Err(e) => tracing::warn!("Omnia Shield: protections not re-applied: {e}"),
        }
    } else {
        match suspend_in_firewall(pool).await {
            Ok(0) => {}
            Ok(n) => tracing::warn!("Omnia Shield: {n} protection(s) no longer enforced (host firewall mode {})", mode.as_str()),
            Err(e) => tracing::warn!("Omnia Shield: protections not marked as not enforced: {e}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn leaving_own_chain_marks_protections_not_enforced_and_coming_back_restores_them() {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        store::ensure_table(&pool).await.unwrap();
        let insert = "INSERT INTO shield_protections (asset_kind, asset_id, cve, measure_id, state, host_chain, created_at, expires_at, enforcement) \
                      VALUES ('agent', 1, 'CVE-2017-0144', 'smb.restrict_445', ?, ?, 0, 9e12, ?)";
        for (state, chain, enforcement) in [("applied", "INPUT", "firewall"), ("verified", "FORWARD", "firewall"), ("recorded_only", "", "recorded_only"), ("copied", "", "copy")] {
            sqlx::query(insert).bind(state).bind(chain).bind(enforcement).execute(&pool).await.unwrap();
        }
        let enforcement = |pool: sqlx::SqlitePool| async move {
            sqlx::query_scalar::<_, String>("SELECT enforcement FROM shield_protections ORDER BY id").fetch_all(&pool).await.unwrap()
        };
        assert_eq!(suspend_in_firewall(&pool).await.unwrap(), 2);
        assert_eq!(enforcement(pool.clone()).await, ["recorded_only", "recorded_only", "recorded_only", "copy"]);
        // back in own_chain: only the two suspended rows are re-applied; one fails and stays not enforced
        let asked = std::sync::Mutex::new(Vec::new());
        let counts = resume_with(&pool, |row| {
            asked.lock().unwrap().push(row.id);
            async move { row.id == 1 }
        })
        .await
        .unwrap();
        assert_eq!(counts, (1, 1));
        assert_eq!(*asked.lock().unwrap(), [1, 2]);
        assert_eq!(enforcement(pool.clone()).await, ["firewall", "recorded_only", "recorded_only", "copy"]);
    }

    #[test]
    fn request_values_are_checked_before_any_lookup() {
        assert!(valid_cve("CVE-2017-0144") && valid_cve("CVE-2024-12345678"));
        for bad in ["CVE-17-0144", "cve-2017-0144", "CVE-2017-01", "CVE-2017-0144-x", "CVE-2017-0144; DROP", ""] {
            assert!(!valid_cve(bad), "{bad}");
        }
        assert!(valid_measure_id("smb.restrict_445"));
        for bad in ["", "Smb", "a b", "x;y", &"a".repeat(65)] {
            assert!(!valid_measure_id(bad), "{bad}");
        }
    }

    #[test]
    fn rules_on_this_host_never_cut_omnias_own_port() {
        let port = crate::config::listen_addr().map(|a| a.port()).unwrap_or(8000);
        let plan = |proto, p| Plan { id: 1, ip: Ipv4Addr::new(10, 0, 0, 5), ports: vec![(proto, p)], sources: Vec::new(), block: true };
        assert!(touches_omnia_port(&plan(Proto::Tcp, port), Chain::Input));
        assert!(!touches_omnia_port(&plan(Proto::Tcp, port), Chain::Forward), "a routed device's port is not Omnia's");
        assert!(!touches_omnia_port(&plan(Proto::Udp, port), Chain::Input));
        assert!(!touches_omnia_port(&plan(Proto::Tcp, 445), Chain::Input));
    }

    #[test]
    fn only_port_measures_have_a_plan() {
        let row = |kind: &str, sources: &str| Protection {
            id: 4,
            asset_kind: "snmp".into(),
            asset_id: 1,
            cve: "CVE-2017-0144".into(),
            measure_id: "m".into(),
            measure_kind: kind.into(),
            state: store::PROPOSED.into(),
            ip: "10.0.0.5".into(),
            ports: r#"[["tcp",445]]"#.into(),
            allowed_sources: sources.into(),
            rule_text: "{}".into(),
            host_chain: String::new(),
            created_by: String::new(),
            applied_by: String::new(),
            created_at: 0.0,
            expires_at: 0.0,
            verified_at: None,
            removed_at: None,
            removed_reason: String::new(),
            enforcement: store::ENFORCEMENT_NONE.into(),
        };
        assert!(plan_of(&row("restrict_port", r#"["10.0.1.0/24"]"#)).is_some_and(|p| !p.block && p.sources.len() == 1));
        assert!(plan_of(&row("block_port", "[]")).is_some_and(|p| p.block));
        assert!(plan_of(&row("restrict_port", "[]")).is_none(), "a restriction without sources would block everyone");
        assert!(plan_of(&row("monitor_only", "[]")).is_none());
        assert!(plan_of(&row("restrict_port", r#"["0.0.0.0/0"]"#)).is_none());
        let mut bad_ip = row("block_port", "[]");
        bad_ip.ip = "10.0.0.5 -j ACCEPT".into();
        assert!(plan_of(&bad_ip).is_none());
    }
}
