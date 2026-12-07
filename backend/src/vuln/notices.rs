// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 20f: Threat centre notices for the findings of the IT assets `matcher` checks: PCs and
//! servers with an endpoint agent (`agent`), SNMP devices (`snmp`) and Linux servers read over SSH
//! (`ssh`). The OT assets and the biomedical products raise their own (`ot_vulns`,
//! `biomed::vulns`); the IoT devices get the advice messages only.
//!
//! - Which findings: the advice job's (`iot::advice_job`): KEV always, otherwise at or above
//!   `iot_advice_min_severity` (default HIGH), so the Threat centre and the e-mail agree.
//! - Each new (asset, CVE) raises one threat `DEVICE_VULNERABILITY` (exploited first, at most
//!   `MAX_NOTICES_PER_RUN` per run, the rest at the next run), claimed in `vuln_notified` (created
//!   on first use) first so it is raised once. Its message carries the asset kind and id and the
//!   deep link `#vuln/<kind>/<id>`, which the notification centre turns into an "Open" button.
//! - The first run that finds something on a database (`STARTED_KEY` not set) raises no notice per
//!   device: every finding that qualifies then is claimed (`baseline`) and one summary with counts
//!   is raised instead, as the advice job does with its first e-mail.
//! - A finding flagged `distro_may_have_patched` on every product it was matched on (a Debian /
//!   Ubuntu package compared by its upstream version) is never a notice of its own, KEV included:
//!   the ones of a run are claimed (`to_check`) and counted in one "to check" summary.
//! - A device whose results the matcher removed (SNMP device or SSH host deleted) loses its claims,
//!   as OT does: a device added again later is notified again.
//! - The threat has no source address (no quarantine proposal, the safe-list does not apply) and
//!   goes out with `broadcast: Some(false)`: the e-mail and the chat channels are the advice job's
//!   (one message per finding there already), so only the open pages are told, over the WebSocket.
//!
//! Device names come from the devices themselves (hostnames, sysDescr): one clean line here
//! (control and bidi characters removed), escaped by every view.

use super::matcher::{self, AGENT, SNMP, SSH};
use super::store::{get_setting, set_setting};
use crate::context::AppContext;
use crate::iot::advice_job::{table_exists, AdviceSettings};
use crate::server_msg::Msg;
use crate::threat_news_alerts::message::one_line;
use crate::threats::NewThreat;
use sqlx::SqlitePool;

pub const THREAT_TYPE: &str = "DEVICE_VULNERABILITY";
/// The first-run summary and the "to check" summary.
pub const SUMMARY_THREAT_TYPE: &str = "DEVICE_VULNERABILITY_SUMMARY";
/// The asset kinds this module notifies.
pub const KINDS: [&str; 3] = [AGENT, SNMP, SSH];
/// Threats raised by one run at most; the others wait for the next run (not yet claimed).
pub const MAX_NOTICES_PER_RUN: usize = 20;
/// Set once the first run recorded what it found (then each new finding gets its own notice).
pub const STARTED_KEY: &str = "vuln_notices_started";
const MAX_NAME_CHARS: usize = 120;

const NOTIFIED_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS vuln_notified (asset_kind TEXT NOT NULL, asset_id INTEGER NOT NULL, \
     cve_id TEXT NOT NULL, notified_at TEXT NOT NULL, result TEXT NOT NULL, PRIMARY KEY (asset_kind, asset_id, cve_id))";
const RESULT_RAISED: &str = "raised";
const RESULT_BASELINE: &str = "baseline";
const RESULT_TO_CHECK: &str = "to_check";

/// One run at a time: a finding is never claimed twice by two runs racing.
static RUN_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

const RANK_SQL: &str = "CASE f.severity WHEN 'CRITICAL' THEN 4 WHEN 'HIGH' THEN 3 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 1 ELSE 0 END";

/// A finding not yet claimed, one per asset and CVE.
#[derive(Debug, Clone)]
struct Waiting {
    kind: String,
    id: i64,
    name: String,
    cve: String,
    severity: &'static str,
    cvss: Option<f64>,
    kev: bool,
    to_check: bool,
}

fn severity_of(rank: i64) -> &'static str {
    match rank {
        4 => "CRITICAL",
        3 => "HIGH",
        2 => "MEDIUM",
        1 => "LOW",
        _ => "UNKNOWN",
    }
}

type WaitingRow = (String, i64, String, String, i64, Option<f64>, bool, bool);

/// The findings of `KINDS` that qualify and are not claimed: exploited first, then by severity.
async fn waiting(pool: &SqlitePool, min_severity: &str) -> Result<Vec<Waiting>, sqlx::Error> {
    let kinds = KINDS.map(|k| format!("'{k}'")).join(", ");
    let sql = format!(
        "SELECT f.asset_kind, f.asset_id, COALESCE(a.name, ''), f.cve_id, MAX({RANK_SQL}), MAX(f.cvss), MAX(f.kev), MIN(f.distro_may_have_patched) \
         FROM vuln_findings f LEFT JOIN vuln_assets a ON a.asset_kind = f.asset_kind AND a.asset_id = f.asset_id \
         WHERE f.asset_kind IN ({kinds}) AND (f.kev = 1 OR {RANK_SQL} >= ?) \
         AND NOT EXISTS (SELECT 1 FROM vuln_notified n WHERE n.asset_kind = f.asset_kind AND n.asset_id = f.asset_id AND n.cve_id = f.cve_id) \
         GROUP BY f.asset_kind, f.asset_id, f.cve_id \
         ORDER BY MAX(f.kev) DESC, MAX({RANK_SQL}) DESC, MAX(COALESCE(f.cvss, -1)) DESC, f.asset_kind, f.asset_id, f.cve_id"
    );
    let rank = i64::from(matcher::severity_rank(min_severity).max(1));
    let rows: Vec<WaitingRow> = sqlx::query_as(&sql).bind(rank).fetch_all(pool).await?;
    Ok(rows
        .into_iter()
        .map(|(kind, id, name, cve, rank, cvss, kev, to_check)| Waiting {
            name: one_line(&name, MAX_NAME_CHARS),
            cve: one_line(&cve, 40),
            severity: severity_of(rank),
            kind,
            id,
            cvss,
            kev,
            to_check,
        })
        .collect())
}

/// How many devices `list` names.
fn devices(list: &[Waiting]) -> usize {
    let mut ids: Vec<(&str, i64)> = list.iter().map(|w| (w.kind.as_str(), w.id)).collect();
    ids.sort_unstable();
    ids.dedup();
    ids.len()
}

/// Claims `w`; false when it already was.
async fn claim(pool: &SqlitePool, w: &Waiting, result: &str) -> Result<bool, sqlx::Error> {
    let done = sqlx::query("INSERT OR IGNORE INTO vuln_notified (asset_kind, asset_id, cve_id, notified_at, result) VALUES (?, ?, ?, ?, ?)")
        .bind(&w.kind)
        .bind(w.id)
        .bind(&w.cve)
        .bind(crate::util_time::now_iso())
        .bind(result)
        .execute(pool)
        .await?;
    Ok(done.rows_affected() == 1)
}

async fn unclaim(pool: &SqlitePool, w: &Waiting) {
    let _ = sqlx::query("DELETE FROM vuln_notified WHERE asset_kind = ? AND asset_id = ? AND cve_id = ?").bind(&w.kind).bind(w.id).bind(&w.cve).execute(pool).await;
}

/// Raises the notices of the findings not yet notified. Returns the threats raised (summaries
/// included). Never sends e-mail: that is the advice job's.
pub async fn raise(ctx: &AppContext) -> Result<usize, sqlx::Error> {
    let pool = &ctx.pool;
    let _one_run = RUN_LOCK.lock().await;
    if !table_exists(pool, "vuln_findings").await? || !table_exists(pool, "vuln_assets").await? {
        return Ok(0);
    }
    super::store::ensure_tables(pool).await?;
    sqlx::query(NOTIFIED_SCHEMA).execute(pool).await?;
    // devices whose results the matcher removed leave no claim behind
    sqlx::query(
        "DELETE FROM vuln_notified WHERE NOT EXISTS \
         (SELECT 1 FROM vuln_assets a WHERE a.asset_kind = vuln_notified.asset_kind AND a.asset_id = vuln_notified.asset_id)",
    )
    .execute(pool)
    .await?;
    let settings = AdviceSettings::load(pool).await;
    let list = waiting(pool, settings.min_severity).await?;
    if list.is_empty() {
        return Ok(0);
    }
    if get_setting(pool, STARTED_KEY).await.is_none() {
        return baseline(ctx, list).await;
    }
    let (to_check, now): (Vec<Waiting>, Vec<Waiting>) = list.into_iter().partition(|w| w.to_check);
    let mut raised = summarise_to_check(ctx, to_check).await?;
    let mut notices = 0;
    for w in now {
        if notices >= MAX_NOTICES_PER_RUN {
            break;
        }
        if !claim(pool, &w, RESULT_RAISED).await? {
            continue;
        }
        if let Err(e) = record(ctx, finding_threat(&w)).await {
            // not raised: free the claim so the next run tries again
            unclaim(pool, &w).await;
            return Err(e);
        }
        notices += 1;
    }
    raised += notices;
    Ok(raised)
}

/// The first run: every finding that qualifies now is claimed and counted in one summary.
async fn baseline(ctx: &AppContext, list: Vec<Waiting>) -> Result<usize, sqlx::Error> {
    let pool = &ctx.pool;
    let mut tx = pool.begin().await?;
    let now = crate::util_time::now_iso();
    for w in &list {
        sqlx::query("INSERT OR IGNORE INTO vuln_notified (asset_kind, asset_id, cve_id, notified_at, result) VALUES (?, ?, ?, ?, ?)")
            .bind(&w.kind)
            .bind(w.id)
            .bind(&w.cve)
            .bind(&now)
            .bind(RESULT_BASELINE)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    set_setting(pool, STARTED_KEY, "1").await?;
    let (findings, devices, exploited) = (list.len(), devices(&list), list.iter().filter(|w| w.kev).count());
    let to_check = list.iter().filter(|w| w.to_check).count();
    let threat = NewThreat {
        threat_type: SUMMARY_THREAT_TYPE.into(),
        details: format!("Vulnerability check: {findings} known vulnerabilities on {devices} devices ({exploited} already exploited, {to_check} to check)"),
        details_msg: Some(
            Msg::new("vuln.notice.summary").with("findings", findings).with("devices", devices).with("exploited", exploited).with("to_check", to_check),
        ),
        severity: if exploited > 0 { "HIGH" } else { "MEDIUM" }.into(),
        hostname: Some("Omnia".into()),
        scan_finding: true,
        broadcast: Some(false),
        ..Default::default()
    };
    record(ctx, threat).await?;
    ctx.audit.record("VULN_NOTICE_BASELINE", &format!("findings={findings} devices={devices} exploited={exploited} to_check={to_check}"), "system");
    Ok(1)
}

/// Claims the "to check" findings of this run and raises one summary for them (none when every
/// one was already claimed).
async fn summarise_to_check(ctx: &AppContext, list: Vec<Waiting>) -> Result<usize, sqlx::Error> {
    let mut claimed = Vec::new();
    for w in list {
        if claim(&ctx.pool, &w, RESULT_TO_CHECK).await? {
            claimed.push(w);
        }
    }
    if claimed.is_empty() {
        return Ok(0);
    }
    let (findings, devices, exploited) = (claimed.len(), devices(&claimed), claimed.iter().filter(|w| w.kev).count());
    let threat = NewThreat {
        threat_type: SUMMARY_THREAT_TYPE.into(),
        details: format!("{findings} vulnerabilities on {devices} devices may already be fixed by the distribution: check them"),
        details_msg: Some(Msg::new("vuln.notice.to_check").with("findings", findings).with("devices", devices).with("exploited", exploited)),
        severity: "MEDIUM".into(),
        hostname: Some("Omnia".into()),
        scan_finding: true,
        broadcast: Some(false),
        ..Default::default()
    };
    if let Err(e) = record(ctx, threat).await {
        for w in &claimed {
            unclaim(&ctx.pool, w).await;
        }
        return Err(e);
    }
    Ok(1)
}

fn finding_threat(w: &Waiting) -> NewThreat {
    let link = format!("#vuln/{}/{}", w.kind, w.id);
    let msg = if w.kev { Msg::new("vuln.notice.finding_kev") } else { Msg::new("vuln.notice.finding") };
    NewThreat {
        threat_type: THREAT_TYPE.into(),
        details: format!("{}: vulnerability {}{} ({link})", w.name, w.cve, if w.kev { ", already exploited" } else { "" }),
        details_msg: Some(msg.with("asset", w.name.as_str()).with("cve", w.cve.as_str()).with("kind", w.kind.as_str()).with("id", w.id).with("link", link.as_str())),
        severity: crate::biomed::vulns::vuln_match::threat_severity(w.kev, w.cvss, w.severity).into(),
        hostname: Some(if w.name.is_empty() { w.kind.clone() } else { w.name.clone() }),
        // a finding of Omnia's own check, not an attacker: the safe-list does not apply
        scan_finding: true,
        broadcast: Some(false),
        ..Default::default()
    }
}

/// Stores the threat and tells the open pages (the WebSocket event of `record_threat`, without
/// its e-mail and chat alert).
async fn record(ctx: &AppContext, threat: NewThreat) -> Result<(), sqlx::Error> {
    let details_msg = threat.details_msg.as_ref().map(Msg::to_value);
    let record = ctx.threats.record_threat(threat).await?;
    if crate::threats::is_test_env() || record.id.is_none() || record.status != "active" {
        return Ok(());
    }
    let mut shown = serde_json::json!(&record);
    shown["details_msg"] = details_msg.unwrap_or(serde_json::Value::Null);
    let event = serde_json::json!({ "event": "security_threat_alert", "type": "security_threat_alert", "data": &shown, "threat": &shown });
    ctx.hub.publish(&event.to_string());
    Ok(())
}

/// `raise` for a background caller: failures are only logged.
pub async fn raise_logged(ctx: &AppContext) {
    if let Err(e) = raise(ctx).await {
        tracing::warn!("vulnerability notices not raised: {e}");
    }
}
