// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 20a-man part A: automatic signals computed from data Omnia already has. No new
//! background polling: every signal is read per request (cached with the device list, at most
//! `assets::CACHE_SECS`) from what the monitors, agents and scans already stored.
//!
//! `GET /api/maintenance/signals?key=&code=&severity=&limit=&offset=` answers
//! `{items, total, limit, offset}`, each item `{key, code, severity, since, params}`: `key` is the
//! device's key in `/api/maintenance/assets` (the record that raised it is `params.source`),
//! `severity` one of [`SEVERITIES`], `since` an ISO UTC time or null. A device has at most one
//! signal per code: when several of its records raise one, the most serious is kept.
//! `GET /api/maintenance/signals/summary` answers `{total, devices, by_severity, by_code}` with every
//! code and severity present (zeros included). Both are narrowed to the user's scope.
//!
//! | code | source | severity |
//! |---|---|---|
//! | `often_offline` | `Log_Disconnessioni_Muletti` (written by the network monitor): at least [`OFTEN_OFFLINE_MIN`] disconnections in [`OFTEN_OFFLINE_DAYS`] days | warning |
//! | `disk_full` | the latest endpoint agent status sample, the remote server agents' last push | warning from [`DISK_FULL_WARNING_PERCENT`], critical from [`DISK_FULL_CRITICAL_PERCENT`] |
//! | `disk_smart` | defined, never raised: no source stores real SMART data (the server monitor's `smart_status` is null: SMART is not read) | - |
//! | `security_updates_pending` | `host_security_updates` (SSH servers and Linux agents) | warning |
//! | `open_vulnerabilities` | `vuln_findings`: distinct CVEs and KEV; findings the distribution may have patched are counted apart (`maybe_patched`) and alone are only `info`, never an alarm | critical with KEV, else warning |
//! | `agent_silent` | an endpoint agent not seen for [`AGENT_SILENT_AFTER_SECS`] (2x its 5-minute status interval); an SSH server not collected for 2x the collection interval while collection is on | warning |
//! | `printer_supply_low` | Printer-MIB consumed supplies (`prtMarkerSuppliesLevel` / `MaxCapacity`, class `supplyThatIsConsumed`) read by the SNMP poll of devices in category `printer` | warning at or below [`PRINTER_SUPPLY_LOW_PERCENT`], critical when empty |
//! | `printer_error` | `hrDeviceStatus` of the printer device (RFC 2790: `warning(3)` low paper or toner, service requested; `down(5)` jam, no paper or toner, cover open, offline) from the same poll | warning / critical |

use super::assets::{self, epoch_iso, format_key, parse_key, table_present, text_iso, AssetList, Kind};
use crate::context::AppContext;
use crate::py_compat::internal_server_error;
use crate::scope::Scope;
use axum::extract::{Query, State};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;
use serde_json::{json, Map, Value};
use sqlx::Row;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

pub const SIGNAL_CODES: [&str; 8] =
    ["often_offline", "disk_full", "disk_smart", "security_updates_pending", "open_vulnerabilities", "agent_silent", "printer_supply_low", "printer_error"];
/// Least serious first.
pub const SEVERITIES: [&str; 3] = ["info", "warning", "critical"];

pub const OFTEN_OFFLINE_MIN: i64 = 5;
pub const OFTEN_OFFLINE_DAYS: i64 = 7;
pub const DISK_FULL_WARNING_PERCENT: f64 = 90.0;
pub const DISK_FULL_CRITICAL_PERCENT: f64 = 95.0;
/// The endpoint agent sends its status every 5 minutes (`endpoint_inventory`).
pub const AGENT_STATUS_INTERVAL_SECS: f64 = 300.0;
pub const AGENT_SILENT_AFTER_SECS: f64 = 2.0 * AGENT_STATUS_INTERVAL_SECS;
pub const PRINTER_SUPPLY_LOW_PERCENT: f64 = 10.0;
/// `hrDeviceStatus` values (RFC 2790).
const HR_DEVICE_WARNING: f64 = 3.0;
const HR_DEVICE_DOWN: f64 = 5.0;
/// Rows read from one source, and signals kept, at most.
pub const SOURCE_ROWS_MAX: i64 = 5000;
pub const SIGNALS_MAX: usize = 10_000;
pub const PAGE_DEFAULT: usize = 500;
pub const PAGE_MAX: usize = 5000;
/// Characters kept of a printer supply's name (device text).
const LABEL_CHARS: usize = 64;

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Signal {
    pub key: String,
    pub code: &'static str,
    pub severity: &'static str,
    pub since: Option<String>,
    pub params: Value,
}

fn severity_rank(severity: &str) -> usize {
    SEVERITIES.iter().position(|s| *s == severity).unwrap_or(0)
}

/// Collects signals against the device list; a record that is not in the list raises nothing.
struct Collector<'a> {
    list: &'a AssetList,
    out: Vec<Signal>,
}

impl Collector<'_> {
    fn push(&mut self, source: Option<String>, device_key: Option<&str>, code: &'static str, severity: &'static str, since: Option<String>, params: Value) {
        let Some(key) = device_key.map(str::to_string) else { return };
        let mut params = match params {
            Value::Object(map) => map,
            _ => Map::new(),
        };
        if let Some(source) = source {
            params.insert("source".into(), json!(source));
        }
        self.out.push(Signal { key, code, severity, since, params: Value::Object(params) });
    }

    fn by_key(&mut self, source: String, code: &'static str, severity: &'static str, since: Option<String>, params: Value) {
        let device = self.list.find(&source).map(|a| a.key.clone());
        self.push(Some(source), device.as_deref(), code, severity, since, params);
    }
}

fn iso_epoch(iso: Option<&str>) -> Option<f64> {
    chrono::DateTime::parse_from_rfc3339(iso?).ok().map(|t| t.timestamp() as f64)
}

fn round1(x: f64) -> f64 {
    (x * 10.0).round() / 10.0
}

async fn often_offline(ctx: &AppContext, c: &mut Collector<'_>) -> Result<(), sqlx::Error> {
    if !table_present(&ctx.pool, "Log_Disconnessioni_Muletti").await? {
        return Ok(());
    }
    // the monitor writes local time without a zone; `datetime()` reads both of its spellings
    let cutoff = chrono::Local::now().naive_local() - chrono::Duration::days(OFTEN_OFFLINE_DAYS);
    let coarse = (cutoff - chrono::Duration::days(1)).format("%Y-%m-%d").to_string();
    let rows = sqlx::query(
        "SELECT MIN(MAC_Address) AS mac, COUNT(*) AS n, MIN(Data_Disconnessione) AS first, MAX(Data_Disconnessione) AS last \
         FROM Log_Disconnessioni_Muletti WHERE Data_Disconnessione >= ? AND datetime(Data_Disconnessione) >= datetime(?) \
         GROUP BY UPPER(REPLACE(MAC_Address, '-', ':')) HAVING COUNT(*) >= ? ORDER BY n DESC LIMIT ?",
    )
    .bind(coarse)
    .bind(cutoff.format("%Y-%m-%dT%H:%M:%S").to_string())
    .bind(OFTEN_OFFLINE_MIN)
    .bind(SOURCE_ROWS_MAX)
    .fetch_all(&ctx.pool)
    .await?;
    for r in rows {
        let mac: Option<String> = r.get("mac");
        let device = mac.as_deref().and_then(|m| c.list.find_by_mac(m)).map(|a| a.key.clone());
        let last = text_iso(r.get::<Option<String>, _>("last").as_deref());
        let params = json!({ "count": r.get::<i64, _>("n"), "days": OFTEN_OFFLINE_DAYS, "threshold": OFTEN_OFFLINE_MIN, "last": last });
        c.push(None, device.as_deref(), "often_offline", "warning", text_iso(r.get::<Option<String>, _>("first").as_deref()), params);
    }
    Ok(())
}

fn disk_severity(percent: f64) -> Option<&'static str> {
    if percent >= DISK_FULL_CRITICAL_PERCENT {
        Some("critical")
    } else if percent >= DISK_FULL_WARNING_PERCENT {
        Some("warning")
    } else {
        None
    }
}

async fn disk_full(ctx: &AppContext, c: &mut Collector<'_>) -> Result<(), sqlx::Error> {
    if table_present(&ctx.pool, "endpoint_status_samples").await? {
        let rows = sqlx::query(
            "SELECT s.agent_id, s.ts, s.disks_json FROM endpoint_status_samples s JOIN \
             (SELECT agent_id, MAX(ts) AS ts FROM endpoint_status_samples GROUP BY agent_id LIMIT ?) m ON m.agent_id = s.agent_id AND m.ts = s.ts",
        )
        .bind(SOURCE_ROWS_MAX)
        .fetch_all(&ctx.pool)
        .await?;
        for r in rows {
            let disks: Vec<Value> = serde_json::from_str(&r.get::<String, _>("disks_json")).unwrap_or_default();
            let worst = disks
                .iter()
                .filter_map(|d| {
                    let (used, total) = (d["used_gb"].as_f64()?, d["total_gb"].as_f64().filter(|t| *t > 0.0)?);
                    Some((used / total * 100.0, d))
                })
                .max_by(|a, b| a.0.total_cmp(&b.0));
            if let Some((percent, disk)) = worst {
                if let Some(severity) = disk_severity(percent) {
                    let params = json!({ "mount": disk["mount"], "percent": round1(percent), "used_gb": disk["used_gb"], "total_gb": disk["total_gb"] });
                    c.by_key(format_key(Kind::Agent, &r.get::<i64, _>("agent_id").to_string()), "disk_full", severity, epoch_iso(r.get("ts")), params);
                }
            }
        }
    }
    for (ip, percent, at) in crate::server_monitor_routes::remote_disk_usage() {
        if let Some(severity) = disk_severity(percent) {
            let device = c.list.find_by_ip(&ip).map(|a| a.key.clone());
            c.push(Some("server_monitor".into()), device.as_deref(), "disk_full", severity, epoch_iso(Some(at)), json!({ "mount": "/", "percent": round1(percent) }));
        }
    }
    Ok(())
}

async fn security_updates(ctx: &AppContext, c: &mut Collector<'_>) -> Result<(), sqlx::Error> {
    if !table_present(&ctx.pool, "host_security_updates").await? || !table_present(&ctx.pool, "host_inventory_meta").await? {
        return Ok(());
    }
    let rows = sqlx::query(
        "SELECT u.source_kind, u.source_id, COUNT(*) AS n, MAX(m.collected_at) AS at FROM host_security_updates u \
         LEFT JOIN host_inventory_meta m ON m.source_kind = u.source_kind AND m.source_id = u.source_id \
         GROUP BY u.source_kind, u.source_id LIMIT ?",
    )
    .bind(SOURCE_ROWS_MAX)
    .fetch_all(&ctx.pool)
    .await?;
    for r in rows {
        let Some(kind) = Kind::parse(&r.get::<String, _>("source_kind")) else { continue };
        let key = format_key(kind, &r.get::<i64, _>("source_id").to_string());
        c.by_key(key, "security_updates_pending", "warning", text_iso(r.get::<Option<String>, _>("at").as_deref()), json!({ "count": r.get::<i64, _>("n") }));
    }
    Ok(())
}

async fn vulnerabilities(ctx: &AppContext, c: &mut Collector<'_>) -> Result<(), sqlx::Error> {
    if !table_present(&ctx.pool, "vuln_findings").await? {
        return Ok(());
    }
    let maybe = if assets::column_present(&ctx.pool, "vuln_findings", "distro_may_have_patched").await? { "distro_may_have_patched" } else { "0" };
    let sql = format!(
        "SELECT asset_kind, asset_id, COUNT(DISTINCT CASE WHEN {maybe} = 0 THEN cve_id END) AS real, \
         COUNT(DISTINCT CASE WHEN {maybe} = 0 AND kev = 1 THEN cve_id END) AS kev, \
         COUNT(DISTINCT CASE WHEN {maybe} != 0 THEN cve_id END) AS maybe, MIN(found_at) AS since \
         FROM vuln_findings GROUP BY asset_kind, asset_id LIMIT ?"
    );
    for r in sqlx::query(&sql).bind(SOURCE_ROWS_MAX).fetch_all(&ctx.pool).await? {
        let Some(kind) = Kind::parse(&r.get::<String, _>("asset_kind")) else { continue };
        let (real, kev, maybe): (i64, i64, i64) = (r.get("real"), r.get("kev"), r.get("maybe"));
        let severity = match (real, kev, maybe) {
            (0, _, 0) => continue,
            // only findings the distribution may already have patched: shown, never an alarm
            (0, _, _) => "info",
            (_, 0, _) => "warning",
            _ => "critical",
        };
        let key = format_key(kind, &r.get::<i64, _>("asset_id").to_string());
        c.by_key(key, "open_vulnerabilities", severity, epoch_iso(r.get("since")), json!({ "count": real, "kev": kev, "maybe_patched": maybe }));
    }
    Ok(())
}

async fn silent(ctx: &AppContext, c: &mut Collector<'_>, now: f64) -> Result<(), sqlx::Error> {
    let pool = &ctx.pool;
    if table_present(pool, "endpoint_agents").await? {
        let rows = sqlx::query(
            "SELECT id, last_seen, enrolled_at FROM endpoint_agents WHERE revoked = 0 AND COALESCE(last_seen, enrolled_at) < ? ORDER BY id LIMIT ?",
        )
        .bind(now - AGENT_SILENT_AFTER_SECS)
        .bind(SOURCE_ROWS_MAX)
        .fetch_all(pool)
        .await?;
        for r in rows {
            let seen: Option<f64> = r.get("last_seen");
            let since = epoch_iso(seen.or(Some(r.get("enrolled_at"))));
            let params = json!({ "interval_secs": AGENT_STATUS_INTERVAL_SECS as i64, "last_seen": epoch_iso(seen) });
            c.by_key(format_key(Kind::Agent, &r.get::<i64, _>("id").to_string()), "agent_silent", "warning", since, params);
        }
    }
    let ssh_tables = table_present(pool, "ssh_hosts").await? && table_present(pool, "host_inventory_meta").await?;
    if !ssh_tables || !crate::host_inventory::collect::schedule_enabled(pool).await {
        return Ok(());
    }
    let interval_minutes = crate::host_inventory::collect::interval_minutes(pool).await;
    let rows = sqlx::query(
        "SELECT h.id, h.created_at, m.collected_at, h.last_error FROM ssh_hosts h \
         LEFT JOIN host_inventory_meta m ON m.source_kind = 'ssh' AND m.source_id = h.id \
         WHERE h.enabled = 1 AND h.host_key IS NOT NULL ORDER BY h.id LIMIT ?",
    )
    .bind(SOURCE_ROWS_MAX)
    .fetch_all(pool)
    .await?;
    for r in rows {
        let collected = text_iso(r.get::<Option<String>, _>("collected_at").as_deref());
        let seen = collected.clone().or_else(|| text_iso(Some(&r.get::<String, _>("created_at"))));
        let Some(at) = iso_epoch(seen.as_deref()) else { continue };
        if now - at > 2.0 * interval_minutes as f64 * 60.0 {
            let params = json!({ "interval_minutes": interval_minutes, "last_seen": collected, "last_error": r.get::<Option<String>, _>("last_error") });
            c.by_key(format_key(Kind::Ssh, &r.get::<i64, _>("id").to_string()), "agent_silent", "warning", seen, params);
        }
    }
    Ok(())
}

/// The indexes of a table metric `printer.<name>.<i>[.percent]` and their values.
fn indexed<'a>(metrics: &'a Map<String, Value>, prefix: &'a str, suffix: &'a str) -> impl Iterator<Item = (&'a str, f64)> + 'a {
    metrics.iter().filter_map(move |(k, v)| Some((k.strip_prefix(prefix)?.strip_suffix(suffix)?, v.as_f64()?)))
}

async fn printers(ctx: &AppContext, c: &mut Collector<'_>) -> Result<(), sqlx::Error> {
    if !table_present(&ctx.pool, "snmp_devices").await? {
        return Ok(());
    }
    let rows = sqlx::query("SELECT id, last_poll_at, last_values_json FROM snmp_devices WHERE enabled = 1 AND last_status = 'ok' ORDER BY id LIMIT ?")
        .bind(SOURCE_ROWS_MAX)
        .fetch_all(&ctx.pool)
        .await?;
    for r in rows {
        let source = format_key(Kind::Snmp, &r.get::<i64, _>("id").to_string());
        if c.list.find(&source).is_none_or(|a| a.category != "printer") {
            continue;
        }
        let values: Value = serde_json::from_str(&r.get::<String, _>("last_values_json")).unwrap_or_default();
        let (Some(metrics), labels) = (values["metrics"].as_object(), &values["labels"]) else { continue };
        let since = epoch_iso(r.get("last_poll_at"));
        let low: Vec<(&str, f64)> = indexed(metrics, "printer.consumable.", ".percent").filter(|(_, p)| *p <= PRINTER_SUPPLY_LOW_PERCENT).collect();
        if let Some((index, percent)) = low.iter().min_by(|a, b| a.1.total_cmp(&b.1)) {
            let label: String = labels[*index].as_str().unwrap_or(index).chars().take(LABEL_CHARS).collect();
            let severity = if *percent <= 0.0 { "critical" } else { "warning" };
            let params = json!({ "supply": label, "percent": round1(*percent), "low_supplies": low.len() });
            c.by_key(source.clone(), "printer_supply_low", severity, since.clone(), params);
        }
        // the device status of the printer devices (an index of the printer table) only
        let printer_rows: HashSet<&str> = indexed(metrics, "printer.status.", "").map(|(i, _)| i).collect();
        let worst = indexed(metrics, "printer.device_status.", "")
            .filter(|(i, _)| printer_rows.is_empty() || printer_rows.contains(i))
            .map(|(_, v)| v)
            .filter(|v| *v == HR_DEVICE_WARNING || *v == HR_DEVICE_DOWN)
            .max_by(f64::total_cmp);
        if let Some(status) = worst {
            let (severity, state) = if status == HR_DEVICE_DOWN { ("critical", "down") } else { ("warning", "warning") };
            c.by_key(source, "printer_error", severity, since.clone(), json!({ "status": state }));
        }
    }
    Ok(())
}

/// Every signal of every device (no scope, no cache), most serious first.
pub async fn compute(ctx: &AppContext, list: &AssetList) -> Result<Vec<Signal>, sqlx::Error> {
    let mut c = Collector { list, out: Vec::new() };
    let now = crate::util_time::now_secs();
    often_offline(ctx, &mut c).await?;
    disk_full(ctx, &mut c).await?;
    security_updates(ctx, &mut c).await?;
    vulnerabilities(ctx, &mut c).await?;
    silent(ctx, &mut c, now).await?;
    printers(ctx, &mut c).await?;
    let mut out = c.out;
    out.sort_by(|a, b| severity_rank(b.severity).cmp(&severity_rank(a.severity)).then_with(|| a.key.cmp(&b.key)).then_with(|| a.code.cmp(b.code)));
    // one signal per device and code: the most serious of its records
    let mut seen = HashSet::new();
    out.retain(|s| seen.insert((s.key.clone(), s.code)));
    out.truncate(SIGNALS_MAX);
    Ok(out)
}

/// The signals of the devices the scope sees (cached with the list).
pub async fn for_scope(ctx: &AppContext, scope: &Scope) -> Result<Vec<Signal>, sqlx::Error> {
    let (list, reach) = assets::for_scope(ctx, scope).await?;
    let all = match assets::cached_signals(ctx) {
        Some(found) => found,
        None => {
            let computed = Arc::new(compute(ctx, &list).await?);
            assets::store_signals(ctx, computed.clone());
            computed
        }
    };
    Ok(all.iter().filter(|s| assets::sees(&list, reach.as_deref(), &s.key)).cloned().collect())
}

fn storage_error(e: sqlx::Error) -> Response {
    tracing::error!("maintenance signals not readable: {e}");
    internal_server_error()
}

/// `GET /api/maintenance/signals`. Filters: `key` (any key of the device), `code`, `severity`;
/// an unknown value matches nothing.
pub async fn list(State(ctx): State<AppContext>, scope: Scope, Query(params): Query<HashMap<String, String>>) -> Response {
    let signals = match for_scope(&ctx, &scope).await {
        Ok(s) => s,
        Err(e) => return storage_error(e),
    };
    let filter = |name: &str| params.get(name).map(|v| v.trim()).filter(|v| !v.is_empty());
    let device = match filter("key") {
        Some(raw) => match assets::all(&ctx).await {
            Ok(list) => Some(parse_key(raw).and_then(|(k, id)| list.find(&format_key(k, &id))).map(|a| a.key.clone()).unwrap_or_default()),
            Err(e) => return storage_error(e),
        },
        None => None,
    };
    let (code, severity) = (filter("code"), filter("severity"));
    let found: Vec<&Signal> = signals
        .iter()
        .filter(|s| device.as_deref().is_none_or(|k| s.key == k) && code.is_none_or(|c| s.code == c) && severity.is_none_or(|v| s.severity == v))
        .collect();
    let (limit, offset) = assets::page(&params, PAGE_DEFAULT, PAGE_MAX);
    let items: Vec<&Signal> = found.iter().skip(offset).take(limit).copied().collect();
    Json(json!({ "items": items, "total": found.len(), "limit": limit, "offset": offset })).into_response()
}

/// Counts per code and severity, every code and severity present.
pub fn summarize(signals: &[Signal]) -> Value {
    let zero = || SEVERITIES.iter().map(|s| (s.to_string(), json!(0))).collect::<Map<String, Value>>();
    let mut by_severity = zero();
    let mut by_code: Map<String, Value> = SIGNAL_CODES.iter().map(|c| (c.to_string(), Value::Object(zero()))).collect();
    for code in by_code.values_mut() {
        code["total"] = json!(0);
    }
    for s in signals {
        by_severity[s.severity] = json!(by_severity[s.severity].as_i64().unwrap_or(0) + 1);
        let entry = &mut by_code[s.code];
        entry[s.severity] = json!(entry[s.severity].as_i64().unwrap_or(0) + 1);
        entry["total"] = json!(entry["total"].as_i64().unwrap_or(0) + 1);
    }
    let devices = signals.iter().map(|s| s.key.as_str()).collect::<HashSet<_>>().len();
    json!({ "total": signals.len(), "devices": devices, "by_severity": by_severity, "by_code": by_code })
}

/// `GET /api/maintenance/signals/summary`
pub async fn summary(State(ctx): State<AppContext>, scope: Scope) -> Response {
    match for_scope(&ctx, &scope).await {
        Ok(signals) => Json(summarize(&signals)).into_response(),
        Err(e) => storage_error(e),
    }
}

pub fn routes() -> Router<AppContext> {
    Router::new()
        .route("/api/maintenance/signals", get(list))
        .route("/api/maintenance/signals/summary", get(summary))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summary_lists_every_code_and_severity() {
        let s = |key: &str, code: &'static str, severity: &'static str| Signal { key: key.into(), code, severity, since: None, params: json!({}) };
        let out = summarize(&[s("it:A", "disk_full", "critical"), s("it:A", "often_offline", "warning"), s("agent:1", "disk_full", "warning")]);
        assert_eq!(out["total"], 3);
        assert_eq!(out["devices"], 2);
        assert_eq!(out["by_severity"], json!({ "info": 0, "warning": 2, "critical": 1 }));
        assert_eq!(out["by_code"]["disk_full"], json!({ "info": 0, "warning": 1, "critical": 1, "total": 2 }));
        assert_eq!(out["by_code"]["disk_smart"]["total"], 0);
        assert_eq!(out["by_code"].as_object().unwrap().len(), SIGNAL_CODES.len());
    }

    #[test]
    fn disk_thresholds() {
        assert_eq!(disk_severity(89.9), None);
        assert_eq!(disk_severity(90.0), Some("warning"));
        assert_eq!(disk_severity(95.0), Some("critical"));
    }
}
