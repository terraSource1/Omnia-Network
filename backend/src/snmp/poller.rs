// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The SNMP poller job: every `snmp_poll_interval` seconds (60-3600, default 300) it reads the
//! registered devices that are enabled, at most `POLL_CONCURRENCY` at a time, and writes the
//! numbers as metric samples (`source` "snmp", `target` the device IP). Only GET, GETNEXT,
//! GETBULK and WALK are used.
//!
//! Off until an Admin switches polling on (`snmp_poll_enabled`), and never started when
//! `OMNIA_SNMP=off`. While off the task only waits: no socket, no memory. Counter rates need the
//! previous reading: kept in `RATES`, capped (`rate_cap`), dropped for deleted devices.

use super::ber::{Oid, Value};
use super::bridge;
use super::client::{Session, SnmpError, Target};
use super::store::{self, DeviceRow, PollOutcome};
use super::templates::{self, Kind, Template, TemplateSet};
use crate::context::AppContext;
use serde_json::{json, Map, Value as Json};
use sqlx::SqlitePool;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

pub const ENV: &str = "OMNIA_SNMP";
const POLL_CONCURRENCY: usize = 4;
const IDLE_RECHECK: Duration = Duration::from_secs(60);
const TABLE_ROWS: usize = 128;
const RATE_CAP: usize = 20_000;
const LAST_VALUES_CAP: usize = 200;
const LABELS_CAP: usize = 128;
const SYS_DESCR_CHARS: usize = 255;
const SYS_NAME_CHARS: usize = 64;

const SYS_DESCR: &str = "1.3.6.1.2.1.1.1.0";
const SYS_OBJECT_ID: &str = "1.3.6.1.2.1.1.2.0";
const SYS_UPTIME: &str = "1.3.6.1.2.1.1.3.0";
const SYS_NAME: &str = "1.3.6.1.2.1.1.5.0";

/// Wakes the job when an Admin changes the settings.
pub static WAKE: LazyLock<tokio::sync::Notify> = LazyLock::new(tokio::sync::Notify::new);

/// Devices being polled now (a manual test and the job never poll one device twice at once).
static BUSY: LazyLock<Mutex<HashSet<i64>>> = LazyLock::new(|| Mutex::new(HashSet::new()));

/// (device, metric) -> (raw counter, time of the read).
static RATES: LazyLock<Mutex<HashMap<(i64, String), (f64, f64)>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

pub fn env_enabled() -> bool {
    crate::util_parse::switch_is_on(std::env::var(ENV).ok().as_deref())
}

fn table_rows(lite: bool) -> usize {
    if lite { TABLE_ROWS / 2 } else { TABLE_ROWS }
}

fn rate_cap(lite: bool) -> usize {
    if lite { RATE_CAP / 2 } else { RATE_CAP }
}

/// One numeric reading, as `metrics_store::Sample` takes it.
#[derive(Debug, Clone, PartialEq)]
pub struct Reading {
    pub metric: String,
    pub value: f64,
}

/// Hands the readings to the metrics store (history, triggers, charts), keyed "ip:<address>".
async fn record_samples(pool: &SqlitePool, ip: &str, readings: &[Reading], ts: f64) {
    let target = format!("ip:{ip}");
    let samples: Vec<crate::metrics_store::Sample> = readings
        .iter()
        .map(|r| crate::metrics_store::Sample {
            source: "snmp",
            device_id: None,
            target: target.clone(),
            metric: r.metric.clone(),
            value: r.value,
            ts,
        })
        .collect();
    if let Err(err) = crate::metrics_store::record_samples(pool, &samples).await {
        tracing::warn!("SNMP: metric samples not stored: {err}");
    }
}

pub fn forget_device(id: i64) {
    if let Ok(mut rates) = RATES.lock() {
        rates.retain(|(device, _), _| *device != id);
    }
}

pub fn spawn(ctx: AppContext) {
    if !env_enabled() {
        tracing::info!("SNMP poller off ({ENV}=off)");
        return;
    }
    tokio::spawn(async move {
        loop {
            let wait = if store::flag(&ctx.pool, store::POLL_ENABLED_KEY).await {
                poll_all(&ctx).await;
                Duration::from_secs(store::poll_interval(&ctx.pool).await as u64)
            } else {
                IDLE_RECHECK
            };
            tokio::select! {
                _ = tokio::time::sleep(wait) => {}
                _ = WAKE.notified() => {}
            }
        }
    });
}

async fn poll_all(ctx: &AppContext) {
    let devices = match store::list_devices(&ctx.pool).await {
        Ok(d) => d,
        Err(e) => {
            tracing::warn!("SNMP poller: cannot read devices: {e}");
            return;
        }
    };
    let set = templates::current(&ctx.settings.project_root);
    let limit = store::max_devices(ctx.settings.lite) as usize;
    let semaphore = std::sync::Arc::new(tokio::sync::Semaphore::new(POLL_CONCURRENCY));
    let mut tasks = tokio::task::JoinSet::new();
    for device in devices.into_iter().filter(|d| d.enabled != 0).take(limit) {
        let (pool, lite, permit, set) = (ctx.pool.clone(), ctx.settings.lite, semaphore.clone(), set.clone());
        tasks.spawn(async move {
            let _permit = permit.acquire_owned().await;
            poll_device(&pool, &set, lite, &device).await
        });
    }
    while tasks.join_next().await.is_some() {}
}

/// Polls one device now and stores the outcome; returns the status code.
pub async fn poll_device(pool: &SqlitePool, set: &TemplateSet, lite: bool, device: &DeviceRow) -> &'static str {
    {
        let Ok(mut busy) = BUSY.lock() else { return "busy" };
        if !busy.insert(device.id) {
            return "busy";
        }
    }
    let status = poll_device_inner(pool, set, lite, device).await;
    if let Ok(mut busy) = BUSY.lock() {
        busy.remove(&device.id);
    }
    status
}

fn now() -> f64 {
    crate::util_time::now_secs()
}

async fn poll_device_inner(pool: &SqlitePool, set: &TemplateSet, lite: bool, device: &DeviceRow) -> &'static str {
    let fail = move |status: &'static str| async move {
        let outcome = PollOutcome { status, sys_descr: None, sys_object_id: None, sys_name: None, template_id: None, last_values: None };
        if let Err(e) = store::record_poll(pool, device.id, now(), &outcome).await {
            tracing::warn!("SNMP poller: cannot record device {}: {e}", device.id);
        }
        status
    };
    let Some(credentials) = device.credentials() else { return fail("credentials_error").await };
    let Ok(ip) = device.ip.parse::<IpAddr>() else { return fail("bad_address").await };
    let port = u16::try_from(device.port).unwrap_or(161);
    let mut session = match Session::open(Target::new(SocketAddr::new(ip, port), credentials)).await {
        Ok(s) => s,
        Err(e) => return fail(e.code()).await,
    };
    match collect(&mut session, set, lite, device).await {
        Ok(collected) => {
            let ts = now();
            let readings = collected.readings;
            record_samples(pool, &device.ip, &readings, ts).await;
            if let Some(entries) = collected.mac_entries {
                if let Err(e) = store::replace_mac_table(pool, device.id, &entries, ts).await {
                    tracing::warn!("SNMP poller: cannot store the MAC table of device {}: {e}", device.id);
                }
            }
            // an OT asset at this address learns its brand/model/firmware from sysDescr (read only)
            if let Err(e) = crate::ot_assets::note_snmp_identity(pool, ip, &collected.sys_descr).await {
                tracing::warn!("SNMP poller: cannot note the OT identity of device {}: {e}", device.id);
            }
            let outcome = PollOutcome {
                status: "ok",
                sys_descr: Some(collected.sys_descr),
                sys_object_id: Some(collected.sys_object_id),
                sys_name: Some(collected.sys_name),
                template_id: Some(collected.template_id),
                last_values: Some(last_values(&readings, &collected.labels)),
            };
            if let Err(e) = store::record_poll(pool, device.id, ts, &outcome).await {
                tracing::warn!("SNMP poller: cannot record device {}: {e}", device.id);
            }
            "ok"
        }
        Err(e) => fail(e.code()).await,
    }
}

struct Collected {
    sys_descr: String,
    sys_object_id: String,
    sys_name: String,
    template_id: String,
    readings: Vec<Reading>,
    labels: BTreeMap<String, String>,
    mac_entries: Option<Vec<store::MacEntry>>,
}

fn oid(text: &str) -> Oid {
    Oid::parse(text).expect("constant OID")
}

fn index_key(parts: &[u32]) -> String {
    parts.iter().map(u32::to_string).collect::<Vec<_>>().join(".")
}

async fn collect(session: &mut Session, set: &TemplateSet, lite: bool, device: &DeviceRow) -> Result<Collected, SnmpError> {
    let system = session.get(&[oid(SYS_DESCR), oid(SYS_OBJECT_ID), oid(SYS_UPTIME), oid(SYS_NAME)]).await?;
    let value_of = |o: &str| system.iter().find(|(k, _)| k.to_string() == o).map(|(_, v)| v.clone());
    let sys_descr = value_of(SYS_DESCR).map(|v| v.display(SYS_DESCR_CHARS)).unwrap_or_default();
    let sys_object_id = match value_of(SYS_OBJECT_ID) {
        Some(Value::Oid(o)) => o.to_string(),
        _ => String::new(),
    };
    let sys_name = value_of(SYS_NAME).map(|v| v.display(SYS_NAME_CHARS)).unwrap_or_default();
    let uptime = value_of(SYS_UPTIME).and_then(|v| v.as_f64());

    let chosen = device.template_override.as_deref().and_then(|id| set.get(id)).filter(|t| !t.addon);
    let (main, addons) = match chosen {
        Some(t) => (Some(t), Vec::new()),
        None => {
            let probes = set.probe_oids();
            let answered = if probes.is_empty() { HashSet::new() } else { probe(session, &probes).await? };
            set.choose(&sys_object_id, &sys_descr, &answered)
        }
    };
    let templates: Vec<&Template> = main.into_iter().chain(addons).collect();
    let mut readings = Vec::new();
    if let Some(u) = uptime {
        readings.push(Reading { metric: "sys.uptime_s".into(), value: u / 100.0 });
    }
    let mut labels = BTreeMap::new();
    let mut walks: HashMap<Oid, Vec<(Oid, Value)>> = HashMap::new();
    let rows = table_rows(lite);
    for template in &templates {
        readings.extend(read_template(session, template, device.id, rows, lite, &mut walks).await?);
        if let Some(label_oid) = &template.label_oid {
            for (o, v) in column(session, label_oid, rows, &mut walks).await? {
                if labels.len() >= LABELS_CAP {
                    break;
                }
                if let Some(i) = o.suffix_after(label_oid) {
                    labels.insert(index_key(i), bridge::clean_name(&v));
                }
            }
        }
    }
    let mac_entries = if device.mac_table != 0 && main.is_some_and(|t| t.mac_table) {
        Some(bridge::read_mac_table(session, store::mac_rows_per_switch(lite)).await?)
    } else {
        None
    };
    Ok(Collected { sys_descr, sys_object_id, sys_name, template_id: main.map(|t| t.id.clone()).unwrap_or_default(), readings, labels, mac_entries })
}

/// Which probe OIDs the device answers under (one GETNEXT for all of them).
async fn probe(session: &mut Session, probes: &[Oid]) -> Result<HashSet<Oid>, SnmpError> {
    let answers = session.get_next(probes).await?;
    Ok(probes.iter().zip(answers.iter()).filter(|(p, (o, v))| o.starts_with(p) && !v.is_exception()).map(|(p, _)| p.clone()).collect())
}

async fn column(session: &mut Session, col: &Oid, rows: usize, walks: &mut HashMap<Oid, Vec<(Oid, Value)>>) -> Result<Vec<(Oid, Value)>, SnmpError> {
    if let Some(found) = walks.get(col) {
        return Ok(found.clone());
    }
    let found = session.walk(col, rows).await?;
    walks.insert(col.clone(), found.clone());
    Ok(found)
}

fn by_suffix(rows: &[(Oid, Value)], col: &Oid) -> HashMap<String, Value> {
    rows.iter().filter_map(|(o, v)| Some((index_key(o.suffix_after(col)?), v.clone()))).collect()
}

async fn read_template(session: &mut Session, template: &Template, device_id: i64, rows: usize, lite: bool, walks: &mut HashMap<Oid, Vec<(Oid, Value)>>) -> Result<Vec<Reading>, SnmpError> {
    let ts = now();
    let scalars: Vec<Oid> = template.metrics.iter().filter(|m| !m.table).map(|m| m.oid.clone()).collect();
    let scalar_values: HashMap<Oid, Value> = if scalars.is_empty() { HashMap::new() } else { session.get(&scalars).await?.into_iter().collect() };
    let mut out = Vec::new();
    for metric in &template.metrics {
        if !metric.table {
            if let Some(value) = scalar_values.get(&metric.oid) {
                if let Some(v) = compute(metric.kind, metric.scale, value, None, None, device_id, &metric.key, ts, lite) {
                    out.push(Reading { metric: metric.key.clone(), value: v });
                }
            }
            continue;
        }
        let values = by_suffix(&column(session, &metric.oid, rows, walks).await?, &metric.oid);
        let of = match &metric.of_oid {
            Some(o) => by_suffix(&column(session, o, rows, walks).await?, o),
            None => HashMap::new(),
        };
        let filter = match &metric.where_oid {
            Some(o) => Some(by_suffix(&column(session, o, rows, walks).await?, o)),
            None => None,
        };
        let precision = match &metric.precision_oid {
            Some(o) => by_suffix(&column(session, o, rows, walks).await?, o),
            None => HashMap::new(),
        };
        let mut keys: Vec<&String> = values.keys().collect();
        keys.sort();
        for i in keys {
            if let (Some(filter), Some(want)) = (&filter, metric.where_equals) {
                if filter.get(i).and_then(Value::as_f64) != Some(want as f64) {
                    continue;
                }
            }
            let key = metric.key.replace("{i}", i);
            let exponent = precision.get(i).and_then(Value::as_f64);
            if let Some(v) = compute(metric.kind, metric.scale, &values[i], of.get(i), exponent, device_id, &key, ts, lite) {
                out.push(Reading { metric: key, value: v });
            }
        }
    }
    Ok(out)
}

/// The number a metric stores, or None (unknown, negative "not available", first counter read).
#[allow(clippy::too_many_arguments)]
pub fn compute(kind: Kind, scale: f64, value: &Value, of: Option<&Value>, precision: Option<f64>, device_id: i64, key: &str, ts: f64, lite: bool) -> Option<f64> {
    let raw = value.as_f64()?;
    let result = match kind {
        Kind::Gauge => {
            let p = precision.unwrap_or(0.0).clamp(-9.0, 9.0);
            raw * scale / 10f64.powf(p)
        }
        Kind::PercentOf => {
            let max = of?.as_f64()?;
            if raw < 0.0 || max <= 0.0 {
                return None;
            }
            (raw / max * 100.0).min(100.0)
        }
        Kind::Rate => {
            let wrap = match value {
                Value::Counter32(_) => Some(4_294_967_296.0),
                Value::Counter64(_) => Some(18_446_744_073_709_551_616.0),
                _ => None,
            };
            let mut rates = RATES.lock().ok()?;
            let previous = rates.get(&(device_id, key.to_string())).copied();
            if previous.is_some() || rates.len() < rate_cap(lite) {
                rates.insert((device_id, key.to_string()), (raw, ts));
            }
            let (before, at) = previous?;
            let dt = ts - at;
            if dt <= 0.0 {
                return None;
            }
            let delta = if raw >= before {
                raw - before
            } else {
                // one wrap of the counter; a reset (device restart) gives an implausible jump, skipped
                let w = wrap?;
                let d = w - before + raw;
                if d > w / 2.0 {
                    return None;
                }
                d
            };
            delta / dt * scale
        }
    };
    result.is_finite().then_some(result)
}

fn last_values(readings: &[Reading], labels: &BTreeMap<String, String>) -> Json {
    let mut metrics = Map::new();
    for r in readings.iter().take(LAST_VALUES_CAP) {
        metrics.insert(r.metric.clone(), json!((r.value * 1000.0).round() / 1000.0));
    }
    json!({ "metrics": metrics, "labels": labels })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rates_need_two_reads_and_survive_a_32_bit_wrap() {
        let id = -101;
        let key = "if.1.in_bps";
        assert_eq!(compute(Kind::Rate, 8.0, &Value::Counter32(4_294_967_000), None, None, id, key, 100.0, false), None);
        // 296 to the wrap + 704 after it = 1000 bytes in 10 s = 800 bit/s
        assert_eq!(compute(Kind::Rate, 8.0, &Value::Counter32(704), None, None, id, key, 110.0, false), Some(800.0));
        // a restart (counter far below the last read) is skipped, the next read works again
        assert_eq!(compute(Kind::Rate, 1.0, &Value::Counter32(5), None, None, id, key, 120.0, false), None);
        assert_eq!(compute(Kind::Rate, 1.0, &Value::Counter32(1005), None, None, id, key, 130.0, false), Some(100.0));
        forget_device(id);
        assert!(RATES.lock().unwrap().keys().all(|(d, _)| *d != id));
    }

    #[test]
    fn percent_and_precision() {
        assert_eq!(compute(Kind::PercentOf, 1.0, &Value::Integer(250), Some(&Value::Integer(1000)), None, 0, "t", 0.0, false), Some(25.0));
        assert_eq!(compute(Kind::PercentOf, 1.0, &Value::Integer(-3), Some(&Value::Integer(1000)), None, 0, "t", 0.0, false), None);
        assert_eq!(compute(Kind::PercentOf, 1.0, &Value::Integer(10), Some(&Value::Integer(0)), None, 0, "t", 0.0, false), None);
        assert_eq!(compute(Kind::Gauge, 1.0, &Value::Integer(415), None, Some(1.0), 0, "t", 0.0, false), Some(41.5));
        assert_eq!(compute(Kind::Gauge, 1.0, &Value::OctetString(b"x".to_vec()), None, None, 0, "t", 0.0, false), None);
    }
}
