// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The sources of the device list: one indexed read per kind, at most [`PER_KIND_MAX`] rows, a
//! table that was never created skipped (never created here).

use super::{epoch_iso, hardware_category, iot_category, it_id, snmp_category, table_present, text_iso, column_present, Kind, Record, PER_KIND_MAX};
use crate::context::AppContext;
use sqlx::{Row, SqlitePool};
use std::collections::HashMap;

/// `alias.column` when the table has it, else `NULL` (older or test schemas).
async fn col(pool: &SqlitePool, table: &str, alias: &str, column: &str) -> Result<String, sqlx::Error> {
    Ok(if column_present(pool, table, column).await? { format!("{alias}.{column}") } else { "NULL".into() })
}

fn first_non_empty(values: &[&str]) -> String {
    values.iter().map(|v| v.trim()).find(|v| !v.is_empty()).unwrap_or("").to_string()
}

fn text(row: &sqlx::sqlite::SqliteRow, column: &str) -> Option<String> {
    row.try_get::<Option<String>, _>(column).ok().flatten()
}

pub(super) async fn read_it(pool: &SqlitePool) -> Result<Vec<Record>, sqlx::Error> {
    let t = "Asset_Hardware";
    let (state, ping, maintenance) = (col(pool, t, "a", "Stato_Connessione").await?, col(pool, t, "a", "Ultimo_Ping").await?, col(pool, t, "a", "Stato_Manutenzione").await?);
    let sql = format!(
        "SELECT a.ID, a.Nome, a.Tipo_Dispositivo, a.Reparto, a.MAC_Address, a.IP_Address, {state} AS state, {ping} AS ping FROM Asset_Hardware a \
         WHERE COALESCE({maintenance}, '') != 'Dismesso' ORDER BY a.ID LIMIT ?"
    );
    let rows = sqlx::query(&sql).bind(PER_KIND_MAX).fetch_all(pool).await?;
    Ok(rows
        .iter()
        .filter_map(|r| {
            let mac = text(r, "MAC_Address");
            let id = it_id(mac.as_deref().unwrap_or(""))?;
            let ip = text(r, "IP_Address");
            let mut record = Record::new(Kind::It, &id, hardware_category(text(r, "Tipo_Dispositivo").as_deref().unwrap_or("")));
            record.name = text(r, "Nome").unwrap_or_default();
            record.address = ip.clone().unwrap_or_default();
            record.area = text(r, "Reparto").filter(|s| !s.trim().is_empty());
            record.online = text(r, "state").map(|s| crate::presence::asset_state_is_online(Some(&s)));
            record.last_seen = text_iso(text(r, "ping").as_deref());
            let row_id: i64 = r.try_get("ID").unwrap_or_default();
            Some(record.mac(mac.as_deref()).addr(ip.as_deref(), false).link(format!("hw:{row_id}")))
        })
        .collect())
}

pub(super) async fn read_iot(pool: &SqlitePool) -> Result<Vec<Record>, sqlx::Error> {
    if !table_present(pool, "iot_devices").await? {
        return Ok(Vec::new());
    }
    let rows = sqlx::query(
        "SELECT rowid AS id, mac, ip, category, vendor, model, asset_id, last_classified FROM iot_devices WHERE is_iot = 1 ORDER BY rowid LIMIT ?",
    )
    .bind(PER_KIND_MAX)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .iter()
        .map(|r| {
            let (mac, ip): (String, String) = (r.get("mac"), r.get("ip"));
            let (vendor, model): (String, String) = (r.get("vendor"), r.get("model"));
            let mut record = Record::new(Kind::Iot, r.get::<i64, _>("id"), iot_category(&r.get::<String, _>("category")));
            record.name = first_non_empty(&[&model, &vendor, &mac]);
            record.address = ip.clone();
            (record.vendor, record.model) = (vendor, model);
            record.last_seen = text_iso(text(r, "last_classified").as_deref());
            let mut record = record.mac(Some(&mac)).addr(Some(&ip), false);
            if let Some(asset) = r.get::<Option<i64>, _>("asset_id") {
                record = record.link(format!("hw:{asset}"));
            }
            record
        })
        .collect())
}

pub(super) async fn read_snmp(ctx: &AppContext) -> Result<Vec<Record>, sqlx::Error> {
    if !table_present(&ctx.pool, "snmp_devices").await? {
        return Ok(Vec::new());
    }
    let templates = crate::snmp::templates::current(&ctx.settings.project_root);
    let rows = sqlx::query(
        "SELECT id, name, ip, sys_name, template_id, template_override, enabled, last_poll_at, last_status FROM snmp_devices ORDER BY id LIMIT ?",
    )
    .bind(PER_KIND_MAX)
    .fetch_all(&ctx.pool)
    .await?;
    Ok(rows
        .iter()
        .map(|r| {
            let template = text(r, "template_override").filter(|t| !t.is_empty()).unwrap_or_else(|| r.get("template_id"));
            let category = templates.get(&template).map_or("other", |t| snmp_category(&t.category));
            let (name, ip, sys_name): (String, String, String) = (r.get("name"), r.get("ip"), r.get("sys_name"));
            let mut record = Record::new(Kind::Snmp, r.get::<i64, _>("id"), category);
            record.name = first_non_empty(&[&name, &sys_name, &ip]);
            record.address = ip.clone();
            let polled: Option<f64> = r.get("last_poll_at");
            record.last_seen = epoch_iso(polled);
            if r.get::<i64, _>("enabled") != 0 && polled.is_some() {
                record.online = Some(r.get::<String, _>("last_status") == "ok");
            }
            record.addr(Some(&ip), false)
        })
        .collect())
}

pub(super) async fn read_ssh(pool: &SqlitePool) -> Result<Vec<Record>, sqlx::Error> {
    if !table_present(pool, "ssh_hosts").await? || !table_present(pool, "host_inventory_meta").await? {
        return Ok(Vec::new());
    }
    let rows = sqlx::query(
        "SELECT h.id, h.name, h.address, m.hostname, m.collected_at FROM ssh_hosts h \
         LEFT JOIN host_inventory_meta m ON m.source_kind = 'ssh' AND m.source_id = h.id ORDER BY h.id LIMIT ?",
    )
    .bind(PER_KIND_MAX)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .iter()
        .map(|r| {
            let (name, address): (String, String) = (r.get("name"), r.get("address"));
            let mut record = Record::new(Kind::Ssh, r.get::<i64, _>("id"), "server");
            record.name = first_non_empty(&[&name, &address]);
            record.address = address.clone();
            record.last_seen = text_iso(text(r, "collected_at").as_deref());
            record.addr(Some(&address), true).host(text(r, "hostname").as_deref())
        })
        .collect())
}

pub(super) async fn read_winrm(pool: &SqlitePool) -> Result<Vec<Record>, sqlx::Error> {
    if !table_present(pool, "winrm_hosts").await? {
        return Ok(Vec::new());
    }
    let rows = sqlx::query("SELECT id, name, host, last_checked_at, last_ok FROM winrm_hosts ORDER BY id LIMIT ?").bind(PER_KIND_MAX).fetch_all(pool).await?;
    Ok(rows
        .iter()
        .map(|r| {
            let (name, host): (String, String) = (r.get("name"), r.get("host"));
            let mut record = Record::new(Kind::Winrm, r.get::<i64, _>("id"), "computer");
            record.name = first_non_empty(&[&name, &host]);
            record.address = host.clone();
            let checked: Option<f64> = r.get("last_checked_at");
            record.last_seen = epoch_iso(checked);
            record.online = checked.and(r.get::<Option<i64>, _>("last_ok")).map(|ok| ok != 0);
            record.addr(Some(&host), true)
        })
        .collect())
}

pub(super) async fn read_agents(pool: &SqlitePool) -> Result<Vec<Record>, sqlx::Error> {
    if !table_present(pool, "endpoint_agents").await? {
        return Ok(Vec::new());
    }
    let (join, fields) = if table_present(pool, "endpoint_inventory").await? {
        (
            "LEFT JOIN endpoint_inventory i ON i.agent_id = a.id",
            "json_extract(i.data_json, '$.hardware.manufacturer') AS vendor, json_extract(i.data_json, '$.hardware.model') AS model, \
             json_extract(i.data_json, '$.hardware.macs') AS macs",
        )
    } else {
        ("", "NULL AS vendor, NULL AS model, NULL AS macs")
    };
    let sql = format!("SELECT a.id, a.hostname, a.last_seen, a.last_ip, {fields} FROM endpoint_agents a {join} WHERE a.revoked = 0 ORDER BY a.id LIMIT ?");
    let rows = sqlx::query(&sql).bind(PER_KIND_MAX).fetch_all(pool).await?;
    let now = crate::util_time::now_secs();
    Ok(rows
        .iter()
        .map(|r| {
            let (hostname, ip): (String, String) = (r.get("hostname"), r.get("last_ip"));
            let mut record = Record::new(Kind::Agent, r.get::<i64, _>("id"), "computer");
            record.name = first_non_empty(&[&hostname, &ip]);
            record.address = ip.clone();
            record.vendor = text(r, "vendor").unwrap_or_default();
            record.model = text(r, "model").unwrap_or_default();
            let seen: Option<f64> = r.get("last_seen");
            record.last_seen = epoch_iso(seen);
            record.online = Some(crate::endpoint_inventory::connection(seen, now) == "online");
            let macs: Vec<String> = text(r, "macs").and_then(|m| serde_json::from_str(&m).ok()).unwrap_or_default();
            let mut record = record.addr(Some(&ip), false).host(Some(&hostname));
            for mac in macs.iter().take(crate::endpoint_inventory::MAX_MACS) {
                record = record.mac(Some(mac));
            }
            record
        })
        .collect())
}

pub(super) async fn read_biomed(pool: &SqlitePool) -> Result<Vec<Record>, sqlx::Error> {
    if !table_present(pool, "biomed_assets").await? {
        return Ok(Vec::new());
    }
    let sector = if table_present(pool, "Settori_Aziendali").await? { "(SELECT s.Nome FROM Settori_Aziendali s WHERE s.ID = b.sector_id)" } else { "NULL" };
    let sql = format!(
        "SELECT b.id, b.name, b.vendor, b.model, b.hardware_id, a.MAC_Address AS mac, a.IP_Address AS ip, a.Reparto AS department, {sector} AS sector \
         FROM biomed_assets b LEFT JOIN Asset_Hardware a ON a.ID = b.hardware_id WHERE b.status != 'retired' ORDER BY b.id LIMIT ?"
    );
    let rows = sqlx::query(&sql).bind(PER_KIND_MAX).fetch_all(pool).await?;
    let mut nics: HashMap<i64, Vec<(String, String)>> = HashMap::new();
    if table_present(pool, "biomed_nics").await? {
        for r in sqlx::query("SELECT biomed_id, ip, mac FROM biomed_nics ORDER BY id LIMIT ?").bind(PER_KIND_MAX).fetch_all(pool).await? {
            nics.entry(r.get("biomed_id")).or_default().push((r.get("ip"), r.get("mac")));
        }
    }
    Ok(rows
        .iter()
        .map(|r| {
            let id: i64 = r.get("id");
            let ip = text(r, "ip");
            let own = nics.remove(&id).unwrap_or_default();
            let mut record = Record::new(Kind::Biomed, id, "medical");
            record.name = r.get("name");
            record.vendor = r.get("vendor");
            record.model = r.get("model");
            record.address = ip
                .clone()
                .filter(|i| !i.trim().is_empty())
                .or_else(|| own.iter().map(|(i, _)| i.clone()).find(|i| !i.trim().is_empty()))
                .unwrap_or_default();
            record.area = text(r, "sector").or_else(|| text(r, "department")).filter(|s| !s.trim().is_empty());
            let mut record = record.mac(text(r, "mac").as_deref()).addr(ip.as_deref(), false);
            if let Some(hw) = r.get::<Option<i64>, _>("hardware_id") {
                record = record.link(format!("hw:{hw}"));
            }
            for (ip, mac) in &own {
                record = record.mac(Some(mac)).addr(Some(ip), false);
            }
            record
        })
        .collect())
}

pub(super) async fn read_ot(pool: &SqlitePool) -> Result<Vec<Record>, sqlx::Error> {
    if !table_present(pool, "ot_assets").await? {
        return Ok(Vec::new());
    }
    let rows = sqlx::query("SELECT id, ip, mac, name, brand, model, last_seen FROM ot_assets ORDER BY id LIMIT ?").bind(PER_KIND_MAX).fetch_all(pool).await?;
    Ok(rows
        .iter()
        .map(|r| {
            let (ip, name): (String, String) = (r.get("ip"), r.get("name"));
            let mut record = Record::new(Kind::Ot, r.get::<i64, _>("id"), "ot");
            record.name = first_non_empty(&[&name, &ip]);
            record.address = ip.clone();
            record.vendor = r.get("brand");
            record.model = r.get("model");
            record.last_seen = text_iso(text(r, "last_seen").as_deref());
            record.mac(text(r, "mac").as_deref()).addr(Some(&ip), false)
        })
        .collect())
}
