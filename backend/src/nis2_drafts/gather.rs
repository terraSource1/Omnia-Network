// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The Omnia data a draft is prefilled from: the threats linked to the incident, the devices they
//! name (enriched from the hardware inventory) and the actions of the operations log in the
//! incident's time window. Everything here came from the network or from scanned devices: it is
//! attacker data, so every text is cleaned of control characters and cut to `MAX_TEXT_CHARS`, and
//! every list is capped.

use serde::Serialize;
use sqlx::SqlitePool;

/// Linked threats read at most.
pub const MAX_THREATS: usize = 50;
/// Devices listed at most.
pub const MAX_DEVICES: usize = 50;
/// Operations log entries listed at most.
pub const MAX_ACTIONS: usize = 50;
/// Operations log rows of the window scanned at most (the matching ones are kept).
const ACTION_SCAN_ROWS: i64 = 2000;
/// Characters kept of any text that came from the network.
pub const MAX_TEXT_CHARS: usize = 200;
/// The window of the operations log starts this long before detection.
const ACTION_LEAD_SECS: i64 = 3600;

#[derive(Serialize, Clone, Debug, Default, PartialEq)]
pub struct Threat {
    pub id: i64,
    pub threat_type: String,
    pub severity: String,
    pub source_ip: String,
    pub source_mac: String,
    pub hostname: String,
    pub details: String,
    pub status: String,
    pub defense_action: String,
    pub created_at: String,
}

#[derive(Serialize, Clone, Debug, Default, PartialEq)]
pub struct Device {
    pub name: String,
    pub ip: String,
    pub mac: String,
    pub vendor: String,
    pub kind: String,
    pub department: String,
}

#[derive(Serialize, Clone, Debug, Default, PartialEq)]
pub struct Action {
    pub at: String,
    pub action: String,
    pub target: String,
    pub status: String,
    pub actor: String,
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct Facts {
    pub threats: Vec<Threat>,
    pub devices: Vec<Device>,
    pub actions: Vec<Action>,
}

/// `text` without control characters (line breaks become spaces), trimmed and cut to `max` characters.
pub fn clean(text: &str, max: usize) -> String {
    let flat: String = text.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    let trimmed = flat.trim();
    if trimmed.chars().count() <= max {
        return trimmed.to_string();
    }
    let mut cut: String = trimmed.chars().take(max.saturating_sub(1)).collect();
    cut.push('…');
    cut
}

fn c(text: Option<String>) -> String {
    clean(text.as_deref().unwrap_or(""), MAX_TEXT_CHARS)
}

type ThreatRow = (i64, String, Option<String>, Option<String>, Option<String>, Option<String>, Option<String>, Option<String>, Option<String>, Option<String>, Option<String>);

async fn threats(pool: &SqlitePool, ids: &[i64]) -> Vec<Threat> {
    let mut out = Vec::new();
    for id in ids.iter().take(MAX_THREATS) {
        let row: Option<ThreatRow> = sqlx::query_as(
            "SELECT id, threat_type, severity, source_ip, source_mac, hostname, vendor, details, status, defense_action, CAST(created_at AS TEXT) FROM Network_Threats WHERE id = ?",
        )
        .bind(id)
        .fetch_optional(pool)
        .await
        .unwrap_or(None);
        if let Some((id, kind, severity, ip, mac, host, _vendor, details, status, defense, created)) = row {
            out.push(Threat {
                id,
                threat_type: clean(&kind, MAX_TEXT_CHARS),
                severity: c(severity),
                source_ip: c(ip),
                source_mac: c(mac),
                hostname: c(host),
                details: c(details),
                status: c(status),
                defense_action: c(defense),
                created_at: c(created),
            });
        }
    }
    out
}

/// The devices the threats name, once each (by MAC, else by IP), with the inventory's name, type
/// and department when the inventory knows the MAC or the IP.
async fn devices(pool: &SqlitePool, ids: &[i64]) -> Vec<Device> {
    let mut out: Vec<Device> = Vec::new();
    for id in ids.iter().take(MAX_THREATS) {
        let row: Option<(Option<String>, Option<String>, Option<String>, Option<String>)> =
            sqlx::query_as("SELECT source_ip, source_mac, hostname, vendor FROM Network_Threats WHERE id = ?").bind(id).fetch_optional(pool).await.unwrap_or(None);
        let Some((ip, mac, host, vendor)) = row else { continue };
        let (ip, mac) = (c(ip), c(mac));
        if ip.is_empty() && mac.is_empty() {
            continue;
        }
        let known = out.iter().any(|d| (!mac.is_empty() && d.mac.eq_ignore_ascii_case(&mac)) || (mac.is_empty() && d.ip == ip));
        if known || out.len() >= MAX_DEVICES {
            continue;
        }
        let asset: Option<(Option<String>, Option<String>, Option<String>)> = sqlx::query_as(
            "SELECT Nome, Tipo_Dispositivo, Reparto FROM Asset_Hardware WHERE (? <> '' AND UPPER(MAC_Address) = UPPER(?)) OR (? <> '' AND IP_Address = ?) LIMIT 1",
        )
        .bind(&mac)
        .bind(&mac)
        .bind(&ip)
        .bind(&ip)
        .fetch_optional(pool)
        .await
        .unwrap_or(None);
        let (name, kind, department) = asset.unwrap_or_default();
        let name = Some(c(name)).filter(|n| !n.is_empty()).unwrap_or_else(|| c(host));
        out.push(Device { name, ip, mac, vendor: c(vendor), kind: c(kind), department: c(department) });
    }
    out
}

fn iso(secs: i64) -> String {
    chrono::DateTime::<chrono::Utc>::from_timestamp(secs, 0).map(|t| t.format("%Y-%m-%dT%H:%M:%SZ").to_string()).unwrap_or_default()
}

/// Operations log entries between an hour before `from` and `to` (Unix seconds) whose target names
/// one of the devices; every entry of the window when no device is known.
async fn actions(pool: &SqlitePool, from: i64, to: i64, devices: &[Device]) -> Vec<Action> {
    // no table yet (no automation ever ran): the query fails and the list is empty
    let rows: Vec<(String, String, String, String, String)> = sqlx::query_as(
        "SELECT created_at, action, target, status, actor FROM automation_log WHERE created_at >= ? AND created_at <= ? ORDER BY created_at, id LIMIT ?",
    )
    .bind(iso(from - ACTION_LEAD_SECS))
    .bind(iso(to))
    .bind(ACTION_SCAN_ROWS)
    .fetch_all(pool)
    .await
    .unwrap_or_default();
    let names: Vec<String> = devices
        .iter()
        .flat_map(|d| [d.ip.to_lowercase(), d.mac.to_lowercase()])
        .filter(|k| !k.is_empty())
        .collect();
    rows.into_iter()
        .filter(|(_, _, target, _, _)| {
            let target = target.to_lowercase();
            names.is_empty() || names.iter().any(|n| target.contains(n.as_str()))
        })
        .take(MAX_ACTIONS)
        .map(|(at, action, target, status, actor)| Action {
            at: clean(&at, 40),
            action: clean(&action, MAX_TEXT_CHARS),
            target: clean(&target, MAX_TEXT_CHARS),
            status: clean(&status, 40),
            actor: clean(&actor, 80),
        })
        .collect()
}

/// The facts of an incident with linked `threat_ids`, detected at `from` (Unix seconds), up to `to`.
pub async fn facts(pool: &SqlitePool, threat_ids: &[i64], from: i64, to: i64) -> Facts {
    let threats = threats(pool, threat_ids).await;
    let devices = devices(pool, threat_ids).await;
    let actions = actions(pool, from, to, &devices).await;
    Facts { threats, devices, actions }
}
