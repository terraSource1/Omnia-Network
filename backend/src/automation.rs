// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Omnia Autopilot: how much each activity may do alone (`off` < `suggest` < `confirm` < `auto`).
//! The catalogue is static; `automation_policies` holds only the levels an administrator changed
//! (no row = the default level). The table is Rust-only, so it is created here, not in schema.rs.

use crate::auth_routes::detail;
use crate::automation_log;
use crate::context::AppContext;
use crate::py_compat;
use crate::security_routes::current_user;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use sqlx::SqliteConnection;
use std::collections::HashMap;
use std::net::SocketAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AutomationLevel {
    Off,
    Suggest,
    Confirm,
    Auto,
}

impl AutomationLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Suggest => "suggest",
            Self::Confirm => "confirm",
            Self::Auto => "auto",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "off" => Some(Self::Off),
            "suggest" => Some(Self::Suggest),
            "confirm" => Some(Self::Confirm),
            "auto" => Some(Self::Auto),
            _ => None,
        }
    }
}

pub struct Activity {
    pub id: &'static str,
    pub group: &'static str,
    pub max_level: AutomationLevel,
    pub default_level: AutomationLevel,
}

const fn activity(id: &'static str, group: &'static str, max_level: AutomationLevel, default_level: AutomationLevel) -> Activity {
    Activity { id, group, max_level, default_level }
}

use AutomationLevel::{Auto, Confirm, Off, Suggest};

/// Names and descriptions are locale keys `automation.activity.<id>.name` / `.description`.
pub const CATALOGUE: &[Activity] = &[
    activity("nightly_scan", "reports", Auto, Off),
    activity("morning_summary", "reports", Auto, Off),
    activity("weekly_report", "reports", Auto, Off),
    activity("new_device_triage", "devices", Auto, Suggest),
    activity("anomaly_incident", "devices", Auto, Suggest),
    activity("device_assignment", "devices", Confirm, Suggest),
    activity("device_quarantine", "network", Confirm, Off),
    activity("wake_on_lan", "network", Confirm, Off),
    activity("network_config_change", "network", Suggest, Off),
    // agent active response (0.3.4): an agent's firewall blocks a brute-forcing address, a person confirms
    activity("endpoint_response", "network", Confirm, Off),
    // Omnia Shield (session 12): blocking a port in this host's firewall, always confirmed by an Admin
    activity("virtual_patch", "network", Confirm, Off),
];

pub fn find(id: &str) -> Option<&'static Activity> {
    CATALOGUE.iter().find(|a| a.id == id)
}

async fn ensure_table(ctx: &AppContext) -> Result<(), sqlx::Error> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS automation_policies (activity TEXT PRIMARY KEY, level TEXT NOT NULL, \
         updated_at TEXT NOT NULL, updated_by TEXT NOT NULL);",
    )
    .execute(&ctx.pool)
    .await
    .map(|_| ())
}

struct Policy {
    level: String,
    updated_at: String,
    updated_by: String,
}

async fn stored_policies(ctx: &AppContext) -> Result<HashMap<String, Policy>, sqlx::Error> {
    ensure_table(ctx).await?;
    let rows: Vec<(String, String, String, String)> =
        sqlx::query_as("SELECT activity, level, updated_at, updated_by FROM automation_policies").fetch_all(&ctx.pool).await?;
    Ok(rows.into_iter().map(|(activity, level, updated_at, updated_by)| (activity, Policy { level, updated_at, updated_by })).collect())
}

/// A stored level that is no longer valid (unknown text, or above a lowered maximum) counts as the
/// default, so a stale row can never grant more than the catalogue allows.
fn effective_level(activity: &Activity, stored: Option<&str>) -> AutomationLevel {
    stored.and_then(AutomationLevel::parse).filter(|level| *level <= activity.max_level).unwrap_or(activity.default_level)
}

/// The level the activity runs at; unknown ids and database errors give `Off`.
pub async fn level(ctx: &AppContext, activity: &str) -> AutomationLevel {
    let Some(entry) = find(activity) else {
        return AutomationLevel::Off;
    };
    if let Err(e) = ensure_table(ctx).await {
        tracing::warn!("automation level of {activity} unreadable: {e}");
        return AutomationLevel::Off;
    }
    match sqlx::query_scalar::<_, String>("SELECT level FROM automation_policies WHERE activity = ?").bind(activity).fetch_optional(&ctx.pool).await {
        Ok(stored) => effective_level(entry, stored.as_deref()),
        Err(e) => {
            tracing::warn!("automation level of {activity} unreadable: {e}");
            AutomationLevel::Off
        }
    }
}

fn activity_json(activity: &Activity, policy: Option<&Policy>) -> Value {
    let level = effective_level(activity, policy.map(|p| p.level.as_str()));
    json!({
        "id": activity.id,
        "group": activity.group,
        "level": level.as_str(),
        "max_level": activity.max_level.as_str(),
        "default_level": activity.default_level.as_str(),
        "updated_at": policy.map(|p| p.updated_at.as_str()),
        "updated_by": policy.map(|p| p.updated_by.as_str()),
    })
}

pub async fn list_automations(State(ctx): State<AppContext>) -> Response {
    let Ok(policies) = stored_policies(&ctx).await else {
        return py_compat::internal_server_error();
    };
    let activities: Vec<Value> = CATALOGUE.iter().map(|a| activity_json(a, policies.get(a.id))).collect();
    Json(json!({ "activities": activities })).into_response()
}

pub async fn set_automation(
    State(ctx): State<AppContext>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let Some(activity) = find(&id) else {
        return detail(StatusCode::NOT_FOUND, "Unknown activity");
    };
    let requested = serde_json::from_slice::<Value>(&body).ok().and_then(|v| v.get("level")?.as_str().and_then(AutomationLevel::parse));
    let Some(new_level) = requested else {
        return detail(StatusCode::BAD_REQUEST, "level must be one of off, suggest, confirm, auto");
    };
    if new_level > activity.max_level {
        return detail(StatusCode::BAD_REQUEST, format!("level above the maximum for this activity ({})", activity.max_level.as_str()));
    }
    let user = current_user(&ctx, peer, &headers, &format!("/api/automations/{id}")).await;
    let (old_level, policy) = match store_level(&ctx, activity, new_level, &user).await {
        Ok(stored) => stored,
        Err(e) => {
            tracing::error!("automation level of {} not saved: {e}", activity.id);
            return py_compat::internal_server_error();
        }
    };
    if old_level == new_level {
        return Json(activity_json(activity, policy.as_ref())).into_response();
    }
    let entry = automation_log::NewEntry {
        activity: activity.id.to_string(),
        action: "policy_changed".into(),
        target: String::new(),
        level: new_level.as_str().into(),
        status: "done".into(),
        reason: String::new(),
        actor: user.clone(),
        details: json!({ "from": old_level.as_str(), "to": new_level.as_str() }),
        undo: None,
    };
    // on purpose only logged: the level did change, and the answer must say so
    if let Err(e) = automation_log::record(&ctx, entry).await {
        tracing::error!("automation level change of {} not logged: {e}", activity.id);
    }
    let change = crate::alert_channel_routes::PolicyChange {
        actor: user,
        client_ip: crate::firewall::client_ip(peer.ip(), &headers),
        details: format!("Autopilot level of '{}' changed from {} to {}", activity.id, old_level.as_str(), new_level.as_str()),
        severity: policy_change_severity(old_level, new_level),
    };
    crate::alert_channel_routes::policy_changed(&ctx, change, None);
    // switching the network checks on shows their findings at once
    if activity.id == crate::network_config_check::ACTIVITY && new_level > Off {
        crate::network_config_check::check(&ctx).await;
    }
    Json(activity_json(activity, policy.as_ref())).into_response()
}

/// HIGH when a level is raised to one that acts (`confirm`, `auto`), MEDIUM otherwise.
fn policy_change_severity(old_level: AutomationLevel, new_level: AutomationLevel) -> &'static str {
    if new_level > old_level && new_level >= Confirm {
        "HIGH"
    } else {
        "MEDIUM"
    }
}

/// Reads the current level and stores the new one in one `BEGIN IMMEDIATE` transaction, so two
/// administrators changing a level at the same time log a `from` that chains. Returns the
/// previous level and the stored row; nothing is written when the level does not change.
async fn store_level(ctx: &AppContext, activity: &Activity, new_level: AutomationLevel, user: &str) -> Result<(AutomationLevel, Option<Policy>), sqlx::Error> {
    ensure_table(ctx).await?;
    let mut tx = ctx.pool.begin_with("BEGIN IMMEDIATE").await?;
    let stored = read_and_store(&mut tx, activity, new_level, user).await?;
    tx.commit().await?;
    Ok(stored)
}

async fn read_and_store(conn: &mut SqliteConnection, activity: &Activity, new_level: AutomationLevel, user: &str) -> Result<(AutomationLevel, Option<Policy>), sqlx::Error> {
    let row: Option<(String, String, String)> =
        sqlx::query_as("SELECT level, updated_at, updated_by FROM automation_policies WHERE activity = ?").bind(activity.id).fetch_optional(&mut *conn).await?;
    let current = row.map(|(level, updated_at, updated_by)| Policy { level, updated_at, updated_by });
    let old_level = effective_level(activity, current.as_ref().map(|p| p.level.as_str()));
    if old_level == new_level {
        return Ok((old_level, current));
    }
    let now = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
    sqlx::query(
        "INSERT INTO automation_policies (activity, level, updated_at, updated_by) VALUES (?, ?, ?, ?) \
         ON CONFLICT(activity) DO UPDATE SET level = excluded.level, updated_at = excluded.updated_at, updated_by = excluded.updated_by",
    )
    .bind(activity.id)
    .bind(new_level.as_str())
    .bind(&now)
    .bind(user)
    .execute(&mut *conn)
    .await?;
    Ok((old_level, Some(Policy { level: new_level.as_str().into(), updated_at: now, updated_by: user.to_string() })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levels_are_ordered_and_round_trip() {
        assert!(Off < Suggest && Suggest < Confirm && Confirm < Auto);
        for level in [Off, Suggest, Confirm, Auto] {
            assert_eq!(AutomationLevel::parse(level.as_str()), Some(level));
        }
        for bad in ["", "AUTO", "Auto", " auto", "on", "manual"] {
            assert_eq!(AutomationLevel::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn catalogue_matches_the_contract() {
        let ids: Vec<&str> = CATALOGUE.iter().map(|a| a.id).collect();
        assert_eq!(
            ids,
            [
                "nightly_scan",
                "morning_summary",
                "weekly_report",
                "new_device_triage",
                "anomaly_incident",
                "device_assignment",
                "device_quarantine",
                "wake_on_lan",
                "network_config_change",
                "endpoint_response",
                "virtual_patch"
            ]
        );
        for a in CATALOGUE {
            assert!(a.default_level <= a.max_level, "{}", a.id);
            assert!(["reports", "devices", "network"].contains(&a.group), "{}", a.id);
        }
        assert_eq!(find("network_config_change").map(|a| a.max_level), Some(Suggest));
        assert_eq!(find("device_quarantine").map(|a| (a.max_level, a.default_level)), Some((Confirm, Off)));
        // Omnia Shield never blocks on its own: at most confirm, off by default.
        assert_eq!(find("virtual_patch").map(|a| (a.max_level, a.default_level)), Some((Confirm, Off)));
        assert!(find("unknown").is_none());
    }

    #[test]
    fn stale_or_invalid_stored_levels_fall_back_to_the_default() {
        let wol = find("wake_on_lan").unwrap();
        assert_eq!(effective_level(wol, None), Off);
        assert_eq!(effective_level(wol, Some("confirm")), Confirm);
        assert_eq!(effective_level(wol, Some("auto")), Off);
        assert_eq!(effective_level(wol, Some("garbage")), Off);
    }

    #[test]
    fn raising_to_an_acting_level_is_high() {
        assert_eq!(policy_change_severity(Off, Confirm), "HIGH");
        assert_eq!(policy_change_severity(Suggest, Auto), "HIGH");
        assert_eq!(policy_change_severity(Confirm, Auto), "HIGH");
        assert_eq!(policy_change_severity(Off, Suggest), "MEDIUM");
        assert_eq!(policy_change_severity(Auto, Confirm), "MEDIUM");
        assert_eq!(policy_change_severity(Confirm, Off), "MEDIUM");
    }
}
