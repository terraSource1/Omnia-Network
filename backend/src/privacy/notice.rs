// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The employee-monitoring notice (session 20a): an endpoint agent on a PC or the server agent on a
//! server collects data about the people who use it. Before the install command or the download is
//! shown, an Admin confirms having checked the local rules (Italy: art. 4 Statuto dei lavoratori,
//! union agreement or labour inspectorate; Germany: works council, §87 BetrVG; elsewhere local
//! law). The confirmation is stored once per installation and agent kind, with user and time
//! (`system_settings.privacy_monitoring_notice`), and recorded in the audit chain
//! (`employee_monitoring_notice_confirmed`).

use serde_json::{json, Map, Value};
use sqlx::SqlitePool;

pub const KEY: &str = "privacy_monitoring_notice";
/// The agent kinds: the endpoint agent (Windows, Linux, macOS PCs) and the server agent.
pub const KINDS: [&str; 2] = ["endpoint", "server"];

async fn stored(pool: &SqlitePool) -> Result<Map<String, Value>, sqlx::Error> {
    let raw = super::get_setting(pool, KEY).await?;
    Ok(raw.and_then(|r| serde_json::from_str::<Value>(&r).ok()).and_then(|v| v.as_object().cloned()).unwrap_or_default())
}

/// `{"endpoint": {"confirmed", "at", "by"}, "server": {...}}`.
pub async fn state(pool: &SqlitePool) -> Result<Value, sqlx::Error> {
    let map = stored(pool).await?;
    let mut out = Map::new();
    for kind in KINDS {
        let entry = map.get(kind).filter(|e| e.get("at").is_some_and(Value::is_string));
        out.insert(
            kind.to_string(),
            json!({ "confirmed": entry.is_some(), "at": entry.and_then(|e| e.get("at")).cloned(), "by": entry.and_then(|e| e.get("by")).cloned() }),
        );
    }
    Ok(Value::Object(out))
}

/// Stores the confirmation of `kind` by `by` now (a later confirmation replaces it).
pub async fn confirm(pool: &SqlitePool, kind: &str, by: &str) -> Result<(), sqlx::Error> {
    let mut map = stored(pool).await?;
    let at = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    map.insert(kind.to_string(), json!({ "at": at, "by": by }));
    super::set_setting(pool, KEY, &Value::Object(map).to_string()).await
}

/// The confirmations `name` gave (for the export), or null.
pub async fn mentions(pool: &SqlitePool, name: &str) -> Value {
    let map = stored(pool).await.unwrap_or_default();
    let mine: Map<String, Value> =
        map.into_iter().filter(|(_, e)| e.get("by").and_then(Value::as_str).is_some_and(|b| b.eq_ignore_ascii_case(name))).collect();
    if mine.is_empty() {
        Value::Null
    } else {
        Value::Object(mine)
    }
}

/// Replaces `name` by `pseudonym` in the stored confirmations; how many changed.
pub async fn pseudonymise(pool: &SqlitePool, name: &str, pseudonym: &str) -> Result<usize, sqlx::Error> {
    let mut map = stored(pool).await?;
    let mut changed = 0;
    for entry in map.values_mut() {
        if entry.get("by").and_then(Value::as_str).is_some_and(|b| b.eq_ignore_ascii_case(name)) {
            entry["by"] = json!(pseudonym);
            changed += 1;
        }
    }
    if changed > 0 {
        super::set_setting(pool, KEY, &Value::Object(map).to_string()).await?;
    }
    Ok(changed)
}
