// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! What the endpoint agents push, authenticated by their own token (`endpoint_agents`), never by
//! a user session:
//!
//! - `POST /api/endpoint/logs` `{"events": [{source, event_id, time, message, fields}]}`, the
//!   same shape from the Windows agent and the Linux server agent: `source` is the event log
//!   provider or the syslog program (`sshd`, `sudo`), `time` Unix seconds or RFC 3339, `fields`
//!   string values (only `IpAddress`/`src_ip` and `TargetUserName`/`user` are read). Windows events
//!   match by numeric id, Linux lines by source and text; the host is the enrolled agent's, not
//!   what the batch says.
//! - `POST /api/endpoint/fim` `{"entries": [{path, sha256, size, mtime}], "complete": bool}`.
//! - `GET /api/endpoint/fim-paths`: the list the agent must watch.
//!
//! Every handler calls `endpoint_agents::authenticate` first. Bodies are capped (`BODY_LIMIT`,
//! set on the routes) as are the items per batch, and each agent may send at most
//! `RATE_PER_MINUTE` requests a minute per route (429 otherwise, `endpoint_agents::rate_allows`).

use super::store::{NewEvent, Origin};
use super::{clean, fim, rules, MAX_FIELD_CHARS};
use crate::context::AppContext;
use crate::endpoint_agents;
use crate::py_compat::internal_server_error;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use std::net::IpAddr;

pub const BODY_LIMIT: usize = 512 * 1024;
const MAX_EVENTS: usize = 500;
const MAX_EVENTS_LITE: usize = 250;
const RATE_PER_MINUTE: u32 = 30;
const MAX_SOURCE_CHARS: usize = 48;
const MAX_USER_CHARS: usize = 64;
/// Windows field names first, then the generic ones.
const IP_FIELDS: [&str; 2] = ["IpAddress", "src_ip"];
const USER_FIELDS: [&str; 2] = ["TargetUserName", "user"];

fn refused(status: StatusCode, text: &str, code: &str) -> Response {
    (status, Json(json!({ "detail": text, "code": code }))).into_response()
}

pub fn max_events(lite: bool) -> usize {
    if lite { MAX_EVENTS_LITE } else { MAX_EVENTS }
}

/// The agent behind the token, or the ready refusal. `route` keys the per-agent rate limit.
async fn agent(ctx: &AppContext, headers: &HeaderMap, route: &'static str) -> Result<endpoint_agents::AgentIdentity, Response> {
    let identity = endpoint_agents::authenticate(&ctx.pool, headers).await?;
    if !super::logs_env_on() {
        return Err(refused(StatusCode::SERVICE_UNAVAILABLE, "Log collection is switched off on this server", "logs_off"));
    }
    if !endpoint_agents::rate_allows(identity.agent_id, route, RATE_PER_MINUTE, ctx.settings.lite) {
        return Err(refused(StatusCode::TOO_MANY_REQUESTS, "Too many requests from this agent", "rate_limited"));
    }
    Ok(identity)
}

fn body_object(body: &Bytes) -> Result<serde_json::Map<String, Value>, Response> {
    match serde_json::from_slice::<Value>(body) {
        Ok(Value::Object(o)) => Ok(o),
        _ => Err(refused(StatusCode::BAD_REQUEST, "The body must be a JSON object", "invalid_body")),
    }
}

/// `time`: Unix seconds, or an RFC 3339 string (what the Windows event log gives).
fn event_time(value: Option<&Value>) -> Option<f64> {
    match value? {
        Value::Number(n) => n.as_f64(),
        Value::String(s) if s.len() <= 64 => chrono::DateTime::parse_from_rfc3339(s.trim()).ok().map(|t| t.timestamp_millis() as f64 / 1000.0),
        _ => None,
    }
}

/// One pushed event, every field attacker data. None for an item that is not an object or has
/// no message and no event id.
pub fn event_of(item: &Value, identity: &endpoint_agents::AgentIdentity, now: f64, max_message: usize) -> Option<NewEvent> {
    let o = item.as_object()?;
    let message = o.get("message").and_then(Value::as_str).map(|s| clean(s, max_message)).unwrap_or_default();
    let event_id = o.get("event_id").and_then(Value::as_u64).filter(|n| *n <= 65_535).map(|n| n as u32);
    if message.is_empty() && event_id.is_none() {
        return None;
    }
    let mut event = NewEvent::new(Origin::Agent, now, clean(&identity.hostname, MAX_FIELD_CHARS), message);
    event.agent_id = Some(identity.agent_id);
    event.app = o.get("source").and_then(Value::as_str).map(|s| clean(s, MAX_SOURCE_CHARS)).unwrap_or_default();
    event.event_id = event_id;
    event.event_ts = event_time(o.get("time")).filter(|t| t.is_finite() && *t > 0.0 && *t < now + 86_400.0);
    let matched = match (identity.os, event_id) {
        ("windows", Some(id)) => rules::match_windows(id),
        _ => rules::match_text(&event.app, &event.message),
    };
    // a Windows event names its source address in a field; a Linux line in its text
    let fields = o.get("fields").and_then(Value::as_object);
    let field = |names: &[&str]| fields.and_then(|f| names.iter().find_map(|n| f.get(*n).and_then(Value::as_str)));
    let field_ip = field(&IP_FIELDS).and_then(|s| s.trim().parse::<IpAddr>().ok()).map(|ip| ip.to_canonical());
    let field_user = field(&USER_FIELDS).map(|s| clean(s, MAX_USER_CHARS)).filter(|u| !u.is_empty() && u != "-");
    if let Some(m) = matched {
        event.rule_id = Some(m.rule_id.to_string());
        event.failure = m.failure;
        event.severity = event.severity.min(m.severity);
        event.src_ip = if identity.os == "windows" { field_ip } else { rules::source_ip_of(&event.message) };
        event.user_name = if identity.os == "windows" { field_user } else { rules::user_of(&event.message) };
    } else {
        event.src_ip = field_ip;
        event.user_name = field_user;
    }
    Some(event)
}

/// `POST /api/endpoint/logs`
pub async fn post_logs(State(ctx): State<AppContext>, headers: HeaderMap, body: Bytes) -> Response {
    let identity = match agent(&ctx, &headers, "/api/endpoint/logs").await {
        Ok(i) => i,
        Err(r) => return r,
    };
    let o = match body_object(&body) {
        Ok(o) => o,
        Err(r) => return r,
    };
    let Some(items) = o.get("events").and_then(Value::as_array) else { return refused(StatusCode::BAD_REQUEST, "events must be a list", "invalid_body") };
    let lite = ctx.settings.lite;
    if items.len() > max_events(lite) {
        return refused(StatusCode::PAYLOAD_TOO_LARGE, "Too many events in one batch", "too_many_events");
    }
    let now = crate::util_time::now_secs();
    let events: Vec<NewEvent> = items.iter().filter_map(|i| event_of(i, &identity, now, super::max_message_chars(lite))).collect();
    let matched = events.iter().filter(|e| e.rule_id.is_some()).count();
    let skipped = items.len() - events.len();
    match rules::accept(&ctx, events).await {
        Ok(stored) => Json(json!({ "accepted": stored, "matched": matched, "skipped": skipped })).into_response(),
        Err(e) => {
            tracing::error!("agent log batch not stored: {e}");
            internal_server_error()
        }
    }
}

/// `POST /api/endpoint/fim`
pub async fn post_fim(State(ctx): State<AppContext>, headers: HeaderMap, body: Bytes) -> Response {
    let identity = match agent(&ctx, &headers, "/api/endpoint/fim").await {
        Ok(i) => i,
        Err(r) => return r,
    };
    let o = match body_object(&body) {
        Ok(o) => o,
        Err(r) => return r,
    };
    let Some(items) = o.get("entries").and_then(Value::as_array) else { return refused(StatusCode::BAD_REQUEST, "entries must be a list", "invalid_body") };
    if items.len() > fim::max_entries(ctx.settings.lite) {
        return refused(StatusCode::PAYLOAD_TOO_LARGE, "Too many entries in one report", "too_many_entries");
    }
    let complete = o.get("complete").and_then(Value::as_bool).unwrap_or(false);
    let windows = identity.os == "windows";
    let (list, _) = match fim::watched(&ctx.pool, identity.agent_id, identity.os).await {
        Ok(l) => l,
        Err(e) => {
            tracing::error!("FIM list not read: {e}");
            return internal_server_error();
        }
    };
    let mut entries: Vec<fim::Entry> = Vec::new();
    for entry in items.iter().filter_map(|i| fim::parse_entry(i, &list, windows)) {
        if !entries.iter().any(|e| e.path == entry.path) {
            entries.push(entry);
        }
    }
    let skipped = items.len() - entries.len();
    let host = clean(&identity.hostname, MAX_FIELD_CHARS);
    let outcome = match fim::apply_report(&ctx.pool, identity.agent_id, &host, &entries, complete, fim::max_entries(ctx.settings.lite)).await {
        Ok(o) => o,
        Err(e) => {
            tracing::error!("FIM report not applied: {e}");
            return internal_server_error();
        }
    };
    let changes = outcome.events.iter().filter(|e| !matches!(e.rule_id.as_deref(), Some("fim.baseline" | fim::TRUNCATED_RULE))).count();
    let not_stored = outcome.skipped_new;
    if let Err(e) = rules::accept(&ctx, outcome.events).await {
        tracing::error!("FIM events not stored: {e}");
        return internal_server_error();
    }
    Json(json!({ "accepted": entries.len() - not_stored, "skipped": skipped + not_stored, "baseline_created": outcome.baseline_created, "changes": changes })).into_response()
}

/// `GET /api/endpoint/fim-paths`
pub async fn fim_paths(State(ctx): State<AppContext>, headers: HeaderMap) -> Response {
    let identity = match agent(&ctx, &headers, "/api/endpoint/fim-paths").await {
        Ok(i) => i,
        Err(r) => return r,
    };
    match fim::agent_view(&ctx.pool, identity.agent_id, identity.os, ctx.settings.lite).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => {
            tracing::error!("FIM list not read: {e}");
            internal_server_error()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(os: &'static str) -> endpoint_agents::AgentIdentity {
        endpoint_agents::AgentIdentity { agent_id: 7, hostname: "PC-01\u{1b}[2J".into(), os }
    }

    #[test]
    fn windows_events_use_the_numeric_id_and_fields() {
        const NOW: f64 = 2_000_000_000.0;
        let item = json!({
            "source": "Microsoft-Windows-Security-Auditing", "event_id": 4625, "time": "2026-11-05T09:01:02.5Z",
            "message": "An account failed to log on.\r\n<b>x</b>",
            "fields": { "IpAddress": "198.51.100.20", "TargetUserName": "administrator", "Other": 5 }
        });
        let e = event_of(&item, &id("windows"), NOW, 1024).unwrap();
        assert_eq!(e.rule_id.as_deref(), Some("win.failed_logon"));
        assert!(e.failure);
        assert_eq!(e.src_ip, Some("198.51.100.20".parse().unwrap()));
        assert_eq!(e.user_name.as_deref(), Some("administrator"));
        assert_eq!(e.event_ts, Some(1_793_869_262.5));
        assert_eq!(e.host, "PC-01[2J");
        assert_eq!(e.message, "An account failed to log on. <b>x</b>");
        // the text alone never makes a Windows failure
        let text_only = json!({ "source": "sshd", "message": "Failed password for root from 10.0.0.1" });
        let e = event_of(&text_only, &id("windows"), NOW, 1024).unwrap();
        assert_eq!(e.rule_id.as_deref(), Some("linux.ssh_failed_password"));
        let e = event_of(&json!({ "event_id": 1102, "fields": { "IpAddress": "not an ip" } }), &id("windows"), NOW, 1024).unwrap();
        assert_eq!((e.rule_id.as_deref(), e.src_ip), (Some("win.log_cleared"), None));
        assert!(event_of(&json!({ "message": "" }), &id("linux"), NOW, 1024).is_none());
        assert!(event_of(&json!("text"), &id("linux"), NOW, 1024).is_none());
        let far = event_of(&json!({ "message": "x", "time": 1e12, "fields": "nope" }), &id("linux"), NOW, 1024).unwrap();
        assert_eq!((far.event_ts, far.severity, far.src_ip), (None, rules::SEV_NOTICE, None));
        let unix = event_of(&json!({ "message": "x", "time": 1_793_869_262 }), &id("linux"), NOW, 1024).unwrap();
        assert_eq!(unix.event_ts, Some(1_793_869_262.0));
    }

    #[test]
    fn linux_lines_take_the_source_from_the_text() {
        let item = json!({ "source": "sshd", "message": "Failed password for bob from 203.0.113.5 port 4 ssh2", "fields": { "src_ip": "10.9.9.9" } });
        let e = event_of(&item, &id("linux"), 100.0, 1024).unwrap();
        assert_eq!(e.src_ip, Some("203.0.113.5".parse().unwrap()));
        assert_eq!(e.user_name.as_deref(), Some("bob"));
    }
}
