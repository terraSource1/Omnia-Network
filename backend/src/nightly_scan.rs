// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Omnia Autopilot `nightly_scan`: a LAN scan every night at `nightly_scan_hour` (server local
//! time, 0-23, default 2), run by the `digest_schedule` loop. The level decides what happens:
//! `suggest` proposes the scan, `confirm` waits for a person, `auto` runs it at once. At most one
//! entry per night (`nightly:<local date>`).
//!
//! `GET /api/automations/nightly-scan` → `{"hour": n}`; `PUT` with `{"hour": n}` (an integer
//! 0-23, anything else is a 400) saves it and answers the same shape.

use crate::auth_routes::detail;
use crate::automation::{self, AutomationLevel};
use crate::automation_log::{self, HandlerOutcome, NewEntry};
use crate::context::AppContext;
use crate::digest_schedule::{self, DigestJob, RunFuture};
use crate::scan_subnets_routes;
use crate::py_compat::internal_server_error;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{Local, NaiveDate};
use serde_json::{json, Value};

pub const ACTIVITY: &str = "nightly_scan";
pub const ACTION: &str = "run_nightly_scan";
pub const HOUR_KEY: &str = "nightly_scan_hour";
pub const DEFAULT_HOUR: u32 = 2;
const MAX_HOUR: u32 = 23;
const REASON: &str = "scheduled";
const ACTOR: &str = "omnia";
/// The mode the scan pages use by default ("gentle" scan).
const SCAN_MODE: &str = "standard";
const TRIGGER: &str = "automation";
const TRIGGERED_BY: &str = "omnia_autopilot";
const DATE_FORMAT: &str = "%Y-%m-%d";

/// The background job for `digest_schedule::spawn`.
pub static JOB: DigestJob = DigestJob { name: ACTIVITY, weekday_setting: None, hour_setting: (HOUR_KEY, DEFAULT_HOUR), run: run_job };

fn run_job(ctx: AppContext) -> RunFuture {
    Box::pin(async move { run(&ctx, Local::now().date_naive()).await })
}

/// What a level does with tonight's scan.
#[derive(Debug, PartialEq, Eq)]
pub enum Plan {
    Nothing,
    /// Write an entry with this status and wait for a person.
    Record(&'static str),
    /// Run the scan now.
    Act,
}

pub fn plan(level: AutomationLevel) -> Plan {
    match level {
        AutomationLevel::Off => Plan::Nothing,
        AutomationLevel::Suggest => Plan::Record("proposed"),
        AutomationLevel::Confirm => Plan::Record("awaiting_confirmation"),
        AutomationLevel::Auto => Plan::Act,
    }
}

pub fn target(day: NaiveDate) -> String {
    format!("nightly:{}", day.format(DATE_FORMAT))
}

/// Tonight's scan for `day`, at the `nightly_scan` level. `Ok(None)` when the activity is off
/// (the day stays open, so switching it on later that night still scans) and `Ok(Some(id))` with
/// the entry written, or `Ok(Some(0))` when an entry for that night is already open.
pub async fn run(ctx: &AppContext, day: NaiveDate) -> Result<Option<i64>, String> {
    let level = automation::level(ctx, ACTIVITY).await;
    let plan = plan(level);
    if plan == Plan::Nothing {
        return Ok(None);
    }
    let target = target(day);
    if automation_log::has_open(ctx, ACTIVITY, ACTION, &target).await {
        return Ok(Some(0));
    }
    let date = day.format(DATE_FORMAT).to_string();
    let entry = NewEntry {
        activity: ACTIVITY.into(),
        action: ACTION.into(),
        target,
        level: level.as_str().into(),
        status: String::new(),
        reason: REASON.into(),
        actor: ACTOR.into(),
        details: json!({ "date": date }),
        undo: None,
    };
    let written = match plan {
        Plan::Nothing => unreachable!("handled above"),
        Plan::Record(status) => automation_log::record(ctx, NewEntry { status: status.into(), ..entry }).await,
        Plan::Act => automation_log::act(ctx, NewEntry { status: "done".into(), ..entry }, ACTION, &json!({ "date": date })).await,
    };
    written.map(Some).map_err(|e| format!("could not write the action log: {e}"))
}

/// `run_nightly_scan` (payload `{"date": "YYYY-MM-DD"}`): a LAN scan of the detected subnet. The
/// payload only has to name a valid date; the activity must not have been switched off since the
/// entry was written. A scan has no undo.
pub async fn run_nightly_scan(ctx: &AppContext, payload: &Value) -> HandlerOutcome {
    if payload["date"].as_str().and_then(|d| NaiveDate::parse_from_str(d, DATE_FORMAT).ok()).is_none() {
        return HandlerOutcome::Failed("invalid payload".into());
    }
    if automation::level(ctx, ACTIVITY).await == AutomationLevel::Off {
        return HandlerOutcome::Failed("activity switched off".into());
    }
    // the Admin's subnet list when one is saved, the detected /24 otherwise
    let scan = scan_subnets_routes::scan_or_list(ctx, None, SCAN_MODE, TRIGGER, TRIGGERED_BY, true).await;
    if scan["status"] == "success" {
        HandlerOutcome::Done
    } else {
        HandlerOutcome::Failed("scan failed".into())
    }
}

async fn current_hour(ctx: &AppContext) -> u32 {
    digest_schedule::int_setting(ctx, HOUR_KEY, DEFAULT_HOUR, 0, MAX_HOUR).await
}

/// `{"hour": n}` with `n` an integer 0-23, nothing else.
fn parse_hour(body: &[u8]) -> Option<u32> {
    let Ok(Value::Object(body)) = serde_json::from_slice::<Value>(body) else {
        return None;
    };
    if body.len() != 1 {
        return None;
    }
    body.get("hour")?.as_u64().filter(|h| *h <= u64::from(MAX_HOUR)).map(|h| h as u32)
}

pub async fn get_settings(State(ctx): State<AppContext>) -> Response {
    Json(json!({ "hour": current_hour(&ctx).await })).into_response()
}

pub async fn put_settings(State(ctx): State<AppContext>, body: Bytes) -> Response {
    put_hour(&ctx, HOUR_KEY, &body).await
}

/// Saves `{"hour": n}` (0-23, anything else is a 400) under `key` and answers the same shape;
/// shared with the network check hour (`network_config_check`).
pub(crate) async fn put_hour(ctx: &AppContext, key: &str, body: &[u8]) -> Response {
    let Some(hour) = parse_hour(body) else {
        return detail(StatusCode::BAD_REQUEST, "body must be {\"hour\": n} with n an integer 0-23");
    };
    let saved = sqlx::query("INSERT INTO system_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
        .bind(key)
        .bind(hour.to_string())
        .execute(&ctx.pool)
        .await;
    if let Err(e) = saved {
        tracing::error!("{key} not saved: {e}");
        return internal_server_error();
    }
    Json(json!({ "hour": hour })).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_level_has_its_plan() {
        assert_eq!(plan(AutomationLevel::Off), Plan::Nothing);
        assert_eq!(plan(AutomationLevel::Suggest), Plan::Record("proposed"));
        assert_eq!(plan(AutomationLevel::Confirm), Plan::Record("awaiting_confirmation"));
        assert_eq!(plan(AutomationLevel::Auto), Plan::Act);
    }

    #[test]
    fn only_an_hour_in_range_is_accepted() {
        assert_eq!(parse_hour(br#"{"hour": 0}"#), Some(0));
        assert_eq!(parse_hour(br#"{"hour": 23}"#), Some(23));
        for bad in [&br#"{"hour": 24}"#[..], br#"{"hour": -1}"#, br#"{"hour": "3"}"#, br#"{"hour": 2.5}"#, br#"{}"#, br#"{"hour": 3, "x": 1}"#, br#"[3]"#, b"nope"] {
            assert_eq!(parse_hour(bad), None, "{}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn the_target_names_the_night() {
        assert_eq!(target(NaiveDate::from_ymd_opt(2026, 11, 2).unwrap()), "nightly:2026-11-02");
    }
}
