// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Security posture: fixed check ids, states `ok|warning|critical|unknown`. Nothing is guessed:
//! a check the agent cannot read is `unknown`, never `ok`. The per-OS parsers live in
//! `posture_linux.rs`, `posture_macos.rs` and `posture_windows.rs`; only the gathering is behind
//! `cfg`.

use crate::protocol::{cap_text, Posture, PostureCheck, MAX_CHECKS, POSTURE_IDS};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum State {
    Ok,
    Unknown,
    Warning,
    Critical,
}

impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            State::Ok => "ok",
            State::Unknown => "unknown",
            State::Warning => "warning",
            State::Critical => "critical",
        }
    }
}

/// One check; string values are capped to the contract's 200 characters.
pub fn check(id: &'static str, state: State, value: Value) -> PostureCheck {
    debug_assert!(POSTURE_IDS.contains(&id), "unknown posture id {id}");
    let value = match value {
        Value::String(s) => Value::String(cap_text(&s)),
        Value::Number(_) | Value::Bool(_) | Value::Null => value,
        _ => Value::Null,
    };
    PostureCheck { id: id.to_string(), state: state.as_str().to_string(), value }
}

pub fn unknown(id: &'static str) -> PostureCheck {
    check(id, State::Unknown, Value::Null)
}

/// Failed logins in 24 h: a few are normal (typos), many are a guessing attack.
pub const FAILED_LOGINS_WARNING: u64 = 10;

pub fn failed_logins(count: Option<u64>) -> PostureCheck {
    match count {
        Some(n) if n >= FAILED_LOGINS_WARNING => check("failed_logins_24h", State::Warning, n.into()),
        Some(n) => check("failed_logins_24h", State::Ok, n.into()),
        None => unknown("failed_logins_24h"),
    }
}

/// Pending updates: none is `ok`, some is `warning`.
pub fn updates_pending(count: Option<u64>) -> PostureCheck {
    match count {
        Some(0) => check("updates_pending", State::Ok, 0.into()),
        Some(n) => check("updates_pending", State::Warning, n.into()),
        None => unknown("updates_pending"),
    }
}

/// Antivirus signature age in days against an OS-specific limit (Defender and ClamAV update
/// several times a day, Apple's XProtect every few weeks).
pub fn signature_age(days: Option<f64>, ok_up_to_days: f64) -> PostureCheck {
    match days {
        Some(d) if d.is_finite() && d >= 0.0 => {
            let rounded = (d * 10.0).round() / 10.0;
            let state = if d <= ok_up_to_days { State::Ok } else { State::Warning };
            check("av_signature_age_days", state, serde_json::json!(rounded))
        }
        _ => unknown("av_signature_age_days"),
    }
}

/// Keeps the contract: known ids only, each once (first wins), at most `MAX_CHECKS`, in the
/// order of `POSTURE_IDS`.
pub fn normalize(checks: Vec<PostureCheck>) -> Vec<PostureCheck> {
    let mut out: Vec<PostureCheck> = Vec::new();
    for id in POSTURE_IDS {
        if let Some(c) = checks.iter().find(|c| c.id == id) {
            out.push(c.clone());
        }
    }
    out.truncate(MAX_CHECKS);
    out
}

/// The worst state of a list (`unknown` ranks above `ok`: not knowing is not fine).
pub fn worst(checks: &[PostureCheck]) -> &'static str {
    let rank = |s: &str| match s {
        "ok" => State::Ok,
        "warning" => State::Warning,
        "critical" => State::Critical,
        _ => State::Unknown,
    };
    checks.iter().map(|c| rank(&c.state)).max().unwrap_or(State::Unknown).as_str()
}

/// Seconds since the UNIX epoch → days since `mtime`.
pub fn age_days(now: f64, mtime: f64) -> Option<f64> {
    (mtime > 0.0 && now >= mtime).then(|| (now - mtime) / 86_400.0)
}

pub fn file_mtime(path: &std::path::Path) -> Option<f64> {
    let modified = std::fs::metadata(path).ok()?.modified().ok()?;
    modified.duration_since(std::time::UNIX_EPOCH).ok().map(|d| d.as_secs_f64())
}

/// The hourly posture. `updates` holds the cached result of the daily update query; until it has
/// run once, `updates_pending` is left out (the server keeps the previous value). The note says
/// why a source gave no usable result, for `agent.log` (Windows only for now).
pub fn collect(updates: &[PostureCheck], now: f64) -> (Posture, Option<String>) {
    let (mut checks, note) = gather(now);
    checks.retain(|c| !updates.iter().any(|u| u.id == c.id));
    checks.extend(updates.iter().cloned());
    (Posture { checks: normalize(checks), collected_at: now }, note)
}

/// The daily, slow update query (up to `cmd::SLOW_TIMEOUT`): the `updates_pending` check and, on
/// Linux, the packages with a security update waiting (`None` elsewhere or when it failed), plus a
/// note for `agent.log` when the query gave no usable result (Windows only for now).
pub fn updates() -> (Vec<PostureCheck>, Option<super::posture_linux::SecurityList>, Option<String>) {
    #[cfg(target_os = "linux")]
    let ((check, security), note) = (os::updates_and_security(), None);
    #[cfg(windows)]
    let ((check, note), security) = (os::updates_pending(), None);
    #[cfg(not(any(target_os = "linux", windows)))]
    let (check, security, note) = (os::updates_pending(), None, None);
    (vec![check], security, note)
}

#[cfg(windows)]
fn gather(now: f64) -> (Vec<PostureCheck>, Option<String>) {
    os::gather(now)
}

#[cfg(not(windows))]
fn gather(now: f64) -> (Vec<PostureCheck>, Option<String>) {
    (os::gather(now), None)
}

#[cfg(target_os = "linux")]
use super::posture_linux as os;
#[cfg(target_os = "macos")]
use super::posture_macos as os;
#[cfg(windows)]
use super::posture_windows as os;

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
mod os {
    use super::*;

    pub fn gather(_now: f64) -> Vec<PostureCheck> {
        POSTURE_IDS.iter().filter(|id| **id != "updates_pending").map(|id| unknown(id)).collect()
    }

    pub fn updates_pending() -> PostureCheck {
        super::updates_pending(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_are_normalized_and_the_worst_state_is_found() {
        let checks = vec![
            check("screen_lock", State::Ok, Value::Bool(true)),
            check("firewall_enabled", State::Critical, Value::Bool(false)),
            check("firewall_enabled", State::Ok, Value::Bool(true)),
            PostureCheck { id: "made_up".into(), state: "ok".into(), value: Value::Null },
            check("disk_encryption", State::Warning, Value::String("x".repeat(500))),
        ];
        let n = normalize(checks);
        assert_eq!(n.iter().map(|c| c.id.as_str()).collect::<Vec<_>>(), vec!["firewall_enabled", "disk_encryption", "screen_lock"]);
        assert_eq!(n[0].state, "critical");
        assert_eq!(n[1].value.as_str().unwrap().len(), 200);
        assert_eq!(worst(&n), "critical");
        assert_eq!(worst(&[unknown("av_present"), check("screen_lock", State::Ok, Value::Null)]), "unknown");
        assert_eq!(worst(&[]), "unknown");
    }

    #[test]
    fn thresholds() {
        assert_eq!(failed_logins(Some(3)).state, "ok");
        assert_eq!(failed_logins(Some(250)).state, "warning");
        assert_eq!(failed_logins(None).state, "unknown");
        assert_eq!(updates_pending(Some(0)).state, "ok");
        assert_eq!(updates_pending(Some(7)).value, 7);
        assert_eq!(signature_age(Some(0.44), 3.0).value, serde_json::json!(0.4));
        assert_eq!(signature_age(Some(9.0), 3.0).state, "warning");
        assert_eq!(signature_age(Some(f64::NAN), 3.0).state, "unknown");
        assert_eq!(age_days(86_400.0 * 3.0, 86_400.0), Some(2.0));
        assert_eq!(age_days(10.0, 0.0), None);
    }

    #[test]
    fn the_cached_update_result_replaces_the_hourly_one() {
        let cached = vec![updates_pending(Some(4))];
        let (p, _) = collect(&cached, 1.0);
        let u: Vec<_> = p.checks.iter().filter(|c| c.id == "updates_pending").collect();
        assert_eq!(u.len(), 1);
        assert_eq!(u[0].value, 4);
        assert!(p.checks.len() <= MAX_CHECKS);
    }
}
