// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Small parsers shared by the routes and jobs (they were copied in several modules).

use crate::validation::{parse_params, Field};
use axum::response::Response;
use std::collections::HashMap;

/// What a switch value says, before the default is applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwitchValue {
    On,
    Off,
    /// The old values that named a backend (`rust`, `python`, `both`): on, with a deprecation warning.
    Legacy,
    /// Empty or absent: the caller's default.
    Unset,
    /// Anything else (a typo): the passive value, with a warning.
    Invalid,
}

/// The one rule for every on/off switch: `on|true|1|yes`, `off|false|0|no` (any case, trimmed),
/// the legacy `rust|python|both` mean on, empty or absent means the default, anything else is invalid.
pub fn parse_switch(value: Option<&str>) -> SwitchValue {
    match value.map(|v| v.trim().to_lowercase()).as_deref() {
        None | Some("") => SwitchValue::Unset,
        Some("on" | "true" | "1" | "yes") => SwitchValue::On,
        Some("off" | "false" | "0" | "no") => SwitchValue::Off,
        Some("rust" | "python" | "both") => SwitchValue::Legacy,
        Some(_) => SwitchValue::Invalid,
    }
}

/// Warnings already logged (variable and value), so a polled switch speaks once.
fn first_time(key: String) -> bool {
    static SEEN: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<String>>> = std::sync::OnceLock::new();
    SEEN.get_or_init(Default::default).lock().map(|mut seen| seen.insert(key)).unwrap_or(false)
}

/// The value of `name` as a switch, `default_on` when it is empty or absent. A typo never crashes
/// and never switches anything on: it falls back to off (the passive value) with one warning.
pub fn switch_value(name: &str, value: Option<&str>, default_on: bool) -> bool {
    match parse_switch(value) {
        SwitchValue::On => true,
        SwitchValue::Off => false,
        SwitchValue::Unset => default_on,
        SwitchValue::Legacy => {
            if first_time(format!("{name}={}", value.unwrap_or_default().trim().to_lowercase())) {
                tracing::warn!("{name}={}: this value is deprecated and means on; write {name}=on", value.unwrap_or_default().trim());
            }
            true
        }
        SwitchValue::Invalid => {
            if first_time(format!("{name}={}", value.unwrap_or_default().trim())) {
                tracing::warn!("{name}={:?} is not a switch value (on/off, true/false, 1/0, yes/no): treated as off", value.unwrap_or_default());
            }
            false
        }
    }
}

/// The switch `name` from the environment (the config file is already merged into it at start).
pub fn switch_env(name: &str, default_on: bool) -> bool {
    switch_value(name, std::env::var(name).ok().as_deref(), default_on)
}

/// A switch that is on when unset (the value only, for call sites that have no variable name).
pub fn switch_is_on(value: Option<&str>) -> bool {
    switch_value("switch", value, true)
}

/// Every on/off switch the process reads, with its default (on unless stated): the start-up logs
/// the value each one has, and `docs/CONFIGURATION.md` explains them.
pub const SWITCHES: &[(&str, bool)] = &[
    ("OMNIA_THREAT_FEEDS", true), ("OMNIA_THREAT_NEWS", true), ("OMNIA_VULN", true), ("OMNIA_UPDATES", true),
    ("OMNIA_SELF_UPDATE", false), ("OMNIA_DIGESTS", true), ("OMNIA_METRICS", true), ("OMNIA_NETWORK_MONITOR", true),
    ("OMNIA_CALENDAR_SCHEDULER", true), ("OMNIA_ANOMALY_DETECTOR", true), ("OMNIA_STARTUP_TASKS", true),
    ("OMNIA_INTEGRITY", true), ("OMNIA_ROGUE_WATCH", true), ("OMNIA_FILE_INSPECT", true), ("OMNIA_SHIELD_EXPIRY", true),
    ("OMNIA_SHIELD_VERIFY", true), ("OMNIA_SHIELD_WATCH", true), ("OMNIA_SNMP", true), ("OMNIA_SNMP_TRAPS", true),
    ("OMNIA_IOT_PROBES", true), ("OMNIA_NETCONFIG", true), ("OMNIA_SSH_INVENTORY", true), ("OMNIA_WINRM", true),
    ("OMNIA_FLOWS", true), ("OMNIA_LOGS", true), ("OMNIA_SYSLOG", true), ("OMNIA_WAZUH", true),
    ("OMNIA_SERVER_HISTORY", true), ("OMNIA_NIS2_REMINDERS", true), ("OMNIA_SUPPLIER_REMINDERS", true),
    ("OMNIA_ENDPOINT_AGENTS", true), ("OMNIA_AUTO_BACKUP", true), ("OMNIA_RESTORE_TEST", true),
    ("OMNIA_HOUSEKEEPING", true), ("OMNIA_CLOUD", true),
];

/// "NAME=on NAME=off ...": what each switch ends up as, from the current environment (no warnings).
pub fn effective_switches() -> String {
    effective_switches_from(|name| std::env::var(name).ok())
}

fn effective_switches_from(lookup: impl Fn(&str) -> Option<String>) -> String {
    SWITCHES
        .iter()
        .map(|(name, default_on)| {
            let on = match parse_switch(lookup(name).as_deref()) {
                SwitchValue::On | SwitchValue::Legacy => true,
                SwitchValue::Off | SwitchValue::Invalid => false,
                SwitchValue::Unset => *default_on,
            };
            format!("{}={}", name.trim_start_matches("OMNIA_").to_lowercase(), if on { "on" } else { "off" })
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// An integer path parameter, validated like FastAPI's `int` path (422 with `loc: ["path", name]` otherwise).
pub fn int_path(name: &'static str, raw: impl Into<String>) -> Result<i64, Response> {
    let params = HashMap::from([(name.to_string(), raw.into())]);
    parse_params(&params, &[Field::int(name)], "path").map(|v| v[name].as_i64().unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::StatusCode;

    #[test]
    fn switch_words_mean_what_the_adr_says() {
        for on in ["on", "ON", " true ", "1", "yes", "Yes"] {
            assert_eq!(parse_switch(Some(on)), SwitchValue::On, "{on:?}");
        }
        for off in ["off", " OFF ", "false", "False", "0", "no", " No"] {
            assert_eq!(parse_switch(Some(off)), SwitchValue::Off, "{off:?}");
        }
        for legacy in ["rust", "python", " Both "] {
            assert_eq!(parse_switch(Some(legacy)), SwitchValue::Legacy, "{legacy:?}");
        }
        for unset in [None, Some(""), Some("  ")] {
            assert_eq!(parse_switch(unset), SwitchValue::Unset, "{unset:?}");
        }
        assert_eq!(parse_switch(Some("banana")), SwitchValue::Invalid);
    }

    #[test]
    fn the_start_up_line_shows_what_each_switch_ends_up_as() {
        let line = effective_switches_from(|name| match name {
            "OMNIA_STARTUP_TASKS" => Some("rust".into()),
            "OMNIA_THREAT_FEEDS" => Some("off".into()),
            "OMNIA_SELF_UPDATE" => Some("banana".into()),
            _ => None,
        });
        assert!(line.contains("startup_tasks=on") && line.contains("threat_feeds=off") && line.contains("self_update=off"), "{line}");
        assert!(line.contains("digests=on"), "{line}");
    }

    #[test]
    fn unset_takes_the_default_either_way() {
        assert!(switch_value("OMNIA_X", None, true));
        assert!(!switch_value("OMNIA_X", None, false));
        assert!(switch_value("OMNIA_X", Some(""), true));
        assert!(!switch_value("OMNIA_X", Some(""), false));
    }

    #[test]
    fn legacy_values_stay_on_whatever_the_default() {
        for default_on in [true, false] {
            assert!(switch_value("OMNIA_X", Some("rust"), default_on));
            assert!(switch_value("OMNIA_X", Some("python"), default_on));
        }
    }

    #[test]
    fn a_typo_is_passive_and_never_panics() {
        for default_on in [true, false] {
            assert!(!switch_value("OMNIA_X", Some("ture"), default_on));
        }
        assert!(!switch_is_on(Some("anything")));
        assert!(switch_is_on(None));
    }

    #[test]
    fn int_path_accepts_str_and_string() {
        assert_eq!(int_path("item_id", "42").ok(), Some(42));
        assert_eq!(int_path("item_id", String::from("-7")).ok(), Some(-7));
    }

    #[test]
    fn int_path_refuses_non_integers_with_422() {
        for bad in ["abc", "1.5", ""] {
            let response = int_path("item_id", bad).expect_err(bad);
            assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY, "{bad:?}");
        }
    }
}
