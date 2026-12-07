// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The process switches that used to name the Python backend. With Python gone, "python" and
//! "both" (and `OMNIA_SERVE_STATIC=python`) are read as "rust" by the switch functions, and
//! the start-up logs one warning per variable that still carries such a value. "off" keeps
//! its meaning. A leftover `OMNIA_UPSTREAM` gets a warning too: it is not read any more.

use crate::{anomaly_detector, calendar_runner, startup_tasks, static_files};

/// Each switch with the old values that named the Python backend.
const SWITCHES: [(&str, &[&str]); 4] = [
    (calendar_runner::SCHEDULER_ENV, &["python", "both"]),
    (anomaly_detector::SWITCH_ENV, &["python", "both"]),
    (startup_tasks::ENV, &["python", "both"]),
    (static_files::MODE_ENV, &["python"]),
];

/// The switches whose value is one of the old Python ones, as (variable, value).
fn legacy_in(lookup: impl Fn(&str) -> Option<String>) -> Vec<(&'static str, String)> {
    SWITCHES
        .iter()
        .filter_map(|(name, old)| {
            let value = lookup(name)?;
            old.contains(&value.trim().to_lowercase().as_str()).then(|| (*name, value))
        })
        .collect()
}

/// The forwarding to the old Python backend is gone: this variable is no longer read.
pub const REMOVED_UPSTREAM_ENV: &str = "OMNIA_UPSTREAM";

/// One warning per switch that still says "python" or "both"; call it once at start-up.
pub fn warn_at_startup() {
    for (name, value) in legacy_in(|name| std::env::var(name).ok()) {
        tracing::warn!("{name}={value} named the removed Python backend: treated as {name}=rust");
    }
    if std::env::var_os(REMOVED_UPSTREAM_ENV).is_some() {
        tracing::warn!("{REMOVED_UPSTREAM_ENV} is ignored: nothing is forwarded to another backend any more");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        move |name| map.get(name).cloned()
    }

    #[test]
    fn python_and_both_are_flagged() {
        let found = legacy_in(env(&[
            ("OMNIA_CALENDAR_SCHEDULER", "python"),
            ("OMNIA_ANOMALY_DETECTOR", " Both "),
            ("OMNIA_STARTUP_TASKS", "python"),
            ("OMNIA_SERVE_STATIC", "python"),
        ]));
        let names: Vec<&str> = found.iter().map(|(name, _)| *name).collect();
        assert_eq!(names, ["OMNIA_CALENDAR_SCHEDULER", "OMNIA_ANOMALY_DETECTOR", "OMNIA_STARTUP_TASKS", "OMNIA_SERVE_STATIC"]);
    }

    #[test]
    fn rust_off_unset_and_static_both_are_not_flagged() {
        let found = legacy_in(env(&[
            ("OMNIA_CALENDAR_SCHEDULER", "rust"),
            ("OMNIA_ANOMALY_DETECTOR", "off"),
            ("OMNIA_SERVE_STATIC", "both"),
        ]));
        assert!(found.is_empty());
    }
}
