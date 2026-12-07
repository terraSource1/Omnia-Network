// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Clock helpers shared by the routes and jobs (they were copied in many modules).

use chrono::{DateTime, Utc};
use std::time::{SystemTime, UNIX_EPOCH};

/// Seconds since the Unix epoch with the fraction (Python's `time.time()`); 0.0 if the clock is before 1970.
pub fn now_secs() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

/// The current UTC time as `2026-11-04T06:02:27Z` (whole seconds, `Z` suffix).
pub fn now_iso() -> String {
    iso_utc(Utc::now())
}

fn iso_utc(at: DateTime<Utc>) -> String {
    at.format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn iso_utc_has_whole_seconds_and_z() {
        let at = Utc.with_ymd_and_hms(2026, 1, 2, 3, 4, 5).unwrap() + chrono::Duration::milliseconds(987);
        assert_eq!(iso_utc(at), "2026-01-02T03:04:05Z");
    }

    #[test]
    fn now_iso_parses_back_as_utc() {
        let text = now_iso();
        assert_eq!(text.len(), 20);
        let parsed = DateTime::parse_from_rfc3339(&text).expect("rfc3339");
        assert!((Utc::now() - parsed.with_timezone(&Utc)).num_seconds().abs() <= 2);
    }

    #[test]
    fn now_secs_matches_the_system_clock_with_fraction() {
        let before = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs_f64();
        let now = now_secs();
        let after = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs_f64();
        assert!(before <= now && now <= after);
    }
}
