// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Availability of a server from its stored online/offline intervals (`store`), never from the
//! samples alone: a day's availability is the online time over the online plus offline time
//! inside that day. Time no interval covers (before the first reading, while Omnia itself was not
//! running) counts neither way, so a day without any interval has no availability at all.
//! Days and months are local calendar days.

use chrono::{Datelike, Local, NaiveDate, TimeZone};

/// One stored interval; `end` None while it is still open (it runs until `now`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Interval {
    pub online: bool,
    pub start: f64,
    pub end: Option<f64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Availability {
    pub up_secs: f64,
    pub down_secs: f64,
}

impl Availability {
    /// Percent online, None when nothing was observed.
    pub fn percent(&self) -> Option<f64> {
        let total = self.up_secs + self.down_secs;
        (total > 0.0).then(|| self.up_secs / total * 100.0)
    }
}

fn overlap(interval: &Interval, from: f64, to: f64, now: f64) -> f64 {
    let end = interval.end.unwrap_or(now).min(to);
    (end - interval.start.max(from)).max(0.0)
}

/// Online and offline seconds of `intervals` between `from` and `to` (an open interval ends at `now`).
pub fn availability(intervals: &[Interval], from: f64, to: f64, now: f64) -> Availability {
    intervals.iter().fold(Availability::default(), |mut acc, i| {
        let secs = overlap(i, from, to, now);
        if i.online {
            acc.up_secs += secs;
        } else {
            acc.down_secs += secs;
        }
        acc
    })
}

/// One outage inside `from..to`: its start, its end (None: still offline) and its length there.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Outage {
    pub start: f64,
    pub end: Option<f64>,
    pub secs: f64,
}

/// The offline intervals that touch `from..to`, newest first, at most `max`.
pub fn outages(intervals: &[Interval], from: f64, to: f64, now: f64, max: usize) -> Vec<Outage> {
    let mut list: Vec<Outage> = intervals
        .iter()
        .filter(|i| !i.online)
        .filter_map(|i| {
            let secs = overlap(i, from, to, now);
            (secs > 0.0).then_some(Outage { start: i.start, end: i.end, secs })
        })
        .collect();
    list.sort_by(|a, b| b.start.total_cmp(&a.start));
    list.truncate(max);
    list
}

/// `YYYY-MM` -> (year, month).
pub fn parse_month(raw: &str) -> Option<(i32, u32)> {
    let (year, month) = raw.trim().split_once('-')?;
    let year: i32 = year.parse().ok().filter(|y| (2000..=2200).contains(y))?;
    let month: u32 = month.parse().ok().filter(|m| (1..=12).contains(m))?;
    (year.to_string().len() == 4 && raw.trim().len() == 7).then_some((year, month))
}

/// The local midnight starting `date`, as Unix seconds.
fn local_midnight(date: NaiveDate) -> f64 {
    let naive = date.and_hms_opt(0, 0, 0).unwrap_or_default();
    // a midnight skipped by a DST change falls back to the earliest valid time after it
    Local.from_local_datetime(&naive).earliest().or_else(|| Local.from_local_datetime(&(naive + chrono::Duration::hours(1))).earliest()).map_or(0.0, |t| t.timestamp() as f64)
}

fn next_month(year: i32, month: u32) -> (i32, u32) {
    if month == 12 { (year + 1, 1) } else { (year, month + 1) }
}

/// Start and end (Unix seconds) of a local month.
pub fn month_bounds(year: i32, month: u32) -> Option<(f64, f64)> {
    let first = NaiveDate::from_ymd_opt(year, month, 1)?;
    let (ny, nm) = next_month(year, month);
    Some((local_midnight(first), local_midnight(NaiveDate::from_ymd_opt(ny, nm, 1)?)))
}

/// The local days of a month: `(date, start, end)`.
pub fn month_days(year: i32, month: u32) -> Vec<(NaiveDate, f64, f64)> {
    let Some(first) = NaiveDate::from_ymd_opt(year, month, 1) else { return Vec::new() };
    first.iter_days().take_while(|d| d.month() == month).map(|d| (d, local_midnight(d), local_midnight(d.succ_opt().unwrap_or(d)))).collect()
}

/// The month of `ts` and the `count - 1` months before it, newest first.
pub fn recent_months(ts: f64, count: usize) -> Vec<(i32, u32)> {
    let now = Local.timestamp_opt(ts as i64, 0).single().unwrap_or_else(Local::now);
    let (mut year, mut month) = (now.year(), now.month());
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        out.push((year, month));
        (year, month) = if month == 1 { (year - 1, 12) } else { (year, month - 1) };
    }
    out
}

/// The CSV export of one month: one line per day, numbers only (no text from the server).
pub fn csv(rows: &[(NaiveDate, Availability)]) -> String {
    let mut out = String::from("date,availability_percent,online_seconds,offline_seconds\n");
    for (date, a) in rows {
        let pct = a.percent().map_or(String::new(), |p| format!("{p:.3}"));
        out.push_str(&format!("{date},{pct},{:.0},{:.0}\n", a.up_secs, a.down_secs));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn iv(online: bool, start: f64, end: Option<f64>) -> Interval {
        Interval { online, start, end }
    }

    #[test]
    fn availability_counts_only_observed_time() {
        let list = [iv(true, 100.0, Some(400.0)), iv(false, 400.0, Some(500.0)), iv(true, 500.0, None)];
        let a = availability(&list, 0.0, 1000.0, 700.0);
        assert_eq!((a.up_secs, a.down_secs), (500.0, 100.0));
        assert!((a.percent().unwrap() - 500.0 / 600.0 * 100.0).abs() < 1e-9);
        // only part of the window
        let a = availability(&list, 450.0, 550.0, 700.0);
        assert_eq!((a.up_secs, a.down_secs), (50.0, 50.0));
        // nothing observed: no number at all
        assert_eq!(availability(&list, 2000.0, 3000.0, 700.0).percent(), None);
        assert_eq!(availability(&[], 0.0, 10.0, 5.0).percent(), None);
    }

    #[test]
    fn an_open_outage_runs_until_now() {
        let list = [iv(true, 0.0, Some(100.0)), iv(false, 100.0, None)];
        let a = availability(&list, 0.0, 1000.0, 400.0);
        assert_eq!((a.up_secs, a.down_secs), (100.0, 300.0));
        let o = outages(&list, 0.0, 1000.0, 400.0, 10);
        assert_eq!(o, vec![Outage { start: 100.0, end: None, secs: 300.0 }]);
    }

    #[test]
    fn outages_are_newest_first_and_bounded() {
        let list = [iv(false, 10.0, Some(20.0)), iv(true, 20.0, Some(30.0)), iv(false, 30.0, Some(35.0)), iv(false, 50.0, Some(60.0))];
        let o = outages(&list, 0.0, 100.0, 100.0, 2);
        assert_eq!(o.iter().map(|o| o.start).collect::<Vec<_>>(), vec![50.0, 30.0]);
    }

    #[test]
    fn months_parse_strictly() {
        assert_eq!(parse_month("2026-11"), Some((2026, 11)));
        for bad in ["2026-13", "2026-1", "26-11", "2026/11", "", "2026-11-01", "abcd-ef"] {
            assert_eq!(parse_month(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_month_has_its_local_days() {
        let days = month_days(2026, 2);
        assert_eq!(days.len(), 28);
        assert_eq!(days[0].0.to_string(), "2026-02-01");
        assert!(days.windows(2).all(|w| w[0].2 == w[1].1));
        let (start, end) = month_bounds(2026, 2).unwrap();
        assert_eq!((days[0].1, days[27].2), (start, end));
        assert_eq!(month_days(2026, 12).len(), 31);
    }

    #[test]
    fn recent_months_go_back_across_the_year() {
        let (start, _) = month_bounds(2026, 2).unwrap();
        assert_eq!(recent_months(start + 3600.0, 3), vec![(2026, 2), (2026, 1), (2025, 12)]);
    }

    #[test]
    fn csv_holds_numbers_only() {
        let date = NaiveDate::from_ymd_opt(2026, 11, 1).unwrap();
        let text = csv(&[(date, Availability { up_secs: 86000.0, down_secs: 400.0 }), (date.succ_opt().unwrap(), Availability::default())]);
        assert_eq!(text, "date,availability_percent,online_seconds,offline_seconds\n2026-11-01,99.537,86000,400\n2026-11-02,,0,0\n");
    }
}
