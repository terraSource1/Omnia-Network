// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Part B (hand-off piece): resource watch. Every 5 s the supervisor measures the run (the
//! processes of its process group: the helper starts a new session and seccomp refuses
//! `setsid`/`setpgid`, so every descendant stays in it) and compares it with the limits: memory
//! (sum of RSS), process count and run time. A limit passed → the run is killed with
//! `limit_exceeded`. Also lists the descendants of a PID for the kill switch.
//! Contract: spec §Sandbox.

use std::collections::{HashMap, HashSet};
use std::time::Duration;

pub const INTERVAL: Duration = Duration::from_secs(5);

/// What one measurement found.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Usage {
    pub rss_kb: u64,
    pub processes: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub mem_limit_mb: i64,
    pub nproc_limit: i64,
    /// 0 = no limit.
    pub max_runtime_min: i64,
}

/// Which limit was passed; the id goes into the audit and the threat.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exceeded {
    Memory,
    Processes,
    Runtime,
}

impl Exceeded {
    pub fn id(self) -> &'static str {
        match self {
            Self::Memory => "memory",
            Self::Processes => "processes",
            Self::Runtime => "runtime",
        }
    }
}

pub fn check(limits: &Limits, usage: &Usage, elapsed: Duration) -> Option<Exceeded> {
    if limits.mem_limit_mb > 0 && usage.rss_kb > limits.mem_limit_mb as u64 * 1024 {
        return Some(Exceeded::Memory);
    }
    if limits.nproc_limit > 0 && i64::from(usage.processes) > limits.nproc_limit {
        return Some(Exceeded::Processes);
    }
    if limits.max_runtime_min > 0 && elapsed >= Duration::from_secs(limits.max_runtime_min as u64 * 60) {
        return Some(Exceeded::Runtime);
    }
    None
}

/// One `/proc/<pid>/stat` line: (ppid, pgrp, rss in pages). The command name sits between the
/// first `(` and the last `)` and may hold spaces or parentheses itself.
pub fn parse_stat(line: &str) -> Option<(i32, i32, u64)> {
    let rest = &line[line.rfind(')')? + 1..];
    let fields: Vec<&str> = rest.split_whitespace().collect();
    // after the name: state(0) ppid(1) pgrp(2) ... rss(21)
    Some((fields.get(1)?.parse().ok()?, fields.get(2)?.parse().ok()?, fields.get(21)?.parse().ok()?))
}

/// Every process: pid → (ppid, pgrp, rss pages).
#[cfg(target_os = "linux")]
fn process_table() -> HashMap<i32, (i32, i32, u64)> {
    let mut table = HashMap::new();
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return table;
    };
    for entry in entries.flatten() {
        let Some(pid) = entry.file_name().to_str().and_then(|n| n.parse::<i32>().ok()) else {
            continue;
        };
        if let Some(stat) = std::fs::read_to_string(entry.path().join("stat")).ok().as_deref().and_then(parse_stat) {
            table.insert(pid, stat);
        }
    }
    table
}

#[cfg(not(target_os = "linux"))]
fn process_table() -> HashMap<i32, (i32, i32, u64)> {
    HashMap::new()
}

fn page_kb() -> u64 {
    #[cfg(unix)]
    {
        // SAFETY: sysconf without pointers
        let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if size > 0 {
            return size as u64 / 1024;
        }
    }
    4
}

/// The processes of the run: its process group plus every descendant of `root`.
pub fn members(root: i32, pgid: i32) -> Vec<i32> {
    members_in(&process_table(), root, pgid)
}

fn members_in(table: &HashMap<i32, (i32, i32, u64)>, root: i32, pgid: i32) -> Vec<i32> {
    let mut found: HashSet<i32> = table.iter().filter(|(_, (_, group, _))| *group == pgid).map(|(pid, _)| *pid).collect();
    if table.contains_key(&root) {
        found.insert(root);
    }
    let mut children: HashMap<i32, Vec<i32>> = HashMap::new();
    for (pid, (ppid, _, _)) in table {
        children.entry(*ppid).or_default().push(*pid);
    }
    let mut queue: Vec<i32> = found.iter().copied().collect();
    while let Some(pid) = queue.pop() {
        for child in children.get(&pid).into_iter().flatten() {
            if found.insert(*child) {
                queue.push(*child);
            }
        }
    }
    let mut list: Vec<i32> = found.into_iter().collect();
    list.sort_unstable();
    list
}

/// RSS and process count of the run right now.
pub fn measure(root: i32, pgid: i32) -> Usage {
    let table = process_table();
    let pids = members_in(&table, root, pgid);
    let pages: u64 = pids.iter().filter_map(|pid| table.get(pid)).map(|(_, _, rss)| *rss).sum();
    Usage { rss_kb: pages * page_kb(), processes: pids.len() as u32 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stat_lines_with_odd_names_parse() {
        let line = "4242 (my (odd) name) S 100 4242 4242 0 -1 4194560 1 0 0 0 0 0 0 0 20 0 1 0 12345 1000000 777 18446744073709551615";
        assert_eq!(parse_stat(line), Some((100, 4242, 777)));
        assert_eq!(parse_stat("garbage"), None);
    }

    #[test]
    fn members_are_the_group_plus_descendants() {
        let table = HashMap::from([
            (1, (0, 1, 10)),
            (50, (1, 50, 10)),   // the server
            (100, (50, 100, 5)), // run root, own group
            (101, (100, 100, 5)),
            (102, (101, 102, 5)), // a descendant in another group still counts
            (200, (50, 50, 5)),   // another child of the server: not the run
        ]);
        assert_eq!(members_in(&table, 100, 100), vec![100, 101, 102]);
    }

    #[test]
    fn each_limit_is_detected() {
        let limits = Limits { mem_limit_mb: 64, nproc_limit: 4, max_runtime_min: 1 };
        let fine = Usage { rss_kb: 1024, processes: 2 };
        assert_eq!(check(&limits, &fine, Duration::from_secs(10)), None);
        assert_eq!(check(&limits, &Usage { rss_kb: 65 * 1024, ..fine }, Duration::ZERO), Some(Exceeded::Memory));
        assert_eq!(check(&limits, &Usage { processes: 5, ..fine }, Duration::ZERO), Some(Exceeded::Processes));
        assert_eq!(check(&limits, &fine, Duration::from_secs(60)), Some(Exceeded::Runtime));
        assert_eq!(check(&Limits { max_runtime_min: 0, ..limits }, &fine, Duration::from_secs(86_400)), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn this_process_is_measured() {
        let me = std::process::id() as i32;
        // SAFETY: getpgrp without pointers
        let group = unsafe { libc::getpgrp() };
        let usage = measure(me, group);
        assert!(usage.processes >= 1);
        assert!(usage.rss_kb > 0);
    }
}
