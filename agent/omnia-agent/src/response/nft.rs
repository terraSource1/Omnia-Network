// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! nftables backend: Omnia's own table `inet omnia_agent` and nothing else. Two timeout sets and
//! one drop rule per set in its input and forward chains (priority -5, before ufw, firewalld and
//! fail2ban, whose tables are never listed, changed, flushed or reloaded). The table is made by
//! `nft -f` from the fixed text below; the two chains are flushed inside that table only.
//! Elements carry their own timeout, so a block expires in the kernel even when the agent stops.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use super::{Fail, Firewall};
use crate::exec;
use serde_json::Value;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

pub const TABLE: &str = "omnia_agent";
/// Written next to the state file (owner-only) and loaded with `nft -f`.
const SETUP_FILE: &str = "response_nft.conf";
const LIST_MAX_BYTES: usize = 4 * 1024 * 1024;

const SETUP: &str = "add table inet omnia_agent
add set inet omnia_agent block4 { type ipv4_addr; flags timeout; }
add set inet omnia_agent block6 { type ipv6_addr; flags timeout; }
add chain inet omnia_agent input { type filter hook input priority -5; policy accept; }
flush chain inet omnia_agent input
add rule inet omnia_agent input ip saddr @block4 drop
add rule inet omnia_agent input ip6 saddr @block6 drop
add chain inet omnia_agent forward { type filter hook forward priority -5; policy accept; }
flush chain inet omnia_agent forward
add rule inet omnia_agent forward ip saddr @block4 drop
add rule inet omnia_agent forward ip6 saddr @block6 drop
";

/// The `nft` program in a system folder, if installed.
pub fn program() -> Option<PathBuf> {
    exec::find_program("nft")
}

/// Runs nft with a fixed argument list; its stdout when it exits 0.
fn run(program: &Path, args: &[&str]) -> Option<String> {
    let out = exec::run(program, args, exec::TIMEOUT, LIST_MAX_BYTES).ok().filter(|o| o.success)?;
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn set_of(ip: IpAddr) -> &'static str {
    match ip {
        IpAddr::V4(_) => "block4",
        IpAddr::V6(_) => "block6",
    }
}

/// The addresses in Omnia's two sets of `nft -j list table inet omnia_agent`. Other tables and
/// other sets are ignored. Elements come as `"elem": [{"elem": {"val": ...}}]` (checked with nft 1.0.9).
pub fn parse_elements(text: &str) -> Vec<IpAddr> {
    let Ok(value) = serde_json::from_str::<Value>(text) else { return Vec::new() };
    value
        .get("nftables")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|item| item.get("set"))
        .filter(|set| set.get("table").and_then(Value::as_str) == Some(TABLE))
        .filter(|set| matches!(set.get("name").and_then(Value::as_str), Some("block4" | "block6")))
        .flat_map(|set| set.get("elem").and_then(Value::as_array).into_iter().flatten())
        .filter_map(element_ip)
        .collect()
}

fn element_ip(item: &Value) -> Option<IpAddr> {
    match item {
        Value::String(text) => text.parse().ok(),
        Value::Object(map) => map.get("val").or_else(|| map.get("elem")).and_then(element_ip),
        _ => None,
    }
}

/// Whether the table exists (a missing table is an error for `nft list`).
pub fn table_exists(program: &Path) -> bool {
    run(program, &["-j", "list", "table", "inet", TABLE]).is_some()
}

/// Removes Omnia's table (the only thing this backend ever deletes); nothing when it is absent.
pub fn delete_table(program: &Path) -> Result<(), Fail> {
    if !table_exists(program) {
        return Ok(());
    }
    run(program, &["delete", "table", "inet", TABLE]).map(|_| ()).ok_or(Fail::Apply)
}

pub struct Nft {
    program: PathBuf,
    dir: PathBuf,
}

impl Nft {
    /// `dir`: the agent's data folder, where the table text is written before `nft -f`.
    pub fn new(program: PathBuf, dir: PathBuf) -> Nft {
        Nft { program, dir }
    }
}

impl Firewall for Nft {
    fn method(&self) -> &'static str {
        "nftables"
    }

    fn prepare(&mut self) -> Result<(), Fail> {
        let path = self.dir.join(SETUP_FILE);
        crate::config::write_private(&path, SETUP.as_bytes()).map_err(|_| Fail::Apply)?;
        let path = path.to_string_lossy().into_owned();
        run(&self.program, &["-f", path.as_str()]).map(|_| ()).ok_or(Fail::Apply)
    }

    fn list_own(&mut self) -> Result<Vec<IpAddr>, Fail> {
        // no table yet: nothing is blocked (prepare creates it before the first add)
        Ok(run(&self.program, &["-j", "list", "table", "inet", TABLE]).map(|text| parse_elements(&text)).unwrap_or_default())
    }

    fn add(&mut self, ip: IpAddr, seconds: u64) -> Result<(), Fail> {
        let element = format!("{{ {ip} timeout {seconds}s }}");
        run(&self.program, &["add", "element", "inet", TABLE, set_of(ip), element.as_str()]).map(|_| ()).ok_or(Fail::Apply)
    }

    fn remove(&mut self, ip: IpAddr) -> Result<(), Fail> {
        let element = format!("{{ {ip} }}");
        run(&self.program, &["delete", "element", "inet", TABLE, set_of(ip), element.as_str()]).map(|_| ()).ok_or(Fail::Apply)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `nft -j list table inet omnia_agent` as nft 1.0.9 prints it (one element per set, plus
    /// another table with a set of its own and a prefix element that is not a block).
    const LISTING: &str = r#"{"nftables": [{"metainfo": {"version": "1.0.9"}}, {"table": {"family": "inet", "name": "omnia_agent"}},
        {"set": {"family": "inet", "name": "block4", "table": "omnia_agent", "type": "ipv4_addr", "flags": ["timeout"],
            "elem": [{"elem": {"val": "203.0.113.9", "timeout": 86400, "expires": 86399}}, {"elem": {"val": "203.0.113.10", "timeout": 60, "expires": 30}}]}},
        {"set": {"family": "inet", "name": "block6", "table": "omnia_agent", "type": "ipv6_addr", "flags": ["timeout"],
            "elem": [{"elem": {"val": "2001:db8::5", "timeout": 600, "expires": 599}}]}},
        {"set": {"family": "inet", "name": "block4", "table": "ufw_other", "elem": ["192.0.2.66"]}},
        {"set": {"family": "inet", "name": "block4", "table": "omnia_agent", "elem": [{"elem": {"val": {"prefix": {"addr": "10.0.0.0", "len": 8}}}}]}},
        {"chain": {"family": "inet", "table": "omnia_agent", "name": "input"}}]}"#;

    #[test]
    fn only_omnia_sets_are_read_back() {
        assert_eq!(parse_elements(LISTING), vec!["203.0.113.9".parse::<IpAddr>().unwrap(), "203.0.113.10".parse().unwrap(), "2001:db8::5".parse().unwrap()]);
        assert_eq!(parse_elements("not json"), Vec::<IpAddr>::new());
        assert_eq!(parse_elements(r#"{"nftables": [{"metainfo": {}}]}"#), Vec::<IpAddr>::new(), "a table without sets");
    }

    #[test]
    fn the_setup_text_touches_only_the_own_table() {
        for line in SETUP.lines() {
            assert!(line.contains("inet omnia_agent") || line.contains("ip saddr") || line.contains("ip6 saddr"), "{line}");
            assert!(!line.contains("ruleset") && !line.contains("delete") && !line.contains("ufw") && !line.contains("flush table"), "{line}");
        }
        assert_eq!(SETUP.matches("flush chain inet omnia_agent").count(), 2, "only the two own chains are flushed");
    }
}
