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
/// None when the listing is not that JSON or an element of Omnia's sets is not an address: an
/// unreadable listing is never "nothing blocked", which would forget blocks still in the kernel.
pub fn parse_elements(text: &str) -> Option<Vec<IpAddr>> {
    let value: Value = serde_json::from_str(text).ok()?;
    let mut out = Vec::new();
    let mut own_table = false;
    for item in value.get("nftables")?.as_array()? {
        if item.get("table").and_then(|t| t.get("name")).and_then(Value::as_str) == Some(TABLE) {
            own_table = true;
        }
        let Some(set) = item.get("set") else { continue };
        if set.get("table").and_then(Value::as_str) != Some(TABLE) || !matches!(set.get("name").and_then(Value::as_str), Some("block4" | "block6")) {
            continue;
        }
        let Some(elements) = set.get("elem") else { continue };
        for element in elements.as_array()? {
            if let Some(ip) = element_ip(element)? {
                out.push(ip);
            }
        }
    }
    // a listing without Omnia's table declaration is incomplete, not an empty table
    own_table.then_some(out)
}

/// One set element: Some(address), Some(None) for a prefix or range (never added by Omnia, not one
/// of its blocks), None when it is not understood.
fn element_ip(item: &Value) -> Option<Option<IpAddr>> {
    match item {
        Value::String(text) => text.parse().ok().map(Some),
        Value::Object(map) if map.contains_key("prefix") || map.contains_key("range") => Some(None),
        Value::Object(map) => element_ip(map.get("val").or_else(|| map.get("elem"))?),
        _ => None,
    }
}

/// Names of the `table` entries of `nft -j list tables inet`; None when the text is not that JSON.
fn table_names(text: &str) -> Option<Vec<String>> {
    let value: Value = serde_json::from_str(text).ok()?;
    let items = value.get("nftables")?.as_array()?;
    let mut names = Vec::new();
    for item in items {
        // only metainfo and named tables are expected; anything else means the answer cannot be
        // trusted, never "no table"
        if item.get("metainfo").is_some() {
            continue;
        }
        names.push(item.get("table")?.get("name")?.as_str()?.to_owned());
    }
    Some(names)
}

/// Whether Omnia's table is in the kernel. A listing that fails is an error, never "absent": the
/// table may still hold blocks.
pub fn table_exists(program: &Path) -> Result<bool, Fail> {
    let text = run(program, &["-j", "list", "tables", "inet"]).ok_or(Fail::Apply)?;
    let names = table_names(&text).ok_or(Fail::Apply)?;
    Ok(names.iter().any(|name| name == TABLE))
}

/// Removes Omnia's table (the only thing this backend ever deletes); nothing when it is absent.
pub fn delete_table(program: &Path) -> Result<(), Fail> {
    if !table_exists(program)? {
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
        if !table_exists(&self.program)? {
            return Ok(Vec::new());
        }
        let text = run(&self.program, &["-j", "list", "table", "inet", TABLE]).ok_or(Fail::Apply)?;
        parse_elements(&text).ok_or(Fail::Apply)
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
        assert_eq!(parse_elements(LISTING), Some(vec!["203.0.113.9".parse::<IpAddr>().unwrap(), "203.0.113.10".parse().unwrap(), "2001:db8::5".parse().unwrap()]));
        assert_eq!(parse_elements("not json"), None, "an unreadable listing is an error");
        assert_eq!(parse_elements(r#"{"nftables": [{"metainfo": {}}, {"table": {"family": "inet", "name": "omnia_agent"}}]}"#), Some(Vec::new()), "a table without sets");
        assert_eq!(parse_elements(r#"{"nftables": [{"metainfo": {}}]}"#), None, "no table declaration: incomplete listing");
        assert_eq!(parse_elements(r#"{"nftables": [{"table": {"name": "omnia_agent"}}, {"set": {"table": "omnia_agent", "name": "block4", "elem": [{"weird": 1}]}}]}"#), None, "an element that is not an address is an error");
        assert_eq!(parse_elements(r#"{"nftables": {}}"#), None, "a changed layout is an error");
    }

    #[test]
    fn table_names_reads_every_listed_table() {
        let text = r#"{"nftables": [{"metainfo": {}}, {"table": {"family": "inet", "name": "omnia_agent"}}, {"table": {"family": "inet", "name": "ufw"}}]}"#;
        assert_eq!(table_names(text), Some(vec!["omnia_agent".to_string(), "ufw".to_string()]));
        assert_eq!(table_names(r#"{"nftables": [{"metainfo": {}}]}"#), Some(Vec::new()), "no table at all");
        assert_eq!(table_names("not json"), None, "an unreadable listing is an error, not an empty one");
        assert_eq!(table_names(r#"{"nftables": [{"table": {}}]}"#), None, "a table entry without a name is an error");
        assert_eq!(table_names(r#"{"nftables": [null]}"#), None, "an unexpected entry is an error");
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
