// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The command the admin runs in `propose` mode, for the first active tool the host already has
//! (`security_stack`): CrowdSec, fail2ban, ufw, firewalld, nftables; otherwise iptables in
//! Omnia's chain. Omnia never runs it. The command is an argument list built from the parsed
//! address, the duration and a reason reduced to safe characters; `shell_text` quotes it for
//! copying.

use super::chain::{Family, CHAIN};
use crate::security_stack::Tool;
use serde::Serialize;
use std::net::IpAddr;

/// The tools a proposal may name, in order of preference.
const PREFERENCE: [&str; 5] = ["crowdsec", "fail2ban", "ufw", "firewalld", "nftables"];
/// The fallback tool id: iptables (or ip6tables) in `OMNIA-INPUT`.
pub const FALLBACK: &str = "iptables";
const REASON_MAX: usize = 80;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Proposal {
    pub tool: &'static str,
    pub argv: Vec<String>,
}

/// The reason inside a command: letters, digits, space and `._:/-` only, at most 80
/// characters, prefixed `omnia: `.
pub fn safe_reason(reason: &str) -> String {
    let kept: String = reason.chars().filter(|c| c.is_ascii_alphanumeric() || " ._:/-".contains(*c)).take(REASON_MAX).collect();
    let kept = kept.split_whitespace().collect::<Vec<_>>().join(" ");
    format!("omnia: {}", if kept.is_empty() { "blocked" } else { kept.as_str() })
}

fn strings(words: &[&str]) -> Vec<String> {
    words.iter().map(|w| w.to_string()).collect()
}

/// The proposal for `ip` with the host's `tools`.
pub fn build(tools: &[Tool], ip: IpAddr, hours: u32, reason: &str) -> Proposal {
    let tool = PREFERENCE.into_iter().find(|id| tools.iter().any(|t| t.id == *id && t.active)).unwrap_or(FALLBACK);
    let addr = ip.to_string();
    let duration = format!("{hours}h");
    let argv = match tool {
        "crowdsec" => strings(&["cscli", "decisions", "add", "--ip", &addr, "--duration", &duration, "--reason", &safe_reason(reason)]),
        // the jail decides which ports the ban covers: the admin picks it
        "fail2ban" => strings(&["fail2ban-client", "set", "<jail>", "banip", &addr]),
        "ufw" => strings(&["ufw", "insert", "1", "deny", "from", &addr]),
        "firewalld" => {
            let family = if ip.is_ipv4() { "ipv4" } else { "ipv6" };
            let rule = format!("--add-rich-rule=rule family=\"{family}\" source address=\"{addr}\" drop");
            vec!["firewall-cmd".into(), rule, format!("--timeout={duration}")]
        }
        "nftables" => {
            let selector = if ip.is_ipv4() { "ip" } else { "ip6" };
            strings(&["nft", "add", "rule", "inet", "filter", "input", selector, "saddr", &addr, "drop"])
        }
        _ => strings(&[Family::of(ip).program(), "-I", CHAIN, "-s", &addr, "-j", "DROP"]),
    };
    Proposal { tool, argv }
}

/// The argument list as one line to paste in a shell: words with anything but safe characters
/// are put in single quotes.
pub fn shell_text(argv: &[String]) -> String {
    argv.iter()
        .map(|word| {
            let plain = !word.is_empty() && word.chars().all(|c| c.is_ascii_alphanumeric() || "-_.:/=@%+,".contains(c));
            if plain {
                word.clone()
            } else {
                format!("'{}'", word.replace('\'', "'\\''"))
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tool(id: &'static str, active: bool) -> Tool {
        Tool { id, name: id, kind: "x", active, evidence: vec!["program x".into()] }
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn each_tool_gets_its_exact_command() {
        let cases = [
            ("crowdsec", "cscli decisions add --ip 203.0.113.9 --duration 24h --reason 'omnia: canary /.env'"),
            ("fail2ban", "fail2ban-client set '<jail>' banip 203.0.113.9"),
            ("ufw", "ufw insert 1 deny from 203.0.113.9"),
            ("firewalld", "firewall-cmd '--add-rich-rule=rule family=\"ipv4\" source address=\"203.0.113.9\" drop' --timeout=24h"),
            ("nftables", "nft add rule inet filter input ip saddr 203.0.113.9 drop"),
        ];
        for (id, expected) in cases {
            let p = build(&[tool(id, true)], ip("203.0.113.9"), 24, "canary /.env");
            assert_eq!((p.tool, shell_text(&p.argv)), (id, expected.to_string()));
        }
    }

    #[test]
    fn without_an_active_tool_the_proposal_is_omnias_chain() {
        let p = build(&[tool("crowdsec", false), tool("ufw", false)], ip("203.0.113.9"), 24, "x");
        assert_eq!((p.tool, shell_text(&p.argv)), (FALLBACK, "iptables -I OMNIA-INPUT -s 203.0.113.9 -j DROP".to_string()));
        let v6 = build(&[], ip("2001:db8::7"), 24, "x");
        assert_eq!(shell_text(&v6.argv), "ip6tables -I OMNIA-INPUT -s 2001:db8::7 -j DROP");
    }

    #[test]
    fn the_preferred_active_tool_wins() {
        let p = build(&[tool("ufw", true), tool("crowdsec", true), tool("fail2ban", true)], ip("203.0.113.9"), 4, "x");
        assert_eq!(p.tool, "crowdsec");
        assert!(p.argv.contains(&"4h".to_string()));
        let v6 = build(&[tool("firewalld", true)], ip("2001:db8::7"), 4, "x");
        assert!(v6.argv[1].contains("family=\"ipv6\""));
    }

    #[test]
    fn a_hostile_reason_cannot_escape_the_command() {
        let p = build(&[tool("crowdsec", true)], ip("203.0.113.9"), 24, "x'; rm -rf / #$(reboot)`id`\n\"");
        let reason = p.argv.last().unwrap();
        assert!(!reason.contains(['\'', ';', '$', '`', '"', '\n', '(', '#']), "{reason}");
        assert_eq!(safe_reason("   "), "omnia: blocked");
        assert_eq!(shell_text(&["a b".into(), "it's".into()]), "'a b' 'it'\\''s'");
    }
}
