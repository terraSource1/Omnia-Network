// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Rule packs of a protection (VP3), built only from validated values: the device's plain IPv4
//! address, IPv4/CIDR sources, port numbers and the protocol enum. Device names, banners, CVE or
//! feed text never reach a rule. The packs are text to copy (iptables, nftables, Windows Defender
//! Firewall PowerShell) plus a structured `generic` description the UI words in the user's
//! language; `host_rules` gives the iptables argument lists for this host's own firewall.

use serde_json::{json, Value};
use std::net::Ipv4Addr;

/// The most allowed sources one protection takes.
pub const MAX_SOURCES: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proto {
    Tcp,
    Udp,
}

impl Proto {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "tcp" => Some(Self::Tcp),
            "udp" => Some(Self::Udp),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }

    fn windows(self) -> &'static str {
        match self {
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
        }
    }
}

/// One IPv4 network: the address is the network address (host bits cleared).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Net {
    pub addr: Ipv4Addr,
    pub prefix: u8,
}

impl Net {
    /// `a.b.c.d` or `a.b.c.d/p` (p 1-32); host bits are cleared. `/0` (everyone) is refused,
    /// and so are `0.0.0.0`, broadcast, multicast and anything else (names, ranges, spaces inside).
    pub fn parse(raw: &str) -> Option<Self> {
        let raw = raw.trim();
        let (ip, prefix) = match raw.split_once('/') {
            Some((ip, p)) => (ip, p.parse::<u8>().ok().filter(|p| (1..=32).contains(p) && !raw.contains(' '))?),
            None => (raw, 32),
        };
        let ip: Ipv4Addr = ip.parse().ok()?;
        if ip.is_unspecified() || ip.is_broadcast() || ip.is_multicast() {
            return None;
        }
        let mask = u32::MAX << (32 - u32::from(prefix));
        Some(Self { addr: Ipv4Addr::from(u32::from(ip) & mask), prefix })
    }

    fn last(self) -> u32 {
        let host_bits = 32 - u32::from(self.prefix);
        if host_bits == 0 {
            u32::from(self.addr)
        } else {
            u32::from(self.addr) | (u32::MAX >> (32 - host_bits))
        }
    }
}

impl std::fmt::Display for Net {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.prefix == 32 {
            write!(f, "{}", self.addr)
        } else {
            write!(f, "{}/{}", self.addr, self.prefix)
        }
    }
}

/// The Admin's allowed sources, validated, de-duplicated and sorted; an error names the bad one.
pub fn parse_sources(raw: &[String]) -> Result<Vec<Net>, String> {
    if raw.len() > MAX_SOURCES {
        return Err("too_many_sources".into());
    }
    let mut nets = Vec::new();
    for item in raw {
        let net = Net::parse(item).ok_or_else(|| "invalid_source".to_string())?;
        if !nets.contains(&net) {
            nets.push(net);
        }
    }
    nets.sort();
    Ok(nets)
}

/// The device a protection is for: one plain, usable IPv4 address.
pub fn target_ip(raw: &str) -> Option<Ipv4Addr> {
    raw.trim().parse::<Ipv4Addr>().ok().filter(|ip| !ip.is_unspecified() && !ip.is_broadcast() && !ip.is_multicast() && !ip.is_loopback())
}

/// What the rules do: `restrict` lets only `sources` reach the ports, `block` lets nobody.
#[derive(Debug, Clone, PartialEq)]
pub struct Plan {
    pub id: i64,
    pub ip: Ipv4Addr,
    pub ports: Vec<(Proto, u16)>,
    pub sources: Vec<Net>,
    pub block: bool,
}

/// Where this host filters: `INPUT` when the device is this host, `FORWARD` when it is routed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Chain {
    Input,
    Forward,
}

impl Chain {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Input => "INPUT",
            Self::Forward => "FORWARD",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "INPUT" => Some(Self::Input),
            "FORWARD" => Some(Self::Forward),
            _ => None,
        }
    }
}

/// The iptables argument lists (without the `-I`/`-C`/`-D` operation and chain) in insertion
/// order: for each port the DROP first, then the ACCEPTs, so that with `-I` the ACCEPTs end up
/// above the DROP. Every rule carries the comment `omnia-shield-<id>`.
pub fn host_rules(plan: &Plan, chain: Chain) -> Vec<Vec<String>> {
    let mut rules = Vec::new();
    let comment = format!("omnia-shield-{}", plan.id);
    for (proto, port) in &plan.ports {
        let base = |source: Option<&Net>, target: &str| {
            let mut args: Vec<String> = Vec::new();
            if chain == Chain::Forward {
                args.extend(["-d".into(), plan.ip.to_string()]);
            }
            if let Some(net) = source {
                args.extend(["-s".into(), net.to_string()]);
            }
            args.extend(["-p".into(), proto.as_str().into(), "--dport".into(), port.to_string()]);
            args.extend(["-m".into(), "comment".into(), "--comment".into(), comment.clone(), "-j".into(), target.into()]);
            args
        };
        rules.push(base(None, "DROP"));
        if !plan.block {
            for net in &plan.sources {
                rules.push(base(Some(net), "ACCEPT"));
            }
        }
    }
    rules
}

fn iptables_text(plan: &Plan, chain: Chain) -> String {
    let rules = host_rules(plan, chain);
    let line = |op: &str, args: &[String]| format!("iptables {op} {} {}", chain.as_str(), args.join(" "));
    let mut out: Vec<String> = rules.iter().map(|r| line("-I", r)).collect();
    out.push(String::new());
    out.push("# remove:".into());
    out.extend(rules.iter().map(|r| format!("# {}", line("-D", r))));
    out.join("\n")
}

fn nft_set(sources: &[Net]) -> String {
    let items: Vec<String> = sources.iter().map(Net::to_string).collect();
    if items.len() == 1 {
        items[0].clone()
    } else {
        format!("{{ {} }}", items.join(", "))
    }
}

fn nftables_text(plan: &Plan) -> String {
    let table = format!("omnia_shield_{}", plan.id);
    let mut forward = Vec::new();
    let mut input = Vec::new();
    for (proto, port) in &plan.ports {
        let p = proto.as_str();
        if !plan.block {
            forward.push(format!("    ip daddr {} ip saddr {} {p} dport {port} accept", plan.ip, nft_set(&plan.sources)));
            input.push(format!("    ip saddr {} {p} dport {port} accept", nft_set(&plan.sources)));
        }
        forward.push(format!("    ip daddr {} {p} dport {port} drop", plan.ip));
        input.push(format!("    {p} dport {port} drop"));
    }
    format!(
        "# on a Linux router or firewall in front of {ip}:\ntable inet {table} {{\n  chain forward {{\n    type filter hook forward priority -10; policy accept;\n{}\n  }}\n}}\n\n\
         # on the device {ip} itself (Linux):\ntable inet {table} {{\n  chain input {{\n    type filter hook input priority -10; policy accept;\n{}\n  }}\n}}\n\n# remove: nft delete table inet {table}",
        forward.join("\n"),
        input.join("\n"),
        ip = plan.ip,
    )
}

/// Every IPv4 address outside `sources`, as `a-b` ranges (Windows block rules win over allow
/// rules, so "only these sources" is a block of everyone else).
pub(crate) fn complement_ranges(sources: &[Net]) -> Vec<String> {
    let mut ranges: Vec<(u32, u32)> = sources.iter().map(|n| (u32::from(n.addr), n.last())).collect();
    ranges.sort();
    let mut out = Vec::new();
    let mut next: u64 = 0;
    for (start, end) in ranges {
        if u64::from(start) > next {
            out.push((next as u32, start - 1));
        }
        next = next.max(u64::from(end) + 1);
    }
    if next <= u64::from(u32::MAX) {
        out.push((next as u32, u32::MAX));
    }
    out.into_iter().map(|(a, b)| format!("{}-{}", Ipv4Addr::from(a), Ipv4Addr::from(b))).collect()
}

fn windows_text(plan: &Plan) -> String {
    let remote = if plan.block { "Any".to_string() } else { complement_ranges(&plan.sources).join(",") };
    let mut lines = vec![format!("# on the Windows device {} itself (PowerShell as administrator):", plan.ip)];
    let mut names = Vec::new();
    for (proto, port) in &plan.ports {
        let name = format!("Omnia Shield {} {} {port}", plan.id, proto.windows());
        lines.push(format!(
            "New-NetFirewallRule -DisplayName \"{name}\" -Direction Inbound -Protocol {} -LocalPort {port} -RemoteAddress {remote} -Action Block -Profile Any",
            proto.windows()
        ));
        names.push(name);
    }
    lines.push(String::new());
    lines.push("# remove:".into());
    lines.extend(names.iter().map(|n| format!("# Remove-NetFirewallRule -DisplayName \"{n}\"")));
    lines.join("\n")
}

/// The packs stored in `rule_text` and shown to copy.
pub fn packs(plan: &Plan) -> Value {
    let ports: Vec<Value> = plan.ports.iter().map(|(p, port)| json!([p.as_str(), port])).collect();
    let sources: Vec<String> = plan.sources.iter().map(Net::to_string).collect();
    json!({
        "iptables_forward": iptables_text(plan, Chain::Forward),
        "iptables_input": iptables_text(plan, Chain::Input),
        "nftables": nftables_text(plan),
        "windows_powershell": windows_text(plan),
        "generic": {
            "action": if plan.block { "block" } else { "restrict" },
            "target": plan.ip.to_string(),
            "ports": ports,
            "allowed_sources": if plan.block { Vec::new() } else { sources },
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan(block: bool) -> Plan {
        Plan {
            id: 7,
            ip: Ipv4Addr::new(10, 0, 0, 5),
            ports: vec![(Proto::Tcp, 445)],
            sources: parse_sources(&["10.0.1.0/24".into(), "192.168.5.9".into()]).unwrap(),
            block,
        }
    }

    #[test]
    fn sources_are_plain_ipv4_networks_only() {
        assert_eq!(Net::parse("10.0.1.77/24").map(|n| n.to_string()), Some("10.0.1.0/24".into()));
        assert_eq!(Net::parse(" 192.168.5.9 ").map(|n| n.to_string()), Some("192.168.5.9".into()));
        assert_eq!(Net::parse("192.168.5.9/32").map(|n| n.to_string()), Some("192.168.5.9".into()));
        for bad in ["", "0.0.0.0/0", "10.0.0.0/0", "10.0.0.0/33", "0.0.0.0", "255.255.255.255", "224.0.0.1", "host.lan", "10.0.0.1-10.0.0.9",
            "10.0.0.1; rm -rf /", "10.0.0.0/ 8", "::1", "10.0.0.1 -j ACCEPT", "$(id)"]
        {
            assert_eq!(Net::parse(bad), None, "{bad}");
        }
        assert_eq!(parse_sources(&["10.0.0.1".into(), "10.0.0.1/32".into()]).unwrap().len(), 1);
        assert!(parse_sources(&["x".into()]).is_err());
        assert!(parse_sources(&vec!["10.0.0.1".to_string(); MAX_SOURCES + 1]).is_err());
        assert_eq!(target_ip("10.0.0.5"), Some(Ipv4Addr::new(10, 0, 0, 5)));
        for bad in ["127.0.0.1", "0.0.0.0", "10.0.0.0/24", "dev.lan", ""] {
            assert_eq!(target_ip(bad), None, "{bad}");
        }
    }

    #[test]
    fn host_rules_put_the_drop_below_the_accepts() {
        let rules: Vec<String> = host_rules(&plan(false), Chain::Forward).iter().map(|r| r.join(" ")).collect();
        assert_eq!(
            rules,
            [
                "-d 10.0.0.5 -p tcp --dport 445 -m comment --comment omnia-shield-7 -j DROP",
                "-d 10.0.0.5 -s 10.0.1.0/24 -p tcp --dport 445 -m comment --comment omnia-shield-7 -j ACCEPT",
                "-d 10.0.0.5 -s 192.168.5.9 -p tcp --dport 445 -m comment --comment omnia-shield-7 -j ACCEPT",
            ]
        );
        let input: Vec<String> = host_rules(&plan(true), Chain::Input).iter().map(|r| r.join(" ")).collect();
        assert_eq!(input, ["-p tcp --dport 445 -m comment --comment omnia-shield-7 -j DROP"]);
    }

    #[test]
    fn windows_blocks_everyone_outside_the_allowed_sources() {
        let ranges = complement_ranges(&plan(false).sources);
        assert_eq!(ranges, ["0.0.0.0-10.0.0.255", "10.0.2.0-192.168.5.8", "192.168.5.10-255.255.255.255"]);
        let text = packs(&plan(false))["windows_powershell"].as_str().unwrap().to_string();
        assert!(text.contains("-LocalPort 445 -RemoteAddress 0.0.0.0-10.0.0.255,10.0.2.0-192.168.5.8,192.168.5.10-255.255.255.255 -Action Block"));
        assert!(packs(&plan(true))["windows_powershell"].as_str().unwrap().contains("-RemoteAddress Any -Action Block"));
        let edge = complement_ranges(&[Net::parse("255.255.255.0/24").unwrap()]);
        assert_eq!(edge, ["0.0.0.0-255.255.254.255"]);
    }

    #[test]
    fn packs_hold_only_validated_values() {
        let p = packs(&plan(false));
        let nft = p["nftables"].as_str().unwrap();
        assert!(nft.contains("ip daddr 10.0.0.5 ip saddr { 10.0.1.0/24, 192.168.5.9 } tcp dport 445 accept"));
        assert!(nft.contains("nft delete table inet omnia_shield_7"));
        assert!(p["iptables_forward"].as_str().unwrap().starts_with("iptables -I FORWARD -d 10.0.0.5 -p tcp --dport 445"));
        assert_eq!(p["generic"]["allowed_sources"], json!(["10.0.1.0/24", "192.168.5.9"]));
        assert_eq!(packs(&plan(true))["generic"]["action"], "block");
    }
}
