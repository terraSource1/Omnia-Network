// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Pure parts of the Windows (netsh advfirewall) and macOS (pf) backends: argument lists,
//! anchor text and output checks. Nothing here runs a program, so every system's firewall
//! language is tested on Linux too. Values reach an argument only after they were parsed as an
//! IPv4 address, an IPv4 network, a port number or the protocol enum.

use crate::shield::rules::{complement_ranges, Net, Proto};
use std::net::Ipv4Addr;

/// The pf anchor the owner loads once (README-firewall.md) and the table a quarantine fills.
pub const PF_ANCHOR: &str = "omnia";
pub const PF_TABLE: &str = "omnia_quarantine";
/// The directions of a Windows quarantine: like the Linux `INPUT` drop, which also drops the
/// device's replies, no traffic between this host and the device in either direction.
pub const NETSH_DIRS: [&str; 2] = ["in", "out"];

fn strings(args: &[&str]) -> Vec<String> {
    args.iter().map(|a| a.to_string()).collect()
}

/// The fixed name of the Windows quarantine rules of `ip` (both directions share it).
pub fn netsh_quarantine_name(ip: Ipv4Addr) -> String {
    format!("Omnia quarantine {ip}")
}

/// `netsh advfirewall firewall show|add|delete rule ...` for one direction of a quarantine.
pub fn netsh_quarantine(op: &str, ip: Ipv4Addr, dir: &str) -> Vec<String> {
    let name = format!("name={}", netsh_quarantine_name(ip));
    let dir = format!("dir={dir}");
    let mut args = strings(&["advfirewall", "firewall", op, "rule", &name, &dir]);
    if op == "add" {
        args.extend([format!("remoteip={ip}"), "action=block".into(), "enable=yes".into()]);
    }
    args
}

/// Whether a `show rule name=...` answer lists the rule. The text is in the system's language,
/// but the rule name is printed as it was given ("No rules match" never contains it).
pub fn netsh_lists(stdout: &str, name: &str) -> bool {
    stdout.lines().any(|line| line.trim_end().ends_with(name))
}

/// `whoami /groups /fo csv /nh` of an elevated process lists the High (S-1-16-12288) or
/// System (S-1-16-16384) mandatory level; a standard user cannot change the firewall.
pub fn windows_elevated(whoami_groups: &str) -> bool {
    whoami_groups.contains("S-1-16-12288") || whoami_groups.contains("S-1-16-16384")
}

/// `pfctl -a omnia -t omnia_quarantine -T add|delete|show [ip]`.
pub fn pf_quarantine(op: &str, ip: Option<Ipv4Addr>) -> Vec<String> {
    let mut args = strings(&["-a", PF_ANCHOR, "-t", PF_TABLE, "-T", op]);
    args.extend(ip.map(|ip| ip.to_string()));
    args
}

/// Whether `-T show` lists `ip` (one address per line).
pub fn pf_lists(stdout: &str, ip: Ipv4Addr) -> bool {
    let ip = ip.to_string();
    stdout.lines().any(|line| line.trim() == ip)
}

/// `pfctl -k <ip>` and `pfctl -k 0.0.0.0/0 -k <ip>`: pf only checks new connections against the
/// table, so the device's open connections end here (the Linux drop stops them at once too).
pub fn pf_kill_states(ip: Ipv4Addr) -> [Vec<String>; 2] {
    let ip = ip.to_string();
    [strings(&["-k", &ip]), strings(&["-k", "0.0.0.0/0", "-k", &ip])]
}

/// The probe's reading of `pfctl -s info`, `pfctl -s rules` and `pfctl -a omnia -s rules`:
/// pf enabled, the main ruleset hooks `omnia` and `omnia/*`, the anchor blocks the table.
pub fn pf_ready(info: &str, main_rules: &str, anchor_rules: &str) -> bool {
    let enabled = info.lines().any(|l| l.trim_start().starts_with("Status: Enabled"));
    let hooked = |name: &str| main_rules.lines().any(|l| l.trim_start().starts_with(&format!("anchor \"{name}\"")));
    enabled && hooked(PF_ANCHOR) && hooked(&format!("{PF_ANCHOR}/*")) && anchor_rules.contains(&format!("<{PF_TABLE}>"))
}

/// One iptables rule of `shield::rules::host_rules`, read back and validated again.
#[derive(Debug, Clone, PartialEq)]
pub struct ShieldRule {
    pub id: u64,
    pub dest: Option<Ipv4Addr>,
    pub source: Option<Net>,
    pub proto: Proto,
    pub port: u16,
    pub accept: bool,
}

/// Reads `[-d ip] [-s net] -p tcp|udp --dport N -m comment --comment omnia-shield-ID -j DROP|ACCEPT`.
/// Anything else is refused (None): only this exact shape is ever translated.
pub fn parse_shield_rule(args: &[String]) -> Option<ShieldRule> {
    let (mut id, mut dest, mut source, mut proto, mut port, mut accept) = (None, None, None, None, None, None);
    let mut it = args.iter().map(String::as_str);
    while let Some(flag) = it.next() {
        let value = it.next()?;
        match flag {
            "-d" => dest = Some(value.parse::<Ipv4Addr>().ok()?),
            "-s" => source = Some(Net::parse(value)?),
            "-p" => proto = Some(Proto::parse(value)?),
            "--dport" => port = Some(value.parse::<u16>().ok().filter(|p| *p > 0)?),
            "-m" if value == "comment" => {}
            "--comment" => id = Some(value.strip_prefix("omnia-shield-")?.parse::<u64>().ok()?),
            "-j" => {
                accept = Some(match value {
                    "ACCEPT" => true,
                    "DROP" => false,
                    _ => return None,
                })
            }
            _ => return None,
        }
    }
    Some(ShieldRule { id: id?, dest, source, proto: proto?, port: port?, accept: accept? })
}

/// One port of a protection: the DROP and the sources its ACCEPTs let through.
#[derive(Debug, Clone, PartialEq)]
pub struct ShieldPort {
    pub dest: Option<Ipv4Addr>,
    pub proto: Proto,
    pub port: u16,
    pub allowed: Vec<Net>,
}

/// The rules of one protection grouped per port; None when a rule is unreadable, the rules
/// belong to more than one protection, or an ACCEPT has no DROP of its port.
pub fn group_shield_rules(rules: &[Vec<String>]) -> Option<(u64, Vec<ShieldPort>)> {
    let parsed: Vec<ShieldRule> = rules.iter().map(|r| parse_shield_rule(r)).collect::<Option<_>>()?;
    let id = parsed.first()?.id;
    let mut ports: Vec<ShieldPort> = Vec::new();
    for rule in &parsed {
        // host_rules gives every ACCEPT a source and no DROP one: any other shape is refused
        if rule.id != id || rule.accept != rule.source.is_some() {
            return None;
        }
        let same = |p: &ShieldPort| p.dest == rule.dest && p.proto == rule.proto && p.port == rule.port;
        match (rule.accept, ports.iter_mut().find(|p| same(p))) {
            (false, None) => ports.push(ShieldPort { dest: rule.dest, proto: rule.proto, port: rule.port, allowed: Vec::new() }),
            (false, Some(_)) => {}
            (true, Some(p)) => p.allowed.extend(rule.source),
            (true, None) => return None,
        }

    }
    Some((id, ports))
}

/// The Windows rule of one port: (name, `add` arguments), or None when the allowed sources
/// cover every address (nothing left to block). Windows block rules win over allow rules, so
/// "only these sources" is a block of every other address.
pub fn netsh_shield_rule(id: u64, port: &ShieldPort) -> Option<(String, Vec<String>)> {
    let remote = if port.allowed.is_empty() { "any".to_string() } else { complement_ranges(&port.allowed).join(",") };
    if remote.is_empty() {
        return None;
    }
    let proto = port.proto.as_str().to_uppercase();
    let name = format!("Omnia shield {id} {proto} {}", port.port);
    let args = vec![
        "advfirewall".into(),
        "firewall".into(),
        "add".into(),
        "rule".into(),
        format!("name={name}"),
        "dir=in".into(),
        "action=block".into(),
        format!("protocol={proto}"),
        format!("localport={}", port.port),
        format!("remoteip={remote}"),
        "enable=yes".into(),
    ];
    Some((name, args))
}

/// `netsh advfirewall firewall show|delete rule name=<name>`.
pub fn netsh_by_name(op: &str, name: &str) -> Vec<String> {
    strings(&["advfirewall", "firewall", op, "rule", &format!("name={name}")])
}

/// The pf sub-anchor of a protection (hooked by `anchor "omnia/*"` in pf.conf).
pub fn pf_shield_anchor(id: u64) -> String {
    format!("{PF_ANCHOR}/shield-{id}")
}

/// The pf ruleset of a protection: per port the allowed sources first, then the block (`quick`:
/// the first match wins, like the ACCEPTs `-I` puts above the DROP). `self` is this host
/// (the INPUT chain); a device address filters the traffic routed through this host.
pub fn pf_shield_ruleset(ports: &[ShieldPort]) -> String {
    let mut lines = Vec::new();
    for p in ports {
        let to = p.dest.map(|ip| ip.to_string()).unwrap_or_else(|| "self".into());
        let proto = p.proto.as_str();
        for net in &p.allowed {
            lines.push(format!("pass in quick proto {proto} from {net} to {to} port {}", p.port));
        }
        lines.push(format!("block drop in quick proto {proto} from any to {to} port {}", p.port));
    }
    lines.push(String::new());
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(args: &[&str]) -> Vec<String> {
        strings(args)
    }

    #[test]
    fn netsh_quarantine_holds_only_the_address() {
        let ip: Ipv4Addr = "203.0.113.9".parse().unwrap();
        assert_eq!(
            netsh_quarantine("add", ip, "in"),
            s(&["advfirewall", "firewall", "add", "rule", "name=Omnia quarantine 203.0.113.9", "dir=in", "remoteip=203.0.113.9", "action=block", "enable=yes"])
        );
        assert_eq!(netsh_quarantine("delete", ip, "out"), s(&["advfirewall", "firewall", "delete", "rule", "name=Omnia quarantine 203.0.113.9", "dir=out"]));
        assert_eq!(netsh_quarantine("show", ip, "in")[2], "show");
    }

    #[test]
    fn netsh_show_is_read_by_the_rule_name() {
        let name = netsh_quarantine_name("203.0.113.9".parse().unwrap());
        let listed = "\r\nRule Name:                            Omnia quarantine 203.0.113.9\r\n------------------\r\nEnabled:  Yes\r\n";
        assert!(netsh_lists(listed, &name));
        assert!(netsh_lists("Regelname:      Omnia quarantine 203.0.113.9\n", &name));
        assert!(!netsh_lists("No rules match the specified criteria.\r\n", &name));
        assert!(!netsh_lists("Rule Name:   Omnia quarantine 203.0.113.99\n", &name));
    }

    #[test]
    fn elevation_is_read_from_the_mandatory_level() {
        assert!(windows_elevated("\"Mandatory Label\\High Mandatory Level\",\"Label\",\"S-1-16-12288\",\"\""));
        assert!(windows_elevated("\"Mandatory Label\\System Mandatory Level\",\"Label\",\"S-1-16-16384\",\"\""));
        assert!(!windows_elevated("\"Mandatory Label\\Medium Mandatory Level\",\"Label\",\"S-1-16-8192\",\"\""));
    }

    #[test]
    fn pf_table_commands_and_show() {
        let ip: Ipv4Addr = "198.51.100.4".parse().unwrap();
        assert_eq!(pf_quarantine("add", Some(ip)), s(&["-a", "omnia", "-t", "omnia_quarantine", "-T", "add", "198.51.100.4"]));
        assert_eq!(pf_quarantine("show", None), s(&["-a", "omnia", "-t", "omnia_quarantine", "-T", "show"]));
        assert!(pf_lists("   10.0.0.1\n   198.51.100.4\n", ip));
        assert!(!pf_lists("   198.51.100.40\n", ip));
        assert_eq!(pf_kill_states(ip)[1], s(&["-k", "0.0.0.0/0", "-k", "198.51.100.4"]));
    }

    #[test]
    fn pf_probe_needs_pf_enabled_and_the_anchor_hooked_and_loaded() {
        let info = "Status: Enabled for 0 days 01:02:03           Debug: Urgent\n";
        let main = "scrub-anchor \"com.apple/*\" all fragment reassemble\nanchor \"com.apple/*\" all\nanchor \"omnia\" all\nanchor \"omnia/*\" all\n";
        let anchor = "block drop in quick from <omnia_quarantine> to any\n";
        assert!(pf_ready(info, main, anchor));
        assert!(!pf_ready("Status: Disabled\n", main, anchor));
        assert!(!pf_ready(info, "anchor \"com.apple/*\" all\n", anchor));
        assert!(!pf_ready(info, "anchor \"omnia\" all\n", anchor), "omnia/* is needed for Shield");
        assert!(!pf_ready(info, main, ""));
    }

    fn shield_rules() -> Vec<Vec<String>> {
        let tail = ["-p", "tcp", "--dport", "445", "-m", "comment", "--comment", "omnia-shield-7"];
        let rule = |head: &[&str], target: &str| {
            let mut r = s(head);
            r.extend(s(&tail));
            r.extend(s(&["-j", target]));
            r
        };
        vec![rule(&["-d", "10.0.0.5"], "DROP"), rule(&["-d", "10.0.0.5", "-s", "10.0.1.0/24"], "ACCEPT"), rule(&["-d", "10.0.0.5", "-s", "192.168.5.9"], "ACCEPT")]
    }

    #[test]
    fn shield_rules_are_read_back_and_anything_else_is_refused() {
        let (id, ports) = group_shield_rules(&shield_rules()).unwrap();
        assert_eq!(id, 7);
        assert_eq!(ports.len(), 1);
        assert_eq!(ports[0].allowed.iter().map(Net::to_string).collect::<Vec<_>>(), ["10.0.1.0/24", "192.168.5.9"]);
        assert_eq!(ports[0].dest, Some("10.0.0.5".parse().unwrap()));
        let mut odd = shield_rules();
        odd[0].push("--to-destination".into());
        assert!(group_shield_rules(&odd).is_none());
        let mut shell = shield_rules();
        shell[1][3] = "10.0.1.0/24;reboot".into();
        assert!(group_shield_rules(&shell).is_none());
        let mut other = shield_rules();
        other[2][10] = "omnia-shield-8".into();
        assert!(group_shield_rules(&other).is_none());
        assert!(group_shield_rules(&shield_rules()[1..]).is_none(), "an ACCEPT without its DROP");
        assert!(group_shield_rules(&[]).is_none());
    }

    #[test]
    fn windows_shield_blocks_everyone_but_the_allowed_sources() {
        let (id, ports) = group_shield_rules(&shield_rules()).unwrap();
        let (name, args) = netsh_shield_rule(id, &ports[0]).unwrap();
        assert_eq!(name, "Omnia shield 7 TCP 445");
        assert!(args.contains(&"remoteip=0.0.0.0-10.0.0.255,10.0.2.0-192.168.5.8,192.168.5.10-255.255.255.255".to_string()));
        assert!(args.contains(&"localport=445".to_string()) && args.contains(&"dir=in".to_string()));
        let closed = ShieldPort { dest: None, proto: Proto::Udp, port: 161, allowed: Vec::new() };
        assert!(netsh_shield_rule(1, &closed).unwrap().1.contains(&"remoteip=any".to_string()));
        assert_eq!(netsh_by_name("delete", &name), s(&["advfirewall", "firewall", "delete", "rule", "name=Omnia shield 7 TCP 445"]));
    }

    #[test]
    fn pf_shield_passes_the_allowed_sources_before_the_block() {
        let (id, ports) = group_shield_rules(&shield_rules()).unwrap();
        assert_eq!(pf_shield_anchor(id), "omnia/shield-7");
        assert_eq!(
            pf_shield_ruleset(&ports),
            "pass in quick proto tcp from 10.0.1.0/24 to 10.0.0.5 port 445\n\
             pass in quick proto tcp from 192.168.5.9 to 10.0.0.5 port 445\n\
             block drop in quick proto tcp from any to 10.0.0.5 port 445\n"
        );
        let own = ShieldPort { dest: None, proto: Proto::Udp, port: 161, allowed: Vec::new() };
        assert_eq!(pf_shield_ruleset(&[own]), "block drop in quick proto udp from any to self port 161\n");
    }
}
