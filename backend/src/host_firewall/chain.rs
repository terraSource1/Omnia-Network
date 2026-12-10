// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Omnia's own iptables chain (`own_chain` mode, ADR 0001 section 3). Omnia never writes a rule
//! into `INPUT` or `FORWARD`: its drop rules live in `OMNIA-INPUT` (`ip6tables` for IPv6), and
//! the only change to `INPUT` is ONE jump to that chain, added when it is missing. Inside the
//! chain a packet is either dropped (a blocked address) or returned to `INPUT`, so the host's
//! own firewall (ufw, firewalld, CrowdSec, ...) still decides about everything else.
//! Omnia Shield's protections of routed traffic use the twin chain `OMNIA-FORWARD`, with one jump
//! from `FORWARD`, under the same rules.
//! `omnia_backend_rust firewall clear` takes the jumps and the chains out again.
//!
//! Every program call goes through [`Runner`], so tests record the argument lists and nothing
//! runs. Arguments are built only from a parsed `IpAddr` and fixed words.

use std::net::IpAddr;
use std::process::Command;

/// The documented chain of Omnia's rules (both address families).
pub const CHAIN: &str = "OMNIA-INPUT";
/// Omnia Shield's chain for traffic routed through this host.
pub const FORWARD_CHAIN: &str = "OMNIA-FORWARD";
/// (host chain, Omnia's chain jumped from it)
pub const CHAINS: [(&str, &str); 2] = [("INPUT", CHAIN), ("FORWARD", FORWARD_CHAIN)];
/// Tests only (honoured when `threats::is_test_env`): the ip6tables program to run instead.
pub const IP6TABLES_ENV: &str = "OMNIA_IP6TABLES";
/// `firewall clear` removes at most this many jumps (one is expected; older copies are tolerated).
const MAX_JUMPS: usize = 8;

/// The program of an address family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    V4,
    V6,
}

impl Family {
    pub fn of(ip: IpAddr) -> Self {
        if ip.is_ipv4() {
            Self::V4
        } else {
            Self::V6
        }
    }

    pub fn program(self) -> &'static str {
        match self {
            Self::V4 => "iptables",
            Self::V6 => "ip6tables",
        }
    }
}

/// What a program call answered: whether it succeeded, and its error text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ran {
    pub ok: bool,
    pub error: String,
}

/// Runs one firewall program with an argument list (never a shell). Blocking.
pub trait Runner: Send + Sync {
    fn run(&self, family: Family, args: &[String]) -> Ran;
}

/// The real programs (`iptables`, `ip6tables`); in test runs `OMNIA_IPTABLES` and
/// `OMNIA_IP6TABLES` may name fakes.
pub struct SystemRunner;

impl Runner for SystemRunner {
    fn run(&self, family: Family, args: &[String]) -> Ran {
        let env = match family {
            Family::V4 => super::IPTABLES_ENV,
            Family::V6 => IP6TABLES_ENV,
        };
        let program = crate::threats::is_test_env()
            .then(|| std::env::var(env).ok())
            .flatten()
            .filter(|p| !p.is_empty())
            .unwrap_or_else(|| family.program().into());
        // `-w`: wait for the xtables lock instead of failing when another tool holds it
        match Command::new(program).arg("-w").args(args).output() {
            Ok(o) if o.status.success() => Ran { ok: true, error: String::new() },
            Ok(o) => Ran { ok: false, error: String::from_utf8_lossy(&o.stderr).trim().to_string() },
            Err(e) => Ran { ok: false, error: format!("{} not run: {e}", family.program()) },
        }
    }
}

fn args(words: &[&str]) -> Vec<String> {
    words.iter().map(|w| w.to_string()).collect()
}

/// `<op> OMNIA-INPUT -s <ip> -j DROP`; `op` is `-C`, `-I` or `-D`.
pub fn drop_rule(op: &str, ip: IpAddr) -> Vec<String> {
    args(&[op, CHAIN, "-s", &ip.to_string(), "-j", "DROP"])
}

/// The jump from `INPUT` to the chain: `-C` checks it, `-I INPUT 1` adds it, `-D` removes it.
pub fn jump(op: &str) -> Vec<String> {
    jump_to(op, "INPUT", CHAIN)
}

fn jump_to(op: &str, from: &str, to: &str) -> Vec<String> {
    match op {
        "-I" => args(&["-I", from, "1", "-j", to]),
        _ => args(&[op, from, "-j", to]),
    }
}

/// Creates `OMNIA-INPUT` and its one jump when they are missing.
pub fn ensure_chain(runner: &dyn Runner, family: Family) -> Result<(), String> {
    ensure_own_chain(runner, family, "INPUT")
}

/// Creates Omnia's chain of `host_chain` (`INPUT` or `FORWARD`) and its one jump when missing.
pub fn ensure_own_chain(runner: &dyn Runner, family: Family, host_chain: &str) -> Result<(), String> {
    let Some((from, own)) = CHAINS.into_iter().find(|(from, _)| *from == host_chain) else {
        return Err(format!("no Omnia chain for {host_chain}"));
    };
    if !runner.run(family, &args(&["-n", "-L", own])).ok {
        let created = runner.run(family, &args(&["-N", own]));
        if !created.ok {
            return Err(format!("{} -N {own} failed: {}", family.program(), created.error));
        }
    }
    if !runner.run(family, &jump_to("-C", from, own)).ok {
        let added = runner.run(family, &jump_to("-I", from, own));
        if !added.ok {
            return Err(format!("{} jump to {own} not added: {}", family.program(), added.error));
        }
    }
    Ok(())
}

/// Omnia's chain for a host chain name; None for anything but `INPUT` and `FORWARD`.
pub fn own_chain_of(host_chain: &str) -> Option<&'static str> {
    CHAINS.into_iter().find(|(from, _)| *from == host_chain).map(|(_, own)| own)
}

/// Puts the drop rule of `ip` in the chain (check first: never twice).
pub fn add_drop(runner: &dyn Runner, ip: IpAddr) -> Result<(), String> {
    let family = Family::of(ip);
    ensure_chain(runner, family)?;
    if runner.run(family, &drop_rule("-C", ip)).ok {
        return Ok(());
    }
    let added = runner.run(family, &drop_rule("-I", ip));
    if added.ok {
        Ok(())
    } else {
        Err(format!("{} rule for {ip} not added: {}", family.program(), added.error))
    }
}

/// Takes the drop rule of `ip` out of the chain; a rule already gone is fine.
pub fn remove_drop(runner: &dyn Runner, ip: IpAddr) {
    let _ = runner.run(Family::of(ip), &drop_rule("-D", ip));
}

/// `firewall clear`: per family and chain the jump(s), then the chain's rules, then the chain.
/// Returns a line per family and chain.
pub fn clear(runner: &dyn Runner) -> Vec<String> {
    let mut lines = Vec::new();
    for family in [Family::V4, Family::V6] {
        for (from, own) in CHAINS {
            let mut jumps = 0;
            while jumps < MAX_JUMPS && runner.run(family, &jump_to("-D", from, own)).ok {
                jumps += 1;
            }
            let flushed = runner.run(family, &args(&["-F", own])).ok;
            let deleted = runner.run(family, &args(&["-X", own])).ok;
            lines.push(format!("{}: {jumps} jump(s) from {from} removed, chain {own} {}", family.program(), if flushed && deleted { "removed" } else { "not present" }));
        }
    }
    lines
}

#[cfg(test)]
pub mod testing {
    use super::*;
    use std::sync::Mutex;

    /// Records every call; checks (`-C`, `-L`) answer `present`, every other call succeeds.
    #[derive(Default)]
    pub struct Recorder {
        pub calls: Mutex<Vec<(Family, Vec<String>)>>,
        pub present: bool,
    }

    impl Recorder {
        pub fn lines(&self) -> Vec<String> {
            self.calls.lock().unwrap().iter().map(|(f, a)| format!("{} {}", f.program(), a.join(" "))).collect()
        }
    }

    impl Runner for Recorder {
        fn run(&self, family: Family, args: &[String]) -> Ran {
            self.calls.lock().unwrap().push((family, args.to_vec()));
            let check = matches!(args.first().map(String::as_str), Some("-C" | "-n"));
            Ran { ok: !check || self.present, error: String::new() }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::Recorder;
    use super::*;

    #[test]
    fn a_fresh_firewall_gets_the_chain_one_jump_and_the_rule() {
        let r = Recorder::default();
        add_drop(&r, "203.0.113.9".parse().unwrap()).unwrap();
        assert_eq!(
            r.lines(),
            [
                "iptables -n -L OMNIA-INPUT",
                "iptables -N OMNIA-INPUT",
                "iptables -C INPUT -j OMNIA-INPUT",
                "iptables -I INPUT 1 -j OMNIA-INPUT",
                "iptables -C OMNIA-INPUT -s 203.0.113.9 -j DROP",
                "iptables -I OMNIA-INPUT -s 203.0.113.9 -j DROP",
            ]
        );
    }

    #[test]
    fn an_existing_chain_and_rule_are_left_alone_and_ipv6_uses_ip6tables() {
        let r = Recorder { present: true, ..Default::default() };
        add_drop(&r, "2001:db8::7".parse().unwrap()).unwrap();
        assert_eq!(r.lines(), ["ip6tables -n -L OMNIA-INPUT", "ip6tables -C INPUT -j OMNIA-INPUT", "ip6tables -C OMNIA-INPUT -s 2001:db8::7 -j DROP"]);
    }

    #[test]
    fn no_rule_ever_goes_into_input_or_forward_except_the_jump() {
        let r = Recorder::default();
        add_drop(&r, "203.0.113.9".parse().unwrap()).unwrap();
        remove_drop(&r, "203.0.113.9".parse().unwrap());
        clear(&r);
        for (_, a) in r.calls.lock().unwrap().iter() {
            match a.get(1).map(String::as_str) {
                Some("INPUT") => assert_eq!(a.last().map(String::as_str), Some(CHAIN), "only the jump touches INPUT: {a:?}"),
                Some("FORWARD") => assert_eq!(a.last().map(String::as_str), Some(FORWARD_CHAIN), "only the jump touches FORWARD: {a:?}"),
                _ => {}
            }
        }
    }

    #[test]
    fn clear_removes_the_jump_the_rules_and_the_chain_of_both_families() {
        let r = Recorder::default();
        let lines = clear(&r);
        assert_eq!(lines.len(), 4);
        let calls = r.lines();
        assert!(calls.contains(&"iptables -D INPUT -j OMNIA-INPUT".to_string()));
        assert!(calls.contains(&"iptables -F OMNIA-INPUT".to_string()));
        assert!(calls.contains(&"iptables -X OMNIA-INPUT".to_string()));
        assert!(calls.contains(&"ip6tables -X OMNIA-INPUT".to_string()));
        assert!(calls.contains(&"iptables -D FORWARD -j OMNIA-FORWARD".to_string()) && calls.contains(&"ip6tables -X OMNIA-FORWARD".to_string()));
        assert_eq!(calls.iter().filter(|c| c.starts_with("iptables -D INPUT")).count(), MAX_JUMPS, "stops after the cap");
    }
}
