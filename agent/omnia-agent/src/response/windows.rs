// SPDX-License-Identifier: AGPL-3.0-only
#![cfg_attr(not(windows), allow(dead_code))]
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Windows Firewall backend: one rule per blocked address, named `Omnia agent block <ip>`
//! (`netsh advfirewall firewall add rule name=... dir=in action=block remoteip=...`). The name
//! prefix is the only thing that identifies Omnia's rules: other rules are never listed, changed
//! or deleted. The firewall is never switched on or off: when every profile is off, nothing changes
//! (`firewall_off`). A rule has no timeout, so the agent deletes it when its block expires (the
//! reconcile at each run); a rule outlives the agent only while the agent is stopped.
//! The parsers below are platform independent and tested on every OS; the commands are Windows only.

use std::net::IpAddr;

pub const RULE_PREFIX: &str = "Omnia agent block ";

/// The rule name of the block of `ip`.
pub fn rule_name(ip: IpAddr) -> String {
    format!("{RULE_PREFIX}{ip}")
}

/// The address of an Omnia rule name; None for any other name (also a name with the prefix and
/// something that is not a single address).
pub fn ip_of_rule(name: &str) -> Option<IpAddr> {
    name.strip_prefix(RULE_PREFIX)?.parse().ok()
}

/// The addresses of the Omnia rules in the names printed one per line.
pub fn rule_ips(text: &str) -> Vec<IpAddr> {
    text.lines().filter_map(|line| ip_of_rule(line.trim())).collect()
}

/// `profile True` lines of `Get-NetFirewallProfile`: the firewall is on when one profile is enabled.
pub fn firewall_on(text: &str) -> bool {
    text.lines().any(|line| line.trim() == "profile True")
}

#[cfg(windows)]
mod backend {
    use super::{firewall_on, rule_ips, rule_name};
    use crate::collect::cmd;
    use crate::response::{Fail, Firewall};
    use std::net::IpAddr;
    use std::time::Duration;

    const TIMEOUT: Duration = Duration::from_secs(30);
    /// Fixed scripts with no double quote (see posture_windows: the command line is not escaped).
    const PROFILE_SCRIPT: &str = "Get-NetFirewallProfile | ForEach-Object { 'profile ' + $_.Enabled }";
    const RULES_SCRIPT: &str = "Get-NetFirewallRule -DisplayName 'Omnia agent block *' -ErrorAction SilentlyContinue | ForEach-Object { $_.DisplayName }";

    fn powershell(script: &str) -> Option<String> {
        let exe = cmd::system32(r"WindowsPowerShell\v1.0\powershell.exe");
        cmd::run_checked(&exe, &["-NoProfile", "-NonInteractive", "-Command", script], TIMEOUT).ok().filter(|o| o.code == Some(0)).map(|o| o.stdout)
    }

    fn netsh(args: &[&str]) -> Result<(), Fail> {
        let exe = cmd::system32("netsh.exe");
        cmd::run_checked(&exe, args, TIMEOUT).ok().filter(|o| o.code == Some(0)).map(|_| ()).ok_or(Fail::Apply)
    }

    pub struct Netsh;

    impl Firewall for Netsh {
        fn method(&self) -> &'static str {
            "windows_firewall"
        }

        fn ready(&mut self) -> Result<(), Fail> {
            let text = powershell(PROFILE_SCRIPT).ok_or(Fail::Apply)?;
            if firewall_on(&text) {
                Ok(())
            } else {
                Err(Fail::FirewallOff)
            }
        }

        fn list_own(&mut self) -> Result<Vec<IpAddr>, Fail> {
            powershell(RULES_SCRIPT).map(|text| rule_ips(&text)).ok_or(Fail::Apply)
        }

        fn add(&mut self, ip: IpAddr, _seconds: u64) -> Result<(), Fail> {
            let name = format!("name={}", rule_name(ip)); // one argument: Rust quotes it, netsh takes "name=..." whole
            let remote = format!("remoteip={ip}");
            netsh(&["advfirewall", "firewall", "add", "rule", name.as_str(), "dir=in", "action=block", remote.as_str()])
        }

        fn remove(&mut self, ip: IpAddr) -> Result<(), Fail> {
            let name = format!("name={}", rule_name(ip)); // one argument: Rust quotes it, netsh takes "name=..." whole
            netsh(&["advfirewall", "firewall", "delete", "rule", name.as_str()])
        }
    }

    /// Deletes every Omnia rule (the uninstall): only names with the prefix.
    pub fn remove_all() -> Result<(), Fail> {
        let mut firewall = Netsh;
        // one rule that will not go does not keep the others in place
        let mut result = Ok(());
        for ip in firewall.list_own()? {
            result = result.and(firewall.remove(ip));
        }
        result
    }

}

#[cfg(windows)]
pub use backend::{remove_all, Netsh};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_rules_with_the_omnia_prefix_and_an_address_are_ours() {
        let ip: IpAddr = "203.0.113.9".parse().unwrap();
        assert_eq!(rule_name(ip), "Omnia agent block 203.0.113.9");
        assert_eq!(ip_of_rule("Omnia agent block 203.0.113.9"), Some(ip));
        assert_eq!(ip_of_rule("Omnia agent block 2001:db8::9"), Some("2001:db8::9".parse().unwrap()));
        for other in ["Block RDP from outside", "Omnia agent block", "Omnia agent block 10.0.0.0/8", "Omnia agent block x", "omnia agent block 203.0.113.9", "Omnia agent block 203.0.113.9 extra"] {
            assert_eq!(ip_of_rule(other), None, "{other}");
        }
        let listing = "Omnia agent block 203.0.113.9\r\nCore Networking - DNS\r\nOmnia agent block 2001:db8::9\r\n\r\n";
        assert_eq!(rule_ips(listing), vec![ip, "2001:db8::9".parse().unwrap()]);
    }

    #[test]
    fn the_firewall_counts_as_on_when_one_profile_is_enabled() {
        assert!(firewall_on("profile True\r\nprofile False\r\nprofile False\r\n"));
        assert!(!firewall_on("profile False\nprofile NotConfigured\n"), "every profile off: nothing is changed");
        assert!(!firewall_on(""));
    }
}
