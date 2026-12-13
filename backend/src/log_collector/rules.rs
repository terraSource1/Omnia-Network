// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The fixed detection rules, written as data: a rule gives an event its rule id and severity
//! and says whether it counts as a failed login. The only decision taken on logs is the
//! brute-force threat: `threshold` counted failures from one parsed IP address within
//! `window_minutes` (Admin settings) record a `LOG_BRUTE_FORCE` threat at HIGH severity. HIGH and
//! not CRITICAL on purpose: a log line can be forged by anyone who can write to the log, so it
//! must never start an Autopilot quarantine proposal; a person looks at the threat and decides.
//!
//! Text rules match a fixed application name and fixed substrings; the source address is used
//! only after it parses as an IP. Windows rules match the numeric event id the agent sends.

use super::store::{self, NewEvent, Origin};
use crate::context::AppContext;
use crate::endpoint_response;
use crate::server_msg::Msg;
use crate::threats::NewThreat;
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{LazyLock, Mutex};

pub const THREAT_TYPE: &str = "LOG_BRUTE_FORCE";
/// Successful logins: an address that logged in on an agent is never proposed for a block there
/// (`endpoint_response.rs`, 24 h).
pub const SSH_ACCEPTED: &str = "linux.ssh_accepted";
pub const WIN_LOGON_SUCCESS: &str = "win.logon_success";
pub const SUCCESS_RULE_IDS: [&str; 2] = [SSH_ACCEPTED, WIN_LOGON_SUCCESS];
const TRACKED_SOURCES: usize = 4096;
const MAX_USER_CHARS: usize = 64;

/// Syslog severities used by the rules.
pub const SEV_CRITICAL: u8 = 2;
pub const SEV_ERROR: u8 = 3;
pub const SEV_WARNING: u8 = 4;
pub const SEV_NOTICE: u8 = 5;

pub struct TextRule {
    pub id: &'static str,
    /// Application (syslog tag) names, compared without case.
    pub apps: &'static [&'static str],
    /// Every one must be in the message (case-sensitive, as the programs write them).
    pub needles: &'static [&'static str],
    pub failure: bool,
    pub severity: u8,
}

pub struct WindowsRule {
    pub id: &'static str,
    pub event_id: u32,
    pub failure: bool,
    pub severity: u8,
}

const SSHD: &[&str] = &["sshd", "sshd-session"];

/// First match wins.
pub const TEXT_RULES: &[TextRule] = &[
    TextRule { id: "linux.ssh_failed_password", apps: SSHD, needles: &["Failed password for"], failure: true, severity: SEV_WARNING },
    TextRule { id: "linux.ssh_invalid_user", apps: SSHD, needles: &["Invalid user "], failure: false, severity: SEV_NOTICE },
    TextRule { id: SSH_ACCEPTED, apps: SSHD, needles: &["Accepted "], failure: false, severity: SEV_NOTICE },
    TextRule { id: "linux.sudo_auth_failure", apps: &["sudo"], needles: &["authentication failure"], failure: true, severity: SEV_WARNING },
    TextRule { id: "linux.sudo_incorrect_password", apps: &["sudo"], needles: &["incorrect password attempt"], failure: false, severity: SEV_WARNING },
    TextRule { id: "linux.su_auth_failure", apps: &["su"], needles: &["authentication failure"], failure: true, severity: SEV_WARNING },
];

pub const WINDOWS_RULES: &[WindowsRule] = &[
    WindowsRule { id: "win.failed_logon", event_id: 4625, failure: true, severity: SEV_WARNING },
    WindowsRule { id: WIN_LOGON_SUCCESS, event_id: 4624, failure: false, severity: SEV_NOTICE },
    WindowsRule { id: "win.account_created", event_id: 4720, failure: false, severity: SEV_WARNING },
    WindowsRule { id: "win.added_to_group", event_id: 4732, failure: false, severity: SEV_ERROR },
    WindowsRule { id: "win.log_cleared", event_id: 1102, failure: false, severity: SEV_CRITICAL },
    WindowsRule { id: "win.service_installed", event_id: 7045, failure: false, severity: SEV_WARNING },
];

pub const FIM_RULES: [&str; 5] = ["fim.baseline", "fim.added", "fim.changed", "fim.removed", "fim.truncated"];

/// Every fixed rule id (the UI filter and its translations `logs.rule.<id>`).
pub fn all_rule_ids() -> Vec<&'static str> {
    TEXT_RULES.iter().map(|r| r.id).chain(WINDOWS_RULES.iter().map(|r| r.id)).chain(FIM_RULES).collect()
}

#[derive(Debug, Clone, PartialEq)]
pub struct Matched {
    pub rule_id: &'static str,
    pub failure: bool,
    pub severity: u8,
}

pub fn match_text(app: &str, message: &str) -> Option<Matched> {
    TEXT_RULES
        .iter()
        .find(|r| r.apps.iter().any(|a| a.eq_ignore_ascii_case(app)) && r.needles.iter().all(|n| message.contains(n)))
        .map(|r| Matched { rule_id: r.id, failure: r.failure, severity: r.severity })
}

pub fn match_windows(event_id: u32) -> Option<Matched> {
    WINDOWS_RULES.iter().find(|r| r.event_id == event_id).map(|r| Matched { rule_id: r.id, failure: r.failure, severity: r.severity })
}

fn word_after<'a>(message: &'a str, marker: &str) -> Option<&'a str> {
    let start = message.find(marker)? + marker.len();
    let rest = &message[start..];
    let end = rest.find(|c: char| c.is_whitespace() || c == ';').unwrap_or(rest.len());
    Some(&rest[..end]).filter(|w| !w.is_empty())
}

/// sshd ends its line with ` from <ip> port <n>` (optionally ` ssh2`). The user name comes
/// earlier and is attacker data ("x from 1.2.3.4 port 22"), so only the last ` from ` counts and
/// the line must end right after the port.
fn sshd_source(message: &str) -> Option<&str> {
    let tail = &message[message.rfind(" from ")? + " from ".len()..];
    let (ip, rest) = tail.split_once(" port ")?;
    // a successful login ends with the key's fingerprint after a colon: "... port 22 ssh2: RSA SHA256:..."
    let rest = if message.starts_with("Accepted ") { rest.split_once(": ").map_or(rest, |(port, _)| port) } else { rest };
    let rest = rest.trim_end();
    let rest = rest.strip_suffix(" ssh2").unwrap_or(rest);
    (!rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit())).then_some(ip)
}

/// PAM writes `... rhost=<ip>  user=<name>`: the name is attacker data and comes last, so
/// `rhost=` is read only before ` user=`.
fn pam_source(message: &str) -> Option<&str> {
    let head = message.find(" user=").map_or(message, |end| &message[..end]);
    word_after(head, "rhost=")
}

/// The remote address of an sshd/sudo line, only if it parses (see `sshd_source`, `pam_source`).
pub fn source_ip_of(message: &str) -> Option<IpAddr> {
    sshd_source(message).or_else(|| pam_source(message)).and_then(|w| w.parse::<IpAddr>().ok()).map(|ip| ip.to_canonical())
}

/// The account a line names (display only).
pub fn user_of(message: &str) -> Option<String> {
    let user = word_after(message, "Failed password for invalid user ")
        .or_else(|| word_after(message, "Failed password for "))
        .or_else(|| word_after(message, "Invalid user "))
        .or_else(|| word_after(message, " user="))?;
    Some(super::clean(user, MAX_USER_CHARS)).filter(|u| !u.is_empty())
}

/// Brute-force thresholds reached by a single event (`accept`).
struct Tripped {
    ip: IpAddr,
    host: String,
    rule_id: String,
    threat: Option<usize>,
    proposal: Option<(i64, usize)>,
}

/// Failed logins per key, bounded (`TRACKED_SOURCES`, half in Lite).
pub struct BruteForce<K> {
    seen: Mutex<HashMap<K, VecDeque<f64>>>,
}

impl<K: std::hash::Hash + Eq + Copy> BruteForce<K> {
    fn new() -> Self {
        Self { seen: Mutex::new(HashMap::new()) }
    }

    /// Counts a failure; Some(count) when the threshold is reached (the count starts again).
    pub fn note(&self, key: K, now: f64, threshold: usize, window_secs: f64, lite: bool) -> Option<usize> {
        let cap = if lite { TRACKED_SOURCES / 2 } else { TRACKED_SOURCES };
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        if !seen.contains_key(&key) && seen.len() >= cap {
            seen.retain(|_, times| times.back().is_some_and(|t| now - t < window_secs));
            // still full: only the source seen longest ago goes, so a flood of new addresses
            // cannot wipe the counters of a real attack
            if seen.len() >= cap {
                let oldest = seen.iter().min_by(|a, b| a.1.back().unwrap_or(&0.0).total_cmp(b.1.back().unwrap_or(&0.0))).map(|(key, _)| *key);
                if let Some(oldest) = oldest {
                    seen.remove(&oldest);
                }
            }
        }
        let times = seen.entry(key).or_default();
        while times.front().is_some_and(|t| now - t >= window_secs) {
            times.pop_front();
        }
        times.push_back(now);
        while times.len() > threshold {
            times.pop_front();
        }
        if times.len() >= threshold {
            seen.remove(&key);
            return Some(threshold);
        }
        None
    }
}

pub static BRUTE_FORCE: LazyLock<BruteForce<IpAddr>> = LazyLock::new(BruteForce::new);
pub static BRUTE_FORCE_BY_AGENT: LazyLock<BruteForce<(i64, IpAddr)>> = LazyLock::new(BruteForce::new);

/// A source worth counting: not loopback, unspecified or multicast (a local line names no attacker).
fn countable(ip: IpAddr) -> bool {
    !(ip.is_loopback() || ip.is_unspecified() || ip.is_multicast())
}

async fn record_brute_force(ctx: &AppContext, ip: IpAddr, count: usize, minutes: i64, host: &str, rule_id: &str) {
    let threat = NewThreat {
        threat_type: THREAT_TYPE.into(),
        source_ip: ip.to_string(),
        details: format!("{count} failed logins from {ip} within {minutes} minutes in the logs of {host} ({rule_id})"),
        details_msg: Some(Msg::new("logs.brute_force").with("ip", ip.to_string()).with("count", count).with("minutes", minutes).with("host", host).with("rule", rule_id)),
        // a person decides: shown and alerted, never blocked, never an Autopilot proposal
        severity: "HIGH".into(),
        // nor through a CTI match on the (forgeable) address
        no_cti_escalation: true,
        ..NewThreat::default()
    };
    ctx.threats.record_quietly(threat).await;
}

/// Stores a batch and runs the brute-force count on its failures. Events already carry their
/// rule (set by the receiver, the ingest route or the connector).
pub async fn accept(ctx: &AppContext, events: Vec<NewEvent>) -> Result<usize, sqlx::Error> {
    if events.is_empty() {
        return Ok(0);
    }
    let settings = store::LogSettings::load(&ctx.pool).await;
    let window_secs = settings.brute_window_minutes as f64 * 60.0;
    let threshold = settings.brute_threshold as usize;
    let mut tripped: Vec<Tripped> = Vec::new();
    for event in events.iter().filter(|e| e.failure) {
        let Some(ip) = event.src_ip.filter(|ip| countable(*ip)) else { continue };
        let threat = BRUTE_FORCE.note(ip, event.received_at, threshold, window_secs, ctx.settings.lite);
        let proposal = if event.origin == Origin::Agent {
            event.agent_id.and_then(|agent_id| {
                BRUTE_FORCE_BY_AGENT.note((agent_id, ip), event.received_at, threshold, window_secs, ctx.settings.lite)
                    .map(|count| (agent_id, count))
            })
        } else {
            None
        };
        if threat.is_some() || proposal.is_some() {
            tripped.push(Tripped { ip, host: event.host.clone(), rule_id: event.rule_id.clone().unwrap_or_default(), threat, proposal });
        }
    }
    let stored = store::insert_events(&ctx.pool, &events, ctx.settings.lite).await?;
    for hit in tripped {
        if let Some(count) = hit.threat {
            record_brute_force(ctx, hit.ip, count, settings.brute_window_minutes, &hit.host, &hit.rule_id).await;
        }
        if let Some((agent_id, count)) = hit.proposal {
            // a block is only proposed; every guard is checked there (endpoint_response.rs)
            let proposal = endpoint_response::Hit {
                agent_id,
                ip: hit.ip,
                hostname: &hit.host,
                count,
                minutes: settings.brute_window_minutes,
                rule_id: &hit.rule_id,
            };
            if let Err(e) = endpoint_response::propose(ctx, proposal).await {
                tracing::warn!("endpoint response proposal not filed: {e}");
            }
        }
    }
    Ok(stored)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_rules_match_fixed_apps_and_phrases() {
        let m = match_text("sshd", "Failed password for invalid user admin from 198.51.100.4 port 22 ssh2").unwrap();
        assert_eq!((m.rule_id, m.failure), ("linux.ssh_failed_password", true));
        assert_eq!(match_text("SSHD-session", "Invalid user bob from 10.0.0.1 port 2").unwrap().rule_id, "linux.ssh_invalid_user");
        assert_eq!(match_text("sudo", "pam_unix(sudo:auth): authentication failure; logname= uid=1000 user=bob").unwrap().rule_id, "linux.sudo_auth_failure");
        // the same words from another program are not a login failure
        assert!(match_text("myapp", "Failed password for root from 10.0.0.1").is_none());
        // a successful login is a success rule now (the response guard reads it), never a failure
        assert_eq!(match_text("sshd", "Accepted publickey for root from 10.0.0.1").map(|m| (m.rule_id, m.failure)), Some((SSH_ACCEPTED, false)));
        assert_eq!(match_windows(4625).unwrap().rule_id, "win.failed_logon");
        assert_eq!(match_windows(1102).unwrap().severity, SEV_CRITICAL);
        assert_eq!(match_windows(4624).map(|m| m.failure), Some(false), "a logon is a success rule, never a failure");
        assert_eq!(all_rule_ids().len(), TEXT_RULES.len() + WINDOWS_RULES.len() + FIM_RULES.len());
    }

    #[test]
    fn source_and_user_parse_strictly() {
        let line = "Failed password for invalid user ad<b>min from 198.51.100.4 port 22 ssh2";
        assert_eq!(source_ip_of(line), Some("198.51.100.4".parse().unwrap()));
        assert_eq!(user_of(line).as_deref(), Some("ad<b>min"));
        assert_eq!(source_ip_of("pam_unix(sshd:auth): authentication failure; rhost=::ffff:10.1.2.3 user=x"), Some("10.1.2.3".parse().unwrap()));
        assert_eq!(source_ip_of("Failed password for root from evil.example port 22"), None);
        assert_eq!(source_ip_of("Failed password for root from 10.0.0.1; rm -rf"), None);
        assert_eq!(source_ip_of("Invalid user bob from 10.0.0.2 port 4242"), Some("10.0.0.2".parse().unwrap()));
    }

    #[test]
    fn a_forged_user_name_cannot_frame_an_address() {
        // the user name "x from 1.2.3.4 port 22 ssh2" is attacker data; the real source is last
        let line = "Failed password for invalid user x from 1.2.3.4 port 22 ssh2 from 198.51.100.4 port 51022 ssh2";
        assert_eq!(source_ip_of(line), Some("198.51.100.4".parse().unwrap()));
        let line = "Failed password for invalid user x from 1.2.3.4 from 198.51.100.4 port 51022 ssh2";
        assert_eq!(source_ip_of(line), Some("198.51.100.4".parse().unwrap()));
        // a name that only ends the line with the forged part gives nothing
        assert_eq!(source_ip_of("Invalid user y from 1.2.3.4 port 22 ssh2 x"), None);
        // PAM: rhost after user= is the attacker's text
        let pam = "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=  user=a rhost=1.2.3.4";
        assert_eq!(source_ip_of(pam), None);
        let pam = "pam_unix(sudo:auth): authentication failure; logname=bob uid=1000 euid=0 tty=/dev/pts/0 ruser=bob rhost=203.0.113.9  user=x rhost=1.2.3.4";
        assert_eq!(source_ip_of(pam), Some("203.0.113.9".parse().unwrap()));
    }

    #[test]
    fn brute_force_counts_within_the_window_and_stays_bounded() {
        let bf = BruteForce::new();
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        for i in 0..4 {
            assert_eq!(bf.note(ip, 1000.0 + i as f64, 5, 300.0, false), None);
        }
        // an old failure falls out of the window
        assert_eq!(bf.note(ip, 1400.0, 5, 300.0, false), None);
        let ip2: IpAddr = "203.0.113.8".parse().unwrap();
        let hits: Vec<_> = (0..5).map(|i| bf.note(ip2, 2000.0 + i as f64, 5, 300.0, false)).collect();
        assert_eq!(hits.last().unwrap(), &Some(5));
        assert!(hits[..4].iter().all(Option::is_none));
        // starts again after firing
        assert_eq!(bf.note(ip2, 2010.0, 5, 300.0, false), None);
        for n in 0..(TRACKED_SOURCES as u32 + 10) {
            bf.note(IpAddr::from(std::net::Ipv4Addr::from(0x0a00_0000 + n)), 3000.0, 5, 300.0, false);
        }
        assert!(bf.seen.lock().unwrap().len() <= TRACKED_SOURCES);
        assert!(!countable("127.0.0.1".parse().unwrap()) && countable("10.0.0.1".parse().unwrap()));
    }

    #[test]
    fn proposals_count_per_agent_and_source() {
        let bf: BruteForce<(i64, IpAddr)> = BruteForce::new();
        let ip: IpAddr = "198.51.100.4".parse().unwrap();
        for i in 0..4 {
            assert_eq!(bf.note((1, ip), 1000.0 + f64::from(i), 5, 300.0, false), None);
        }
        assert_eq!(bf.note((2, ip), 1003.0, 5, 300.0, false), None);
        assert_eq!(bf.note((1, ip), 1004.0, 5, 300.0, false), Some(5));
    }

    #[test]
    fn a_flood_of_new_addresses_does_not_wipe_a_real_count() {
        let bf = BruteForce::new();
        let flood = |first: u32, n: u32, at: f64| {
            for k in first..first + n {
                bf.note(IpAddr::from(std::net::Ipv4Addr::from(0x0a00_0000 + k)), at, 5, 300.0, false);
            }
        };
        flood(0, TRACKED_SOURCES as u32, 2900.0);
        let attacker: IpAddr = "203.0.113.66".parse().unwrap();
        for i in 0..4 {
            assert_eq!(bf.note(attacker, 2990.0 + i as f64, 5, 300.0, false), None);
        }
        // a burst of new addresses: the older entries go, not the attacker's (clearing the
        // table, as before, would have dropped its four failures)
        flood(100_000, TRACKED_SOURCES as u32 - 10, 3000.0);
        assert_eq!(bf.note(attacker, 3001.0, 5, 300.0, false), Some(5));
        assert!(bf.seen.lock().unwrap().len() <= TRACKED_SOURCES);
    }

    #[test]
    fn successful_logins_are_matched_with_their_source() {
        // the 24 h guard of the response proposals reads these: a login line must name its address
        let key = "Accepted publickey for admin from 198.51.100.12 port 51022 ssh2: RSA SHA256:abcdEFGH";
        assert_eq!(match_text("sshd", key).map(|m| (m.rule_id, m.failure)), Some((SSH_ACCEPTED, false)));
        assert_eq!(source_ip_of(key), Some("198.51.100.12".parse().unwrap()));
        assert_eq!(source_ip_of("Accepted password for bob from 203.0.113.5 port 4 ssh2"), Some("203.0.113.5".parse().unwrap()));
        assert_eq!(source_ip_of("Accepted publickey for admin from evil.example port 22 ssh2: RSA SHA256:x"), None);
        assert_eq!(match_windows(4624).map(|m| (m.rule_id, m.failure)), Some((WIN_LOGON_SUCCESS, false)));
        assert!(SUCCESS_RULE_IDS.iter().all(|id| all_rule_ids().contains(id)));
    }

    #[test]
    fn countable_sources() {
        assert!(!countable("127.0.0.1".parse().unwrap()) && countable("10.0.0.1".parse().unwrap()));
    }
}
