// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Linux posture: parsers (pure, built everywhere) and the gathering (Linux only).
//! Firewall: ufw, firewalld, nftables (and legacy iptables when its tables are loaded).
//! Disk encryption: is `/` on a LUKS (`crypt`) device (`lsblk -J`). Updates: `apt-get -s upgrade`
//! or `dnf -q check-update` (daily), with the security list of `updates_linux`. Failed logins: the journal (auth facilities) or
//! `/var/log/auth.log` / `/var/log/secure` with ISO timestamps. Antivirus: ClamAV if installed.
//! Screen lock: per-user desktop setting, not readable by a system service → `unknown`.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use super::posture::{check, State};
use crate::protocol::PostureCheck;
use serde_json::Value;

/// `ufw status`: `Status: active` / `Status: inactive`.
pub fn parse_ufw(out: &str) -> Option<bool> {
    let line = out.lines().map(str::trim).find(|l| l.starts_with("Status:"))?;
    match line.trim_start_matches("Status:").trim() {
        "active" => Some(true),
        "inactive" => Some(false),
        _ => None,
    }
}

/// `firewall-cmd --state`: `running` / `not running`.
pub fn parse_firewalld(out: &str) -> Option<bool> {
    match out.trim() {
        "running" => Some(true),
        "not running" => Some(false),
        _ => None,
    }
}

/// `nft list ruleset`: filtering is on when a chain hooked on `input` drops or rejects (policy or
/// rule). An empty ruleset is "off".
pub fn parse_nft(out: &str) -> Option<bool> {
    let mut in_input_chain = false;
    for raw in out.lines() {
        let line = raw.trim();
        if line.starts_with("chain ") {
            in_input_chain = false;
        } else if line.starts_with("type filter hook input") || (line.starts_with("type ") && line.contains(" hook input ")) {
            in_input_chain = true;
            if line.contains("policy drop") {
                return Some(true);
            }
        } else if in_input_chain {
            let words: Vec<&str> = line.trim_end_matches(';').split_whitespace().collect();
            if words.iter().any(|w| *w == "drop" || *w == "reject") {
                return Some(true);
            }
        }
    }
    Some(false)
}

/// `iptables -S INPUT`: on with a DROP policy or a DROP/REJECT rule.
pub fn parse_iptables(out: &str) -> Option<bool> {
    let mut seen = false;
    for line in out.lines().map(str::trim) {
        if line == "-P INPUT DROP" {
            return Some(true);
        }
        if line.starts_with("-A INPUT") && (line.contains("-j DROP") || line.contains("-j REJECT")) {
            return Some(true);
        }
        seen |= line.starts_with("-P INPUT");
    }
    seen.then_some(false)
}

/// Any source that filters → `ok`; at least one readable and none filtering → `critical`.
pub fn firewall(sources: &[(&str, Option<bool>)]) -> PostureCheck {
    if let Some((name, _)) = sources.iter().find(|(_, on)| *on == Some(true)) {
        return check("firewall_enabled", State::Ok, Value::String((*name).to_string()));
    }
    if sources.iter().any(|(_, on)| *on == Some(false)) {
        return check("firewall_enabled", State::Critical, Value::Bool(false));
    }
    super::posture::unknown("firewall_enabled")
}

/// `lsblk -J -o NAME,TYPE,MOUNTPOINT`: is the device mounted on `/` (or one of its parents) a
/// `crypt` device? `None` when `/` is not a block device listed there.
/// The checks that only make sense where a person sits at the machine: a server without a
/// graphical session (a VPS, a rack server) has no screen to lock, rarely a real-time scanner,
/// and its disk is the provider's. They are left out there instead of showing as warnings.
pub const DESKTOP_ONLY: [&str; 3] = ["screen_lock", "av_realtime", "disk_encryption"];

pub fn without_desktop_checks(checks: Vec<PostureCheck>, graphical: bool) -> Vec<PostureCheck> {
    if graphical {
        return checks;
    }
    checks.into_iter().filter(|c| !DESKTOP_ONLY.contains(&c.id.as_str())).collect()
}

/// A graphical session can be started: an X11 or Wayland session file is installed.
pub fn has_graphical_sessions(dirs: &[&std::path::Path]) -> bool {
    dirs.iter().any(|d| std::fs::read_dir(d).is_ok_and(|mut entries| entries.any(|e| e.is_ok_and(|e| e.path().extension().is_some_and(|x| x == "desktop")))))
}

pub fn parse_lsblk_root_encrypted(json: &str) -> Option<bool> {
    fn walk(node: &Value, encrypted_above: bool) -> Option<bool> {
        let encrypted = encrypted_above || node.get("type").and_then(Value::as_str) == Some("crypt");
        let mounts_root = node.get("mountpoint").and_then(Value::as_str) == Some("/")
            || node.get("mountpoints").and_then(Value::as_array).is_some_and(|m| m.iter().any(|p| p.as_str() == Some("/")));
        if mounts_root {
            return Some(encrypted);
        }
        node.get("children")?.as_array()?.iter().find_map(|c| walk(c, encrypted))
    }
    let root: Value = serde_json::from_str(json).ok()?;
    root.get("blockdevices")?.as_array()?.iter().find_map(|d| walk(d, false))
}

pub fn disk_encryption(root_encrypted: Option<bool>) -> PostureCheck {
    match root_encrypted {
        Some(true) => check("disk_encryption", State::Ok, Value::Bool(true)),
        Some(false) => check("disk_encryption", State::Warning, Value::Bool(false)),
        None => super::posture::unknown("disk_encryption"),
    }
}

/// The simulated upgrade. The agent runs as root under systemd `ProtectSystem=strict`, where
/// `/var/cache/apt` is read-only: apt would fail writing its package caches, so empty cache paths
/// keep them in memory only.
pub const APT_SIMULATE_ARGS: &[&str] = &["-s", "-q", "-o", "Debug::NoLocking=1", "-o", "Dir::Cache::pkgcache=", "-o", "Dir::Cache::srcpkgcache=", "upgrade"];

/// Why the simulated upgrade gave no usable result, for `agent.log`: the exit code and the first
/// line of stderr. None when it succeeded.
pub fn apt_simulate_note(run: &Result<super::cmd::Output, super::cmd::Failure>) -> Option<String> {
    match run {
        Ok(o) if o.code == Some(0) => None,
        Ok(o) => {
            let first = o.stderr.lines().next().unwrap_or("").trim();
            Some(format!("apt-get simulated upgrade failed: exit code {:?}, stderr: {}", o.code, first.chars().take(200).collect::<String>()))
        }
        Err(e) => Some(format!("apt-get simulated upgrade gave no output: {e:?}")),
    }
}

/// `apt-get -s upgrade`: one `Inst` line per package that would be upgraded.
pub fn parse_apt_simulate(out: &str) -> u64 {
    out.lines().filter(|l| l.starts_with("Inst ")).count() as u64
}

/// `dnf -q check-update`: exit 0 = none, 100 = list follows, anything else = error.
pub fn parse_dnf_check_update(out: &str, code: Option<i32>) -> Option<u64> {
    match code {
        Some(0) => Some(0),
        Some(100) => {
            let mut n = 0;
            for line in out.lines() {
                let t = line.trim();
                if t.starts_with("Obsoleting") || t.starts_with("Security:") {
                    break;
                }
                let cols: Vec<&str> = t.split_whitespace().collect();
                if cols.len() >= 3 && cols[0].contains('.') && !line.starts_with(' ') {
                    n += 1;
                }
            }
            Some(n)
        }
        _ => None,
    }
}

/// The value of `APT::Periodic::Unattended-Upgrade` in apt configuration text (last one wins).
/// `Some(true)` unless it is `"0"`.
pub fn parse_apt_periodic(conf: &str) -> Option<bool> {
    let mut found = None;
    for raw in conf.lines() {
        let line = raw.split("//").next().unwrap_or("").trim();
        if let Some(rest) = line.strip_prefix("APT::Periodic::Unattended-Upgrade") {
            let value = rest.trim().trim_end_matches(';').trim().trim_matches('"');
            found = Some(!value.is_empty() && value != "0");
        }
    }
    found
}

/// Lines of the auth facilities that are a failed login (password guesses over SSH, `login`,
/// `su`/`sudo`/desktop through PAM). The PAM line SSH logs next to its own is not counted twice.
pub fn is_failed_login(line: &str) -> bool {
    line.contains("Failed password for")
        || line.contains("FAILED LOGIN")
        || (line.contains("authentication failure") && line.contains("pam_unix(") && !line.contains("(sshd:auth)"))
}

pub fn count_failed_logins(text: &str) -> u64 {
    text.lines().filter(|l| is_failed_login(l)).count() as u64
}

/// Days since 1970-01-01 of a civil date (proleptic Gregorian).
pub fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = (if y >= 0 { y } else { y - 399 }) / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// `2026-11-08T10:00:01.123456+01:00` (rsyslog's high-precision format) → UNIX seconds.
pub fn parse_rfc3339(s: &str) -> Option<f64> {
    let b = s.as_bytes();
    if b.len() < 19 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let num = |r: std::ops::Range<usize>| s.get(r)?.parse::<i64>().ok();
    let (y, mo, d, h, mi, se) = (num(0..4)?, num(5..7)?, num(8..10)?, num(11..13)?, num(14..16)?, num(17..19)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || se > 60 {
        return None;
    }
    let mut rest = &s[19..];
    let mut frac = 0.0;
    if let Some(r) = rest.strip_prefix('.') {
        let digits = r.bytes().take_while(u8::is_ascii_digit).count();
        frac = format!("0.{}", &r[..digits]).parse().unwrap_or(0.0);
        rest = &r[digits..];
    }
    let offset = if rest.starts_with('Z') {
        0
    } else {
        let sign = match rest.as_bytes().first()? {
            b'+' => 1,
            b'-' => -1,
            _ => return None,
        };
        let oh = rest.get(1..3)?.parse::<i64>().ok()?;
        let om = rest.get(rest.len().min(4)..rest.len().min(6)).and_then(|m| m.parse::<i64>().ok()).unwrap_or(0);
        sign * (oh * 3600 + om * 60)
    };
    let secs = days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + se - offset;
    Some(secs as f64 + frac)
}

/// `/var/log/auth.log` or `/var/log/secure`: failed logins of the last 24 h. Only lines with an
/// ISO timestamp are understood; `None` when none is (old syslog format: no year, no zone).
pub fn count_authlog_24h(text: &str, now: f64) -> Option<u64> {
    let mut dated = false;
    let mut n = 0;
    for line in text.lines() {
        let Some(ts) = line.split_whitespace().next().and_then(parse_rfc3339) else { continue };
        dated = true;
        if ts >= now - 86_400.0 && ts <= now + 300.0 && is_failed_login(line) {
            n += 1;
        }
    }
    dated.then_some(n)
}

/// What is known about ClamAV.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Clam {
    pub installed: bool,
    /// `clamd` or `freshclam` running (`None`: unreadable).
    pub running: Option<bool>,
    /// `clamonacc` (on-access scanning) running.
    pub on_access: Option<bool>,
    pub signature_age_days: Option<f64>,
}

pub fn antivirus(clam: &Clam) -> Vec<PostureCheck> {
    use super::posture::unknown;
    if !clam.installed {
        return vec![
            check("av_present", State::Warning, Value::Bool(false)),
            unknown("av_enabled"),
            unknown("av_realtime"),
            unknown("av_signature_age_days"),
        ];
    }
    let flag = |id: &'static str, on: Option<bool>| match on {
        Some(true) => check(id, State::Ok, Value::Bool(true)),
        Some(false) => check(id, State::Warning, Value::Bool(false)),
        None => unknown(id),
    };
    vec![
        check("av_present", State::Ok, Value::String("ClamAV".into())),
        flag("av_enabled", clam.running),
        flag("av_realtime", clam.on_access),
        super::posture::signature_age(clam.signature_age_days, 3.0),
    ]
}

#[cfg(target_os = "linux")]
mod gather_linux {
    use super::super::cmd::{self, unix_tool};
    use super::super::posture::{self, check, unknown, State};
    use super::super::status::{parse_systemctl_show, systemctl_show};
    use super::super::updates_linux::{parse_apt_security, parse_dnf_security};
    use super::*;
    use std::path::Path;

    fn run(tool: &str, args: &[&str]) -> Option<cmd::Output> {
        cmd::run(&unix_tool(tool)?, args, cmd::TIMEOUT)
    }

    fn ok_stdout(tool: &str, args: &[&str]) -> Option<String> {
        run(tool, args).filter(|o| o.code == Some(0)).map(|o| o.stdout)
    }

    fn firewall_check() -> PostureCheck {
        let ufw = ok_stdout("ufw", &["status"]).and_then(|o| parse_ufw(&o));
        let firewalld = run("firewall-cmd", &["--state"]).and_then(|o| parse_firewalld(&o.stdout));
        let nft = ok_stdout("nft", &["list", "ruleset"]).and_then(|o| parse_nft(&o));
        let legacy_loaded = std::fs::read_to_string("/proc/net/ip_tables_names").is_ok_and(|s| !s.trim().is_empty());
        let iptables = if legacy_loaded {
            ok_stdout("iptables-legacy", &["-S", "INPUT"]).or_else(|| ok_stdout("iptables", &["-S", "INPUT"])).and_then(|o| parse_iptables(&o))
        } else {
            None
        };
        firewall(&[("ufw", ufw), ("firewalld", firewalld), ("nftables", nft), ("iptables", iptables)])
    }

    fn failed_logins(now: f64) -> Option<u64> {
        let journal = run(
            "journalctl",
            &["--since=-24h", "--no-pager", "-q", "-o", "cat", "SYSLOG_FACILITY=4", "SYSLOG_FACILITY=10"],
        )
        .filter(|o| o.code == Some(0));
        if let Some(out) = journal {
            return Some(count_failed_logins(&out.stdout));
        }
        ["/var/log/auth.log", "/var/log/secure"].iter().find_map(|p| tail(Path::new(p)).and_then(|t| count_authlog_24h(&t, now)))
    }

    /// The last `cmd::OUTPUT_MAX` bytes of a log file.
    fn tail(path: &Path) -> Option<String> {
        use std::io::{Read, Seek, SeekFrom};
        let mut f = std::fs::File::open(path).ok()?;
        let len = f.metadata().ok()?.len();
        f.seek(SeekFrom::Start(len.saturating_sub(cmd::OUTPUT_MAX))).ok()?;
        let mut buf = Vec::new();
        f.take(cmd::OUTPUT_MAX).read_to_end(&mut buf).ok()?;
        Some(String::from_utf8_lossy(&buf).into_owned())
    }

    /// The apt configuration text (also read by the public-server checks, session 20a-net).
    pub fn apt_conf() -> String {
        let mut text = std::fs::read_to_string("/etc/apt/apt.conf").unwrap_or_default();
        if let Ok(dir) = std::fs::read_dir("/etc/apt/apt.conf.d") {
            let mut files: Vec<_> = dir.flatten().map(|e| e.path()).filter(|p| p.is_file()).collect();
            files.sort();
            for f in files.into_iter().take(200) {
                if std::fs::metadata(&f).is_ok_and(|m| m.len() < 256 * 1024) {
                    text.push('\n');
                    text.push_str(&std::fs::read_to_string(&f).unwrap_or_default());
                }
            }
        }
        text
    }

    const UNITS: [&str; 8] = [
        "clamav-daemon.service",
        "clamd@scan.service",
        "clamav-freshclam.service",
        "clamav-clamonacc.service",
        "clamonacc.service",
        "dnf-automatic.timer",
        "dnf-automatic-install.timer",
        "dnf5-automatic.timer",
    ];

    fn auto_updates(units: &Option<Vec<super::super::status::Unit>>) -> PostureCheck {
        let active = |names: &[&str]| -> Option<bool> {
            let list = units.as_ref()?;
            Some(list.iter().any(|u| names.contains(&u.id.as_str()) && u.active_state == "active"))
        };
        if unix_tool("apt-get").is_some() {
            let configured = parse_apt_periodic(&apt_conf()).unwrap_or(false);
            let installed = unix_tool("unattended-upgrade").is_some();
            return if configured && installed {
                check("auto_updates", State::Ok, Value::String("unattended-upgrades".into()))
            } else {
                check("auto_updates", State::Warning, Value::Bool(false))
            };
        }
        if unix_tool("dnf").is_some() || unix_tool("dnf5").is_some() {
            return match active(&["dnf-automatic.timer", "dnf-automatic-install.timer", "dnf5-automatic.timer"]) {
                Some(true) => check("auto_updates", State::Ok, Value::String("dnf-automatic".into())),
                Some(false) => check("auto_updates", State::Warning, Value::Bool(false)),
                None => unknown("auto_updates"),
            };
        }
        unknown("auto_updates")
    }

    fn clam(units: &Option<Vec<super::super::status::Unit>>, now: f64) -> Clam {
        let installed = ["/usr/bin/clamscan", "/usr/sbin/clamd", "/usr/bin/clamdscan"].iter().any(|p| Path::new(p).is_file());
        let active = |names: &[&str]| units.as_ref().map(|l| l.iter().any(|u| names.contains(&u.id.as_str()) && u.active_state == "active"));
        let newest = ["/var/lib/clamav/daily.cld", "/var/lib/clamav/daily.cvd"]
            .iter()
            .filter_map(|p| posture::file_mtime(Path::new(p)))
            .fold(None, |a: Option<f64>, m| Some(a.map_or(m, |a| a.max(m))));
        Clam {
            installed,
            running: active(&["clamav-daemon.service", "clamd@scan.service", "clamav-freshclam.service"]),
            on_access: active(&["clamav-clamonacc.service", "clamonacc.service"]),
            signature_age_days: newest.and_then(|m| posture::age_days(now, m)),
        }
    }

    pub fn gather(now: f64) -> Vec<PostureCheck> {
        let units = systemctl_show(&UNITS).map(|t| parse_systemctl_show(&t));
        let mut checks = antivirus(&clam(&units, now));
        checks.push(firewall_check());
        checks.push(disk_encryption(ok_stdout("lsblk", &["-J", "-o", "NAME,TYPE,MOUNTPOINT"]).and_then(|j| parse_lsblk_root_encrypted(&j))));
        checks.push(auto_updates(&units));
        checks.push(posture::failed_logins(failed_logins(now)));
        checks.push(unknown("screen_lock"));
        let graphical = has_graphical_sessions(&[Path::new("/usr/share/xsessions"), Path::new("/usr/share/wayland-sessions")]);
        without_desktop_checks(checks, graphical)
    }

    /// The `updates_pending` check and the packages with a security update waiting (session 19f;
    /// `None` when the query could not run). apt: one simulated upgrade gives both; dnf: the
    /// security advisories need `updateinfo` on top of `check-update`.
    pub fn updates_and_security() -> ((PostureCheck, Option<SecurityList>), Option<String>) {
        if let Some(apt) = unix_tool("apt-get") {
            let run = cmd::run_checked(&apt, APT_SIMULATE_ARGS, cmd::SLOW_TIMEOUT);
            let note = apt_simulate_note(&run);
            let out = run.ok().filter(|o| o.code == Some(0));
            let security = out.as_ref().map(|o| parse_apt_security(&o.stdout));
            return ((posture::updates_pending(out.map(|o| parse_apt_simulate(&o.stdout))), security), note);
        }
        if let Some(dnf) = unix_tool("dnf").or_else(|| unix_tool("dnf5")) {
            let out = cmd::run(&dnf, &["-q", "check-update"], cmd::SLOW_TIMEOUT);
            let check = posture::updates_pending(out.and_then(|o| parse_dnf_check_update(&o.stdout, o.code)));
            let security = cmd::run(&dnf, &["-q", "updateinfo", "list", "--security"], cmd::SLOW_TIMEOUT)
                .filter(|o| o.code == Some(0))
                .map(|o| parse_dnf_security(&o.stdout));
            return ((check, security), None);
        }
        ((posture::updates_pending(None), None), None)
    }
}

/// Packages with a security update waiting, and whether the list was cut.
pub type SecurityList = (Vec<crate::protocol::SecurityUpdate>, bool);

#[cfg(target_os = "linux")]
pub use gather_linux::{apt_conf, gather, updates_and_security};

#[cfg(test)]
#[path = "posture_linux_tests.rs"]
mod tests;
