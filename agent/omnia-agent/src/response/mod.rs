// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Active response (contract 034): Omnia may block one attacking address on this PC, on the Admin's
//! decision. Off unless `agent.json` says `response.enabled`. Omnia adds and removes only its own
//! entries: its nftables table `inet omnia_agent`, its CrowdSec decisions with the reason
//! `omnia-agent`, or the Windows rules named `Omnia agent block <ip>`. It never edits, flushes or
//! reloads anything else and never switches a firewall on or off.
//!
//! The server's list (`response.blocks` of the signed configuration) is screened here (protected
//! addresses, expiry, the local limit), then reconciled with the firewall: the missing blocks are
//! added and Omnia's blocks that are no longer wanted are removed. The result goes back to Omnia in
//! `POST /api/endpoint/response-state` (see [`Report`]).

pub mod crowdsec;
pub mod guard;
pub mod nft;
pub mod windows;

use crate::config::{self, Config, ResponseConfig, MAX_RESPONSE_BLOCKS};
use guard::Context;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Next to `remote_config.json`: the blocks Omnia added, read back at each run.
pub const STATE_FILE: &str = "response_state.json";
/// Next to it: the server's last `response` list (kept apart because the stored configuration is
/// the last document accepted, which may carry no list).
pub const LIST_FILE: &str = "response_list.json";
/// The name Omnia gives its CrowdSec decisions (the reason of `cscli decisions add`).
pub const OWN_NAME: &str = "omnia-agent";
/// How often the server's list is screened and reconciled (Windows rules expire through this).
pub const RUN_EVERY: Duration = Duration::from_secs(60);
/// The state report goes out at least this often.
pub const REPORT_EVERY: Duration = Duration::from_secs(3600);
/// The longest block the agent accepts: 30 days.
pub const MAX_BLOCK_SECS: i64 = 30 * 86_400;
/// Clock difference tolerated on `until`.
const SLACK_SECS: i64 = 300;
/// Entries read from one document at most.
const MAX_ENTRIES: usize = 1024;
/// The server takes at most 300 entries in a list of the state report.
const MAX_REPORT_LIST: usize = 300;

/// Why a change or a check failed: the fixed codes of the state report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fail {
    NoPermission,
    NftMissing,
    FirewallOff,
    Apply,
}

impl Fail {
    pub fn code(self) -> &'static str {
        match self {
            Fail::NoPermission => "no_permission",
            Fail::NftMissing => "nft_missing",
            Fail::FirewallOff => "firewall_off",
            Fail::Apply => "apply_failed",
        }
    }
}

/// A block: one address and the unix second it ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Block {
    pub ip: IpAddr,
    pub until: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refusal {
    pub ip: IpAddr,
    pub reason: &'static str,
}

/// One entry of the server's list as read. `until` is None when it is not an integer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub ip: IpAddr,
    pub until: Option<i64>,
}

/// Reads `{"blocks": [{"ip": ..., "until": ...}]}`. An entry whose address does not parse is dropped
/// (it could not be reported either); the rest keep their order.
pub fn parse_document(response: &Value) -> Vec<Entry> {
    response
        .get("blocks")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .take(MAX_ENTRIES)
        .filter_map(|item| {
            let ip = item.get("ip")?.as_str()?.parse::<IpAddr>().ok()?;
            Some(Entry { ip, until: item.get("until").and_then(Value::as_i64) })
        })
        .collect()
}

/// One firewall backend. `add` and `remove` touch only Omnia's own entries; `list_own` returns
/// only those.
pub trait Firewall {
    fn method(&self) -> &'static str;
    /// Checked before anything changes (Windows: the firewall is on).
    fn ready(&mut self) -> Result<(), Fail> {
        Ok(())
    }
    /// Before the first add of a run (nftables: makes Omnia's table if it is missing).
    fn prepare(&mut self) -> Result<(), Fail> {
        Ok(())
    }
    fn list_own(&mut self) -> Result<Vec<IpAddr>, Fail>;
    fn add(&mut self, ip: IpAddr, seconds: u64) -> Result<(), Fail>;
    fn remove(&mut self, ip: IpAddr) -> Result<(), Fail>;
}

/// The machine the agent acts on. The real one is [`System`]; the tests use a fake.
pub trait Host {
    /// Firewalls seen on this PC (labels of the state report).
    fn detected(&self) -> Vec<&'static str>;
    fn context(&self, server_url: &str, never_block: &[String]) -> Result<Context, Fail>;
    fn firewall(&self, settings: &ResponseConfig) -> Result<Box<dyn Firewall>, Fail>;
    /// Removes every block Omnia made, with any backend (uninstall, disable, method change).
    fn remove_everything(&self) -> Result<(), Fail>;
}

/// Screens the server's entries in order: a refusal names its reason; a duplicate is skipped.
pub fn screen(entries: &[Entry], ctx: &Context, settings: &ResponseConfig, now: i64) -> (Vec<Block>, Vec<Refusal>) {
    let limit = settings.max_blocks.min(MAX_RESPONSE_BLOCKS);
    let mut blocks: Vec<Block> = Vec::new();
    let mut refused: Vec<Refusal> = Vec::new();
    for entry in entries {
        if blocks.iter().any(|b| b.ip == entry.ip) || refused.iter().any(|r| r.ip == entry.ip) {
            continue;
        }
        if let Some(reason) = refusal_reason(entry, ctx, now) {
            refused.push(Refusal { ip: entry.ip, reason });
            continue;
        }
        match entry.until {
            Some(until) if blocks.len() < limit => blocks.push(Block { ip: entry.ip, until }),
            _ => refused.push(Refusal { ip: entry.ip, reason: "limit" }),
        }
    }
    (blocks, refused)
}

fn refusal_reason(entry: &Entry, ctx: &Context, now: i64) -> Option<&'static str> {
    match entry.until {
        None => Some("invalid"),
        Some(until) if until > now.saturating_add(MAX_BLOCK_SECS + SLACK_SECS) => Some("invalid"),
        Some(until) if until <= now => Some("expired"),
        Some(_) => guard::protected_reason(entry.ip, ctx),
    }
}

/// What the firewall must change to match the wanted blocks.
#[derive(Debug, PartialEq, Eq)]
pub struct Plan {
    pub remove: Vec<IpAddr>,
    pub add: Vec<Block>,
}

/// `current`: Omnia's addresses in the firewall. `previous`: the blocks applied last time, whose
/// `until` tells a block whose duration changed (it is removed and added again).
pub fn plan(desired: &[Block], current: &[IpAddr], previous: &[Block]) -> Plan {
    let mut remove: Vec<IpAddr> = current.iter().copied().filter(|ip| !desired.iter().any(|b| b.ip == *ip)).collect();
    let mut add = Vec::new();
    for block in desired {
        let present = current.contains(&block.ip);
        let unchanged = previous.iter().any(|p| p.ip == block.ip && p.until == block.until);
        if present && unchanged {
            continue;
        }
        if present {
            remove.push(block.ip);
        }
        add.push(*block);
    }
    remove.sort();
    remove.dedup();
    Plan { remove, add }
}

pub struct Outcome {
    /// The desired blocks that are in place now.
    pub applied: Vec<Block>,
    pub error: Option<Fail>,
}

/// Applies `desired` to the firewall: removals first, then the adds (after `prepare`). A failed step
/// is reported and the others go on; a block that is not in place is not in `applied` (when the
/// firewall cannot be read at all, the previous record is kept as it was).
pub fn reconcile(fw: &mut dyn Firewall, desired: &[Block], previous: &[Block], now: i64) -> Outcome {
    // the firewall could not be read: what was in place stays on record, so it is removed later
    if let Err(fail) = fw.ready() {
        return Outcome { applied: previous.to_vec(), error: Some(fail) };
    }
    let current = match fw.list_own() {
        Ok(list) => list,
        Err(fail) => return Outcome { applied: previous.to_vec(), error: Some(fail) },
    };
    let plan = plan(desired, &current, previous);
    let mut error = None;
    let mut removed = Vec::new();
    for ip in &plan.remove {
        match fw.remove(*ip) {
            Ok(()) => removed.push(*ip),
            Err(fail) => error = Some(fail),
        }
    }
    let mut added = Vec::new();
    if !plan.add.is_empty() {
        match fw.prepare() {
            Ok(()) => {
                for block in &plan.add {
                    match fw.add(block.ip, (block.until - now).max(1) as u64) {
                        Ok(()) => added.push(block.ip),
                        Err(fail) => error = Some(fail),
                    }
                }
            }
            Err(fail) => error = Some(fail),
        }
    }
    let applied = desired.iter().filter(|b| added.contains(&b.ip) || (current.contains(&b.ip) && !removed.contains(&b.ip))).copied().collect();
    Outcome { applied, error }
}

/// The state report sent to Omnia (`POST /api/endpoint/response-state`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub enabled: bool,
    pub method: &'static str,
    pub detected: Vec<&'static str>,
    pub applied: Vec<Block>,
    pub refused: Vec<Refusal>,
    pub error: &'static str,
    pub checked_at: i64,
}

impl Report {
    fn new(now: i64) -> Report {
        Report { enabled: false, method: "none", detected: Vec::new(), applied: Vec::new(), refused: Vec::new(), error: "", checked_at: now }
    }

    /// The same state apart from the time of the check.
    pub fn same_state(&self, other: &Report) -> bool {
        let (mut a, mut b) = (self.clone(), other.clone());
        a.checked_at = 0;
        b.checked_at = 0;
        a == b
    }

    pub fn to_json(&self) -> Value {
        let applied: Vec<Value> = self.applied.iter().map(|b| json!({ "ip": b.ip.to_string(), "until": b.until })).collect();
        let refused: Vec<Value> = self.refused.iter().take(MAX_REPORT_LIST).map(|r| json!({ "ip": r.ip.to_string(), "reason": r.reason })).collect();
        json!({
            "enabled": self.enabled,
            "method": self.method,
            "detected": self.detected,
            "applied": applied,
            "refused": refused,
            "error": self.error,
            "checked_at": self.checked_at,
        })
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct StateFile {
    method: String,
    applied: Vec<Block>,
}

/// Keeps the server's last list and what is applied; runs the screening and the reconcile.
pub struct Responder {
    dir: PathBuf,
    wanted: Vec<Entry>,
    /// A new list arrived: the next round runs now.
    dirty: bool,
    last_run: Option<Instant>,
    last_sent: Option<(Report, Instant)>,
    /// The first run with the feature off also clears Omnia's entries that no state file records
    /// (a crash between the change and the state file; Windows rules never expire by themselves).
    swept: bool,
}

impl Responder {
    /// The last list kept in the data folder is restored (the signed configuration is checked
    /// again in the runner, so this file is only read after that).
    pub fn new(dir: &Path) -> Responder {
        let stored = std::fs::read_to_string(dir.join(LIST_FILE)).ok().and_then(|text| serde_json::from_str::<Value>(&text).ok());
        Responder { dir: dir.to_path_buf(), wanted: stored.map(|v| parse_document(&v)).unwrap_or_default(), dirty: false, last_run: None, last_sent: None, swept: false }
    }

    /// The `response` section of a new signed configuration. A document without it never gets here.
    pub fn set_wanted(&mut self, response: &Value) {
        self.wanted = parse_document(response);
        self.dirty = true;
        let written = serde_json::to_string(response).map_err(|e| e.to_string()).and_then(|text| config::write_private(&self.dir.join(LIST_FILE), text.as_bytes()));
        if let Err(e) = written {
            crate::log::line(&self.dir, &format!("response list not stored: {e}"));
        }
    }

    pub fn wanted(&self) -> &[Entry] {
        &self.wanted
    }

    pub fn due(&self, now: Instant) -> bool {
        self.dirty || self.last_run.is_none_or(|last| now.saturating_duration_since(last) >= RUN_EVERY)
    }

    /// Whether the report goes to Omnia now: when the state changed or an hour passed.
    pub fn report_due(&mut self, report: &Report, now: Instant) -> bool {
        let due = match &self.last_sent {
            None => true,
            Some((sent, at)) => !sent.same_state(report) || now.saturating_duration_since(*at) >= REPORT_EVERY,
        };
        if due {
            self.last_sent = Some((report.clone(), now));
        }
        due
    }

    /// One run: with the feature off it removes what Omnia added (once); with it on it screens the
    /// list, reconciles the firewall and returns the state report.
    pub fn run(&mut self, host: &dyn Host, config: &Config, now: i64) -> Report {
        self.dirty = false;
        self.last_run = Some(Instant::now());
        let settings = &config.response;
        let previous = read_state(&self.dir);
        let mut report = Report::new(now);
        if !settings.enabled || settings.method == "off" {
            if previous.is_some() {
                report.error = self.clear(host);
            } else if !self.swept {
                // nothing is known to be there: a failure is only logged, the feature stays quiet
                if let Err(fail) = host.remove_everything() {
                    crate::log::line(&self.dir, &format!("response leftovers not checked: {}", fail.code()));
                }
            }
            self.swept = true;
            return report;
        }
        report.enabled = true;
        report.detected = host.detected();
        let mut fw = match host.firewall(settings) {
            Ok(fw) => fw,
            Err(fail) => {
                report.error = fail.code();
                keep_previous(&mut report, previous.as_ref());
                return report;
            }
        };
        report.method = fw.method();
        let mut before: Vec<Block> = previous.as_ref().map(|p| p.applied.clone()).unwrap_or_default();
        if previous.as_ref().is_some_and(|p| p.method != "none" && p.method != fw.method()) {
            // the method changed: what the other method added is removed first
            if let Err(fail) = host.remove_everything() {
                report.error = fail.code();
                keep_previous(&mut report, previous.as_ref());
                return report;
            }
            before.clear();
        }
        let (desired, refused, context_fail) = if self.wanted.is_empty() {
            (Vec::new(), Vec::new(), None)
        } else {
            match host.context(&config.server_url, &settings.never_block) {
                Ok(ctx) => {
                    let (blocks, refused) = screen(&self.wanted, &ctx, settings, now);
                    (blocks, refused, None)
                }
                // without the guard nothing new is blocked; the blocks in place are kept until they expire
                Err(fail) => (keep_unexpired(&before, now), Vec::new(), Some(fail)),
            }
        };
        let outcome = reconcile(fw.as_mut(), &desired, &before, now);
        let error = outcome.error.or(context_fail);
        write_state(&self.dir, report.method, &outcome.applied);
        report.applied = outcome.applied;
        report.refused = refused;
        report.error = error.map(Fail::code).unwrap_or("");
        if error == Some(Fail::FirewallOff) {
            report.detected.push("windows_firewall_off");
        }
        report
    }

    /// Removes everything Omnia added and forgets the state once that worked. Returns the error code.
    fn clear(&self, host: &dyn Host) -> &'static str {
        match host.remove_everything() {
            Ok(()) => {
                forget_file(&self.dir, STATE_FILE);
                ""
            }
            Err(fail) => fail.code(),
        }
    }
}

/// The uninstall: Omnia's blocks are removed, then the state file goes. A failure is logged, the
/// state file stays as the record of what is left and the uninstall goes on.
pub fn uninstall(dir: &Path) {
    // the state file goes only once the blocks are gone: it is the record of what is left
    match System::new(dir).remove_everything() {
        Ok(()) => forget_file(dir, STATE_FILE),
        Err(fail) => crate::log::line(dir, &format!("response blocks not all removed: {}", fail.code())),
    }
    forget_file(dir, LIST_FILE);
}

fn keep_unexpired(blocks: &[Block], now: i64) -> Vec<Block> {
    blocks.iter().filter(|b| b.until > now).copied().collect()
}

/// A run that stopped before the firewall was read reports what is still in force: the method and
/// the blocks of the last state file, not the method it could not switch to.
fn keep_previous(report: &mut Report, previous: Option<&StateFile>) {
    let Some(previous) = previous else { return };
    report.method = match previous.method.as_str() {
        "crowdsec" => "crowdsec",
        "nftables" => "nftables",
        "windows_firewall" => "windows_firewall",
        _ => "none",
    };
    report.applied = previous.applied.clone();
}

fn read_state(dir: &Path) -> Option<StateFile> {
    let text = std::fs::read_to_string(dir.join(STATE_FILE)).ok()?;
    serde_json::from_str(&text).ok()
}

fn write_state(dir: &Path, method: &str, applied: &[Block]) {
    let state = StateFile { method: method.to_string(), applied: applied.to_vec() };
    let written = serde_json::to_string(&state).map_err(|e| e.to_string()).and_then(|text| config::write_private(&dir.join(STATE_FILE), text.as_bytes()));
    if let Err(e) = written {
        crate::log::line(dir, &format!("response state not written: {e}"));
    }
}

fn forget_file(dir: &Path, name: &str) {
    if let Err(e) = std::fs::remove_file(dir.join(name)) {
        if e.kind() != std::io::ErrorKind::NotFound {
            crate::log::line(dir, &format!("{name} not removed: {e}"));
        }
    }
}

/// The real PC: its firewalls and addresses.
pub struct System {
    dir: PathBuf,
}

impl System {
    /// `dir`: the agent's data folder (where the nftables text is written).
    pub fn new(dir: &Path) -> System {
        System { dir: dir.to_path_buf() }
    }
}

impl Host for System {
    fn detected(&self) -> Vec<&'static str> {
        platform::detected()
    }

    fn context(&self, server_url: &str, never_block: &[String]) -> Result<Context, Fail> {
        let local = guard::local().ok_or(Fail::Apply)?;
        let server = guard::server_addresses(server_url).ok_or(Fail::Apply)?;
        Ok(Context {
            own: local.own,
            gateways: local.gateways,
            dns: local.dns,
            admins: local.admins,
            server,
            never_block: guard::parse_addresses(never_block),
        })
    }

    fn firewall(&self, settings: &ResponseConfig) -> Result<Box<dyn Firewall>, Fail> {
        platform::firewall(&self.dir, settings)
    }

    fn remove_everything(&self) -> Result<(), Fail> {
        platform::remove_everything()
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use super::{crowdsec, nft, Fail, Firewall, ResponseConfig};
    use crate::exec;
    use std::path::Path;

    /// Firewall and tool that reveal it (labels of the state report).
    const DETECTED: [(&str, &str); 6] = [
        ("ufw", "ufw"),
        ("firewalld", "firewall-cmd"),
        ("fail2ban", "fail2ban-client"),
        ("crowdsec", "cscli"),
        ("docker", "docker"),
        ("iptables_legacy", "iptables-legacy"),
    ];

    pub fn detected() -> Vec<&'static str> {
        DETECTED.iter().filter(|(_, tool)| exec::find_program(tool).is_some()).map(|(label, _)| *label).collect()
    }

    fn is_root() -> bool {
        // SAFETY: geteuid has no arguments and cannot fail
        unsafe { libc::geteuid() == 0 }
    }

    /// `auto`: CrowdSec when its decision list reads, else nftables. `nftables` and `crowdsec` are
    /// fixed choices (an unusable one is an error, the other is not tried).
    pub fn firewall(dir: &Path, settings: &ResponseConfig) -> Result<Box<dyn Firewall>, Fail> {
        if !is_root() {
            return Err(Fail::NoPermission);
        }
        if settings.method != "nftables" {
            match crowdsec::usable() {
                Ok(Some(cscli)) => return Ok(Box::new(cscli)),
                Ok(None) if settings.method == "crowdsec" => return Err(Fail::Apply),
                Err(fail) if settings.method == "crowdsec" => return Err(fail),
                // "auto" falls back to nftables; run() refuses that switch while CrowdSec may hold decisions
                Ok(None) | Err(_) => {}
            }
        }
        let program = nft::program().ok_or(Fail::NftMissing)?;
        Ok(Box::new(nft::Nft::new(program, dir.to_path_buf())))
    }

    /// Removes Omnia's entries from both backends, preserving the first failure. A CrowdSec that is
    /// installed but cannot be read is a failure: its decisions may still be there.
    pub fn remove_everything() -> Result<(), Fail> {
        let nft_program = nft::program();
        let cscli = crowdsec::usable();
        if nft_program.is_none() && matches!(cscli, Ok(None)) {
            return Ok(());
        }
        if !is_root() {
            return Err(Fail::NoPermission);
        }
        let mut result = Ok(());
        if let Some(program) = nft_program {
            result = result.and(nft::delete_table(&program));
        }
        result.and(cscli.and_then(|found| found.map_or(Ok(()), |cscli| cscli.remove_all())))
    }
}

#[cfg(windows)]
mod platform {
    use super::{windows, Fail, Firewall, ResponseConfig};
    use std::path::Path;

    pub fn detected() -> Vec<&'static str> {
        Vec::new()
    }

    pub fn firewall(_dir: &Path, settings: &ResponseConfig) -> Result<Box<dyn Firewall>, Fail> {
        if settings.method == "auto" {
            Ok(Box::new(windows::Netsh))
        } else {
            Err(Fail::Apply)
        }
    }

    pub fn remove_everything() -> Result<(), Fail> {
        windows::remove_all()
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
mod platform {
    use super::{Fail, Firewall, ResponseConfig};
    use std::path::Path;

    pub fn detected() -> Vec<&'static str> {
        Vec::new()
    }

    /// No firewall backend on this system: the feature cannot apply anything.
    pub fn firewall(_dir: &Path, _settings: &ResponseConfig) -> Result<Box<dyn Firewall>, Fail> {
        Err(Fail::Apply)
    }

    pub fn remove_everything() -> Result<(), Fail> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::rc::Rc;

    const NOW: i64 = 1_797_000_000;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    /// What the fake firewall holds and what was asked of it.
    #[derive(Default)]
    struct World {
        own: Vec<IpAddr>,
        calls: Vec<String>,
        failing: Vec<IpAddr>,
        ready: Option<Fail>,
        cleared: u32,
    }

    type Shared = Rc<RefCell<World>>;

    struct FakeFirewall(Shared);

    impl Firewall for FakeFirewall {
        fn method(&self) -> &'static str {
            "nftables"
        }

        fn ready(&mut self) -> Result<(), Fail> {
            match self.0.borrow().ready {
                Some(fail) => Err(fail),
                None => Ok(()),
            }
        }

        fn list_own(&mut self) -> Result<Vec<IpAddr>, Fail> {
            Ok(self.0.borrow().own.clone())
        }

        fn add(&mut self, ip: IpAddr, seconds: u64) -> Result<(), Fail> {
            let mut world = self.0.borrow_mut();
            world.calls.push(format!("add {ip} {seconds}"));
            if world.failing.contains(&ip) {
                return Err(Fail::Apply);
            }
            world.own.push(ip);
            Ok(())
        }

        fn remove(&mut self, ip: IpAddr) -> Result<(), Fail> {
            let mut world = self.0.borrow_mut();
            world.calls.push(format!("remove {ip}"));
            world.own.retain(|own| *own != ip);
            Ok(())
        }
    }

    struct FakeHost {
        world: Shared,
        context_fails: bool,
        clear_fails: bool,
    }

    impl Host for FakeHost {
        fn detected(&self) -> Vec<&'static str> {
            Vec::new()
        }

        fn context(&self, _server_url: &str, _never_block: &[String]) -> Result<Context, Fail> {
            if self.context_fails {
                return Err(Fail::Apply);
            }
            Ok(Context { own: vec![ip("203.0.113.5")], gateways: vec![ip("198.51.100.1")], server: vec![ip("198.51.100.7")], ..Context::default() })
        }

        fn firewall(&self, _settings: &ResponseConfig) -> Result<Box<dyn Firewall>, Fail> {
            Ok(Box::new(FakeFirewall(self.world.clone())))
        }

        fn remove_everything(&self) -> Result<(), Fail> {
            if self.clear_fails {
                return Err(Fail::Apply);
            }
            let mut world = self.world.borrow_mut();
            world.cleared += 1;
            world.own.clear();
            Ok(())
        }
    }

    fn host(world: &Shared) -> FakeHost {
        FakeHost { world: world.clone(), context_fails: false, clear_fails: false }
    }

    fn config(enabled: bool) -> Config {
        Config { server_url: "https://omnia.lan:8000".into(), response: ResponseConfig { enabled, ..ResponseConfig::default() }, ..Config::default() }
    }

    fn doc(blocks: Value) -> Value {
        json!({ "blocks": blocks })
    }

    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("omnia-agent-response-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn world(own: &[&str]) -> Shared {
        Rc::new(RefCell::new(World { own: own.iter().map(|a| ip(a)).collect(), ..World::default() }))
    }

    #[test]
    fn the_server_list_is_screened_before_anything_is_applied() {
        let entries = parse_document(&doc(json!([
            {"ip": "203.0.113.9", "until": NOW + 3600},
            {"ip": "203.0.113.5", "until": NOW + 3600},
            {"ip": "192.168.1.5", "until": NOW + 3600},
            {"ip": "198.51.100.1", "until": NOW + 3600},
            {"ip": "203.0.113.11", "until": NOW - 1},
            {"ip": "203.0.113.12", "until": "soon"},
            {"ip": "203.0.113.13", "until": NOW + MAX_BLOCK_SECS + 10_000},
            {"ip": "10.0.0.0/8", "until": NOW + 3600},
            {"ip": "203.0.113.9", "until": NOW + 3600},
        ])));
        let ctx = Context { own: vec![ip("203.0.113.5")], gateways: vec![ip("198.51.100.1")], ..Context::default() };
        let (blocks, refused) = screen(&entries, &ctx, &ResponseConfig::default(), NOW);
        assert_eq!(blocks, vec![Block { ip: ip("203.0.113.9"), until: NOW + 3600 }]);
        let reasons: Vec<(String, &str)> = refused.iter().map(|r| (r.ip.to_string(), r.reason)).collect();
        assert_eq!(
            reasons,
            vec![
                ("203.0.113.5".to_string(), "own_address"),
                ("192.168.1.5".to_string(), "protected_lan"),
                ("198.51.100.1".to_string(), "gateway"),
                ("203.0.113.11".to_string(), "expired"),
                ("203.0.113.12".to_string(), "invalid"),
                ("203.0.113.13".to_string(), "invalid"),
            ]
        );
    }

    #[test]
    fn the_local_limit_caps_the_blocks_and_refuses_the_rest() {
        let entries: Vec<Entry> = (1..=3).map(|n| Entry { ip: ip(&format!("203.0.113.{n}")), until: Some(NOW + 60) }).collect();
        let settings = ResponseConfig { max_blocks: 2, ..ResponseConfig::default() };
        let (blocks, refused) = screen(&entries, &Context::default(), &settings, NOW);
        assert_eq!(blocks.len(), 2);
        assert_eq!(refused, vec![Refusal { ip: ip("203.0.113.3"), reason: "limit" }]);
    }

    #[test]
    fn the_plan_adds_what_is_missing_and_removes_only_what_is_no_longer_wanted() {
        let desired = vec![Block { ip: ip("203.0.113.2"), until: NOW + 60 }, Block { ip: ip("203.0.113.3"), until: NOW + 900 }];
        let current = vec![ip("203.0.113.1"), ip("203.0.113.2")];
        let previous = vec![Block { ip: ip("203.0.113.2"), until: NOW + 60 }];
        let plan_now = plan(&desired, &current, &previous);
        assert_eq!(plan_now.remove, vec![ip("203.0.113.1")]);
        assert_eq!(plan_now.add, vec![Block { ip: ip("203.0.113.3"), until: NOW + 900 }]);
        // a block whose duration changed is replaced, not kept
        let changed = vec![Block { ip: ip("203.0.113.2"), until: NOW + 3600 }];
        let replaced = plan(&changed, &current, &previous);
        assert_eq!(replaced.remove, vec![ip("203.0.113.1"), ip("203.0.113.2")]);
        assert_eq!(replaced.add, vec![Block { ip: ip("203.0.113.2"), until: NOW + 3600 }]);
    }

    #[test]
    fn a_failed_add_is_reported_and_not_recorded_as_applied() {
        let shared = Rc::new(RefCell::new(World { own: vec![ip("203.0.113.1")], failing: vec![ip("203.0.113.4")], ..World::default() }));
        let mut fw = FakeFirewall(shared.clone());
        let desired = vec![Block { ip: ip("203.0.113.2"), until: NOW + 600 }, Block { ip: ip("203.0.113.4"), until: NOW + 600 }];
        let outcome = reconcile(&mut fw, &desired, &[], NOW);
        assert_eq!(outcome.applied, vec![desired[0]]);
        assert_eq!(outcome.error, Some(Fail::Apply));
        assert_eq!(shared.borrow().calls.join("|"), "remove 203.0.113.1|add 203.0.113.2 600|add 203.0.113.4 600");
        assert_eq!(shared.borrow().own, vec![ip("203.0.113.2")]);
    }

    #[test]
    fn disabling_removes_everything_omnia_added_and_forgets_the_state() {
        let dir = temp("disabled");
        write_state(&dir, "nftables", &[Block { ip: ip("203.0.113.9"), until: NOW + 600 }]);
        let shared = world(&["203.0.113.9"]);
        let mut responder = Responder::new(&dir);
        let report = responder.run(&host(&shared), &config(false), NOW);
        assert_eq!((report.enabled, report.method, report.error, report.applied.len()), (false, "none", "", 0));
        assert_eq!(shared.borrow().cleared, 1);
        assert!(!dir.join(STATE_FILE).exists());
        let again = responder.run(&host(&shared), &config(false), NOW + 60);
        assert_eq!((shared.borrow().cleared, again.error), (1, ""), "nothing left: the firewall is not asked again");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_enabled_run_applies_the_screened_list_and_reports_it() {
        let dir = temp("enabled");
        let shared = world(&[]);
        let mut responder = Responder::new(&dir);
        responder.set_wanted(&doc(json!([{"ip": "203.0.113.9", "until": NOW + 3600}, {"ip": "203.0.113.5", "until": NOW + 3600}])));
        let report = responder.run(&host(&shared), &config(true), NOW);
        assert_eq!((report.enabled, report.method, report.error), (true, "nftables", ""));
        assert_eq!(report.applied, vec![Block { ip: ip("203.0.113.9"), until: NOW + 3600 }]);
        assert_eq!(report.refused, vec![Refusal { ip: ip("203.0.113.5"), reason: "own_address" }]);
        assert_eq!(shared.borrow().calls.join("|"), "add 203.0.113.9 3600");
        let state = read_state(&dir).unwrap();
        assert_eq!((state.method.as_str(), state.applied.len()), ("nftables", 1));
        let second = responder.run(&host(&shared), &config(true), NOW + 60);
        assert_eq!(shared.borrow().calls.join("|"), "add 203.0.113.9 3600", "the same list adds nothing");
        assert!(second.same_state(&report));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_firewall_that_is_off_is_reported_and_left_alone() {
        let dir = temp("firewall-off");
        let shared = Rc::new(RefCell::new(World { ready: Some(Fail::FirewallOff), own: vec![ip("203.0.113.9")], ..World::default() }));
        let mut responder = Responder::new(&dir);
        responder.set_wanted(&doc(json!([{"ip": "203.0.113.8", "until": NOW + 3600}])));
        let report = responder.run(&host(&shared), &config(true), NOW);
        assert_eq!((report.error, report.detected.clone()), ("firewall_off", vec!["windows_firewall_off"]));
        assert!(shared.borrow().calls.is_empty(), "nothing added or removed");
        assert_eq!(shared.borrow().own, vec![ip("203.0.113.9")]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn without_the_server_guard_nothing_new_is_blocked_and_the_blocks_in_place_stay() {
        let dir = temp("no-guard");
        write_state(&dir, "nftables", &[Block { ip: ip("203.0.113.9"), until: NOW + 600 }]);
        let shared = world(&["203.0.113.9"]);
        let mut responder = Responder::new(&dir);
        responder.set_wanted(&doc(json!([{"ip": "203.0.113.8", "until": NOW + 3600}])));
        let failing_guard = FakeHost { world: shared.clone(), context_fails: true, clear_fails: false };
        let report = responder.run(&failing_guard, &config(true), NOW);
        assert_eq!(report.error, "apply_failed");
        assert_eq!(report.applied, vec![Block { ip: ip("203.0.113.9"), until: NOW + 600 }]);
        assert!(shared.borrow().calls.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_changed_method_removes_the_old_blocks_first() {
        let dir = temp("method");
        write_state(&dir, "crowdsec", &[Block { ip: ip("203.0.113.9"), until: NOW + 600 }]);
        let shared = world(&["203.0.113.9"]);
        let mut responder = Responder::new(&dir);
        responder.set_wanted(&doc(json!([{"ip": "203.0.113.8", "until": NOW + 3600}])));
        let report = responder.run(&host(&shared), &config(true), NOW);
        assert_eq!((shared.borrow().cleared, report.error), (1, ""));
        assert_eq!(report.applied, vec![Block { ip: ip("203.0.113.8"), until: NOW + 3600 }]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_method_change_is_refused_while_the_old_method_cannot_be_cleared() {
        let dir = temp("method-clear-fails");
        let old_block = Block { ip: ip("203.0.113.9"), until: NOW + 600 };
        write_state(&dir, "crowdsec", &[old_block]);
        let shared = world(&["203.0.113.9"]);
        let failing_clear = FakeHost { clear_fails: true, ..host(&shared) };
        let mut responder = Responder::new(&dir);
        responder.set_wanted(&doc(json!([{"ip": "203.0.113.8", "until": NOW + 3600}])));

        let report = responder.run(&failing_clear, &config(true), NOW);

        assert_eq!(report.error, "apply_failed");
        assert_eq!((report.method, report.applied.clone()), ("crowdsec", vec![old_block]), "the report names what is still in force");
        let state = read_state(&dir).unwrap();
        assert_eq!(state.method, "crowdsec");
        assert_eq!(state.applied, vec![old_block]);
        assert!(shared.borrow().calls.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_state_report_carries_the_fields_the_server_reads() {
        let report = Report {
            enabled: true,
            method: "nftables",
            detected: vec!["ufw"],
            applied: vec![Block { ip: ip("203.0.113.9"), until: NOW + 600 }],
            refused: vec![Refusal { ip: ip("192.168.1.5"), reason: "protected_lan" }],
            error: "",
            checked_at: NOW,
        };
        assert_eq!(
            report.to_json(),
            json!({
                "enabled": true, "method": "nftables", "detected": ["ufw"],
                "applied": [{"ip": "203.0.113.9", "until": NOW + 600}],
                "refused": [{"ip": "192.168.1.5", "reason": "protected_lan"}],
                "error": "", "checked_at": NOW,
            })
        );
    }

    #[test]
    fn the_report_goes_out_on_a_change_and_at_least_hourly() {
        let mut responder = Responder::new(&temp("report"));
        let base = Instant::now();
        let first = Report::new(NOW);
        assert!(responder.report_due(&first, base));
        assert!(!responder.report_due(&Report { checked_at: NOW + 60, ..first.clone() }, base + Duration::from_secs(60)));
        let changed = Report { error: "apply_failed", ..first.clone() };
        assert!(responder.report_due(&changed, base + Duration::from_secs(120)));
        assert!(responder.report_due(&changed, base + REPORT_EVERY + Duration::from_secs(200)));
    }

    #[test]
    fn a_document_without_response_is_parsed_as_no_entries_and_blocks_nothing() {
        assert_eq!(parse_document(&json!({})), Vec::new());
        assert_eq!(parse_document(&json!({"blocks": "x"})), Vec::new());
        assert_eq!(parse_document(&json!({"blocks": [{"ip": "203.0.113.9"}]})), vec![Entry { ip: ip("203.0.113.9"), until: None }]);
    }
}
