// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The host firewall belongs to the host (ADR 0001 section 3). Every block (canary hits, failed
//! logins, quarantines, the re-apply at boot) goes through [`blocks::block`]: an app-level refusal
//! always, then by mode (`mode`) nothing more, a proposal for the host's own tool, or a rule in
//! Omnia's own chain `OMNIA-INPUT` (`chain`). Omnia never writes a rule into `INPUT` or `FORWARD`
//! directly: on Linux the only change there is the one jump to its chain.
//!
//! Backends per system: Linux iptables/ip6tables (`OMNIA-INPUT`), Windows `netsh advfirewall`
//! (a block rule per direction named `Omnia quarantine <ip>`), macOS pf (the table
//! `omnia_quarantine` of the anchor `omnia` the owner loads once); on Windows and macOS only
//! IPv4 rules. Programs run with argument lists, never a shell, and only with parsed values.
//! `GET /api/security/enforcement` says whether Omnia may change the firewall: only in
//! `own_chain` mode, and only with the permission (Linux `CAP_NET_ADMIN`, Windows an elevated
//! service, macOS root); backend/deploy/README-firewall.md explains how the owner grants it.

pub mod addr;
pub mod blocks;
pub mod chain;
pub mod legacy;
pub mod mode;
mod native;
pub mod proposal;
pub mod routes;

pub use blocks::{block, is_blocked, unblock, BlockOutcome, BlockRequest, Source};

use axum::extract::{Query, State};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;
use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::Ipv4Addr;
use std::process::{Command, Output, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Tests only (honoured when `threats::is_test_env`): the iptables program to run instead of
/// `iptables` (a fake script).
pub const IPTABLES_ENV: &str = "OMNIA_IPTABLES";
/// Tests only, like `OMNIA_IPTABLES`: the netsh program (Windows backend).
pub const NETSH_ENV: &str = "OMNIA_NETSH";
/// Tests only, like `OMNIA_IPTABLES`: the pfctl program (macOS backend).
pub const PFCTL_ENV: &str = "OMNIA_PFCTL";
const PROBE_TTL: Duration = Duration::from_secs(60);
/// A forced re-probe (`?refresh=1`, the "Check again" button) still answers from a probe younger
/// than this: a user clicking repeatedly never runs the firewall program more than once per window.
const FORCED_PROBE_FLOOR: Duration = Duration::from_secs(2);

/// `GET /api/security/enforcement` reasons (fixed ids, translated by the frontend).
pub const AVAILABLE: &str = "available";
pub const NO_PERMISSION: &str = "no_permission";
pub const IPTABLES_MISSING: &str = "iptables_missing";
pub const NETSH_MISSING: &str = "netsh_missing";
pub const PF_MISSING: &str = "pf_missing";
/// pf is off, or pf.conf does not hook the `omnia` anchor, or the anchor is not loaded.
pub const PF_ANCHOR_MISSING: &str = "pf_anchor_missing";
/// The mode is `off` or `propose`: Omnia changes no firewall rule (nothing is even probed).
pub const MODE_OFF: &str = "mode_off";
pub const MODE_PROPOSE: &str = "mode_propose";

static PROBE: Mutex<Option<(Instant, bool, &'static str)>> = Mutex::new(None);

/// The firewall program this build drives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    Iptables,
    Netsh,
    Pf,
}

/// Chosen at build time; all three backends compile (and are tested) on every system.
pub const BACKEND: Backend = if cfg!(windows) {
    Backend::Netsh
} else if cfg!(target_os = "macos") {
    Backend::Pf
} else {
    Backend::Iptables
};

impl Backend {
    fn command(self) -> Command {
        let (env, default) = match self {
            Self::Iptables => (IPTABLES_ENV, "iptables"),
            Self::Netsh => (NETSH_ENV, "netsh"),
            Self::Pf => (PFCTL_ENV, "pfctl"),
        };
        // The override is honoured only in test runs, so a stray variable cannot swap the firewall tool
        let program = crate::threats::is_test_env()
            .then(|| std::env::var(env).ok())
            .flatten()
            .filter(|p| !p.is_empty())
            .unwrap_or_else(|| default.into());
        Command::new(program)
    }

    fn run<S: AsRef<std::ffi::OsStr>>(self, args: &[S]) -> std::io::Result<Output> {
        self.command().args(args).output()
    }

    /// Runs with `input` on stdin (pf reads an anchor ruleset from `-f -`).
    fn run_with_input(self, args: &[String], input: &str) -> std::io::Result<Output> {
        use std::io::Write;
        let mut child = self.command().args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(input.as_bytes())?;
        }
        child.wait_with_output()
    }
}

fn failure_of(backend: Backend, output: &Output) -> String {
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    match backend {
        Backend::Iptables => format!("iptables permission notice: {}", if stderr.is_empty() { "Non-root process".into() } else { stderr }),
        // netsh prints its errors on stdout
        Backend::Netsh => format!("netsh notice: {}", if stdout.is_empty() { stderr } else { stdout }),
        Backend::Pf => format!("pfctl notice: {stderr}"),
    }
}

fn valid_ipv4(ip: &str) -> Option<Ipv4Addr> {
    ip.parse::<Ipv4Addr>().ok().filter(|a| !a.is_unspecified() && !a.is_broadcast())
}

/// (check, add, delete) argument lists of one quarantine unit.
type Unit = (Vec<String>, Vec<String>, Vec<String>);

/// The quarantine units of one address for a backend.
fn quarantine_units(backend: Backend, ip: Ipv4Addr) -> Vec<Unit> {
    match backend {
        // iptables rules live in OMNIA-INPUT only (`chain`)
        Backend::Iptables => Vec::new(),
        Backend::Netsh => native::NETSH_DIRS
            .iter()
            .map(|d| (native::netsh_quarantine("show", ip, d), native::netsh_quarantine("add", ip, d), native::netsh_quarantine("delete", ip, d)))
            .collect(),
        Backend::Pf => vec![(native::pf_quarantine("show", None), native::pf_quarantine("add", Some(ip)), native::pf_quarantine("delete", Some(ip)))],
    }
}

/// Whether a check command says the rule is in place: netsh `show rule` and pf `-T show` list
/// what they have, so the rule itself must be listed.
fn check_ok(backend: Backend, ip: &str, output: &Output) -> bool {
    if !output.status.success() {
        return false;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    match (backend, valid_ipv4(ip)) {
        (Backend::Netsh, Some(addr)) => native::netsh_lists(&stdout, &native::netsh_quarantine_name(addr)),
        (Backend::Pf, Some(addr)) => native::pf_lists(&stdout, addr),
        _ => false,
    }
}

/// What the startup re-apply did, shown by `GET /api/security/enforcement`.
static REAPPLY: Mutex<Option<serde_json::Value>> = Mutex::new(None);

/// At startup: every quarantine still valid goes through [`blocks::block`] again (chain rules
/// and the pf table do not survive a reboot); expired ones are swept first. Behind a trusted
/// proxy the canary's own quarantines never reach the host firewall (B10).
pub async fn reapply_quarantine(pool: &sqlx::SqlitePool) {
    let summary = blocks::reapply_at_boot(pool, std::sync::Arc::new(chain::SystemRunner), None).await;
    if summary["devices"].as_u64().unwrap_or(0) > 0 {
        *REAPPLY.lock().unwrap_or_else(|e| e.into_inner()) = Some(summary);
    }
}

/// At startup, before any loop that asks [`mode::last_read`] is spawned (Omnia Shield's expiry and
/// verify jobs, the re-apply below): the mode is read, the rules older versions wrote straight
/// into `INPUT`/`FORWARD` are taken out once (`legacy`), and the protections follow the mode.
pub async fn prepare_at_startup(pool: &sqlx::SqlitePool) {
    prepare_with(pool, std::sync::Arc::new(chain::SystemRunner)).await;
}

async fn prepare_with(pool: &sqlx::SqlitePool, runner: std::sync::Arc<dyn chain::Runner>) -> mode::Mode {
    let mode = mode::load(pool).await;
    legacy::run_once(pool, runner).await;
    crate::shield::proposals::follow_mode(pool, mode).await;
    if mode != mode::Mode::OwnChain {
        mark_quarantines_not_enforced(pool).await;
    }
    mode
}

/// Outside `own_chain` no quarantine has a firewall rule: rows that said so are corrected.
pub(crate) async fn mark_quarantines_not_enforced(pool: &sqlx::SqlitePool) {
    let has_column: Option<i64> = sqlx::query_scalar("SELECT 1 FROM pragma_table_info('Quarantined_Devices') WHERE name = 'enforcement'").fetch_optional(pool).await.unwrap_or(None);
    if has_column.is_none() {
        return;
    }
    match sqlx::query("UPDATE Quarantined_Devices SET enforcement = 'recorded_only' WHERE enforcement = 'firewall'").execute(pool).await {
        Ok(r) if r.rows_affected() > 0 => tracing::warn!("host firewall: {} quarantine(s) no longer enforced by a firewall rule (mode {})", r.rows_affected(), mode::last_read().as_str()),
        Ok(_) => {}
        Err(e) => tracing::warn!("host firewall: quarantine enforcement not updated: {e}"),
    }
}

/// Startup: the re-apply, then a sweep of expired blocks, proposals, rules and quarantines every
/// minute. The loop is off in test runs (tests call `blocks::sweep` themselves).
pub async fn start(pool: sqlx::SqlitePool) {
    reapply_quarantine(&pool).await;
    if crate::threats::is_test_env() {
        return;
    }
    let mut tick = tokio::time::interval(SWEEP_EVERY);
    tick.tick().await;
    loop {
        tick.tick().await;
        blocks::sweep(&pool, std::sync::Arc::new(chain::SystemRunner), crate::util_time::now_secs()).await;
    }
}

const SWEEP_EVERY: Duration = Duration::from_secs(60);

/// The Windows rules or the pf table entry of an IPv4 address (blocking), all or nothing.
/// Called by `blocks` in `own_chain` mode only; on Linux the rules go through `chain` and this
/// refuses. Returns whether the rules are in place and a log line.
pub(crate) fn apply_drop(ip: &str) -> (bool, String) {
    if BACKEND == Backend::Iptables {
        return (false, "iptables rules go into OMNIA-INPUT only".into());
    }
    let Some(addr) = valid_ipv4(ip) else {
        return (false, "firewall rule not applied: invalid IPv4 address".into());
    };
    let mut added: Vec<Vec<String>> = Vec::new();
    for (check, add, delete) in quarantine_units(BACKEND, addr) {
        if BACKEND.run(&check).is_ok_and(|o| check_ok(BACKEND, ip, &o)) {
            continue;
        }
        let outcome = match BACKEND.run(&add) {
            Ok(o) if o.status.success() => Ok(()),
            Ok(o) => Err(failure_of(BACKEND, &o)),
            Err(e) => Err(format!("firewall command error: {e}")),
        };
        if let Err(log) = outcome {
            for done in added {
                let _ = BACKEND.run(&done);
            }
            return (false, log);
        }
        added.push(delete);
    }
    if BACKEND == Backend::Pf {
        for kill in native::pf_kill_states(addr) {
            let _ = BACKEND.run(&kill);
        }
        return (true, format!("pf table {}/{} holds {ip}", native::PF_ANCHOR, native::PF_TABLE));
    }
    (true, format!("Windows Firewall rules active: {} (in and out)", native::netsh_quarantine_name(addr)))
}

/// Removes the rules `apply_drop` added (blocking, Windows and macOS). Failures are ignored.
pub(crate) fn remove_drop(ip: &str) {
    if let Some(addr) = valid_ipv4(ip) {
        for (_, _, delete) in quarantine_units(BACKEND, addr) {
            let _ = BACKEND.run(&delete);
        }
    }
}

/// One iptables call for Omnia Shield (blocking): `op` is `-C`, `-I` or `-D`, `rule` an argument
/// list built only from validated values (`shield::rules`). Only in `own_chain` mode, and only
/// into Omnia's own chains: `INPUT` becomes `OMNIA-INPUT`, `FORWARD` becomes `OMNIA-FORWARD`
/// (each created with its one jump), and an `ACCEPT` becomes a `RETURN`, so an allowed source
/// goes on to the host's own rules instead of being accepted ahead of them. Err holds a log line.
/// Linux only: see `shield_native`.
pub fn shield_rule(op: &'static str, chain: &'static str, rule: &[String]) -> Result<(), String> {
    shield_rule_with(&chain::SystemRunner, mode::last_read(), op, chain, rule)
}

fn shield_rule_with(runner: &dyn chain::Runner, mode: mode::Mode, op: &'static str, host_chain: &str, rule: &[String]) -> Result<(), String> {
    if mode != mode::Mode::OwnChain {
        return Err(format!("host firewall mode is {}: Omnia changes no firewall rule", mode.as_str()));
    }
    let Some(own) = chain::own_chain_of(host_chain) else {
        return Err(format!("Omnia writes no rule for {host_chain}"));
    };
    if op == "-I" {
        chain::ensure_own_chain(runner, chain::Family::V4, host_chain)?;
    }
    let mut args: Vec<String> = vec![op.to_string(), own.to_string()];
    args.extend(rule.iter().map(|w| if w == "ACCEPT" { "RETURN".to_string() } else { w.clone() }));
    let ran = runner.run(chain::Family::V4, &args);
    if ran.ok {
        Ok(())
    } else {
        Err(format!("iptables permission notice: {}", if ran.error.is_empty() { "Non-root process".into() } else { ran.error }))
    }
}

/// What Omnia Shield asks of this host's firewall for a whole protection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShieldOp {
    Apply,
    Remove,
    Ensure,
}

/// Omnia Shield on Windows and macOS (blocking): `rules` are the iptables argument lists of
/// `shield::rules::host_rules`, read back, validated again and put in place as one Windows block
/// rule per port (every address but the allowed sources) or one pf sub-anchor
/// `omnia/shield-<id>`. None on Linux: `shield::host` then drives iptables rule by rule.
/// The result is (all in place, log line), like `shield::host::apply`.
pub fn shield_native(op: ShieldOp, chain: &str, rules: &[Vec<String>]) -> Option<(bool, String)> {
    match BACKEND {
        Backend::Iptables => None,
        Backend::Netsh => Some(shield_netsh(op, chain, rules)),
        Backend::Pf => Some(shield_pf(op, rules)),
    }
}

fn shield_netsh(op: ShieldOp, chain: &str, rules: &[Vec<String>]) -> (bool, String) {
    let netsh = Backend::Netsh;
    let Some((id, ports)) = native::group_shield_rules(rules) else {
        return (false, "shield rules not understood: nothing changed".into());
    };
    let named: Vec<(String, Vec<String>)> = ports.iter().filter_map(|p| native::netsh_shield_rule(id, p)).collect();
    let delete_all = || {
        for (name, _) in &named {
            let _ = netsh.run(&native::netsh_by_name("delete", name));
        }
    };
    if op == ShieldOp::Remove {
        delete_all();
        return (true, "removed".into());
    }
    // Windows Firewall filters only traffic to this host, never traffic routed through it
    if chain != "INPUT" {
        return (false, "Windows Firewall filters only this host's own traffic: rules for another device cannot be applied here".into());
    }
    let present = |name: &str| {
        netsh.run(&native::netsh_by_name("show", name)).is_ok_and(|o| o.status.success() && native::netsh_lists(&String::from_utf8_lossy(&o.stdout), name))
    };
    if op == ShieldOp::Ensure && named.iter().all(|(name, _)| present(name)) {
        return (true, "in place".into());
    }
    // delete first: an add never doubles a rule that is already there
    delete_all();
    for (_, add) in &named {
        let log = match netsh.run(add) {
            Ok(o) if o.status.success() => continue,
            Ok(o) => failure_of(netsh, &o),
            Err(e) => format!("firewall command error: {e}"),
        };
        delete_all();
        return (false, log);
    }
    (true, format!("{} Windows Firewall rules (Omnia shield {id})", named.len()))
}

fn shield_pf(op: ShieldOp, rules: &[Vec<String>]) -> (bool, String) {
    let pf = Backend::Pf;
    let Some((id, ports)) = native::group_shield_rules(rules) else {
        return (false, "shield rules not understood: nothing changed".into());
    };
    let anchor = native::pf_shield_anchor(id);
    let args = |tail: &[&str]| -> Vec<String> { ["-a", anchor.as_str()].iter().chain(tail).map(|s| s.to_string()).collect() };
    match op {
        ShieldOp::Remove => {
            let _ = pf.run(&args(&["-F", "rules"]));
            return (true, "removed".into());
        }
        ShieldOp::Ensure => {
            let loaded = pf.run(&args(&["-s", "rules"])).is_ok_and(|o| o.status.success() && !String::from_utf8_lossy(&o.stdout).trim().is_empty());
            if loaded {
                return (true, "in place".into());
            }
        }
        ShieldOp::Apply => {}
    }
    // `-f -` replaces the whole sub-anchor: applying twice never doubles a rule
    match pf.run_with_input(&args(&["-f", "-"]), &native::pf_shield_ruleset(&ports)) {
        Ok(o) if o.status.success() => (true, format!("pf anchor {anchor} loaded")),
        Ok(o) => (false, failure_of(pf, &o)),
        Err(e) => (false, format!("firewall command error: {e}")),
    }
}

/// Whether Omnia may change this host's firewall, with the reason id. Only in `own_chain` mode
/// (the last mode read, see `mode::last_read`); otherwise nothing is probed and the reason is
/// `mode_off` or `mode_propose`. The probe is cached for 60 s.
/// Linux: `iptables -L INPUT -n`. Windows: netsh present and the process elevated.
/// macOS: pfctl present, run as root, pf enabled and the `omnia` anchor hooked and loaded.
/// Every probe only reads.
pub async fn probe() -> (bool, &'static str) {
    probe_with(false).await
}

/// [`probe`] after reading the mode stored in `pool`.
pub async fn probe_for(pool: &sqlx::SqlitePool) -> (bool, &'static str) {
    mode::load(pool).await;
    probe().await
}

fn mode_refusal(mode: mode::Mode) -> Option<&'static str> {
    match mode {
        mode::Mode::Off => Some(MODE_OFF),
        mode::Mode::Propose => Some(MODE_PROPOSE),
        mode::Mode::OwnChain => None,
    }
}

/// The cached probe answer still valid for this request: younger than `PROBE_TTL`, or, when the
/// caller forces a new probe, younger than `FORCED_PROBE_FLOOR`.
fn cached_answer(entry: Option<(Instant, bool, &'static str)>, force: bool) -> Option<(bool, &'static str)> {
    let (at, ok, reason) = entry?;
    let ttl = if force { FORCED_PROBE_FLOOR } else { PROBE_TTL };
    (at.elapsed() < ttl).then_some((ok, reason))
}

/// `probe`, or with `force` a new probe that ignores the 60 s cache (the owner just granted or
/// removed the permission and asked to check again).
async fn probe_with(force: bool) -> (bool, &'static str) {
    if let Some(reason) = mode_refusal(mode::last_read()) {
        return (false, reason);
    }
    if let Some(answer) = cached_answer(*PROBE.lock().unwrap_or_else(|e| e.into_inner()), force) {
        return answer;
    }
    let result = tokio::task::spawn_blocking(|| probe_now(BACKEND)).await.unwrap_or((false, NO_PERMISSION));
    *PROBE.lock().unwrap_or_else(|e| e.into_inner()) = Some((Instant::now(), result.0, result.1));
    result
}

fn stdout_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn probe_now(backend: Backend) -> (bool, &'static str) {
    match backend {
        Backend::Iptables => match backend.run(&["-w", "-L", "INPUT", "-n"]) {
            Ok(o) if o.status.success() => (true, AVAILABLE),
            Ok(_) => (false, NO_PERMISSION),
            Err(e) if e.kind() == ErrorKind::NotFound => (false, IPTABLES_MISSING),
            Err(_) => (false, NO_PERMISSION),
        },
        Backend::Netsh => match backend.run(&["advfirewall", "show", "currentprofile", "state"]) {
            Err(e) if e.kind() == ErrorKind::NotFound => (false, NETSH_MISSING),
            Err(_) => (false, NO_PERMISSION),
            Ok(_) => {
                // only an elevated process may add firewall rules; asking whoami changes nothing
                let groups = Command::new("whoami").args(["/groups", "/fo", "csv", "/nh"]).output();
                match groups {
                    Ok(o) if o.status.success() && native::windows_elevated(&stdout_of(&o)) => (true, AVAILABLE),
                    _ => (false, NO_PERMISSION),
                }
            }
        },
        Backend::Pf => {
            let info = match backend.run(&["-s", "info"]) {
                Err(e) if e.kind() == ErrorKind::NotFound => return (false, PF_MISSING),
                Ok(o) if o.status.success() => stdout_of(&o),
                _ => return (false, NO_PERMISSION),
            };
            let main_rules = backend.run(&["-s", "rules"]).map(|o| stdout_of(&o)).unwrap_or_default();
            let anchor_rules = backend.run(&["-a", native::PF_ANCHOR, "-s", "rules"]).map(|o| stdout_of(&o)).unwrap_or_default();
            if native::pf_ready(&info, &main_rules, &anchor_rules) {
                (true, AVAILABLE)
            } else {
                (false, PF_ANCHOR_MISSING)
            }
        }
    }
}

/// `GET /api/security/enforcement`; `?refresh=1` probes again instead of answering from the cache.
pub async fn enforcement(State(ctx): State<crate::context::AppContext>, Query(params): Query<HashMap<String, String>>) -> Response {
    mode::load(&ctx.pool).await;
    let force = params.get("refresh").map(String::as_str) == Some("1");
    let (available, reason) = probe_with(force).await;
    let mut body = json!({ "firewall_available": available, "reason": reason });
    // only after a startup re-apply had quarantined devices to put back
    if let Some(reapply) = REAPPLY.lock().unwrap_or_else(|e| e.into_inner()).clone() {
        body["quarantine_reapply"] = reapply;
    }
    Json(body).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_and_macos_quarantine_units_hold_only_the_address() {
        let ip: Ipv4Addr = "203.0.113.9".parse().unwrap();
        let netsh = quarantine_units(Backend::Netsh, ip);
        assert_eq!(netsh.len(), 2, "in and out");
        assert_eq!(netsh[0].0.join(" "), "advfirewall firewall show rule name=Omnia quarantine 203.0.113.9 dir=in");
        assert_eq!(netsh[1].1.join(" "), "advfirewall firewall add rule name=Omnia quarantine 203.0.113.9 dir=out remoteip=203.0.113.9 action=block enable=yes");
        let pf = quarantine_units(Backend::Pf, ip);
        assert_eq!(pf[0].1.join(" "), "-a omnia -t omnia_quarantine -T add 203.0.113.9");
        assert!(quarantine_units(Backend::Iptables, ip).is_empty(), "iptables goes through OMNIA-INPUT only");
        assert_eq!(valid_ipv4("255.255.255.255"), None);
    }

    #[test]
    fn shield_rules_go_only_into_omnias_chain_and_only_in_own_chain_mode() {
        use chain::testing::Recorder;
        let rule: Vec<String> = ["-s", "10.55.1.0/24", "-p", "tcp", "--dport", "445", "-j", "ACCEPT"].iter().map(|s| s.to_string()).collect();
        let r = Recorder::default();
        for mode in [mode::Mode::Off, mode::Mode::Propose] {
            assert!(shield_rule_with(&r, mode, "-I", "INPUT", &rule).is_err());
        }
        assert!(shield_rule_with(&r, mode::Mode::OwnChain, "-I", "OUTPUT", &rule).is_err());
        assert!(r.lines().is_empty(), "nothing run: {:?}", r.lines());
        shield_rule_with(&r, mode::Mode::OwnChain, "-I", "INPUT", &rule).unwrap();
        assert_eq!(r.lines().last().unwrap(), "iptables -I OMNIA-INPUT -s 10.55.1.0/24 -p tcp --dport 445 -j RETURN");
        shield_rule_with(&r, mode::Mode::OwnChain, "-D", "FORWARD", &rule).unwrap();
        assert_eq!(r.lines().last().unwrap(), "iptables -D OMNIA-FORWARD -s 10.55.1.0/24 -p tcp --dport 445 -j RETURN");
        assert!(r.lines().iter().all(|l| !(l.contains(" INPUT ") || l.contains(" FORWARD ")) || l.ends_with("-j OMNIA-INPUT")));
    }

    #[tokio::test]
    async fn startup_reads_the_mode_before_any_loop_and_off_mode_reports_nothing_enforced() {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        for sql in [
            "CREATE TABLE system_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
            "CREATE TABLE Quarantined_Devices (mac_address TEXT PRIMARY KEY, ip_address TEXT, enforcement TEXT)",
            "INSERT INTO system_settings VALUES ('host_firewall_mode', 'off')",
            "INSERT INTO Quarantined_Devices VALUES ('AA', '203.0.113.9', 'firewall')",
        ] {
            sqlx::query(sql).execute(&pool).await.unwrap();
        }
        let r = std::sync::Arc::new(chain::testing::Recorder { present: true, ..Default::default() });
        assert_eq!(prepare_with(&pool, r.clone()).await, mode::Mode::Off);
        if BACKEND == Backend::Iptables {
            assert!(r.lines().contains(&"iptables -D INPUT -s 203.0.113.9 -j DROP".to_string()), "{:?}", r.lines());
        }
        let enforcement: String = sqlx::query_scalar("SELECT enforcement FROM Quarantined_Devices").fetch_one(&pool).await.unwrap();
        assert_eq!(enforcement, "recorded_only");
    }

    #[test]
    fn a_forced_probe_skips_the_cache_but_not_a_probe_of_the_last_seconds() {
        let fresh = Some((Instant::now(), false, NO_PERMISSION));
        assert_eq!(cached_answer(fresh, false), Some((false, NO_PERMISSION)));
        assert_eq!(cached_answer(fresh, true), Some((false, NO_PERMISSION)), "younger than the floor");
        let older = Instant::now().checked_sub(Duration::from_secs(10)).map(|at| (at, false, NO_PERMISSION));
        assert_eq!(cached_answer(older, false), Some((false, NO_PERMISSION)), "still inside the 60 s cache");
        assert_eq!(cached_answer(older, true), None, "Check again probes the firewall again");
        let expired = Instant::now().checked_sub(Duration::from_secs(61)).map(|at| (at, true, AVAILABLE));
        assert_eq!(cached_answer(expired, false), None);
        assert_eq!(cached_answer(None, false), None);
    }

    #[test]
    fn this_build_drives_its_own_system_firewall() {
        let expected = if cfg!(windows) {
            Backend::Netsh
        } else if cfg!(target_os = "macos") {
            Backend::Pf
        } else {
            Backend::Iptables
        };
        assert_eq!(BACKEND, expected);
    }
}
