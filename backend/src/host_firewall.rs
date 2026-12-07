// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The drop rules a quarantine puts in this host's firewall, and whether Omnia may change the
//! firewall at all (`GET /api/security/enforcement`). One backend per system behind the same
//! functions: Linux iptables (`INPUT` and `FORWARD`), Windows `netsh advfirewall` (a block rule
//! per direction named `Omnia quarantine <ip>`), macOS pf (the table `omnia_quarantine` of the
//! anchor `omnia` the owner loads once). Programs run with argument lists, never a shell, and
//! only with validated values.
//!
//! The rules only stop traffic that reaches or is routed through this machine: devices that talk
//! to each other on the same switch are not blocked by Omnia. Without the permission (Linux
//! `CAP_NET_ADMIN`, Windows an elevated service, macOS root) every call fails and an isolation is
//! only recorded; backend/deploy/README-firewall.md explains how the owner can grant it.

mod native;

use axum::extract::Query;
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
/// The chains a quarantine drops in: traffic to this host and traffic routed through it.
pub const CHAINS: [&str; 2] = ["INPUT", "FORWARD"];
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

    /// The units one quarantine puts in place (iptables chains, Windows directions, one pf entry).
    fn units(self) -> usize {
        match self {
            Self::Iptables => CHAINS.len(),
            Self::Netsh => native::NETSH_DIRS.len(),
            Self::Pf => 1,
        }
    }
}

fn iptables(args: &[&str]) -> std::io::Result<Output> {
    Backend::Iptables.run(args)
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

fn failure(output: &Output) -> String {
    failure_of(Backend::Iptables, output)
}

/// The iptables arguments of one drop rule: `op` is `-C` (check), `-I` (insert) or `-D` (delete).
pub fn rule_args(op: &'static str, chain: &'static str, ip: &str) -> Vec<String> {
    [op, chain, "-s", ip, "-j", "DROP"].iter().map(|a| a.to_string()).collect()
}

/// One rule to put back at startup: run `check` and, only when it fails, `add`.
#[derive(Debug, Clone, PartialEq)]
pub struct RuleStep {
    pub ip: String,
    pub check: Vec<String>,
    pub add: Vec<String>,
}

fn valid_ipv4(ip: &str) -> Option<Ipv4Addr> {
    ip.parse::<Ipv4Addr>().ok().filter(|a| !a.is_unspecified() && !a.is_broadcast())
}

/// (check, add, delete) argument lists of one quarantine unit.
type Unit = (Vec<String>, Vec<String>, Vec<String>);

/// The quarantine units of one address for a backend.
fn quarantine_units(backend: Backend, ip: Ipv4Addr) -> Vec<Unit> {
    let text = ip.to_string();
    match backend {
        Backend::Iptables => CHAINS.iter().map(|c| (rule_args("-C", c, &text), rule_args("-I", c, &text), rule_args("-D", c, &text))).collect(),
        Backend::Netsh => native::NETSH_DIRS
            .iter()
            .map(|d| (native::netsh_quarantine("show", ip, d), native::netsh_quarantine("add", ip, d), native::netsh_quarantine("delete", ip, d)))
            .collect(),
        Backend::Pf => vec![(native::pf_quarantine("show", None), native::pf_quarantine("add", Some(ip)), native::pf_quarantine("delete", Some(ip)))],
    }
}

/// Pure plan for the `Quarantined_Devices` rows (their `ip_address`) on iptables: one
/// check-then-insert step per chain for every valid, distinct IPv4 address; empty, `0.0.0.0`
/// and invalid addresses are skipped (those isolations stay recorded only).
pub fn reapply_plan<'a>(ips: impl IntoIterator<Item = Option<&'a str>>) -> Vec<RuleStep> {
    reapply_plan_for(Backend::Iptables, ips)
}

/// `reapply_plan` for any backend.
pub fn reapply_plan_for<'a>(backend: Backend, ips: impl IntoIterator<Item = Option<&'a str>>) -> Vec<RuleStep> {
    let mut seen = std::collections::BTreeSet::new();
    let mut steps = Vec::new();
    for ip in ips.into_iter().flatten().map(str::trim) {
        let Some(addr) = valid_ipv4(ip).filter(|_| seen.insert(ip.to_string())) else { continue };
        for (check, add, _) in quarantine_units(backend, addr) {
            steps.push(RuleStep { ip: ip.to_string(), check, add });
        }
    }
    steps
}

/// Whether a check command says the rule is in place. iptables `-C` answers by its exit status;
/// netsh `show rule` and pf `-T show` list what they have, so the rule itself must be listed.
fn check_ok(backend: Backend, ip: &str, output: &Output) -> bool {
    if !output.status.success() {
        return false;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    match (backend, valid_ipv4(ip)) {
        (Backend::Iptables, _) => true,
        (Backend::Netsh, Some(addr)) => native::netsh_lists(&stdout, &native::netsh_quarantine_name(addr)),
        (Backend::Pf, Some(addr)) => native::pf_lists(&stdout, addr),
        (_, None) => false,
    }
}

/// Runs a plan (blocking): a step whose rule is already present is skipped (idempotent).
/// Returns (rules added or already present, failures).
pub fn run_plan(steps: &[RuleStep]) -> (usize, usize) {
    let backend = BACKEND;
    let present = |step: &RuleStep| backend.run(&step.check).is_ok_and(|o| check_ok(backend, &step.ip, &o));
    let add = |step: &RuleStep| backend.run(&step.add).is_ok_and(|o| o.status.success());
    steps.iter().fold((0, 0), |(ok, failed), step| if present(step) || add(step) { (ok + 1, failed) } else { (ok, failed + 1) })
}

/// What the startup re-apply did, shown by `GET /api/security/enforcement`.
static REAPPLY: Mutex<Option<serde_json::Value>> = Mutex::new(None);

/// At startup: puts the drop rules of every `Quarantined_Devices` row back (iptables rules and
/// the pf table do not survive a reboot; Windows rules do, and are then found in place). When
/// the firewall cannot be changed, logs that once and leaves the rows as they are: those
/// isolations are recorded only.
/// Behind a trusted proxy (`!firewall::host_firewall_bans_allowed()`) the canary's own quarantines
/// stay out of the firewall: their address may have come from `X-Forwarded-For` (security test
/// 2026-11-17, B10). Isolations an administrator asked for are put back as before.
pub async fn reapply_quarantine(pool: &sqlx::SqlitePool) {
    let rows = match quarantine_rows(pool, crate::firewall::host_firewall_bans_allowed()).await {
        Ok(rows) => rows,
        Err(e) => {
            tracing::warn!("quarantine rules not re-applied, rows unreadable: {e}");
            return;
        }
    };
    let steps = reapply_plan_for(BACKEND, rows.iter().map(Option::as_deref));
    if steps.is_empty() {
        return;
    }
    let units = BACKEND.units();
    let devices = steps.len() / units;
    let (available, reason) = probe().await;
    let summary = if available {
        let (ok, failed) = tokio::task::spawn_blocking(move || run_plan(&steps)).await.unwrap_or((0, devices * units));
        tracing::info!("quarantine firewall rules re-applied for {devices} devices: {ok} in place, {failed} failed");
        json!({ "devices": devices, "enforcement": if failed == 0 { "firewall" } else { "partial" }, "rules_in_place": ok, "rules_failed": failed })
    } else {
        tracing::warn!("firewall not available ({reason}): {devices} quarantined devices stay recorded only");
        json!({ "devices": devices, "enforcement": "recorded_only", "reason": reason })
    };
    *REAPPLY.lock().unwrap_or_else(|e| e.into_inner()) = Some(summary);
}

/// The `ip_address` of the quarantine rows whose drop rules go back in at startup: all of them, or
/// without the canary's automatic ones when header addresses are possible.
pub async fn quarantine_rows(pool: &sqlx::SqlitePool, header_free: bool) -> Result<Vec<Option<String>>, sqlx::Error> {
    if header_free {
        return sqlx::query_scalar("SELECT ip_address FROM Quarantined_Devices").fetch_all(pool).await;
    }
    let prefix = crate::canary::AUTO_CONTAINMENT_REASON;
    let rows: Vec<Option<String>> = sqlx::query_scalar(
        "SELECT ip_address FROM Quarantined_Devices WHERE reason IS NULL OR substr(reason, 1, length(?1)) <> ?1",
    )
    .bind(prefix)
    .fetch_all(pool)
    .await?;
    tracing::info!("trusted proxy configured: the canary's automatic quarantines stay recorded only");
    Ok(rows)
}

/// Adds `-s <ip> -j DROP` to every chain (blocking; `ip` must be a validated IPv4 address).
/// All or nothing: when one chain fails, the rules already added are taken out again.
/// Returns whether the rules are in place and a log line. On Windows and macOS the same with
/// the two netsh rules or the pf table entry of the address.
pub fn apply_drop(ip: &str) -> (bool, String) {
    if BACKEND == Backend::Iptables {
        return apply_drop_iptables(ip);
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

fn apply_drop_iptables(ip: &str) -> (bool, String) {
    let mut added = Vec::new();
    for chain in CHAINS {
        let present = iptables(&["-C", chain, "-s", ip, "-j", "DROP"]).is_ok_and(|o| o.status.success());
        if present {
            continue;
        }
        let outcome = match iptables(&["-I", chain, "-s", ip, "-j", "DROP"]) {
            Ok(o) if o.status.success() => Ok(()),
            Ok(o) => Err(failure(&o)),
            Err(e) => Err(format!("Eccezione comando firewall: {e}")),
        };
        if let Err(log) = outcome {
            for done in added {
                let _ = iptables(&["-D", done, "-s", ip, "-j", "DROP"]);
            }
            return (false, log);
        }
        added.push(chain);
    }
    (true, format!("Regole iptables attive: INPUT e FORWARD -s {ip} -j DROP"))
}

/// Removes the rules `apply_drop` added (blocking). Failures (no firewall tool, no permission)
/// are ignored.
pub fn remove_drop(ip: &str) {
    if BACKEND == Backend::Iptables {
        for chain in CHAINS {
            let _ = iptables(&["-D", chain, "-s", ip, "-j", "DROP"]);
        }
        return;
    }
    if let Some(addr) = valid_ipv4(ip) {
        for (_, _, delete) in quarantine_units(BACKEND, addr) {
            let _ = BACKEND.run(&delete);
        }
    }
}

/// One iptables call for Omnia Shield (blocking): `op` is `-C`, `-I` or `-D`, `chain` `INPUT` or
/// `FORWARD`, `rule` an argument list built only from validated values (`shield::rules`).
/// Argument list, no shell. Err holds a log line. Linux only: see `shield_native`.
pub fn shield_rule(op: &'static str, chain: &'static str, rule: &[String]) -> Result<(), String> {
    let args: Vec<&str> = [op, chain].into_iter().chain(rule.iter().map(String::as_str)).collect();
    match iptables(&args) {
        Ok(o) if o.status.success() => Ok(()),
        Ok(o) => Err(failure(&o)),
        Err(e) => Err(format!("firewall command error: {e}")),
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

/// Whether this host's firewall can be changed, with the reason id; cached for 60 s.
/// Linux: `iptables -L INPUT -n`. Windows: netsh present and the process elevated.
/// macOS: pfctl present, run as root, pf enabled and the `omnia` anchor hooked and loaded.
/// Every probe only reads.
pub async fn probe() -> (bool, &'static str) {
    probe_with(false).await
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
        Backend::Iptables => match iptables(&["-L", "INPUT", "-n"]) {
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
pub async fn enforcement(Query(params): Query<HashMap<String, String>>) -> Response {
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
    fn reapply_plan_checks_before_inserting_in_both_chains() {
        let rows = [Some("203.0.113.9"), None, Some(""), Some("0.0.0.0"), Some("not-an-ip"), Some(" 203.0.113.9 "), Some("198.51.100.4")];
        let plan = reapply_plan(rows);
        let as_text = |args: &[String]| args.join(" ");
        let lines: Vec<(String, String)> = plan.iter().map(|s| (as_text(&s.check), as_text(&s.add))).collect();
        assert_eq!(
            lines,
            [
                ("-C INPUT -s 203.0.113.9 -j DROP".to_string(), "-I INPUT -s 203.0.113.9 -j DROP".to_string()),
                ("-C FORWARD -s 203.0.113.9 -j DROP".into(), "-I FORWARD -s 203.0.113.9 -j DROP".into()),
                ("-C INPUT -s 198.51.100.4 -j DROP".into(), "-I INPUT -s 198.51.100.4 -j DROP".into()),
                ("-C FORWARD -s 198.51.100.4 -j DROP".into(), "-I FORWARD -s 198.51.100.4 -j DROP".into()),
            ]
        );
        assert!(reapply_plan([None, Some("255.255.255.255")]).is_empty());
    }

    #[test]
    fn reapply_plans_of_windows_and_macos_hold_only_valid_addresses() {
        let rows = [Some("203.0.113.9"), Some("203.0.113.9 ; del"), Some("10.0.0.0/8"), Some("198.51.100.4")];
        let netsh = reapply_plan_for(Backend::Netsh, rows);
        assert_eq!(netsh.len(), 4, "two addresses, in and out");
        assert_eq!(netsh[0].check.join(" "), "advfirewall firewall show rule name=Omnia quarantine 203.0.113.9 dir=in");
        assert_eq!(netsh[1].add.join(" "), "advfirewall firewall add rule name=Omnia quarantine 203.0.113.9 dir=out remoteip=203.0.113.9 action=block enable=yes");
        let pf = reapply_plan_for(Backend::Pf, rows);
        let adds: Vec<String> = pf.iter().map(|s| s.add.join(" ")).collect();
        assert_eq!(adds, ["-a omnia -t omnia_quarantine -T add 203.0.113.9", "-a omnia -t omnia_quarantine -T add 198.51.100.4"]);
        assert_eq!(pf[0].check.join(" "), "-a omnia -t omnia_quarantine -T show");
        assert_eq!((Backend::Iptables.units(), Backend::Netsh.units(), Backend::Pf.units()), (2, 2, 1));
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
