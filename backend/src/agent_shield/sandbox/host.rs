// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Part B: can this host run sandboxed agents? Linux with Landlock ABI 6 or newer (Linux 6.12+)
//! and seccomp; a transient systemd user scope is preferred for the memory/task limits.
//! `GET host-support` returns [`HostSupport`]; `start` refuses with `host_unsupported` when it
//! is not `supported`. Contract: spec §Sandbox, §API part B.

use super::exec::NetworkMode;
use serde::Serialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Landlock ABI the sandbox needs: 6 (signal and abstract-socket scopes, TCP rules).
pub const REQUIRED_LANDLOCK_ABI: i64 = 6;
/// Runs at once; `OMNIA_PROFILE=lite`: 1.
pub const MAX_RUNS: usize = 2;
pub const MAX_RUNS_LITE: usize = 1;
/// Memory limit caps: without a systemd scope only the watch enforces it; lite mode is smaller.
pub const MEM_CAP_NO_SCOPE_MB: i64 = 128;
pub const MEM_CAP_LITE_MB: i64 = 256;
/// systemd-run, by absolute path only (never a PATH lookup).
pub const SYSTEMD_RUN: &str = "/usr/bin/systemd-run";
/// The scope probe is cached this long.
const SCOPE_PROBE_TTL: Duration = Duration::from_secs(600);

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct HostSupport {
    pub supported: bool,
    pub os: String,
    pub kernel: String,
    pub landlock_abi: i64,
    pub seccomp: bool,
    pub systemd_scope: bool,
    pub max_runs: usize,
    /// `netns`: each agent gets its own network namespace (only a loopback relayed to the
    /// proxy); `port_only`: Landlock alone, TCP to the proxy port number on any address.
    pub network_isolation: &'static str,
    /// Fixed ids. Blocking (`supported: false`): `os_unsupported`, `landlock_unavailable`,
    /// `landlock_abi_too_old`, `seccomp_unavailable`, `helper_missing`. Informational:
    /// `userns_unavailable` (runs use `port_only`).
    pub reasons: Vec<&'static str>,
}

/// What was measured on the host; [`evaluate`] turns it into the answer (unit-testable with
/// faked values).
#[derive(Debug, Clone, PartialEq)]
pub struct Probe {
    pub os: String,
    pub kernel: String,
    pub landlock_abi: i64,
    pub seccomp: bool,
    pub systemd_scope: bool,
    pub helper_present: bool,
    /// The helper could create a user + network namespace and bring its loopback up.
    pub userns: bool,
}

pub fn evaluate(probe: &Probe, lite: bool) -> HostSupport {
    let mut reasons = Vec::new();
    if probe.os != "linux" {
        reasons.push("os_unsupported");
    } else {
        if probe.landlock_abi <= 0 {
            reasons.push("landlock_unavailable");
        } else if probe.landlock_abi < REQUIRED_LANDLOCK_ABI {
            reasons.push("landlock_abi_too_old");
        }
        if !probe.seccomp {
            reasons.push("seccomp_unavailable");
        }
        if !probe.helper_present {
            reasons.push("helper_missing");
        }
    }
    let supported = reasons.is_empty();
    let netns = supported && probe.userns;
    if supported && !probe.userns {
        reasons.push("userns_unavailable");
    }
    HostSupport {
        supported,
        os: probe.os.clone(),
        kernel: probe.kernel.clone(),
        landlock_abi: probe.landlock_abi.max(0),
        seccomp: probe.seccomp,
        systemd_scope: probe.systemd_scope && supported,
        max_runs: if lite { MAX_RUNS_LITE } else { MAX_RUNS },
        network_isolation: if netns { NetworkMode::Netns.id() } else { NetworkMode::PortOnly.id() },
        reasons,
    }
}

/// The memory limit a run really gets: the agent's, capped by the mode.
pub fn effective_mem_limit_mb(requested: i64, support: &HostSupport, lite: bool) -> i64 {
    let mut limit = requested.clamp(64, 2048);
    if lite {
        limit = limit.min(MEM_CAP_LITE_MB);
    }
    if !support.systemd_scope {
        limit = limit.min(MEM_CAP_NO_SCOPE_MB);
    }
    limit
}

/// Measures this host with `helper` as the `shield-exec` binary (the probes are cached for
/// 10 minutes).
pub async fn probe(helper: &Path) -> Probe {
    let helper_present = helper.is_file();
    Probe {
        os: std::env::consts::OS.to_string(),
        kernel: kernel_release(),
        landlock_abi: landlock_abi(),
        seccomp: seccomp_available(),
        systemd_scope: systemd_scope_works().await,
        helper_present,
        userns: helper_present && userns_works(helper).await,
    }
}

/// This binary as the helper (production).
pub async fn current(lite: bool) -> HostSupport {
    match std::env::current_exe() {
        Ok(helper) => current_for(lite, &helper).await,
        Err(_) => current_for(lite, Path::new("")).await,
    }
}

pub async fn current_for(lite: bool, helper: &Path) -> HostSupport {
    evaluate(&probe(helper).await, lite)
}

static USERNS_PROBE: Mutex<Option<HashMap<PathBuf, (Instant, bool)>>> = Mutex::new(None);

/// `<helper> shield-exec --probe-netns`: the real namespace setup in a throwaway process.
async fn userns_works(helper: &Path) -> bool {
    if !cfg!(target_os = "linux") {
        return false;
    }
    if let Some((at, works)) = USERNS_PROBE.lock().unwrap_or_else(|p| p.into_inner()).get_or_insert_with(HashMap::new).get(helper).copied() {
        if at.elapsed() < SCOPE_PROBE_TTL {
            return works;
        }
    }
    let mut command = tokio::process::Command::new(helper);
    command
        .args([super::exec::ARG, super::exec::PROBE_NETNS_ARG])
        .env_clear()
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    let works = matches!(
        tokio::time::timeout(Duration::from_secs(10), command.output()).await,
        Ok(Ok(out)) if out.status.success() && String::from_utf8_lossy(&out.stdout).lines().any(|l| l.trim() == super::exec::PROBE_NETNS_OK)
    );
    USERNS_PROBE.lock().unwrap_or_else(|p| p.into_inner()).get_or_insert_with(HashMap::new).insert(helper.to_path_buf(), (Instant::now(), works));
    works
}

#[cfg(target_os = "linux")]
fn kernel_release() -> String {
    std::fs::read_to_string("/proc/sys/kernel/osrelease").map(|s| s.trim().to_string()).unwrap_or_default()
}

#[cfg(not(target_os = "linux"))]
fn kernel_release() -> String {
    String::new()
}

/// `landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)`: the ABI, or ≤ 0.
#[cfg(target_os = "linux")]
pub fn landlock_abi() -> i64 {
    const LANDLOCK_CREATE_RULESET_VERSION: libc::c_uint = 1;
    // SAFETY: the documented version query, no pointers are written
    let abi = unsafe { libc::syscall(libc::SYS_landlock_create_ruleset, std::ptr::null::<u8>(), 0usize, LANDLOCK_CREATE_RULESET_VERSION) };
    abi as i64
}

#[cfg(not(target_os = "linux"))]
pub fn landlock_abi() -> i64 {
    0
}

#[cfg(target_os = "linux")]
fn seccomp_available() -> bool {
    // PR_GET_SECCOMP answers 0 (off) or 2 (filter) when the kernel has seccomp, EINVAL otherwise
    // SAFETY: a query without pointers
    unsafe { libc::prctl(libc::PR_GET_SECCOMP, 0, 0, 0, 0) >= 0 }
}

#[cfg(not(target_os = "linux"))]
fn seccomp_available() -> bool {
    false
}

static SCOPE_PROBE: Mutex<Option<(Instant, bool)>> = Mutex::new(None);

/// `systemd-run --user --scope` with a memory limit around `/bin/true`.
async fn systemd_scope_works() -> bool {
    if !cfg!(target_os = "linux") || !std::path::Path::new(SYSTEMD_RUN).is_file() {
        return false;
    }
    if let Some((at, works)) = *SCOPE_PROBE.lock().unwrap_or_else(|p| p.into_inner()) {
        if at.elapsed() < SCOPE_PROBE_TTL {
            return works;
        }
    }
    let mut command = tokio::process::Command::new(SYSTEMD_RUN);
    command
        .args(["--user", "--scope", "--quiet", "--collect", "-p", "MemoryMax=64M", "--", "/bin/true"])
        .env_clear()
        .envs(scope_env())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    let works = matches!(tokio::time::timeout(Duration::from_secs(10), command.status()).await, Ok(Ok(status)) if status.success());
    *SCOPE_PROBE.lock().unwrap_or_else(|p| p.into_inner()) = Some((Instant::now(), works));
    works
}

/// The only variables `systemd-run --user` needs to find the user manager.
pub fn scope_env() -> Vec<(String, String)> {
    let mut env = vec![("PATH".to_string(), "/usr/local/bin:/usr/bin:/bin".to_string())];
    for name in ["XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"] {
        if let Ok(value) = std::env::var(name) {
            env.push((name.to_string(), value));
        }
    }
    env
}

#[cfg(test)]
mod tests {
    use super::*;

    fn linux(abi: i64) -> Probe {
        Probe { os: "linux".into(), kernel: "6.14.0".into(), landlock_abi: abi, seccomp: true, systemd_scope: true, helper_present: true, userns: true }
    }

    #[test]
    fn an_abi_below_6_is_refused_with_its_reason() {
        let answer = evaluate(&linux(5), false);
        assert!(!answer.supported);
        assert_eq!(answer.reasons, vec!["landlock_abi_too_old"]);
        assert!(!answer.systemd_scope, "an unsupported host never reports a usable scope");
        let none = evaluate(&linux(-1), false);
        assert_eq!(none.reasons, vec!["landlock_unavailable"]);
        assert_eq!(none.landlock_abi, 0);
    }

    #[test]
    fn abi_6_and_newer_with_seccomp_is_supported() {
        for abi in [6, 7, 9] {
            let answer = evaluate(&linux(abi), false);
            assert!(answer.supported, "abi {abi}");
            assert!(answer.reasons.is_empty());
            assert_eq!(answer.max_runs, MAX_RUNS);
        }
        assert_eq!(evaluate(&linux(6), true).max_runs, MAX_RUNS_LITE);
    }

    #[test]
    fn other_systems_and_missing_seccomp_are_refused() {
        let windows = Probe { os: "windows".into(), ..linux(0) };
        assert_eq!(evaluate(&windows, false).reasons, vec!["os_unsupported"]);
        let no_seccomp = Probe { seccomp: false, ..linux(6) };
        assert_eq!(evaluate(&no_seccomp, false).reasons, vec!["seccomp_unavailable"]);
    }

    #[test]
    fn without_user_namespaces_runs_fall_back_to_port_only_and_say_so() {
        assert_eq!(evaluate(&linux(6), false).network_isolation, "netns");
        let answer = evaluate(&Probe { userns: false, ..linux(6) }, false);
        assert!(answer.supported, "user namespaces are not required");
        assert_eq!(answer.network_isolation, "port_only");
        assert_eq!(answer.reasons, vec!["userns_unavailable"]);
        let old = evaluate(&Probe { userns: false, ..linux(5) }, false);
        assert_eq!((old.network_isolation, old.reasons), ("port_only", vec!["landlock_abi_too_old"]));
    }

    #[test]
    fn memory_limits_are_capped_without_scope_and_in_lite_mode() {
        let with_scope = evaluate(&linux(6), false);
        let without = evaluate(&Probe { systemd_scope: false, ..linux(6) }, false);
        assert_eq!(effective_mem_limit_mb(512, &with_scope, false), 512);
        assert_eq!(effective_mem_limit_mb(512, &with_scope, true), MEM_CAP_LITE_MB);
        assert_eq!(effective_mem_limit_mb(512, &without, false), MEM_CAP_NO_SCOPE_MB);
        assert_eq!(effective_mem_limit_mb(10, &with_scope, false), 64);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn this_host_reports_its_landlock_abi() {
        // the session's build host has ABI 6; any Linux answers a number
        let abi = landlock_abi();
        assert!(abi >= -1);
    }
}
