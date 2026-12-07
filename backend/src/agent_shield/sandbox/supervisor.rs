// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Part B: process plumbing of a run (Linux). The helper is spawned by a dedicated thread that
//! then waits for it, so the parent-death signal the helper sets (it fires when the *thread*
//! that forked it ends) lasts exactly as long as the run. Output reaches the server through one
//! pipe (stdout and stderr). Signals go to the run's process group and to every descendant,
//! never to the server or its own group. Contract: spec §Sandbox.

use std::os::fd::{FromRawFd, OwnedFd};
use std::path::Path;
use std::process::{Command, ExitStatus, Stdio};
use std::time::Duration;
use tokio::sync::oneshot;

/// Limits of the transient systemd scope.
#[derive(Debug, Clone)]
pub struct ScopeSpec {
    /// Unit name without the `.scope` suffix.
    pub unit: String,
    pub mem_limit_mb: i64,
    pub nproc_limit: i64,
}

impl ScopeSpec {
    pub fn unit_file(&self) -> String {
        format!("{}.scope", self.unit)
    }
}

/// A started helper. The waiting thread first waits for the exit *without* reaping (the PID,
/// and with it the process group id, cannot be reused while the zombie exists), sends `exited`,
/// waits for `reap` (the supervisor kills the leftovers of the group meanwhile), then reaps and
/// sends the status on `exit`.
pub struct Spawned {
    pub pid: i32,
    pub exited: oneshot::Receiver<()>,
    pub reap: std::sync::mpsc::Sender<()>,
    pub exit: oneshot::Receiver<std::io::Result<ExitStatus>>,
    /// The read end of the output pipe.
    pub output: tokio::net::unix::pipe::Receiver,
}

/// A close-on-exec pipe: (read, write).
fn pipe() -> std::io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: pipe2 writes two descriptors into the array on success
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: both descriptors were just created and are owned here only
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

/// The command that starts the helper: inside a systemd scope when `scope` is given, else the
/// helper itself. Never a shell; the environment is empty (or only what `systemd-run --user`
/// needs); the helper builds the agent's own environment from the spec.
fn command(helper: &Path, spec_path: &Path, scope: Option<&ScopeSpec>, systemd_run: &str) -> Command {
    let mut command = match scope {
        Some(scope) => {
            let mut c = Command::new(systemd_run);
            c.args(["--user", "--scope", "--quiet", "--collect", "--unit", &scope.unit])
                .args(["-p", &format!("MemoryMax={}M", scope.mem_limit_mb)])
                .args(["-p", "MemorySwapMax=0"])
                .args(["-p", &format!("TasksMax={}", scope.nproc_limit)])
                .args(["-p", "CPUQuota=50%"])
                .arg("--")
                .arg(helper);
            c.env_clear().envs(super::host::scope_env());
            c
        }
        None => {
            let mut c = Command::new(helper);
            c.env_clear();
            c
        }
    };
    command.arg(super::exec::ARG).arg(spec_path).stdin(Stdio::null());
    command
}

/// Starts the helper from a thread that stays alive until the helper exits.
pub async fn spawn(helper: &Path, spec_path: &Path, scope: Option<&ScopeSpec>) -> std::io::Result<Spawned> {
    let (read, write) = pipe()?;
    let mut command = command(helper, spec_path, scope, super::host::SYSTEMD_RUN);
    command.stdout(Stdio::from(write.try_clone()?)).stderr(Stdio::from(write));
    let output = tokio::net::unix::pipe::Receiver::from_owned_fd(read)?;
    let (pid_tx, pid_rx) = oneshot::channel::<std::io::Result<i32>>();
    let (exited_tx, exited_rx) = oneshot::channel();
    let (reap_tx, reap_rx) = std::sync::mpsc::channel::<()>();
    let (exit_tx, exit_rx) = oneshot::channel();
    std::thread::Builder::new().name("shield-run".into()).stack_size(256 * 1024).spawn(move || {
        let spawned = command.spawn();
        // the write ends of the pipe must close here, or the output never ends
        drop(command);
        match spawned {
            Ok(mut child) => {
                let pid = child.id() as i32;
                let _ = pid_tx.send(Ok(pid));
                wait_without_reaping(pid);
                let _ = exited_tx.send(());
                // an error means the supervisor is gone: reap anyway
                let _ = reap_rx.recv();
                let _ = exit_tx.send(child.wait());
            }
            Err(e) => {
                let _ = pid_tx.send(Err(e));
            }
        }
    })?;
    let pid = pid_rx.await.map_err(|_| std::io::Error::other("spawn thread ended"))??;
    Ok(Spawned { pid, exited: exited_rx, reap: reap_tx, exit: exit_rx, output })
}

/// `waitid(P_PID, pid, WEXITED | WNOWAIT)`: blocks until the child has exited, leaves the zombie.
fn wait_without_reaping(pid: i32) {
    loop {
        // SAFETY: siginfo_t is plain data; waitid writes into it
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        // SAFETY: waitid on our own child with a valid siginfo pointer
        let result = unsafe { libc::waitid(libc::P_PID, pid as libc::id_t, &mut info, libc::WEXITED | libc::WNOWAIT) };
        if result == 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            return;
        }
    }
}

/// Sends `signal` to the run's process group (the helper's PID after its `setsid`) and to every
/// descendant of `root`. Refuses PIDs ≤ 1 and the server's own PID or group.
pub fn signal_run(root: i32, signal: i32) {
    // SAFETY: getpid/getpgrp take no arguments
    let (me, my_group) = unsafe { (libc::getpid(), libc::getpgrp()) };
    if root <= 1 || root == me || root == my_group {
        return;
    }
    // SAFETY: kill with a negative PID signals that process group only
    unsafe { libc::kill(-root, signal) };
    for pid in super::watch::members(root, root) {
        if pid > 1 && pid != me {
            // SAFETY: plain signal to one process of the run
            unsafe { libc::kill(pid, signal) };
        }
    }
}

/// `systemctl --user kill --signal=<signal> <unit>.scope` (fixed arguments, short timeout).
pub async fn signal_scope(scope: &ScopeSpec, signal: &str) {
    let mut command = tokio::process::Command::new("/usr/bin/systemctl");
    command
        .args(["--user", "kill", &format!("--signal={signal}"), "--", &scope.unit_file()])
        .env_clear()
        .envs(super::host::scope_env())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let _ = tokio::time::timeout(Duration::from_secs(5), command.status()).await;
}

/// The exit as stored in `shield_runs.exit_code`: the code, or minus the signal number.
pub fn exit_code(status: &ExitStatus) -> Option<i64> {
    use std::os::unix::process::ExitStatusExt;
    status.code().map(i64::from).or_else(|| status.signal().map(|s| -i64::from(s)))
}

pub fn exit_signal(status: &ExitStatus) -> Option<i32> {
    use std::os::unix::process::ExitStatusExt;
    status.signal()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_scope_command_is_an_argument_list_with_the_limits() {
        let scope = ScopeSpec { unit: "omnia-shield-3-7".into(), mem_limit_mb: 256, nproc_limit: 32 };
        let c = command(Path::new("/opt/omnia/bin/omnia_backend_rust"), Path::new("/data/run/spec.json"), Some(&scope), "/usr/bin/systemd-run");
        let args: Vec<String> = c.get_args().map(|a| a.to_string_lossy().into_owned()).collect();
        assert_eq!(c.get_program(), "/usr/bin/systemd-run");
        for expected in ["--user", "--scope", "omnia-shield-3-7", "MemoryMax=256M", "MemorySwapMax=0", "TasksMax=32", "CPUQuota=50%", "shield-exec", "/data/run/spec.json"] {
            assert!(args.iter().any(|a| a == expected), "{expected} missing from {args:?}");
        }
        let names: Vec<String> = c.get_envs().map(|(k, _)| k.to_string_lossy().into_owned()).collect();
        assert!(names.iter().all(|n| ["PATH", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"].contains(&n.as_str())), "{names:?}");
    }

    #[test]
    fn without_scope_the_helper_starts_directly() {
        let c = command(Path::new("/bin/omnia"), Path::new("/r/spec.json"), None, "/usr/bin/systemd-run");
        assert_eq!(c.get_program(), "/bin/omnia");
        let args: Vec<String> = c.get_args().map(|a| a.to_string_lossy().into_owned()).collect();
        assert_eq!(args, vec!["shield-exec", "/r/spec.json"]);
    }

    #[test]
    fn the_server_and_its_group_are_never_signalled() {
        // SAFETY: getpid/getpgrp take no arguments
        let (me, group) = unsafe { (libc::getpid(), libc::getpgrp()) };
        // would kill the test binary if the guard were missing
        signal_run(me, libc::SIGKILL);
        signal_run(group, libc::SIGKILL);
        signal_run(1, libc::SIGKILL);
        signal_run(0, libc::SIGKILL);
    }
}
