// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Part B: the `shield-exec` helper. The server re-executes its own binary as
//! `omnia_backend_rust shield-exec <spec.json>`; this fresh, single-threaded process reads and
//! deletes the spec, then (in this order) sets the parent-death signal, starts its own session
//! and process group, closes every inherited descriptor but 0/1/2, sets the rlimits and nice,
//! sets `no_new_privs`, applies Landlock (ABI 6: filesystem, TCP, signal and abstract-socket
//! scopes) and seccomp, and `execve`s the entry command with the clean environment of the spec.
//! Nothing here ever runs inside the multi-threaded server. Contract: spec §Sandbox.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// The subcommand `main` checks before anything else starts (no runtime, no threads).
pub const ARG: &str = "shield-exec";

/// The spec file is small; anything larger is refused.
const MAX_SPEC_BYTES: u64 = 256 * 1024;

/// Exit code of the helper when it fails before `execve` (the run log gets the reason).
pub const EXIT_SETUP_FAILED: i32 = 125;

/// Read+execute for the agent: `app/` plus these system paths, each only if it exists.
pub const SYSTEM_READ_PATHS: &[&str] = &[
    "/usr",
    "/lib",
    "/lib64",
    "/lib32",
    "/bin",
    "/sbin",
    "/etc/ssl",
    "/etc/ca-certificates",
    "/etc/alternatives",
    "/etc/ld.so.cache",
    "/etc/localtime",
    "/etc/passwd",
    "/etc/group",
    "/etc/nsswitch.conf",
    "/etc/hosts",
    "/usr/share/zoneinfo",
];

/// Read+write for the agent besides `work/`.
pub const DEVICE_RW_PATHS: &[&str] = &["/dev/null", "/dev/zero", "/dev/urandom", "/dev/random"];

/// Hard limits set before `execve`.
pub const RLIMIT_NOFILE: u64 = 1024;
pub const RLIMIT_FSIZE_BYTES: u64 = 256 * 1024 * 1024;
pub const NICE: i32 = 10;

/// How the agent's network is confined.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkMode {
    /// Own user + network namespace: only its loopback, relayed to the proxy (`netns`).
    Netns,
    /// Landlock alone: TCP connect only to the proxy port, on any address.
    PortOnly,
}

impl NetworkMode {
    pub fn id(self) -> &'static str {
        match self {
            Self::Netns => "netns",
            Self::PortOnly => "port_only",
        }
    }
}

/// `shield-exec --probe-netns`: tries the namespace setup and prints this on success.
pub const PROBE_NETNS_ARG: &str = "--probe-netns";
pub const PROBE_NETNS_OK: &str = "omnia-netns-ok";

/// What the server hands the helper (a 0600 file in the run folder, deleted once read).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecSpec {
    /// The server's PID: when the helper's parent is not this process, it stops.
    pub parent_pid: u32,
    pub app_dir: PathBuf,
    pub work_dir: PathBuf,
    /// Absolute path of the program (`app/` file or an interpreter in /usr/bin, /usr/local/bin).
    pub program: PathBuf,
    /// The full argument list, `argv[0]` included.
    pub argv: Vec<String>,
    /// The whole environment of the agent (nothing else is inherited).
    pub env: Vec<(String, String)>,
    /// The only TCP port the agent may connect to.
    pub proxy_port: u16,
    pub network: NetworkMode,
}

/// `Some(exit code)` when this process was started as the helper; `None` otherwise. Call it
/// first thing in `main`, before any runtime or thread exists. It only returns on failure: on
/// success the process becomes the agent.
pub fn run_if_requested() -> Option<i32> {
    let mut args = std::env::args_os();
    if args.nth(1)? != ARG {
        return None;
    }
    let Some(spec_path) = args.next() else {
        eprintln!("shield-exec: missing spec file");
        return Some(EXIT_SETUP_FAILED);
    };
    if spec_path == PROBE_NETNS_ARG {
        return Some(imp::probe_netns());
    }
    let error = imp::run(PathBuf::from(spec_path));
    eprintln!("shield-exec: {error}");
    Some(EXIT_SETUP_FAILED)
}

/// Reads and deletes the spec file.
pub fn read_spec(path: &std::path::Path) -> Result<ExecSpec, String> {
    use std::io::Read;
    let file = std::fs::File::open(path).map_err(|e| format!("spec: {e}"));
    let _ = std::fs::remove_file(path);
    let mut text = String::new();
    file?.take(MAX_SPEC_BYTES + 1).read_to_string(&mut text).map_err(|e| format!("spec: {e}"))?;
    if text.len() as u64 > MAX_SPEC_BYTES {
        return Err("spec: too large".into());
    }
    let spec: ExecSpec = serde_json::from_str(&text).map_err(|e| format!("spec: {e}"))?;
    if !spec.program.is_absolute() || !spec.app_dir.is_absolute() || !spec.work_dir.is_absolute() || spec.argv.is_empty() || spec.proxy_port == 0 {
        return Err("spec: invalid".into());
    }
    Ok(spec)
}

#[cfg(not(target_os = "linux"))]
mod imp {
    pub fn run(_spec: std::path::PathBuf) -> String {
        "the Agent Shield sandbox runs on Linux only".into()
    }

    pub fn probe_netns() -> i32 {
        1
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use landlock::{
        path_beneath_rules, Access, AccessFs, AccessNet, CompatLevel, Compatible, NetPort, Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetStatus, Scope, ABI,
    };
    use std::os::unix::process::CommandExt;

    fn errno_text(what: &str) -> String {
        format!("{what}: {}", std::io::Error::last_os_error())
    }

    /// The namespace setup alone, in this throwaway process: 0 and the marker when it works.
    pub fn probe_netns() -> i32 {
        match super::super::netns::enter(0) {
            Ok(_) => {
                println!("{PROBE_NETNS_OK}");
                0
            }
            Err(e) => {
                eprintln!("shield-exec: {e}");
                1
            }
        }
    }

    /// Only returns on failure, with the reason (in netns mode the forwarder never returns).
    pub fn run(spec_path: PathBuf) -> String {
        let spec = match prepare(&spec_path) {
            Ok(spec) => spec,
            Err(error) => return error,
        };
        if spec.network == NetworkMode::Netns {
            if let Err(error) = split(&spec) {
                return error;
            }
        }
        if let Err(error) = confine_agent(&spec) {
            return error;
        }
        let mut command = std::process::Command::new(&spec.program);
        command.arg0(&spec.argv[0]).args(&spec.argv[1..]).env_clear().envs(spec.env.iter().map(|(k, v)| (k, v))).current_dir(&spec.app_dir);
        format!("execve {}: {}", spec.program.display(), command.exec())
    }

    /// Network-namespace mode: returns in the child (the future agent, inside its namespace);
    /// the parent becomes the forwarder and ends when the child does.
    fn split(spec: &ExecSpec) -> Result<(), String> {
        use super::super::netns;
        use std::os::fd::AsRawFd;
        let (forwarder_end, agent_end) = netns::socketpair()?;
        // SAFETY: getpid takes no arguments; fork in this single-threaded process
        let helper = unsafe { libc::getpid() };
        let child = unsafe { libc::fork() };
        if child < 0 {
            return Err(errno_text("fork"));
        }
        if child == 0 {
            drop(forwarder_end);
            // SAFETY: as in `prepare`
            unsafe {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong, 0, 0, 0) != 0 || libc::getppid() != helper {
                    return Err("the forwarder is gone".into());
                }
            }
            let listener = netns::enter(spec.proxy_port)?;
            netns::send_fd(agent_end.as_raw_fd(), listener.as_raw_fd())?;
            drop(listener);
            drop(agent_end);
            close_inherited_fds();
            return Ok(());
        }
        drop(agent_end);
        // the forwarder ends only when the agent does (or by SIGKILL): a SIGTERM to the group
        // (stop, or systemd stopping the scope after an out-of-memory kill) must not end it
        // first, or the agent's own exit (SIGKILL by the OOM killer) would be lost
        for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP, libc::SIGQUIT] {
            // SAFETY: setting a signal disposition to "ignore"
            unsafe { libc::signal(signal, libc::SIG_IGN) };
        }
        let error = match netns::recv_fd(forwarder_end.as_raw_fd()) {
            // the agent failed before handing over its listener: end like it did
            Err(_) => netns::wait_and_propagate(child),
            Ok(listener) => {
                drop(forwarder_end);
                match confine_forwarder(spec.proxy_port).and_then(|()| netns::spawn_forwarder(std::net::TcpListener::from(listener), spec.proxy_port)) {
                    Ok(()) => netns::wait_and_propagate(child),
                    Err(error) => error,
                }
            }
        };
        eprintln!("shield-exec: forwarder: {error}");
        // SAFETY: the child is ours; it is killed and reaped before this process exits
        unsafe {
            libc::kill(child, libc::SIGKILL);
            libc::waitpid(child, std::ptr::null_mut(), 0);
            libc::_exit(EXIT_SETUP_FAILED);
        }
    }

    /// The forwarder: no filesystem access at all (so no exec either), TCP connect only to the
    /// proxy port, no bind, the signal and abstract-socket scopes, and the agent's seccomp filters.
    fn confine_forwarder(proxy_port: u16) -> Result<(), String> {
        set_no_new_privs()?;
        let abi = ABI::V6;
        let err = |e: landlock::RulesetError| format!("landlock: {e}");
        let status = Ruleset::default()
            .set_compatibility(CompatLevel::HardRequirement)
            .handle_access(AccessFs::from_all(abi))
            .map_err(err)?
            .handle_access(AccessNet::from_all(abi))
            .map_err(err)?
            .scope(Scope::from_all(abi))
            .map_err(err)?
            .create()
            .map_err(err)?
            .no_new_privs(true)
            .add_rule(NetPort::new(proxy_port, AccessNet::ConnectTcp))
            .map_err(err)?
            .restrict_self()
            .map_err(err)?;
        if status.ruleset != RulesetStatus::FullyEnforced {
            return Err("landlock: not fully enforced".into());
        }
        super::super::seccomp::apply()
    }

    fn set_no_new_privs() -> Result<(), String> {
        // SAFETY: a prctl without pointers
        if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
            return Err(errno_text("no_new_privs"));
        }
        Ok(())
    }

    fn confine_agent(spec: &ExecSpec) -> Result<(), String> {
        set_no_new_privs()?;
        landlock(spec)?;
        super::super::seccomp::apply()
    }

    /// Common to both modes: spec, parent-death signal, own session, stdin, descriptors,
    /// rlimits, nice.
    fn prepare(spec_path: &std::path::Path) -> Result<ExecSpec, String> {
        let spec = read_spec(spec_path)?;
        // SAFETY (this block and the ones below): plain system calls on this single-threaded
        // process, with arguments owned by this function.
        unsafe {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong, 0, 0, 0) != 0 {
                return Err(errno_text("pdeathsig"));
            }
            if libc::getppid() as u32 != spec.parent_pid {
                return Err("the server is gone".into());
            }
            if libc::setsid() < 0 {
                return Err(errno_text("setsid"));
            }
        }
        redirect_stdin()?;
        close_inherited_fds();
        set_rlimits()?;
        // SAFETY: see above
        unsafe {
            let current = libc::getpriority(libc::PRIO_PROCESS, 0);
            if current < NICE {
                libc::setpriority(libc::PRIO_PROCESS, 0, NICE);
            }
        }
        Ok(spec)
    }

    fn redirect_stdin() -> Result<(), String> {
        use std::os::fd::AsRawFd;
        let null = std::fs::File::open("/dev/null").map_err(|e| format!("/dev/null: {e}"))?;
        // SAFETY: dup2 onto descriptor 0 from a descriptor this function owns
        if unsafe { libc::dup2(null.as_raw_fd(), 0) } < 0 {
            return Err(errno_text("stdin"));
        }
        Ok(())
    }

    fn close_inherited_fds() {
        // SAFETY: close_range on descriptors this process does not use (3 and up)
        let done = unsafe { libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, 0u32) } == 0;
        if !done {
            for fd in 3..4096 {
                // SAFETY: closing a descriptor number, open or not
                unsafe { libc::close(fd) };
            }
        }
    }

    fn set_rlimits() -> Result<(), String> {
        for (resource, value) in [(libc::RLIMIT_CORE, 0), (libc::RLIMIT_NOFILE, RLIMIT_NOFILE), (libc::RLIMIT_FSIZE, RLIMIT_FSIZE_BYTES)] {
            let limit = libc::rlimit { rlim_cur: value, rlim_max: value };
            // SAFETY: setrlimit with a value on the stack
            if unsafe { libc::setrlimit(resource, &limit) } != 0 {
                return Err(errno_text("setrlimit"));
            }
        }
        Ok(())
    }

    fn landlock(spec: &ExecSpec) -> Result<(), String> {
        if !spec.app_dir.is_dir() || !spec.work_dir.is_dir() {
            return Err("landlock: app or work folder missing".into());
        }
        let abi = ABI::V6;
        let mut read_paths: Vec<PathBuf> = SYSTEM_READ_PATHS.iter().map(PathBuf::from).filter(|p| p.exists()).collect();
        read_paths.push(spec.app_dir.clone());
        let mut write_paths: Vec<PathBuf> = DEVICE_RW_PATHS.iter().map(PathBuf::from).filter(|p| p.exists()).collect();
        write_paths.push(spec.work_dir.clone());
        let err = |e: landlock::RulesetError| format!("landlock: {e}");
        let status = Ruleset::default()
            .set_compatibility(CompatLevel::HardRequirement)
            .handle_access(AccessFs::from_all(abi))
            .map_err(err)?
            .handle_access(AccessNet::from_all(abi))
            .map_err(err)?
            .scope(Scope::from_all(abi))
            .map_err(err)?
            .create()
            .map_err(err)?
            .no_new_privs(true)
            .add_rules(path_beneath_rules(&read_paths, AccessFs::from_read(abi)))
            .map_err(err)?
            .add_rules(path_beneath_rules(&write_paths, AccessFs::from_all(abi)))
            .map_err(err)?
            .add_rule(NetPort::new(spec.proxy_port, AccessNet::ConnectTcp))
            .map_err(err)?
            .restrict_self()
            .map_err(err)?;
        if status.ruleset != RulesetStatus::FullyEnforced {
            return Err("landlock: not fully enforced".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_spec_file_is_deleted_once_read_and_a_relative_program_is_refused() {
        let dir = std::env::temp_dir().join(format!("omnia-shield-spec-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("spec.json");
        let spec = ExecSpec {
            parent_pid: 1,
            app_dir: dir.join("app"),
            work_dir: dir.join("work"),
            program: PathBuf::from("python3"),
            argv: vec!["python3".into()],
            env: vec![],
            proxy_port: 8790,
            network: NetworkMode::Netns,
        };
        std::fs::write(&path, serde_json::to_string(&spec).unwrap()).unwrap();
        assert_eq!(read_spec(&path).unwrap_err(), "spec: invalid");
        assert!(!path.exists());
        let spec = ExecSpec { program: PathBuf::from("/usr/bin/python3"), ..spec };
        std::fs::write(&path, serde_json::to_string(&spec).unwrap()).unwrap();
        assert_eq!(read_spec(&path).unwrap().program, PathBuf::from("/usr/bin/python3"));
        assert!(!path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
