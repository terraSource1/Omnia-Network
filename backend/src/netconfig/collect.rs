// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Reading a device's running configuration over SSH: the fixed profiles, the ssh arguments, the
//! session runner, the password helper and the host key scan.
//!
//! Profiles (fixed command lists, nothing taken from data):
//! - `Exec`: fixed alternatives, each in its own exec channel, no TTY, `-n` (ssh never forwards its
//!   standard input to the device); the next is tried only when the device refused the previous.
//!   Exec channels are not paged by these CLIs. `cisco_ios`: `show running-config view full` (a
//!   privilege-5 read-only account sees the whole configuration only this way), else
//!   `show running-config`; `cisco_nxos`, `aruba_os` (AOS-CX) and `generic`: `show running-config`;
//!   `mikrotik`: `/export terse` (one line per item, no `\` continuations, so a secret never sits
//!   on a line of its own).
//! - `Shell`: CLIs without exec channels (Cisco ASA, HP ProCurve / ArubaOS-Switch): one session with
//!   a TTY fed a fixed script that switches paging off for this session only (`terminal pager 0`,
//!   `no page`) and shows the configuration; the configuration is cut from the transcript between
//!   fixed markers, then the session is closed by Omnia (no `exit` dialogue is ever answered, so no
//!   "save configuration?" prompt can be confirmed by mistake).
//!   Verified against fixtures and a fake ssh only; untested on real ASA/ProCurve hardware.
//!
//! Password authentication: ssh runs this binary as `SSH_ASKPASS` (`SSH_ASKPASS_REQUIRE=force`).
//! OpenSSH closes every inherited descriptor above 2 before it starts the helper, so the password
//! travels through ssh's standard input, which the helper inherits: the helper announces itself on
//! standard error with a per-run nonce, Omnia then writes the password (and nothing before), the
//! helper reads exactly one line from the raw descriptor and prints it to ssh. The password is never
//! in argv, the environment, a file or a log. In exec mode `-n` keeps ssh from forwarding standard
//! input to the device; in shell mode only the fixed script follows the password line.

use super::store::Device;
use crate::host_inventory::ssh::{self, Auth, HostKey, SshError};
use crate::host_inventory::ssh_hosts::{self, AUTH_PASSWORD};
use std::path::Path;
use std::process::Stdio;
use std::sync::LazyLock;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Test runs only (`OMNIA_TESTING=1`): the ssh program to run instead of `ssh` from PATH.
pub const TEST_SSH_ENV: &str = "OMNIA_TEST_NETCONFIG_SSH";
/// Environment switch (its value a per-run nonce) that turns this binary into ssh's password helper.
pub const ASKPASS_SWITCH: &str = "OMNIA_NETCONFIG_ASKPASS";
/// What the helper writes to ssh's standard error, followed by the nonce, when ssh asks for the password.
pub const ASKPASS_MARKER: &str = "omnia-netconfig-askpass";
const MAX_PASSWORD_BYTES: usize = 1024;
/// One whole session (connect, log in, print the configuration).
pub const SESSION_TIMEOUT: Duration = Duration::from_secs(120);
const SCAN_TIMEOUT: Duration = Duration::from_secs(20);
/// Raw output kept at most: the configuration cap plus room for banners and prompts.
pub const MAX_RAW_BYTES: usize = super::redact::MAX_CONFIG_BYTES + 256 * 1024;
const MAX_STDERR_BYTES: usize = 16 * 1024;
const MAX_SCAN_FILE_BYTES: u64 = 64 * 1024;
/// Fixed `-o` options of `legacy_algorithms` (old Cisco IOS): the SHA-1 group-14 key exchange and
/// RSA host keys signed with SHA-1, for that device only.
pub const LEGACY_OPTIONS: [&str; 2] = ["KexAlgorithms=+diffie-hellman-group14-sha1", "HostKeyAlgorithms=+ssh-rsa"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    CiscoIos,
    CiscoNxos,
    CiscoAsa,
    HpProcurve,
    ArubaOs,
    Mikrotik,
    Generic,
}

/// How a profile reads the configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Exec(&'static [&'static str]),
    Shell(&'static str),
}

const SHOW_RUNNING: &[&str] = &["show running-config"];
const IOS_SHOW_RUNNING: &[&str] = &["show running-config view full", "show running-config"];
const MIKROTIK_EXPORT: &[&str] = &["/export terse"];
/// ASA: paging off for this session, then the configuration.
const ASA_SCRIPT: &str = "terminal pager 0\nshow running-config\n";
/// ProCurve: a newline for "Press any key to continue", paging off for this session, the configuration.
const PROCURVE_SCRIPT: &str = "\nno page\nshow running-config\n";

static PROMPT: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"^[A-Za-z0-9_.()\-]+[#>]$").unwrap());

impl Profile {
    pub const ALL: [Profile; 7] = [Profile::CiscoIos, Profile::CiscoNxos, Profile::CiscoAsa, Profile::HpProcurve, Profile::ArubaOs, Profile::Mikrotik, Profile::Generic];

    pub fn code(self) -> &'static str {
        match self {
            Profile::CiscoIos => "cisco_ios",
            Profile::CiscoNxos => "cisco_nxos",
            Profile::CiscoAsa => "cisco_asa",
            Profile::HpProcurve => "hp_procurve",
            Profile::ArubaOs => "aruba_os",
            Profile::Mikrotik => "mikrotik",
            Profile::Generic => "generic",
        }
    }

    pub fn parse(code: &str) -> Option<Profile> {
        Profile::ALL.into_iter().find(|p| p.code() == code)
    }

    pub fn mode(self) -> Mode {
        match self {
            Profile::CiscoIos => Mode::Exec(IOS_SHOW_RUNNING),
            Profile::CiscoNxos | Profile::ArubaOs | Profile::Generic => Mode::Exec(SHOW_RUNNING),
            Profile::Mikrotik => Mode::Exec(MIKROTIK_EXPORT),
            Profile::CiscoAsa => Mode::Shell(ASA_SCRIPT),
            Profile::HpProcurve => Mode::Shell(PROCURVE_SCRIPT),
        }
    }

    /// Shell profiles: the configuration cut from a cleaned transcript, once it is complete.
    pub fn extract(self, transcript: &str) -> Option<String> {
        let lines: Vec<&str> = transcript.lines().collect();
        let (start, end) = match self {
            // from ": Saved" (or "ASA Version" without it) through ": end"
            Profile::CiscoAsa => {
                let start = lines.iter().position(|l| l.starts_with(": Saved")).or_else(|| lines.iter().position(|l| l.starts_with("ASA Version")))?;
                let end = start + lines[start..].iter().position(|l| l.trim() == ": end")? + 1;
                (start, end)
            }
            // after "Running configuration:" up to the next bare prompt
            Profile::HpProcurve => {
                let start = lines.iter().position(|l| l.trim() == "Running configuration:")? + 1;
                let end = start + lines[start..].iter().position(|l| PROMPT.is_match(l.trim()))?;
                (start, end)
            }
            _ => return None,
        };
        Some(lines[start..end].iter().flat_map(|l| [*l, "\n"]).collect())
    }
}

/// What a CLI prints instead of a configuration when the account may not run the command.
const REFUSALS: [&str; 6] = ["%", "bad command", "syntax error", "expected end of command", "invalid input", "error:"];

fn refused(config: &str) -> bool {
    // IOS points at the bad word with a line holding only "^" before its "% Invalid input"
    let first = config.lines().find(|l| !l.trim().trim_matches('^').trim().is_empty()).unwrap_or("").trim().to_lowercase();
    REFUSALS.iter().any(|r| first.starts_with(r))
}

/// The system `ssh`; a test run (`OMNIA_TESTING=1`, like the other test-only redirections) may
/// point it at a fake through `OMNIA_TEST_NETCONFIG_SSH`, in debug and release test builds alike.
fn ssh_program() -> std::ffi::OsString {
    if crate::threats::is_test_env() {
        if let Some(fake) = std::env::var_os(TEST_SSH_ENV) {
            return fake;
        }
    }
    "ssh".into()
}

/// Reads one line from the raw standard input descriptor, byte by byte: nothing after the newline
/// is consumed (std's `Stdin` would buffer it away).
fn read_line_unbuffered<R: std::io::Read>(input: &mut R, max: usize) -> Vec<u8> {
    let (mut line, mut byte) = (Vec::new(), [0u8; 1]);
    while line.len() < max {
        match input.read(&mut byte) {
            Ok(1) if byte[0] == b'\n' => break,
            Ok(1) => line.push(byte[0]),
            _ => break,
        }
    }
    line
}

#[cfg(unix)]
fn raw_stdin() -> Option<std::fs::File> {
    use std::os::fd::AsFd;
    std::io::stdin().as_fd().try_clone_to_owned().ok().map(std::fs::File::from)
}

#[cfg(windows)]
fn raw_stdin() -> Option<std::fs::File> {
    use std::os::windows::io::AsHandle;
    std::io::stdin().as_handle().try_clone_to_owned().ok().map(std::fs::File::from)
}

/// When ssh runs this binary as its password helper: announce, read the password Omnia then writes
/// into ssh's standard input, print it for ssh, stop. Called first thing in `main`.
pub fn answer_askpass_if_requested() -> bool {
    use std::io::Write;
    let Some(nonce) = std::env::var_os(ASKPASS_SWITCH) else { return false };
    let mut stderr = std::io::stderr().lock();
    let _ = writeln!(stderr, "{ASKPASS_MARKER} {}", nonce.to_string_lossy());
    let _ = stderr.flush();
    let password = raw_stdin().map(|mut fd| read_line_unbuffered(&mut fd, MAX_PASSWORD_BYTES)).unwrap_or_default();
    let mut stdout = std::io::stdout().lock();
    let _ = stdout.write_all(&password);
    let _ = stdout.write_all(b"\n");
    let _ = stdout.flush();
    true
}

/// One ssh run.
struct Session<'a> {
    args: Vec<String>,
    password: Option<&'a str>,
    /// Shell profiles: the fixed script, and the profile whose markers end the session.
    script: Option<(&'static str, Profile)>,
    wait: Duration,
    cap: usize,
}

/// ssh's standard error: complete lines checked for the helper's announcement (sent on `prompts`),
/// the rest kept up to a cap for `ssh::classify`.
async fn read_stderr(pipe: Option<tokio::process::ChildStderr>, announcement: String, prompts: tokio::sync::mpsc::UnboundedSender<()>) -> String {
    let Some(mut pipe) = pipe else { return String::new() };
    let (mut kept, mut pending, mut chunk) = (Vec::new(), Vec::new(), [0u8; 4096]);
    loop {
        match pipe.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => pending.extend_from_slice(&chunk[..n]),
        }
        while let Some(at) = pending.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = pending.drain(..=at).collect();
            if line.strip_suffix(b"\n").is_some_and(|l| l.strip_suffix(b"\r").unwrap_or(l) == announcement.as_bytes()) {
                let _ = prompts.send(());
            } else if kept.len() < MAX_STDERR_BYTES {
                kept.extend_from_slice(&line[..line.len().min(MAX_STDERR_BYTES - kept.len())]);
            }
        }
        // a line longer than the cap is never an announcement: keep its start, drop the rest
        if pending.len() > MAX_STDERR_BYTES {
            let room = MAX_STDERR_BYTES.saturating_sub(kept.len());
            kept.extend_from_slice(&pending[..pending.len().min(room)]);
            pending.clear();
        }
    }
    kept.extend_from_slice(&pending[..pending.len().min(MAX_STDERR_BYTES.saturating_sub(kept.len()))]);
    String::from_utf8_lossy(&kept).into_owned()
}

/// Runs ssh with a deadline and an output cap; the child is killed on either. A shell session
/// ends as soon as its configuration is complete (Omnia closes it).
async fn run_session(session: Session<'_>) -> Result<Vec<u8>, SshError> {
    let nonce = hex::encode(rand::random::<[u8; 16]>());
    let mut cmd = tokio::process::Command::new(ssh_program());
    cmd.args(&session.args)
        .env_remove("SSH_AUTH_SOCK")
        .env("LC_ALL", "C")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(if session.password.is_some() || session.script.is_some() { Stdio::piped() } else { Stdio::null() })
        .kill_on_drop(true);
    if session.password.is_some() {
        let exe = std::env::current_exe().map_err(|_| SshError::LocalError)?;
        cmd.env("SSH_ASKPASS", exe).env("SSH_ASKPASS_REQUIRE", "force").env(ASKPASS_SWITCH, &nonce);
    } else {
        cmd.env("SSH_ASKPASS_REQUIRE", "never");
    }
    let mut child = cmd.spawn().map_err(|e| {
        tracing::error!("netconfig: ssh could not start: {e}");
        SshError::LocalError
    })?;
    let mut stdin = child.stdin.take();
    let mut stdout = child.stdout.take().ok_or(SshError::LocalError)?;
    let (prompt_tx, mut prompt_rx) = tokio::sync::mpsc::unbounded_channel();
    let stderr = tokio::spawn(read_stderr(child.stderr.take(), format!("{ASKPASS_MARKER} {nonce}"), prompt_tx));
    // key authentication: the script goes in at once (ssh forwards it once the session is open)
    if let (None, Some((script, _)), Some(pipe)) = (session.password, session.script, stdin.as_mut()) {
        pipe.write_all(script.as_bytes()).await.map_err(|_| SshError::Unreachable)?;
    }
    let work = async {
        let (mut out, mut chunk, mut prompts) = (Vec::new(), vec![0u8; 16 * 1024], 0u32);
        loop {
            tokio::select! {
                read = stdout.read(&mut chunk) => match read {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        out.extend_from_slice(&chunk[..n]);
                        if out.len() > session.cap {
                            return Err(SshError::OutputTooLarge);
                        }
                        if let Some((_, profile)) = session.script {
                            if profile.extract(&super::redact::clean(&String::from_utf8_lossy(&out))).is_some() {
                                return Ok((None, out));
                            }
                        }
                    }
                },
                Some(()) = prompt_rx.recv() => {
                    prompts += 1;
                    // one password, once: a second prompt means it was refused
                    let (Some(password), Some(pipe), 1) = (session.password, stdin.as_mut(), prompts) else { return Err(SshError::AuthFailed) };
                    let mut line = Vec::with_capacity(password.len() + 1);
                    line.extend_from_slice(password.as_bytes());
                    line.push(b'\n');
                    if let Some((script, _)) = session.script {
                        line.extend_from_slice(script.as_bytes());
                    }
                    pipe.write_all(&line).await.map_err(|_| SshError::Unreachable)?;
                }
            }
        }
        let status = child.wait().await.map_err(|_| SshError::LocalError)?;
        Ok((Some(status.code()), out))
    };
    let outcome = tokio::time::timeout(session.wait, work).await;
    drop(stdin);
    let _ = child.start_kill();
    let (status, out) = match outcome {
        Err(_) => Err(SshError::Timeout),
        Ok(Err(e)) => Err(e),
        Ok(Ok(done)) => Ok(done),
    }
    .inspect_err(|_| stderr.abort())?;
    // the shell session ended by Omnia once complete: its messages are not needed
    let Some(status) = status else {
        stderr.abort();
        return Ok(out);
    };
    let stderr = tokio::time::timeout(Duration::from_secs(2), stderr).await.ok().and_then(Result::ok).unwrap_or_default();
    match ssh::classify(status, &stderr, &out) {
        None => Ok(out),
        Some(error) => Err(error),
    }
}

/// How Omnia logs in to `device`: Omnia's key, or its sealed password opened just now.
async fn auth_of(project_root: &Path, device: &Device) -> Result<Auth, SshError> {
    if device.auth == AUTH_PASSWORD {
        let sealed = device.secret_sealed.as_deref().ok_or(SshError::LocalError)?;
        let password = crate::secret_box::open(sealed).map_err(|e| {
            tracing::error!("netconfig device {}: password not readable: {e:?}", device.id);
            SshError::LocalError
        })?;
        Ok(Auth::Password(password))
    } else {
        Ok(Auth::Key(ssh::own_key(project_root).await?.path))
    }
}

fn check_target(device: &Device) -> Result<(), SshError> {
    if !ssh_hosts::valid_address(&device.address) || ssh_hosts::check_username(&device.username).is_err() {
        tracing::error!("netconfig device {}: stored address or user not valid", device.id);
        return Err(SshError::LocalError);
    }
    Ok(())
}

fn options(args: &mut Vec<String>, options: impl IntoIterator<Item = String>) {
    for option in options {
        args.push("-o".into());
        args.push(option);
    }
}

/// The ssh arguments of one backup session: fixed options, the validated target and, in exec
/// mode, the fixed command. Never the password.
pub fn backup_args(device: &Device, known_hosts: &Path, auth: &Auth, command: Option<&'static str>) -> Result<Vec<String>, SshError> {
    let mut args: Vec<String> = vec!["-F".into(), "none".into()];
    match command {
        Some(_) => args.extend(["-T".to_string(), "-n".into()]),
        None => args.push("-tt".into()),
    }
    args.extend(["-p".to_string(), device.port.to_string(), "-l".into(), device.username.clone()]);
    let mut opts = ssh::pinned_options(known_hosts, &super::host_alias(device.id), auth)?;
    opts.push(if command.is_some() { "RequestTTY=no" } else { "RequestTTY=force" }.into());
    if device.legacy_algorithms {
        opts.extend(LEGACY_OPTIONS.map(String::from));
    }
    options(&mut args, opts);
    args.extend(ssh::identity_args(auth)?);
    args.extend(["--".to_string(), device.address.clone()]);
    if let Some(command) = command {
        args.push(command.to_string());
    }
    Ok(args)
}

/// The device's running configuration, cleaned but not yet redacted. `known_hosts`: the file the
/// caller just wrote from the accepted keys. Errors are fixed codes.
pub async fn fetch_config(project_root: &Path, device: &Device, known_hosts: &Path) -> Result<String, &'static str> {
    check_target(device).map_err(SshError::code)?;
    let profile = Profile::parse(&device.profile).ok_or("local_error")?;
    device.keys.may_collect().map_err(SshError::code)?;
    let auth = auth_of(project_root, device).await.map_err(SshError::code)?;
    let password = match &auth {
        Auth::Password(p) => Some(p.as_str()),
        Auth::Key(_) => None,
    };
    let config = match profile.mode() {
        Mode::Exec(alternatives) => {
            let mut answer = Err("empty_output");
            for command in alternatives {
                let args = backup_args(device, known_hosts, &auth, Some(command)).map_err(SshError::code)?;
                answer = match run_session(Session { args, password, script: None, wait: SESSION_TIMEOUT, cap: MAX_RAW_BYTES }).await {
                    Ok(out) => {
                        let text = super::redact::clean(&String::from_utf8_lossy(&out));
                        if refused(&text) { Err("command_refused") } else { Ok(text) }
                    }
                    // the command exists not on this device (an exit status other than ssh's own)
                    Err(SshError::NotSupported) => Err("command_refused"),
                    Err(e) => return Err(e.code()),
                };
                if answer != Err("command_refused") {
                    break;
                }
            }
            answer?
        }
        Mode::Shell(script) => {
            let args = backup_args(device, known_hosts, &auth, None).map_err(SshError::code)?;
            let out = run_session(Session { args, password, script: Some((script, profile)), wait: SESSION_TIMEOUT, cap: MAX_RAW_BYTES }).await.map_err(SshError::code)?;
            profile.extract(&super::redact::clean(&String::from_utf8_lossy(&out))).ok_or("unexpected_output")?
        }
    };
    if config.trim().is_empty() {
        return Err("empty_output");
    }
    if refused(&config) {
        return Err("command_refused");
    }
    Ok(config)
}

/// Reads the device's host key without logging in: ssh with `StrictHostKeyChecking=accept-new`
/// writes it into a throwaway file (never Omnia's known_hosts), no key or password is offered and
/// no command is run (`-N`). Unlike `ssh-keyscan`, this honours `legacy_algorithms`: ssh-keyscan
/// cannot negotiate the SHA-1 key exchange of old Cisco IOS.
pub async fn scan_host_key(project_root: &Path, device: &Device) -> Result<HostKey, SshError> {
    check_target(device)?;
    let dir = project_root.join(super::KNOWN_HOSTS_DIR);
    std::fs::create_dir_all(&dir).map_err(|e| {
        tracing::error!("netconfig: {} not created: {e}", dir.display());
        SshError::LocalError
    })?;
    let file = dir.join(format!("scan-{}-{}.tmp", device.id, hex::encode(rand::random::<[u8; 8]>())));
    let alias = super::host_alias(device.id);
    let mut args: Vec<String> = vec!["-F".into(), "none".into(), "-T".into(), "-n".into(), "-N".into()];
    args.extend(["-p".to_string(), device.port.to_string(), "-l".into(), device.username.clone()]);
    let mut opts = vec![
        "StrictHostKeyChecking=accept-new".to_string(),
        format!("UserKnownHostsFile=\"{}\"", ssh::ssh_path(&file)?),
        format!("GlobalKnownHostsFile={}", ssh::NULL_DEVICE),
        format!("HostKeyAlias={alias}"),
        "CheckHostIP=no".into(),
        "UpdateHostKeys=no".into(),
        format!("ConnectTimeout={}", ssh::CONNECT_TIMEOUT_SECS),
        "BatchMode=yes".into(),
        "PreferredAuthentications=publickey".into(),
        "IdentitiesOnly=yes".into(),
        "IdentityFile=none".into(),
        "IdentityAgent=none".into(),
        "ControlMaster=no".into(),
        "ControlPath=none".into(),
        "ForwardAgent=no".into(),
        "ForwardX11=no".into(),
        "ClearAllForwardings=yes".into(),
        "PermitLocalCommand=no".into(),
        "RequestTTY=no".into(),
        "LogLevel=ERROR".into(),
    ];
    if device.legacy_algorithms {
        opts.extend(LEGACY_OPTIONS.map(String::from));
    }
    options(&mut args, opts);
    args.extend(["--".to_string(), device.address.clone()]);
    let outcome = run_session(Session { args, password: None, script: None, wait: SCAN_TIMEOUT, cap: MAX_STDERR_BYTES }).await;
    let text = read_small(&file).await.unwrap_or_default();
    let _ = std::fs::remove_file(&file);
    let key = text.lines().find_map(|line| line.strip_prefix(&format!("{alias} ")).and_then(HostKey::from_line));
    match (key, outcome) {
        (Some(key), _) => Ok(key),
        (None, Err(e)) => Err(e),
        (None, Ok(_)) => Err(SshError::Unreachable),
    }
}

async fn read_small(path: &Path) -> Option<String> {
    let file = tokio::fs::File::open(path).await.ok()?;
    let mut text = String::new();
    file.take(MAX_SCAN_FILE_BYTES).read_to_string(&mut text).await.ok()?;
    Some(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host_inventory::ssh_hosts::HostKeys;

    #[test]
    fn every_profile_sends_only_fixed_read_only_commands() {
        // the complete list of what Omnia may type on a network device
        let allowed = ["show running-config view full", "show running-config", "/export terse", "terminal pager 0", "no page", ""];
        for profile in Profile::ALL {
            assert_eq!(Profile::parse(profile.code()), Some(profile));
            let lines: Vec<&str> = match profile.mode() {
                Mode::Exec(commands) => commands.to_vec(),
                Mode::Shell(script) => {
                    assert!(script.ends_with('\n'), "{profile:?}");
                    script.split('\n').collect()
                }
            };
            assert!(!lines.is_empty());
            for line in lines {
                assert!(allowed.contains(&line), "{profile:?} sends {line:?}");
                assert!(!line.starts_with("conf"), "{profile:?}: {line:?}");
                for forbidden in ["configure", "write", "copy", "reload", "erase", "delete", "set ", "save", "exit", "y\n", ";", "|", "&", "`", "$"] {
                    assert!(!line.contains(forbidden), "{profile:?}: {line:?} contains {forbidden:?}");
                }
            }
        }
        assert_eq!(Profile::parse("cisco_ios; reload"), None);
        assert_eq!(Profile::CiscoIos.mode(), Mode::Exec(&["show running-config view full", "show running-config"]));
        assert_eq!(Profile::CiscoNxos.mode(), Mode::Exec(&["show running-config"]));
        assert_eq!(Profile::Mikrotik.mode(), Mode::Exec(&["/export terse"]));
        assert!(matches!(Profile::CiscoAsa.mode(), Mode::Shell(s) if s == "terminal pager 0\nshow running-config\n"));
    }

    fn device(auth: &str, legacy: bool) -> Device {
        Device {
            id: 4,
            name: "core".into(),
            address: "192.0.2.4".into(),
            port: 2222,
            username: "omnia".into(),
            auth: auth.into(),
            secret_sealed: None,
            profile: "cisco_ios".into(),
            legacy_algorithms: legacy,
            enabled: true,
            keys: HostKeys::default(),
            failures_in_a_row: 0,
        }
    }

    #[test]
    fn backup_arguments_pin_the_key_and_never_carry_the_password() {
        let key = Auth::Key("/srv/omnia/data/keys/omnia_ssh_ed25519".into());
        let args = backup_args(&device("key", false), Path::new("/srv/omnia/data/netconfig/known_hosts"), &key, Some("show running-config")).unwrap();
        let joined = args.join(" ");
        assert_eq!(&args[..8], ["-F", "none", "-T", "-n", "-p", "2222", "-l", "omnia"]);
        for option in ["StrictHostKeyChecking=yes", "HostKeyAlias=omnia-netcfg-4", "BatchMode=yes", "RequestTTY=no", "IdentityAgent=none"] {
            assert!(joined.contains(&format!("-o {option}")), "{option}");
        }
        assert!(joined.contains("UserKnownHostsFile=\"/srv/omnia/data/netconfig/known_hosts\""));
        assert!(!joined.contains("diffie-hellman") && !joined.contains("accept-new"));
        assert_eq!(&args[args.len() - 3..], ["--", "192.0.2.4", "show running-config"]);

        let password = Auth::Password("s3cret pw".into());
        let shell = backup_args(&device("password", true), Path::new("/kh"), &password, None).unwrap();
        let joined = shell.join(" ");
        assert!(joined.contains("-tt") && joined.contains("RequestTTY=force") && !joined.contains(" -n "));
        assert!(joined.contains("-o KexAlgorithms=+diffie-hellman-group14-sha1 -o HostKeyAlgorithms=+ssh-rsa"));
        assert!(joined.contains("PubkeyAuthentication=no") && !joined.contains("-i "));
        assert!(!joined.contains("s3cret"), "the password never reaches the arguments");
        assert_eq!(shell.last().map(String::as_str), Some("192.0.2.4"), "a shell session runs no command");
    }

    #[test]
    fn shell_transcripts_are_cut_at_fixed_markers() {
        let asa = "Type help or '?' for a list of available commands.\nfw1# terminal pager 0\nfw1# show running-config\n: Saved\n:\nASA Version 9.16(4)\nhostname fw1\n: end\nfw1# ";
        assert_eq!(Profile::CiscoAsa.extract(asa).as_deref(), Some(": Saved\n:\nASA Version 9.16(4)\nhostname fw1\n: end\n"));
        assert_eq!(Profile::CiscoAsa.extract(": Saved\nhostname fw1\n"), None, "incomplete until : end");
        let procurve = "Press any key to continue\nHP-2530# no page\nHP-2530# show running-config\n\nRunning configuration:\n\n; J9776A Configuration Editor\nhostname \"HP-2530\"\nvlan 1\n   name \"DEFAULT_VLAN\"\n   exit\nHP-2530#";
        assert_eq!(Profile::HpProcurve.extract(procurve).as_deref(), Some("\n; J9776A Configuration Editor\nhostname \"HP-2530\"\nvlan 1\n   name \"DEFAULT_VLAN\"\n   exit\n"));
        assert_eq!(Profile::HpProcurve.extract("Running configuration:\nhostname x\n"), None);
        assert_eq!(Profile::CiscoIos.extract(asa), None);
    }

    #[test]
    fn the_helper_reads_one_line_and_leaves_the_rest() {
        let mut input = std::io::Cursor::new(b"pw with spaces\nterminal pager 0\n".to_vec());
        assert_eq!(read_line_unbuffered(&mut input, 1024), b"pw with spaces");
        assert_eq!(input.position(), 15, "nothing after the newline consumed");
        let mut long = std::io::Cursor::new(vec![b'a'; 5000]);
        assert_eq!(read_line_unbuffered(&mut long, 1024).len(), 1024);
    }

    #[test]
    fn refusals_are_not_configurations() {
        assert!(refused("% Invalid input detected at '^' marker.\n"));
        assert!(refused("                    ^\n% Invalid input detected at '^' marker.\n"));
        assert!(refused("bad command name export (line 1 column 2)\n"));
        assert!(!refused("hostname r1\n"));
    }
}
