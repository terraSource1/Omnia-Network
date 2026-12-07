// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Collection over SSH (part A): the system `ssh` client, the
//! host key pinned per host, Omnia's own Ed25519 key, fixed read-only commands only, time and
//! output limits. Nothing built from data is ever sent to a server: every remote command is one of
//! the `Command` constants, and the only values taken from the stored host (address, port, user)
//! are validated and passed as separate arguments after fixed options, never into the command.
//!
//! Trust: every connection uses `StrictHostKeyChecking=yes` with Omnia's own known_hosts file
//! (`data/ssh_inventory/known_hosts`), in which a host appears only after an Admin accepted its key
//! (`HostKeyAlias=omnia-ssh-<id>`). ssh never adds or updates a key by itself.

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::Engine;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::AsyncReadExt;

/// Environment switch: `OMNIA_SSH_INVENTORY=off` keeps the job from starting (tests, smoke server).
pub const ENABLE_ENV: &str = "OMNIA_SSH_INVENTORY";
/// Omnia's own key pair (private key mode 600, `.pub` beside it). Not in Git, not in backups.
pub const KEY_DIR: &str = "data/keys";
pub const KEY_FILE: &str = "omnia_ssh_ed25519";
pub const KEY_COMMENT: &str = "omnia-inventory";
/// The host keys an Admin accepted, one line per host (`omnia-ssh-<id> <type> <base64>`).
pub const KNOWN_HOSTS_DIR: &str = "data/ssh_inventory";
pub const KNOWN_HOSTS_FILE: &str = "known_hosts";
pub(crate) const CONNECT_TIMEOUT_SECS: u32 = 10;
pub const COMMAND_TIMEOUT: Duration = Duration::from_secs(30);
/// The package managers' security-update listings may read their metadata first.
pub const UPDATES_TIMEOUT: Duration = Duration::from_secs(120);
const KEYSCAN_TIMEOUT_SECS: u32 = 10;
const KEYSCAN_WAIT: Duration = Duration::from_secs(20);
const KEYGEN_WAIT: Duration = Duration::from_secs(30);
/// Output kept per command at most; more is the error `output_too_large`.
pub const MAX_OUTPUT_BYTES: usize = 4 * 1024 * 1024;
const MAX_STDERR_BYTES: usize = 16 * 1024;
const MAX_KEYSCAN_BYTES: usize = 64 * 1024;
const MAX_PUBLIC_KEY_BYTES: u64 = 8 * 1024;
/// Base64 of a host key blob at most (an RSA-16384 key is about 2.8k).
const MAX_KEY_B64_CHARS: usize = 4096;
/// ssh's exit status when the connection, the host key or the authentication fails.
const SSH_FAILURE: i32 = 255;
/// Accepted host key types, preferred first.
pub const HOST_KEY_TYPES: [&str; 5] = ["ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-rsa"];
#[cfg(windows)]
pub(crate) const NULL_DEVICE: &str = "NUL";
#[cfg(not(windows))]
pub(crate) const NULL_DEVICE: &str = "/dev/null";

/// Environment switch that turns this binary into ssh's password helper (an SSH host stored with
/// a password: the password never appears on a command line).
pub const ASKPASS_SWITCH: &str = "OMNIA_SSH_ASKPASS";
pub const ASKPASS_PASSWORD: &str = "OMNIA_SSH_PASSWORD";

/// Host names, IPv4/IPv6 literals and user names; nothing ssh could read as an option.
pub(crate) static SAFE_HOST: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| regex::Regex::new(r"^[A-Za-z0-9_.:\[\]%-]+$").unwrap());
pub(crate) static SAFE_USER: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| regex::Regex::new(r"^[A-Za-z0-9_.][A-Za-z0-9_.-]*$").unwrap());

/// When ssh runs this binary as SSH_ASKPASS, print the password it was given and stop.
/// Called first thing in `main`.
pub fn answer_askpass_if_requested() -> bool {
    if std::env::var_os(ASKPASS_SWITCH).is_none() {
        return false;
    }
    println!("{}", std::env::var(ASKPASS_PASSWORD).unwrap_or_default());
    true
}

pub fn env_enabled() -> bool {
    crate::util_parse::switch_is_on(std::env::var(ENABLE_ENV).ok().as_deref())
}

pub fn key_path(project_root: &Path) -> PathBuf {
    project_root.join(KEY_DIR).join(KEY_FILE)
}

pub fn known_hosts_path(project_root: &Path) -> PathBuf {
    project_root.join(KNOWN_HOSTS_DIR).join(KNOWN_HOSTS_FILE)
}

/// The name a host's key is stored and looked up under (never its address: an address can be
/// edited, and IPv6/port forms differ between tools).
pub fn host_alias(id: i64) -> String {
    format!("omnia-ssh-{id}")
}

/// Fixed error codes, translated in the UI as `ssh_inventory.error.<code>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SshError {
    Unreachable,
    AuthFailed,
    /// The login worked or was refused for the account itself: no login shell (`nologin`),
    /// expired or locked, as far as ssh tells it.
    AccountUnavailable,
    HostKeyUnknown,
    HostKeyChanged,
    Timeout,
    NotSupported,
    OutputTooLarge,
    /// Something on Omnia's side: no `ssh` program, the own key or a sealed password not readable.
    LocalError,
}

impl SshError {
    pub fn code(self) -> &'static str {
        match self {
            SshError::Unreachable => "unreachable",
            SshError::AuthFailed => "auth_failed",
            SshError::AccountUnavailable => "account_locked_or_missing",
            SshError::HostKeyUnknown => "host_key_unknown",
            SshError::HostKeyChanged => "host_key_changed",
            SshError::Timeout => "timeout",
            SshError::NotSupported => "not_supported",
            SshError::OutputTooLarge => "output_too_large",
            SshError::LocalError => "local_error",
        }
    }

    /// Errors after which no further command of the same collection is tried.
    pub fn ends_session(self) -> bool {
        matches!(self, SshError::Unreachable | SshError::AuthFailed | SshError::AccountUnavailable | SshError::HostKeyUnknown | SshError::HostKeyChanged | SshError::LocalError)
    }
}

/// Every remote command starts with a fixed environment: C locale (untranslated output for the
/// parsers) and a PATH that includes the sbin folders (`ss` lives there on RHEL).
macro_rules! fixed {
    ($command:literal) => {
        concat!("env LC_ALL=C PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin ", $command)
    };
}

/// The only commands Omnia ever sends. None takes any part from data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    OsRelease,
    /// Which of the known programs exist (`command -v`, fixed names).
    Tools,
    Dpkg,
    Rpm,
    Apk,
    Listening,
    Established,
    AptUpdates,
    DnfUpdates,
    YumUpdates,
    ApkUpdates,
    /// `sshd -T` when the account may run it, else the configuration files with marks
    /// (`server_checks::parse_sshd`); a file it cannot read is marked, never skipped silently.
    SshdConfig,
    /// fail2ban / CrowdSec / automatic-update units (`systemctl is-active` / `is-enabled`), the
    /// apt and dnf-automatic settings and the firewall front-end (`server_checks::parse_services`).
    Services,
    /// Session 20b-srv: load, memory, uptime, CPU, network and disk counters from `/proc` and the
    /// partitions from `df`, each after a mark (`perf::parse`).
    Performance,
}

impl Command {
    pub const ALL: [Command; 14] = [
        Command::OsRelease,
        Command::Tools,
        Command::Dpkg,
        Command::Rpm,
        Command::Apk,
        Command::Listening,
        Command::Established,
        Command::AptUpdates,
        Command::DnfUpdates,
        Command::YumUpdates,
        Command::ApkUpdates,
        Command::SshdConfig,
        Command::Services,
        Command::Performance,
    ];

    pub fn script(self) -> &'static str {
        match self {
            Command::OsRelease => fixed!("cat /etc/os-release"),
            Command::Tools => fixed!(
                "sh -c 'for c in dpkg-query rpm apk apt-get dnf yum ss; do command -v \"$c\" >/dev/null 2>&1 && echo \"$c\"; done; exit 0'"
            ),
            // the formats `parse::packages` reads
            // the status column lets the parser keep installed packages only (not removed ones
            // whose configuration files remain)
            Command::Dpkg => fixed!("dpkg-query -W -f='${db:Status-Abbrev}\\t${Package}\\t${Version}\\n'"),
            Command::Rpm => fixed!("rpm -qa --qf '%{NAME}\\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\\n'"),
            Command::Apk => fixed!("apk info -v"),
            Command::Listening => fixed!("ss -H -tulpn"),
            Command::Established => fixed!("ss -H -tnp state established"),
            Command::AptUpdates => fixed!("apt-get -s -o Debug::NoLocking=1 upgrade"),
            Command::DnfUpdates => fixed!("dnf -q updateinfo list --security"),
            Command::YumUpdates => fixed!("yum -q updateinfo list security"),
            Command::ApkUpdates => fixed!("apk version -l '<'"),
            // read-only: `sshd -T` only prints the configuration; `cat`, `grep`, `systemctl is-*`
            Command::SshdConfig => fixed!(
                "sh -c 'sshd -T 2>/dev/null && exit 0; echo \"#omnia-main\"; if [ -r /etc/ssh/sshd_config ]; then cat /etc/ssh/sshd_config; else echo \"#omnia-unreadable\"; fi; for f in /etc/ssh/sshd_config.d/*.conf; do if [ -e \"$f\" ]; then echo \"#omnia-dropin\"; if [ -r \"$f\" ]; then cat \"$f\"; else echo \"#omnia-unreadable\"; fi; fi; done; exit 0'"
            ),
            Command::Services => fixed!(
                "sh -c 'if command -v systemctl >/dev/null 2>&1; then for u in fail2ban.service crowdsec.service unattended-upgrades.service apt-daily-upgrade.timer dnf-automatic.timer dnf-automatic-install.timer dnf5-automatic.timer; do echo \"unit $u $(systemctl is-active \"$u\" 2>/dev/null) $(systemctl is-enabled \"$u\" 2>/dev/null)\"; done; else echo \"#omnia-no-systemctl\"; fi; command -v apt-config >/dev/null 2>&1 && apt-config dump APT::Periodic::Unattended-Upgrade; for f in /etc/dnf/automatic.conf /etc/dnf/dnf5-plugins/automatic.conf; do [ -r \"$f\" ] && grep -iE \"^[[:space:]]*apply_updates\" \"$f\"; done; for c in ufw firewall-cmd; do command -v \"$c\" >/dev/null 2>&1 && echo \"tool $c\"; done; exit 0'"
            ),
            // read-only: `cat` and `head` of fixed /proc files, `df`; no pipe
            Command::Performance => fixed!(
                "sh -c 'for f in loadavg uptime meminfo net/dev diskstats; do echo \"#omnia-file $f\"; cat \"/proc/$f\" 2>/dev/null; done; echo \"#omnia-file stat\"; head -n 1 /proc/stat 2>/dev/null; echo \"#omnia-df\"; df -P -k 2>/dev/null; exit 0'"
            ),
        }
    }

    pub fn timeout(self) -> Duration {
        match self {
            Command::AptUpdates | Command::DnfUpdates | Command::YumUpdates | Command::ApkUpdates => UPDATES_TIMEOUT,
            _ => COMMAND_TIMEOUT,
        }
    }
}

/// The programs `Command::Tools` found. The answer only picks among fixed commands.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Tools {
    pub dpkg: bool,
    pub rpm: bool,
    pub apk: bool,
    pub apt: bool,
    pub dnf: bool,
    pub yum: bool,
    pub ss: bool,
}

impl Tools {
    pub fn parse(text: &str) -> Tools {
        let mut tools = Tools::default();
        for line in text.lines().take(16) {
            match line.trim() {
                "dpkg-query" => tools.dpkg = true,
                "rpm" => tools.rpm = true,
                "apk" => tools.apk = true,
                "apt-get" => tools.apt = true,
                "dnf" => tools.dnf = true,
                "yum" => tools.yum = true,
                "ss" => tools.ss = true,
                _ => {}
            }
        }
        tools
    }

    /// The package listing to read and its `kind` (dpkg first: a Debian server may carry `rpm` too).
    pub fn packages(&self) -> Option<(Command, &'static str)> {
        if self.dpkg {
            Some((Command::Dpkg, "dpkg"))
        } else if self.rpm {
            Some((Command::Rpm, "rpm"))
        } else if self.apk {
            Some((Command::Apk, "apk"))
        } else {
            None
        }
    }

    /// The security-update listing of the same package manager.
    pub fn updates(&self) -> Option<Command> {
        match self.packages()?.1 {
            "dpkg" if self.apt => Some(Command::AptUpdates),
            "rpm" if self.dnf => Some(Command::DnfUpdates),
            "rpm" if self.yum => Some(Command::YumUpdates),
            "apk" => Some(Command::ApkUpdates),
            _ => None,
        }
    }
}

/// How Omnia logs in. The password is never logged (no `Debug`).
pub enum Auth {
    Key(PathBuf),
    Password(String),
}

pub struct Target {
    pub id: i64,
    pub address: String,
    pub port: u16,
    pub user: String,
    pub auth: Auth,
}

/// A path inside an ssh option or `-i`: `%` would be read as a token, `"` would end the quoting.
pub(crate) fn ssh_path(path: &Path) -> Result<String, SshError> {
    let text = path.to_string_lossy();
    if text.contains('"') || text.chars().any(char::is_control) {
        tracing::error!("ssh inventory: unusable path {}", path.display());
        return Err(SshError::LocalError);
    }
    Ok(text.replace('%', "%%"))
}

/// The `-o` options every pinned Omnia connection carries (also `netconfig`): strict checking
/// against Omnia's own known_hosts under `alias`, no agent, no forwarding, no multiplexing, no
/// local command, and the authentication options of `auth`. TTY options are the caller's.
pub(crate) fn pinned_options(known_hosts: &Path, alias: &str, auth: &Auth) -> Result<Vec<String>, SshError> {
    let known_hosts = ssh_path(known_hosts)?;
    let mut options = vec![
        "StrictHostKeyChecking=yes".to_string(),
        format!("UserKnownHostsFile=\"{known_hosts}\""),
        format!("GlobalKnownHostsFile={NULL_DEVICE}"),
        format!("HostKeyAlias={alias}"),
        "CheckHostIP=no".into(),
        "UpdateHostKeys=no".into(),
        format!("ConnectTimeout={CONNECT_TIMEOUT_SECS}"),
        "ServerAliveInterval=10".into(),
        "ServerAliveCountMax=3".into(),
        "ControlMaster=no".into(),
        "ControlPath=none".into(),
        "ForwardAgent=no".into(),
        "ForwardX11=no".into(),
        "ClearAllForwardings=yes".into(),
        "PermitLocalCommand=no".into(),
        "IdentityAgent=none".into(),
        "LogLevel=ERROR".into(),
    ];
    match auth {
        Auth::Key(_) => options.extend(["BatchMode=yes".to_string(), "PreferredAuthentications=publickey".into(), "IdentitiesOnly=yes".into()]),
        Auth::Password(_) => options.extend([
            "PreferredAuthentications=password,keyboard-interactive".to_string(),
            "PubkeyAuthentication=no".into(),
            "NumberOfPasswordPrompts=1".into(),
        ]),
    }
    Ok(options)
}

/// `-i <Omnia's key>` for key authentication, nothing for a password.
pub(crate) fn identity_args(auth: &Auth) -> Result<Vec<String>, SshError> {
    match auth {
        Auth::Key(key) => Ok(vec!["-i".into(), ssh_path(key)?]),
        Auth::Password(_) => Ok(Vec::new()),
    }
}

/// The ssh arguments of one remote command: fixed options, then the validated target.
pub fn ssh_args(target: &Target, known_hosts: &Path, command: Command) -> Result<Vec<String>, SshError> {
    let mut args: Vec<String> = vec!["-F".into(), "none".into(), "-T".into(), "-p".into(), target.port.to_string(), "-l".into(), target.user.clone()];
    let mut options = pinned_options(known_hosts, &host_alias(target.id), &target.auth)?;
    options.push("RequestTTY=no".into());
    for option in options {
        args.push("-o".into());
        args.push(option);
    }
    args.extend(identity_args(&target.auth)?);
    args.extend(["--".to_string(), target.address.clone(), command.script().to_string()]);
    Ok(args)
}

struct Raw {
    status: Option<i32>,
    stdout: Vec<u8>,
    stderr: String,
}

/// Reads a pipe to its end, keeping the first `max` bytes (the rest is read and dropped so the
/// child never blocks on a full pipe).
async fn drain<R: tokio::io::AsyncRead + Unpin>(pipe: Option<R>, max: usize) -> String {
    let Some(mut pipe) = pipe else { return String::new() };
    let (mut kept, mut chunk) = (Vec::new(), [0u8; 4096]);
    loop {
        match pipe.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let room = max.saturating_sub(kept.len());
                kept.extend_from_slice(&chunk[..n.min(room)]);
            }
        }
    }
    String::from_utf8_lossy(&kept).into_owned()
}

/// Runs a local program with a deadline and an output cap; the child is killed on either.
async fn run_program(mut cmd: tokio::process::Command, wait: Duration, cap: usize) -> Result<Raw, SshError> {
    cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true).env("LC_ALL", "C");
    let mut child = cmd.spawn().map_err(|e| {
        tracing::error!("ssh inventory: {:?} could not start: {e}", cmd.as_std().get_program());
        SshError::LocalError
    })?;
    let stdout = child.stdout.take();
    let stderr = tokio::spawn(drain(child.stderr.take(), MAX_STDERR_BYTES));
    let work = async {
        let mut out = Vec::new();
        if let Some(pipe) = stdout {
            pipe.take(cap as u64 + 1).read_to_end(&mut out).await.map_err(|_| SshError::Unreachable)?;
        }
        if out.len() > cap {
            let _ = child.kill().await;
            return Err(SshError::OutputTooLarge);
        }
        let status = child.wait().await.map_err(|_| SshError::LocalError)?;
        Ok((status.code(), out))
    };
    let (status, stdout) = match tokio::time::timeout(wait, work).await {
        Ok(Ok(done)) => done,
        Ok(Err(e)) => {
            stderr.abort();
            return Err(e);
        }
        Err(_) => {
            stderr.abort();
            return Err(SshError::Timeout);
        }
    };
    let stderr = stderr.await.unwrap_or_default();
    Ok(Raw { status, stdout, stderr })
}

/// What the server prints for an account that cannot log in (`nologin`, PAM account checks).
const ACCOUNT_UNAVAILABLE: [&str; 4] = ["account is currently not available", "account has expired", "account is locked", "Account locked"];

fn account_unavailable(text: &str) -> bool {
    ACCOUNT_UNAVAILABLE.iter().any(|m| text.contains(m))
}

/// What an ssh exit status and its messages mean. `None`: the command ran and succeeded.
/// `stdout` is read only for the account messages (`nologin` writes there).
pub fn classify(status: Option<i32>, stderr: &str, stdout: &[u8]) -> Option<SshError> {
    match status {
        Some(0) => None,
        Some(SSH_FAILURE) => Some(classify_ssh_failure(stderr)),
        Some(_) if account_unavailable(stderr) || account_unavailable(&String::from_utf8_lossy(&stdout[..stdout.len().min(MAX_STDERR_BYTES)])) => {
            Some(SshError::AccountUnavailable)
        }
        // the remote command is missing (127), not executable (126) or failed
        Some(_) => Some(SshError::NotSupported),
        None => Some(SshError::Unreachable),
    }
}

fn classify_ssh_failure(stderr: &str) -> SshError {
    if stderr.contains("IDENTIFICATION HAS CHANGED") {
        return SshError::HostKeyChanged;
    }
    if stderr.contains("Host key verification failed") {
        // the alias is not in the file at all (never accepted), or the server offers another key
        return if stderr.contains("host key is known for") { SshError::HostKeyUnknown } else { SshError::HostKeyChanged };
    }
    if account_unavailable(stderr) {
        return SshError::AccountUnavailable;
    }
    if ["Permission denied", "Too many authentication failures", "No more authentication methods", "no supported authentication methods"]
        .iter()
        .any(|m| stderr.contains(m))
    {
        return SshError::AuthFailed;
    }
    SshError::Unreachable
}

/// Runs one fixed command on the target and returns its standard output.
pub async fn run(target: &Target, known_hosts: &Path, command: Command) -> Result<String, SshError> {
    let mut cmd = tokio::process::Command::new("ssh");
    cmd.args(ssh_args(target, known_hosts, command)?).env_remove("SSH_AUTH_SOCK");
    match &target.auth {
        Auth::Key(_) => {
            cmd.env("SSH_ASKPASS_REQUIRE", "never");
        }
        Auth::Password(password) => {
            let exe = std::env::current_exe().map_err(|_| SshError::LocalError)?;
            cmd.env("SSH_ASKPASS", exe)
                .env("SSH_ASKPASS_REQUIRE", "force")
                .env(ASKPASS_SWITCH, "1")
                .env(ASKPASS_PASSWORD, password);
        }
    }
    let raw = run_program(cmd, command.timeout(), MAX_OUTPUT_BYTES).await?;
    match classify(raw.status, &raw.stderr, &raw.stdout) {
        None => Ok(String::from_utf8_lossy(&raw.stdout).into_owned()),
        Some(error) => {
            tracing::info!("ssh inventory host {}: {:?} failed: {} (status {:?})", target.id, command, error.code(), raw.status);
            Err(error)
        }
    }
}

/// A server's public host key, checked: a known type whose blob names that same type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostKey {
    pub key_type: String,
    pub blob_b64: String,
    /// `SHA256:<base64 without padding>`, as `ssh-keygen -l` prints it.
    pub sha256: String,
}

impl HostKey {
    pub fn parse(key_type: &str, blob_b64: &str) -> Option<HostKey> {
        if !HOST_KEY_TYPES.contains(&key_type) || blob_b64.len() > MAX_KEY_B64_CHARS {
            return None;
        }
        let blob = STANDARD.decode(blob_b64).ok()?;
        let len = u32::from_be_bytes(blob.get(..4)?.try_into().ok()?) as usize;
        if blob.get(4..4usize.checked_add(len)?)? != key_type.as_bytes() {
            return None;
        }
        Some(HostKey { key_type: key_type.to_string(), blob_b64: STANDARD.encode(&blob), sha256: fingerprint(&blob) })
    }

    /// `<type> <base64>` as stored in `ssh_hosts.host_key`.
    pub fn line(&self) -> String {
        format!("{} {}", self.key_type, self.blob_b64)
    }

    pub fn from_line(line: &str) -> Option<HostKey> {
        let mut fields = line.split_whitespace();
        HostKey::parse(fields.next()?, fields.next()?)
    }

    fn rank(&self) -> usize {
        HOST_KEY_TYPES.iter().position(|t| *t == self.key_type).unwrap_or(HOST_KEY_TYPES.len())
    }
}

pub fn fingerprint(blob: &[u8]) -> String {
    format!("SHA256:{}", STANDARD_NO_PAD.encode(Sha256::digest(blob)))
}

/// The valid keys of an `ssh-keyscan` answer (`<host> <type> <base64>` lines), preferred type first.
pub fn parse_keyscan(text: &str) -> Vec<HostKey> {
    let mut keys: Vec<HostKey> = Vec::new();
    for line in text.lines().take(32) {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        let Some(key) = (fields.len() >= 3).then(|| HostKey::parse(fields[1], fields[2])).flatten() else { continue };
        if !keys.contains(&key) {
            keys.push(key);
        }
    }
    keys.sort_by_key(HostKey::rank);
    keys
}

/// Reads a server's host keys (`ssh-keyscan`, fixed options, time limit).
pub async fn keyscan(address: &str, port: u16) -> Result<Vec<HostKey>, SshError> {
    let mut cmd = tokio::process::Command::new("ssh-keyscan");
    cmd.args(["-T", &KEYSCAN_TIMEOUT_SECS.to_string(), "-p", &port.to_string(), "-t", "ed25519,ecdsa,rsa", "--", address]);
    let raw = run_program(cmd, KEYSCAN_WAIT, MAX_KEYSCAN_BYTES).await?;
    let keys = parse_keyscan(&String::from_utf8_lossy(&raw.stdout));
    if keys.is_empty() {
        return Err(SshError::Unreachable);
    }
    Ok(keys)
}

/// Omnia's own key pair: the private key's path and the public key.
pub struct OwnKey {
    pub path: PathBuf,
    pub public: HostKey,
}

impl OwnKey {
    pub fn public_line(&self) -> String {
        format!("{} {KEY_COMMENT}", self.public.line())
    }

    /// The line to paste into `~/.ssh/authorized_keys` of the read-only account (shown, not enforced).
    pub fn authorized_keys_line(&self, omnia_ip: &str) -> String {
        format!("restrict,from=\"{omnia_ip}\" {}", self.public_line())
    }
}

static KEY_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Omnia's own key, created with `ssh-keygen` on first use. A key readable by group or others is
/// refused (ssh would refuse it too), never silently fixed.
pub async fn own_key(project_root: &Path) -> Result<OwnKey, SshError> {
    let _guard = KEY_LOCK.lock().await;
    let path = key_path(project_root);
    let public_path = path.with_file_name(format!("{KEY_FILE}.pub"));
    if !path.exists() {
        create_key(&path).await?;
    }
    if !private_key_mode_ok(&path) {
        tracing::error!("ssh inventory: {} is readable by group or others: refused", path.display());
        return Err(SshError::LocalError);
    }
    let text = read_small(&public_path).await.ok_or_else(|| {
        tracing::error!("ssh inventory: {} missing or unreadable (remove both key files to create a new pair)", public_path.display());
        SshError::LocalError
    })?;
    let mut fields = text.split_whitespace();
    let public = match (fields.next(), fields.next()) {
        (Some("ssh-ed25519"), Some(b64)) => HostKey::parse("ssh-ed25519", b64),
        _ => None,
    }
    .ok_or_else(|| {
        tracing::error!("ssh inventory: {} is not an Ed25519 public key", public_path.display());
        SshError::LocalError
    })?;
    Ok(OwnKey { path, public })
}

async fn read_small(path: &Path) -> Option<String> {
    let file = tokio::fs::File::open(path).await.ok()?;
    let mut text = String::new();
    file.take(MAX_PUBLIC_KEY_BYTES).read_to_string(&mut text).await.ok()?;
    Some(text)
}

async fn create_key(path: &Path) -> Result<(), SshError> {
    let dir = path.parent().ok_or(SshError::LocalError)?;
    std::fs::create_dir_all(dir).map_err(|e| {
        tracing::error!("ssh inventory: {} not created: {e}", dir.display());
        SshError::LocalError
    })?;
    set_mode(dir, 0o700);
    let mut cmd = tokio::process::Command::new("ssh-keygen");
    cmd.args(["-q", "-t", "ed25519", "-N", "", "-C", KEY_COMMENT, "-f"]).arg(path);
    let raw = run_program(cmd, KEYGEN_WAIT, MAX_STDERR_BYTES).await?;
    if raw.status != Some(0) || !path.exists() {
        tracing::error!("ssh inventory: ssh-keygen failed (status {:?}): {}", raw.status, raw.stderr.trim());
        return Err(SshError::LocalError);
    }
    set_mode(path, 0o600);
    tracing::info!("ssh inventory: own Ed25519 key created in {}", path.display());
    Ok(())
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    if let Err(e) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)) {
        tracing::warn!("ssh inventory: mode of {} not set: {e}", path.display());
    }
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) {}

#[cfg(unix)]
fn private_key_mode_ok(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).is_ok_and(|m| m.permissions().mode() & 0o077 == 0)
}

#[cfg(not(unix))]
fn private_key_mode_ok(path: &Path) -> bool {
    path.exists()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn option_like_hosts_and_users_are_refused() {
        assert!(SAFE_HOST.is_match("192.168.1.10") && SAFE_HOST.is_match("srv-db.local") && SAFE_HOST.is_match("[fe80::1%eth0]"));
        assert!(!SAFE_HOST.is_match("-oProxyCommand=touch /tmp/x") && !SAFE_HOST.is_match("a b"));
        assert!(SAFE_USER.is_match("root") && !SAFE_USER.is_match("-oProxyCommand") && !SAFE_USER.is_match("a@b"));
    }

    /// A syntactically valid Ed25519 public key blob with 32 bytes of `fill`.
    pub(crate) fn ed25519_b64(fill: u8) -> String {
        let mut blob = vec![0, 0, 0, 11];
        blob.extend_from_slice(b"ssh-ed25519");
        blob.extend_from_slice(&[0, 0, 0, 32]);
        blob.extend_from_slice(&[fill; 32]);
        STANDARD.encode(blob)
    }

    fn target(auth: Auth) -> Target {
        Target { id: 7, address: "192.0.2.5".into(), port: 2222, user: "omnia".into(), auth }
    }

    #[test]
    fn every_command_is_a_fixed_read_only_constant() {
        for command in Command::ALL {
            let script = command.script();
            assert!(script.starts_with("env LC_ALL=C PATH=/usr/local/sbin:"), "{command:?}");
            // nothing that writes, escalates or chains another command (the Tools loop is checked below)
            let body = script.split_once("sh -c").map_or(script, |(head, _)| head);
            for forbidden in ["sudo", " su ", "rm ", ">", "|", ";", "&&", "`", "$("] {
                assert!(!body.contains(forbidden), "{command:?} contains {forbidden}");
            }
        }
        assert!(Command::Dpkg.script().ends_with("dpkg-query -W -f='${db:Status-Abbrev}\\t${Package}\\t${Version}\\n'"));
        assert!(Command::Rpm.script().ends_with("rpm -qa --qf '%{NAME}\\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\\n'"));
        assert!(Command::Listening.script().ends_with("ss -H -tulpn"));
        assert!(Command::Established.script().ends_with("ss -H -tnp state established"));
        assert!(Command::AptUpdates.script().ends_with("apt-get -s -o Debug::NoLocking=1 upgrade"));
        assert!(Command::DnfUpdates.script().ends_with("dnf -q updateinfo list --security"));
        assert!(Command::YumUpdates.script().ends_with("yum -q updateinfo list security"));
        assert!(Command::ApkUpdates.script().ends_with("apk version -l '<'"));
        // the one script: a loop over fixed names, nothing else
        assert!(Command::Tools.script().ends_with(
            "sh -c 'for c in dpkg-query rpm apk apt-get dnf yum ss; do command -v \"$c\" >/dev/null 2>&1 && echo \"$c\"; done; exit 0'"
        ));
        assert_eq!(Command::AptUpdates.timeout(), Duration::from_secs(120));
        assert_eq!(Command::Dpkg.timeout(), Duration::from_secs(30));
        // session 20a-net: the scripts only print; no package manager, service or file is changed
        for command in [Command::SshdConfig, Command::Services, Command::Performance] {
            let script = command.script();
            assert!(script.ends_with("exit 0'"), "{command:?}");
            for forbidden in ["sudo", "rm ", "tee", "sed", "get install", "dnf install", "restart", "reload", "enable ", "start", "stop", " > ", ">>", "\n"] {
                assert!(!script.contains(forbidden), "{command:?} contains {forbidden}");
            }
            assert_eq!(command.timeout(), Duration::from_secs(30));
        }
        assert!(Command::SshdConfig.script().contains("sh -c 'sshd -T 2>/dev/null && exit 0; "));
        assert!(Command::Services.script().contains("systemctl is-active \"$u\""));
        // no pipe: the scripts stay plain sequences of read-only commands
        assert!(!Command::SshdConfig.script().contains('|') && !Command::Services.script().contains('|'));
        // session 20b-srv: only fixed /proc files and df, nothing else
        assert!(Command::Performance.script().ends_with(
            "sh -c 'for f in loadavg uptime meminfo net/dev diskstats; do echo \"#omnia-file $f\"; cat \"/proc/$f\" 2>/dev/null; done; echo \"#omnia-file stat\"; head -n 1 /proc/stat 2>/dev/null; echo \"#omnia-df\"; df -P -k 2>/dev/null; exit 0'"
        ));
        assert!(!Command::Performance.script().contains('|'));
    }

    #[test]
    fn tools_pick_one_package_manager_and_its_update_listing() {
        let debian = Tools::parse("dpkg-query\napt-get\nss\n");
        assert_eq!((debian.packages(), debian.updates(), debian.ss), (Some((Command::Dpkg, "dpkg")), Some(Command::AptUpdates), true));
        let rhel = Tools::parse("rpm\ndnf\nyum\n");
        assert_eq!((rhel.packages(), rhel.updates(), rhel.ss), (Some((Command::Rpm, "rpm")), Some(Command::DnfUpdates), false));
        assert_eq!(Tools::parse("rpm\nyum\n").updates(), Some(Command::YumUpdates));
        assert_eq!(Tools::parse("apk\nss").updates(), Some(Command::ApkUpdates));
        // a Debian server with rpm installed stays dpkg; unknown or decorated lines count for nothing
        assert_eq!(Tools::parse("rpm\ndpkg-query\n").packages(), Some((Command::Dpkg, "dpkg")));
        assert_eq!(Tools::parse("/usr/bin/dpkg-query\nss; rm -rf /\n"), Tools::default());
        assert_eq!(Tools::parse("dpkg-query\n").updates(), None);
    }

    #[test]
    fn ssh_arguments_pin_the_key_and_end_with_the_fixed_command() {
        let key = Auth::Key(PathBuf::from("/srv/omnia/data/keys/omnia_ssh_ed25519"));
        let args = ssh_args(&target(key), Path::new("/srv/o 1%/known_hosts"), Command::Listening).unwrap();
        let joined = args.join(" ");
        assert_eq!(&args[..7], ["-F", "none", "-T", "-p", "2222", "-l", "omnia"]);
        for option in ["StrictHostKeyChecking=yes", "UserKnownHostsFile=\"/srv/o 1%%/known_hosts\"", "HostKeyAlias=omnia-ssh-7", "BatchMode=yes", "UpdateHostKeys=no", "IdentitiesOnly=yes"] {
            assert!(joined.contains(&format!("-o {option}")), "{option}");
        }
        assert!(!joined.contains("accept-new") && !joined.contains("StrictHostKeyChecking=no"));
        assert!(joined.contains("-i /srv/omnia/data/keys/omnia_ssh_ed25519"));
        assert_eq!(&args[args.len() - 3..], ["--", "192.0.2.5", Command::Listening.script()]);

        let password = ssh_args(&target(Auth::Password("s3cret".into())), Path::new("/kh"), Command::OsRelease).unwrap().join(" ");
        assert!(password.contains("PubkeyAuthentication=no") && !password.contains("BatchMode") && !password.contains("-i "));
        assert!(!password.contains("s3cret"), "the password never reaches the arguments");
        assert_eq!(ssh_args(&target(Auth::Key("/k".into())), Path::new("/a\"b"), Command::OsRelease), Err(SshError::LocalError));
    }

    #[test]
    fn exit_status_and_messages_become_fixed_codes() {
        assert_eq!(classify(Some(0), "anything", b""), None);
        assert_eq!(classify(Some(127), "sh: ss: not found", b""), Some(SshError::NotSupported));
        assert_eq!(classify(Some(1), "", b""), Some(SshError::NotSupported));
        assert_eq!(classify(None, "", b""), Some(SshError::Unreachable));
        let changed = "@@@@@@@\n@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\nHost key verification failed.";
        assert_eq!(classify(Some(255), changed, b""), Some(SshError::HostKeyChanged));
        let unknown = "No ED25519 host key is known for omnia-ssh-3 and you have requested strict checking.\nHost key verification failed.";
        assert_eq!(classify(Some(255), unknown, b""), Some(SshError::HostKeyUnknown));
        assert_eq!(classify(Some(255), "omnia@10.0.0.5: Permission denied (publickey).", b""), Some(SshError::AuthFailed));
        assert_eq!(classify(Some(255), "ssh: connect to host 10.0.0.5 port 22: No route to host", b""), Some(SshError::Unreachable));
        assert_eq!(classify(Some(255), "", b""), Some(SshError::Unreachable));
        // nologin answers on stdout with status 1; an expired account in ssh's own messages
        assert_eq!(classify(Some(1), "", b"This account is currently not available.\n"), Some(SshError::AccountUnavailable));
        assert_eq!(classify(Some(255), "Your account has expired; please contact your system administrator", b""), Some(SshError::AccountUnavailable));
        assert_eq!(classify(Some(1), "", b"ID=debian\n"), Some(SshError::NotSupported));
        assert_eq!(SshError::AccountUnavailable.code(), "account_locked_or_missing");
        assert!(SshError::AccountUnavailable.ends_session());
        assert!(SshError::AuthFailed.ends_session() && !SshError::OutputTooLarge.ends_session() && !SshError::Timeout.ends_session());
    }

    #[test]
    fn keyscan_answers_are_checked_and_ranked() {
        let ed = ed25519_b64(1);
        let text = format!(
            "# 192.0.2.5:22 SSH-2.0-OpenSSH_9.6\n[192.0.2.5]:2222 ssh-rsa {ed}\n192.0.2.5 ssh-dss AAAA\n192.0.2.5 ssh-ed25519 !!!\n192.0.2.5 ssh-ed25519 {ed}\n192.0.2.5 ssh-ed25519 {ed}\n"
        );
        let keys = parse_keyscan(&text);
        // the rsa line carries an ed25519 blob: refused; the duplicate counts once
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].key_type, "ssh-ed25519");
        assert!(keys[0].sha256.starts_with("SHA256:") && !keys[0].sha256.ends_with('='));
        assert_eq!(HostKey::from_line(&keys[0].line()), Some(keys[0].clone()));
        assert!(parse_keyscan("").is_empty());
        let blob = STANDARD.decode(&ed).unwrap();
        assert_eq!(keys[0].sha256, format!("SHA256:{}", STANDARD_NO_PAD.encode(Sha256::digest(&blob))));
        // a blob whose length field points past its end
        assert!(HostKey::parse("ssh-ed25519", &STANDARD.encode([0xff, 0xff, 0xff, 0xff, b's'])).is_none());
    }

    #[test]
    fn authorized_keys_line_restricts_the_key() {
        let key = OwnKey { path: PathBuf::from("/k"), public: HostKey::parse("ssh-ed25519", &ed25519_b64(9)).unwrap() };
        let line = key.authorized_keys_line("192.0.2.1");
        assert!(line.starts_with("restrict,from=\"192.0.2.1\" ssh-ed25519 AAAA"));
        assert!(line.ends_with(" omnia-inventory"));
    }
}
