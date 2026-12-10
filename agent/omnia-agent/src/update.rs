// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Agent updates from Omnia (session 20b-conn C). Off unless the Admin switched automatic updates
//! on or pressed "update now" for this agent: Omnia decides, the agent only asks.
//!
//! While running as the service the agent asks `POST /api/endpoint/update` every few minutes with
//! its version and platform. An offer carries a release manifest (platform, version, SHA-256 of
//! the package) signed with Omnia's Ed25519 key and the package's own `.sig`. The agent:
//!
//! 1. checks the manifest signature with the key of its own configuration (never one sent along),
//!    the platform and that the version is strictly newer (a replayed older release is refused);
//! 2. downloads the package from the fixed install route only, checks its SHA-256 against the
//!    signed manifest, then the release signature of the binary (threat T-014, [`crate::release`]),
//!    which covers the manifest version and this agent's platform too: a valid one is enough, an
//!    invalid one is refused; without one the package signature by Omnia's key is accepted with a
//!    warning (`not_release_signed`) unless this agent requires a release signature
//!    (`require_release_signature`, a ratchet), then it is refused. The first release-signed
//!    update installed sets that ratchet (trust on first release signature);
//! 3. writes it next to its own binary (`omnia-agent.new`), runs `<new> version`, which must print
//!    the manifest version (a binary that does not start on this machine is never swapped in);
//! 4. renames the running binary to `omnia-agent.previous` and the new one into place. Renaming,
//!    not overwriting, works on Windows too, where a running exe cannot be written but can be renamed;
//! 5. restarts: on Linux the process exits with an error and systemd starts the new binary
//!    (`Restart=on-failure`); on Windows a detached helper (`omnia-agent update-restart`) waits for
//!    the service to stop and starts it again.
//!
//! The new binary must reach Omnia within [`CONFIRM_DEADLINE_SECS`] and start at most
//! [`MAX_STARTS`] times without doing so; otherwise it puts the previous binary back by itself,
//! restarts and the previous one reports `rolled_back`. Every result (done, failed with a fixed
//! code, rolled back) goes to Omnia with the next check. macOS is not updated this way.

use crate::queue::Sent;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const ROUTE_UPDATE: &str = "/api/endpoint/update";
/// The only place a package is downloaded from (plus the platform id).
pub const PACKAGE_ROUTE: &str = "/api/endpoint/install/package/";
/// The update state in the data folder (pending swap, result not yet reported).
pub const STATE_FILE: &str = "update_state.json";
/// First line of a release manifest (`agent_dist/<platform>/version`, written by agent_dist.sh).
pub const MANIFEST_HEADER: &str = "omnia-agent-release v1";
/// How often the agent asks for an update.
pub const CHECK_EVERY_SECS: f64 = 300.0;
/// How often a freshly swapped binary tries to report while it is not confirmed.
pub const CONFIRM_RETRY_SECS: f64 = 30.0;
/// The new binary must reach Omnia within this time after the swap.
pub const CONFIRM_DEADLINE_SECS: f64 = 600.0;
/// Starts of the new binary without reaching Omnia before the previous one comes back.
pub const MAX_STARTS: u32 = 3;
/// A package larger than this is refused (the agent is a few MB).
pub const MAX_PACKAGE_BYTES: u64 = 64 * 1024 * 1024;
/// Signature files and manifests are short.
const MAX_TEXT: usize = 4096;
/// `omnia-agent update-restart`: the Windows restart helper.
pub const HELPER_ARG: &str = "update-restart";

/// Why an update did not happen (sent to Omnia as a fixed code, shown translated).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    ManifestSignature,
    ManifestInvalid,
    WrongPlatform,
    NotNewer,
    DownloadFailed,
    TooLarge,
    Sha256Mismatch,
    PackageSignature,
    /// A release signature came with the package and does not verify (tampered or wrong file).
    ReleaseSignature,
    /// This agent requires a release signature and the package has none.
    ReleaseSignatureRequired,
    NotWritable,
    DoesNotStart,
    SwapFailed,
    /// The new binary did not reach Omnia in time.
    NoReport,
    /// The new binary started too often without reaching Omnia.
    TooManyStarts,
    /// The new binary was swapped in but the previous one is running.
    NotStarted,
    RollbackFailed,
}

impl Failure {
    pub fn code(self) -> &'static str {
        match self {
            Failure::ManifestSignature => "manifest_signature_invalid",
            Failure::ManifestInvalid => "manifest_invalid",
            Failure::WrongPlatform => "wrong_platform",
            Failure::NotNewer => "not_newer",
            Failure::DownloadFailed => "download_failed",
            Failure::TooLarge => "package_too_large",
            Failure::Sha256Mismatch => "sha256_mismatch",
            Failure::PackageSignature => "package_signature_invalid",
            Failure::ReleaseSignature => "release_signature_invalid",
            Failure::ReleaseSignatureRequired => "release_signature_required",
            Failure::NotWritable => "binary_folder_not_writable",
            Failure::DoesNotStart => "new_binary_does_not_start",
            Failure::SwapFailed => "swap_failed",
            Failure::NoReport => "new_binary_did_not_report",
            Failure::TooManyStarts => "new_binary_keeps_stopping",
            Failure::NotStarted => "new_binary_not_started",
            Failure::RollbackFailed => "rollback_failed",
        }
    }
}

/// `major.minor.patch`, digits only; anything else is not comparable (never updated to).
pub fn parse_version(text: &str) -> Option<(u64, u64, u64)> {
    let mut parts = text.trim().split('.');
    let mut next = || parts.next().filter(|p| !p.is_empty() && p.len() <= 9 && p.bytes().all(|b| b.is_ascii_digit())).and_then(|p| p.parse().ok());
    let version = (next()?, next()?, next()?);
    parts.next().is_none().then_some(version)
}

pub fn is_newer(candidate: &str, current: &str) -> bool {
    matches!((parse_version(candidate), parse_version(current)), (Some(c), Some(o)) if c > o)
}

/// The platform id of the packages Omnia serves (`linux-x86_64`, `windows-x86_64`); None elsewhere.
pub fn platform() -> Option<String> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        (os @ ("linux" | "windows"), "x86_64") => Some(format!("{os}-x86_64")),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Manifest {
    pub platform: String,
    pub version: String,
    pub sha256: String,
}

impl Manifest {
    pub fn parse(text: &str) -> Result<Manifest, Failure> {
        if text.len() > MAX_TEXT || text.lines().next().map(str::trim) != Some(MANIFEST_HEADER) {
            return Err(Failure::ManifestInvalid);
        }
        let field = |name: &str| text.lines().find_map(|l| l.strip_prefix(name).map(str::trim)).unwrap_or("").to_string();
        let manifest = Manifest { platform: field("platform:"), version: field("version:"), sha256: field("sha256:").to_ascii_lowercase() };
        let hex64 = manifest.sha256.len() == 64 && manifest.sha256.bytes().all(|b| b.is_ascii_hexdigit());
        if !hex64 || parse_version(&manifest.version).is_none() || manifest.platform.is_empty() {
            return Err(Failure::ManifestInvalid);
        }
        Ok(manifest)
    }
}

/// What Omnia offers (`{"update": {...}}`). Nothing in it is trusted before the checks.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Offer {
    pub version: String,
    pub platform: String,
    pub path: String,
    pub size: u64,
    /// The manifest text and its `.sig` text, as `omnia_backend_rust sign` writes it.
    pub manifest: String,
    pub manifest_sig: String,
    /// The package's `.sig` text.
    pub package_sig: String,
    /// The release signature of the package (base64, [`crate::release`]); empty when there is none.
    pub release_sig: String,
}

/// Checks an offer before anything is downloaded: signed manifest, platform, strictly newer,
/// the fixed download path, a sane size.
pub fn check_offer(offer: &Offer, public_key: &str, platform: &str, current: &str) -> Result<Manifest, Failure> {
    if offer.manifest_sig.len() > MAX_TEXT || offer.package_sig.len() > MAX_TEXT || offer.release_sig.len() > crate::release::MAX_SIGNATURE_CHARS {
        return Err(Failure::ManifestInvalid);
    }
    crate::bundle::verify_detached(offer.manifest.as_bytes(), &offer.manifest_sig, public_key).map_err(|_| Failure::ManifestSignature)?;
    let manifest = Manifest::parse(&offer.manifest)?;
    if manifest.platform != platform || offer.platform != platform {
        return Err(Failure::WrongPlatform);
    }
    // what the offer claims must be what the signed manifest says
    if offer.version != manifest.version {
        return Err(Failure::ManifestInvalid);
    }
    if !is_newer(&manifest.version, current) {
        return Err(Failure::NotNewer);
    }
    if offer.path != format!("{PACKAGE_ROUTE}{platform}") {
        return Err(Failure::ManifestInvalid);
    }
    if offer.size > MAX_PACKAGE_BYTES {
        return Err(Failure::TooLarge);
    }
    Ok(manifest)
}

/// Who vouches for a package that passed [`check_package`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trust {
    /// Signed with the Omnia release key (or the reserve key).
    Release,
    /// Signed with Omnia's server key only: accepted with a warning while not required.
    ServerOnly,
}

/// The downloaded bytes: the SHA-256 of the signed manifest, then the release signature by one of
/// `release_keys` for the manifest's version and platform (a present one must verify), else,
/// unless `required`, the package's signature by Omnia's key.
pub fn check_package(bytes: &[u8], manifest: &Manifest, offer: &Offer, public_key: &str, release_keys: &[&str], required: bool) -> Result<Trust, Failure> {
    let digest = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(bytes));
    if digest != manifest.sha256 {
        return Err(Failure::Sha256Mismatch);
    }
    if !offer.release_sig.trim().is_empty() {
        return if crate::release::verify_with_keys(release_keys, &manifest.version, &manifest.platform, bytes, &offer.release_sig) { Ok(Trust::Release) } else { Err(Failure::ReleaseSignature) };
    }
    if required {
        return Err(Failure::ReleaseSignatureRequired);
    }
    crate::bundle::verify_detached(bytes, &offer.package_sig, public_key).map_err(|_| Failure::PackageSignature)?;
    Ok(Trust::ServerOnly)
}

/// The agent binary and its siblings: `omnia-agent(.exe)`, `omnia-agent.new(.exe)`,
/// `omnia-agent.previous(.exe)`, `omnia-agent.failed(.exe)` (the extension stays last so Windows runs them).
#[derive(Debug, Clone, PartialEq)]
pub struct Files {
    pub exe: PathBuf,
    pub staged: PathBuf,
    pub previous: PathBuf,
    pub failed: PathBuf,
}

impl Files {
    pub fn for_exe(exe: &Path) -> Files {
        let stem = exe.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "omnia-agent".into());
        let ext = exe.extension().map(|e| format!(".{}", e.to_string_lossy())).unwrap_or_default();
        let sibling = |tag: &str| exe.with_file_name(format!("{stem}.{tag}{ext}"));
        Files { exe: exe.to_path_buf(), staged: sibling("new"), previous: sibling("previous"), failed: sibling("failed") }
    }
}

/// Writes the new binary next to the running one (executable on Unix).
pub fn stage(files: &Files, bytes: &[u8]) -> Result<(), Failure> {
    let _ = std::fs::remove_file(&files.staged);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o755);
    let written = options.open(&files.staged).and_then(|mut f| {
        std::io::Write::write_all(&mut f, bytes)?;
        f.sync_all()
    });
    written.map_err(|_| {
        let _ = std::fs::remove_file(&files.staged);
        Failure::NotWritable
    })
}

/// Rename-then-replace: the running binary becomes `previous`, the staged one takes its name.
/// On a failure of the second rename the first is undone.
pub fn swap(files: &Files) -> Result<(), Failure> {
    let _ = std::fs::remove_file(&files.previous);
    std::fs::rename(&files.exe, &files.previous).map_err(|_| Failure::SwapFailed)?;
    if std::fs::rename(&files.staged, &files.exe).is_err() {
        let _ = std::fs::rename(&files.previous, &files.exe);
        return Err(Failure::SwapFailed);
    }
    Ok(())
}

/// Puts the previous binary back: the current one becomes `failed` (kept for a look).
pub fn restore(files: &Files) -> Result<(), Failure> {
    if !files.previous.is_file() {
        return Err(Failure::RollbackFailed);
    }
    let _ = std::fs::remove_file(&files.failed);
    std::fs::rename(&files.exe, &files.failed).map_err(|_| Failure::RollbackFailed)?;
    if std::fs::rename(&files.previous, &files.exe).is_err() {
        let _ = std::fs::rename(&files.failed, &files.exe);
        return Err(Failure::RollbackFailed);
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Pending {
    pub from: String,
    pub to: String,
    pub swapped_at: f64,
    pub starts: u32,
    /// The new binary carried a valid release signature (false: Omnia's key only, reported as a warning).
    #[serde(default)]
    pub release_signed: bool,
}

/// Detail of a `done` report for a binary installed with Omnia's key only (shown as a warning).
pub const NOT_RELEASE_SIGNED: &str = "not_release_signed";

/// A result for Omnia: `done`, `failed` or `rolled_back`, with a fixed detail code.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Report {
    pub result: String,
    pub from: String,
    pub to: String,
    pub detail: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    pub pending: Option<Pending>,
    pub report: Option<Report>,
}

impl State {
    pub fn load(dir: &Path) -> State {
        std::fs::read(dir.join(STATE_FILE)).ok().filter(|b| b.len() <= MAX_TEXT).and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }

    pub fn save(&self, dir: &Path) -> Result<(), String> {
        let text = serde_json::to_vec(self).map_err(|e| e.to_string())?;
        crate::config::write_private(&dir.join(STATE_FILE), &text)
    }
}

/// The Omnia side: the update check and the package download ([`crate::client::Client`]).
pub trait Server {
    fn check(&self, body: &Value) -> Result<Value, Sent>;
    fn download(&self, path: &str, max: u64) -> Result<Vec<u8>, Sent>;
}

/// The machine side: run `<binary> version`, restart the service.
pub trait System {
    fn version_of(&self, exe: &Path) -> Result<String, String>;
    fn restart(&self, exe: &Path) -> Result<(), String>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Continue,
    /// Stop the agent so the service manager starts the binary now in place.
    Restart,
}

pub struct Updater {
    dir: PathBuf,
    files: Files,
    platform: String,
    current: String,
    state: State,
    last_check: Option<f64>,
    system: Box<dyn System + Send>,
    /// The release public keys a binary may be signed with ([`crate::release::release_public_keys`]).
    release_keys: Vec<String>,
}

impl Updater {
    pub fn new(dir: &Path, exe: &Path, platform: &str, current: &str, system: Box<dyn System + Send>) -> Updater {
        Updater { dir: dir.to_path_buf(), files: Files::for_exe(exe), platform: platform.to_string(), current: current.to_string(), state: State::load(dir), last_check: None, system, release_keys: crate::release::release_public_keys().into_iter().map(String::from).collect() }
    }

    /// The updater of the running service: None on a platform Omnia has no package for.
    pub fn for_this_agent(dir: &Path) -> Option<Updater> {
        let platform = platform()?;
        let exe = std::env::current_exe().ok()?;
        Some(Updater::new(dir, &exe, &platform, crate::AGENT_VERSION, Box::new(RealSystem)))
    }

    pub fn state(&self) -> &State {
        &self.state
    }

    fn save(&self) {
        if let Err(e) = self.state.save(&self.dir) {
            crate::log::line(&self.dir, &format!("update state not saved: {e}"));
        }
    }

    fn report(&mut self, result: &str, from: &str, to: &str, failure: Option<Failure>) {
        let cut = |v: &str| v.chars().take(32).collect::<String>();
        self.state.report = Some(Report { result: result.into(), from: cut(from), to: cut(to), detail: failure.map(Failure::code).unwrap_or("").into() });
    }

    /// Called once when the service starts: counts the starts of a new binary and rolls it back
    /// after too many or after the deadline.
    pub fn on_start(&mut self, now: f64) -> Step {
        let Some(mut pending) = self.state.pending.clone() else { return Step::Continue };
        if self.current != pending.to {
            // the swap did not take: the previous binary is running
            self.state.pending = None;
            self.report("failed", &pending.from, &pending.to, Some(Failure::NotStarted));
            self.save();
            return Step::Continue;
        }
        pending.starts += 1;
        if pending.starts > MAX_STARTS {
            return self.rollback(Failure::TooManyStarts);
        }
        if now - pending.swapped_at > CONFIRM_DEADLINE_SECS {
            return self.rollback(Failure::NoReport);
        }
        self.state.pending = Some(pending);
        self.save();
        Step::Continue
    }

    fn rollback(&mut self, why: Failure) -> Step {
        let Some(pending) = self.state.pending.take() else { return Step::Continue };
        match restore(&self.files) {
            Ok(()) => {
                self.report("rolled_back", &pending.from, &pending.to, Some(why));
                self.save();
                crate::log::line(&self.dir, &format!("update to {} rolled back ({}): version {} restored", pending.to, why.code(), pending.from));
                if let Err(e) = self.system.restart(&self.files.exe) {
                    crate::log::line(&self.dir, &format!("restart helper not started: {e}"));
                }
                Step::Restart
            }
            Err(failure) => {
                // nothing to put back: the new binary keeps running and says so
                self.report("failed", &pending.from, &pending.to, Some(failure));
                self.save();
                Step::Continue
            }
        }
    }

    fn due(&self, now: f64, every: f64) -> bool {
        self.last_check.is_none_or(|t| now - t >= every || now < t)
    }

    /// The server hinted at an "update now": the next round asks at once instead of on schedule.
    pub fn check_soon(&mut self) {
        self.last_check = None;
    }

    /// One round of the main loop: confirm a fresh swap, or ask Omnia every few minutes.
    pub fn round(&mut self, server: &dyn Server, public_key: &str, now: f64) -> Step {
        if let Some(pending) = self.state.pending.clone() {
            if now - pending.swapped_at > CONFIRM_DEADLINE_SECS {
                return self.rollback(Failure::NoReport);
            }
            if !self.due(now, CONFIRM_RETRY_SECS) {
                return Step::Continue;
            }
            self.last_check = Some(now);
            let detail = if pending.release_signed { String::new() } else { NOT_RELEASE_SIGNED.to_string() };
            let report = Report { result: "done".into(), from: pending.from.clone(), to: pending.to.clone(), detail };
            if server.check(&self.body(Some(&report))).is_ok() {
                self.state.pending = None;
                self.state.report = None;
                self.save();
                crate::log::line(&self.dir, &format!("update {} -> {} confirmed", pending.from, pending.to));
            }
            return Step::Continue;
        }
        if !self.due(now, CHECK_EVERY_SECS) {
            return Step::Continue;
        }
        self.last_check = Some(now);
        let Ok(answer) = server.check(&self.body(self.state.report.as_ref())) else { return Step::Continue };
        if self.state.report.take().is_some() {
            self.save();
        }
        let Some(offer) = answer.get("update").filter(|u| u.is_object()).and_then(|u| serde_json::from_value::<Offer>(u.clone()).ok()) else {
            return Step::Continue;
        };
        match self.apply(server, &offer, public_key, now) {
            Ok(step) => step,
            Err(failure) => {
                let _ = std::fs::remove_file(&self.files.staged);
                let current = self.current.clone();
                self.report("failed", &current, &offer.version, Some(failure));
                self.save();
                crate::log::line(&self.dir, &format!("update to {:.32} not applied: {}", offer.version, failure.code()));
                Step::Continue
            }
        }
    }

    fn body(&self, report: Option<&Report>) -> Value {
        json!({ "version": self.current, "platform": self.platform, "report": report })
    }

    fn apply(&mut self, server: &dyn Server, offer: &Offer, public_key: &str, now: f64) -> Result<Step, Failure> {
        let manifest = check_offer(offer, public_key, &self.platform, &self.current)?;
        let required = crate::release::is_required(&self.dir);
        if required && offer.release_sig.trim().is_empty() {
            return Err(Failure::ReleaseSignatureRequired);
        }
        // a package-managed or read-only install is updated by its package manager: ask before downloading
        stage(&self.files, b"")?;
        let bytes = server.download(&offer.path, MAX_PACKAGE_BYTES).map_err(|_| Failure::DownloadFailed)?;
        let keys: Vec<&str> = self.release_keys.iter().map(String::as_str).collect();
        let trust = check_package(&bytes, &manifest, offer, public_key, &keys, required)?;
        stage(&self.files, &bytes)?;
        drop(bytes);
        let printed = self.system.version_of(&self.files.staged).map_err(|_| Failure::DoesNotStart)?;
        if printed.split_whitespace().nth(1) != Some(manifest.version.as_str()) {
            return Err(Failure::DoesNotStart);
        }
        swap(&self.files)?;
        self.state.pending = Some(Pending { from: self.current.clone(), to: manifest.version.clone(), swapped_at: now, starts: 0, release_signed: trust == Trust::Release });
        self.state.report = None;
        if let Err(e) = self.state.save(&self.dir) {
            // without the state no rollback could happen later: undo now
            crate::log::line(&self.dir, &format!("update state not saved ({e}): swap undone"));
            self.state.pending = None;
            let _ = std::fs::rename(&self.files.exe, &self.files.staged);
            let _ = std::fs::rename(&self.files.previous, &self.files.exe);
            return Err(Failure::SwapFailed);
        }
        if trust == Trust::ServerOnly {
            crate::log::line(&self.dir, &format!("update to {} has no release signature: accepted with Omnia's key only ({NOT_RELEASE_SIGNED})", manifest.version));
        }
        // trust on first release signature: from now on only release-signed binaries are installed
        if trust == Trust::Release {
            match crate::release::ratchet_after_release_signed_update(&self.dir) {
                Ok(true) => crate::log::line(&self.dir, "first release-signed update installed: release signatures are required from now on"),
                Ok(false) => {}
                Err(e) => crate::log::line(&self.dir, &format!("release signature requirement not recorded: {e}")),
            }
        }
        crate::log::line(&self.dir, &format!("updated {} -> {}: restarting", self.current, manifest.version));
        if let Err(e) = self.system.restart(&self.files.exe) {
            crate::log::line(&self.dir, &format!("restart helper not started: {e}"));
        }
        Ok(Step::Restart)
    }
}

/// The real machine: `<binary> version` with a timeout; on Windows the detached restart helper.
pub struct RealSystem;

impl System for RealSystem {
    fn version_of(&self, exe: &Path) -> Result<String, String> {
        let out = crate::exec::run(exe, &["version"], Duration::from_secs(20), 256)?;
        if !out.success {
            return Err("version failed".into());
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    }

    fn restart(&self, exe: &Path) -> Result<(), String> {
        #[cfg(windows)]
        return service_restart::spawn_helper(exe);
        #[cfg(not(windows))]
        {
            // systemd starts the binary again when the agent exits with an error (Restart=on-failure)
            let _ = exe;
            Ok(())
        }
    }
}

impl Server for crate::client::Client {
    fn check(&self, body: &Value) -> Result<Value, Sent> {
        self.post_for_answer(ROUTE_UPDATE, body)
    }

    fn download(&self, path: &str, max: u64) -> Result<Vec<u8>, Sent> {
        crate::client::Client::download(self, path, max)
    }
}

/// Windows: the running service cannot restart itself, a detached helper process does it.
#[cfg(windows)]
pub mod service_restart {
    use std::ffi::OsStr;
    use std::path::Path;
    use std::time::Duration;
    use windows_service::service::{ServiceAccess, ServiceState};
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

    const DETACHED_PROCESS: u32 = 0x0000_0008;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;

    /// Starts `<exe> update-restart` outside the service's process (it outlives the service).
    pub fn spawn_helper(exe: &Path) -> Result<(), String> {
        use std::os::windows::process::CommandExt;
        std::process::Command::new(exe)
            .arg(super::HELPER_ARG)
            .creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("update-restart not started: {e}"))
    }

    /// `omnia-agent update-restart`: waits until the service has stopped (2 minutes at most) and starts it.
    pub fn run_helper() -> Result<String, String> {
        let name = crate::win::service::SERVICE_NAME;
        let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).map_err(|e| format!("service manager: {e}"))?;
        let service = manager.open_service(name, ServiceAccess::QUERY_STATUS | ServiceAccess::START).map_err(|e| format!("service {name} not found: {e}"))?;
        for _ in 0..240 {
            if service.query_status().map(|s| s.current_state == ServiceState::Stopped).unwrap_or(false) {
                break;
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        service.start(&[] as &[&OsStr]).map_err(|e| format!("service {name} not started: {e}"))?;
        Ok(format!("service {name} started"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use ed25519_dalek::{Signer, SigningKey};
    use std::cell::RefCell;
    use std::sync::{Arc, Mutex};

    const PLATFORM: &str = "linux-x86_64";

    fn sig_for(key: &SigningKey, bytes: &[u8]) -> String {
        format!(
            "{}\npublic_key: {}\nsha256: {}\nsignature: {}\n",
            crate::bundle::SIG_HEADER,
            hex::encode(key.verifying_key().to_bytes()),
            hex::encode(<sha2::Sha256 as sha2::Digest>::digest(bytes)),
            base64::engine::general_purpose::STANDARD.encode(key.sign(bytes).to_bytes())
        )
    }

    fn manifest_text(platform: &str, version: &str, package: &[u8]) -> String {
        format!("{MANIFEST_HEADER}\nplatform: {platform}\nversion: {version}\nsha256: {}\n", hex::encode(<sha2::Sha256 as sha2::Digest>::digest(package)))
    }

    fn offer(key: &SigningKey, version: &str, package: &[u8]) -> Offer {
        let manifest = manifest_text(PLATFORM, version, package);
        Offer {
            version: version.into(),
            platform: PLATFORM.into(),
            path: format!("{PACKAGE_ROUTE}{PLATFORM}"),
            size: package.len() as u64,
            manifest_sig: sig_for(key, manifest.as_bytes()),
            manifest,
            package_sig: sig_for(key, package),
            release_sig: String::new(),
        }
    }

    /// The release signature of `package` as 0.3.0 for [`PLATFORM`] (agent domain) by `key`.
    fn release_sig(key: &SigningKey, package: &[u8]) -> String {
        release_sig_for(key, "0.3.0", PLATFORM, package)
    }

    fn release_sig_for(key: &SigningKey, version: &str, platform: &str, package: &[u8]) -> String {
        base64::engine::general_purpose::STANDARD.encode(key.sign(&crate::release::signed_message(version, platform, package)).to_bytes())
    }

    fn release_public(key: &SigningKey) -> String {
        base64::engine::general_purpose::STANDARD.encode(key.verifying_key().to_bytes())
    }

    fn public(key: &SigningKey) -> String {
        hex::encode(key.verifying_key().to_bytes())
    }

    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("omnia-agent-update-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        crate::config::create_private_dir(&dir).unwrap();
        dir
    }

    #[test]
    fn versions_compare_as_numbers_and_odd_ones_never_win() {
        assert!(is_newer("0.10.0", "0.9.9"));
        assert!(is_newer("1.0.0", "0.99.99"));
        assert!(!is_newer("0.2.0", "0.2.0"));
        assert!(!is_newer("0.1.9", "0.2.0"));
        for odd in ["0.3", "0.3.0.1", "0.3.x", "", " 0.3.0-beta", "1..0", "-1.0.0"] {
            assert!(!is_newer(odd, "0.2.0"), "{odd}");
        }
        assert_eq!(parse_version(" 1.2.3 "), Some((1, 2, 3)));
    }

    #[test]
    fn a_good_offer_passes_and_every_tampering_is_refused() {
        let key = SigningKey::from_bytes(&[11u8; 32]);
        let package = b"\x7fELF new agent".to_vec();
        let good = offer(&key, "0.3.0", &package);
        let manifest = check_offer(&good, &public(&key), PLATFORM, "0.2.0").unwrap();
        assert_eq!(manifest.version, "0.3.0");
        assert_eq!(check_package(&package, &manifest, &good, &public(&key), &[], false), Ok(Trust::ServerOnly));

        // another key, even one that names itself in the .sig
        let other = SigningKey::from_bytes(&[12u8; 32]);
        assert_eq!(check_offer(&offer(&other, "0.3.0", &package), &public(&key), PLATFORM, "0.2.0"), Err(Failure::ManifestSignature));
        // a manifest changed after signing (version bumped by someone on the way)
        let bumped = Offer { manifest: good.manifest.replace("0.3.0", "9.9.9"), ..good.clone() };
        assert_eq!(check_offer(&bumped, &public(&key), PLATFORM, "0.2.0"), Err(Failure::ManifestSignature));
        // an older or equal signed release (replayed) is not installed
        assert_eq!(check_offer(&good, &public(&key), PLATFORM, "0.3.0"), Err(Failure::NotNewer));
        assert_eq!(check_offer(&good, &public(&key), PLATFORM, "0.4.0"), Err(Failure::NotNewer));
        // the Windows package is never installed on Linux
        assert_eq!(check_offer(&good, &public(&key), "windows-x86_64", "0.2.0"), Err(Failure::WrongPlatform));
        // the offer must claim what the signed manifest says
        assert_eq!(check_offer(&Offer { version: "0.4.0".into(), ..good.clone() }, &public(&key), PLATFORM, "0.2.0"), Err(Failure::ManifestInvalid));
        assert_eq!(check_offer(&Offer { platform: "windows-x86_64".into(), ..good.clone() }, &public(&key), PLATFORM, "0.2.0"), Err(Failure::WrongPlatform));
        // the download comes from the fixed package route only
        let elsewhere = Offer { path: "https://evil.example/agent".into(), ..good.clone() };
        assert_eq!(check_offer(&elsewhere, &public(&key), PLATFORM, "0.2.0"), Err(Failure::ManifestInvalid));
        assert_eq!(check_offer(&Offer { size: MAX_PACKAGE_BYTES + 1, ..good.clone() }, &public(&key), PLATFORM, "0.2.0"), Err(Failure::TooLarge));

        // the package: changed bytes fail the SHA-256, a package .sig of another key fails the signature
        let mut tampered = package.clone();
        tampered[1] ^= 1;
        assert_eq!(check_package(&tampered, &manifest, &good, &public(&key), &[], false), Err(Failure::Sha256Mismatch));
        let foreign = Offer { package_sig: sig_for(&other, &package), ..good.clone() };
        assert_eq!(check_package(&package, &manifest, &foreign, &public(&key), &[], false), Err(Failure::PackageSignature));
        let garbage = Offer { package_sig: "garbage".into(), ..good.clone() };
        assert_eq!(check_package(&package, &manifest, &garbage, &public(&key), &[], false), Err(Failure::PackageSignature));
    }

    #[test]
    fn manifests_need_every_field() {
        let sha = "ab".repeat(32);
        assert!(Manifest::parse(&format!("{MANIFEST_HEADER}\nplatform: p\nversion: 1.0.0\nsha256: {sha}\n")).is_ok());
        assert!(Manifest::parse(&format!("other header\nplatform: p\nversion: 1.0.0\nsha256: {sha}\n")).is_err());
        assert!(Manifest::parse(&format!("{MANIFEST_HEADER}\nplatform: p\nversion: 1.0\nsha256: {sha}\n")).is_err());
        assert!(Manifest::parse(&format!("{MANIFEST_HEADER}\nplatform: p\nversion: 1.0.0\nsha256: abc\n")).is_err());
        assert!(Manifest::parse(&format!("{MANIFEST_HEADER}\nversion: 1.0.0\nsha256: {sha}\n")).is_err());
    }

    #[test]
    fn sibling_names_keep_the_extension_last() {
        let f = Files::for_exe(Path::new(r"C:\Program Files\Omnia\omnia-agent.exe"));
        assert!(f.staged.to_string_lossy().ends_with("omnia-agent.new.exe"));
        assert!(f.previous.to_string_lossy().ends_with("omnia-agent.previous.exe"));
        let f = Files::for_exe(Path::new("/usr/local/lib/omnia-agent/omnia-agent"));
        assert_eq!(f.previous, Path::new("/usr/local/lib/omnia-agent/omnia-agent.previous"));
        assert_eq!(f.failed, Path::new("/usr/local/lib/omnia-agent/omnia-agent.failed"));
    }

    #[test]
    fn swap_keeps_the_previous_binary_and_restore_puts_it_back() {
        let dir = temp("swap");
        let files = Files::for_exe(&dir.join("omnia-agent"));
        std::fs::write(&files.exe, b"old").unwrap();
        stage(&files, b"new").unwrap();
        swap(&files).unwrap();
        assert_eq!(std::fs::read(&files.exe).unwrap(), b"new");
        assert_eq!(std::fs::read(&files.previous).unwrap(), b"old");
        assert!(!files.staged.exists());
        restore(&files).unwrap();
        assert_eq!(std::fs::read(&files.exe).unwrap(), b"old");
        assert_eq!(std::fs::read(&files.failed).unwrap(), b"new");
        assert_eq!(restore(&files), Err(Failure::RollbackFailed), "nothing left to restore");
        // a missing staged file undoes the first rename
        assert_eq!(swap(&files), Err(Failure::SwapFailed));
        assert_eq!(std::fs::read(&files.exe).unwrap(), b"old");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            stage(&files, b"x").unwrap();
            assert_eq!(std::fs::metadata(&files.staged).unwrap().permissions().mode() & 0o777, 0o755);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A fake Omnia: answers checks with `answer`, records every body, serves `package`.
    struct FakeServer {
        answer: Result<Value, Sent>,
        package: Vec<u8>,
        bodies: RefCell<Vec<Value>>,
    }

    impl Server for FakeServer {
        fn check(&self, body: &Value) -> Result<Value, Sent> {
            self.bodies.borrow_mut().push(body.clone());
            self.answer.clone()
        }
        fn download(&self, _: &str, _: u64) -> Result<Vec<u8>, Sent> {
            Ok(self.package.clone())
        }
    }

    /// A fake machine: `version` prints what the staged file contains; restarts are counted.
    #[derive(Clone, Default)]
    struct FakeSystem {
        restarts: Arc<Mutex<u32>>,
    }

    impl System for FakeSystem {
        fn version_of(&self, exe: &Path) -> Result<String, String> {
            let text = std::fs::read_to_string(exe).map_err(|e| e.to_string())?;
            text.strip_prefix("agent ").map(|v| format!("omnia-agent {v} (x86_64-linux)")).ok_or_else(|| "crashed".to_string())
        }
        fn restart(&self, _: &Path) -> Result<(), String> {
            *self.restarts.lock().unwrap() += 1;
            Ok(())
        }
    }

    fn server(answer: Value, package: &[u8]) -> FakeServer {
        FakeServer { answer: Ok(answer), package: package.to_vec(), bodies: RefCell::new(Vec::new()) }
    }

    fn updater(dir: &Path, version: &str, system: &FakeSystem) -> Updater {
        Updater::new(dir, &dir.join("omnia-agent"), PLATFORM, version, Box::new(system.clone()))
    }

    #[test]
    fn nothing_happens_without_an_offer_and_checks_are_spaced() {
        let dir = temp("idle");
        std::fs::write(dir.join("omnia-agent"), b"agent 0.2.0").unwrap();
        let system = FakeSystem::default();
        let mut u = updater(&dir, "0.2.0", &system);
        let omnia = server(json!({ "update": null }), b"");
        let key = SigningKey::from_bytes(&[13u8; 32]);
        assert_eq!(u.round(&omnia, &public(&key), 1000.0), Step::Continue);
        assert_eq!(u.round(&omnia, &public(&key), 1010.0), Step::Continue);
        assert_eq!(omnia.bodies.borrow().len(), 1, "one check every few minutes");
        assert_eq!(u.round(&omnia, &public(&key), 1000.0 + CHECK_EVERY_SECS), Step::Continue);
        assert_eq!(omnia.bodies.borrow().len(), 2);
        let body = &omnia.bodies.borrow()[0];
        assert_eq!((body["version"].as_str(), body["platform"].as_str()), (Some("0.2.0"), Some(PLATFORM)));
        assert_eq!(*system.restarts.lock().unwrap(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_hint_from_the_server_brings_the_next_check_forward() {
        let dir = temp("hint");
        std::fs::write(dir.join("omnia-agent"), b"agent 0.2.0").unwrap();
        let mut u = updater(&dir, "0.2.0", &FakeSystem::default());
        let omnia = server(json!({ "update": null }), b"");
        let key = SigningKey::from_bytes(&[17u8; 32]);
        u.round(&omnia, &public(&key), 1000.0);
        u.round(&omnia, &public(&key), 1060.0);
        assert_eq!(omnia.bodies.borrow().len(), 1, "no hint: on schedule");
        u.check_soon();
        u.round(&omnia, &public(&key), 1061.0);
        u.round(&omnia, &public(&key), 1062.0);
        assert_eq!(omnia.bodies.borrow().len(), 2, "one check at once, then the schedule again");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_update_swaps_restarts_and_is_confirmed_by_the_new_binary() {
        let dir = temp("happy");
        let key = SigningKey::from_bytes(&[14u8; 32]);
        let package = b"agent 0.3.0".to_vec();
        std::fs::write(dir.join("omnia-agent"), b"agent 0.2.0").unwrap();
        let system = FakeSystem::default();
        let mut old = updater(&dir, "0.2.0", &system);
        let omnia = server(json!({ "update": offer(&key, "0.3.0", &package) }), &package);
        assert_eq!(old.round(&omnia, &public(&key), 1000.0), Step::Restart);
        assert_eq!(std::fs::read(dir.join("omnia-agent")).unwrap(), package);
        assert_eq!(std::fs::read(dir.join("omnia-agent.previous")).unwrap(), b"agent 0.2.0");
        assert_eq!(*system.restarts.lock().unwrap(), 1);
        assert_eq!(State::load(&dir).pending.unwrap().to, "0.3.0");

        // the new binary starts, reaches Omnia and reports "done" once
        let mut new = updater(&dir, "0.3.0", &system);
        assert_eq!(new.on_start(1060.0), Step::Continue);
        let confirm = server(json!({ "update": null }), b"");
        assert_eq!(new.round(&confirm, &public(&key), 1061.0), Step::Continue);
        let report = &confirm.bodies.borrow()[0]["report"];
        assert_eq!((report["result"].as_str(), report["from"].as_str(), report["to"].as_str()), (Some("done"), Some("0.2.0"), Some("0.3.0")));
        assert_eq!(State::load(&dir), State::default(), "confirmed: nothing pending, nothing to report");
        assert!(dir.join("omnia-agent.previous").is_file(), "the previous binary is kept");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_tampered_or_broken_package_is_never_swapped_in_and_the_failure_is_reported() {
        let key = SigningKey::from_bytes(&[15u8; 32]);
        let package = b"agent 0.3.0".to_vec();
        let cases: [(&str, Offer, Vec<u8>, Failure); 3] = [
            ("tampered", offer(&key, "0.3.0", &package), b"agent 0.3.1".to_vec(), Failure::Sha256Mismatch),
            ("badsig", Offer { package_sig: sig_for(&SigningKey::from_bytes(&[16u8; 32]), &package), ..offer(&key, "0.3.0", &package) }, package.clone(), Failure::PackageSignature),
            ("nostart", offer(&key, "0.3.0", b"crash"), b"crash".to_vec(), Failure::DoesNotStart),
        ];
        for (name, bad, served, failure) in cases {
            let dir = temp(name);
            std::fs::write(dir.join("omnia-agent"), b"agent 0.2.0").unwrap();
            let system = FakeSystem::default();
            let mut u = updater(&dir, "0.2.0", &system);
            let omnia = server(json!({ "update": bad }), &served);
            assert_eq!(u.round(&omnia, &public(&key), 1000.0), Step::Continue, "{name}");
            assert_eq!(std::fs::read(dir.join("omnia-agent")).unwrap(), b"agent 0.2.0", "{name}: untouched");
            assert!(!dir.join("omnia-agent.new").exists() && !dir.join("omnia-agent.previous").exists(), "{name}");
            let report = State::load(&dir).report.unwrap();
            assert_eq!((report.result.as_str(), report.detail.as_str()), ("failed", failure.code()), "{name}");
            // the next check carries the report and clears it once delivered
            let next = server(json!({ "update": null }), b"");
            u.round(&next, &public(&key), 1000.0 + CHECK_EVERY_SECS);
            assert_eq!(next.bodies.borrow()[0]["report"]["detail"].as_str(), Some(failure.code()), "{name}");
            assert_eq!(State::load(&dir).report, None, "{name}");
            assert_eq!(*system.restarts.lock().unwrap(), 0);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn a_new_binary_that_does_not_report_rolls_back_by_itself() {
        let dir = temp("rollback");
        let key = SigningKey::from_bytes(&[17u8; 32]);
        let package = b"agent 0.3.0".to_vec();
        std::fs::write(dir.join("omnia-agent"), b"agent 0.2.0").unwrap();
        let system = FakeSystem::default();
        let omnia = server(json!({ "update": offer(&key, "0.3.0", &package) }), &package);
        assert_eq!(updater(&dir, "0.2.0", &system).round(&omnia, &public(&key), 1000.0), Step::Restart);

        // the new binary starts but Omnia never answers it
        let mut new = updater(&dir, "0.3.0", &system);
        assert_eq!(new.on_start(1060.0), Step::Continue);
        let down = FakeServer { answer: Err(Sent::RetryLater), package: Vec::new(), bodies: RefCell::new(Vec::new()) };
        assert_eq!(new.round(&down, &public(&key), 1100.0), Step::Continue);
        assert_eq!(new.round(&down, &public(&key), 1000.0 + CONFIRM_DEADLINE_SECS + 1.0), Step::Restart, "deadline passed");
        assert_eq!(std::fs::read(dir.join("omnia-agent")).unwrap(), b"agent 0.2.0", "previous binary back");
        assert_eq!(std::fs::read(dir.join("omnia-agent.failed")).unwrap(), package);
        assert_eq!(*system.restarts.lock().unwrap(), 2);

        // the previous binary starts again and tells Omnia
        let mut back = updater(&dir, "0.2.0", &system);
        assert_eq!(back.on_start(1700.0), Step::Continue);
        let omnia = server(json!({ "update": null }), b"");
        back.round(&omnia, &public(&key), 1701.0);
        let report = &omnia.bodies.borrow()[0]["report"];
        assert_eq!((report["result"].as_str(), report["detail"].as_str()), (Some("rolled_back"), Some("new_binary_did_not_report")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_new_binary_that_keeps_stopping_rolls_back_at_start() {
        let dir = temp("starts");
        std::fs::write(dir.join("omnia-agent"), b"agent 0.3.0").unwrap();
        std::fs::write(dir.join("omnia-agent.previous"), b"agent 0.2.0").unwrap();
        State { pending: Some(Pending { from: "0.2.0".into(), to: "0.3.0".into(), swapped_at: 1000.0, starts: 0, release_signed: false }), report: None }.save(&dir).unwrap();
        let system = FakeSystem::default();
        for start in 1..=MAX_STARTS {
            assert_eq!(updater(&dir, "0.3.0", &system).on_start(1000.0 + f64::from(start)), Step::Continue, "start {start}");
        }
        assert_eq!(updater(&dir, "0.3.0", &system).on_start(1010.0), Step::Restart);
        assert_eq!(std::fs::read(dir.join("omnia-agent")).unwrap(), b"agent 0.2.0");
        assert_eq!(State::load(&dir).report.unwrap().detail, Failure::TooManyStarts.code());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_previous_binary_running_after_a_swap_reports_it() {
        let dir = temp("notstarted");
        State { pending: Some(Pending { from: "0.2.0".into(), to: "0.3.0".into(), swapped_at: 1000.0, starts: 0, release_signed: false }), report: None }.save(&dir).unwrap();
        let system = FakeSystem::default();
        assert_eq!(updater(&dir, "0.2.0", &system).on_start(1010.0), Step::Continue);
        let state = State::load(&dir);
        assert_eq!(state.pending, None);
        assert_eq!(state.report.unwrap().detail, Failure::NotStarted.code());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_read_only_binary_folder_is_reported_before_any_download() {
        let dir = temp("readonly");
        let key = SigningKey::from_bytes(&[18u8; 32]);
        let package = b"agent 0.3.0".to_vec();
        let system = FakeSystem::default();
        // the binary's folder does not exist: nothing can be written next to it
        let mut u = Updater::new(&dir, &dir.join("missing").join("omnia-agent"), PLATFORM, "0.2.0", Box::new(system.clone()));
        let omnia = server(json!({ "update": offer(&key, "0.3.0", &package) }), &package);
        assert_eq!(u.round(&omnia, &public(&key), 1000.0), Step::Continue);
        assert_eq!(u.state().report.as_ref().unwrap().detail, Failure::NotWritable.code());
        let _ = std::fs::remove_dir_all(&dir);
    }

    // --- release signatures of agent binaries (threat T-014) ---

    /// An agent at 0.2.0 that trusts `release` as its release key, an offer of 0.3.0 by Omnia's
    /// `server` key with `release_sig`, and `served` as the downloaded bytes. Returns the folder,
    /// the updater and the step of the first round.
    fn release_round(name: &str, release: &SigningKey, offer_sig: impl Fn(&Offer, &[u8]) -> Offer, served: &[u8], required: bool) -> (PathBuf, Updater, Step) {
        let dir = temp(name);
        let server_key = SigningKey::from_bytes(&[40u8; 32]);
        std::fs::write(dir.join("omnia-agent"), b"agent 0.2.0").unwrap();
        if required {
            crate::release::ratchet(&dir, &json!({ "updates": { "require_release_signature": true } })).unwrap();
        }
        let mut u = updater(&dir, "0.2.0", &FakeSystem::default());
        u.release_keys = vec![release_public(release)];
        let base = offer(&server_key, "0.3.0", served);
        let omnia = server(json!({ "update": offer_sig(&base, served) }), served);
        let step = u.round(&omnia, &public(&server_key), 1000.0);
        (dir, u, step)
    }

    fn confirm_detail(dir: &Path) -> String {
        let mut new = updater(dir, "0.3.0", &FakeSystem::default());
        assert_eq!(new.on_start(1060.0), Step::Continue);
        let confirm = server(json!({ "update": null }), b"");
        new.round(&confirm, "00", 1061.0);
        let report = confirm.bodies.borrow()[0]["report"].clone();
        assert_eq!(report["result"].as_str(), Some("done"));
        report["detail"].as_str().unwrap_or("").to_string()
    }

    #[test]
    fn a_release_signed_binary_is_installed_without_a_warning() {
        let release = SigningKey::from_bytes(&[41u8; 32]);
        let package = b"agent 0.3.0".to_vec();
        let with_release = |o: &Offer, bytes: &[u8]| Offer { release_sig: release_sig(&release, bytes), ..o.clone() };
        let (dir, _, step) = release_round("rel-ok", &release, with_release, &package, false);
        assert_eq!(step, Step::Restart);
        assert_eq!(std::fs::read(dir.join("omnia-agent")).unwrap(), package);
        assert!(State::load(&dir).pending.unwrap().release_signed);
        assert_eq!(confirm_detail(&dir), "", "no warning");
        let _ = std::fs::remove_dir_all(&dir);
        // the server's package signature is not needed next to a valid release signature
        let no_server_sig = |o: &Offer, bytes: &[u8]| Offer { release_sig: release_sig(&release, bytes), package_sig: String::new(), ..o.clone() };
        let (dir, _, step) = release_round("rel-only", &release, no_server_sig, &package, true);
        assert_eq!(step, Step::Restart, "a release signature is enough, also when required");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_server_only_binary_is_installed_with_a_warning_while_not_required() {
        let release = SigningKey::from_bytes(&[42u8; 32]);
        let package = b"agent 0.3.0".to_vec();
        let (dir, _, step) = release_round("rel-server-only", &release, |o, _| o.clone(), &package, false);
        assert_eq!(step, Step::Restart);
        assert!(!State::load(&dir).pending.unwrap().release_signed);
        assert_eq!(confirm_detail(&dir), NOT_RELEASE_SIGNED, "Omnia is told it was not release-signed");
        assert!(!crate::release::is_required(&dir), "a server-only update never sets the ratchet");
        let log = std::fs::read_to_string(dir.join(crate::log::FILE)).unwrap_or_default();
        assert!(log.contains(NOT_RELEASE_SIGNED), "{log}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_server_only_binary_is_refused_when_a_release_signature_is_required() {
        let release = SigningKey::from_bytes(&[43u8; 32]);
        let package = b"agent 0.3.0".to_vec();
        let (dir, u, step) = release_round("rel-required", &release, |o, _| o.clone(), &package, true);
        assert_eq!(step, Step::Continue);
        assert_eq!(std::fs::read(dir.join("omnia-agent")).unwrap(), b"agent 0.2.0", "untouched");
        assert!(!dir.join("omnia-agent.new").exists());
        assert_eq!(u.state().report.as_ref().unwrap().detail, Failure::ReleaseSignatureRequired.code());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn once_required_a_later_configuration_never_lets_server_only_binaries_back_in() {
        let release = SigningKey::from_bytes(&[44u8; 32]);
        let package = b"agent 0.3.0".to_vec();
        let (dir, _, _) = release_round("rel-ratchet", &release, |o, _| o.clone(), &package, true);
        // a (compromised) server signs a configuration that switches the requirement off
        assert_eq!(crate::release::ratchet(&dir, &json!({ "updates": { "require_release_signature": false } })), Ok(false));
        assert_eq!(crate::release::ratchet(&dir, &json!({})), Ok(false));
        assert!(crate::release::is_required(&dir));
        let server_key = SigningKey::from_bytes(&[40u8; 32]);
        let mut u = updater(&dir, "0.2.0", &FakeSystem::default());
        u.release_keys = vec![release_public(&release)];
        let omnia = server(json!({ "update": offer(&server_key, "0.3.0", &package) }), &package);
        assert_eq!(u.round(&omnia, &public(&server_key), 5000.0), Step::Continue);
        assert_eq!(u.state().report.as_ref().unwrap().detail, Failure::ReleaseSignatureRequired.code());
        assert_eq!(std::fs::read(dir.join("omnia-agent")).unwrap(), b"agent 0.2.0");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_tampered_or_server_signed_release_signature_is_refused_even_when_not_required() {
        let release = SigningKey::from_bytes(&[45u8; 32]);
        let genuine = b"agent 0.3.0".to_vec();
        let evil = b"agent 0.3.0 + backdoor".to_vec();
        // the server swapped the binary and re-signed the manifest and package with its own key,
        // keeping the release signature of the genuine binary
        let stale = |o: &Offer, _: &[u8]| Offer { release_sig: release_sig(&release, &genuine), ..o.clone() };
        // or signed a "release signature" with a key that is not the release key
        let forged = |o: &Offer, bytes: &[u8]| Offer { release_sig: release_sig(&SigningKey::from_bytes(&[40u8; 32]), bytes), ..o.clone() };
        let garbage = |o: &Offer, _: &[u8]| Offer { release_sig: "not a signature".into(), ..o.clone() };
        for (name, tamper) in [("rel-stale", &stale as &dyn Fn(&Offer, &[u8]) -> Offer), ("rel-forged", &forged), ("rel-garbage", &garbage)] {
            for required in [false, true] {
                let (dir, u, step) = release_round(name, &release, tamper, &evil, required);
                assert_eq!(step, Step::Continue, "{name} {required}");
                assert_eq!(std::fs::read(dir.join("omnia-agent")).unwrap(), b"agent 0.2.0", "{name} {required}: untouched");
                assert_eq!(u.state().report.as_ref().unwrap().detail, Failure::ReleaseSignature.code(), "{name} {required}");
                let _ = std::fs::remove_dir_all(&dir);
            }
        }
    }

    #[test]
    fn the_first_release_signed_update_requires_release_signatures_from_then_on() {
        let release = SigningKey::from_bytes(&[46u8; 32]);
        let package = b"agent 0.3.0".to_vec();
        let with_release = |o: &Offer, bytes: &[u8]| Offer { release_sig: release_sig(&release, bytes), ..o.clone() };
        let (dir, _, step) = release_round("rel-tofu", &release, with_release, &package, false);
        assert_eq!(step, Step::Restart);
        assert!(crate::release::is_required(&dir), "trust on first release signature sets the ratchet");
        assert_eq!(confirm_detail(&dir), "");
        // the server (turned hostile) now offers a newer binary signed with its own key only
        let server_key = SigningKey::from_bytes(&[40u8; 32]);
        let evil = b"agent 0.4.0".to_vec();
        let mut u = updater(&dir, "0.3.0", &FakeSystem::default());
        u.release_keys = vec![release_public(&release)];
        let omnia = server(json!({ "update": offer(&server_key, "0.4.0", &evil) }), &evil);
        assert_eq!(u.round(&omnia, &public(&server_key), 5000.0), Step::Continue);
        assert_eq!(u.state().report.as_ref().unwrap().detail, Failure::ReleaseSignatureRequired.code());
        assert_eq!(std::fs::read(dir.join("omnia-agent")).unwrap(), package, "untouched");
        // a configuration switching it off changes nothing
        assert_eq!(crate::release::ratchet(&dir, &json!({ "updates": { "require_release_signature": false } })), Ok(false));
        assert!(crate::release::is_required(&dir));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_release_signature_for_another_version_or_platform_is_refused() {
        let release = SigningKey::from_bytes(&[47u8; 32]);
        let package = b"agent 0.3.0".to_vec();
        // genuine release signatures of the same bytes, made for another version or platform
        let older = |o: &Offer, bytes: &[u8]| Offer { release_sig: release_sig_for(&release, "0.2.9", PLATFORM, bytes), ..o.clone() };
        let newer = |o: &Offer, bytes: &[u8]| Offer { release_sig: release_sig_for(&release, "0.4.0", PLATFORM, bytes), ..o.clone() };
        let windows = |o: &Offer, bytes: &[u8]| Offer { release_sig: release_sig_for(&release, "0.3.0", "windows-x86_64", bytes), ..o.clone() };
        for (name, tamper) in [("rel-older", &older as &dyn Fn(&Offer, &[u8]) -> Offer), ("rel-newer", &newer), ("rel-windows", &windows)] {
            for required in [false, true] {
                let (dir, u, step) = release_round(name, &release, tamper, &package, required);
                assert_eq!(step, Step::Continue, "{name} {required}");
                assert_eq!(std::fs::read(dir.join("omnia-agent")).unwrap(), b"agent 0.2.0", "{name} {required}: untouched");
                assert_eq!(u.state().report.as_ref().unwrap().detail, Failure::ReleaseSignature.code(), "{name} {required}");
                assert_eq!(crate::release::is_required(&dir), required, "{name}: a refused signature never sets the ratchet");
                let _ = std::fs::remove_dir_all(&dir);
            }
        }
    }
}
