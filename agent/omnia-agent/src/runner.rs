// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The agent's main loop: heartbeat with health, rule bundle refresh (signature checked), folder
//! scans, FIM, login events and installed software (Windows: Event Log and registry; Linux/macOS:
//! `unix::authlog` and `unix::software`), inventory/status/posture (`collect::due_messages`), all
//! results through the on-disk queue. One thread, a short sleep between rounds: low CPU and RAM by construction.

use crate::bundle::{self, Bundle, Envelope};
use crate::client::Client;
use crate::collect::{self, CollectState};
use crate::config::Config;
use crate::protocol::{self, Health, ScanResults};
use crate::queue::{Message, Queue, Sent};
use crate::scan::{self, Limits, Scanner};
use crate::fim;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const ROUND: Duration = Duration::from_secs(5);
const RULES_REFRESH: Duration = Duration::from_secs(3600);
/// After a service start the network may not be up yet (a reboot: the first heartbeat failed with
/// server_unreachable, collaudo 2026-11-18). The first contact is tried again after these pauses
/// (seconds) before Omnia counts as unreachable; meanwhile nothing else runs and no error is kept.
const FIRST_CONTACT_RETRIES: [u64; 4] = [5, 10, 20, 40];
/// How often the auth log is read on Linux (journalctl is a process start: not every round).
#[cfg(target_os = "linux")]
const AUTHLOG_EVERY: Duration = Duration::from_secs(60);
/// `log show` is heavy on macOS: every 10 minutes, over the last 11.
#[cfg(not(target_os = "linux"))]
const AUTHLOG_EVERY: Duration = Duration::from_secs(600);

/// The agent's last problem, as a fixed code (sent in the heartbeat).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LastError {
    None,
    ServerUnreachable,
    TokenRejected,
    BundleSignatureInvalid,
    /// A validly signed bundle older than the installed one (replayed): refused.
    BundleDowngradeRefused,
    BundleDownloadFailed,
    ScanFailed,
    EventlogFailed,
    SoftwareFailed,
    QueueFull,
    /// The server certificate was refused: another program (antivirus HTTPS scanning, proxy) may
    /// intercept the connection.
    CertificateRefused,
}

impl LastError {
    pub fn code(self) -> &'static str {
        match self {
            LastError::None => "none",
            LastError::ServerUnreachable => "server_unreachable",
            LastError::TokenRejected => "token_rejected",
            LastError::BundleSignatureInvalid => "bundle_signature_invalid",
            LastError::BundleDowngradeRefused => "bundle_downgrade_refused",
            LastError::BundleDownloadFailed => "bundle_download_failed",
            LastError::ScanFailed => "scan_failed",
            LastError::EventlogFailed => "eventlog_failed",
            LastError::SoftwareFailed => "software_failed",
            LastError::QueueFull => "queue_full",
            LastError::CertificateRefused => "certificate_refused",
        }
    }

    /// A problem reaching Omnia: any answer it accepts (heartbeat, queue, configuration, rules)
    /// shows it is over.
    fn is_connection(self) -> bool {
        matches!(self, LastError::ServerUnreachable | LastError::TokenRejected | LastError::CertificateRefused)
    }
}

pub struct Agent {
    pub dir: PathBuf,
    pub config: Config,
    client: Client,
    queue: Queue,
    bundle: Option<Bundle>,
    bundle_status: &'static str,
    scanner: Option<Scanner>,
    last_error: LastError,
    started: Instant,
    last_heartbeat: Option<Instant>,
    last_rules: Option<Instant>,
    last_scan: Option<Instant>,
    last_fim: Option<Instant>,
    /// The last FIM list from the server.
    fim_server: Option<protocol::FimPaths>,
    /// The "local fim_paths not in the server's list" warning was written in this run.
    fim_warned: bool,
    last_software: Option<Instant>,
    /// Set by the service on Stop/Shutdown; the folder scan checks it before every file.
    stop: Arc<AtomicBool>,
    /// Inventory, status and posture schedule (agent B's collectors).
    collect: CollectState,
    /// Central configuration, token renewal, uninstall (session 20b-conn B).
    pub remote: crate::remote::State,
    /// Active response (contract 034): the server's list and the firewall reconcile.
    response: crate::response::Responder,
    #[cfg(windows)]
    events: crate::win::eventlog::Cursor,
    #[cfg(unix)]
    auth: crate::unix::authlog::Cursor,
    #[cfg(unix)]
    last_authlog: Option<Instant>,
    /// Agent updates from Omnia (session 20b-conn C): only while running as the service.
    updater: Option<crate::update::Updater>,
    /// Set when an update (or its rollback) needs the service to start the binary again.
    pub restart_for_update: bool,
    /// While the service has not reached Omnia since it started: failed tries and the next one.
    first_contact: Option<(usize, Instant)>,
}

impl Agent {
    pub fn new(dir: &Path, config: Config, token: &str) -> Result<Agent, String> {
        // the data folder must be SYSTEM/Administrators only (H1): refuse to run otherwise
        #[cfg(windows)]
        crate::win::acl::check_private_dir(dir)?;
        #[cfg(unix)]
        crate::unix::check_private_dir(dir)?;
        Self::open(dir, config, token)
    }

    /// `new` after the folder check. Tests build agents in temp folders whose access list the
    /// check rightly refuses on Windows (the user's temp folder grants that user access).
    fn open(dir: &Path, config: Config, token: &str) -> Result<Agent, String> {
        let queue = Queue::open(dir, config.queue_max_files, config.queue_max_bytes)?;
        // the server's last list of blocks is kept from the start too (contract 034)
        let response = crate::response::Responder::new(dir);
        // the server's last signed settings apply from the start (session 20b-conn B)
        let (remote, config) = crate::remote::State::load(dir, &config, token);
        let bundle = bundle::load_verified(dir, &config.public_key);
        let scanner = bundle.as_ref().map(Scanner::new);
        Ok(Agent {
            dir: dir.to_path_buf(),
            client: Client::new(config.base_url(), token, config.cert_pin().as_deref(), config.ca_file())?,
            bundle_status: if bundle.is_some() { "valid" } else { "missing" },
            config,
            queue,
            bundle,
            scanner,
            last_error: LastError::None,
            started: Instant::now(),
            last_heartbeat: None,
            last_rules: None,
            last_scan: None,
            last_fim: None,
            fim_server: None,
            fim_warned: false,
            last_software: None,
            stop: Arc::new(AtomicBool::new(false)),
            collect: CollectState::new(),
            remote,
            response,
            #[cfg(windows)]
            events: crate::win::eventlog::Cursor::load(dir),
            #[cfg(unix)]
            auth: crate::unix::authlog::Cursor::load(dir),
            #[cfg(unix)]
            last_authlog: None,
            updater: None,
            restart_for_update: false,
            first_contact: None,
        })
    }

    fn enqueue(&mut self, route: &str, body: serde_json::Value) {
        let before = self.queue.dropped;
        if self.queue.push(&Message { route: route.to_string(), body }).is_err() || self.queue.dropped > before {
            self.last_error = LastError::QueueFull;
        }
    }

    fn due(last: Option<Instant>, every: Duration) -> bool {
        last.is_none_or(|t| t.elapsed() >= every)
    }

    pub fn health(&self) -> Health {
        let (ram_mb, cpu_percent) = usage::current(self.started.elapsed());
        Health {
            bundle_version: self.bundle.as_ref().map(|b| b.version.clone()).unwrap_or_default(),
            bundle_status: self.bundle_status.to_string(),
            ram_mb,
            cpu_percent,
            queue_len: self.queue.len() as u64,
            queue_dropped: self.queue.dropped,
            last_error: self.last_error.code().to_string(),
            uptime_secs: self.started.elapsed().as_secs(),
        }
    }

    /// Omnia accepted something: a connection error is over.
    fn reached(&mut self) {
        if self.last_error.is_connection() {
            self.last_error = LastError::None;
        }
    }

    /// A heartbeat when one is due (the main round, and between the files of a long scan).
    fn heartbeat_if_due(&mut self) {
        if Self::due(self.last_heartbeat, Duration::from_secs(self.config.heartbeat_seconds.max(15))) {
            self.last_heartbeat = Some(Instant::now());
            self.heartbeat();
        }
    }

    fn heartbeat(&mut self) {
        let mut health = self.health();
        // the health only reaches Omnia when the connection works again: a connection error in it
        // would be stale (shown until the next heartbeat after a reconnect)
        if self.last_error.is_connection() {
            health.last_error = LastError::None.code().to_string();
        }
        let body = serde_json::json!({ "version": crate::AGENT_VERSION, "health": health });
        let beat = self.client.heartbeat(&body);
        match beat.sent {
            Sent::Delivered => {
                self.reached();
                self.act_on_hints(beat.hints);
            }
            Sent::Unauthorized => self.last_error = LastError::TokenRejected,
            _ if beat.certificate_refused => self.last_error = LastError::CertificateRefused,
            _ => self.last_error = LastError::ServerUnreachable,
        }
    }

    /// Something waits for this agent on the server: the configuration is fetched in the next
    /// round and the update check runs in this one, instead of on their schedule (at most once per
    /// heartbeat; the schedules stay as the fallback).
    fn act_on_hints(&mut self, hints: crate::client::Hints) {
        if hints.config_pending {
            self.remote.last_fetch = None;
        }
        if hints.update_pending {
            if let Some(updater) = self.updater.as_mut() {
                updater.check_soon();
            }
        }
    }

    /// Accepts a downloaded bundle only when its signature is valid for the configured key.
    pub fn accept_bundle(&mut self, envelope: &Envelope) -> bool {
        match bundle::verify(envelope, &self.config.public_key) {
            Ok(fresh) => {
                // a correctly signed but older bundle (replayed by someone on the network) is refused:
                // a different version must carry a strictly higher serial (`created_at`)
                if self.bundle.as_ref().is_some_and(|b| b.version != fresh.version && fresh.created_at <= b.created_at) {
                    self.last_error = LastError::BundleDowngradeRefused;
                    return false;
                }
                if self.bundle.as_ref().map(|b| &b.version) != Some(&fresh.version) {
                    if bundle::store(&self.dir, envelope).is_err() {
                        self.last_error = LastError::BundleDownloadFailed;
                    }
                    self.scanner = Some(Scanner::new(&fresh));
                    self.bundle = Some(fresh);
                }
                self.bundle_status = "valid";
                true
            }
            Err(_) => {
                // keep using the last good bundle; report the refusal
                self.bundle_status = "signature_invalid";
                self.last_error = LastError::BundleSignatureInvalid;
                false
            }
        }
    }

    fn refresh_rules(&mut self) {
        match self.client.rules() {
            Ok(envelope) => {
                self.reached();
                self.accept_bundle(&envelope);
            }
            Err(Sent::Unauthorized) => self.last_error = LastError::TokenRejected,
            Err(_) => self.last_error = LastError::BundleDownloadFailed,
        }
    }

    fn limits(&self) -> Limits {
        Limits {
            max_file_bytes: self.config.max_file_bytes,
            max_yara_file_bytes: self.config.max_yara_file_bytes,
            max_files: self.config.max_files_per_scan,
            pause_per_file: Duration::from_millis(self.config.pause_ms_per_file),
            stop: Some(self.stop.clone()),
        }
    }

    /// Scans the configured folders now and queues the results (in batches).
    pub fn scan_now(&mut self) -> Option<scan::Outcome> {
        // the scanner is taken out for the scan, so the heartbeat can still run between files
        let scanner = self.scanner.take()?;
        let roots: Vec<PathBuf> = self.config.scan_paths.iter().map(PathBuf::from).collect();
        let limits = self.limits();
        let outcome = scanner.scan_with(&roots, &limits, &mut || self.heartbeat_if_due());
        self.scanner = Some(scanner);
        if outcome.stopped {
            // partial: nothing is reported (never a false "all clean"); the next start scans again
            return Some(outcome);
        }
        let version = self.bundle.as_ref().map(|b| b.version.clone()).unwrap_or_default();
        let batches = protocol::batches(&outcome.hits);
        let batches = if batches.is_empty() { vec![Vec::new()] } else { batches };
        for hits in batches {
            let body = ScanResults { bundle_version: version.clone(), scanned_files: outcome.scanned, skipped_files: outcome.skipped, hits };
            self.enqueue(protocol::ROUTE_SCAN_RESULTS, serde_json::to_value(body).unwrap_or_default());
        }
        Some(outcome)
    }

    /// Takes a FIM snapshot of the server's list (`GET /api/endpoint/fim-paths`, the last one kept
    /// while offline) plus the local `fim_paths`; queues the full list when the watch changed (the
    /// paths, the metadata-only ones, the server's baseline generation), when the snapshot changed
    /// or the first time, marked complete when it fits in one message.
    pub fn fim_now(&mut self) {
        match self.client.fim_paths() {
            Ok(list) => {
                self.reached();
                self.fim_server = Some(list);
            }
            Err(Sent::Unauthorized) => self.last_error = LastError::TokenRejected,
            Err(_) => {}
        }
        // until the server's list has been received once, the OS defaults are watched
        let server = self.fim_server.clone().unwrap_or_else(|| protocol::FimPaths { paths: fim::default_paths().iter().map(|p| p.to_string()).collect(), ..Default::default() });
        // the server's list is checked like the local one: local absolute paths only
        let mut wanted: Vec<String> = server.paths.iter().filter(|p| !p.starts_with('@') && crate::config::is_local_absolute(p)).cloned().collect();
        wanted.extend(self.config.fim_paths.iter().cloned());
        wanted.sort();
        wanted.dedup();
        if wanted.is_empty() {
            return;
        }
        self.warn_uncovered_once(&server);
        let watch = fim::watch_key(&wanted, &server.metadata_only, server.baseline_generation);
        let paths: Vec<PathBuf> = wanted.iter().map(PathBuf::from).collect();
        let current = fim::snapshot_with(&paths, &server.metadata_only);
        if fim::needs_send(fim::load(&self.dir).as_ref(), &watch, &current) {
            let entries: Vec<_> = current.values().cloned().collect();
            for message in protocol::fim_messages(&entries, server.max_entries) {
                self.enqueue(protocol::ROUTE_FIM, message);
            }
            let _ = fim::store(&self.dir, &fim::Stored { watch, entries: current });
        }
    }

    /// Once per run: the local `fim_paths` the server's list does not cover are dropped by the
    /// server, so the Admin has to add them there. Only once the server's list is known.
    fn warn_uncovered_once(&mut self, server: &protocol::FimPaths) {
        if self.fim_warned || self.fim_server.is_none() {
            return;
        }
        let uncovered = fim::uncovered(&server.paths, &self.config.fim_paths);
        if uncovered.is_empty() {
            return;
        }
        self.fim_warned = true;
        crate::log::line(&self.dir, &format!("FIM: the server drops {} local fim_paths that its list does not cover ({}). Add them in Omnia > Logs > File integrity.", uncovered.len(), uncovered.join(", ")));
    }

    fn flush(&mut self) {
        let client = &self.client;
        let (delivered, stop) = self.queue.flush(|m| client.post(&m.route, &m.body));
        if delivered > 0 {
            self.reached();
        }
        match stop {
            Some(Sent::Unauthorized) => self.last_error = LastError::TokenRejected,
            // the heartbeat's clearer reason stays
            Some(Sent::RetryLater | Sent::Busy) if self.last_error != LastError::CertificateRefused => self.last_error = LastError::ServerUnreachable,
            _ => {}
        }
    }

    /// The first contact after a service start: a heartbeat. Omnia out of reach (no network yet)
    /// is tried again after a short pause, without an error, until [`FIRST_CONTACT_RETRIES`] is
    /// used up; then, or on any other answer (a rejected token, a refused certificate), the agent
    /// goes on as usual. true: the round may go on.
    fn first_contact(&mut self) -> bool {
        let Some((failures, next)) = self.first_contact else { return true };
        if Instant::now() < next {
            return false;
        }
        let before = self.last_error;
        self.last_heartbeat = Some(Instant::now());
        self.heartbeat();
        if self.last_error == LastError::ServerUnreachable {
            if let Some(&pause) = FIRST_CONTACT_RETRIES.get(failures) {
                self.last_error = before;
                self.first_contact = Some((failures + 1, Instant::now() + Duration::from_secs(pause)));
                crate::log::line(&self.dir, &format!("Omnia not reachable yet (network still starting?): next try in {pause} s"));
                return false;
            }
        }
        self.first_contact = None;
        true
    }

    /// One round: whatever is due, then the queue.
    pub fn round(&mut self) {
        let before = self.last_error;
        if !self.first_contact() {
            return;
        }
        if self.remote_round() {
            return;
        }
        self.response_round();
        self.heartbeat_if_due();
        if Self::due(self.last_rules, RULES_REFRESH) {
            self.last_rules = Some(Instant::now());
            self.refresh_rules();
        }
        if self.config.modules.fim && Self::due(self.last_fim, Duration::from_secs(self.config.fim_interval_minutes.max(1) * 60)) {
            self.last_fim = Some(Instant::now());
            self.fim_now();
        }
        #[cfg(windows)]
        self.windows_round();
        #[cfg(unix)]
        self.unix_round();
        for (route, body) in collect::due_messages(&mut self.collect, now(), &self.config) {
            self.enqueue(route, body);
        }
        for note in self.collect.take_notes() {
            crate::log::line(&self.dir, &note);
        }
        if self.config.modules.yara_scan && Self::due(self.last_scan, Duration::from_secs(self.config.scan_interval_minutes.max(5) * 60)) && self.scanner.is_some() {
            self.last_scan = Some(Instant::now());
            self.scan_now();
        }
        // agent updates from Omnia (session 20b-conn C): a swap or a rollback stops the loop
        if let Some(updater) = self.updater.as_mut() {
            if updater.round(&self.client, &self.config.public_key, now()) == crate::update::Step::Restart {
                self.restart_for_update = true;
                self.stop.store(true, Ordering::Relaxed);
                return;
            }
        }
        self.flush();
        if self.last_error != before {
            crate::log::line(&self.dir, &format!("last_error {} -> {} (bundle {}, queue {})", before.code(), self.last_error.code(), self.bundle_status, self.queue.len()));
        }
    }

    #[cfg(windows)]
    fn windows_round(&mut self) {
        let events = if self.config.modules.logs { Some(crate::win::eventlog::read_new(&mut self.events, &self.config.event_ids)) } else { None };
        match events.unwrap_or(Ok(Vec::new())) {
            Ok(events) => {
                for batch in protocol::batches(&events) {
                    self.enqueue(protocol::ROUTE_LOGS, serde_json::json!({ "events": batch }));
                }
                if self.events.unreadable > 0 {
                    crate::log::line(&self.dir, &format!("event log: {} event(s) passed over, their XML could not be read", self.events.unreadable));
                }
                let _ = self.events.store(&self.dir);
            }
            Err(_) => self.last_error = LastError::EventlogFailed,
        }
        if self.config.modules.inventory && Self::due(self.last_software, Duration::from_secs(self.config.software_interval_hours.max(1) * 3600)) {
            self.last_software = Some(Instant::now());
            match crate::win::software::installed() {
                // the whole list in one message: the server replaces the agent's list with each
                // one (at most 2000 entries, well under the 1 MiB body limit)
                Ok(list) => self.enqueue(protocol::ROUTE_SOFTWARE, serde_json::json!({ "software": list })),
                Err(_) => self.last_error = LastError::SoftwareFailed,
            }
        }
    }

    #[cfg(unix)]
    fn unix_round(&mut self) {
        if self.config.modules.logs && Self::due(self.last_authlog, AUTHLOG_EVERY) {
            self.last_authlog = Some(Instant::now());
            match crate::unix::authlog::read_new(&mut self.auth) {
                Ok(events) => {
                    for batch in protocol::batches(&events) {
                        self.enqueue(protocol::ROUTE_LOGS, serde_json::json!({ "events": batch }));
                    }
                    let _ = self.auth.store(&self.dir);
                }
                Err(_) => self.last_error = LastError::EventlogFailed,
            }
        }
        if self.config.modules.inventory && Self::due(self.last_software, Duration::from_secs(self.config.software_interval_hours.max(1) * 3600)) {
            self.last_software = Some(Instant::now());
            match crate::unix::software::installed() {
                Ok(body) => self.enqueue(protocol::ROUTE_SOFTWARE, body),
                Err(_) => self.last_error = LastError::SoftwareFailed,
            }
        }
    }

    // --- central configuration, token renewal, uninstall (session 20b-conn B) ---

    /// Fetches the signed configuration when due and finishes an uninstall the Admin asked for.
    /// true: the round stops here (uninstalling).
    fn remote_round(&mut self) -> bool {
        if self.remote.uninstall {
            self.finish_uninstall();
            return true;
        }
        if Self::due(self.remote.last_fetch, Duration::from_secs(crate::remote::REFRESH_SECS)) {
            self.remote.last_fetch = Some(Instant::now());
            match self.client.config() {
                Ok(envelope) => {
                    self.reached();
                    self.accept_config(&envelope);
                }
                Err(Sent::Unauthorized) => self.last_error = LastError::TokenRejected,
                Err(_) => {}
            }
        }
        self.remote.uninstall
    }

    /// Applies a configuration only when it is signed by the configured key for this agent's
    /// token and not older than the one in force; otherwise the last good one stays.
    pub fn accept_config(&mut self, envelope: &crate::remote::Envelope) -> bool {
        let doc = match crate::remote::verify(envelope, &self.remote.local.public_key, &self.remote.token, self.remote.serial) {
            Ok(doc) => doc,
            Err(e) => {
                crate::log::line(&self.dir, &format!("central configuration refused: {e:?}"));
                return false;
            }
        };
        if crate::remote::store(&self.dir, envelope).is_err() {
            crate::log::line(&self.dir, "central configuration not stored");
        }
        if self.remote.serial != Some(doc.serial) {
            crate::log::line(&self.dir, &format!("central configuration {} applied", doc.serial));
        }
        self.remote.serial = Some(doc.serial);
        self.config = self.remote.local.with_remote(&doc.settings);
        // threat T-014: a signed configuration may require release-signed updates, never stop requiring them
        match crate::release::ratchet(&self.dir, &doc.settings) {
            Ok(true) => crate::log::line(&self.dir, "agent updates now require a release signature (cannot be turned off)"),
            Ok(false) => {}
            Err(e) => crate::log::line(&self.dir, &format!("release signature requirement not stored: {e}")),
        }
        if let Some(token) = doc.new_token.as_deref().filter(|t| *t != self.remote.token) {
            // saved first: a token that is not on disk is never used (the old one keeps working)
            match crate::config::save_token(&self.remote.config_dir, token) {
                Ok(()) => {
                    self.client.set_token(token);
                    self.remote.token = token.to_string();
                    crate::log::line(&self.dir, "agent token renewed");
                }
                Err(_) => crate::log::line(&self.dir, "renewed agent token not saved: the old one stays in use"),
            }
        }
        self.remote.uninstall = doc.uninstall;
        // a document without `response` leaves the blocks as they are (an older server)
        if let Some(response) = &doc.response {
            self.response.set_wanted(response);
        }
        true
    }

    /// Active response (contract 034): screens the server's blocks and reconciles the firewall
    /// (every minute, or at once after a new list); the state goes to Omnia when it changed or hourly.
    fn response_round(&mut self) {
        if !self.response.due(Instant::now()) {
            return;
        }
        let host = crate::response::System::new(&self.dir);
        let report = self.response.run(&host, &self.config, now() as i64);
        if self.response.report_due(&report, Instant::now()) {
            self.enqueue(crate::protocol::ROUTE_RESPONSE_STATE, report.to_json());
        }
    }

    /// Confirms the uninstall to Omnia (which revokes the agent), then removes the token, the
    /// configuration, the data and the service, and stops. A 409 means the Admin withdrew it.
    pub fn finish_uninstall(&mut self) {
        let status = self.client.post_status(crate::remote::ROUTE_UNINSTALLED, &serde_json::json!({}));
        self.remote.uninstall_tries += 1;
        match status {
            Some(409) => {
                self.remote.uninstall = false;
                return;
            }
            Some(200..=299 | 401 | 403) => {}
            _ if self.remote.uninstall_tries >= crate::remote::UNINSTALL_MAX_TRIES => {}
            _ => return,
        }
        crate::log::line(&self.dir, "uninstall asked by Omnia: removing the service and files");
        // Omnia's firewall blocks first (the nftables table, its CrowdSec decisions, its Windows rules)
        crate::response::uninstall(&self.dir);
        let failed = crate::remote::run_plan(&crate::remote::uninstall_plan(&self.remote.host));
        if !failed.is_empty() {
            eprintln!("omnia-agent uninstall: not removed: {}", failed.join("; "));
        }
        self.stop.store(true, Ordering::Relaxed);
    }

    /// Runs rounds until `stop` is set (the service sets it on Stop/Shutdown).
    pub fn run(&mut self, stop: Arc<AtomicBool>) {
        self.stop = stop.clone();
        // agent updates (session 20b-conn C): a new binary that keeps failing puts the previous one back
        self.updater = crate::update::Updater::for_this_agent(&self.dir);
        if self.updater.as_mut().is_some_and(|u| u.on_start(now()) == crate::update::Step::Restart) {
            self.restart_for_update = true;
            return;
        }
        crate::log::line(&self.dir, &format!("agent {} started (bundle {})", crate::AGENT_VERSION, self.bundle_status));
        self.first_contact = Some((0, Instant::now()));
        while !stop.load(Ordering::Relaxed) {
            self.round();
            let until = Instant::now() + ROUND;
            while Instant::now() < until && !stop.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(250));
            }
        }
        crate::log::line(&self.dir, "agent stopped");
    }
}

/// The agent's own RAM (MB) and average CPU (% of one core since start).
pub mod usage {
    use std::time::Duration;

    /// Shorter than this the average is start-up work divided by a few milliseconds (1914 % on the
    /// first Windows heartbeat, 2026-11-09), so no value is sent.
    pub const MIN_CPU_WINDOW: Duration = Duration::from_secs(5);

    /// Average CPU (% of one core) from the process CPU seconds and the agent's uptime.
    pub fn average_cpu(cpu_secs: f64, uptime: Duration) -> Option<f64> {
        (uptime >= MIN_CPU_WINDOW && cpu_secs.is_finite() && cpu_secs >= 0.0).then(|| cpu_secs / uptime.as_secs_f64() * 100.0)
    }

    #[cfg(unix)]
    pub fn current(uptime: Duration) -> (Option<f64>, Option<f64>) {
        crate::unix::usage(uptime)
    }

    #[cfg(windows)]
    pub fn current(uptime: Duration) -> (Option<f64>, Option<f64>) {
        crate::win::usage(uptime)
    }

    #[cfg(not(any(unix, windows)))]
    pub fn current(_: Duration) -> (Option<f64>, Option<f64>) {
        (None, None)
    }
}

pub fn now() -> f64 {
    scan::now()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundle::tests::{sample, signed};
    use ed25519_dalek::SigningKey;

    fn agent(name: &str, key: &SigningKey) -> (Agent, PathBuf) {
        let dir = std::env::temp_dir().join(format!("omnia-agent-runner-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        // owner-only, as the agent creates it (a group-writable folder is refused on Unix)
        crate::config::create_private_dir(&dir).unwrap();
        let config = Config { server_url: "http://127.0.0.1:9".into(), public_key: hex::encode(key.verifying_key().to_bytes()), ..Config::default() };
        (Agent::open(&dir, config, "oat_test").unwrap(), dir)
    }

    #[test]
    fn cpu_average_is_withheld_right_after_start() {
        // start-up work over a few milliseconds is not an average (1914 % on a Windows test PC)
        assert_eq!(usage::average_cpu(0.15, Duration::from_millis(8)), None);
        assert_eq!(usage::average_cpu(0.15, usage::MIN_CPU_WINDOW - Duration::from_millis(1)), None);
        let settled = usage::average_cpu(1.7, Duration::from_secs(2160)).unwrap();
        assert!((settled - 1.7 / 2160.0 * 100.0).abs() < 1e-9);
        assert_eq!(usage::average_cpu(f64::NAN, Duration::from_secs(60)), None);
        assert_eq!(usage::average_cpu(-1.0, Duration::from_secs(60)), None);
    }

    #[test]
    fn a_rule_update_is_used_only_with_a_valid_signature() {
        let key = SigningKey::from_bytes(&[5u8; 32]);
        let (mut a, dir) = agent("rules", &key);
        assert_eq!(a.health().bundle_status, "missing");
        assert!(a.accept_bundle(&signed(&key, &sample())));
        assert_eq!(a.health().bundle_version, "v1");
        let forged = signed(&SigningKey::from_bytes(&[6u8; 32]), &Bundle { version: "evil".into(), ..sample() });
        assert!(!a.accept_bundle(&forged));
        let h = a.health();
        assert_eq!((h.bundle_version.as_str(), h.bundle_status.as_str(), h.last_error.as_str()), ("v1", "signature_invalid", "bundle_signature_invalid"));
        // a restart loads the stored (good) bundle again
        let (again, _) = (Agent::open(&dir, a.config.clone(), "oat_test").unwrap(), ());
        assert_eq!(again.health().bundle_version, "v1");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_older_signed_bundle_is_refused() {
        let key = SigningKey::from_bytes(&[8u8; 32]);
        let (mut a, dir) = agent("downgrade", &key);
        let newer = Bundle { version: "v2".into(), created_at: 2000.0, ..sample() };
        assert!(a.accept_bundle(&signed(&key, &newer)));
        let older = Bundle { version: "v1".into(), created_at: 1000.0, ..sample() };
        assert!(!a.accept_bundle(&signed(&key, &older)), "a replayed old bundle is not installed");
        let same_serial = Bundle { version: "v1".into(), created_at: 2000.0, ..sample() };
        assert!(!a.accept_bundle(&signed(&key, &same_serial)), "another version needs a higher serial");
        assert!(a.accept_bundle(&signed(&key, &newer)), "the installed version again is fine");
        let h = a.health();
        assert_eq!((h.bundle_version.as_str(), h.last_error.as_str()), ("v2", "bundle_downgrade_refused"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_os_default_fim_paths_are_watched_until_the_server_answers() {
        let key = SigningKey::from_bytes(&[9u8; 32]);
        let (mut a, dir) = agent("fimdefaults", &key);
        a.fim_now();
        let expected = usize::from(fim::default_paths().iter().any(|p| Path::new(p).exists()));
        assert_eq!(a.health().queue_len, expected as u64);
        if let Some(stored) = fim::load(&dir) {
            assert!(stored.entries.get("/etc/shadow").is_none_or(|e| e.sha256.is_none()), "password hashes are never hashed");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    // --- central configuration (session 20b-conn B) ---

    #[test]
    fn a_signed_configuration_applies_without_restart_and_renews_the_token() {
        let key = SigningKey::from_bytes(&[21u8; 32]);
        let (mut a, dir) = agent("remote", &key);
        a.remote.config_dir = dir.clone();
        let mut doc = crate::remote::tests::doc("oat_test", 10.0);
        doc["settings"] = serde_json::json!({ "modules": { "fim": false, "yara_scan": false }, "intervals": { "heartbeat_seconds": 120, "fim_interval_minutes": 1 } });
        doc["new_token"] = serde_json::json!("oat_ab12");
        assert!(a.accept_config(&crate::remote::tests::signed(&key, &doc)));
        assert!(!a.config.modules.fim && !a.config.modules.yara_scan && a.config.modules.logs);
        assert_eq!(a.config.heartbeat_seconds, 120);
        assert_eq!(a.config.fim_interval_minutes, Config::default().fim_interval_minutes, "out of bounds: the local value stays");
        assert_eq!(crate::config::load_token(&dir).unwrap(), "oat_ab12", "saved before use");
        assert_eq!(a.remote.token, "oat_ab12");
        // the old token's documents and older serials are refused, the last good settings stay
        let replay = crate::remote::tests::doc("oat_test", 11.0);
        assert!(!a.accept_config(&crate::remote::tests::signed(&key, &replay)));
        assert!(!a.accept_config(&crate::remote::tests::signed(&key, &crate::remote::tests::doc("oat_ab12", 9.0))));
        assert!(!a.accept_config(&crate::remote::tests::signed(&SigningKey::from_bytes(&[22u8; 32]), &crate::remote::tests::doc("oat_ab12", 12.0))));
        assert!(!a.config.modules.fim);
        // a restart keeps the server's settings
        let again = Agent::open(&dir, a.remote.local.clone(), "oat_ab12").unwrap();
        assert!(!again.config.modules.fim && again.remote.serial == Some(10.0) && !again.remote.uninstall);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_signed_response_list_is_kept_across_documents_without_it_and_restarts() {
        let key = SigningKey::from_bytes(&[23u8; 32]);
        let (mut a, dir) = agent("response", &key);
        a.remote.config_dir = dir.clone();
        let mut with = crate::remote::tests::doc("oat_test", 2.0);
        with["response"] = serde_json::json!({ "blocks": [{ "ip": "203.0.113.9", "until": 4102444800i64 }] });
        assert!(a.accept_config(&crate::remote::tests::signed(&key, &with)));
        assert_eq!(a.response.wanted().len(), 1);
        // an older server's document has no response: the blocks in force stay as they are
        assert!(a.accept_config(&crate::remote::tests::signed(&key, &crate::remote::tests::doc("oat_test", 3.0))));
        assert_eq!(a.response.wanted().len(), 1);
        let again = Agent::open(&dir, a.remote.local.clone(), "oat_test").unwrap();
        assert_eq!(again.response.wanted().len(), 1, "the stored document is read again at start");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_uninstall_removes_the_token_and_configuration_and_stops() {
        let key = SigningKey::from_bytes(&[23u8; 32]);
        let (mut a, dir) = agent("uninstall", &key);
        crate::config::save_token(&dir, "oat_test").unwrap();
        a.remote.local.save(&dir).unwrap();
        a.remote.host = crate::remote::Host { os: "linux", exe: dir.join("omnia-agent"), config_dir: dir.clone(), data_dir: dir.clone(), custom_dir: true, as_service: false, openrc: false };
        let mut doc = crate::remote::tests::doc("oat_test", 3.0);
        doc["uninstall"] = serde_json::json!(true);
        assert!(a.accept_config(&crate::remote::tests::signed(&key, &doc)));
        assert!(a.remote.uninstall);
        // the server is unreachable: it tries again, then goes ahead after the last try
        a.round();
        assert!(dir.join(crate::config::TOKEN_FILE).exists() && !a.stop.load(Ordering::Relaxed));
        a.remote.uninstall_tries = crate::remote::UNINSTALL_MAX_TRIES - 1;
        a.round();
        assert!(!dir.join(crate::config::TOKEN_FILE).exists() && !dir.join(crate::config::CONFIG_FILE).exists());
        assert!(!dir.join(crate::remote::REMOTE_FILE).exists());
        assert!(dir.exists(), "a trial folder (OMNIA_AGENT_DIR) is never removed");
        assert!(a.stop.load(Ordering::Relaxed), "the agent stops");
        let _ = std::fs::remove_dir_all(&dir);
    }

    // --- heartbeat hints (session 20m) ---

    /// A fake Omnia on loopback: the heartbeat gets `heartbeat`, anything else `{}`; every request
    /// is recorded as "METHOD path".
    fn fake_omnia(heartbeat: &'static str) -> (String, Arc<std::sync::Mutex<Vec<String>>>) {
        let (url, seen, _) = fake_omnia_with_bodies(heartbeat);
        (url, seen)
    }

    /// [`fake_omnia`] that also keeps the request bodies (as text, in the same order).
    #[allow(clippy::type_complexity)]
    fn fake_omnia_with_bodies(heartbeat: &'static str) -> (String, Arc<std::sync::Mutex<Vec<String>>>, Arc<std::sync::Mutex<Vec<String>>>) {
        use std::io::{BufRead, Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let bodies = Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = seen.clone();
        let kept = bodies.clone();
        std::thread::spawn(move || {
            for tcp in listener.incoming().flatten() {
                let mut reader = std::io::BufReader::new(tcp);
                let (mut head, mut line, mut length) = (String::new(), String::new(), 0usize);
                reader.read_line(&mut head).unwrap_or(0);
                while reader.read_line(&mut line).is_ok_and(|n| n > 2) {
                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        length = v.trim().parse().unwrap_or(0);
                    }
                    line.clear();
                }
                let mut body = vec![0u8; length];
                let _ = reader.read_exact(&mut body);
                let request: Vec<&str> = head.split_whitespace().take(2).collect();
                let answer = if request.get(1) == Some(&protocol::ROUTE_HEARTBEAT) { heartbeat } else { "{}" };
                kept.lock().unwrap().push(String::from_utf8_lossy(&body).into_owned());
                log.lock().unwrap().push(request.join(" "));
                let _ = write!(reader.get_mut(), "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}", answer.len());
            }
        });
        (url, seen, bodies)
    }

    #[test]
    fn the_first_heartbeat_after_a_reconnect_reports_no_connection_error() {
        let key = SigningKey::from_bytes(&[27u8; 32]);
        let (mut a, dir) = agent("reconnect", &key);
        // nothing listens on port 9: Omnia is out of reach
        a.heartbeat();
        assert_eq!(a.health().last_error, "server_unreachable");
        // the network is back: the very first heartbeat already says "none"
        let (url, seen, bodies) = fake_omnia_with_bodies(r#"{"status":"success","agent_id":1,"server_time":1.0}"#);
        a.client = Client::new(&url, "oat_test", None, None).unwrap();
        a.heartbeat();
        assert_eq!(seen.lock().unwrap()[0], format!("POST {}", protocol::ROUTE_HEARTBEAT));
        let sent: serde_json::Value = serde_json::from_str(&bodies.lock().unwrap()[0]).unwrap();
        assert_eq!(sent["health"]["last_error"], "none", "{sent}");
        assert_eq!(a.health().last_error, "none");
        // an error that is not about the connection is still sent as it is
        a.last_error = LastError::EventlogFailed;
        a.heartbeat();
        let sent: serde_json::Value = serde_json::from_str(&bodies.lock().unwrap()[1]).unwrap();
        assert_eq!(sent["health"]["last_error"], "eventlog_failed");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn any_delivered_message_clears_a_connection_error() {
        let key = SigningKey::from_bytes(&[28u8; 32]);
        let (mut a, dir) = agent("reconnect-queue", &key);
        a.enqueue(protocol::ROUTE_LOGS, serde_json::json!({ "events": [] }));
        a.flush();
        assert_eq!(a.health().last_error, "server_unreachable");
        // the queue reaches Omnia before the next heartbeat is due
        let (url, _) = fake_omnia(r#"{"status":"success","agent_id":1,"server_time":1.0}"#);
        a.client = Client::new(&url, "oat_test", None, None).unwrap();
        a.flush();
        assert_eq!(a.health().queue_len, 0);
        assert_eq!(a.health().last_error, "none");
        // so does a fetch (here the FIM list)
        a.last_error = LastError::ServerUnreachable;
        a.fim_now();
        assert_eq!(a.health().last_error, "none");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_heartbeat_hint_fetches_the_configuration_and_checks_for_updates_at_once() {
        let hinted = r#"{"status":"success","agent_id":1,"server_time":1.0,"config_pending":true,"update_pending":true}"#;
        let older_server = r#"{"status":"success","agent_id":1,"server_time":1.0}"#;
        for (name, answer, expected) in [("hint", hinted, true), ("nohint", older_server, false)] {
            let key = SigningKey::from_bytes(&[24u8; 32]);
            let (mut a, dir) = agent(name, &key);
            let (url, seen) = fake_omnia(answer);
            a.client = Client::new(&url, "oat_test", None, None).unwrap();
            a.updater = Some(crate::update::Updater::new(&dir, &dir.join("omnia-agent"), "linux-x86_64", crate::AGENT_VERSION, Box::new(crate::update::RealSystem)));
            // both have just run on their schedule
            a.remote.last_fetch = Some(Instant::now());
            a.updater.as_mut().unwrap().round(&a.client, &a.config.public_key, now());
            seen.lock().unwrap().clear();
            a.heartbeat();
            a.remote_round();
            a.updater.as_mut().unwrap().round(&a.client, &a.config.public_key, now());
            let after = seen.lock().unwrap().clone();
            assert_eq!(after[0], format!("POST {}", protocol::ROUTE_HEARTBEAT), "{name}");
            assert_eq!(after.contains(&format!("GET {}", crate::remote::ROUTE_CONFIG)), expected, "{name}: {after:?}");
            assert_eq!(after.contains(&format!("POST {}", crate::update::ROUTE_UPDATE)), expected, "{name}: {after:?}");
            assert_eq!(a.health().last_error, "none", "{name}");
            // a hint is used once: the next rounds follow the schedule again
            a.remote_round();
            let fetches = seen.lock().unwrap().iter().filter(|r| **r == format!("GET {}", crate::remote::ROUTE_CONFIG)).count();
            assert_eq!(fetches, usize::from(expected), "{name}");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn a_refused_certificate_is_reported_and_kept_over_the_queue_failure() {
        let key = SigningKey::from_bytes(&[25u8; 32]);
        let (mut a, dir) = agent("certificate", &key);
        a.last_error = LastError::CertificateRefused;
        a.enqueue(protocol::ROUTE_LOGS, serde_json::json!({ "events": [] }));
        a.flush();
        assert_eq!(a.health().last_error, "certificate_refused");
        // nothing listens on port 9: an unreachable server is not a refused certificate
        a.heartbeat();
        assert_eq!(a.health().last_error, "server_unreachable");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_first_contact_after_a_start_is_retried_quickly_without_an_error() {
        let key = SigningKey::from_bytes(&[26u8; 32]);
        let (mut a, dir) = agent("first-contact", &key);
        // nothing listens on port 9: the network is "not up yet"
        a.first_contact = Some((0, Instant::now()));
        for (failures, pause) in FIRST_CONTACT_RETRIES.iter().enumerate() {
            a.round();
            assert_eq!(a.health().last_error, "none", "try {failures}: no error kept while retrying");
            let (count, next) = a.first_contact.expect("still waiting");
            assert_eq!(count, failures + 1);
            let wait = next.saturating_duration_since(Instant::now());
            assert!(wait <= Duration::from_secs(*pause) && wait + Duration::from_secs(2) >= Duration::from_secs(*pause), "{wait:?}");
            // not due yet: the round does nothing
            a.round();
            assert_eq!(a.first_contact.unwrap().0, failures + 1);
            a.first_contact = Some((count, Instant::now()));
        }
        // the quick tries are used up: unreachable is reported and the normal schedule takes over
        a.round();
        assert!(a.first_contact.is_none());
        assert_eq!(a.health().last_error, "server_unreachable");
        assert!(FIRST_CONTACT_RETRIES.iter().sum::<u64>() <= 120, "a couple of minutes at most");

        // Omnia reachable: the first try is enough and the round goes on (rules, configuration)
        let (url, seen) = fake_omnia(r#"{"status":"success","agent_id":1,"server_time":1.0}"#);
        a.client = Client::new(&url, "oat_test", None, None).unwrap();
        a.last_error = LastError::None;
        a.first_contact = Some((0, Instant::now() + Duration::from_secs(60)));
        a.round();
        assert!(seen.lock().unwrap().is_empty(), "nothing is sent before the try is due");
        a.first_contact = Some((0, Instant::now()));
        a.round();
        assert!(a.first_contact.is_none());
        let sent = seen.lock().unwrap().clone();
        assert_eq!(sent[0], format!("POST {}", protocol::ROUTE_HEARTBEAT));
        assert!(sent.len() > 1, "the rest of the round ran: {sent:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn results_wait_in_the_queue_while_the_server_is_down() {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let (mut a, dir) = agent("offline", &key);
        let scan_dir = dir.join("scan");
        std::fs::create_dir_all(&scan_dir).unwrap();
        std::fs::write(scan_dir.join("x.bin"), b"OMNIA-TEST payload").unwrap();
        a.config.scan_paths = vec![scan_dir.to_string_lossy().into_owned()];
        a.accept_bundle(&signed(&key, &sample()));
        let outcome = a.scan_now().unwrap();
        assert_eq!(outcome.scanned, 1);
        a.flush();
        assert_eq!(a.health().queue_len, 1, "kept for later");
        assert_eq!(a.health().last_error, "server_unreachable");
        let h = a.health();
        assert!(h.ram_mb.is_some_and(|r| r > 0.0));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
