// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! `omnia-agent` command line.
//!
//!   omnia-agent enrol --server URL --public-key HEX [--cert-sha256 HEX] [--ca-file PEM] [--allow-http]
//!                     one-time enrolment (code in OMNIA_ENROL_CODE), writes config + token;
//!                     --ca-file: private CA roots (copied to ca.pem), --cert-sha256: leaf pin, both: both checks
//!   omnia-agent run                                             runs in the foreground (Ctrl+C or SIGTERM stops):
//!                                                               what systemd (omnia-agent.service) and launchd
//!                                                               (org.omnia-network.agent) start
//!   omnia-agent scan-once                                       one folder scan now, results queued and sent
//!   omnia-agent verify-file FILE [--public-key HEX]             checks FILE.sig (before enrolment: pass the key)
//!   omnia-agent install | uninstall                             Windows service (Administrator); on Linux/macOS
//!                                                               explains what the package does
//!   omnia-agent service                                         entry point used by the Windows service manager
//!   omnia-agent version                                         prints the version and target
//!   omnia-agent update-restart                                  Windows: started by an agent update, waits for
//!                                                               the service to stop and starts it again

use omnia_agent::config::{self, Config};
use omnia_agent::runner::Agent;
use std::process::ExitCode;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

fn arg_value(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned()
}

#[cfg(unix)]
fn hostname() -> String {
    omnia_agent::unix::hostname()
}

#[cfg(not(unix))]
fn hostname() -> String {
    std::env::var("COMPUTERNAME").ok().filter(|h| !h.is_empty()).unwrap_or_else(|| "unknown".into())
}

fn enrol(args: &[String]) -> Result<String, String> {
    let server = arg_value(args, "--server").ok_or("--server is required")?;
    // the one-time code comes from the environment (not visible in the process list); --code still works
    let code = std::env::var("OMNIA_ENROL_CODE").ok().filter(|c| !c.trim().is_empty()).or_else(|| arg_value(args, "--code")).ok_or("set OMNIA_ENROL_CODE (or --code)")?;
    let public_key = arg_value(args, "--public-key").ok_or("--public-key is required")?;
    let dir = config::config_dir();
    // install_agent.ps1 creates the folder with SYSTEM/Administrators-only access first; on Unix
    // the package creates it (0700), else it is created here owner-only
    #[cfg(windows)]
    omnia_agent::win::acl::check_private_dir(&dir)?;
    #[cfg(unix)]
    {
        config::create_private_dir(&dir)?;
        omnia_agent::unix::check_private_dir(&dir)?;
    }
    let mut config = Config::load(&dir).unwrap_or_default();
    config.server_url = server;
    config.public_key = public_key.trim().to_ascii_lowercase();
    if let Some(pin) = arg_value(args, "--cert-sha256") {
        config.server_cert_sha256 = config::normalize_fingerprint(&pin).ok_or("--cert-sha256 must be 64 hex characters")?;
    }
    // --ca-file is checked now (clear error before any network call) and copied to ca.pem, next to
    // the token, only after a successful enrolment. Without it an earlier ca.pem stays in use.
    let new_ca = match arg_value(args, "--ca-file") {
        Some(path) => Some(omnia_agent::tls::read_ca_file(std::path::Path::new(&path))?),
        None => None,
    };
    let ca_path = dir.join(config::CA_FILE);
    if new_ca.is_some() {
        config.server_ca_file = ca_path.to_string_lossy().into_owned();
    }
    config.allow_http = args.iter().any(|a| a == "--allow-http");
    config.validate()?;
    let ca = match &new_ca {
        Some((_, certs)) => Some(certs.clone()),
        None => config.ca_file().map(omnia_agent::tls::load_ca_file).transpose()?,
    };
    // an agent installed before on this PC: its token (still in place, the installers remove
    // nothing before enrolling) lets Omnia retire its row instead of listing the PC twice
    let previous_token = config::previous_token(&dir);
    // printed by the installers: tells a re-install that did not retire the earlier row apart
    // from one whose earlier token was never read (ASCII only: the Windows console showed "…" as "ÔÇª")
    match &previous_token {
        Some(t) => println!("earlier enrolment found on this PC: its token (sha256 {}...) goes with this enrolment as proof", omnia_agent::client::token_fingerprint(t)),
        None => println!("{}", config::no_earlier_enrolment(&dir)),
    }
    let enrolled = omnia_agent::client::enrol(config.base_url(), config.cert_pin().as_deref(), ca.as_deref(), &code, &hostname(), previous_token.as_deref())?;
    let token = enrolled.token.clone();
    println!("{}", omnia_agent::client::enrolment_report(&enrolled));
    if let Some((bytes, _)) = &new_ca {
        config::write_private(&ca_path, bytes)?;
    }
    config.save(&dir)?;
    config::save_token(&dir, &token)?;
    Ok(format!("enrolled; configuration in {}", dir.display()))
}

fn agent() -> Result<Agent, String> {
    let config_dir = config::config_dir();
    #[cfg(unix)]
    omnia_agent::unix::check_private_dir(&config_dir)?;
    let config = Config::load(&config_dir)?;
    let token = config::load_token(&config_dir)?;
    let data_dir = config::data_dir();
    config::create_private_dir(&data_dir)?;
    Agent::new(&data_dir, config, &token)
}

/// The stop flag of `run`: SIGTERM/SIGINT on Unix; elsewhere Ctrl+C simply ends the process.
fn stop_flag() -> Arc<AtomicBool> {
    #[cfg(unix)]
    return omnia_agent::unix::stop_on_signals();
    #[cfg(not(unix))]
    Arc::new(AtomicBool::new(false))
}

/// Checks `<file>.sig` (written by `omnia_backend_rust sign`) with the key given by
/// `--public-key` (run before enrolment) or, without it, the configured one.
fn verify_file(args: &[String]) -> Result<String, String> {
    let file = args.get(1).filter(|f| !f.starts_with("--")).ok_or("verify-file FILE [--public-key HEX]")?;
    let public_key = match arg_value(args, "--public-key") {
        Some(key) => key,
        None => Config::load(&config::config_dir())?.public_key,
    };
    let size = std::fs::metadata(file).map_err(|e| format!("{file} not readable: {e}"))?.len();
    if size > omnia_agent::bundle::MAX_SIGNED_FILE_BYTES {
        return Err(format!("{file} is larger than {} MiB: refused", omnia_agent::bundle::MAX_SIGNED_FILE_BYTES >> 20));
    }
    let bytes = std::fs::read(file).map_err(|e| format!("{file} not readable: {e}"))?;
    let sig = std::fs::read_to_string(format!("{file}.sig")).map_err(|e| format!("{file}.sig not readable: {e}"))?;
    omnia_agent::bundle::verify_detached(&bytes, &sig, &public_key).map_err(|e| format!("{file}: {e}"))?;
    Ok(format!("{file}: signature valid"))
}

/// `licenses`: the built-in licence texts, written directly so a pager or `head` that stops
/// reading early ends the command quietly instead of a panic on the closed pipe.
fn print_licenses() -> Result<String, String> {
    use std::io::Write;
    match std::io::stdout().lock().write_all(omnia_agent::LEGAL_NOTICES.as_bytes()) {
        Ok(()) => Ok(String::new()),
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => Ok(String::new()),
        Err(e) => Err(format!("licence texts not written: {e}")),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("enrol") => enrol(&args),
        Some("run") => agent().and_then(|mut a| {
            a.run(stop_flag());
            // an update or its rollback: exit with an error so systemd (Restart=on-failure) starts the binary now in place
            if a.restart_for_update {
                Err("stopped to start the updated (or restored) agent binary".to_string())
            } else {
                Ok("stopped".to_string())
            }
        }),
        Some("scan-once") => agent().map(|mut a| {
            let outcome = a.scan_now();
            a.round();
            match outcome {
                Some(o) => format!("scanned {} files, {} skipped, {} hits", o.scanned, o.skipped, o.hits.len()),
                None => "no valid rule bundle yet".to_string(),
            }
        }),
        Some("verify-file") => verify_file(&args),
        #[cfg(windows)]
        Some("install") => omnia_agent::win::service::install(),
        #[cfg(windows)]
        Some("uninstall") => omnia_agent::win::service::uninstall(),
        #[cfg(windows)]
        Some(omnia_agent::update::HELPER_ARG) => omnia_agent::update::service_restart::run_helper(),
        #[cfg(windows)]
        Some("service") => omnia_agent::win::service::run_dispatcher().map(|_| String::new()),
        #[cfg(unix)]
        Some("install") => omnia_agent::unix::service_help(true),
        #[cfg(unix)]
        Some("uninstall") => omnia_agent::unix::service_help(false),
        Some("licenses" | "--licenses") => print_licenses(),
        Some("version" | "--version") => Ok(format!("omnia-agent {} ({}-{})", omnia_agent::AGENT_VERSION, std::env::consts::ARCH, std::env::consts::OS)),
        _ => Err("usage: omnia-agent enrol|run|scan-once|verify-file|install|uninstall|service|version|licenses".to_string()),
    };
    match result {
        Ok(message) => {
            if !message.is_empty() {
                println!("{message}");
            }
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}
