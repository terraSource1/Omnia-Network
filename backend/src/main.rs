// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
use omnia_backend_rust::config::Settings;
use omnia_backend_rust::{anomaly_detector, app, calendar_runner, digest_schedule, http_limits, morning_summary, network_config_check, nightly_scan, proactive_sentinel, weekly_report};
use std::net::SocketAddr;
use std::time::Duration;

/// systemd stops the unit after 4 seconds (TimeoutStopSec).
const SCHEDULER_STOP_TIMEOUT: Duration = Duration::from_secs(2);

#[cfg(windows)]
mod windows_service_mode;

/// What `config_file` found at start, logged once the logger exists.
static CONFIG_LOADED: std::sync::OnceLock<omnia_backend_rust::config_file::Loaded> = std::sync::OnceLock::new();

/// One line for the configuration file and one for the effective switches.
fn log_configuration() {
    if let Some(loaded) = CONFIG_LOADED.get().filter(|l| l.path.is_some()) {
        let path = loaded.path.as_deref().map(|p| p.display().to_string()).unwrap_or_default();
        tracing::info!("Configuration file {path}: {} setting(s) used, {} overridden by the environment", loaded.applied.len(), loaded.overridden.len());
    }
    tracing::info!("Effective switches: {}", omnia_backend_rust::util_parse::effective_switches());
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // `shield-exec <spec>`: the Agent Shield sandbox helper. It must run before any runtime or
    // thread exists (Landlock and seccomp are applied to this fresh process, then it execs the agent)
    if let Some(code) = omnia_backend_rust::agent_shield::sandbox::exec::run_if_requested() {
        std::process::exit(code);
    }
    // the configuration file joins the environment before any thread exists (a bad file stops the start)
    let loaded = omnia_backend_rust::config_file::load_and_apply().unwrap_or_else(|message| {
        eprintln!("omnia: {message}");
        std::process::exit(2);
    });
    let _ = CONFIG_LOADED.set(loaded);
    // `service`: started by the Windows Service Control Manager (scripts in backend/deploy/windows/)
    #[cfg(windows)]
    if std::env::args().nth(1).as_deref() == Some(windows_service_mode::ARG) {
        return windows_service_mode::run();
    }
    tokio::runtime::Builder::new_multi_thread().enable_all().build()?.block_on(run(shutdown_signal(), None))
}

/// The server until `shutdown` completes. `log_file`: where the log goes instead of standard
/// output (the Windows service has none).
async fn run<S>(shutdown: S, log_file: Option<std::fs::File>) -> Result<(), Box<dyn std::error::Error>>
where
    S: std::future::Future<Output = ()> + Send + 'static,
{
    // ssh runs this binary as its password helper for network devices stored with a password
    if omnia_backend_rust::netconfig::collect::answer_askpass_if_requested() {
        return Ok(());
    }
    // ssh runs this binary as its password helper for SSH hosts stored with a password
    if omnia_backend_rust::host_inventory::ssh::answer_askpass_if_requested() {
        return Ok(());
    }
    // administrator recovery on the local database: no server, no logging
    if let Some(code) = omnia_backend_rust::reset_admin::run_if_requested().await {
        std::process::exit(code);
    }
    // `firewall clear`: removes Omnia's chain OMNIA-INPUT and its jump, deletes the stored rules
    if let Some(code) = omnia_backend_rust::host_firewall::routes::run_if_requested().await {
        std::process::exit(code);
    }
    // `sign <file>`: Ed25519 signature of a built agent .exe (key in data/keys/); `sign --pack` (packs)
    if let Some(code) = omnia_backend_rust::endpoint_signing::run_if_requested() {
        std::process::exit(code);
    }
    // `pack build ...`: a customisation pack (session 19g, docs/CUSTOM_PACKS.md)
    if let Some(code) = omnia_backend_rust::packs::cli::run_if_requested() {
        std::process::exit(code);
    }
    omnia_backend_rust::log_format::init(log_file);
    log_configuration();

    // an explicit OMNIA_GATEWAY_ADDR (environment, config file, project .env) is checked now: a bad
    // one stops the start before the database is opened; the address is chosen after the migration
    let explicit_listen = omnia_backend_rust::config::explicit_listen_addr();
    if let Some(addr) = &explicit_listen {
        addr.parse::<SocketAddr>()?;
    }
    omnia_backend_rust::legacy_switches::warn_at_startup();
    let settings = Settings::load();
    tracing::info!("Database: {}", settings.db_path.display());
    let ctx = app::context(settings).await?;
    // Python's init_db_performance: every table, migration and seed row, before any request
    omnia_backend_rust::schema::init_db_at_startup(&ctx.pool).await;
    // an installation that scanned before the lawful-use confirmation counts as confirmed (once, here only)
    omnia_backend_rust::scan_terms::seed_existing_installation(&ctx.pool).await;
    // indexes of the paged lists (session 9), Rust-only like the tables created on first use
    omnia_backend_rust::paging::ensure_indexes(&ctx.pool).await;
    // technical cards of inventory devices (session 4e A), Rust-only like the tables above
    omnia_backend_rust::asset_profiles::ensure_table_at_startup(&ctx.pool).await;
    // sensitive networks (session 19e): the medical list of 19b becomes the sensitive list, once
    omnia_backend_rust::sensitive_networks::migrate(&ctx.pool).await;
    // places and rooms (session 4p): buildings and floors become room labels, once, with a copy first
    omnia_backend_rust::structure::convert::at_startup(&ctx).await;
    // Agent Shield: nothing runs after a restart (open runs closed with reason `server_restart`)
    if let Err(e) = omnia_backend_rust::agent_shield::sandbox::reset_after_restart(&ctx).await {
        tracing::warn!("Agent Shield: run reset after restart failed: {e}");
    }
    // secrets written in clear by older versions are sealed once (reads accept both meanwhile)
    seal_plaintext_secrets(&ctx.pool).await;
    // account passwords stored in clear by very old versions no longer verify: hashed once (T-015)
    omnia_backend_rust::passwords::hash_plaintext_at_startup(&ctx.pool).await;
    // URL payloads are analysed in memory only: samples older versions stored are deleted
    omnia_backend_rust::network_audit::remove_leftover_samples(std::path::Path::new(omnia_backend_rust::directory_scanner_routes::SANDBOX_DIR));
    // files sent to the upload scan never outlive the process that scanned them
    omnia_backend_rust::directory_scanner_routes::remove_upload_sandboxes(std::path::Path::new(omnia_backend_rust::directory_scanner_routes::SANDBOX_DIR), std::time::Duration::ZERO);
    // release 0.3.0: new settings get the values in force before the upgrade (passive ones on a fresh database), once
    let legacy_run = omnia_backend_rust::good_neighbour::run_at_startup(&ctx.pool).await;
    let listen = choose_listen(&ctx.pool, explicit_listen.as_deref(), legacy_run).await?;
    // outbound consent in force before any downloader starts: nothing leaves this host until it is
    // granted (a run whose migration failed on an existing install keeps the old, open policy)
    if legacy_run {
        let policy = omnia_backend_rust::egress::load_policy_over(&ctx.pool, omnia_backend_rust::egress::Policy::LEGACY).await;
        omnia_backend_rust::egress::set_policy(policy);
    } else {
        omnia_backend_rust::egress::load_into_memory(&ctx.pool).await;
    }
    // host firewall mode read before any loop asks for it; rules older versions wrote into
    // INPUT/FORWARD taken out once; Omnia Shield's protections follow the mode
    omnia_backend_rust::host_firewall::prepare_at_startup(&ctx.pool).await;
    // log rotation, canary decoy ports, UFW log monitor (OMNIA_STARTUP_TASKS)
    omnia_backend_rust::startup_tasks::start(&ctx).await;
    // Exactly one calendar scheduler: the gateway's deployment sets OMNIA_CALENDAR_SCHEDULER=rust
    // for both processes, so Python's loop stays off (ADR-005)
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let scheduler = calendar_runner::scheduler_enabled()
        .then(|| tokio::spawn(calendar_runner::run_scheduler(ctx.clone(), calendar_runner::POLL_INTERVAL, stopped)));
    if omnia_backend_rust::network_monitor::loop_enabled() {
        omnia_backend_rust::network_monitor::spawn_background_loop(ctx.clone());
    } else {
        tracing::info!("Network monitor loop off ({}=off): no background ping cycles", omnia_backend_rust::network_monitor::ENABLE_ENV);
    }
    // Exactly one anomaly detector: the gateway's deployment sets OMNIA_ANOMALY_DETECTOR=rust
    // for both processes, so Python's detector ignores observations (ADR-005)
    if anomaly_detector::feed_enabled() {
        tokio::spawn(anomaly_detector::run_feed(ctx.clone(), anomaly_detector::FEED_INTERVAL));
    }
    // threat-intel blocklists (OMNIA_THREAT_FEEDS=off stops the downloads)
    omnia_backend_rust::threat_feeds::spawn(omnia_backend_rust::threat_feeds::feeds_dir(&ctx.settings.project_root));
    // Autopilot digests at the configured hour/day (OMNIA_DIGESTS=off stops them)
    digest_schedule::spawn(ctx.clone(), &morning_summary::JOB);
    digest_schedule::spawn(ctx.clone(), &weekly_report::JOB);
    digest_schedule::spawn(ctx.clone(), &nightly_scan::JOB);
    // Autopilot network configuration checks, daily at network_check_hour (default 6:00)
    digest_schedule::spawn(ctx.clone(), &network_config_check::JOB);
    // malware hash list refresh (only with the operator's abuse.ch key), idle release of the engine
    omnia_backend_rust::malware_feed::spawn(ctx.clone());
    // SNMP poller and trap receiver: idle until an Admin switches them on (OMNIA_SNMP / OMNIA_SNMP_TRAPS=off)
    omnia_backend_rust::snmp::poller::spawn(ctx.clone());
    omnia_backend_rust::snmp::trap::spawn(ctx.clone());
    // flow listeners an Admin enabled (none by default; OMNIA_FLOWS=off keeps them closed)
    tokio::spawn(omnia_backend_rust::flow_collector::listener::start(ctx.clone()));
    // metric history compaction, triggers and service checks (OMNIA_METRICS=off stops them)
    if omnia_backend_rust::metrics_jobs::enabled() {
        omnia_backend_rust::metrics_jobs::spawn(ctx.clone());
    }
    // unauthorized devices from the neighbour table (Admin setting, OMNIA_ROGUE_WATCH=off stops it)
    omnia_backend_rust::rogue_watch::spawn(ctx.clone());
    // Omnia Shield VP4: exploitation attempts on watched services, alert only (OMNIA_SHIELD_WATCH=off stops it)
    omnia_backend_rust::shield_watch::spawn(ctx.clone());
    // syslog receiver, Wazuh connector, log retention (Admin settings; OMNIA_LOGS / OMNIA_SYSLOG / OMNIA_WAZUH=off)
    omnia_backend_rust::log_collector::spawn(ctx.clone());
    // local vulnerability database (session 8): off until an Admin enables it
    omnia_backend_rust::vuln::spawn(ctx.clone());
    // threat and news centre (session 11): CISA on by default, OMNIA_THREAT_NEWS=off stops it
    omnia_backend_rust::threat_news::job::spawn(ctx.clone());
    // Defender status of Windows PCs over WinRM (Admin setting, OMNIA_WINRM=off stops it)
    omnia_backend_rust::winrm::spawn(ctx.clone());
    // server inventory over SSH (session 19f): scheduled collections (off in tests; OMNIA_SSH_INVENTORY=off stops it)
    omnia_backend_rust::host_inventory::collect::spawn(ctx.clone());
    // session 20b-srv: performance of the SSH hosts every 5 minutes (Admin setting; off in tests and with OMNIA_SSH_INVENTORY=off)
    omnia_backend_rust::host_inventory::perf_job::spawn(ctx.clone());
    // session 4e B: network device configuration backups, daily at netconfig_hour (off in tests; OMNIA_NETCONFIG=off stops it)
    if let Err(e) = omnia_backend_rust::netconfig::store::ensure_schema(&ctx.pool).await {
        tracing::warn!("netconfig tables not created: {e}");
    }
    omnia_backend_rust::netconfig::job::spawn(ctx.clone());
    // NIS2 deadline reminders through the alert channels (session 8b; OMNIA_NIS2_REMINDERS=off stops it)
    omnia_backend_rust::nis2::spawn(ctx.clone());
    // supplier review reminders through the alert channels (OMNIA_SUPPLIER_REMINDERS=off stops them)
    omnia_backend_rust::suppliers::reminders::spawn(ctx.clone());
    // nightly automatic backup, the newest 7 automatic copies kept (Admin setting, on by default; OMNIA_AUTO_BACKUP=off stops it)
    omnia_backend_rust::auto_backup::spawn(ctx.clone());
    // weekly backup restore test into a temporary copy (Admin setting; OMNIA_RESTORE_TEST=off stops it)
    omnia_backend_rust::restore_test::spawn(ctx.clone());
    // threat news summaries by e-mail / webhook / Telegram (session 11; OMNIA_THREAT_NEWS=off stops it)
    omnia_backend_rust::threat_news_alerts::spawn(ctx.clone());
    // Omnia Shield (session 12): protections removed at expiry or once patched (OMNIA_SHIELD_EXPIRY=off stops it)
    omnia_backend_rust::shield::expiry::spawn(ctx.clone());
    // Omnia Shield (session 12 D): hourly re-check of the protections against the latest scan data (OMNIA_SHIELD_VERIFY=off stops it)
    omnia_backend_rust::shield::verify::spawn(ctx.clone());
    // Agent Shield (session 14): the app folders of running agents re-hashed every 10 minutes
    omnia_backend_rust::agent_shield::integrity::spawn(ctx.clone());
    // session 15 A: daily IoT re-probe of the known devices (setting iot_probes; OMNIA_IOT_PROBES=off stops it)
    omnia_backend_rust::iot::probe::spawn(ctx.clone());
    // session 15 B: Omnia IoT policy rules and botnet behaviour every 10 minutes (idle until a device was probed)
    omnia_backend_rust::iot::behaviour::spawn(ctx.clone());
    // session 15 C: vulnerability advice per device (immediate tick, daily send)
    omnia_backend_rust::iot::advice_job::spawn(ctx.clone());
    // session 20a-man B: maintenance due items for new devices, daily 08:00 summary (idle until a plan exists)
    omnia_backend_rust::maintenance::plans::job::spawn(ctx.clone());
    // session 19e D: gentle identification, at most one DICOM C-ECHO per host per day (opt-in per medical network)
    omnia_backend_rust::sensitive_networks::gentle::spawn(ctx.clone());
    // session 16b: Omnia Cloud sync every 6 hours (idle until an account exists; OMNIA_CLOUD=off stops it)
    omnia_backend_rust::cloud::sync::spawn(ctx.clone());
    // Secure updates (session 19): record a finished install/rollback, then the daily check and the weekly housekeeping
    omnia_backend_rust::updates::apply::on_startup(&ctx).await;
    // self-defence (session 19k): Omnia's own files against their baseline, after the update hand-over (OMNIA_INTEGRITY=off stops it)
    omnia_backend_rust::integrity::spawn(ctx.clone());
    // customisation packs (session 19g): leftover uploads removed, installed templates and rules in use
    omnia_backend_rust::packs::install::on_startup(&ctx.settings.project_root);
    omnia_backend_rust::updates::check::spawn(ctx.clone());
    omnia_backend_rust::housekeeping::spawn(ctx.clone());
    // session 20b-srv A: servers marked offline after missed readings, offline alerts (off in tests; OMNIA_SERVER_HISTORY=off stops it)
    omnia_backend_rust::server_history::spawn(ctx.clone());
    let reporter = http_limits::Reporter::new(ctx.audit.clone());
    // built-in HTTPS on the same port (session 4n B): off on loopback (behind Caddy) and with OMNIA_HTTPS=off
    let tls = omnia_backend_rust::https::start(&ctx.settings.project_root, listen).await.map(|acceptor| http_limits::Tls { acceptor, port: listen.port() });
    let app = app::router(ctx);

    let listener = tokio::net::TcpListener::bind(listen).await?;
    tracing::info!("Omnia listening on {}://{listen}", if tls.is_some() { "https" } else { "http" });
    // header/body timeouts and connection caps (anti-Slowloris, session 9)
    http_limits::serve_with_tls(listener, app, http_limits::Limits::from_env(), reporter, tls, async move {
        shutdown.await;
        let _ = stop.send(true);
        // open event streams would keep the graceful shutdown waiting
        proactive_sentinel::close_streams();
    })
    .await?;
    if let Some(task) = scheduler {
        // an interrupted scan puts its item back to 'Pianificata' before the task ends
        if tokio::time::timeout(SCHEDULER_STOP_TIMEOUT, task).await.is_err() {
            tracing::warn!("Calendar scheduler did not stop in time");
        }
    }
    Ok(())
}

/// The address to listen on (`config::choose_listen_addr`), fixed for the whole process. Without an
/// explicit address an install upgraded from before 0.3.0 keeps 0.0.0.0:8000, with a warning.
async fn choose_listen(pool: &sqlx::SqlitePool, explicit: Option<&str>, legacy_run: bool) -> Result<SocketAddr, std::net::AddrParseError> {
    use omnia_backend_rust::config;
    let recorded = if legacy_run {
        Some(config::LEGACY_LISTEN_ADDR.to_string())
    } else {
        omnia_backend_rust::good_neighbour::recorded_listen_default(pool).await.unwrap_or_else(|e| {
            tracing::error!("listen default not readable ({e}): listening on {}", config::DEFAULT_LISTEN_ADDR);
            None
        })
    };
    let (addr, legacy) = config::choose_listen_addr(explicit, recorded.as_deref())?;
    if legacy {
        tracing::warn!(
            "Listening on {addr} (all interfaces) as before 0.3.0, because this install was upgraded and gateway_addr is not set. \
             New installs listen on {} only: set gateway_addr in the config file (or OMNIA_GATEWAY_ADDR) to the address you want, \
             for example 0.0.0.0:8000 to keep this one, and this warning goes away.",
            config::DEFAULT_LISTEN_ADDR
        );
    }
    config::set_listen_addr(addr);
    Ok(addr)
}

/// Ctrl-C everywhere; SIGTERM (systemd, launchd, docker stop) on Unix.
async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sigterm) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            sigterm.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

/// Seals the SMTP password and the alert channel secrets still stored in clear.
async fn seal_plaintext_secrets(pool: &sqlx::SqlitePool) {
    match omnia_backend_rust::notifier::seal_stored_password(pool).await {
        Ok(true) => tracing::info!("secret_box: SMTP password sealed"),
        Ok(false) => {}
        Err(e) => tracing::warn!("secret_box: SMTP password migration failed: {e}"),
    }
    match omnia_backend_rust::alert_channels::seal_stored_secrets(pool).await {
        Ok(0) => {}
        Ok(n) => tracing::info!("secret_box: {n} alert channel secret(s) sealed"),
        Err(e) => tracing::warn!("secret_box: alert channel migration failed: {e}"),
    }
}
