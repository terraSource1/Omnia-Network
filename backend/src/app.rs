// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Assembles the app: the API routes, each wrapped in the same request pipeline as in
//! Python, with everything else falling through to the static files (static_files.rs).

use crate::audit::AuditLog;
use crate::branding::Branding;
use crate::brute_force::BruteForceProtector;
use crate::config::Settings;
use crate::context::AppContext;
use crate::realtime::{self, Hub};
use crate::threats::ThreatEngine;
use crate::vendors::VendorLookup;
use crate::{ai_agents_routes as agents, automation, automation_log, device_assignment, digests, nightly_scan, ai_ask_routes as ask, ai_diagnostics as diag, ai_status_routes as squad, ai_ops_routes as ai_ops, ai_tools_routes as tools, auth_routes, backup_restore as restore, backup_routes as backup, system_routes as sys, calendar_routes as cal, crawler_routes as crawler, db, security_routes as sec, security_tools_routes as sectools, directory_scanner_routes as scanner, server_monitor_routes as monitor, scan_history_routes as history, presets_routes as presets, probe_routes as probe, report_routes as reports, fleet_log_routes as fleetlog, network_monitor_routes as netmon, server_actions_routes as actions, firewall, fleet_routes as fleet, it_assets_routes as it, printer_routes as printers, settings_routes as s, setup_routes};
use axum::extract::DefaultBodyLimit;
use axum::http::HeaderValue;
use axum::middleware::from_fn_with_state;
use axum::routing::{delete, get, post, put};
use axum::Router;
use std::sync::Arc;
use tower_http::cors::{AllowHeaders, AllowMethods, AllowOrigin, CorsLayer};

pub async fn context(settings: Settings) -> Result<AppContext, sqlx::Error> {
    // secrets at rest: a missing or unreadable key stops the start, not a later request
    crate::secret_box::init(&settings).map_err(|e| sqlx::Error::Configuration(e.into()))?;
    let pool = db::open(&settings.db_path).await?;
    let hub = Hub::new();
    let audit = AuditLog::new(&settings.project_root);
    crate::audit_chain::attach_text_log(&pool, audit.clone());
    let vendors = VendorLookup::new(&settings.project_root.join("data").join("ieee_oui.db"));
    crate::threat_feeds::configure(crate::threat_feeds::feeds_dir(&settings.project_root));
    let ctx = AppContext {
        threats: Arc::new(ThreatEngine::new(pool.clone(), hub.clone(), vendors)),
        brute_force: Arc::new(BruteForceProtector::new(audit.clone())),
        branding: Arc::new(Branding::new(&settings.project_root, &settings.web_dir)),
        monitor: Arc::new(crate::network_monitor::NetworkMonitor::default()),
        traps: Arc::new(crate::self_defense_traps::TrapSwitches::default()),
        login_defense: Arc::new(crate::login_defense::LoginDefense::load(&pool).await),
        build_id: crate::build_id::of_this_process(&settings.web_dir).into(),
        pool,
        settings: Arc::new(settings),
        hub,
        audit,
    };
    // the threat engine lives inside the context, so it gets the context after it is built
    ctx.threats.attach_context(ctx.clone());
    Ok(ctx)
}

fn upload_cap(ctx: &AppContext, limit: u64) -> crate::http_limits::UploadCap {
    crate::http_limits::UploadCap { audit: ctx.audit.clone(), limit }
}

pub(crate) fn cors(settings: &Settings) -> CorsLayer {
    let origins: Vec<HeaderValue> = settings.cors_origins.iter().filter_map(|o| HeaderValue::from_str(o).ok()).collect();
    // only the listed origins (none by default: the same origin only). Python read an empty
    // CORS_ORIGINS as "*", which with credentials echoed any page's origin (security test 2026-11-17, M5)
    CorsLayer::new()
        .allow_origin(AllowOrigin::list(origins))
        .allow_credentials(true)
        .allow_methods(AllowMethods::mirror_request())
        .allow_headers(AllowHeaders::mirror_request())
        // no Vary of its own: crate::gzip::vary_origin adds Starlette's
        .vary([] as [axum::http::HeaderName; 0])
}

/// An unknown `/api/...` or `/ws/...` path is a 404 JSON: nothing is forwarded anywhere.
pub fn router(ctx: AppContext) -> Router {
    std::sync::LazyLock::force(&agents::STARTED_AT);
    // upload caps checked on Content-Length before reading, and while streaming (session 9)
    let backup_cap = crate::http_limits::backup_upload_limit();
    let scan_cap = scanner::MAX_UPLOAD_BYTES + crate::http_limits::MULTIPART_OVERHEAD;
    // Python order, outermost first: probe detection + WAF, security headers, GZip, CORS, session check
    let api = Router::new()
        .route("/api/login", post(auth_routes::login))
        .route("/api/logout", post(auth_routes::logout))
        .route("/api/auth/verify-password", post(auth_routes::verify_password))
        .route("/api/auth/session", get(auth_routes::session))
        .route("/api/auth/session/keepalive", post(auth_routes::keepalive))
        .route("/api/auth/me/language", get(crate::user_language::get_language).put(crate::user_language::put_language))
        .route("/api/auth/me/theme", get(crate::user_theme::get_theme).put(crate::user_theme::put_theme))
        .route("/api/auth/me/menu", get(crate::user_menu::get_menu).put(crate::user_menu::put_menu))
        .route("/api/auth/me/password", post(auth_routes::change_own_password))
        .route("/api/login/2fa", post(crate::two_factor_routes::login_second_step))
        .route("/api/auth/2fa/status", get(crate::two_factor_routes::status))
        .route("/api/auth/2fa/setup", post(crate::two_factor_routes::setup))
        .route("/api/auth/2fa/enable", post(crate::two_factor_routes::enable))
        .route("/api/auth/2fa/disable", post(crate::two_factor_routes::disable))
        .route("/api/auth/2fa/reset", post(crate::two_factor_routes::reset))
        .route("/api/auth/2fa/policy", get(crate::two_factor_routes::get_policy).put(crate::two_factor_routes::set_policy))
        .route("/api/setup/status", get(setup_routes::status))
        .route("/api/setup/initialize", post(setup_routes::initialize))
        .route("/api/setup/rescue-reset", post(setup_routes::rescue_reset))
        .route("/api/setup/two-factor", post(crate::setup_totp::enrolment))
        .route("/api/system/first-steps", get(crate::install_experience::get_first_steps).put(crate::install_experience::put_first_steps))
        .route("/api/system/install-kind", put(crate::install_experience::put_install_kind))
        .route("/api/security/stack-ack", get(crate::security_stack_ack::get_ack).put(crate::security_stack_ack::put_ack))
        .route("/api/users", get(s::list_users).post(s::add_user))
        .route("/api/users/:username", put(s::update_user).delete(s::delete_user))
        // invitations (session 4j): Admin creates, lists, renews and revokes; the invited colleague
        // checks the link, enrols the second factor and picks a password without a session
        .route("/api/user-invites", get(crate::user_invite_routes::list).post(crate::user_invite_routes::create))
        .route("/api/user-invites/:id", delete(crate::user_invite_routes::revoke))
        .route("/api/user-invites/:id/renew", post(crate::user_invite_routes::renew))
        .route("/api/invite/check", post(crate::user_invite_routes::check))
        .route("/api/invite/two-factor", post(crate::user_invite_routes::two_factor))
        .route("/api/invite/accept", post(crate::user_invite_routes::accept))
        .route("/api/departments", get(s::list_departments).post(s::add_department))
        .route("/api/departments/:name", delete(s::delete_department))
        .route("/api/warehouses", get(s::list_warehouses).post(s::add_warehouse))
        .route("/api/warehouses/:warehouse_id", put(s::update_warehouse).delete(s::delete_warehouse))
        .route("/api/notifications/email", get(s::get_email_config).post(s::save_email_config))
        .route("/api/notifications/email/test", post(s::test_email))
        // readable by every role, unlike /api/notifications (Admin): it carries no settings
        .route("/api/alerts/status", get(crate::notifier::alerts_status))
        .route("/api/alerts/test/:channel", post(crate::alert_channel_routes::test_channel))
        .route("/api/notifications/webhook", get(crate::alert_channel_routes::get_webhook).post(crate::alert_channel_routes::save_webhook))
        .route("/api/notifications/telegram", get(crate::alert_channel_routes::get_telegram).post(crate::alert_channel_routes::save_telegram))
        .route("/api/notifications/threat-news", get(crate::threat_news_alerts::routes::get_settings).post(crate::threat_news_alerts::routes::save_settings))
        .route("/api/settings/session-timeout", get(s::get_session_timeout).put(s::set_session_timeout))
        .route("/api/automations", get(automation::list_automations))
        .route("/api/automations/:id", put(automation::set_automation))
        .route("/api/automations/assignment-rules", get(device_assignment::list_rules).post(device_assignment::create_rule))
        .route("/api/automations/assignment-rules/:id", delete(device_assignment::delete_rule))
        .route("/api/automations/log", get(automation_log::list))
        // metric history, triggers and service checks (session 7)
        .route("/api/metrics/targets", get(crate::metrics_routes::targets))
        .route("/api/metrics/list", get(crate::metrics_routes::list_metrics))
        .route("/api/metrics/series", get(crate::metrics_routes::series))
        .route("/api/triggers", get(crate::metrics_routes::list_triggers).post(crate::metrics_routes::create_trigger))
        .route("/api/triggers/:id", put(crate::metrics_routes::update_trigger).delete(crate::metrics_routes::delete_trigger))
        .route("/api/service-checks", get(crate::metrics_routes::list_checks).post(crate::metrics_routes::create_check))
        .route("/api/service-checks/:id", put(crate::metrics_routes::update_check).delete(crate::metrics_routes::delete_check))
        .route("/api/service-checks/:id/run", post(crate::metrics_routes::run_check_now))
        .route("/api/automations/nightly-scan", get(nightly_scan::get_settings).put(nightly_scan::put_settings))
        .route("/api/automations/network-check", get(crate::network_config_check::get_settings).put(crate::network_config_check::put_settings))
        .route("/api/automations/log/:id/confirm", post(automation_log::confirm))
        .route("/api/automations/log/:id/reject", post(automation_log::reject))
        .route("/api/automations/log/:id/undo", post(automation_log::undo_entry))
        .route("/api/rogue/devices", get(crate::rogue_routes::list_devices))
        .route("/api/rogue/devices/:mac/ignore", post(crate::rogue_routes::ignore))
        .route("/api/rogue/devices/:mac/propose", post(crate::rogue_routes::propose))
        .route("/api/rogue/settings", get(crate::rogue_routes::get_settings).put(crate::rogue_routes::put_settings))
        .route("/api/digests", get(digests::list))
        .route("/api/digests/settings", get(digests::get_settings).put(digests::put_settings))
        .route("/api/digests/morning/run", post(digests::run_morning))
        .route("/api/digests/weekly/run", post(digests::run_weekly))
        .route("/api/digests/:id", get(digests::get_one))
        .route("/api/digests/:id/pdf", get(digests::pdf))
        // read only (session 4g): logo, name and colours come from a signed customisation pack
        .route("/api/system/branding", get(s::get_branding))
        .route("/api/it-assets/overview", get(it::overview))
        .route("/api/it-assets/devices", get(it::list_devices).post(it::create_device))
        .route("/api/it-assets/devices/:mac_or_id", put(it::update_device).delete(crate::it_assets_delete::delete_device))
        // session 19b A: the room of a networked device (its department stays `Reparto`)
        .route("/api/it-assets/devices/:mac_or_id/room", put(crate::sector_rooms::place_device))
        // session 4e A: the technical card of an inventory device (kinds, card, autofill)
        .route("/api/asset-types", get(crate::asset_profiles::list_types))
        .route("/api/asset-profiles/lifecycle", get(crate::asset_profiles::lifecycle))
        .route("/api/asset-profiles/:asset_id", get(crate::asset_profiles::get_profile).put(crate::asset_profiles::put_profile))
        .route("/api/asset-profiles/:asset_id/autofill", post(crate::asset_profiles::autofill))
        .route("/api/it-assets/access-points", get(it::list_access_points).post(it::create_access_point))
        .route("/api/it-assets/access-points/*mac_ap", put(it::update_access_point).delete(it::delete_access_point))
        .route("/api/it-assets/exceptions", get(it::list_exceptions).post(it::create_exception))
        .route("/api/it-assets/exceptions/:id_or_mac", delete(it::delete_exception).put(it::update_exception))
        .route("/api/it-assets/scan-config", get(it::get_scan_config).post(it::set_scan_config))
        // session 19b A: medical networks, probed gently (Admin writes)
        .route("/api/it-assets/scan-config/sensitive-networks", get(crate::sensitive_networks::get_networks).put(crate::sensitive_networks::set_networks))
        .route("/api/it-assets/export-csv", get(it::export_csv))
        .route("/api/it-assets/alarms", get(it::list_alarms).post(it::create_alarm))
        .route("/api/it-assets/alarms/:alarm_id/resolve", post(it::resolve_alarm))
        .route("/api/it-assets/reliability", get(it::reliability))
        .route("/api/it-assets/telemetry", post(netmon::telemetry))
        .route("/api/it-assets/ping-now", post(netmon::ping_now))
        .route("/api/it-assets/scan-network", post(netmon::scan_network))
        // session 9: the Admin's subnet list, swept one /24 after another
        .route("/api/it-assets/scan-subnets", get(crate::scan_subnets_routes::get_settings).put(crate::scan_subnets_routes::put_settings))
        .route("/api/it-assets/scan-subnets/run", post(crate::scan_subnets_routes::run))
        .route("/api/it-assets/scan-subnets/status", get(crate::scan_subnets_routes::status))
        .route("/api/it-assets/scan-subnets/cancel", post(crate::scan_subnets_routes::cancel))
        .route("/api/it-assets/ping-single/:target", get(netmon::ping_single))
        .route("/api/it-assets/unregistered-devices", get(netmon::unregistered_devices))
        .route("/api/fleet/muletti/disconnections", get(netmon::disconnections))
        .route("/api/fleet/pinger/run", post(netmon::pinger_run))
        .route("/api/fleet/hardware-discovery-log", get(fleet::discovery_log))
        .route("/api/fleet/sectors", get(fleet::list_sectors).post(fleet::create_sector))
        .route("/api/fleet/sectors/:sector_id", put(fleet::update_sector).delete(fleet::delete_sector))
        // session 19b A: rooms of a department
        .route("/api/fleet/sectors/:sector_id/rooms", get(crate::sector_rooms::list_rooms).post(crate::sector_rooms::create_room))
        .route("/api/fleet/sector-rooms/:id", put(crate::sector_rooms::update_room).delete(crate::sector_rooms::delete_room))
        .route("/api/fleet/maintenance/evaluations", get(fleet::list_evaluations).post(fleet::create_evaluation))
        .route("/api/fleet/maintenance/evaluations/:eval_id", delete(fleet::delete_evaluation))
        .route("/api/printers/list", get(printers::list_printers))
        .route("/api/printers/status", get(printers::printer_status))
        .route("/api/printers/pairing/:terminal_identifier", get(printers::get_pairing))
        .route("/api/printers/pairing", post(printers::set_pairing))
        .route("/api/printers/network-print", post(printers::network_print))
        .route("/api/printers/jobs/recent", get(printers::recent_jobs))
        .route("/api/calendar/items", get(cal::list_items))
        .route("/api/calendar/schedule", post(cal::create_item))
        .route("/api/calendar/items/:item_id", get(cal::get_item).put(cal::update_item).delete(cal::delete_item))
        .route("/api/calendar/items/:item_id/reschedule", post(cal::reschedule_item))
        .route("/api/calendar/results", get(cal::list_results))
        .route("/api/calendar/results/compare", get(cal::compare_results))
        .route("/api/calendar/results/:result_id", get(cal::get_result).delete(cal::delete_result))
        .route("/api/calendar/holidays", get(cal::holidays))
        .route("/api/calendar/export/ical", get(cal::export_ical))
        .route("/api/calendar/export/csv", get(cal::export_csv))
        // Scheduled-scan execution, and the canary decoys with the statistics they feed
        .route("/api/calendar/items/:item_id/run-now", post(crate::calendar_runner::run_now))
        .route("/api/security/canary/stats", get(crate::canary::stats))
        // switches of the WAF, the canary block and the decoy ports (session 19k), Admin only
        .route("/api/egress/consent", get(crate::egress::get_consent).put(crate::egress::put_consent))
        .route("/api/security/self-defense/traps", get(crate::self_defense_traps::get_traps).put(crate::self_defense_traps::put_traps))
        .merge(crate::canary::decoy_routes())
        // Agent Shield (session 14): the company's AI agents, Admin only
        .merge(crate::agent_shield::routes())
        // Omnia IoT (session 15): smart devices and advice per device
        .merge(crate::iot::routes())
        // Omnia Cloud (session 16b): read-only cloud accounts, Admin only
        .merge(crate::cloud::routes::routes())
        // Secure updates and weekly housekeeping (session 19), Admin only
        .merge(crate::updates::routes())
        .merge(crate::packs::routes::routes())
        .merge(crate::biomed::routes())
        // MCP access for external AI agents (session 19c): settings routes (Admin only) and the endpoint,
        // which authenticates its own bearer tokens
        .merge(crate::mcp::routes())
        // server inventory without installing anything (session 19f): SSH hosts, packages, ports, connections
        .merge(crate::host_inventory::routes())
        // read-only backup of network device configurations (session 4e B), Admin only
        .merge(crate::netconfig::routes())
        // automatic maintenance (session 20a-man): device list, signals, plans, checks
        .merge(crate::maintenance::router())
        // rules and vulnerability lists imported by hand (session 19g), Admin only
        .merge(crate::updates::rules_bundle::routes::routes()).merge(crate::vuln::import_routes::routes())
        // sorting new hardware into its area (session 19h)
        .merge(crate::hardware_triage::routes())
        // Omnia defends itself (session 19k): login defence, Admin only
        .merge(crate::login_defense::routes::routes())
        // self-defence (session 19k, part C): password rule and per-IP request limit
        .merge(crate::password_policy::routes()).merge(crate::rate_limit::routes())
        // self-defence (session 19k B): integrity of Omnia's files and the hash-chained audit, Admin only
        .merge(crate::integrity_routes::routes())
        .route("/mcp", post(crate::mcp::protocol::post).get(crate::mcp::protocol::method_not_allowed).delete(crate::mcp::protocol::method_not_allowed))
        .route("/api/crawler/stats", get(crawler::stats))
        .route("/api/crawler/fingerprint", post(crawler::fingerprint))
        .route("/api/crawler/spider-subnet", post(crawler::spider_subnet))
        .route("/api/crawler/threat-feeds/harvest", post(crawler::harvest_threat_feeds))
        .route("/api/status", get(sys::status))
        .route("/api/system/status", get(sys::status))
        // the running version for the sidebar (session 19l): signed-in users only, not the public status
        .route("/api/system/version", get(sys::version))
        // built-in HTTPS (session 4n B): state and local CA (Admin), whether it is on (public, login page notice)
        .route("/api/system/https", get(crate::https::routes::get_status))
        .route("/api/system/https/ca.crt", get(crate::https::routes::ca_certificate))
        .route("/api/system/https/hint", get(crate::https::routes::hint))
        // About Omnia (session 20a): licence, copyright, source code link and third-party notices
        .route("/api/system/about", get(crate::about::about))
        .route("/api/system/about/license", get(crate::about::license))
        .route("/api/system/about/notices", get(crate::about::notices))
        .route("/api/system/about/terms", get(crate::about::terms))
        .route("/api/settings/source-url", put(crate::about::put_source_url))
        // lawful use of scans (session 20a): confirmed once per installation before the first scan
        .route("/api/system/scan-terms", get(crate::scan_terms::get_status))
        .route("/api/system/scan-terms/accept", post(crate::scan_terms::accept))
        .route("/api/system/backup/info", get(sys::backup_info))
        .route("/api/system/backup/create", post(backup::create_backup))
        // creating a backup is a POST (security test 2026-11-16, B2); a GET downloads an existing file by name
        .route("/api/system/backup/download", get(backup::download_backup).post(backup::download_backup))
        .route("/api/system/backup/restore", post(restore::restore_backup))
        .route("/api/system/backup-db", post(backup::download_backup))
        .route("/api/system/backup/list", get(sys::list_backups))
        .route("/api/system/backup/cleanup", post(sys::cleanup_backups))
        .route("/api/system/backup/upload", post(sys::upload_backup).layer(DefaultBodyLimit::max(backup_cap as usize)).layer(from_fn_with_state(upload_cap(&ctx, backup_cap), crate::http_limits::reject_oversize)))
        .route("/api/system/backup/:filename", delete(sys::delete_backup))
        .route("/api/crawler/results", get(crawler::results).delete(crawler::clear_results))
        .route("/api/security/threats", get(sec::list_threats))
        .route("/api/security/threats/isolate", post(sec::isolate_device))
        .route("/api/security/threats/unblock", post(sec::unblock_device))
        .route("/api/security/threats/dismiss", post(sec::dismiss_threat))
        .route("/api/security/threats/dismiss-all", post(sec::dismiss_all))
        .route("/api/security/quarantined", get(sec::get_quarantined))
        .route("/api/security/enforcement", get(crate::host_firewall::enforcement))
        .route("/api/security/firewall", get(crate::host_firewall::routes::get_firewall).put(crate::host_firewall::routes::put_firewall))
        .route("/api/security/stack", get(crate::security_stack::stack))
        .route("/api/security/arp/accept-gateway", post(crate::arp_guard::accept_gateway))
        .route("/api/security/simulate-threat", post(sec::simulate_threat))
        .route("/api/security/threat-intel/check", post(sec::check_threat_intel))
        .route("/api/security/threat-intel/stats", get(sectools::threat_intel_stats))
        .route("/api/security/threat-intel/status", get(crate::threat_feeds::status_route))
        .route("/api/security/score", get(sectools::score))
        .route("/api/security/directory-extensions", get(scanner::directory_extensions))
        .route("/api/security/malware-engine", get(crate::malware_engine::malware_engine_status))
        .route("/api/security/scan-directory", post(scanner::scan_directory))
        .route("/api/security/scan-uploaded-files", post(scanner::scan_uploaded_files).layer(DefaultBodyLimit::max(scan_cap as usize)).layer(from_fn_with_state(upload_cap(&ctx, scan_cap), crate::http_limits::reject_oversize)))
        .route("/api/security/quarantine-file", post(scanner::quarantine_file))
        .route("/api/security/quarantined-files", get(crate::file_quarantine::list))
        .route("/api/security/quarantined-files/:file_id/restore", post(crate::file_quarantine::restore))
        .route("/api/security/quarantined-files/:file_id", delete(crate::file_quarantine::delete))
        .route("/api/security/scan-url", post(scanner::scan_url))
        .route("/api/security/local-audit", post(scanner::local_audit_post))
        .route("/api/it-assets/scan-history", get(history::list).delete(history::clear))
        .route("/api/it-assets/scan-history/latest", get(history::latest))
        .route("/api/it-assets/scan-history/:scan_id", get(history::get_one).delete(history::delete_one))
        .route("/api/it-assets/scan-history/:scan_id/export", get(history::export))
        .route("/api/system/database/backup", get(backup::database_backup))
        .route("/api/fleet/verbindungsabbrueche/log-file", get(fleetlog::log_file))
        .route("/api/fleet/probe-ingest", post(probe::probe_ingest))
        .route("/api/fleet/inventory/export/pdf", get(reports::inventory))
        .route("/api/reports/fleet/inventory/pdf", get(reports::inventory))
        .route("/api/fleet/evaluations/export/pdf", get(reports::evaluations))
        .route("/api/fleet/evaluations/pdf", get(reports::evaluations))
        .route("/api/reports/fleet/evaluations/pdf", get(reports::evaluations))
        .route("/api/security/nis2/report/pdf", post(reports::nis2))
        .route("/api/reports/security/nis2/pdf", post(reports::nis2))
        .route("/api/security/report/pdf", get(reports::security_audit))
        .route("/api/fleet/vertical-presets", get(presets::list_presets))
        .route("/api/fleet/vertical-presets/apply", post(presets::apply_preset))
        // session 19b/19e A: the sector templates (areas, departments, rooms, device catalogue)
        .route("/api/fleet/vertical-presets/hospital/template", get(crate::sector_templates::get_hospital))
        .route("/api/fleet/vertical-presets/hospital/apply", post(crate::sector_templates::apply_hospital))
        .route("/api/fleet/vertical-presets/logistics/template", get(crate::sector_templates::get_logistics))
        .route("/api/fleet/vertical-presets/logistics/apply", post(crate::sector_templates::apply_logistics))
        .route("/api/fleet/vertical-presets/manufacturing/template", get(crate::sector_templates::get_manufacturing))
        .route("/api/fleet/vertical-presets/manufacturing/apply", post(crate::sector_templates::apply_manufacturing))
        .route("/api/fleet/vertical-presets/corporate/template", get(crate::sector_templates::get_corporate))
        .route("/api/fleet/vertical-presets/corporate/apply", post(crate::sector_templates::apply_corporate))
        .route("/api/fleet/assets/batch-create", post(presets::batch_create))
        .route("/api/fleet/assets/fingerprint-ip", post(presets::fingerprint_ip))
        .route("/api/fleet/assets/template-csv", get(presets::template_csv))
        .route("/api/fleet/assets/import-csv", post(presets::import_csv))
        .route("/api/server/nodes", get(monitor::nodes))
        .route("/api/server/telemetry-push", post(monitor::telemetry_push))
        .route("/api/server/agent/script", get(monitor::agent_script))
        .route("/api/server/metrics", get(monitor::metrics))
        .route("/api/server/actions/cleanup-disk", post(actions::cleanup_disk))
        .route("/api/server/actions/test-backup-restore", post(actions::test_backup_restore))
        .route("/api/server/actions/kill-orphan", post(actions::kill_orphan))
        .route("/api/server/actions/check-updates", post(actions::check_updates))
        .route("/api/server/actions/send-test-alert", post(actions::send_test_alert))
        .route("/api/security/dga/check", post(sectools::dga_check))
        .route("/api/security/cable-diagnostics", get(sectools::cable_diagnostics_report))
        .route("/api/security/cable-test", post(sectools::cable_test))
        .route("/api/security/scan-rogue-hotspots", post(sectools::scan_rogue_hotspots))
        .route("/api/security/threats/remediate", post(sectools::remediate))
        .route("/api/security/simulate-scheduled-scan-complete", post(sec::simulate_scan_complete))
        .route("/api/ai/netops/compliance", get(ai_ops::netops_compliance))
        .route("/api/ai/roaming/predictions", get(agents::roaming_predictions))
        .route("/api/ai/roaming/optimize", post(agents::roaming_optimize))
        .route("/api/ai/cve/audit", get(agents::cve_audit))
        .route("/api/ai/cve/harden", post(agents::cve_harden))
        .route("/api/ai/agents/train-and-level", post(agents::train_and_level))
        .route("/api/ai/incident/reports", get(agents::incident_reports))
        .route("/api/ai/incident/generate", post(agents::incident_generate))
        .route("/api/ai/backup/rotate", post(tools::backup_rotate))
        .route("/api/ai/predictive-threat-score", get(tools::predictive_threat_score))
        .route("/api/ai/tools/wake-on-lan", post(tools::wake_on_lan))
        .route("/api/ai/tools/quarantine", post(tools::quarantine))
        .route("/api/ai/tools/reset-printer", post(tools::reset_printer))
        // The copilot and everything sharing its state (memory, knowledge index, guardrail counters)
        .route("/api/ai/ask", post(ask::ask))
        .route("/api/ai/stream", post(ask::stream))
        .route("/api/ai/troubleshoot", post(diag::troubleshoot))
        .route("/api/ai/self-heal", post(diag::self_heal))
        .route("/api/ai/soc-audit", post(squad::soc_audit_route))
        .route("/api/ai/agents", get(squad::agents))
        .route("/api/ai/sla/probes", get(squad::sla_probes))
        .route("/api/security/threats/explain", post(crate::threat_explainer::explain_threat))
        .route("/api/ai/guardrails/status", get(crate::guardrails::status))
        .route("/api/ai/proactive-alerts", get(crate::proactive_sentinel::proactive_alerts))
        .route("/api/ai/test-proactive-alert", post(crate::proactive_sentinel::test_proactive_alert))
        .route("/api/system/cache/status", get(crate::response_cache::status))
        .route("/api/system/cache/clear", post(crate::response_cache::clear_route));
    let api = api
        .route("/api/security/anomalies", get(crate::anomaly_detector::anomalies))
        .route("/api/anomaly/baseline", get(crate::anomaly_baseline_routes::get_baseline))
        .route("/api/anomaly/baseline/approve", post(crate::anomaly_baseline_routes::approve))
        .route("/api/anomaly/baseline/relearn", post(crate::anomaly_baseline_routes::relearn))
        .route("/api/heartbeat", get(crate::heartbeat::heartbeat));
    // SNMP monitoring (session 7): reads in the network area, every write Admin
    let api = api
        .route("/api/snmp/devices", get(crate::snmp::routes::list_devices).post(crate::snmp::routes::create_device))
        .route("/api/snmp/devices/:id", put(crate::snmp::routes::update_device).delete(crate::snmp::routes::delete_device))
        .route("/api/snmp/devices/:id/poll", post(crate::snmp::routes::poll_now))
        .route("/api/snmp/templates", get(crate::snmp::routes::list_templates))
        .route("/api/snmp/settings", get(crate::snmp::routes::get_settings).put(crate::snmp::routes::put_settings))
        .route("/api/snmp/traps", get(crate::snmp::routes::list_traps))
        .route("/api/snmp/mac-ports", get(crate::snmp::routes::list_mac_ports))
        // flow collector (NetFlow/IPFIX/sFlow, receive only) and the passive OT inventory
        .route("/api/flows/status", get(crate::flow_collector::routes::status))
        .route("/api/flows/settings", get(crate::flow_collector::routes::get_settings).put(crate::flow_collector::routes::put_settings))
        .route("/api/flows/summary", get(crate::flow_collector::routes::summary))
        .route("/api/flows/history", get(crate::flow_collector::routes::history))
        .route("/api/flows/threat-hits", get(crate::flow_collector::routes::threat_hits))
        .route("/api/ot/assets", get(crate::ot_assets::list))
        .route("/api/ot/assets/:asset_id", put(crate::ot_assets::update).delete(crate::ot_assets::delete))
        .route("/api/ot/assets/:asset_id/vulns", get(crate::ot_vulns::asset_vulns))
        .route("/api/ot/refresh", post(crate::ot_assets::refresh))
        // local vulnerability database and compliance evidence (session 8)
        .route("/api/vuln/status", get(crate::vuln::routes::status))
        .route("/api/vuln/settings", get(crate::vuln::routes::get_settings).put(crate::vuln::routes::put_settings))
        .route("/api/vuln/refresh", post(crate::vuln::routes::refresh_now))
        .route("/api/vuln/assets", get(crate::vuln::routes::list_assets))
        .route("/api/vuln/assets/:kind/:id", get(crate::vuln::routes::asset_detail))
        .route("/api/endpoint/software", post(crate::vuln::routes::ingest_software).layer(DefaultBodyLimit::max(crate::vuln::routes::SOFTWARE_BODY_LIMIT)))
        // threat and news centre (session 11): official advisories, CISA on by default
        .route("/api/threat-news", get(crate::threat_news::routes::list_items))
        .route("/api/threat-news/sources", get(crate::threat_news::routes::list_sources))
        .route("/api/threat-news/sources/:id", put(crate::threat_news::routes::put_source))
        .route("/api/threat-news/refresh", post(crate::threat_news::routes::refresh_now))
        // threat center (session 11, part B): news touching the inventory, Omnia's own detections
        .route("/api/threat-news/relevant", get(crate::threat_news::match_routes::relevant))
        .route("/api/threat-news/attacks", get(crate::threat_news::match_routes::attacks_summary))
        .route("/api/shield/attempts", get(crate::shield_watch::routes::attempts))
        .route("/api/threat-news/:id/devices", get(crate::threat_news::match_routes::item_devices))
        // Omnia Shield (session 12): catalogue and the "da proteggere" list (VP1/VP2)
        .route("/api/shield/catalogue", get(crate::shield::routes::catalogue))
        .route("/api/shield/candidates", get(crate::shield::routes::candidates))
        // Omnia Shield protections (session 12, part B): proposals, apply on this host with confirm, expiry
        .route("/api/shield/protections", get(crate::shield::protection_routes::list))
        .route("/api/shield/proposals", post(crate::shield::protection_routes::create))
        .route("/api/shield/protections/:id", delete(crate::shield::protection_routes::remove))
        .route("/api/shield/protections/:id/apply", post(crate::shield::protection_routes::apply))
        .route("/api/shield/protections/:id/mark-copied", post(crate::shield::protection_routes::mark_copied))
        .route("/api/shield/verify", post(crate::shield::verify::verify_now))
        .route("/api/shield/checks", get(crate::shield::verify::checks))
        .route("/api/compliance/evidence", get(crate::compliance::routes::evidence))
        .route("/api/compliance/report/:framework/pdf", get(crate::compliance::routes::report_pdf))
        .route("/api/compliance/incident-plan", get(crate::compliance::routes::get_plan).put(crate::compliance::routes::put_plan))
        // NIS2 incident notification assistant (session 8b): Admin only, Omnia sends nothing to authorities
        .route("/api/nis2/countries", get(crate::nis2::routes::list_countries))
        .route("/api/nis2/incidents", get(crate::nis2::routes::list_incidents).post(crate::nis2::routes::create_incident))
        .route("/api/nis2/incidents/:id", get(crate::nis2::routes::get_incident).put(crate::nis2::routes::update_incident))
        .route("/api/nis2/incidents/:id/stages/:stage/sent", post(crate::nis2::routes::mark_stage_sent))
        .route("/api/nis2/incidents/:id/close", post(crate::nis2::routes::close_incident))
        .route("/api/nis2/incidents/:id/reopen", post(crate::nis2::routes::reopen_incident))
        // supplier register (session 8b, NIS2 art. 21(2)(d)): Admin only
        .route("/api/suppliers", get(crate::suppliers::routes::list).post(crate::suppliers::routes::create))
        .route("/api/suppliers/export.csv", get(crate::suppliers::routes::export_csv))
        .route("/api/suppliers/:id", get(crate::suppliers::routes::get_one).put(crate::suppliers::routes::update).delete(crate::suppliers::routes::delete))
        .route("/api/suppliers/:id/override", put(crate::suppliers::routes::set_override))
        // scheduled backup restore test (session 8b), Admin only
        .route("/api/system/backup/auto", get(crate::auto_backup::routes::get_status))
        .route("/api/system/backup/auto/settings", put(crate::auto_backup::routes::put_settings))
        // personal data (session 20a, GDPR): retention, one person's export and erasure, the employee-monitoring notice; Admin only
        .route("/api/privacy/retention", get(crate::privacy::routes::get_retention).put(crate::privacy::routes::put_retention))
        .route("/api/privacy/person/export", post(crate::privacy::routes::export_person))
        .route("/api/privacy/person/erase", post(crate::privacy::routes::erase_person))
        .route("/api/privacy/monitoring-notice", get(crate::privacy::routes::get_notice).post(crate::privacy::routes::confirm_notice))
        .route("/api/system/backup/restore-test", get(crate::restore_test::routes::status))
        .route("/api/system/backup/restore-test/settings", put(crate::restore_test::routes::put_settings))
        .route("/api/system/backup/restore-test/run", post(crate::restore_test::routes::run_now))
        // NIS2 report drafts (session 8b): prefilled, edited, exported; never sent by Omnia
        .route("/api/nis2/drafts/:id/:stage", get(crate::nis2_drafts::routes::get_draft).put(crate::nis2_drafts::routes::put_draft).delete(crate::nis2_drafts::routes::reset_draft))
        .route("/api/nis2/drafts/:id/:stage/pdf", get(crate::nis2_drafts::routes::draft_pdf))
        .route("/api/nis2/drafts/:id/:stage/text", get(crate::nis2_drafts::routes::draft_text))
        // places and rooms (sessions 10, 4p): reads within the user's scope; rooms and placements
        // Management, places Admin (access_control); building/floor routes answer 410 for one release
        .route("/api/structure/tree", get(crate::structure::routes::get_tree))
        .route("/api/structure/legacy-locations", get(crate::structure::routes::get_legacy_locations))
        .route("/api/structure/sites", post(crate::structure::routes::create_site))
        .route("/api/structure/sites/:id", put(crate::structure::routes::update_site).delete(crate::structure::routes::delete_site))
        .route("/api/structure/sites/:id/zones", post(crate::structure::routes::create_zone))
        .route("/api/structure/sites/:id/devices", get(crate::structure::routes::get_site_devices))
        .route("/api/structure/zones/:id", put(crate::structure::routes::update_zone).delete(crate::structure::routes::delete_zone))
        .route("/api/structure/zones/:id/devices", get(crate::structure::routes::get_zone_devices))
        .route("/api/structure/devices", put(crate::structure::routes::assign_devices))
        .route("/api/structure/devices/:kind/:id", put(crate::structure::routes::assign_device))
        // session 20x: move a room to another place and/or reorder places and rooms
        .route("/api/structure/sites/:id/move", post(crate::structure::routes::move_site))
        .route("/api/structure/zones/:id/move", post(crate::structure::routes::move_zone))
        .route("/api/structure/unplaced", get(crate::structure::routes::get_unplaced))
        .route("/api/structure/sites/:id/buildings", post(crate::structure::routes::levels_removed))
        .route("/api/structure/buildings/:id", put(crate::structure::routes::levels_removed).delete(crate::structure::routes::levels_removed))
        .route("/api/structure/buildings/:id/floors", post(crate::structure::routes::levels_removed))
        .route("/api/structure/buildings/:id/move", post(crate::structure::routes::levels_removed))
        .route("/api/structure/floors/:id", put(crate::structure::routes::levels_removed).delete(crate::structure::routes::levels_removed))
        .route("/api/structure/floors/:id/zones", post(crate::structure::routes::levels_removed))
        .route("/api/structure/floors/:id/move", post(crate::structure::routes::levels_removed))
        // structure kits (session 10): ready-made rooms with building/floor labels, preview then apply (Admin)
        .route("/api/structure/kits", get(crate::structure_kit::routes::list_kits))
        .route("/api/structure/kits/:id/preview", post(crate::structure_kit::routes::preview_kit))
        .route("/api/structure/kits/:id/apply", post(crate::structure_kit::routes::apply_kit))
        // endpoint agents (session 8): Admin enrolment and revocation; agent routes use the agent token
        .route("/api/endpoint/settings", get(crate::endpoint_agents::get_settings).put(crate::endpoint_agents::put_settings))
        .route("/api/endpoint/agents", get(crate::endpoint_agents::list_agents))
        .route("/api/endpoint/agents/enrolment-codes", post(crate::endpoint_agents::create_code))
        .route("/api/endpoint/agents/:id/revoke", post(crate::endpoint_agents::revoke))
        .route("/api/endpoint/agents/:id", delete(crate::endpoint_agents::delete_agent))
        // agent groups: Admin changes; a group may add file-integrity paths to its members
        .route("/api/endpoint/groups", get(crate::endpoint_groups::list_groups).post(crate::endpoint_groups::create_group))
        .route("/api/endpoint/groups/:id", put(crate::endpoint_groups::update_group).delete(crate::endpoint_groups::delete_group))
        .route("/api/endpoint/agents/:id/group", put(crate::endpoint_groups::set_agent_group))
        // agent active response (0.3.4): the last state an agent reported and its blocks; Admin only
        .route("/api/endpoint/agents/:id/response", get(crate::endpoint_response::get_response))
        .route("/api/endpoint/agents/:id/response/blocks", post(crate::endpoint_response::add_manual_block))
        .route("/api/endpoint/agents/:id/response/blocks/:block_id", delete(crate::endpoint_response::delete_manual_block))
        .route("/api/endpoint/response-state", post(crate::endpoint_response::post_state).layer(DefaultBodyLimit::max(crate::endpoint_response::STATE_BODY_MAX)))
        .route("/api/endpoint/enrol", post(crate::endpoint_agents::enrol))
        // one-command agent install (session 20d): scripts and packages, public while the agents are on
        .route("/api/endpoint/install/:script", get(crate::agent_install::script))
        .route("/api/endpoint/install/package/:platform", get(crate::agent_install::package))
        .route("/api/endpoint/install/package/:platform/sha256", get(crate::agent_install::package_sha256))
        .route("/api/endpoint/agents/install-packages", get(crate::agent_install::packages))
        // "Server on the internet" (session 20a-net A): WireGuard tunnel to a rented server (Admin)
        .route("/api/endpoint/server-tunnel", get(crate::server_tunnel::list).post(crate::server_tunnel::create))
        .route("/api/endpoint/server-tunnel/:id", delete(crate::server_tunnel::delete))
        .route("/api/endpoint/heartbeat", post(crate::endpoint_agents::heartbeat))
        // inventory, status and security posture (session 13b): agent-token ingest, Read-level details
        .route("/api/endpoint/inventory", post(crate::endpoint_inventory::post_inventory).layer(DefaultBodyLimit::max(crate::endpoint_inventory::BODY_LIMIT)))
        .route("/api/endpoint/status", post(crate::endpoint_inventory::post_status).layer(DefaultBodyLimit::max(crate::endpoint_inventory::BODY_LIMIT)))
        .route("/api/endpoint/posture", post(crate::endpoint_inventory::post_posture).layer(DefaultBodyLimit::max(crate::endpoint_inventory::BODY_LIMIT)))
        // listening ports, connections and security updates of an agent (session 19f)
        .route("/api/endpoint/network", post(crate::host_inventory::agent::post_network).layer(DefaultBodyLimit::max(crate::host_inventory::agent::BODY_LIMIT)))
        .route("/api/endpoint/agents/:id/inventory", get(crate::endpoint_inventory::get_inventory))
        .route("/api/endpoint/agents/:id/status", get(crate::endpoint_inventory::get_status))
        .route("/api/endpoint/agents/:id/posture", get(crate::endpoint_inventory::get_posture))
        // logs, FIM and the Wazuh connector (session 8); agent pushes use the agent token
        .route("/api/logs/status", get(crate::log_collector::routes::status))
        .route("/api/logs/events", get(crate::log_collector::routes::events))
        .route("/api/logs/settings", get(crate::log_collector::routes::get_settings).put(crate::log_collector::routes::put_settings))
        .route("/api/logs/fim/agents", get(crate::log_collector::routes::fim_agents))
        .route("/api/logs/fim/agents/:id/paths", put(crate::log_collector::routes::put_fim_paths))
        .route("/api/logs/fim/agents/:id/reset-baseline", post(crate::log_collector::routes::reset_baseline))
        .route("/api/logs/wazuh", get(crate::log_collector::routes::get_wazuh).put(crate::log_collector::routes::put_wazuh))
        .route("/api/logs/wazuh/test", post(crate::log_collector::routes::test_wazuh))
        .route("/api/endpoint/logs", post(crate::log_collector::ingest::post_logs).layer(DefaultBodyLimit::max(crate::log_collector::ingest::BODY_LIMIT)))
        .route("/api/endpoint/fim", post(crate::log_collector::ingest::post_fim).layer(DefaultBodyLimit::max(crate::log_collector::ingest::BODY_LIMIT)))
        .route("/api/endpoint/fim-paths", get(crate::log_collector::ingest::fim_paths))
        .route("/api/endpoint/rules", get(crate::endpoint_rules::rules))
        .route("/api/endpoint/scan-results", post(crate::endpoint_rules::scan_results))
        .route("/api/endpoint/signing-key", get(crate::endpoint_rules::signing_key))
        .route("/api/endpoint/scan-hits", get(crate::endpoint_rules::list_hits))
        // Windows PCs without agent (session 8): WinRM over HTTPS, fixed read-only commands + Defender scan
        .route("/api/winrm/settings", get(crate::winrm::routes::get_settings).put(crate::winrm::routes::put_settings))
        .route("/api/winrm/hosts", get(crate::winrm::routes::list_hosts).post(crate::winrm::routes::create_host))
        .route("/api/winrm/hosts/:id", put(crate::winrm::routes::update_host).delete(crate::winrm::routes::delete_host))
        .route("/api/winrm/hosts/:id/check", post(crate::winrm::routes::check_now))
        .route("/api/winrm/hosts/:id/scan", post(crate::winrm::routes::scan))
        // "Prepare a PC" (session 20a-ssh): the address for -OmniaServer and the two scripts, Admin only
        .route("/api/winrm/prepare", get(crate::winrm::routes::prepare_info))
        .route("/api/winrm/prepare/setup_winrm_https.ps1", get(crate::winrm::routes::setup_script))
        .route("/api/winrm/prepare/undo_winrm_https.ps1", get(crate::winrm::routes::undo_script))
        // session 20b-srv B: forget a remote server node, the overview of every server
        .route("/api/server/nodes/:id", delete(monitor::delete_node))
        // per-server tokens of the Python server agent (T-013): Admin
        .route("/api/server/agent-tokens", get(crate::server_agent_tokens::list).post(crate::server_agent_tokens::create))
        .route("/api/server/agent-tokens/:id", delete(crate::server_agent_tokens::revoke))
        .route("/api/servers/overview", get(crate::servers_overview::overview))
        // server details of an Omnia agent: load, throughput, partitions, disk-full forecast (session 20b-srv C)
        .route("/api/endpoint/agents/:id/details", get(crate::endpoint_server_details::get_details))
        // central agent configuration, token renewal, uninstall at next contact (session 20b-conn B)
        .route("/api/endpoint/agents/config", get(crate::endpoint_agent_config::get_global).put(crate::endpoint_agent_config::put_global))
        .route("/api/endpoint/agents/:id/config", get(crate::endpoint_agent_config::get_agent).put(crate::endpoint_agent_config::put_agent))
        .route("/api/endpoint/agents/:id/renew-token", post(crate::endpoint_agent_config::renew_token))
        .route("/api/endpoint/agents/:id/uninstall", post(crate::endpoint_agent_config::request_uninstall))
        .route("/api/endpoint/config", get(crate::endpoint_agent_config::agent_config))
        .route("/api/endpoint/config/uninstalled", post(crate::endpoint_agent_config::agent_uninstalled))
        // server history, thresholds and uptime (session 20b-srv A): reads Read, writes Admin
        .route("/api/servers/thresholds", get(crate::server_history::routes::get_default_thresholds).put(crate::server_history::routes::put_default_thresholds))
        .route("/api/servers/:source/:id/thresholds", get(crate::server_history::routes::get_thresholds).put(crate::server_history::routes::put_thresholds).delete(crate::server_history::routes::delete_thresholds))
        .route("/api/servers/:source/:id/history", get(crate::server_history::routes::history))
        .route("/api/servers/:source/:id/uptime", get(crate::server_history::routes::uptime))
        // services found on every server with the proposed checks (session 20b-conn D): Operational
        .route("/api/servers/services", get(crate::service_discovery::all_services))
        // agent updates from Omnia (session 20b-conn C): agent check with its token, the rest Admin
        .route("/api/endpoint/update", post(crate::agent_update::check))
        .route("/api/endpoint/agents/updates", get(crate::agent_update::overview))
        .route("/api/endpoint/agents/updates/settings", put(crate::agent_update::put_settings))
        .route("/api/endpoint/agents/:id/update", post(crate::agent_update::request_update))
        .route("/api/endpoint/agents/:id/update-history", get(crate::agent_update::history))
        // the scan routes wait for the lawful-use confirmation (session 20a), after the access check
        .layer(from_fn_with_state(ctx.clone(), crate::scan_terms::gate))
        // who makes the request, for the audit chain (inside the access check, which knows the session)
        .layer(axum::middleware::from_fn(crate::audit_chain::request_scope))
        .layer(axum::middleware::from_fn(crate::validation::scope_content_type))
        .layer(from_fn_with_state(ctx.clone(), firewall::require_access))
        // writes from another site's page and form bodies are refused before the session check (B2)
        .layer(from_fn_with_state(ctx.clone(), crate::csrf::guard))
        .layer(cors(&ctx.settings))
        .layer(axum::middleware::from_fn(crate::gzip::vary_origin))
        .layer(axum::middleware::from_fn(crate::gzip::compress))
        .layer(from_fn_with_state(ctx.clone(), firewall::request_guard));
    // Python's HTTP middleware never sees WebSocket handshakes
    let realtime = Router::new().route("/ws/it-assets", get(realtime::ws_it_assets));
    let fallback = crate::static_files::fallback(ctx.clone());
    // a banned address is refused everything, the static pages and the WebSocket included
    let ban_guard = from_fn_with_state(ctx.clone(), crate::login_defense::ban_guard);
    // the per-IP request limit runs first, before the WAF and the session check (session 19k)
    let limiter = crate::rate_limit::RateLimiter::new(ctx.pool.clone(), ctx.settings.lite);
    let app = api
        .merge(realtime)
        .layer(axum::Extension(limiter.clone()))
        .with_state(ctx)
        .fallback_service(fallback)
        .layer(from_fn_with_state(limiter, crate::rate_limit::limit));
    // normalised before routing: a layer added with `Router::layer` would run after the
    // route is chosen (see path_normalize.rs)
    let app = tower::Layer::layer(&axum::middleware::map_request(crate::path_normalize::normalize_request), app);
    Router::new().fallback_service(tower::Layer::layer(&ban_guard, app))
}
