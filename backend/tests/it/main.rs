// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// One integration-test binary for every test file that leaves process-wide state alone, so
// `cargo test` links one binary instead of one per file (disk and build time). A test file that
// calls std::env::set_var/remove_var, fake_iptables(true) or another process-wide setter (egress
// policy, trusted proxies, working folder) or reads process-wide caches (`/api/it-assets/overview`,
// the threat feed status) stays a separate binary in tests/.
// Add new test files here as `mod name;` (tests/it/name.rs).
#![allow(dead_code)]

#[path = "../common/mod.rs"]
mod common;

mod agent_install;
mod alerts_status;
mod area_access;
mod auth_hardening;
mod automation_log;
mod automation_policies;
mod autopilot_anomaly;
mod autopilot_assignment;
mod autopilot_netcheck;
mod autopilot_scan_wol;
mod autopilot_triage;
mod biomed_card;
mod biomed_vulns;
mod branding_flow;
mod cloud_aws;
mod cloud_azure_gcp;
mod configuration_table;
mod defence_watch;
mod departments_sites;
mod digest_api;
mod digest_morning;
mod digest_weekly;
mod endpoint_agent_config;
mod endpoint_agent_retire;
mod endpoint_agents;
mod endpoint_inventory;
mod endpoint_network;
mod endpoint_server_details;
mod honest_quarantine;
mod hospital_structure;
mod host_inventory_read;
mod iot_advice;
mod iot_classify;
mod iot_manual;
mod iot_medical;
mod iot_probes;
mod iot_sectors;
mod login_i18n;
mod login_theme;
mod logs_s8;
mod maintenance_anonymity;
mod maintenance_assets;
mod maintenance_plans;
mod malware_engine;
mod malware_feeds_s5;
mod mcp_protocol;
mod mcp_read;
mod mcp_read_endpoints;
mod metrics_api;
mod neutral_authors;
mod no_licensing;
mod ot_vulns;
mod pagination_s9;
mod pwa_static;
mod release_fixtures;
mod rogue_watch;
mod role_levels;
mod s20o_g2_assets_users;
mod s20o_g2_calendar;
mod s20o_g3_agents;
mod s20t_g2;
mod s20t_g3_edge;
mod s20t_g4_files;
mod s20x_b_indicators;
mod scan_alerts;
mod scan_subnets_s9;
mod scanner_exception_edit;
mod secrets_at_rest;
mod sector_templates;
mod security_pipeline;
mod security_txt;
mod self_defense_integrity;
mod sensitive_networks;
mod server_agent_tokens;
mod server_extras;
mod server_history;
mod server_msg_locales;
mod server_tunnel;
mod servers_overview;
mod service_discovery;
mod session_expiry;
mod session_timeout;
mod setup_flow;
mod setup_two_factor;
mod shield_candidates;
mod shield_recorded_only;
mod shield_verify;
mod snmp_api;
mod static_cache;
mod structure_hierarchy;
mod structure_moves;
mod suppliers_s8b;
mod threat_details_msg;
mod threat_news_match;
mod two_factor;
mod user_invites;
mod user_menu;
mod vuln_notices;
mod winrm_fake;
mod winrm_prepare;
