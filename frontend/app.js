// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Application Orchestrator & Bootstrapper
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function() {
    // i18n.js downloads only the active language (js/locales/<lang>.json); the other modules wait for it
    const modules = [
        // First: every request goes through the API client (session expiry, refusals)
        'js/api_client.js',
        // Before core.js sends a visitor to the login page: keeps a #vuln/<kind>/<id> link (session 15)
        'js/deep_link.js',
        'js/status_helpers.js',
        // data-dyn-style -> element.style: computed styles without style attributes under the CSP (session 4n)
        'js/core_dyn_style.js',
        // previous/next bar of paged lists (session 9)
        'js/list_pager.js',
        // Then: data-on-* handlers in markup must work before any view renders
        'js/core_actions.js',
        'js/shell_actions.js',
        'js/i18n.js',
        'js/core.js',
        'js/core_dialogs.js',
        // lawful use of scans (session 20a): the dialog the API client opens on 409 scan_terms_not_accepted
        'js/scan_terms.js',
        'js/core_session.js',
        // the open page follows a go-live: "Omnia has been updated" bar and the guarded reload (session 20a-ssh)
        'js/build_watch.js',
        // "Unencrypted connection" card when the page was opened over http:// from another machine (session 20x)
        'js/plain_http_notice.js',
        'js/screen_adapter.js',
        'js/session_timer.js',
        'js/icons.js',
        // eye button of every secret field (.omnia-secret): shows what the user typed (session 20g)
        'js/components/secret_reveal.js',
        // "type your own password" before acting on an Administrator (security test 2026-11-17, B15)
        'js/components/reauth_prompt.js',
        'js/quick_tools.js',
        'js/components/power_tools_commands.js',
        'js/components/command_palette.js',
        'js/components/agent_hub_cards.js',
        'js/components/agent_hub.js',
        'js/power_tools.js',
        'js/ip_context_manager.js',
        'js/ip_context_security.js',
        // Navigation Subsystem
        'js/navigation_toolbars.js',
        'js/navigation_actions.js',
        'js/navigation_diagnostics.js',
        'js/navigation_profile.js',
        'js/honest_quarantine.js',
        'js/navigation_threats.js',
        'js/navigation_notifications.js',
        'js/navigation_modals.js',
        'js/navigation.js',
        'js/navigation_topbar.js',
        // Views: Dashboard & Settings
        'js/views/dashboard_digest.js',
        'js/views/settings_sections.js',
        'js/views/settings_system.js',
        'js/views/settings_https.js',
        'js/views/settings_email.js',
        'js/views/settings_alert_channels.js',
        'js/views/threat_news_alerts_settings.js',
        'js/views/settings_session_timeout.js',
        'js/views/settings_automations.js',
        'js/views/settings_assignment_rules.js',
        'js/views/settings_nightly_scan.js',
        'js/views/settings_defence_watch.js',
        'js/views/settings_account_security.js',
        // Settings → My menu: the left-menu entries each user hides (session 19b)
        'js/views/settings_my_menu.js',
        'js/views/settings_appearance.js',
        // Settings → Privacy (Admin): retention, one person's export and erasure; the employee-monitoring notice of the agent installs (session 20a)
        'js/views/settings_privacy.js',
        'js/views/monitoring_notice.js',
        // User menu → Change password: every user's own password (session 19l)
        'js/views/my_password.js',
        // User menu → About Omnia: licence, version, source code; Settings → System source link (session 20a)
        'js/views/about_omnia.js',
        // Settings → Updates: signed new versions, rules and weekly cleanup (session 19)
        'js/views/updates_labels.js',
        'js/views/updates_cards.js',
        'js/views/updates_panels.js',
        'js/views/updates_restart.js',
        'js/views/updates_import_panels.js',
        'js/views/updates_import.js',
        'js/views/updates_badge.js',
        'js/views/updates_view.js',
        'js/password_policy.js',
        'js/views/settings_modals.js',
        // Settings → Users & Roles: invitations of colleagues (session 4j)
        'js/views/settings_user_invites.js',
        'js/views/settings_user_limit.js',
        'js/views/settings_warehouse_modals.js',
        // Configurazione (session 4i): groups and search, the page frame, the state on the home, sites with departments
        'js/views/settings_catalog.js',
        'js/views/settings_nav.js',
        'js/views/settings_status.js',
        'js/views/settings_sites.js',
        'js/views/settings.js',
        // Views: IT Assets Subsystem
        'js/views/it_assets.js',
        'js/views/it_assets_monitor.js',
        'js/views/it_assets_diagram.js',
        'js/views/it_assets_tables.js',
        'js/views/it_assets_modals.js',
        'js/views/it_assets_edit.js',
        // Views: Fleet Areas & Common Subsystem
        // German values stored by older versions, translated on display (session 19l)
        'js/stored_values.js',
        'js/views/fleet_areas_common.js',
        'js/views/fleet_areas_labels.js',
        // Views: Fleet Monitor Subsystem
        'js/views/fleet_monitor.js',
        'js/views/fleet_monitor_actions.js',
        'js/views/fleet_monitor_alerts.js',
        'js/views/fleet_monitor_ws.js',
        'js/views/fleet_sectors.js',
        'js/views/fleet_sectors_manage.js',
        // Places and rooms (session 4p): the Structure Monitor page, its forms, the "No room" list, the private home rooms
        'js/views/places_view.js',
        'js/views/places_edit.js',
        'js/views/places_assign.js',
        'js/views/places_home.js',
        // first-run questions: existing security tools and outbound consent (ADR 0001); also in Settings
        'js/views/neighbour_panels.js',
        'js/views/neighbour_wizard.js',
        'js/views/edition_switch.js',
        // after the first run: first steps (company) or "Your home network" (private use), session 4j
        'js/views/setup_home.js',
        // ready-made environments, the "Models" list of the places page (session 10, 4p)
        'js/views/structure_kit_wizard.js',
        // Hospital structure (session 19b): template wizard, areas and rooms, assign from a scan; sensitive networks (19e)
        'js/views/hospital_wizard.js',
        'js/views/hospital_structure.js',
        // Suggestion after a scan (session 19e): device type of the sector catalogue and a fitting department
        'js/views/sector_suggest.js',
        'js/views/sensitive_networks.js',
        'js/views/vertical_presets_wizard.js',
        'js/views/vertical_device_manager.js',
        'js/views/vertical_device_batch.js',
        'js/views/fleet_scanner.js',
        'js/views/fleet_scanner_results.js',
        'js/views/fleet_scanner_history.js',
        'js/views/scan_subnets.js',
        'js/views/fleet_scanner_export.js',
        'js/views/fleet_scanner_modals.js',
        'js/views/fleet_scanner_exceptions.js',
        // Infrastructure Subsystem (3D vendor libraries load on demand via window.ensure3DLibraries)
        'js/views/fleet_infra_data.js',
        'js/views/fleet_infra_nodes3d.js',
        'js/views/fleet_infra_3d_graph.js',
        'js/views/fleet_infra_hud.js',
        'js/views/fleet_infra_metrics.js',
        'js/views/fleet_infra_drawer.js',
        'js/views/fleet_infrastructure.js',
        'js/views/fleet_inventory.js',
        'js/views/fleet_inventory_modals.js',
        // Inventory page with its "Devices" and "Maintenance" tabs, device window tabs (session 20x C)
        'js/views/inventory_page.js',
        'js/views/inventory_device_maintenance.js',
        // "Technical card" tab of the device window: kind, grouped fields, sources, lifecycle (session 20y E)
        'js/views/asset_profile_fields.js',
        'js/views/asset_profile_card.js',
        // Smart devices (IoT) section of the hardware inventory (session 15)
        'js/views/iot_labels.js',
        'js/views/iot_devices.js',
        'js/views/iot_device_detail.js',
        'js/views/iot_settings.js',
        'js/views/iot_advice_log.js',
        // Biomedical card and manual inventory: lists, card, network cards, maintenance (session 19b B)
        'js/views/biomed_list.js',
        'js/views/biomed_card.js',
        'js/views/biomed_card_parts.js',
        // "New hardware" window: sort a discovered device into its area (session 19h)
        'js/views/hardware_triage_api.js',
        'js/views/hardware_triage_modal.js',
        // Omnia Cloud: read-only check of the company's cloud accounts (session 16b)
        'js/views/cloud_labels.js',
        'js/views/cloud_view.js',
        'js/views/cloud_accounts.js',
        'js/views/cloud_account_form.js',
        'js/views/cloud_inventory.js',
        'js/views/cloud_findings.js',
        'js/views/directory_scan.js',
        'js/views/directory_scan_actions.js',
        'js/views/malware_engine_status.js',
        // Omnia Scan → files in quarantine: list, restore, delete (session 19l)
        'js/views/file_quarantine.js',
        'js/views/maintenance_codes.js',
        'js/views/maintenance_api.js',
        'js/views/fleet_maintenance.js',
        'js/views/fleet_maintenance_modals.js',
        'js/views/maintenance_plans.js',
        'js/views/calendar_scheduler_helpers.js',
        'js/views/calendar_maintenance.js',
        'js/views/calendar_scheduler_grid.js',
        'js/views/calendar_scheduler_menu.js',
        'js/views/calendar_scheduler.js',
        'js/views/calendar_scheduler_schedule_modal.js',
        'js/views/calendar_scheduler_item_actions.js',
        'js/views/calendar_scheduler_results.js',
        'js/views/calendar_scheduler_export_doc.js',
        'js/views/calendar_scheduler_export_data.js',
        'js/views/calendar_scheduler_report.js',
        'js/views/server_monitor_widgets.js',
        'js/views/server_monitor_overview.js',
        'js/views/server_monitor_details.js',
        'js/views/server_monitor.js',
        'js/views/server_monitor_actions.js',
        'js/views/action_log_details.js',
        'js/views/action_log.js',
        'js/views/digests.js',
        // Views: SNMP monitoring (session 7)
        'js/views/snmp_view.js',
        'js/views/snmp_device_form.js',
        'js/views/snmp_panels.js',
        // Network configurations: read-only copies of switch/router/firewall configs (session 4e)
        'js/views/netconfig_view.js',
        'js/views/netconfig_form.js',
        'js/views/netconfig_history.js',
        'js/views/flows_view.js',
        'js/views/flows_settings.js',
        'js/views/ot_inventory.js',
        'js/views/ot_vulns.js',
        // Views: Metrics (free charts, triggers, service checks)
        'js/views/metrics_chart.js',
        'js/views/metrics_triggers.js',
        'js/views/metrics_checks.js',
        'js/views/metrics_view.js',
        'js/views/rogue_settings.js',
        'js/views/rogue_devices.js',
        // Views: logs, file integrity, Wazuh connector (session 8)
        'js/views/logs_settings.js',
        'js/views/fim_panel.js',
        'js/views/wazuh_settings.js',
        'js/views/logs_view.js',
        // Views: vulnerabilities and compliance evidence (session 8)
        'js/views/vuln_settings.js',
        'js/components/vuln_setup_notice.js',
        'js/views/vuln_advisories.js',
        'js/views/vuln_detail.js',
        'js/views/vuln_view.js',
        // Session 19b C: the first Web Component (<omnia-severity-badge>) and the biomedical card's vulnerabilities
        'js/components/omnia_severity_badge.js',
        'js/views/biomed_vulns.js',
        'js/views/compliance_plan.js',
        // Views: threat center, world news and attacks in progress (session 11)
        'js/views/threat_news_translate.js',
        'js/views/threat_news_detail.js',
        'js/views/threat_news_attacks.js',
        'js/views/threat_quarantine.js',
        'js/views/threat_news_sources.js',
        'js/views/threat_news_view.js',
        // Views: Omnia Shield, virtual patching (session 12)
        'js/views/shield_view.js',
        'js/views/shield_lists.js',
        'js/views/shield_proposal.js',
        'js/views/shield_packs.js',
        // Views: Agent Shield, protection for the company's own AI agents (session 14)
        'js/views/agent_shield_labels.js',
        'js/views/agent_shield_view.js',
        'js/views/agent_shield_overview.js',
        'js/views/agent_shield_inventory.js',
        'js/views/agent_shield_detail.js',
        'js/views/agent_shield_policy.js',
        'js/views/agent_shield_guard.js',
        'js/views/agent_shield_audit.js',
        // Settings → External AI agents: MCP tokens, call log, an agent's request in the action log (session 19c)
        'js/views/mcp_labels.js',
        'js/views/mcp_settings.js',
        'js/views/mcp_token_form.js',
        'js/views/mcp_calls.js',
        // Settings → Autodifesa: Omnia's own defences, bans, integrity and the audit chain (session 19k)
        'js/views/settings_self_defense_labels.js',
        'js/views/settings_self_defense.js',
        'js/views/settings_self_defense_lists.js',
        'js/views/settings_host_firewall.js',
        'js/views/settings_self_defense_audit.js',
        // Views: supplier register (session 8b)
        'js/views/suppliers_view.js',
        'js/views/suppliers_form.js',
        'js/views/compliance_view.js',
        // Settings → System: scheduled backup restore test (session 8b)
        'js/views/restore_test_panel.js',
        // Settings → System: nightly automatic backup (session 19l)
        'js/views/auto_backup_panel.js',
        // Views: NIS2 incidents, countdown and report drafts (session 8b)
        'js/views/nis2_draft.js',
        'js/views/nis2_wizard.js',
        'js/views/nis2_view.js',
        // Views: Endpoint (Omnia agents, Windows PCs over WinRM, Linux servers over SSH, server inventory used by the Server page)
        'js/views/endpoint_connect.js',
        'js/views/server_tunnel.js',
        'js/views/endpoint_agent_list.js',
        // the four numbers of the Endpoint page and the list filters (session 4m)
        'js/views/endpoint_summary.js',
        'js/views/endpoint_agents.js',
        'js/views/endpoint_agent_detail.js',
        // agent groups: the Groups panel and an agent's group choice (Admin)
        'js/views/endpoint_groups.js',
        'js/views/endpoint_response.js',
        'js/views/winrm_form.js',
        'js/views/winrm_prepare.js',
        'js/views/winrm_hosts.js',
        'js/views/host_inventory_api.js',
        'js/views/host_inventory_detail.js',
        'js/views/host_inventory_list.js',
        'js/views/ssh_host_form.js',
        'js/views/ssh_prepare.js',
        'js/views/ssh_hosts.js',
        'js/views/endpoint_view.js',
        // server details of an Omnia agent (session 20b-srv C)
        'js/views/server_agent_details.js',
        // Server page extras: certificates, port changes, logs (session 20b-srv D)
        'js/views/server_extras_view.js',
        // central agent configuration, token renewal, uninstall (session 20b-conn B)
        'js/views/agent_config_view.js',
        // Navigation Enhancements & Guided Tour
        'js/components/backup_recovery_views.js',
        'js/components/backup_recovery_actions.js',
        'js/components/backup_recovery_modal.js',
        'js/components/cable_diagnostics_modal.js',
        // installed web app: service worker and system notifications for serious alarms (session 4l)
        'js/components/desktop_alarms.js',
        'js/components/alert_channels.js',
        'js/components/spotlight_palette.js',
        'js/components/spotlight_ip_info.js',
        'js/components/interactive_tour.js',
        'js/components/crawler_modal.js',
        // the overview of every server, first page of the Server view (session 20b-srv B)
        'js/views/servers_overview.js',
        // missing updates of the Omnia agents on the server cards (session 4f)
        'js/views/server_updates_badge.js',
        // per-server tokens of the Python server agent and the "legacy token" badge (T-013)
        'js/views/server_agent_tokens.js',
        // Omnia on several monitors: windows in sync, restore, control wall (session 20b-win)
        'js/multi_window.js',
        'js/multi_wall.js',
        // Server history, uptime and thresholds of one server (session 20b-srv A)
        'js/views/server_history_view.js',
        // Services found on the servers and the proposed checks (session 20b-conn D)
        'js/views/service_discovery_view.js',
        // agent updates from Omnia (session 20b-conn C)
        'js/views/agent_updates.js',
        // Router & View Dispatcher
        'js/router.js'
    ];

    // js/boot_guard.js (index.html): module URLs tied to the server's build, the "did not load completely" bar
    const boot = (window.Omnia && window.Omnia.boot) || { readBuild: () => Promise.resolve(null), src: s => s, failed() {}, finish() {}, build: null };

    // Three.js + 3D Force Graph (~2 MB) are fetched only when a 3D view opens
    const libs3D = [
        'js/vendor/three.min.js',
        'js/vendor/three-spritetext.min.js',
        'js/vendor/3d-force-graph.min.js'
    ];
    let libs3DPromise = null;
    window.ensure3DLibraries = function() {
        if (!libs3DPromise) {
            libs3DPromise = libs3D.reduce((chain, src) => chain.then(() => new Promise((resolve, reject) => {
                const script = document.createElement('script');
                script.src = boot.src(src);
                script.onload = resolve;
                script.onerror = () => reject(new Error(`Failed to load ${src}`));
                document.head.appendChild(script);
            })), Promise.resolve()).catch(err => {
                libs3DPromise = null;
                throw err;
            });
        }
        return libs3DPromise;
    };

    window.applyBranding = async function() {
        try {
            const res = await fetch('/api/system/branding');
            if (!res.ok) return;
            const data = await res.json();
            if (data && data.branding) {
                const b = data.branding;
                if (window.Omnia && Omnia.branding && typeof Omnia.branding.applyMenuLogo === 'function') Omnia.branding.applyMenuLogo(b);
                if (b.company_name) {
                    const nameEl = document.getElementById('sidebar-company-title') || document.getElementById('sidebar-brand-name');
                    if (nameEl) nameEl.textContent = b.company_name;
                    document.title = `${b.company_name} Enterprise`;
                }
            }
        } catch (e) {
            console.debug('Branding check error:', e);
        }
    };

    window.downloadSecurityAuditPdf = function() {
        const link = document.createElement('a');
        link.href = '/api/security/report/pdf';
        link.download = `Security_Audit_Report_${new Date().toISOString().slice(0,10)}.pdf`;
        document.body.appendChild(link);
        link.click();
        document.body.removeChild(link);
    };

    // A new full backup is a change, so it is a POST; the file is then downloaded by name with a
    // plain link (streamed by the browser, never held in page memory)
    async function createAndDownloadBackup() {
        try {
            const data = await Omnia.api.post('/api/system/backup/create', { format: 'sqlite', scope: 'full' });
            const link = document.createElement('a');
            link.href = `/api/system/backup/download?filename=${encodeURIComponent(data.filename)}`;
            link.download = data.filename;
            document.body.appendChild(link);
            link.click();
            document.body.removeChild(link);
        } catch (e) {
            window.showAlertDialog({ message: t('backup.export.error', { error: e.message }), variant: 'error' });
        }
    }

    window.downloadDatabaseBackup = function() {
        return createAndDownloadBackup();
    };

    function initApp() {
        window.applyBranding();
        if (typeof checkApi === 'function') checkApi();
        
        if (typeof currentUser !== 'undefined' && currentUser) {
            const avatarEl = document.getElementById('user-avatar');
            if (avatarEl) {
                const names = currentUser.username.split(' ');
                let initials = names.map(n => n[0]).join('').substring(0, 2).toUpperCase();
                if (!initials) initials = 'A';
                avatarEl.innerText = initials;
                avatarEl.title = `${currentUser.username} (${currentUser.role})`;
            }
            
            if (typeof updateTopbarUserInfo === 'function') updateTopbarUserInfo();
            if (typeof renderTopbarIconNav === 'function') renderTopbarIconNav();
            if (typeof updateTopbarSedeSwitcher === 'function') updateTopbarSedeSwitcher();
            if (typeof renderSidebar === 'function') renderSidebar();
            else if (typeof window.renderSidebar === 'function') window.renderSidebar();
            if (typeof updateNetworkNotifications === 'function') updateNetworkNotifications();
            if (Omnia.buildWatch) Omnia.buildWatch.start(boot.build);
            if (Omnia.plainHttp) Omnia.plainHttp.mountApp(t);
            if (typeof window.initFleetWebSocket === 'function') window.initFleetWebSocket();
            setInterval(() => {
                if (typeof updateNetworkNotifications === 'function') updateNetworkNotifications();
            }, 25000);
            let targetView = 'monitor-struttura';
            let targetTitle = t('nav_area_monitor_struttura_title');
            try {
                if (typeof sessionStorage !== 'undefined') {
                    const savedView = sessionStorage.getItem('omnia_active_view');
                    const savedTitle = sessionStorage.getItem('omnia_active_title');
                    // only the view of this same sign-in: another user (or a new sign-in) starts on the home
                    const sameLogin = sessionStorage.getItem('omnia_active_view_login') === (localStorage.getItem('omnia_login_timestamp') || '');
                    if (savedView && sameLogin) {
                        targetView = savedView;
                        if (savedTitle) targetTitle = savedTitle;
                    }
                }
            } catch(e) {}
            // a link from an advice message (#vuln/<kind>/<id>), kept across the login
            const deepLink = Omnia.deepLink ? Omnia.deepLink.take() : null;
            if (deepLink) Omnia.deepLink.open(deepLink);
            else if (typeof loadView === 'function') loadView(targetView, targetTitle);
        } else {
            // Unconditionally render sidebar and topbar for guest/auto-auth session
            if (typeof renderSidebar === 'function') renderSidebar();
            else if (typeof window.renderSidebar === 'function') window.renderSidebar();
            if (typeof loadView === 'function') loadView('monitor-struttura');
        }
    }

    // a module missing or an error while starting: the "did not load completely" bar (boot_guard.js)
    function startApp() {
        try {
            initApp();
        } catch (e) {
            console.error('Omnia did not start:', e);
            boot.failed('initApp');
        }
        boot.finish();
    }

    function loadModule(idx) {
        if (idx >= modules.length) {
            // settings.js redefines the language switch without the reload that i18n.js needs
            window.changeLanguage = window.changeSystemLanguage = window.omniaChangeLanguage;
            if (document.readyState === 'loading') {
                document.addEventListener('DOMContentLoaded', startApp);
            } else {
                startApp();
            }
            return;
        }

        const script = document.createElement('script');
        script.src = boot.src(modules[idx]);
        script.async = false;
        script.onload = () => {
            if (modules[idx] === 'js/i18n.js') window.omniaI18nReady.then(() => loadModule(idx + 1));
            else loadModule(idx + 1);
        };
        script.onerror = (e) => {
            console.error(`Failed to load module: ${modules[idx]}`, e);
            boot.failed(modules[idx]);
            loadModule(idx + 1);
        };
        document.head.appendChild(script);
    }

    // the build first: every module then comes from that one build
    boot.readBuild().then(() => loadModule(0), () => loadModule(0));
})();
