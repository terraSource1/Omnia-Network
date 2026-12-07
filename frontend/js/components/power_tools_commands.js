// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Power Tools Static Commands Registry
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';
    Omnia.nav = Omnia.nav || {};

    window.OmniaPowerTools = window.OmniaPowerTools || {};

    window.OmniaPowerTools.getStaticCommands = function() {
            return [
                // Ansichten
                {
                    id: 'view-monitor',
                    category: t('power_tools.cmd.category.views'),
                    title: t('power_tools.cmd.view_monitor.title'),
                    subtitle: t('power_tools.cmd.view_monitor.subtitle'),
                    icon: '🗺️',
                    shortcut: 'Alt + 1',
                    action: () => loadView('monitor-struttura', t('nav_area_monitor_struttura_title'))
                },
                {
                    id: 'view-scanner',
                    category: t('power_tools.cmd.category.views'),
                    title: t('power_tools.cmd.view_scanner.title'),
                    subtitle: t('power_tools.cmd.view_scanner.subtitle'),
                    icon: '📡',
                    shortcut: 'Alt + 2',
                    action: () => loadView('scanner-lan', t('nav_area_scanner_lan_title'))
                },
                {
                    id: 'view-infrastructure',
                    category: t('power_tools.cmd.category.views'),
                    title: t('power_tools.cmd.view_infrastructure.title'),
                    subtitle: t('power_tools.cmd.view_infrastructure.subtitle'),
                    icon: '🖧',
                    shortcut: 'Alt + 3',
                    action: () => loadView('infrastruttura-rete', t('nav_area_infrastruttura_rete_title'))
                },
                {
                    id: 'view-inventory',
                    category: t('power_tools.cmd.category.views'),
                    title: t('power_tools.cmd.view_inventory.title'),
                    subtitle: t('power_tools.cmd.view_inventory.subtitle'),
                    icon: '📋',
                    shortcut: 'Alt + 4',
                    action: () => loadView('inventario-hardware', t('nav_area_inventario_hardware_title'))
                },
                {
                    id: 'view-maintenance',
                    category: t('power_tools.cmd.category.views'),
                    title: t('power_tools.cmd.view_maintenance.title'),
                    subtitle: t('power_tools.cmd.view_maintenance.subtitle'),
                    icon: '🔧',
                    shortcut: 'Alt + 6',
                    action: () => loadView('manutenzione', t('nav_area_manutenzione_title'))
                },
                {
                    id: 'view-calendar',
                    category: t('power_tools.cmd.category.views'),
                    title: t('power_tools.cmd.view_calendar.title'),
                    subtitle: t('power_tools.cmd.view_calendar.subtitle'),
                    icon: '📅',
                    shortcut: 'Alt + 7',
                    action: () => loadView('calendario', t('nav_area_calendario_title'))
                },
                {
                    id: 'view-server',
                    category: t('power_tools.cmd.category.views'),
                    title: t('power_tools.cmd.view_server.title'),
                    subtitle: t('power_tools.cmd.view_server.subtitle'),
                    icon: '',
                    shortcut: 'Alt + 8',
                    action: () => loadView('server', t('nav_area_server_title'))
                },
                {
                    id: 'view-settings',
                    category: t('power_tools.cmd.category.views'),
                    title: t('power_tools.cmd.view_settings.title'),
                    subtitle: t('power_tools.cmd.view_settings.subtitle'),
                    icon: '⚙️',
                    shortcut: 'Alt + 7',
                    action: () => loadView('settings', t('nav_area_configurazione_title'))
                },

                // Systemaktionen
                {
                    id: 'act-test-network',
                    category: t('power_tools.cmd.category.actions'),
                    title: t('power_tools.cmd.test_network.title'),
                    subtitle: t('power_tools.cmd.test_network.subtitle'),
                    icon: '⚡',
                    shortcut: 'Ctrl + Alt + T',
                    action: () => { if (typeof window.testNetworkConnections === 'function') window.testNetworkConnections(); }
                },
                {
                    id: 'act-agent-hub',
                    category: t('power_tools.cmd.category.actions'),
                    title: t('power_tools.cmd.agent_hub.title'),
                    subtitle: t('power_tools.cmd.agent_hub.subtitle'),
                    icon: '🤖',
                    action: () => this.openAgentHubModal()
                },
                {
                    id: 'act-nis2-report',
                    category: t('power_tools.cmd.category.actions'),
                    title: t('power_tools.cmd.nis2_report.title'),
                    subtitle: t('power_tools.cmd.nis2_report.subtitle'),
                    icon: '📝',
                    action: () => this.triggerIncidentReport()
                },
                {
                    id: 'act-cve-audit',
                    category: t('power_tools.cmd.category.actions'),
                    title: t('power_tools.cmd.cve_audit.title'),
                    subtitle: t('power_tools.cmd.cve_audit.subtitle'),
                    icon: '🛡️',
                    action: () => this.triggerCveAudit()
                },
                {
                    id: 'act-sla-probe',
                    category: t('power_tools.cmd.category.actions'),
                    title: t('power_tools.cmd.sla_probe.title'),
                    subtitle: t('power_tools.cmd.sla_probe.subtitle'),
                    icon: '⏱️',
                    action: () => this.triggerSlaProbes()
                },
                {
                    id: 'act-wifi-roaming',
                    category: t('power_tools.cmd.category.actions'),
                    title: t('power_tools.cmd.wifi_roaming.title'),
                    subtitle: t('power_tools.cmd.wifi_roaming.subtitle'),
                    icon: '📡',
                    action: () => this.triggerRoamingAnalysis()
                },
                {
                    id: 'act-backup-db',
                    category: t('power_tools.cmd.category.actions'),
                    title: t('power_tools.cmd.backup_db.title'),
                    subtitle: t('power_tools.cmd.backup_db.subtitle'),
                    icon: '💾',
                    shortcut: 'Ctrl + S',
                    action: () => { if (typeof window.downloadDatabaseBackup === 'function') window.downloadDatabaseBackup(); }
                },
                {
                    id: 'act-export-data',
                    category: t('power_tools.cmd.category.actions'),
                    title: t('power_tools.cmd.export_data.title'),
                    subtitle: t('power_tools.cmd.export_data.subtitle'),
                    icon: '📥',
                    shortcut: 'Ctrl + E',
                    action: () => { if (typeof Omnia.nav.exportCurrentAreaData === 'function') Omnia.nav.exportCurrentAreaData(); }
                },
                {
                    id: 'act-printers-config',
                    category: t('power_tools.cmd.category.actions'),
                    title: t('power_tools.cmd.printers_config.title'),
                    subtitle: t('power_tools.cmd.printers_config.subtitle'),
                    icon: '🖨️',
                    shortcut: 'Ctrl+Shift+P',
                    action: () => { if (window.OmniaQuickTools && typeof window.OmniaQuickTools.openPrinterModal === 'function') window.OmniaQuickTools.openPrinterModal(); }
                },
                {
                    id: 'act-toggle-sidebar',
                    category: t('power_tools.cmd.category.actions'),
                    title: t('power_tools.cmd.toggle_sidebar.title'),
                    subtitle: t('power_tools.cmd.toggle_sidebar.subtitle'),
                    icon: '🗂️',
                    shortcut: 'Ctrl + B',
                    action: () => { if (typeof Omnia.nav.toggleSidebarCompact === 'function') Omnia.nav.toggleSidebarCompact(); }
                },
                {
                    id: 'act-fullscreen',
                    category: t('power_tools.cmd.category.actions'),
                    title: t('power_tools.cmd.fullscreen.title'),
                    subtitle: t('power_tools.cmd.fullscreen.subtitle'),
                    icon: '🖥️',
                    shortcut: 'F11',
                    action: () => {
                        if (!document.fullscreenElement) {
                            document.documentElement.requestFullscreen().catch(() => {});
                        } else {
                            document.exitFullscreen().catch(() => {});
                        }
                    }
                },
                {
                    id: 'act-clear-cache',
                    category: t('power_tools.cmd.category.actions'),
                    title: t('power_tools.cmd.clear_cache.title'),
                    subtitle: t('power_tools.cmd.clear_cache.subtitle'),
                    icon: '🔄',
                    action: () => { if (typeof window.clearOmniaCache === 'function') window.clearOmniaCache(); else location.reload(); }
                },
                {
                    id: 'act-shortcuts',
                    category: t('power_tools.cmd.category.actions'),
                    title: t('power_tools.cmd.shortcuts.title'),
                    subtitle: t('power_tools.cmd.shortcuts.subtitle'),
                    icon: '⌨️',
                    shortcut: '?',
                    action: () => (window.OmniaPowerTools && window.OmniaPowerTools.openShortcutsModal ? window.OmniaPowerTools.openShortcutsModal() : null)
                }
            ];
        };

})(window);

