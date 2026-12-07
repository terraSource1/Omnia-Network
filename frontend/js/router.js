// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia View Dispatcher & Router (Bilingual Route & Alias Support)
Omnia.access = Omnia.access || {};
Omnia.nav = Omnia.nav || {};
async function loadView(view, titleText) {
    // a page with unsaved changes may keep the user on it (Configurazione, settings_nav.js)
    if (typeof Omnia.nav.hasUnsavedChanges === 'function' && Omnia.nav.hasUnsavedChanges()
        && !(await Omnia.nav.confirmLeave(view))) return;
    window.currentActiveView = view;
    Omnia.nav.currentViewTitle = titleText;
    try {
        if (typeof sessionStorage !== 'undefined') {
            sessionStorage.setItem('omnia_active_view', view);
            if (titleText) sessionStorage.setItem('omnia_active_title', titleText);
            // the sign-in it belongs to: after a new sign-in in this tab the app starts on the home (app.js)
            sessionStorage.setItem('omnia_active_view_login', localStorage.getItem('omnia_login_timestamp') || '');
        }
    } catch(e) {}
    
    if (typeof renderSidebar === 'function') renderSidebar();
    if (typeof renderTopbarIconNav === 'function') renderTopbarIconNav();
    if (typeof window.updateAreaToolbar === 'function') window.updateAreaToolbar(view);
    if (typeof window.updateNetworkNotifications === 'function') window.updateNetworkNotifications();

    if (!Omnia.nav.isHistoryNavigation) {
        Omnia.nav.viewHistory = Omnia.nav.viewHistory || [];
        Omnia.nav.viewHistoryIndex = Omnia.nav.viewHistoryIndex || 0;
        Omnia.nav.viewHistory = Omnia.nav.viewHistory.slice(0, Omnia.nav.viewHistoryIndex + 1);
        if (Omnia.nav.viewHistory.length === 0 || Omnia.nav.viewHistory[Omnia.nav.viewHistory.length - 1].view !== view) {
            Omnia.nav.viewHistory.push({ view: view, title: titleText });
            Omnia.nav.viewHistoryIndex++;
        }
    }
    Omnia.nav.isHistoryNavigation = false;
    const viewArea = document.querySelector('.content-view');
    if (!viewArea) return;
    // Each navigation renders into its own slot: a slow view that finishes after the user
    // has moved on writes into a detached slot instead of covering the newer view
    const content = document.createElement('div');
    viewArea.replaceChildren(content);
    
    // Access Control Check for Omnia-Network
    const openFleetViews = [
        'monitor-struttura', 'structure-monitor', 'structure',
        'registro-disconnessioni', 'disconnection-log',
        'scanner-lan', 'lan-scanner', 'scanner', 'network-scan', 'scansione-rete',
        'infrastruttura-rete', 'network-infrastructure', 'infrastructure',
        'inventario-hardware', 'hardware-inventory', 'inventory', 'it-assets', 'it-assets-all',
        'directory-scan', 'directory-scanner', 'dir-scan', 'omnia-scan',
        'manutenzione', 'maintenance', 'valutazioni', 'manutenzione-operativa',
        'calendario', 'calendar', 'pianificazione', 'agenda',
        'server', 'server-monitor', 'supervisione-server',
        'dashboard', 'settings', 'impostazioni', 'impostazioni-sistema', 'configurazioni', 'configurazione', 'configuration', 'einstellungen', 'struttura',
        'registro-azioni', 'action-log',
        'riepiloghi', 'digests',
        'snmp',
        'metriche', 'metrics',
        'dispositivi-non-autorizzati', 'rogue-devices',
        'traffico', 'flows', 'macchinari-ot', 'ot-inventory', 'dispositivi-smart', 'smart-devices', 'iot-devices',
        'registro-log', 'logs',
        'vulnerabilita', 'vulnerabilities', 'conformita', 'compliance',
        'centro-minacce', 'threat-center',
        'omnia-shield', 'shield',
        'incidenti-nis2', 'nis2',
        'endpoint', 'sicurezza-endpoint',
        'agent-shield',
        'cloud'
    ];
    // a view outside the user's areas: the server would refuse its data (areas.rs)
    if (typeof Omnia.access.canOpenView === 'function' && !Omnia.access.canOpenView(view)) {
        content.innerHTML = `
            <div class="glass-panel area-denied-panel" role="alert">
                <h2>${escapeHTML(t('login_i18n.area_denied_title'))}</h2>
                <p>${escapeHTML(t('login_i18n.area_denied_text'))}</p>
            </div>
        `;
        return;
    }
    // the other views (IT diagnostics) need the Admin level, as on the server: Administrator and
    // IT Manager (access_control.rs role_level)
    const adminLevel = typeof window.canDo === 'function' && window.canDo('admin');
    if (typeof currentUser !== 'undefined' && currentUser && !adminLevel && !openFleetViews.includes(view)) {
        content.innerHTML = `
            <div class="glass-panel us-p-40px us-ta-center us-mt-40px us-b-1px-solid-ln-red-200 us-bg-bg-red-50 us-r-12px us-sh-0-4px-6px-1px-rgba-0-0-0-0_05">
                <span class="us-fs-3_5rem">🚫</span>
                <h2 class="us-c-fg-red-600 us-mt-15px us-fs-1_5rem">${escapeHTML(t('riordino_c.role_denied.title'))}</h2>
                <p class="us-c-fg-slate-500 us-mt-10px us-fs-1rem">${escapeHTML(t('riordino_c.role_denied.text', { role: currentUser.role }))}</p>
                <div class="us-d-inline-block us-bg-bg-white us-b-1px-solid-ln-red-300 us-c-fg-red-700 us-fw-700 us-p-6px-14px us-r-6px us-m-12px-0">${escapeHTML(view)}</div>
                <p class="us-c-fg-slate-400 us-fs-0_85rem">${escapeHTML(t('riordino_c.role_denied.contact'))}</p>
                <div class="us-mt-20px">
                    <button class="btn btn-primary" data-on-click="loadView" data-args='${escapeHTML(JSON.stringify(['monitor-struttura', t('nav_area_monitor_struttura_title')]))}'>${escapeHTML(t('riordino_c.role_denied.back'))}</button>
                </div>
            </div>
        `;
        return;
    }
    
    // Loading Spinner
    content.innerHTML = `<div class="us-ta-center us-p-50px">
                            <h2 class="us-c-accent-color">${t('loading')} ${escapeHTML(titleText || '')}...</h2>
                         </div>`;

    const fn = (name) => (typeof window[name] === 'function' ? window[name] : (typeof eval !== 'undefined' && typeof window[name] !== 'undefined' ? window[name] : null));

    if (view === 'monitor-struttura' || view === 'structure-monitor' || view === 'structure' || view === 'struttura' || view === 'fleet-monitor' || view === 'fleet') {
        const r = fn('renderStructureMonitorView') || fn('renderMonitorStrutturaView') || fn('renderFleetMonitorView');
        if (r) await r(content);
    } else if (view === 'registro-disconnessioni' || view === 'disconnection-log') {
        // Disconnection log: when and how long each device lost the network
        const r = fn('renderFleetMonitorView');
        if (r) await r(content);
    } else if (view === 'dashboard') {
        // The old dashboard was removed; the Structure Monitor is the home view
        const r = fn('renderStructureMonitorView') || fn('renderMonitorStrutturaView');
        if (r) await r(content);
    } else if (view === 'scanner-lan' || view === 'lan-scanner' || view === 'scanner' || view === 'network-scan' || view === 'scansione-rete') {
        const r = fn('renderLanScannerView') || fn('renderScannerLANView');
        if (r) await r(content);
    } else if (view === 'infrastruttura-rete' || view === 'network-infrastructure' || view === 'infrastructure' || view === 'router' || view === 'network-hub') {
        const r = fn('renderNetworkInfrastructureView') || fn('renderInfrastrutturaReteView');
        if (r) await r(content);
    } else if (view === 'inventario-hardware' || view === 'hardware-inventory' || view === 'inventory' || view === 'it-assets-all' || view === 'it-assets') {
        const r = fn('renderInventarioHardwareView') || fn('renderHardwareInventoryView');
        if (r) await r(content);
    } else if (view.startsWith('it-assets-')) {
        const r = fn('renderITAssetsView');
        if (r) await r(content, view, titleText);
    } else if (view === 'directory-scan' || view === 'directory-scanner' || view === 'dir-scan' || view === 'omnia-scan') {
        const r = fn('renderDirectoryScanView');
        if (r) await r(content);
    } else if (view === 'manutenzione' || view === 'maintenance' || view === 'valutazioni' || view === 'manutenzione-operativa') {
        // maintenance is a tab of the hardware inventory (session 20x C); the old links open it
        const r = fn('renderInventarioHardwareView');
        if (r) await r(content, { tab: 'maintenance' });
    } else if (view === 'calendario' || view === 'calendar' || view === 'pianificazione' || view === 'agenda') {
        const r = fn('renderCalendarSchedulerView');
        if (r) await r(content);
    } else if (view === 'server' || view === 'server-monitor' || view === 'supervisione-server') {
        // every server first (session 20b-srv); the single-server page opens from there
        if (Omnia.serversOverview) await Omnia.serversOverview.render(content);
        else if (fn('renderServerMonitorView')) await fn('renderServerMonitorView')(content);
    } else if (view === 'settings' || view === 'impostazioni' || view === 'impostazioni-sistema' || view === 'configurazioni' || view === 'configurazione' || view === 'configuration' || view === 'einstellungen') {
        const r = fn('renderSettingsView');
        if (r) await r(content);
    } else if (view === 'registro-azioni' || view === 'action-log') {
        const r = fn('renderActionLogView');
        if (r) await r(content);
    } else if (view === 'riepiloghi' || view === 'digests') {
        const r = fn('renderDigestsView');
        if (r) await r(content);
    } else if (view === 'snmp') {
        const r = fn('renderSnmpView');
        if (r) await r(content);
    } else if (view === 'configurazioni-rete' || view === 'network-configs') {
        // Admin level only: not in openFleetViews above (every /api/netconfig/ route is Admin)
        if (Omnia.netconfig && Omnia.netconfig.view) await Omnia.netconfig.view.render(content);
    } else if (view === 'traffico' || view === 'flows') {
        const r = fn('renderFlowsView');
        if (r) await r(content);
    } else if (view === 'macchinari-ot' || view === 'ot-inventory') {
        const r = fn('renderOtInventoryView');
        if (r) await r(content);
    } else if (view === 'dispositivi-smart' || view === 'smart-devices' || view === 'iot-devices') {
        // the smart devices (IoT): part of the hardware inventory area on the server (areas.rs)
        if (Omnia.iot && Omnia.iot.devices) await Omnia.iot.devices.renderView(content);
    } else if (view === 'metriche' || view === 'metrics') {
        if (Omnia.metricsView) await Omnia.metricsView.renderView(content);
    } else if (view === 'dispositivi-non-autorizzati' || view === 'rogue-devices') {
        const r = fn('renderRogueDevicesView');
        if (r) await r(content);
    } else if (view === 'registro-log' || view === 'logs') {
        const r = fn('renderLogsView');
        if (r) await r(content);
    } else if (view === 'vulnerabilita' || view === 'vulnerabilities') {
        const r = fn('renderVulnView');
        if (r) await r(content);
    } else if (view === 'centro-minacce' || view === 'threat-center') {
        const r = fn('renderThreatNewsView');
        if (r) await r(content);
    } else if (view === 'omnia-shield' || view === 'shield') {
        const r = fn('renderShieldView');
        if (r) await r(content);
    } else if (view === 'conformita' || view === 'compliance') {
        const r = fn('renderComplianceView');
        if (r) await r(content);
    } else if (view === 'incidenti-nis2' || view === 'nis2') {
        const r = fn('renderNis2View');
        if (r) await r(content);
    } else if (view === 'cloud') {
        if (Omnia.cloud && Omnia.cloud.view) await Omnia.cloud.view.render(content);
    } else if (view === 'agent-shield') {
        if (Omnia.agentShield && Omnia.agentShield.view) await Omnia.agentShield.view.render(content);
    } else if (view === 'endpoint' || view === 'sicurezza-endpoint') {
        const r = fn('renderEndpointView');
        if (r) await r(content);
    } else {
        // Unknown views open the Structure Monitor (the home view)
        const r = fn('renderStructureMonitorView') || fn('renderMonitorStrutturaView');
        if (r) await r(content);
    }
}

window.loadView = loadView;

Omnia.nav.reloadCurrentView = function() {
    const view = window.currentActiveView || (typeof sessionStorage !== 'undefined' && sessionStorage.getItem('omnia_active_view')) || 'monitor-struttura';
    const title = Omnia.nav.currentViewTitle || (typeof sessionStorage !== 'undefined' && sessionStorage.getItem('omnia_active_title')) || '';
    if (view === 'calendario' && Omnia.calendar && typeof Omnia.calendar.refreshData === 'function') {
        Omnia.calendar.refreshData();
        if (typeof window.showToast === 'function') {
            window.showToast(t('router.toast.calendar_refreshed'), 'info');
        }
        return;
    }
    if (typeof loadView === 'function') {
        loadView(view, title);
    } else {
        location.reload();
    }
};

