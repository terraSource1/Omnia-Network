// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Configurazione (Settings) page
// Session 4i: a summary home with the state of each group, the search box and six groups in a side
// menu (settings_nav.js, settings_catalog.js). The cards themselves come from the settings modules;
// this file puts each one in its group and starts the loaders. Role checks only hide what the server
// would refuse (window.canDo); the server stays the authority.

async function renderSettingsView(content) {
    const rawLang = (window.currentLang || (typeof localStorage !== 'undefined' && (localStorage.getItem('omnia_lang') || localStorage.getItem('omnia_language'))) || 'it').toLowerCase();
    const currentLang = ['de', 'en', 'fr', 'es', 'it'].find(l => rawLang.startsWith(l)) || 'it';

    const user = (typeof currentUser !== 'undefined' && currentUser) ? currentUser : {
        username: '',
        role: '',
        scope: '',
        assigned_location: '',
        assigned_department: ''
    };
    // warehouses are Manager work on the server; users, mail and backups need IT Manager and up
    const canManageWarehouses = window.canDo('management');
    const canManageUsers = window.canDo('admin');
    const canManageSystem = window.canDo('admin');

    let warehouses = [];
    try {
        const whData = await Omnia.api.get(`${API_URL}/api/warehouses`, { orNull: true });
        if (whData) warehouses = whData;
    } catch(e) {}

    const S = Omnia.settings;
    // a home install (first steps, Omnia.setupHome) leaves the multi-site parts out (settings_catalog.js)
    let home = false;
    try {
        if (Omnia.setupHome) { await Omnia.setupHome.load(); home = Omnia.setupHome.isPrivate(); }
    } catch (e) { /* a company install then */ }
    S.catalog.setPrivate(home);
    const sites = S.sites ? S.sites.gridHtml(warehouses) : '';
    let whOptionsHTML = '';
    warehouses.forEach(wh => {
        whOptionsHTML += `<option value="${escapeHTML(wh.city)}">📍 ${escapeHTML(wh.name || wh.city)}</option>`;
    });

    // A link from another page (an old tab name or a group) opens that place once; otherwise the home
    let savedTab = '';
    try {
        savedTab = sessionStorage.getItem('omnia_settings_active_tab') || '';
        sessionStorage.removeItem('omnia_settings_active_tab');
    } catch (e) { /* no stored place */ }
    // the Updates, External AI agents, Autodifesa and Privacy panes exist for Admins only
    const activeTab = ['updates', 'mcp', 'selfdefense', 'privacy'].includes(savedTab) && !canManageSystem ? 'warehouses' : savedTab;
    const ctx = { currentLang, user, canManageWarehouses, canManageUsers, warehouses, warehousesGridHtml: sites, whOptionsHTML, activeTab };

    const part = (fn, ...args) => (typeof fn === 'function' ? fn(...args) : '');
    // a section the catalog shows to this user (role, scope and install kind); the server still decides
    const shows = (group, id) => S.catalog.sections(group).some(s => s.id === id);
    const sec = (id, html) => S.nav.section(id, html);
    const secIn = (group, id, render) => (shows(group, id) ? sec(id, render()) : '');
    const card = (id, html) => (html ? `<div class="settings-card" id="${id}">${html}</div>` : '');
    const links = only => {
        const list = S.catalog.moduleLinks(only);
        return list.length ? `<div class="settings-card" id="${only ? 'cfg-alerts-more' : 'cfg-module-links'}"><ul class="cfg-links">${list.map(l => `
            <li class="cfg-link" id="${only ? 'cfg-alert-' : 'cfg-mod-'}${l.id}">
                <span><strong>${t('config.mod.' + l.id + '.name')}</strong><small>${t('config.mod.' + l.id + '.desc')}${l.adminOnly ? ' · ' + t('config.admin_only') : ''}</small></span>
                <button type="button" class="btn btn-sm" data-on-click="loadView" data-args="${escapeHTML(JSON.stringify([l.view, t('config.mod.' + l.id + '.name')]))}">${t('config.open')}</button>
            </li>`).join('')}</ul></div>` : '';
    };

    const groups = {
        org: secIn('org', 'sites', () => part(S.renderSettingsWarehousesTab, ctx))
            + sec('users', part(S.renderSettingsUsersTab, ctx))
            + secIn('org', 'assign', () => card('cfg-assign-card', '<div id="assignment-rules-section"></div>')),
        account: sec('profile', part(S.renderProfileCard, ctx))
            + sec('mymenu', part(S.renderSettingsMyMenuTab, ctx))
            + sec('appearance', part(S.renderAppearanceCard))
            + sec('password', part(S.renderPasswordCard))
            + sec('twofa', part(S.renderAccountSecurityCard))
            + sec('device', part(S.renderDeviceCard)),
        alerts: sec('desktop', part(S.renderDesktopAlarmsCard))
            + (canManageSystem
            ? sec('email', part(S.renderSettingsNetworkTab, ctx))
                + sec('channels', '<div id="alert-channels-ext-slot"></div>')
                + sec('news', '<div id="threat-news-alerts-slot"></div>')
            : `<p class="cfg-note">${t('config.alerts.admin_note')}</p>`)
            + sec('more', links(S.catalog.ALERT_LINKS)),
        security: (canManageSystem ? sec('twofa_policy', part(S.renderAccountSecurityAdminCard)) : '')
            + (canManageSystem ? sec('selfdefense', part(S.renderSettingsSelfDefenseTab, ctx)) : '')
            + sec('automations', part(S.renderSettingsAiTab, ctx))
            + secIn('security', 'baseline', () => part(S.renderDefenceWatchCard))
            + (canManageSystem ? sec('privacy', part(S.renderSettingsPrivacyTab, ctx)) : '')
            + (canManageSystem ? secIn('security', 'mcp', () => part(S.renderSettingsMcpTab, ctx)) : '')
            + (canManageSystem ? secIn('security', 'neighbour', () => card('cfg-neighbour-card', part(S.renderNeighbourCard))) : ''),
        system: (canManageSystem ? sec('backup', part(S.renderSettingsSystemTab, ctx)) : `<p class="cfg-note">${t('config.system.admin_note')}</p>`)
            + (canManageSystem ? sec('updates', part(S.renderSettingsUpdatesTab, ctx)) : '')
            + (canManageSystem && S.https ? sec('https', S.https.render()) : '')
            + sec('maintenance', part(S.renderMaintenanceCard) + (canManageSystem ? part(S.renderSourceUrlCard) : ''))
            + (canManageSystem ? secIn('system', 'edition', () => card('cfg-edition-card', part(S.renderEditionCard))) : ''),
        // the central configuration of the Omnia agents (views/agent_config_view.js, session 4m), then the links
        modules: secIn('modules', 'agents', () => card('cfg-agent-config-card', '<div id="cfg-agent-config-slot"></div>'))
            + sec('links', links(null))
    };

    content.innerHTML = S.nav.renderShell(groups);
    const legacy = S.catalog.LEGACY_TABS[activeTab];
    const start = legacy ? { group: legacy[0], anchor: legacy[1] }
        : (S.catalog.groupIds().includes(activeTab) ? { group: activeTab } : null);
    S.nav.mount(content.querySelector('.cfg-shell'), start);

    if (S.sites && shows('org', 'sites')) S.sites.load();
    if (S.status) S.status.load({ warehouses, user });

    if (canManageSystem && typeof window.loadBackupsList === 'function') {
        window.loadBackupsList();
    }
    // the source code link of About Omnia (session 20a)
    if (canManageSystem && Omnia.about) Omnia.about.loadSourceUrl();

    if (canManageSystem) {
        if (typeof S.loadEmailSettings === 'function') S.loadEmailSettings();
        if (window.OmniaAlertChannelsExt) window.OmniaAlertChannelsExt.load();
        if (window.OmniaThreatNewsAlerts) window.OmniaThreatNewsAlerts.load();
    }

    if (canManageUsers && typeof window.loadUsersTable === 'function') {
        window.loadUsersTable(1);
    }

    if (canManageUsers && typeof S.loadSessionTimeoutSetting === 'function') {
        S.loadSessionTimeoutSetting();
    }

    if (typeof S.loadAutomationsSetting === 'function') {
        S.loadAutomationsSetting();
    }
    if (typeof S.loadAssignmentRules === 'function' && shows('org', 'assign')) S.loadAssignmentRules();

    if (canManageSystem && Omnia.updates && Omnia.updates.view) Omnia.updates.view.mount(document.getElementById('updates-root'));
    if (canManageSystem && shows('security', 'mcp') && Omnia.mcp && Omnia.mcp.settings) Omnia.mcp.settings.mount(document.getElementById('mcp-root'));
    if (canManageSystem && Omnia.selfDefense && Omnia.selfDefense.view) Omnia.selfDefense.view.mount(document.getElementById('self-defense-root'));
    if (canManageSystem && shows('security', 'neighbour') && Omnia.neighbour) Omnia.neighbour.mountSettings(document.getElementById('neighbour-root'));
    if (canManageSystem && S.privacy) S.privacy.load();
    if (canManageSystem && S.https) S.https.load();
    if (shows('modules', 'agents') && Omnia.agentConfig) Omnia.agentConfig.mountGlobal(document.getElementById('cfg-agent-config-slot'));
    if (S.myMenu) S.myMenu.mount();

    if (window.OmniaDefenceWatch && shows('security', 'baseline')) window.OmniaDefenceWatch.load();
    if (S.accountSecurity) S.accountSecurity.load();
}


window.changeSystemLanguage = function(lang) {
    lang = (lang || 'it').toLowerCase();
    const validLang = ['de', 'en', 'fr', 'es', 'it'].find(l => lang.startsWith(l)) || 'it';
    localStorage.setItem('omnia_lang', validLang);
    localStorage.setItem('omnia_language', validLang);
    if (typeof window.saveUserLanguage === 'function') window.saveUserLanguage(validLang);
    window.currentLang = validLang;
    if (document.documentElement) {
        document.documentElement.lang = validLang;
    }
    if (typeof applyStaticTranslations === 'function') applyStaticTranslations();

    if (typeof renderSidebar === 'function') renderSidebar();
    if (typeof updateTopbarUserInfo === 'function') updateTopbarUserInfo();
    if (typeof updateTopbarSedeSwitcher === 'function') updateTopbarSedeSwitcher();
    if (typeof renderTopbarIconNav === 'function') renderTopbarIconNav();
    if (typeof window.updateAreaToolbar === 'function') {
        window.updateAreaToolbar(window.currentActiveView || 'dashboard');
    }

    // Settings drawn again in the new language stays on the group the user was looking at
    const settingsGroup = Omnia.settings && Omnia.settings.nav && document.querySelector('.cfg-shell') ? Omnia.settings.nav.current() : '';
    if (settingsGroup) {
        Omnia.settings.redraw(settingsGroup, window.currentActiveView || 'settings', window.currentActiveTitle);
        return;
    }

    // Dynamic re-render: reload whatever view is active with the new dictionary
    if (typeof loadView === 'function') {
        loadView(window.currentActiveView || 'dashboard', window.currentActiveTitle);
    } else {
        const content = document.querySelector('.content-view');
        if (content && typeof renderSettingsView === 'function') {
            renderSettingsView(content);
        }
    }
};
window.changeLanguage = window.changeSystemLanguage;

// Draws Configurazione again and stays on `group` (after a site is saved, after a language change):
// the group is stored for the new page and opened again once it is drawn
Omnia.settings.redraw = async function(group, view, title) {
    try { if (group) sessionStorage.setItem('omnia_settings_active_tab', group); } catch (e) { /* opened below */ }
    if (typeof loadView === 'function') await loadView(view || 'settings', title);
    const nav = Omnia.settings.nav;
    if (group && nav && document.querySelector('.cfg-shell') && nav.current() !== group) nav.open(group);
};

// Old tab names (links from other pages, from before session 4i) open the group that holds them
window.switchSettingsTab = function(tabName) {
    const legacy = Omnia.settings.catalog.LEGACY_TABS[tabName];
    const group = legacy ? legacy[0] : tabName;
    if (Omnia.settings.nav && document.querySelector('.cfg-shell')) {
        Omnia.settings.nav.open(group, legacy ? legacy[1] : null);
        return;
    }
    try { sessionStorage.setItem('omnia_settings_active_tab', tabName); } catch (e) { /* home then */ }
};

// Sites and departments: settings_sites.js, settings_warehouse_modals.js
// Account, backups and diagnostics: settings_system.js; e-mail: settings_email.js
// Users (content of the Users & roles section): settings_modals.js, settings_sections.js
