// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Actions of the page shell in index.html (sidebar, topbar, menus)
// They were inline onclick code; index.html now names them with data-on-click (js/core_actions.js).

(function() {
    Omnia.crawler = Omnia.crawler || {};
    Omnia.nav = Omnia.nav || {};

    // Sidebar logo
    window.openStructureMonitorHome = function() {
        if (typeof loadView === 'function') loadView('monitor-struttura', t('nav_area_monitor_struttura_title'));
    };

    // Topbar home button
    window.openStructureMonitorFromTopbar = function() {
        loadView('monitor-struttura', t('nav_area_monitor_struttura_title'));
    };

    window.openSettingsFromSidebar = function() {
        if (typeof loadView === 'function') loadView('settings', '⚙️ ' + t('nav_area_configurazione'));
    };

    window.shellGoBack = function() {
        if (Omnia.nav.goBack) Omnia.nav.goBack();
        else history.back();
    };

    window.shellGoForward = function() {
        if (Omnia.nav.goForward) Omnia.nav.goForward();
        else history.forward();
    };

    window.shellReload = function() {
        if (Omnia.nav.reloadCurrentView) Omnia.nav.reloadCurrentView();
        else location.reload();
    };

    // Tools menu items: open the tool, then close the menus
    window.runToolsMenuItem = function(item) {
        if (item === 'crawler') {
            if (Omnia.crawler.open) Omnia.crawler.open('fingerprint');
        } else if (window.OmniaPowerTools) {
            if (item === 'agents') window.OmniaPowerTools.openAgentHubModal();
            else if (item === 'palette') window.OmniaPowerTools.openCommandPalette();
            else if (item === 'shortcuts') window.OmniaPowerTools.openShortcutsModal();
        }
        Omnia.nav.closeAllTopbarMenus();
    };

    // Profile dropdown items
    window.runProfileMenuItem = function(item) {
        if (item === 'profile') {
            Omnia.nav.openProfileModal();
            Omnia.nav.closeProfileDropdown();
        } else if (item === 'settings') {
            loadView('settings', '⚙️ ' + t('settings'));
            Omnia.nav.closeProfileDropdown();
        } else if (item === 'mymenu') {
            // reachable by every user, also without the Settings area
            Omnia.nav.closeProfileDropdown();
            if (Omnia.settings && Omnia.settings.myMenu) Omnia.settings.myMenu.openModal();
        } else if (item === 'password') {
            // every user changes their own password (session 19l)
            Omnia.nav.closeProfileDropdown();
            if (Omnia.nav.myPassword) Omnia.nav.myPassword.openModal();
        } else if (item === 'about') {
            // licence, version and source code (session 20a): every user
            Omnia.nav.closeProfileDropdown();
            if (Omnia.about) Omnia.about.openModal();
        } else if (item === 'logout') {
            Omnia.nav.closeProfileDropdown();
            if (typeof logout === 'function') logout();
        }
    };
})();
