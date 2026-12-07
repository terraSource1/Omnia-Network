// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Navigation: Topbar Menus, User Info & Sidebar Pill Dock
// Architecture: Modular Javascript Architecture (<= 500 lines per module)
Omnia.nav = Omnia.nav || {};

// Topbar Desktop Menus Handlers
window.toggleTopbarMenu = function(menuKey, event) {
    if (event) {
        event.stopPropagation();
        event.preventDefault();
    }
    const allPanes = document.querySelectorAll('.menu-dropdown-pane');
    const allBtns = document.querySelectorAll('.menu-bar-btn');
    const targetPane = document.getElementById(`menu-dropdown-${menuKey}`);
    const targetBtn = document.getElementById(`menu-${menuKey}-btn`);
    const isAlreadyOpen = targetPane && targetPane.classList.contains('show');
    
    allPanes.forEach(pane => pane.classList.remove('show'));
    allBtns.forEach(btn => {
        btn.classList.remove('active');
        btn.setAttribute('aria-expanded', 'false');
    });

    if (!isAlreadyOpen && targetPane) {
        targetPane.classList.add('show');
        if (targetBtn) {
            targetBtn.classList.add('active');
            targetBtn.setAttribute('aria-expanded', 'true');
        }
    }
};

// Topbar User Info & Notifications
window.updateTopbarUserInfo = function() {
    const user = (typeof currentUser !== 'undefined' && currentUser) || (typeof localStorage !== 'undefined' && JSON.parse(localStorage.getItem('omnia_user') || 'null'));
    const defaultUser = t('user_label_default');
    const displayName = (user && (user.username || user.name)) || defaultUser;
    const names = displayName.split(' ');
    let initials = names.map(n => n[0]).join('').substring(0, 2).toUpperCase() || 'U';

    const topAvatar = document.getElementById('topbar-avatar-circle');
    if (topAvatar) topAvatar.innerText = initials;

    const topUsername = document.getElementById('dropdown-top-username');
    if (topUsername) topUsername.innerText = displayName;

    const dropAvatar = document.getElementById('dropdown-avatar-circle');
    if (dropAvatar) dropAvatar.innerText = initials;

    const dropName = document.getElementById('dropdown-username');
    if (dropName) dropName.innerText = displayName;

    const dropRole = document.getElementById('dropdown-user-role');
    if (dropRole) {
        const role = (user && user.role) || 'Administrator';
        dropRole.innerText = window.Omnia && Omnia.settings && Omnia.settings.roleName ? Omnia.settings.roleName(role) : role;
    }

    const dropSede = document.getElementById('dropdown-user-sede');
    if (dropSede) {
        const defaultHq = t('location_headquarters');
        const loc = (user && (user.assigned_location || user.scope)) || defaultHq;
        dropSede.innerText = `📍 ${loc}`;
    }
};

// Toggle between Floating Pill Dock and Classic Sidebar
Omnia.nav.updateSidebarToggleUI = function() {
    const toggleBtn = document.getElementById('sidebar-dock-mode-toggle');
    const sidebar = document.getElementById('main-sidebar');
    if (!toggleBtn || !sidebar) return;


    const isPill = sidebar.classList.contains('omnia-pill-dock');

    let tooltip = '';
    let btnLabel = '';

    if (isPill) {
        tooltip = t('nav.topbar.switch_expanded_sidebar');
        btnLabel = '';
    } else {
        tooltip = t('nav.topbar.switch_floating_pill_dock');
        btnLabel = t('nav.topbar.pill_dock');
    }

    toggleBtn.setAttribute('title', tooltip);
    toggleBtn.setAttribute('aria-label', tooltip);
    toggleBtn.setAttribute('data-clean-title', tooltip);
    const labelSpan = toggleBtn.querySelector('.dock-toggle-label');
    if (labelSpan) {
        labelSpan.textContent = btnLabel;
    }
};

window.toggleSidebarPillDock = function() {
    const sidebar = document.getElementById('main-sidebar');
    const container = document.querySelector('.app-container');
    if (!sidebar) return;


    const isPill = sidebar.classList.contains('omnia-pill-dock');

    if (isPill) {
        sidebar.classList.remove('omnia-pill-dock');
        if (container) container.classList.remove('has-pill-dock');
        localStorage.setItem('omnia_sidebar_mode', 'classic');
        if (typeof window.showToast === 'function') {
            window.showToast(t('nav.topbar.expanded_sidebar_activated'), 'info');
        }
    } else {
        sidebar.classList.add('omnia-pill-dock');
        if (container) container.classList.add('has-pill-dock');
        localStorage.setItem('omnia_sidebar_mode', 'pill');
        if (typeof window.showToast === 'function') {
            window.showToast(t('nav.topbar.floating_dock_activated'), 'info');
        }
    }
    Omnia.nav.updateSidebarToggleUI();
    if (typeof setupPillDockTooltips === 'function') setupPillDockTooltips();
};

Omnia.nav.applySidebarPillDockMode = function() {
    const saved = localStorage.getItem('omnia_sidebar_mode');
    const usePill = saved !== 'classic'; // Default to floating pill dock
    const sidebar = document.getElementById('main-sidebar');
    const container = document.querySelector('.app-container');
    if (!sidebar) return;
    if (usePill) {
        sidebar.classList.add('omnia-pill-dock');
        if (container) container.classList.add('has-pill-dock');
    } else {
        sidebar.classList.remove('omnia-pill-dock');
        if (container) container.classList.remove('has-pill-dock');
    }
    Omnia.nav.updateSidebarToggleUI();
    if (typeof setupPillDockTooltips === 'function') setupPillDockTooltips();
};

// Initial setup on document load
if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', () => {
        if (typeof Omnia.nav.applySidebarPillDockMode === 'function') Omnia.nav.applySidebarPillDockMode();
    });
} else {
    if (typeof Omnia.nav.applySidebarPillDockMode === 'function') Omnia.nav.applySidebarPillDockMode();
}
