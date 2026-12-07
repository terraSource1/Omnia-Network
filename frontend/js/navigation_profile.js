// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Navigation: Clear Cache, Profile Modal & Zoom
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function() {
Omnia.nav = Omnia.nav || {};
// used only in this module
let __appZoomLevel;

window.clearSessionAndReload = function() {
    sessionStorage.clear();
    window.location.reload();
};

// Profile modal footer buttons
window.openSettingsFromProfile = function(title) {
    closeModal();
    loadView('settings', title);
};

window.logoutFromProfile = function() {
    closeModal();
    if (typeof logout === 'function') logout();
};

window.openClearCacheModal = function() {
    const modalArea = document.getElementById('modal-content-area');
    const overlay = document.getElementById('modal-overlay');
    if (!modalArea || !overlay) return;

    modalArea.innerHTML = `
        <div class="us-bb-1px-solid-ln-slate-300 us-pb-10px us-mb-14px">
            <div class="us-d-flex us-ai-center us-gap-10px">
                <div>
                    <h2 class="us-m-0 us-fs-1_25rem us-fw-700 us-c-fg-slate-900">
                        ${t('nav.profile.clear_local_cache_memory')}
                    </h2>
                    <p class="us-m-2px-0-0-0 us-c-fg-slate-500 us-fs-0_82rem">
                        ${t('nav.profile.information_about_purpose_function')}
                    </p>
                </div>
            </div>
        </div>

        <div class="us-bg-bg-slate-50 us-b-1px-solid-ln-slate-300 us-r-6px us-p-14px us-mb-16px us-fs-0_86rem us-c-fg-slate-700 us-lh-1_5">
            <div class="us-fw-700 us-c-fg-slate-900 us-mb-6px">
                💡 ${t('nav.profile.what_purpose_this_function')}
            </div>
            <p class="us-m-0-0-8px-0">
                ${t('nav.profile.browser_caches_temporary_files')}
            </p>
            <div class="us-bg-bg-emerald-50 us-bl-3px-solid-ln-emerald-500 us-p-8px-12px us-r-4px us-c-fg-emerald-800 us-fs-0_82rem us-mt-10px">
                <strong>🛡️ ${t('nav.profile.data_safe')}</strong> 
                ${t('nav.profile.hardware_inventory_floorplans_network')}
            </div>
        </div>

        <div class="us-d-flex us-jc-flex-end us-gap-8px us-bt-1px-solid-ln-slate-200 us-pt-12px">
            <button type="button" class="panel-btn" data-on-click="hideModalOverlay">
                ${t('nav.profile.cancel')}
            </button>
            <button type="button" class="btn btn-primary btn-sm" data-on-click="clearSessionAndReload">
                ${t('nav.profile.clear_cache_reload_now')}
            </button>
        </div>
    `;

    overlay.style.display = 'flex';
};

Omnia.nav.openProfileModal = function() {
    if (typeof currentUser === 'undefined' || !currentUser) return;
    const modalArea = document.getElementById('modal-content-area');
    if (!modalArea) return;
    const loginTime = localStorage.getItem('omnia_login_time') || new Date().toLocaleTimeString();
    
    const names = (currentUser.username || 'User').split(' ');
    let initials = names.map(n => n[0]).join('').substring(0, 2).toUpperCase() || 'U';

    // Admin roles reach every area whatever their list says (backend/src/areas.rs)
    const isAdminRole = ['Administrator', 'IT Manager'].includes(currentUser.role);
    const allowed = isAdminRole ? [] : (currentUser.allowed_areas || []).filter(a => (window.OMNIA_AREA_IDS || []).includes(a));
    const allAreasText = t('profile_all_areas_enabled');
    const areasHtml = allowed.length > 0 
        ? allowed.map(a => `<span class="us-bg-bg-sky-100 us-c-fg-sky-600 us-p-4px-10px us-r-6px us-fs-0_78rem us-fw-600">${escapeHTML(t('login_i18n.area.' + a))}</span>`).join(' ')
        : `<span class="us-c-fg-slate-500 us-font-style-italic us-fs-0_85rem">${allAreasText}</span>`;

    const activeConnectedText = t('profile_active_connected');
    const roleText = t('profile_assigned_role');
    const accessLevelText = t('profile_access_level');
    const globalText = t('profile_scope_global');
    const localText = t('profile_scope_local');
    const locationText = t('profile_operating_location');
    const deptText = t('profile_department');
    const allDeptsText = t('profile_all_departments');
    const enabledModulesText = t('profile_enabled_modules');
    const sessionInfoText = t('profile_session_info');
    const tokenProtectText = t('profile_token_protection');
    const settingsLabel = t('settings');
    const logoutLabel = t('logout');

    modalArea.innerHTML = `
        <div class="us-d-flex us-ai-center us-jc-space-between us-bb-1px-solid-ln-slate-200 us-pb-14px us-mb-18px">
            <div class="us-d-flex us-ai-center us-gap-14px">
                <div class="us-w-54px us-h-54px us-r-50pc us-bg-linear-gradient-135deg-bg-blue-600-bg-blue-700 us-c-fg-white us-fs-1_35rem us-fw-800 us-d-flex us-ai-center us-jc-center us-sh-0-4px-12px-rgba-37-99-235-0_3">
                    ${escapeHTML(initials)}
                </div>
                <div>
                    <h2 class="us-m-0 us-fs-1_35rem us-c-fg-slate-900">${escapeHTML(currentUser.username)}</h2>
                    <span class="us-d-inline-block us-bg-bg-green-100 us-c-fg-green-700 us-fs-0_75rem us-fw-700 us-p-2px-8px us-r-12px us-mt-3px">● ${activeConnectedText}</span>
                </div>
            </div>
            <button type="button" class="btn" data-on-click="closeModal" aria-label="${escapeHTML(t('nav.profile.close_aria'))}">✕</button>
        </div>

        <div class="us-d-flex us-fd-column us-gap-14px us-fs-0_92rem us-c-fg-slate-700">
            <div class="us-bg-bg-slate-50 us-b-1px-solid-ln-slate-200 us-r-10px us-p-14px us-d-grid us-gtc-1fr-1fr us-gap-12px">
                <div>
                    <span class="us-fs-0_73rem us-c-fg-slate-500 us-fw-700 us-tt-uppercase">${roleText}</span>
                    <div class="us-fw-700 us-c-fg-slate-800 us-fs-1rem us-mt-2px">${escapeHTML(currentUser.role || 'Utente')}</div>
                </div>
                <div>
                    <span class="us-fs-0_73rem us-c-fg-slate-500 us-fw-700 us-tt-uppercase">${accessLevelText}</span>
                    <div class="us-fw-700 us-c-fg-blue-600 us-fs-0_95rem us-mt-2px">${currentUser.scope === 'Global' ? globalText : localText}</div>
                </div>
                <div>
                    <span class="us-fs-0_73rem us-c-fg-slate-500 us-fw-700 us-tt-uppercase">${locationText}</span>
                    <div class="us-fw-600 us-c-fg-slate-800 us-mt-2px">📍 ${escapeHTML(currentUser.assigned_location || '—')}</div>
                </div>
                <div>
                    <span class="us-fs-0_73rem us-c-fg-slate-500 us-fw-700 us-tt-uppercase">${deptText}</span>
                    <div class="us-fw-600 us-c-fg-slate-800 us-mt-2px">🏢 ${(!currentUser.assigned_department || currentUser.assigned_department === 'Tutti' || currentUser.assigned_department === 'Alle') ? allDeptsText : escapeHTML(currentUser.assigned_department)}</div>
                </div>
            </div>

            <div>
                <span class="us-fs-0_75rem us-c-fg-slate-500 us-fw-700 us-tt-uppercase us-ls-0_5px">${enabledModulesText}</span>
                <div class="us-d-flex us-fwr-wrap us-gap-6px us-mt-6px">
                    ${areasHtml}
                </div>
            </div>

            <div class="us-bg-bg-amber-50 us-b-1px-solid-ln-amber-100 us-r-8px us-p-10px-12px us-fs-0_82rem us-c-fg-amber-800 us-d-flex us-ai-center us-gap-8px">
                <span>⏱️</span>
                <span>${sessionInfoText} <strong>${escapeHTML(loginTime)}</strong> • ${tokenProtectText}</span>
            </div>
        </div>

        <div class="us-d-flex us-gap-10px us-mt-22px us-bt-1px-solid-ln-slate-200 us-pt-14px">
            <button type="button" class="btn u-flex-1" data-on-click="openSettingsFromProfile" data-args="${escapeHTML(JSON.stringify(['⚙️ ' + settingsLabel]))}">${settingsLabel}</button>
            <button type="button" class="btn u-flex-1" data-on-click="logoutFromProfile">${logoutLabel}</button>
        </div>
    `;
    modalArea.style.width = '490px';
    modalArea.style.maxWidth = '92%';
    modalArea.style.padding = '24px';
    modalArea.style.background = 'var(--bg-white)';
    modalArea.style.borderRadius = '16px';
    modalArea.style.border = '1px solid var(--ln-slate-300)';
    modalArea.style.boxShadow = '0 20px 40px rgba(0,0,0,0.15)';
    document.getElementById('modal-overlay').style.display = 'flex';
};

__appZoomLevel = __appZoomLevel || 1.0;
Omnia.nav.adjustZoom = function(delta, reset = false) {
    if (reset) {
        __appZoomLevel = 1.0;
    } else {
        __appZoomLevel = Math.max(0.75, Math.min(1.4, __appZoomLevel + delta));
    }
    const appEl = document.querySelector('.app-container') || document.body;
    if (appEl) {
        appEl.style.transform = __appZoomLevel === 1.0 ? '' : `scale(${__appZoomLevel})`;
        appEl.style.transformOrigin = 'top left';
        if (__appZoomLevel !== 1.0) {
            appEl.style.width = `${100 / __appZoomLevel}%`;
            appEl.style.height = `${100 / __appZoomLevel}%`;
        } else {
            appEl.style.width = '';
            appEl.style.height = '';
        }
    }
};

})();
