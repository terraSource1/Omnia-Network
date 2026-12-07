// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia updates (session 19): the small "New version" badge in the topbar, for Admins only. It makes no
// request of its own: Settings → "Updates" (updates_view.js) remembers in this browser the newer version
// its status answer reported, and the badge shows that until the page reports none or an install
// reloads the page. A security release is shown in red.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const STORAGE_KEY = 'omnia_update_badge';

    function isAdmin() {
        return typeof window.canDo === 'function' && window.canDo('admin');
    }

    function read() {
        try {
            const value = JSON.parse(window.localStorage.getItem(STORAGE_KEY) || 'null');
            return value && typeof value.version === 'string' && value.version ? value : null;
        } catch (e) {
            return null;
        }
    }

    function write(value) {
        try {
            if (value) window.localStorage.setItem(STORAGE_KEY, JSON.stringify(value));
            else window.localStorage.removeItem(STORAGE_KEY);
        } catch (e) {
            console.debug('Update badge not stored', e);
        }
    }

    function element() {
        return typeof document !== 'undefined' ? document.getElementById('topbar-update-badge') : null;
    }

    // shows or hides the badge from what this browser remembers
    function refresh() {
        const el = element();
        if (!el) return;
        const known = isAdmin() ? read() : null;
        el.hidden = !known;
        el.classList.toggle('topbar-update-badge-security', !!(known && known.security));
        if (known) el.title = t(known.security ? 'updates.badge.security_hint' : 'updates.badge.hint', { version: known.version });
    }

    // called with every status answer of the Updates tab
    function remember(status) {
        const latest = status && status.latest && typeof status.latest === 'object' ? status.latest : null;
        const newer = latest && typeof latest.version === 'string' && latest.version && latest.version !== status.version;
        write(newer ? { version: latest.version, security: latest.security === true } : null);
        refresh();
    }

    function forget() {
        write(null);
        refresh();
    }

    function open() {
        try {
            window.sessionStorage.setItem('omnia_settings_active_tab', 'updates');
        } catch (e) {
            console.debug('Settings tab not stored', e);
        }
        if (typeof window.loadView === 'function') window.loadView('settings', `⚙️ ${t('updates.tab')}`);
    }

    Omnia.updates = Omnia.updates || {};
    Omnia.updates.badge = { refresh, remember, forget, open };
    refresh();
})(window);
