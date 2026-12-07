// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Core: Full Screen, Logout, Secondary Window, Offline Awareness, Branding & Role Levels
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

window.toggleFullScreen = function() {
    if (!document.fullscreenElement) {
        document.documentElement.requestFullscreen().catch(() => {});
    } else {
        if (document.exitFullscreen) document.exitFullscreen().catch(() => {});
    }
};

window.logout = function() {
    localStorage.removeItem('omnia_user');
    localStorage.removeItem('omnia_login_timestamp');
    window.location.href = 'login.html';
};

// Funzione multi-schermo: apre una seconda finestra indipendente senza interferire con la sessione
window.openSecondaryWindow = function() {
    // session 20b-win: the new window opens on this page (multi_window.js)
    if (Omnia.multiWindow) return Omnia.multiWindow.openCurrent();
    try {
        const screenW = window.screen.availWidth || 1920;
        const screenH = window.screen.availHeight || 1080;
        const width = Math.min(screenW, 1400);
        const height = Math.min(screenH, 900);
        const left = (window.screenX !== undefined ? window.screenX : 50) + 30;
        const top = (window.screenY !== undefined ? window.screenY : 50) + 30;

        const windowFeatures = `width=${width},height=${height},left=${left},top=${top},resizable=yes,scrollbars=yes,status=yes,menubar=no,toolbar=no`;
        const newWin = window.open('index.html', '_blank', windowFeatures);
        if (!newWin || newWin.closed || typeof newWin.closed === 'undefined') {
            window.open('index.html', '_blank');
        } else {
            newWin.focus();
        }
    } catch(err) {
        console.warn('Fallback apertura nuova scheda multi-schermo:', err);
        window.open('index.html', '_blank');
    }
};

// Mobile & Tablet Offline Awareness
(function() {
    Omnia.access = Omnia.access || {};
    let offlineBanner = null;

    function createBanner() {
        if (offlineBanner) return offlineBanner;
        offlineBanner = document.createElement('div');
        offlineBanner.id = 'omnia-offline-indicator';
        offlineBanner.style.cssText = 'position:fixed;bottom:16px;left:50%;transform:translateX(-50%);z-index:999999;padding:10px 18px;border-radius:30px;font-size:0.85rem;font-weight:700;display:none;align-items:center;gap:8px;box-shadow:0 8px 24px rgba(0,0,0,0.25);transition:all 0.3s ease;';
        document.body.appendChild(offlineBanner);
        return offlineBanner;
    }

    function showOfflineState() {
        const b = createBanner();
        const msg = t('common.connection.offline_reconnecting');
        b.style.display = 'flex';
        b.style.background = 'var(--bg-red-600)';
        b.style.color = 'var(--fg-white)';
        b.innerHTML = `<span>⚠️</span> <span>${msg}</span>`;
    }

    function showOnlineState() {
        const b = createBanner();
        const msg = t('common.connection.restored');
        b.style.display = 'flex';
        b.style.background = 'var(--bg-green-600)';
        b.style.color = 'var(--fg-white)';
        b.innerHTML = `<span>✓</span> <span>${msg}</span>`;
        setTimeout(() => {
            if (b) b.style.display = 'none';
        }, 3000);
        if (typeof checkApi === 'function') checkApi();
        if (typeof window.initFleetWebSocket === 'function') window.initFleetWebSocket();
    }

    window.addEventListener('offline', showOfflineState);
    window.addEventListener('online', showOnlineState);

    if (typeof navigator !== 'undefined' && !navigator.onLine) {
        window.addEventListener('DOMContentLoaded', showOfflineState);
    }
})();

// The customer logo exists only when a signed TerraSource pack installed one; without it
// the menu shows the written name only (no Omnia symbol).
Omnia.branding = Omnia.branding || {};
Omnia.branding.applyMenuLogo = function(b) {
    const img = document.getElementById('sidebar-logo-img');
    const initial = document.getElementById('sidebar-logo-initial');
    const picture = document.getElementById('sidebar-logo-picture');
    const hasLogo = !!(b && b.has_custom_logo && b.logo_url);
    if (img) {
        if (hasLogo) {
            img.src = b.logo_url;
            img.alt = String(b.company_name || '');
        } else {
            img.removeAttribute('src');
        }
        img.hidden = !hasLogo;
    }
    if (initial) initial.hidden = hasLogo;
    if (picture) picture.classList.toggle('has-custom-logo', hasLogo);
};

// Dynamic White-Label Branding System
window.applyBranding = async function() {
    try {
        const data = await Omnia.api.get('/api/system/branding');
        const b = data && data.branding;
        if (!b) return;

        const sidebarTitle = document.getElementById('sidebar-company-title');
        Omnia.branding.applyMenuLogo(b);

        if (sidebarTitle) {
            sidebarTitle.textContent = b.company_name || 'Omnia-Network';
        }
    } catch (e) {
        // Silent fail
    }
};

window.addEventListener('DOMContentLoaded', () => {
    if (typeof window.applyBranding === 'function') {
        window.applyBranding();
    }
});

// Role levels
// The server decides what each role may do (access_control::required_level in the backend);
// this part only mirrors it so views can hide what would be refused, and explains a refusal.

(function() {
    // read < operational (Worker) < management (Manager) < admin (IT Manager, Administrator)
    const LEVELS = { read: 0, operational: 1, management: 2, admin: 3 };
    const ROLE_LEVELS = { 'Worker': 1, 'Manager': 2, 'IT Manager': 3, 'Administrator': 3 };
    window.canDo = function(level) {
        const user = typeof currentUser !== 'undefined' ? currentUser : null;
        if (!user) return false;
        const needed = Object.prototype.hasOwnProperty.call(LEVELS, level) ? LEVELS[level] : LEVELS.admin;
        return (ROLE_LEVELS[user.role] || 0) >= needed;
    };
    // Write controls carry data-requires="operational|management|admin": style.css hides them below
    // that level (session 19l), so a role never sees a button the server would refuse
    const me = typeof currentUser !== 'undefined' ? currentUser : null;
    document.documentElement.dataset.omniaLevel = String(me ? (ROLE_LEVELS[me.role] || 0) : 0);
    // A refused request (HTTP 403) is explained once for every view in api_client.js
})();

// Areas
// The server refuses a route outside the user's areas (backend/src/areas.rs, 403
// `area_not_allowed`); this mirrors it so the menu hides those views and a refused view says why.
(function() {
    // used only in this module
    let canEnterArea;
    const ADMIN_ROLES = ['Administrator', 'IT Manager'];
    // the area ids user management stores; views not listed here are open to every user
    const AREA_VIEWS = {
        'monitor-struttura': ['monitor-struttura', 'structure-monitor', 'structure', 'struttura', 'fleet-monitor', 'fleet', 'dashboard'],
        'registro-disconnessioni': ['registro-disconnessioni', 'disconnection-log'],
        'scanner-lan': ['scanner-lan', 'lan-scanner', 'scanner', 'network-scan', 'scansione-rete',
            'directory-scan', 'directory-scanner', 'dir-scan', 'omnia-scan'],
        'infrastruttura-rete': ['infrastruttura-rete', 'network-infrastructure', 'infrastructure', 'router', 'network-hub',
            'server', 'server-monitor', 'supervisione-server', 'snmp', 'metriche', 'metrics',
            'dispositivi-non-autorizzati', 'rogue-devices', 'traffico', 'flows', 'macchinari-ot', 'ot-inventory',
            'vulnerabilita', 'vulnerabilities'],
        'inventario-hardware': ['inventario-hardware', 'hardware-inventory', 'inventory', 'it-assets', 'it-assets-all',
            'dispositivi-smart', 'smart-devices', 'iot-devices', 'cloud'],
        'manutenzione': ['manutenzione', 'maintenance', 'valutazioni', 'manutenzione-operativa',
            'calendario', 'calendar', 'pianificazione', 'agenda'],
        'settings': ['settings', 'impostazioni', 'impostazioni-sistema', 'configurazioni', 'configurazione', 'configuration',
            'einstellungen', 'registro-azioni', 'action-log', 'conformita', 'compliance', 'incidenti-nis2', 'nis2',
            'agent-shield', 'registro-log', 'logs']
    };
    window.OMNIA_AREA_IDS = ['monitor-struttura', 'scanner-lan', 'infrastruttura-rete', 'inventario-hardware',
        'registro-disconnessioni', 'manutenzione', 'settings'];

    Omnia.access.viewArea = function(view) {
        const v = String(view || '').toLowerCase();
        if (v.startsWith('it-assets-')) return 'inventario-hardware';
        return Object.keys(AREA_VIEWS).find(area => AREA_VIEWS[area].includes(v)) || null;
    };

    // An empty list grants every area, as on the server
    canEnterArea = function(area) {
        const user = typeof currentUser !== 'undefined' ? currentUser : null;
        if (!area || !user || ADMIN_ROLES.includes(user.role)) return true;
        const allowed = Array.isArray(user.allowed_areas) ? user.allowed_areas : [];
        return allowed.length === 0 || allowed.includes(area);
    };

    // Whether the user's scope reaches the whole network, as scope.rs: Admin-level roles and a
    // Global (or empty) scope. A Local user is refused the network-wide routes (403 scope_not_allowed).
    Omnia.access.reachesWholeNetwork = function() {
        const user = typeof currentUser !== 'undefined' ? currentUser : null;
        if (!user) return false;
        const scope = String(user.scope || '').trim().toLowerCase();
        return ADMIN_ROLES.includes(user.role) || scope === '' || scope === 'global';
    };

    Omnia.access.canOpenView = function(view) {
        return canEnterArea(Omnia.access.viewArea(view));
    };
})();

// Theme of the account (session 4n): the server's choice wins over the one kept in this browser;
// without an answer the stored one stays (boot_theme.js has already applied it).
(function() {
    Omnia.theme = Omnia.theme || {};
    Omnia.theme.syncFromServer = async function() {
        if (!Omnia.theme.set || typeof currentUser === 'undefined' || !currentUser) return;
        try {
            const data = await Omnia.api.get('/api/auth/me/theme');
            if (data && typeof data.theme === 'string') Omnia.theme.set(data.theme);
        } catch (e) { /* keeps the stored choice */ }
    };
    Omnia.theme.syncFromServer();
})();
