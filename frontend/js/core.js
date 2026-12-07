// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Core State & Authentication Module
// Supports both unified server on port 8000 (relative path /api) and optional local dev server (port 8080)
Omnia.nav = Omnia.nav || {};
window.escapeHTML = function(str) {
    if (str === null || str === undefined) return '';
    return String(str)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#039;');
};

// One CSV cell: quoted, inner quotes doubled, and text starting with = + - @ (or tab/CR) prefixed
// with ' so spreadsheet apps do not run it as a formula. Plain numbers are left as they are.
window.csvCell = function(value) {
    let s = (value === null || value === undefined) ? '' : String(value);
    if (/^[=+\-@\t\r]/.test(s) && !/^-?\d+(\.\d+)?$/.test(s)) s = "'" + s;
    return '"' + s.replace(/"/g, '""') + '"';
};

// Universal Dynamic DB & SQLite Status Adapter (5 Languages: IT, DE, EN, FR, ES)
function translateDbStatus(val) {
    if (!val) return '';
    const map = {
        'Connesso': 'common.db_status.connected',
        'Disconnesso': 'common.db_status.disconnected',
        'Attivo': 'common.db_status.active',
        'Inattivo': 'common.db_status.inactive',
        'Non censito': 'common.db_status.unregistered',
        'In attesa': 'common.db_status.pending',
        'Errore': 'common.db_status.error',
        'Online': 'common.db_status.online',
        'Offline': 'common.db_status.offline',
        'Operativo': 'common.db_status.operational',
        'In Manutenzione': 'common.db_status.under_maintenance',
        'Di Scorta': 'common.db_status.spare',
        'Guasto': 'common.db_status.faulty',
        'Dismesso': 'common.db_status.decommissioned',
        'Sconosciuto': 'common.db_status.unknown',
        'In Scansione': 'common.db_status.scanning',
        'Pronto': 'common.db_status.ready',
        'Risolto': 'common.db_status.resolved'
    };
    if (map[val]) {
        return t(map[val]);
    }
    const foundKey = Object.keys(map).find(k => k.toLowerCase() === String(val).toLowerCase());
    if (foundKey) {
        return t(map[foundKey]);
    }
    return val;
}
Omnia.status.translateDbStatus = translateDbStatus;

const API_URL = (window.location.protocol.startsWith('http'))
    ? ''
    : 'http://127.0.0.1:8000';

let currentCalDate = new Date();
let currentCalMonth = currentCalDate.getMonth();
let currentCalYear = currentCalDate.getFullYear();

// Check Authentication
const userStr = localStorage.getItem('omnia_user');
if (!userStr && !window.location.href.includes('login.html')) {
    window.location.href = 'login.html';
}

const currentUser = userStr ? JSON.parse(userStr) : null;
// A profile saved before session 20b-sec-fix may still hold the session token: drop it (the
// session is the HttpOnly cookie only)
if (currentUser && 'token' in currentUser) {
    delete currentUser.token;
    localStorage.setItem('omnia_user', JSON.stringify(currentUser));
}

// Graphic Performance Mode (Massima Leggerezza)
window.applyGraphicsMode = function(mode) {
    const perfMode = mode !== undefined ? mode : (localStorage.getItem('omnia_perf_mode') || 'ultra-light');
    if (perfMode === 'ultra-light') {
        document.body.classList.add('perf-mode-ultra-light');
    } else {
        document.body.classList.remove('perf-mode-ultra-light');
    }
};
if (document.body) {
    window.applyGraphicsMode();
} else {
    document.addEventListener('DOMContentLoaded', () => window.applyGraphicsMode());
}

// Element references
const statusIndicator = document.querySelector('.status-indicator');
const apiStatusText = document.getElementById('api-status');
const dbStatusText = document.getElementById('db-status');

// Function to check API connection
async function checkApi() {
    if (!statusIndicator || !apiStatusText || !dbStatusText) return;
    statusIndicator.className = 'status-indicator'; // reset
    apiStatusText.innerText = "Connessione in corso...";
    dbStatusText.innerText = "Verifica...";
    dbStatusText.className = "value";

    try {
        const data = await Omnia.api.get(`${API_URL}/api/status`);

        if (data.status === 'online') {
            statusIndicator.classList.add('online');
            apiStatusText.innerText = "Connesso all'API";
            
            if (data.database_connected) {
                dbStatusText.innerText = "Online";
                dbStatusText.classList.add('status-ok');
            } else {
                dbStatusText.innerText = "Offline";
                dbStatusText.style.color = "var(--fg-red-500)";
            }
        }
    } catch (error) {
        console.error("API Error:", error);
        statusIndicator.classList.remove('online');
        apiStatusText.innerText = "API Non Raggiungibile";
        dbStatusText.innerText = "Sconosciuto";
        dbStatusText.style.color = "var(--fg-red-500)";
    }
}

// Sede & Magazzino Isolation State
window.activeSede = localStorage.getItem('omnia_active_sede') || (typeof currentUser !== 'undefined' && currentUser ? currentUser.assigned_location : '') || '';

window.updateTopbarUserInfo = function() {
    const user = (typeof currentUser !== 'undefined' && currentUser) || (typeof localStorage !== 'undefined' && JSON.parse(localStorage.getItem('omnia_user') || 'null'));
    const defaultUser = t('user_label_default');
    const displayName = (user && (user.username || user.name)) || defaultUser;
    const names = displayName.split(' ');
    let initials = names.map(n => n[0]).join('').substring(0, 2).toUpperCase();
    if (!initials) initials = 'U';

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

    const container = document.getElementById('topbar-user-center');
    if (container) {
        const roleShown = currentUser.role && window.Omnia && Omnia.settings && Omnia.settings.roleName ? Omnia.settings.roleName(currentUser.role) : currentUser.role;
        const roleText = roleShown ? `<span class="user-pill-role">${escapeHTML(roleShown)}</span>` : '';
        container.innerHTML = `
            <div class="topbar-user-pill" title="${escapeHTML(t('common.topbar.user_title', { name: displayName, role: roleShown || 'Administrator' }))}">
                <span class="user-pill-icon">👤</span>
                <span class="user-pill-name">${escapeHTML(displayName)}</span>
                ${roleText}
            </div>
        `;
    }
};

async function updateTopbarSedeSwitcher() {
    const container = document.getElementById('topbar-sede-container');
    if (container) {
        container.style.display = 'none';
        container.innerHTML = '';
    }
    return;
}

window.switchActiveSede = function(sedeVal) {
    window.activeSede = sedeVal;
    localStorage.setItem('omnia_active_sede', sedeVal);
    updateTopbarSedeSwitcher();
    if (window.currentActiveView && typeof loadView === 'function') {
        loadView(window.currentActiveView, Omnia.nav.currentViewTitle || window.currentActiveView);
    }
};

function closeModal() {
    const overlay = document.getElementById('modal-overlay');
    if (overlay) overlay.style.display = 'none';
    const modalArea = document.getElementById('modal-content-area');
    if (modalArea) {
        modalArea.classList.remove('modal-wide');
    }
}

// Enterprise Confirmation & Alert Pop-up Modal System
if (typeof window.escapeHTML !== 'function') {
    window.escapeHTML = function(str) {
        if (!str && str !== 0) return '';
        return String(str)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;');
    };
}
