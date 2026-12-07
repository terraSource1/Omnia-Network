// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Navigation Modals, Toasts & Profile Dropdown
// Architecture: Modular Javascript Architecture (<= 500 lines per module)
Omnia.nav = Omnia.nav || {};


window.toggleProfileDropdown = function(event) {
    if (event) {
        event.stopPropagation();
        event.preventDefault();
    }
    const dropdown = document.getElementById('topbar-profile-dropdown');
    if (!dropdown) return;
    const isShown = dropdown.style.display === 'block';
    dropdown.style.display = isShown ? 'none' : 'block';
};

Omnia.nav.closeProfileDropdown = function() {
    const dropdown = document.getElementById('topbar-profile-dropdown');
    if (dropdown) dropdown.style.display = 'none';
};

// Global click outside to dismiss topbar dropdowns
document.addEventListener('click', (e) => {
    if (!e.target.closest('.menu-item-dropdown') && !e.target.closest('.menu-dropdown-pane') && !e.target.closest('.topbar-item-has-menu')) {
        if (typeof Omnia.nav.closeAllTopbarMenus === 'function') {
            Omnia.nav.closeAllTopbarMenus();
        } else {
            document.querySelectorAll('.menu-dropdown-pane').forEach(p => p.classList.remove('show'));
        }
    }
    if (!e.target.closest('#topbar-profile-dropdown') && !e.target.closest('#user-avatar-btn') && !e.target.closest('.topbar-user-profile') && !e.target.closest('#topbar-profile-btn')) {
        Omnia.nav.closeProfileDropdown();
    }
});

// History Navigation Logic
Omnia.nav.viewHistory = [];
Omnia.nav.viewHistoryIndex = -1;
Omnia.nav.isHistoryNavigation = false;

Omnia.nav.goBack = function() {
    if (Omnia.nav.viewHistoryIndex > 0) {
        Omnia.nav.viewHistoryIndex--;
        const v = Omnia.nav.viewHistory[Omnia.nav.viewHistoryIndex];
        Omnia.nav.isHistoryNavigation = true;
        if (typeof loadView === 'function') loadView(v.view, v.title);
    }
};

Omnia.nav.goForward = function() {
    if (Omnia.nav.viewHistoryIndex < Omnia.nav.viewHistory.length - 1) {
        Omnia.nav.viewHistoryIndex++;
        const v = Omnia.nav.viewHistory[Omnia.nav.viewHistoryIndex];
        Omnia.nav.isHistoryNavigation = true;
        if (typeof loadView === 'function') loadView(v.view, v.title);
    }
};

// ==========================================
// Omnia Toast Notification Engine (Zero Native Alerts)
// ==========================================
window.showToast = function(message, type = 'info', duration = 3500) {
    if (!message) return;
    let container = document.getElementById('omnia-toast-container');
    if (!container) {
        container = document.createElement('div');
        container.id = 'omnia-toast-container';
        container.style.cssText = 'position: fixed; bottom: 24px; right: 24px; z-index: 999999; display: flex; flex-direction: column; gap: 8px; pointer-events: none; max-width: 420px; width: calc(100vw - 32px);';
        document.body.appendChild(container);
    }

    const toast = document.createElement('div');
    toast.className = 'omnia-system-toast';
    toast.style.cssText = `
        pointer-events: auto;
        display: flex;
        align-items: center;
        gap: 12px;
        padding: 12px 18px;
        border-radius: 8px;
        font-family: inherit;
        font-size: 0.88rem;
        box-shadow: 0 10px 25px -5px rgba(0, 0, 0, 0.15), 0 0 1px 1px rgba(0,0,0,0.05);
        opacity: 0;
        transform: translateY(12px) scale(0.97);
        transition: all 0.25s cubic-bezier(0.16, 1, 0.3, 1);
        cursor: pointer;
    `;

    let icon = 'ℹ️';
    let bg = 'var(--bg-white)';
    let border = '1px solid var(--ln-slate-300)';
    let borderLeft = '4px solid var(--ln-sky-600)';
    let color = 'var(--fg-slate-900)';

    if (type === 'success') {
        icon = '✓';
        borderLeft = '4px solid var(--ln-emerald-500)';
        bg = 'var(--bg-white)';
    } else if (type === 'error') {
        icon = '⚠️';
        borderLeft = '4px solid var(--ln-red-500)';
        bg = 'var(--bg-rose-50)';
        color = 'var(--fg-red-800)';
    } else if (type === 'warning') {
        icon = '⚡';
        borderLeft = '4px solid var(--ln-amber-500)';
        bg = 'var(--bg-amber-50)';
    }

    toast.style.background = bg;
    toast.style.border = border;
    toast.style.borderLeft = borderLeft;
    toast.style.color = color;

    toast.innerHTML = `
        <span class="us-fs-1_1rem us-lh-1 us-flex-shrink-0 us-fw-bold">${icon}</span>
        <div class="us-f-1 us-lh-1_35">${typeof escapeHTML === 'function' ? escapeHTML(message) : message}</div>
        <span class="us-fs-0_9rem us-c-fg-slate-400 us-lh-1 us-pl-4px">✕</span>
    `;

    toast.onclick = () => {
        toast.style.opacity = '0';
        toast.style.transform = 'translateY(12px) scale(0.95)';
        setTimeout(() => toast.remove(), 250);
    };

    container.appendChild(toast);
    requestAnimationFrame(() => {
        toast.style.opacity = '1';
        toast.style.transform = 'translateY(0) scale(1)';
    });

    setTimeout(() => {
        if (toast.parentElement) {
            toast.style.opacity = '0';
            toast.style.transform = 'translateY(12px) scale(0.95)';
            setTimeout(() => toast.remove(), 250);
        }
    }, duration);
};
