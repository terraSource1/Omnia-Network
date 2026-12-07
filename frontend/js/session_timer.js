// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Idle session expiry (browser side)
// The server ends a session after the idle time set in Settings. Requests the user did not cause
// (polling, auto-refresh, status checks) carry X-Omnia-Background: 1 so they do not keep it alive
// (api_client.js adds it);
// 60 s before the end a dialog offers to stay signed in. A session also ends 12 h after the login
// whatever the activity (absolute_seconds_left): near that end the dialog only says so. Without
// /api/auth/session (older backend) nothing happens.

(function() {
    const SESSION_URL = '/api/auth/session';
    const KEEPALIVE_URL = '/api/auth/session/keepalive';
    const WARNING_SECONDS = 60;
    const TICK_MS = 1000;

    let lastRefresh = Date.now();   // when a user request last moved the server's deadline
    let idleSeconds = 0;
    let deadline = null;            // local time at which the server ends the session, null = never
    let hardDeadline = null;        // local time of the absolute end (12 h after the login), null = none
    let tickTimer = null;
    let checking = false;
    let dialogOpen = false;
    let dismissed = false;          // the dialog was closed without a choice: keep counting silently

    const api = window.Omnia.api;
    // A request the user caused moved the server's deadline
    api.onUserResponse(() => {
        if (deadline !== null) resetDeadline();
    });

    function goToLogin() {
        api.expireSession();
    }

    function resetDeadline() {
        lastRefresh = Date.now();
        const idleEnd = idleSeconds > 0 ? lastRefresh + idleSeconds * 1000 : null;
        deadline = hardDeadline === null ? idleEnd : Math.min(idleEnd === null ? hardDeadline : idleEnd, hardDeadline);
        dismissed = false;
    }

    // The coming end is the absolute one: activity cannot move it
    function endsByLifetime() {
        return hardDeadline !== null && deadline !== null && deadline >= hardDeadline - TICK_MS;
    }

    function applySession(data) {
        if (data.expires_in_seconds === null || data.expires_in_seconds === undefined) {
            deadline = null;
            if (tickTimer) clearInterval(tickTimer);
            tickTimer = null;
            return;
        }
        idleSeconds = Math.max(0, Number(data.idle_minutes) || 0) * 60;
        deadline = Date.now() + Math.max(0, Number(data.expires_in_seconds) || 0) * 1000;
        const absolute = Number(data.absolute_seconds_left);
        hardDeadline = Number.isFinite(absolute) ? Date.now() + Math.max(0, absolute) * 1000 : null;
        if (data.expires_in_seconds > WARNING_SECONDS) dismissed = false;
        if (!tickTimer) tickTimer = setInterval(tick, TICK_MS);
    }

    // Reads (GET, never counts as activity) or extends (POST keepalive) the session.
    // Returns the body, or null when the endpoint is missing or unreachable.
    async function callSession(keepalive) {
        try {
            const res = keepalive
                ? await api.raw(KEEPALIVE_URL, { method: 'POST', cache: 'no-store', background: false })
                : await api.raw(SESSION_URL, { cache: 'no-store', background: true });
            // an expired session already went back to the login page (api_client.js)
            if (res.status === 401 && res.headers.get('X-Omnia-Session') === 'expired') return null;
            if (!res.ok) return null;
            const data = await res.json();
            if (keepalive) lastRefresh = Date.now();
            return data && typeof data === 'object' ? data : null;
        } catch (e) {
            return null;
        }
    }

    function secondsLeft() {
        return Math.max(0, Math.ceil((deadline - Date.now()) / 1000));
    }

    async function tick() {
        if (deadline === null || checking || api.isRedirecting()) return;
        const remaining = secondsLeft();
        if (dialogOpen) updateDialog();
        if (remaining > WARNING_SECONDS || (remaining > 0 && (dialogOpen || dismissed))) return;

        checking = true;
        try {
            if (remaining > 0) {
                // Input here that sent no request (typing a long form) is activity too; otherwise
                // re-read, as another tab may have kept the session alive
                const data = await callSession(api.lastInteraction() > lastRefresh);
                if (data) applySession(data);
                if (deadline !== null && !api.isRedirecting() && secondsLeft() <= WARNING_SECONDS) openDialog();
                return;
            }
            const data = await callSession(false);
            if (data && (data.expires_in_seconds === null || data.expires_in_seconds > 0)) {
                closeDialog();
                applySession(data);
            } else {
                goToLogin();
            }
        } finally {
            checking = false;
        }
    }

    function dialogMessage() {
        const key = endsByLifetime() ? 'session.expiry.lifetime_message' : 'session.expiry.message';
        return t(key, { seconds: secondsLeft() });
    }

    // The dialog escapes the message once; the countdown then rewrites it as plain text
    function updateDialog() {
        const text = document.querySelector('#omnia-confirm-dialog-box p');
        if (text) text.textContent = dialogMessage();
    }

    function openDialog() {
        if (dialogOpen || typeof window.showConfirmDialog !== 'function') return;
        dialogOpen = true;
        let signOut = false;
        const lifetime = endsByLifetime();
        const choice = window.showConfirmDialog({
            title: t('session.expiry.title'),
            message: dialogMessage(),
            confirmText: lifetime ? t('session.expiry.sign_in_again') : t('session.expiry.stay_signed_in'),
            cancelText: lifetime ? t('session.expiry.later') : t('session.expiry.sign_out'),
            variant: 'warning',
            icon: '⏳'
        });
        // The dialog resolves false for Cancel, Escape and a backdrop click alike: only the button signs out
        const cancelBtn = document.getElementById('omnia-confirm-cancel-btn');
        if (cancelBtn) cancelBtn.addEventListener('click', () => { signOut = true; });
        choice.then(async stay => {
            const closedByUser = dialogOpen;
            dialogOpen = false;
            if (signOut && !lifetime) {
                if (typeof window.logout === 'function') window.logout();
            } else if (stay && lifetime) {
                // the session cannot be extended: sign in again now, at a moment the user chose
                if (typeof window.logout === 'function') window.logout();
            } else if (stay) {
                const data = await callSession(true);
                if (data) applySession(data);
            } else if (closedByUser) {
                dismissed = true;
            }
        });
    }

    function closeDialog() {
        if (!dialogOpen) return;
        dialogOpen = false;
        document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }));
    }

    if (localStorage.getItem('omnia_user')) {
        callSession(false).then(data => { if (data) applySession(data); });
    }
})();
