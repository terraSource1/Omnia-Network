// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Employee-monitoring notice (session 20a): an endpoint agent on a PC or the
// server agent collects data about the people who use the machine. Before the install command or
// the download is shown, an Admin confirms having checked the local rules (Italy: art. 4 Statuto
// dei lavoratori; Germany: works council, §87 BetrVG; elsewhere local law). The server keeps the
// confirmation once per installation and agent kind (GET/POST /api/privacy/monitoring-notice) and
// records it in the audit chain. Someone who cannot record it (not an Admin) sees the notice each time.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const API = '/api/privacy/monitoring-notice';
    // the agent kinds of backend/src/privacy/notice.rs and the message of each
    const MESSAGE_KEYS = { endpoint: 'privacy.notice.message_endpoint', server: 'privacy.notice.message_server' };

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    // The short line shown on the install pages
    function shortHtml() {
        return `<p class="monitoring-notice-line">${esc(t('privacy.notice.short'))}</p>`;
    }

    function detailsHtml() {
        return `<ul class="monitoring-notice-list">
                <li>${esc(t('privacy.notice.italy'))}</li>
                <li>${esc(t('privacy.notice.germany'))}</li>
                <li>${esc(t('privacy.notice.elsewhere'))}</li>
                <li>${esc(t('privacy.notice.inform'))}</li>
            </ul>`;
    }

    async function confirmedAlready(kind) {
        try {
            const state = await Omnia.api.get(API);
            return !!(state && state[kind] && state[kind].confirmed);
        } catch (e) {
            return null;
        }
    }

    // Resolves true when the command or download may be shown
    async function ensure(kind) {
        if (!Object.prototype.hasOwnProperty.call(MESSAGE_KEYS, kind)) return false;
        const known = await confirmedAlready(kind);
        if (known === true) return true;
        const ok = await window.showConfirmDialog({
            variant: 'warning',
            title: t('privacy.notice.title'),
            message: t(MESSAGE_KEYS[kind]),
            detailsHtml: detailsHtml(),
            confirmText: t('privacy.notice.confirm')
        });
        if (!ok) return false;
        // null: this user cannot read the state (not an Admin), so nothing is recorded
        if (known === false) {
            try {
                await Omnia.api.post(API, { kind });
            } catch (e) {
                if (typeof window.showToast === 'function') window.showToast(t('privacy.notice.save_error'), 'error');
                return false;
            }
        }
        return true;
    }

    Omnia.monitoringNotice = { ensure, shortHtml };
})(window);
