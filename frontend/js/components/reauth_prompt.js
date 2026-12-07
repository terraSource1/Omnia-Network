// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - "Type your own password" prompt (security test 2026-11-17, B15).
// Locking, unlocking or resetting the second factor of an Administrator needs the actor's own
// current password in the same request: the server answers 400 {detail: "current_password_required"}
// when it is missing. Callers send the request without it first and, on that answer, ask here and
// send it again with {current_password}. The field is a CSS-masked text input (class omnia-secret,
// never a password input: no browser offers to save it).
// API: Omnia.reauth = { needed(answer), ask({title, message}) -> Promise<string|null>, errorKey(answer) }
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window, document) {
    'use strict';

    const OVERLAY_ID = 'omnia-reauth-overlay';
    const FIELD_ID = 'omnia-reauth-password';

    function esc(value) {
        const escape = window.escapeHTML || ((s) => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])));
        return escape(String(value === null || value === undefined ? '' : value));
    }

    function codeOf(answer) {
        const data = answer && answer.data;
        return data && (data.code || data.detail) ? String(data.code || data.detail) : '';
    }

    // The server wants the actor's own password for this account
    function needed(answer) {
        return !!answer && answer.status === 400 && codeOf(answer) === 'current_password_required';
    }

    // The locale key of a refusal of the re-authentication, or '' for any other answer
    function errorKey(answer) {
        if (!answer) return '';
        if (answer.status === 429) return 'reauth.error.too_many';
        const code = codeOf(answer);
        if (code === 'current_password_wrong') return 'reauth.error.wrong';
        if (code === 'session_required') return 'reauth.error.session';
        if (code === 'last_admin') return 'reauth.error.last_admin';
        return '';
    }

    // Asks for the user's own password; null when cancelled
    function ask(options) {
        const opts = options || {};
        return new Promise((resolve) => {
            let overlay = document.getElementById(OVERLAY_ID);
            if (!overlay) {
                overlay = document.createElement('div');
                overlay.id = OVERLAY_ID;
                overlay.className = 'omnia-reauth-overlay';
                document.body.appendChild(overlay);
            }
            overlay.innerHTML = `
                <form id="omnia-reauth-form" class="omnia-reauth-box" role="dialog" aria-modal="true" aria-labelledby="omnia-reauth-title">
                    <h3 id="omnia-reauth-title">🔑 ${esc(opts.title || t('reauth.title'))}</h3>
                    <p>${esc(opts.message || t('reauth.message'))}</p>
                    <label for="${FIELD_ID}">${esc(t('reauth.label'))}</label>
                    <input type="text" class="omnia-secret" autocomplete="off" spellcheck="false" id="${FIELD_ID}" maxlength="128" required>
                    <div class="omnia-reauth-actions">
                        <button type="button" id="omnia-reauth-cancel" class="btn omnia-reauth-cancel">${esc(t('reauth.cancel'))}</button>
                        <button type="submit" class="btn omnia-reauth-confirm">${esc(t('reauth.confirm'))}</button>
                    </div>
                </form>`;
            overlay.hidden = false;
            const form = document.getElementById('omnia-reauth-form');
            const field = document.getElementById(FIELD_ID);
            if (Omnia.secretReveal && typeof Omnia.secretReveal.scan === 'function') Omnia.secretReveal.scan(overlay);
            if (field) field.focus();

            let done = false;
            function finish(value) {
                if (done) return;
                done = true;
                document.removeEventListener('keydown', onKey);
                // the typed password leaves the page with the dialog
                overlay.innerHTML = '';
                overlay.hidden = true;
                resolve(value);
            }
            function onKey(e) {
                if (e.key === 'Escape') {
                    e.preventDefault();
                    finish(null);
                }
            }
            document.addEventListener('keydown', onKey);
            form.addEventListener('submit', (e) => {
                e.preventDefault();
                const value = field ? String(field.value || '') : '';
                if (value.trim()) finish(value);
            });
            document.getElementById('omnia-reauth-cancel').addEventListener('click', () => finish(null));
            overlay.onclick = (e) => {
                if (e.target === overlay) finish(null);
            };
        });
    }

    // Sends `send(body)` and, when the server wants the actor's own password, asks for it and sends
    // again with {current_password}. Resolves with the last answer, or null when the user cancelled.
    async function withPassword(send, options) {
        let answer = await send({});
        if (!needed(answer)) return answer;
        const password = await ask(options);
        if (password === null) return null;
        answer = await send({ current_password: password });
        return answer;
    }

    Omnia.reauth = { needed, ask, errorKey, withPassword };
})(window, document);
