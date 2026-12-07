// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - "Change password" of the user menu (session 19l): every logged-in user
// changes their own password (POST /api/auth/me/password). The server checks the current
// password and the password policy, then closes the user's other sessions; this one stays.
// The fields are masked text fields, never password inputs (no browser may save an Omnia password, CLAUDE.md).
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const API = '/api/auth/me/password';
    const FIELDS = ['my-pwd-current', 'my-pwd-new', 'my-pwd-confirm'];
    // the server's refusals with a text of their own
    const ERROR_KEYS = {
        current_password_wrong: 'my_password.error.current_password_wrong',
        too_many_attempts: 'my_password.error.too_many_attempts'
    };
    let busy = false;

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    function username() {
        return typeof currentUser !== 'undefined' && currentUser ? String(currentUser.username || '') : '';
    }

    function secretInput(id, labelKey) {
        return `<label class="my-password-field" for="${esc(id)}">${esc(t(labelKey))}
                <input type="text" class="omnia-secret" autocomplete="off" spellcheck="false" id="${esc(id)}">
            </label>`;
    }

    function formHtml() {
        return `
            <form class="my-password-form" data-on-submit="Omnia.nav.myPassword.submit" data-prevent="1" novalidate>
                <h2 class="my-password-title">🔑 ${esc(t('my_password.title'))}</h2>
                <p class="my-password-intro">${esc(t('my_password.intro'))}</p>
                ${secretInput(FIELDS[0], 'my_password.current')}
                ${secretInput(FIELDS[1], 'my_password.new')}
                ${secretInput(FIELDS[2], 'my_password.confirm')}
                <p id="my-pwd-error" class="my-password-error" role="alert" hidden></p>
                <div class="my-password-actions">
                    <button type="button" class="panel-btn" data-on-click="hideModalOverlay">${esc(t('my_password.cancel'))}</button>
                    <button type="submit" class="panel-btn primary" id="my-pwd-save">${esc(t('my_password.save'))}</button>
                </div>
            </form>`;
    }

    function value(id) {
        const el = document.getElementById(id);
        return el ? String(el.value || '') : '';
    }

    function showError(text) {
        const box = document.getElementById('my-pwd-error');
        if (!box) return;
        box.textContent = text || '';
        box.hidden = !text;
    }

    // the rules of the policy the new password does not meet (the meter under the field shows them too)
    async function unmetRules(password) {
        const policy = Omnia.passwordPolicy;
        if (!policy) return [];
        const loaded = await policy.load();
        return policy.evaluate(loaded, password, username()).filter(rule => rule.state === 'unmet').map(rule => rule.text);
    }

    function refusalText(status, data) {
        const id = data && data.detail;
        if (id === 'weak_password' && Omnia.passwordPolicy) return Omnia.passwordPolicy.refusalText(data.reasons);
        if (status === 429) return t(ERROR_KEYS.too_many_attempts);
        if (ERROR_KEYS[id]) return t(ERROR_KEYS[id]);
        if (status === 401) return t('my_password.error.no_session');
        return t('my_password.error.failed');
    }

    async function submit() {
        if (busy) return;
        const [current, next, confirm] = FIELDS.map(value);
        if (!current.trim() || !next.trim() || !confirm.trim()) return showError(t('my_password.missing'));
        if (next !== confirm) return showError(t('my_password.mismatch'));
        const unmet = await unmetRules(next);
        if (unmet.length) return showError(unmet.join(' · '));
        showError('');
        busy = true;
        const button = document.getElementById('my-pwd-save');
        if (button) button.disabled = true;
        try {
            const res = await Omnia.api.post(API, { current_password: current, new_password: next }, { withStatus: true });
            if (res.ok) {
                window.hideModalOverlay();
                if (typeof window.showToast === 'function') window.showToast(t('my_password.saved'), 'success');
                return;
            }
            showError(refusalText(res.status, res.data));
        } catch (e) {
            showError(t('my_password.error.failed'));
        } finally {
            busy = false;
            if (button) button.disabled = false;
        }
    }

    function openModal() {
        const overlay = document.getElementById('modal-overlay');
        const content = document.getElementById('modal-content-area');
        if (!overlay || !content) return;
        busy = false;
        content.innerHTML = formHtml();
        overlay.style.display = 'flex';
        if (Omnia.passwordPolicy) Omnia.passwordPolicy.attach(document.getElementById(FIELDS[1]), { username });
        const first = document.getElementById(FIELDS[0]);
        if (first && typeof first.focus === 'function') first.focus();
    }

    Omnia.nav = Omnia.nav || {};
    Omnia.nav.myPassword = { openModal, submit };
})(window);
