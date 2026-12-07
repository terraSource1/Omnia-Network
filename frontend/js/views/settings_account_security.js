// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Settings → "Account security" card: the user's own two-step verification
// (TOTP) and, for Admins, the "required for administrators" policy and the reset of another user's
// second factor (lost phone). The server enforces every rule (Admin-only routes, password + code to
// switch off); this card only shows what it answers. Server values are always escaped.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const ERROR_IDS = ['invalid_code', 'invalid_credentials', 'two_factor_required_for_admins', 'two_factor_already_enabled',
        'no_pending_setup', 'user_not_found', 'use_disable_for_own_account', 'username_required'];

    const state = { status: null, policy: null };

    function tf(key, params) {
        return t(`two_factor.${key}`, params);
    }

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    function isAdmin() {
        return typeof window.canDo === 'function' && window.canDo('admin');
    }

    function toast(message, type) {
        if (typeof window.showToast === 'function') window.showToast(message, type || 'success', 5000);
    }

    async function request(method, path, body) {
        const opts = { withStatus: true };
        const call = method === 'GET'
            ? Omnia.api.get(`${API_URL}${path}`, opts)
            : Omnia.api[method.toLowerCase()](`${API_URL}${path}`, body, opts);
        const result = await call
            .catch(err => {
                // an unreadable 2xx body counted as {} before
                if (err.code === 'invalid_json') return { ok: true, status: err.status, data: {} };
                throw err;
            });
        return { ...result, data: result.data || {} };
    }

    function errorText(result) {
        if (result.status === 429) return tf('error.locked');
        const id = result.data && result.data.detail;
        return ERROR_IDS.includes(id) ? tf(`error.${id}`) : tf('error.generic');
    }

    function body() {
        return document.getElementById('account-security-body');
    }

    function on(id, event, handler) {
        const el = document.getElementById(id);
        if (el) el.addEventListener(event, handler);
    }

    function value(id) {
        const el = document.getElementById(id);
        const text = el ? el.value.trim() : '';
        if (el) el.value = '';
        return text;
    }

    function codeInput(id) {
        return `<input type="text" id="${esc(id)}" class="account-security-input" inputmode="numeric" autocomplete="one-time-code"
                    autocorrect="off" autocapitalize="none" spellcheck="false" maxlength="24" placeholder="${esc(tf('code_placeholder'))}">`;
    }

    Omnia.settings.renderAccountSecurityCard = function() {
        return `
            <div class="settings-card" id="account-security-card">
                <div class="settings-card-header">
                    <div>
                        <h3><span>🔐</span> ${esc(tf('card_title'))}</h3>
                        <p>${esc(tf('card_desc'))}</p>
                    </div>
                </div>
                <div id="account-security-body" class="account-security-body"></div>
            </div>`;
    };

    // Configurazione › Sicurezza: the Admin part (policy for administrators, reset for a user), filled by load()
    Omnia.settings.renderAccountSecurityAdminCard = function() {
        if (!isAdmin()) return '';
        return `
            <div class="settings-card" id="cfg-twofa-admin-card">
                <div id="account-security-admin" class="account-security-admin" hidden></div>
            </div>`;
    };

    // ---------------------------------------------------------------- own second factor

    function renderStatus() {
        const el = body();
        if (!el || !state.status) return;
        if (state.status.enabled) {
            el.innerHTML = `
                <p class="account-security-state account-security-on">✅ ${esc(tf('status_on', { count: Number(state.status.recovery_codes_left) || 0 }))}</p>
                <p class="account-security-hint">${esc(tf('disable_hint'))}</p>
                <div class="account-security-row">
                    <input type="text" id="account-security-password" class="account-security-input omnia-secret" autocomplete="off"
                        autocorrect="off" autocapitalize="none" spellcheck="false" placeholder="${esc(tf('password_placeholder'))}">
                    ${codeInput('account-security-disable-code')}
                    <button type="button" id="account-security-disable" class="btn">${esc(tf('disable'))}</button>
                </div>`;
            on('account-security-disable', 'click', disable);
            return;
        }
        el.innerHTML = `
            <p class="account-security-state">${esc(tf('status_off'))}</p>
            <button type="button" id="account-security-start" class="btn btn-primary">${esc(tf('start_setup'))}</button>`;
        on('account-security-start', 'click', startSetup);
    }

    function qrImage(svg) {
        if (!svg) return '';
        let src;
        try { src = `data:image/svg+xml;base64,${window.btoa(svg)}`; } catch (e) { return ''; }
        return `<img class="account-security-qr" src="${esc(src)}" alt="${esc(tf('qr_alt'))}">`;
    }

    async function startSetup() {
        let result;
        try {
            result = await request('POST', '/api/auth/2fa/setup');
        } catch (e) {
            return toast(tf('error.generic'), 'error');
        }
        if (!result.ok) return toast(errorText(result), 'error');
        const el = body();
        if (!el) return;
        el.innerHTML = `
            <ol class="account-security-steps">
                <li>${esc(t('two_factor.guide.step_app'))}</li>
                <li>${esc(t('two_factor.guide.step_scan'))}</li>
                <li>${esc(t('two_factor.guide.step_code'))}</li>
                <li>${esc(t('two_factor.guide.step_recovery'))}</li>
            </ol>
            <p class="account-security-hint">${esc(tf('guide.privacy_note'))}</p>
            ${qrImage(result.data.qr_svg)}
            <p class="account-security-hint">${esc(tf('setup_manual'))}</p>
            <code class="account-security-key">${esc(result.data.secret)}</code>
            <div class="account-security-row">
                ${codeInput('account-security-enable-code')}
                <button type="button" id="account-security-enable" class="btn btn-primary">${esc(tf('enable'))}</button>
                <button type="button" id="account-security-cancel" class="btn">${esc(tf('cancel'))}</button>
            </div>`;
        on('account-security-enable', 'click', enable);
        on('account-security-cancel', 'click', renderStatus);
    }

    async function enable() {
        const code = value('account-security-enable-code');
        if (!code) return;
        try {
            const result = await request('POST', '/api/auth/2fa/enable', { code });
            if (!result.ok) return toast(errorText(result), 'error');
            toast(tf('enabled_done'));
            showRecoveryCodes(result.data.recovery_codes);
        } catch (e) {
            toast(tf('error.generic'), 'error');
        }
    }

    function showRecoveryCodes(codes) {
        const el = body();
        if (!el) return;
        const items = (codes || []).map(code => `<li>${esc(code)}</li>`).join('');
        el.innerHTML = `
            <p class="account-security-state account-security-on">${esc(tf('recovery_title'))}</p>
            <p class="account-security-hint">${esc(tf('recovery_notice'))}</p>
            <ol class="account-security-codes">${items}</ol>
            <button type="button" id="account-security-codes-done" class="btn btn-primary">${esc(tf('recovery_continue'))}</button>`;
        on('account-security-codes-done', 'click', load);
    }

    async function disable() {
        const password = value('account-security-password');
        const code = value('account-security-disable-code');
        if (!password || !code) return toast(tf('error.invalid_credentials'), 'error');
        try {
            const result = await request('POST', '/api/auth/2fa/disable', { password, code });
            if (!result.ok) return toast(errorText(result), 'error');
            toast(tf('disabled_done'));
            load();
        } catch (e) {
            toast(tf('error.generic'), 'error');
        }
    }

    // ---------------------------------------------------------------- Admin: policy and reset

    function renderAdmin() {
        const el = document.getElementById('account-security-admin');
        if (!el) return;
        if (!isAdmin() || state.policy === null) {
            el.hidden = true;
            return;
        }
        const required = !!state.policy;
        el.hidden = false;
        el.innerHTML = `
            <h4 class="account-security-subtitle">${esc(tf('policy_title'))}</h4>
            <p class="account-security-state ${required ? 'account-security-on' : 'account-security-warn'}">
                ${esc(required ? tf('policy_state_on') : tf('policy_state_off'))}</p>
            <button type="button" id="account-security-policy" class="btn">${esc(required ? tf('policy_make_optional') : tf('policy_make_required'))}</button>
            <p class="account-security-hint">${esc(tf('reset_label'))}</p>
            <div class="account-security-row">
                <input type="text" id="account-security-reset-user" class="account-security-input" autocomplete="off" spellcheck="false"
                    maxlength="120" placeholder="${esc(tf('reset_placeholder'))}">
                <button type="button" id="account-security-reset" class="btn">${esc(tf('reset_button'))}</button>
            </div>`;
        on('account-security-policy', 'click', () => setPolicy(!required));
        on('account-security-reset', 'click', resetUser);
    }

    async function setPolicy(required) {
        if (!required && !(await window.showConfirmDialog({ message: tf('policy_off_confirm'), variant: 'warning' }))) return;
        try {
            const result = await request('PUT', '/api/auth/2fa/policy', { admin_required: required });
            if (!result.ok) return toast(errorText(result), 'error');
            state.policy = !!result.data.admin_required;
            toast(tf('policy_saved'));
            renderAdmin();
        } catch (e) {
            toast(tf('error.generic'), 'error');
        }
    }

    // An Administrator's second factor: the server asks for the user's own password first (B15)
    async function resetUser() {
        const username = value('account-security-reset-user');
        if (!username) return toast(tf('error.username_required'), 'error');
        try {
            const result = await Omnia.reauth.withPassword(extra => request('POST', '/api/auth/2fa/reset', { username, ...extra }));
            if (!result) return;
            const refused = Omnia.reauth.errorKey(result);
            if (refused) return toast(t(refused), 'error');
            if (!result.ok) return toast(errorText(result), 'error');
            toast(tf('reset_done', { user: result.data.username }));
        } catch (e) {
            toast(tf('error.generic'), 'error');
        }
    }

    async function load() {
        if (!body()) return;
        try {
            const result = await request('GET', '/api/auth/2fa/status');
            if (!result.ok) throw new Error(`HTTP ${result.status}`);
            state.status = result.data;
            state.policy = typeof result.data.admin_required === 'boolean' ? result.data.admin_required : null;
            renderStatus();
            renderAdmin();
        } catch (e) {
            console.debug('Error loading two-step verification status:', e);
            const el = body();
            if (el) el.innerHTML = `<p class="account-security-hint">${esc(tf('load_error'))}</p>`;
        }
    }

    Omnia.settings.accountSecurity = { load };
})(window);
