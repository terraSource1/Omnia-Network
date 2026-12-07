// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Accepting an invitation (invite.html, session 4j).
// The link is /invite.html#<token>: the token stays in the fragment (never sent in a request line or
// a Referer) and is taken off the address bar at once; this tab keeps it in sessionStorage until the
// account exists or the link is refused, so a reload (F5) goes on. The page checks it (POST /api/invite/check),
// lets the colleague choose a password (the server's rule, shown live by js/password_policy.js),
// enrols the authenticator app by QR (POST /api/invite/two-factor, the same TOTP code as the login)
// and activates the account (POST /api/invite/accept), then shows the recovery codes once, with
// copy, download and a required "I saved them" box before the way to the login.
// Texts: js/login_i18n.js (OmniaLoginI18n.t), keys invite_page.*; every server value is escaped.
// Secret fields are CSS-masked text inputs (class omnia-secret), never password inputs.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function (window, document) {
    'use strict';

    // password_policy.js and secret_reveal.js join this namespace (they look for window.Omnia)
    window.Omnia = window.Omnia || {};

    const ERROR_KEYS = {
        invite_used: 'invite_page.error.invite_used',
        invite_expired: 'invite_page.error.invite_expired',
        invite_revoked: 'invite_page.error.invite_revoked',
        invite_invalid: 'invite_page.error.invite_invalid',
        invite_replaced: 'invite_page.error.invite_replaced',
        invalid_code: 'invite_page.error.invalid_code',
        no_pending_setup: 'invite_page.error.no_pending_setup',
        user_exists: 'invite_page.error.user_exists',
        too_many_attempts: 'invite_page.error.locked',
        ip_banned: 'invite_page.error.locked'
    };
    const GONE = ['invite_used', 'invite_expired', 'invite_revoked', 'invite_invalid', 'invite_replaced'];
    // the link of this tab across a reload (sessionStorage: this tab only, gone when it closes)
    const KEPT_TOKEN = 'omnia_invite_token';
    const ROLE_KEYS = {
        'Administrator': 'role.name.administrator', 'IT Manager': 'role.name.it_manager',
        'Manager': 'role.name.manager', 'Worker': 'role.name.worker', 'Viewer': 'role.name.viewer'
    };
    const CODE = /^\d{6}$/;

    const state = { token: '', invite: null, setup: null, view: 'checking', error: '', errorText: '', codes: [], saved: false };

    function i18n() {
        return window.OmniaLoginI18n;
    }

    function t(key, params) {
        return i18n() ? i18n().t(key, params) : key;
    }

    function esc(value) {
        return String(value === null || value === undefined ? '' : value)
            .replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#039;' })[c]);
    }

    // what the colleague will see, in the words of the invite window
    function scopeText(invite) {
        if (invite.scope === 'Local' && invite.assigned_location) return t('invite_page.scope_site', { site: invite.assigned_location });
        return t('invite_page.scope_all');
    }

    // the secret in groups of four, as in the first-run setup (easier to type, wraps between groups)
    function grouped(secret) {
        return String(secret || '').replace(/(.{4})(?=.)/g, '$1 ');
    }

    function roleName(role) {
        const key = ROLE_KEYS[role];
        const text = key ? t(key) : '';
        return text && text !== key ? text : String(role || '');
    }

    async function post(url, body) {
        const response = await fetch(url, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            credentials: 'same-origin',
            cache: 'no-store',
            body: JSON.stringify(body)
        });
        let data = {};
        try { data = await response.json(); } catch (e) { data = {}; }
        return { status: response.status, ok: response.ok, data };
    }

    function keptToken(value) {
        try {
            if (value === undefined) return window.sessionStorage.getItem(KEPT_TOKEN) || '';
            if (value) window.sessionStorage.setItem(KEPT_TOKEN, value);
            else window.sessionStorage.removeItem(KEPT_TOKEN);
        } catch (e) { /* storage blocked: a reload asks to open the link again */ }
        return '';
    }

    // The token of the link, then the address without it (history and screenshots keep no token);
    // without a fragment (a reload) the one this tab kept
    function takeToken() {
        const raw = String(window.location.hash || '').replace(/^#/, '');
        let token = '';
        try { token = decodeURIComponent(raw).trim(); } catch (e) { token = ''; }
        if (!raw) return keptToken();
        try {
            window.history.replaceState(null, '', window.location.pathname);
        } catch (e) { /* the page still works with the fragment left in place */ }
        keptToken(token);
        return token;
    }

    // the link is spent or refused: this tab forgets it
    function gone(errorKey) {
        keptToken('');
        state.token = '';
        state.error = errorKey;
        return show('gone');
    }

    function errorKeyOf(result) {
        if (!result) return 'invite_page.error.generic';
        const id = result.data && result.data.detail;
        if (ERROR_KEYS[id]) return ERROR_KEYS[id];
        if (result.status === 429) return 'invite_page.error.locked';
        return 'invite_page.error.generic';
    }

    function root() {
        return document.getElementById('invite-root');
    }

    function errorLine() {
        const text = state.errorText || (state.error ? t(state.error) : '');
        return `<p id="invite-error" class="invite-error" role="alert"${text ? '' : ' hidden'}>${esc(text)}</p>`;
    }

    function showError(key, text) {
        state.error = key || '';
        state.errorText = text || '';
        const line = document.getElementById('invite-error');
        if (!line) return;
        line.textContent = state.errorText || (key ? t(key) : '');
        line.hidden = !line.textContent;
    }

    // ---------------------------------------------------------------- views

    function renderChecking() {
        root().innerHTML = `<p class="invite-text">${esc(t('invite_page.checking'))}</p>`;
    }

    function renderGone() {
        root().innerHTML = `
            <h2 class="invite-title">${esc(t('invite_page.invalid_title'))}</h2>
            <p class="invite-text">${esc(t(state.error || 'invite_page.error.invite_invalid'))}</p>
            <a class="btn btn-block" href="login.html">${esc(t('invite_page.to_login'))}</a>`;
    }

    function qrImage(svg) {
        if (!svg) return '';
        // a data: image, never markup in the page (the server's SVG is plain ASCII)
        let src;
        try { src = `data:image/svg+xml;base64,${window.btoa(svg)}`; } catch (e) { return ''; }
        return `<img class="invite-qr" src="${esc(src)}" alt="${esc(t('invite_page.qr_alt'))}">`;
    }

    function secretField(id, labelKey) {
        return `<div class="invite-field">
                <label for="${esc(id)}">${esc(t(labelKey))}</label>
                <input type="text" class="omnia-secret" id="${esc(id)}" autocomplete="off" spellcheck="false"
                    autocapitalize="none" autocorrect="off" maxlength="128" required>
            </div>`;
    }

    function totpBlock() {
        const setup = state.setup || {};
        return `
            <h3 class="invite-subtitle">${esc(t('invite_page.totp_title'))}</h3>
            <div class="invite-qr-row">
                ${qrImage(setup.qr_svg)}
                <div class="invite-qr-text">
                    <ol class="invite-steps">
                        <li>${esc(t('invite_page.totp_step_app'))}</li>
                        <li>${esc(t('invite_page.totp_step_scan'))}</li>
                        <li>${esc(t('invite_page.totp_step_code'))}</li>
                    </ol>
                    <p class="invite-hint">${esc(t('invite_page.totp_manual'))}</p>
                    <code class="invite-key">${esc(grouped(setup.secret))}</code>
                    <p class="invite-hint">${esc(t('invite_page.totp_note'))}</p>
                </div>
            </div>
            <div class="invite-field">
                <label for="invite-code">${esc(t('invite_page.code_label'))}</label>
                <input type="text" id="invite-code" class="invite-code" inputmode="numeric" autocomplete="one-time-code"
                    autocorrect="off" autocapitalize="none" spellcheck="false" maxlength="6" placeholder="000000" required>
            </div>`;
    }

    function renderForm() {
        const invite = state.invite || {};
        root().innerHTML = `
            <h2 class="invite-title">${esc(t('invite_page.welcome', { username: invite.username }))}</h2>
            <p class="invite-text">${esc(t('invite_page.intro', { role: roleName(invite.role) }))}</p>
            <p class="invite-text invite-scope">${esc(scopeText(invite))}</p>
            <form id="invite-form" autocomplete="off" novalidate>
                <div class="invite-field">
                    <label for="invite-username">${esc(t('invite_page.username_label'))}</label>
                    <input type="text" id="invite-username" value="${esc(invite.username)}" readonly aria-readonly="true">
                    <small class="invite-hint">${esc(t('invite_page.username_hint'))}</small>
                </div>
                ${secretField('invite-password', 'invite_page.password_label')}
                <small class="invite-hint">${esc(t('invite_page.password_hint'))}</small>
                ${secretField('invite-password-repeat', 'invite_page.password_repeat_label')}
                ${totpBlock()}
                ${errorLine()}
                <button type="submit" class="btn btn-primary btn-block" id="invite-activate">${esc(t('invite_page.activate'))}</button>
            </form>`;
        wireForm();
    }

    function renderDone() {
        const codes = state.codes.map(code => `<li>${esc(code)}</li>`).join('');
        root().innerHTML = `
            <h2 class="invite-title invite-ok">${esc(t('invite_page.done_title'))}</h2>
            <p class="invite-text">${esc(t('invite_page.done_text'))}</p>
            <h3 class="invite-subtitle">${esc(t('invite_page.recovery_title'))}</h3>
            <p class="invite-hint">${esc(t('invite_page.recovery_text'))}</p>
            <ol class="invite-codes">${codes}</ol>
            <div class="invite-code-actions">
                <button type="button" class="btn btn-sm" id="invite-codes-copy">${esc(t('invite_page.codes_copy'))}</button>
                <button type="button" class="btn btn-sm" id="invite-codes-download">${esc(t('invite_page.codes_download'))}</button>
                <span id="invite-codes-status" class="invite-hint" role="status"></span>
            </div>
            <label class="invite-saved">
                <input type="checkbox" id="invite-codes-saved"${state.saved ? ' checked' : ''}>
                <span>${esc(t('invite_page.codes_saved'))}</span>
            </label>
            <button type="button" class="btn btn-primary btn-block" id="invite-to-login"${state.saved ? '' : ' disabled'}>${esc(t('invite_page.to_login'))}</button>`;
        wireDone();
    }

    // ---------------------------------------------------------------- the recovery codes

    function codesText() {
        const name = (state.invite || {}).username || '';
        return `OMNIA NETWORK - RECOVERY CODES\nUsername: ${name}\nEach code works once, when the authenticator app is not at hand.\n\n${state.codes.join('\n')}\n`;
    }

    function codesStatus(key) {
        const line = document.getElementById('invite-codes-status');
        if (line) line.textContent = t(key);
    }

    async function copyCodes() {
        let copied = false;
        try {
            if (navigator.clipboard && window.isSecureContext) {
                await navigator.clipboard.writeText(state.codes.join('\n'));
                copied = true;
            }
        } catch (e) { copied = false; }
        if (!copied) {
            // plain HTTP from another PC has no clipboard API: a selected scratch field is copied instead
            const scratch = document.createElement('textarea');
            scratch.value = state.codes.join('\n');
            scratch.setAttribute('readonly', '');
            scratch.className = 'invite-scratch';
            document.body.appendChild(scratch);
            scratch.select();
            try { copied = document.execCommand('copy'); } catch (e) { copied = false; }
            scratch.remove();
        }
        codesStatus(copied ? 'invite_page.codes_copied' : 'invite_page.codes_copy_failed');
    }

    function downloadCodes() {
        const link = document.createElement('a');
        link.href = URL.createObjectURL(new Blob([codesText()], { type: 'text/plain' }));
        link.download = `omnia_recovery_codes_${String((state.invite || {}).username || 'account').replace(/[^A-Za-z0-9._@-]/g, '_')}.txt`;
        document.body.appendChild(link);
        link.click();
        link.remove();
        window.setTimeout(() => URL.revokeObjectURL(link.href), 1000);
    }

    function wireDone() {
        const saved = document.getElementById('invite-codes-saved');
        const go = document.getElementById('invite-to-login');
        document.getElementById('invite-codes-copy').addEventListener('click', copyCodes);
        document.getElementById('invite-codes-download').addEventListener('click', downloadCodes);
        saved.addEventListener('change', () => { state.saved = saved.checked; go.disabled = !saved.checked; });
        go.addEventListener('click', () => { if (saved.checked) window.location.href = 'login.html'; });
    }

    const VIEWS = { checking: renderChecking, gone: renderGone, form: renderForm, done: renderDone };

    function show(view) {
        state.view = view;
        VIEWS[view]();
    }

    // ---------------------------------------------------------------- the form

    function attachPasswordMeter() {
        const field = document.getElementById('invite-password');
        const meter = window.Omnia.passwordPolicy;
        if (field && meter) meter.attach(field, { username: () => (state.invite || {}).username || '' });
    }

    let policyScript = null;
    function loadPasswordPolicy() {
        if (!policyScript) {
            policyScript = new Promise(resolve => {
                const script = document.createElement('script');
                script.src = 'js/password_policy.js?v=1';
                script.onload = script.onerror = () => resolve();
                document.body.appendChild(script);
            });
        }
        return policyScript;
    }

    function readForm() {
        const value = id => String((document.getElementById(id) || {}).value || '');
        return { password: value('invite-password'), repeat: value('invite-password-repeat'), code: value('invite-code').trim() };
    }

    function refusalText(result) {
        const data = result.data || {};
        if (data.detail === 'weak_password' && window.Omnia.passwordPolicy) {
            return window.Omnia.passwordPolicy.refusalText(data.reasons || []);
        }
        return '';
    }

    async function activate(event) {
        event.preventDefault();
        const form = readForm();
        if (form.password !== form.repeat) return showError('invite_page.password_mismatch');
        if (!CODE.test(form.code)) return showError('invite_page.code_invalid');
        const button = document.getElementById('invite-activate');
        if (button) button.disabled = true;
        let result;
        try {
            result = await post('/api/invite/accept', { token: state.token, password: form.password, code: form.code });
        } catch (e) {
            result = null;
        }
        if (button) button.disabled = false;
        const code = document.getElementById('invite-code');
        if (code) code.value = '';
        if (result && result.ok) {
            state.codes = Array.isArray(result.data.recovery_codes) ? result.data.recovery_codes : [];
            state.token = '';
            keptToken('');
            return show('done');
        }
        const id = result && result.data && result.data.detail;
        if (GONE.includes(id)) return gone(ERROR_KEYS[id]);
        const text = result ? refusalText(result) : '';
        return text ? showError('', text) : showError(errorKeyOf(result));
    }

    function wireForm() {
        const form = document.getElementById('invite-form');
        if (!form) return;
        form.addEventListener('submit', activate);
        loadPasswordPolicy().then(attachPasswordMeter);
        const reveal = window.Omnia.secretReveal;
        if (reveal) reveal.scan(form);
    }

    // ---------------------------------------------------------------- start

    // a refusal of the link itself forgets it; a lock or a server error keeps it for a reload later
    function refused(result) {
        const id = result && result.data && result.data.detail;
        if (GONE.includes(id)) return gone(ERROR_KEYS[id]);
        state.error = errorKeyOf(result);
        return show('gone');
    }

    async function start() {
        state.token = takeToken();
        if (i18n()) await i18n().ready;
        if (!state.token) return gone(ERROR_KEYS.invite_invalid);
        show('checking');
        try {
            const checked = await post('/api/invite/check', { token: state.token });
            if (!checked.ok) return refused(checked);
            state.invite = checked.data;
            const setup = await post('/api/invite/two-factor', { token: state.token });
            if (!setup.ok) return refused(setup);
            state.setup = setup.data;
            show('form');
        } catch (e) {
            state.error = 'invite_page.error.generic';
            show('gone');
        }
    }

    // A language picked on the page redraws the open view; typed passwords are kept
    document.addEventListener('omnia-login-language', () => {
        if (state.view === 'checking') return;
        const kept = state.view === 'form' ? readForm() : null;
        show(state.view);
        if (!kept) return;
        ['invite-password', 'invite-password-repeat'].forEach((id, i) => {
            const field = document.getElementById(id);
            if (field) field.value = i === 0 ? kept.password : kept.repeat;
        });
    });

    // another link pasted into this tab changes only the fragment: start again with it
    window.addEventListener('hashchange', () => window.location.reload());

    const reveal = document.createElement('script');
    reveal.src = 'js/components/secret_reveal.js?v=1';
    document.body.appendChild(reveal);

    start();
})(window, document);
