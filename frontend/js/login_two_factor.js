// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Login page: the second factor (TOTP).
// /api/login answers {two_factor_required, challenge} for a user with 2FA: this module asks for the
// code (or a recovery code) and sends it to /api/login/2fa. An Admin who still has to enrol gets a
// session flagged two_factor_setup_required: the enrolment (QR, code, recovery codes) happens here
// before entering the app. Both end in completeLogin() of js/login_page.js, after the account
// language is synchronised (OmniaLoginI18n.syncAfterLogin, as the password-only login does).
// Texts: keys under "two_factor." through js/login_i18n.js (window.OmniaLoginI18n) when the page
// has it, else straight from js/locales/<lang>.js; the open step re-renders on `omnia-login-language`.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function (window, document) {
    'use strict';

    const LANGS = ['it', 'de', 'en', 'fr', 'es'];
    const ERROR_IDS = ['invalid_code', 'challenge_invalid', 'two_factor_already_enabled', 'no_pending_setup'];

    // the step on screen, redrawn when the language changes: { render, error }
    const view = { render: null, error: '' };

    function i18n() {
        return window.OmniaLoginI18n || null;
    }

    function language() {
        const lang = (localStorage.getItem('omnia_language') || navigator.language || 'it').slice(0, 2).toLowerCase();
        return LANGS.includes(lang) ? lang : 'en';
    }

    function loadTexts() {
        if (i18n()) return Promise.resolve(i18n().ready);
        const lang = language();
        if ((window.omniaLocales || {})[lang]) return Promise.resolve();
        return new Promise(resolve => {
            const script = document.createElement('script');
            script.src = `js/locales/${lang}.js`;
            script.onload = script.onerror = () => resolve();
            document.body.appendChild(script);
        });
    }

    function t(key, params) {
        const full = `two_factor.${key}`;
        if (i18n()) return i18n().t(full, params);
        const table = (window.omniaLocales || {})[language()] || {};
        let text = table[full] || full;
        Object.entries(params || {}).forEach(([name, value]) => { text = text.split(`{${name}}`).join(String(value)); });
        return text;
    }

    function esc(value) {
        return String(value === null || value === undefined ? '' : value)
            .replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#039;' })[c]);
    }

    async function post(url, body) {
        const response = await fetch(url, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            credentials: 'same-origin',
            body: body === undefined ? undefined : JSON.stringify(body)
        });
        let data = {};
        try { data = await response.json(); } catch (e) { data = {}; }
        return { status: response.status, ok: response.ok, data };
    }

    // an error is kept as a key, so it follows a language change
    function errorKey(result) {
        if (result.status === 429) return 'error.locked';
        const id = result.data && result.data.detail;
        return ERROR_IDS.includes(id) ? `error.${id}` : 'error.generic';
    }

    async function finish(profile) {
        if (i18n()) await i18n().syncAfterLogin();
        window.completeLogin(profile);
    }

    // The panel replaces the login form inside its card
    function panel() {
        const form = document.getElementById('login-form');
        if (form) form.hidden = true;
        let box = document.getElementById('two-factor-panel');
        if (!box) {
            box = document.createElement('div');
            box.id = 'two-factor-panel';
            box.className = 'two-factor-panel';
            (document.getElementById('login-form-container') || document.body).appendChild(box);
        }
        return box;
    }

    function show(render) {
        view.render = render;
        view.error = '';
        render();
    }

    function backToLogin(messageKey) {
        view.render = null;
        const box = document.getElementById('two-factor-panel');
        if (box) box.remove();
        const form = document.getElementById('login-form');
        if (form) form.hidden = false;
        const error = document.getElementById('error-msg');
        if (error && messageKey) {
            error.innerText = t(messageKey);
            error.style.display = 'block';
        }
    }

    function showError(key) {
        view.error = key;
        const error = document.getElementById('two-factor-error');
        if (!error) return;
        error.textContent = key ? t(key) : '';
        error.hidden = !key;
    }

    function errorLine() {
        return `<p id="two-factor-error" class="two-factor-error"${view.error ? '' : ' hidden'}>${esc(view.error ? t(view.error) : '')}</p>`;
    }

    function codeField(id) {
        return `<div class="input-group">
                <span class="input-icon">🔑</span>
                <input type="text" id="${esc(id)}" inputmode="numeric" autocomplete="one-time-code" autocorrect="off"
                    autocapitalize="none" spellcheck="false" maxlength="24" required placeholder="${esc(t('code_placeholder'))}">
            </div>`;
    }

    // ---------------------------------------------------------------- code step

    function renderCodeStep(challenge) {
        const box = panel();
        box.innerHTML = `
            <h2 class="two-factor-title">${esc(t('code_title'))}</h2>
            <p class="two-factor-text">${esc(t('code_prompt'))}</p>
            <form id="two-factor-form" autocomplete="off">
                ${codeField('two-factor-code')}
                <button type="submit" class="btn primary btn-block">${esc(t('verify'))}</button>
            </form>
            ${errorLine()}
            <button type="button" id="two-factor-back" class="two-factor-link">${esc(t('back'))}</button>`;
        const input = document.getElementById('two-factor-code');
        input.focus();
        document.getElementById('two-factor-back').addEventListener('click', () => backToLogin(''));
        document.getElementById('two-factor-form').addEventListener('submit', async event => {
            event.preventDefault();
            const code = input.value.trim();
            input.value = '';
            if (!code) return;
            try {
                const result = await post('/api/login/2fa', { challenge, code });
                if (result.ok) return finish(result.data);
                if (result.data && result.data.detail === 'challenge_invalid') return backToLogin('error.challenge_invalid');
                showError(errorKey(result));
            } catch (e) {
                showError('error.generic');
            }
        });
    }

    // ---------------------------------------------------------------- Admin enrolment

    function qrImage(svg) {
        if (!svg) return '';
        // a data: image, never markup in the page (the server's SVG is plain ASCII)
        let src;
        try { src = `data:image/svg+xml;base64,${window.btoa(svg)}`; } catch (e) { return ''; }
        return `<img class="two-factor-qr" src="${esc(src)}" alt="${esc(t('qr_alt'))}">`;
    }

    // how the QR works, in four steps, and where the key lives (literal keys for the unused-keys check)
    const GUIDE_STEPS = ['guide.step_app', 'guide.step_scan', 'guide.step_code', 'guide.step_recovery'];
    function setupGuide() {
        const steps = GUIDE_STEPS.map(key => `<li>${esc(t(key))}</li>`).join('');
        return `<ol class="two-factor-steps">${steps}</ol>
            <p class="two-factor-text two-factor-privacy">${esc(t('guide.privacy_note'))}</p>`;
    }

    function renderRecoveryCodes(codes, profile) {
        const box = panel();
        const items = (codes || []).map(code => `<li>${esc(code)}</li>`).join('');
        box.innerHTML = `
            <h2 class="two-factor-title">${esc(t('recovery_title'))}</h2>
            <p class="two-factor-text">${esc(t('recovery_notice'))}</p>
            <ol class="two-factor-codes">${items}</ol>
            <button type="button" id="two-factor-continue" class="btn primary btn-block">${esc(t('recovery_continue'))}</button>`;
        document.getElementById('two-factor-continue').addEventListener('click', () => finish(profile));
    }

    function renderSetupFailed() {
        panel().innerHTML = `<p class="two-factor-text">${esc(t('setup_required_notice'))}</p>${errorLine()}`;
    }

    function renderSetupForm(setup, userData) {
        const box = panel();
        box.innerHTML = `
            <h2 class="two-factor-title">${esc(t('setup_title'))}</h2>
            <p class="two-factor-text">${esc(t('setup_required_notice'))}</p>
            ${setupGuide()}
            ${qrImage(setup.qr_svg)}
            <p class="two-factor-text">${esc(t('setup_manual'))}</p>
            <code class="two-factor-key">${esc(setup.secret)}</code>
            <form id="two-factor-setup-form" autocomplete="off">
                ${codeField('two-factor-setup-code')}
                <button type="submit" class="btn primary btn-block">${esc(t('enable'))}</button>
            </form>
            ${errorLine()}`;
        const input = document.getElementById('two-factor-setup-code');
        input.focus();
        document.getElementById('two-factor-setup-form').addEventListener('submit', async event => {
            event.preventDefault();
            const code = input.value.trim();
            input.value = '';
            if (!code) return;
            try {
                const result = await post('/api/auth/2fa/enable', { code });
                if (!result.ok) return showError(errorKey(result));
                const profile = Object.assign({}, userData);
                delete profile.two_factor_setup_required;
                const codes = result.data.recovery_codes;
                show(() => renderRecoveryCodes(codes, profile));
            } catch (e) {
                showError('error.generic');
            }
        });
    }

    async function startSetup(userData) {
        let setup;
        try {
            setup = await post('/api/auth/2fa/setup');
        } catch (e) {
            setup = { ok: false, status: 0, data: {} };
        }
        if (!setup.ok) {
            show(renderSetupFailed);
            return showError(errorKey(setup));
        }
        show(() => renderSetupForm(setup.data, userData));
    }

    // a language picked on the login page redraws the open step (inputs are re-created empty)
    document.addEventListener('omnia-login-language', () => {
        if (view.render && document.getElementById('two-factor-panel')) view.render();
    });

    window.OmniaTwoFactorLogin = {
        /** Takes over after the password when a second factor is involved; false when it is not. */
        handle(userData) {
            if (userData && userData.two_factor_required && userData.challenge) {
                loadTexts().then(() => show(() => renderCodeStep(userData.challenge)));
                return true;
            }
            if (userData && userData.two_factor_setup_required) {
                loadTexts().then(() => startSetup(userData));
                return true;
            }
            return false;
        }
    };
})(window, document);
