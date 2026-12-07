// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
/**
 * Omnia Network - First-Run Setup Wizard & Disaster Recovery Manager
 * Provides one-time root admin onboarding, emergency rescue key recovery
 * and Docker CLI self-service instructions.
 */

(function () {
    // login.html loads no i18n.js: the texts are the setup.* keys of the login page language
    // (js/login_i18n.js, which loads js/locales/<lang>.json).
    const i18n = window.OmniaLoginI18n;
    const TEXT_KEYS = {
        orgLabel: 'setup.wizard.org_label',
        orgPlaceholder: 'setup.wizard.org_placeholder',
        setupCodeLabel: 'setup.wizard.setup_code_label',
        setupCodeHint: 'setup.wizard.setup_code_hint',
        userLabel: 'setup.common.user_label',
        companyTitle: 'setup.wizard.account_title_company',
        companyIntro: 'setup.wizard.account_intro_company',
        privateTitle: 'setup.wizard.account_title_private',
        privateIntro: 'setup.wizard.account_intro_private',
        orgHint: 'setup.wizard.org_hint',
        back: 'setup.wizard.back',
        next: 'setup.wizard.next',
        firstNameLabel: 'setup.wizard.first_name_label',
        lastNameLabel: 'setup.wizard.last_name_label',
        usernameHint: 'setup.wizard.username_hint',
        privacyNote: 'setup.wizard.privacy_note',
        installationLabel: 'setup.rescue.installation_label',
        pwdLabel: 'setup.wizard.password_label',
        pwdConfirmLabel: 'setup.wizard.password_confirm_label',
        pwdMismatch: 'setup.wizard.password_mismatch',
        rescueTitle: 'setup.rescue.title',
        rescueWarning: 'setup.rescue.warning',
        copyBtn: 'setup.common.copy',
        downloadBtn: 'setup.rescue.download',
        copied: 'setup.common.copied',
        confirmSaved: 'setup.rescue.confirm_saved',
        accessBtn: 'setup.rescue.access_button',
        recoveryTitle: 'setup.recovery.title',
        tabRescue: 'setup.recovery.tab_rescue',
        tabDocker: 'setup.recovery.tab_docker',
        rescueKeyInput: 'setup.recovery.rescue_key_label',
        newPwdLabel: 'setup.recovery.new_password_label',
        resetBtn: 'setup.recovery.reset_button',
        dockerDesc: 'setup.recovery.docker_desc',
        setupFailed: 'setup.wizard.failed',
        setupConnectionError: 'setup.wizard.connection_error',
        rescueFileNote: 'setup.rescue.file_note',
        rescueFailed: 'setup.recovery.rescue_failed',
        connectionError: 'setup.recovery.connection_error',
        resetDone: 'setup.recovery.reset_done',
        tooMany: 'setup.error.too_many',
        sealed: 'setup.error.sealed',
        setupCodeWrong: 'setup.error.setup_code',
        rescueNotConfigured: 'setup.recovery.not_configured',
        rescueKeyWrong: 'setup.recovery.key_invalid',
        rescueNoAdmin: 'setup.recovery.no_admin',
        rescueNotAdmin: 'setup.recovery.not_admin',
        dockerDetected: 'setup.recovery.docker_detected',
        dockerNotDetected: 'setup.recovery.docker_not_detected'
    };
    const t = {};
    Object.keys(TEXT_KEYS).forEach(name => Object.defineProperty(t, name, {
        get: () => (i18n ? i18n.t(TEXT_KEYS[name]) : TEXT_KEYS[name])
    }));

    // Fills named placeholders such as {message} (plain-text sinks only)
    function format(text, params) {
        return text.replace(/\{(\w+)\}/g, (m, key) => (key in params ? String(params[key]) : m));
    }

    // Resolves once the current login page language is loaded
    function loadTexts() {
        return (i18n && i18n.ready) || Promise.resolve();
    }

    // API Base URL helper
    function getApiBase() {
        return (window.location.protocol.startsWith('http'))
            ? ''
            : 'http://127.0.0.1:8000';
    }

    async function checkSetupState() {
        try {
            const res = await fetch(`${getApiBase()}/api/setup/status`);
            if (res.ok) {
                const data = await res.json();
                if (!data.initialized && data.can_setup) {
                    // only from another computer (the server itself needs no code)
                    wizard.codeRequired = data.setup_code_required !== false;
                    addStylesheet('css/setup_wizard.css?v=2');
                    await loadTexts();
                    // loaded now: the rescue key is shown once, right after the setup
                    rescueScreen = loadScript('js/setup_rescue_key.js?v=2', 'rescueKey');
                    await Promise.all([loadScript('js/setup_kind_step.js?v=1', 'kindStep'), loadScript('js/setup_totp_step.js?v=1', 'totpStep'),
                        loadScript('js/setup_identity.js?v=1', 'identity')]);
                    // step 1, the language: the browser's is preselected and shown at once
                    const step = await loadScript('js/setup_language_step.js?v=1', 'languageStep');
                    wizard.step = step ? 'language' : 'kind';
                    wizard.lang = step ? step.preferred(navigator.languages || [navigator.language]) : (i18n ? i18n.lang : 'en');
                    if (i18n && i18n.setLanguage) await i18n.setLanguage(wizard.lang, false);
                    if (typeof window.closeCustomAlert === 'function') window.closeCustomAlert(); // no "session ended" on a new install
                    renderSetupWizard();
                }
            }
        } catch (e) {
            console.warn('[SetupManager] Status check deferred:', e);
        }
    }

    // Refusal codes of POST /api/setup/initialize, checked the same way before sending (literal keys)
    const ERROR_KEYS = {
        language_invalid: 'setup.error.language_invalid',
        install_kind_invalid: 'setup.error.install_kind_invalid',
        first_name_invalid: 'setup.error.first_name_invalid',
        last_name_invalid: 'setup.error.last_name_invalid',
        organization_required: 'setup.error.organization_required',
        organization_invalid: 'setup.error.organization_invalid',
        username_invalid: 'setup.error.username_invalid',
        totp_required: 'setup.error.totp_required',
        totp_code_invalid: 'setup.error.totp_code_invalid',
        totp_enrolment_invalid: 'setup.error.totp_enrolment_invalid'
    };
    // refusals answered on the two-step verification step; the others go back to the form
    const TOTP_CODES = ['totp_required', 'totp_code_invalid'];
    // the names and the username, checked as the server checks them (js/setup_identity.js)
    const identityError = form => window.OmniaSetupRecovery.identity.identityError(form);
    const proposeUsername = (first, last) => window.OmniaSetupRecovery.identity.proposeUsername(first, last);

    function field(id) {
        return document.getElementById(id);
    }

    function codeGroup() {
        if (!wizard.codeRequired) return '';
        return `<div class="input-group setup-code-group">
                            <label class="setup-label" for="setup-code">${t.setupCodeLabel}</label>
                            <input type="text" id="setup-code" placeholder="0123456789ABCDEF" class="setup-code-input" autocomplete="off" spellcheck="false">
                            <small class="setup-hint">${t.setupCodeHint}</small>
                        </div>`;
    }

    function wizardMarkup() {
        const company = wizard.kind === 'company';
        return `
                <div class="setup-wizard-head">
                    <h2>${company ? t.companyTitle : t.privateTitle}</h2>
                    <p>${company ? t.companyIntro : t.privateIntro}</p>
                </div>

                <form id="setup-form" autocomplete="off" data-on-submit="cancelEvent" data-args='["$event"]'>
                    <div id="setup-fields">
                        ${codeGroup()}
                        <div class="input-group" id="setup-org-group"${company ? '' : ' hidden'}>
                            <label class="setup-label" for="setup-org">${t.orgLabel}</label>
                            <input type="text" id="setup-org" placeholder="${t.orgPlaceholder}" maxlength="120"${company ? ' required' : ''}>
                            <small class="setup-hint">${t.orgHint}</small>
                        </div>
                        <p class="setup-hint setup-privacy">${t.privacyNote}</p>
                        <div class="setup-names">
                            <div class="input-group">
                                <label class="setup-label" for="setup-first-name">${t.firstNameLabel}</label>
                                <input type="text" id="setup-first-name" maxlength="60" required>
                            </div>
                            <div class="input-group">
                                <label class="setup-label" for="setup-last-name">${t.lastNameLabel}</label>
                                <input type="text" id="setup-last-name" maxlength="60" required>
                            </div>
                        </div>
                        <div class="input-group">
                            <label class="setup-label" for="setup-username">${t.userLabel}</label>
                            <input type="text" id="setup-username" maxlength="64" spellcheck="false" required>
                            <small class="setup-hint">${t.usernameHint}</small>
                        </div>
                        <div class="input-group">
                            <label class="setup-label" for="setup-password">${t.pwdLabel}</label>
                            <input type="text" class="omnia-secret" autocomplete="off" spellcheck="false" id="setup-password" placeholder="••••••••••••" required>
                        </div>
                        <div class="input-group">
                            <label class="setup-label" for="setup-password-confirm">${t.pwdConfirmLabel}</label>
                            <input type="text" class="omnia-secret" autocomplete="off" spellcheck="false" id="setup-password-confirm" placeholder="••••••••••••" required>
                        </div>
                        <div id="setup-error" class="setup-error" hidden></div>

                        <div class="setup-step-foot">
                            <button type="button" id="setup-form-back" class="btn btn-ghost">${t.back}</button>
                            <button type="submit" id="setup-submit-btn" class="btn btn-primary">${t.next}</button>
                        </div>
                    </div>
                </form>
            `;
    }

    // the wizard's step ('language' | 'kind' | 'form' | 'totp'), its language, what was typed (kept
    // across steps and language changes), the QR handed out for the typed username and the errors shown
    const wizard = { step: 'language', lang: 'en', kind: '', codeRequired: true, values: null, usernameEdited: false,
        enrolment: null, formError: '', totpError: '', busy: false };
    const KEPT = ['setup-code', 'setup-first-name', 'setup-last-name', 'setup-org', 'setup-username', 'setup-password', 'setup-password-confirm'];

    function renderSetupWizard() {
        const loginContainer = document.getElementById('login-form-container');
        if (!loginContainer || document.getElementById('setup-wizard-card')) return;
        loginContainer.style.display = 'none';

        const wizardCard = document.createElement('div');
        wizardCard.id = 'setup-wizard-card';
        wizardCard.className = 'login-card glass-panel setup-wizard';
        loginContainer.parentNode.appendChild(wizardCard);
        renderStep();
    }

    function renderStep() {
        const card = field('setup-wizard-card');
        const steps = window.OmniaSetupRecovery;
        if (wizard.step === 'language' && steps.languageStep) return steps.languageStep.render(card, wizard.lang, chooseLanguage);
        if (wizard.step === 'kind' && steps.kindStep) return steps.kindStep.render(card, wizard.kind, chooseKind, () => goTo('language'));
        if (wizard.step === 'totp' && steps.totpStep && wizard.enrolment) {
            return steps.totpStep.render(card, { enrolment: wizard.enrolment.data, error: wizard.totpError, busy: wizard.busy,
                onBack: () => goTo('form'), onSubmit: finish });
        }
        if (!wizard.kind) wizard.kind = 'company';
        card.innerHTML = wizardMarkup();
        wireForm();
    }

    function goTo(step) {
        snapshot();
        wizard.step = step;
        renderStep();
    }

    // the page switches language at once (the login page after setup keeps it), then the kind
    function chooseLanguage(lang) {
        wizard.lang = lang;
        wizard.step = window.OmniaSetupRecovery.kindStep ? 'kind' : 'form';
        if (i18n && i18n.setLanguage) return i18n.setLanguage(lang, true);
        renderStep();
    }

    function chooseKind(kind) {
        wizard.kind = kind;
        wizard.step = 'form';
        renderStep();
    }

    function snapshot() {
        if (!field('setup-form')) return;
        wizard.values = Object.assign({}, wizard.values);
        KEPT.forEach(id => { if (field(id)) wizard.values[id] = field(id).value; });
    }

    function restore() {
        const values = wizard.values || {};
        KEPT.forEach(id => { if (field(id)) field(id).value = values[id] || ''; });
        if (wizard.formError) showError(wizard.formError);
        wizard.formError = '';
    }

    function wireForm() {
        restore();
        field('setup-form').addEventListener('submit', handleSetupSubmit);
        field('setup-form-back').addEventListener('click', () => goTo('kind'));
        // the username follows the names until the person edits it; an emptied field follows them again
        const usernameInput = field('setup-username');
        usernameInput.addEventListener('input', () => { wizard.usernameEdited = usernameInput.value !== ''; });
        const follow = () => {
            if (!wizard.usernameEdited) usernameInput.value = proposeUsername(field('setup-first-name').value, field('setup-last-name').value);
        };
        ['setup-first-name', 'setup-last-name'].forEach(id => field(id).addEventListener('input', follow));
        withPasswordPolicy(policy => policy.attach(field('setup-password'),
            { username: () => usernameInput.value, usernameInput }));
    }

    // a language change (this wizard's first step or the login page) redraws the open step, keeping what was typed
    document.addEventListener('omnia-login-language', () => {
        if (!field('setup-wizard-card')) return;
        snapshot();
        renderStep();
    });

    function showError(text) {
        const errDiv = field('setup-error');
        errDiv.textContent = text;
        errDiv.hidden = false;
    }

    function readForm() {
        const kind = wizard.kind;
        return {
            kind,
            first_name: field('setup-first-name').value.trim(),
            last_name: field('setup-last-name').value.trim(),
            organization_name: kind === 'company' ? field('setup-org').value.trim() : '',
            username: field('setup-username').value.trim()
        };
    }

    async function handleSetupSubmit(e) {
        e.preventDefault();
        field('setup-error').hidden = true;

        const form = readForm();
        const pwd = field('setup-password').value;
        const wrong = identityError(form);
        if (wrong) return showError(i18n ? i18n.t(ERROR_KEYS[wrong]) : wrong);
        if (pwd !== field('setup-password-confirm').value) return showError(t.pwdMismatch);

        // the rule of GET /api/security/password-policy, as the meter under the field shows it
        const username = form.username;
        const unmet = await unmetPasswordRules(pwd, username);
        if (unmet) return showError(unmet);
        snapshot();
        wizard.values.form = form;

        // the QR of this username is kept while it is valid: going back and forth does not ask a new one
        const kept = wizard.enrolment;
        if (kept && kept.username === form.username && Date.now() < kept.until) return goTo('totp');
        const btn = field('setup-submit-btn');
        btn.disabled = true;
        try {
            const res = await post('/api/setup/two-factor', { username: form.username, setup_code: setupCode() });
            const data = await res.json();
            if (res.ok && data.enrolment) {
                // a minute of margin before the server's own expiry
                wizard.enrolment = { username: form.username, data, until: Date.now() + (Number(data.expires_in) - 60) * 1000 };
                wizard.totpError = '';
                return goTo('totp');
            }
            showError(refusal(res, data));
        } catch (err) {
            showError(t.setupConnectionError);
        }
        btn.disabled = false;
    }

    function setupCode() {
        return wizard.codeRequired ? String((wizard.values || {})['setup-code'] || '').trim() : '';
    }

    function post(url, body) {
        return fetch(`${getApiBase()}${url}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    }

    // A refusal in the page language: a known code, a weak password, else by status
    function refusal(res, data) {
        const known = data && Object.prototype.hasOwnProperty.call(ERROR_KEYS, data.code);
        const coded = known && i18n ? i18n.t(ERROR_KEYS[data.code]) : null;
        return coded || refusalText(data) || statusText(res.status, data);
    }

    // The last step: the setup with the code of the app; then the rescue key and the recovery codes
    async function finish(code) {
        const v = wizard.values;
        const form = v.form;
        const payload = { language: wizard.lang, install_kind: form.kind, first_name: form.first_name, last_name: form.last_name,
            username: form.username, password: v['setup-password'], setup_code: setupCode(),
            totp_enrolment: wizard.enrolment.data.enrolment, totp_code: code };
        if (form.kind === 'company') payload.organization_name = form.organization_name;
        wizard.busy = true;
        wizard.totpError = '';
        renderStep();
        try {
            const res = await post('/api/setup/initialize', payload);
            const data = await res.json();
            wizard.busy = false;
            if (res.ok && data.success) return showRescue(data, payload);
            if (TOTP_CODES.includes(data && data.code)) {
                wizard.totpError = refusal(res, data);
                return renderStep();
            }
            // an expired QR: a new one comes with the next "Next"
            if (data && data.code === 'totp_enrolment_invalid') wizard.enrolment = null;
            wizard.formError = refusal(res, data);
            wizard.step = 'form';
        } catch (err) {
            wizard.busy = false;
            wizard.totpError = t.setupConnectionError;
        }
        renderStep();
    }

    async function showRescue(data, payload) {
        const rescue = await rescueScreen;
        // never lose the key: without its screen it is shown here, as text
        if (!rescue) return field('setup-wizard-card').replaceChildren(document.createTextNode(String(data.rescue_key)));
        rescue.show({ rescueKey: data.rescue_key, recoveryCodes: data.recovery_codes, profile: data.profile,
            username: payload.username, password: payload.password, organization: data.organization_name });
    }

    function addStylesheet(href) {
        const link = document.createElement('link');
        link.rel = 'stylesheet';
        link.href = href;
        document.head.appendChild(link);
    }

    // The strength meter of the new-password fields (js/password_policy.js, it joins OmniaSetupRecovery), loaded once
    let policyScript = null;
    function withPasswordPolicy(callback) {
        if (!policyScript) {
            policyScript = new Promise(resolve => {
                const script = document.createElement('script');
                script.src = 'js/password_policy.js?v=1';
                script.onload = () => resolve(window.OmniaSetupRecovery.passwordPolicy || null);
                script.onerror = () => resolve(null);
                document.body.appendChild(script);
            });
        }
        policyScript.then(policy => { if (policy) callback(policy); });
    }

    let rescueScreen = Promise.resolve(null);

    // A module of the login page that joins OmniaSetupRecovery as `name` (null when it cannot load)
    function loadScript(src, name) {
        return new Promise(resolve => {
            const script = document.createElement('script');
            script.src = src;
            script.onload = () => resolve(window.OmniaSetupRecovery[name] || null);
            script.onerror = () => resolve(null);
            document.body.appendChild(script);
        });
    }

    // The rules of the password policy this password does not meet, in words (null when it meets
    // them, or when the rule cannot be loaded: the server checks it anyway). With the policy
    // switched off the server still wants 8 characters (setup_routes.rs).
    const SERVER_MIN_LENGTH = 8;
    async function unmetPasswordRules(password, username) {
        const policy = await new Promise(resolve => {
            withPasswordPolicy(resolve);
            setTimeout(() => resolve(null), 3000);
        });
        if (!policy) return null;
        const rules = policy.evaluate(await policy.load(), password, username);
        const unmet = rules.filter(rule => rule.state === 'unmet').map(rule => rule.text);
        if (!rules.length && Array.from(password).length < SERVER_MIN_LENGTH) {
            unmet.push(i18n ? i18n.t('password_policy.rule.length', { min: SERVER_MIN_LENGTH }) : `>= ${SERVER_MIN_LENGTH}`);
        }
        return unmet.length ? unmet.join(' · ') : null;
    }

    // A refusal of POST /api/setup/initialize in the page language: the server's own words are not
    // translated, so only its status is read (403 is a sealed setup or a wrong setup code)
    function statusText(status, data) {
        if (status === 429) return t.tooMany;
        if (status === 403) return /initiali[sz]ed|sealed/i.test(String((data && data.detail) || '')) ? t.sealed : t.setupCodeWrong;
        return t.setupFailed;
    }

    // A `weak_password` refusal in words (null for any other answer)
    function refusalText(data) {
        const policy = window.OmniaSetupRecovery.passwordPolicy;
        if (!data || data.detail !== 'weak_password' || !policy) return null;
        return policy.refusalText(data.reasons);
    }

    // Shared with js/setup_recovery_modal.js
    window.OmniaSetupRecovery = { t, getApiBase, loadTexts, format, withPasswordPolicy, refusalText };

    // Auto-trigger setup detection on page load
    window.addEventListener('DOMContentLoaded', () => {
        checkSetupState();
    });

    // The animated background is loaded from here because login.html is frozen by the parity tests.
    const background = document.createElement('script');
    background.src = 'js/login_background.js?v=1';
    document.body.appendChild(background);

    // The Disaster Recovery modal lives in its own module (login.html is frozen, so it is loaded from here).
    const recovery = document.createElement('script');
    recovery.src = 'js/setup_recovery_modal.js?v=1';
    document.body.appendChild(recovery);

    // "Unencrypted connection" notice (js/plain_http_notice.js, its hint says whether HTTPS is on): above the login card and the setup
    // wizard when this page was opened over http:// from another machine; the rescue key screen
    // shows it too, also on this machine
    function showPlainHttpNotice() {
        const plain = window.OmniaSetupRecovery.plainHttp;
        if (!plain || !plain.remotePlainHttp(window.location)) return;
        const container = document.querySelector('.login-container');
        if (!container) return;
        const old = document.getElementById('login-http-notice');
        if (old) old.remove();
        const box = plain.build(document, (key, params) => (i18n ? i18n.t(key, params) : key), window.location);
        box.id = 'login-http-notice';
        container.insertBefore(box, container.firstChild);
    }
    loadScript('js/plain_http_notice.js?v=2', 'plainHttp').then(p => Promise.all([loadTexts(), p && p.loadHint()])).then(showPlainHttpNotice);
    document.addEventListener('omnia-login-language', showPlainHttpNotice);

    const shield = document.createElement('script');
    shield.src = 'js/login_password_shield.js?v=1';
    document.body.appendChild(shield);
})();
