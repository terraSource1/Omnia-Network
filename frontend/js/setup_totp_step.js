// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Network - First-run setup, two-step verification (session 4j): the QR of a fresh secret for
// the authenticator app (POST /api/setup/two-factor, asked by js/setup_and_recovery.js before this
// step), the same secret as text for typing by hand, and the 6-digit code that has to be right
// before the setup finishes. The QR holds the secret for the app only, never the password. The
// guide reuses the texts of the enrolment at login (two_factor.guide.*), which no longer comes after.
// Loaded by js/setup_and_recovery.js; no window global of its own: it joins OmniaSetupRecovery.
// API: OmniaSetupRecovery.totpStep = { render(card, step) } with
//      step = { enrolment: {secret, qr_svg}, error, busy, onBack(), onSubmit(code) }

(function () {
    const CODE = /^\d{6}$/;
    // how the QR works (literal keys for the unused-keys check)
    const GUIDE = ['two_factor.guide.step_app', 'two_factor.guide.step_scan', 'two_factor.guide.step_code', 'two_factor.guide.step_recovery'];

    function tr(key) {
        const i18n = window.OmniaLoginI18n;
        return i18n ? i18n.t(key) : key;
    }

    function esc(value) {
        return String(value === null || value === undefined ? '' : value)
            .replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#039;' })[c]);
    }

    // a data: image, never markup in the page (the server's SVG is plain ASCII)
    function qrImage(svg) {
        if (!svg) return '';
        let src;
        try { src = `data:image/svg+xml;base64,${window.btoa(svg)}`; } catch (e) { return ''; }
        return `<img class="setup-totp-qr" src="${esc(src)}" width="200" height="200" alt="${esc(tr('two_factor.qr_alt'))}">`;
    }

    // the secret in groups of four, easier to type by hand
    function grouped(secret) {
        return String(secret || '').replace(/(.{4})(?=.)/g, '$1 ');
    }

    function markup(step) {
        const guide = GUIDE.map(key => `<li>${esc(tr(key))}</li>`).join('');
        return `
            <div class="setup-wizard-head">
                <h2>${esc(tr('setup.totp.title'))}</h2>
                <p>${esc(tr('setup.totp.intro'))}</p>
            </div>
            <div class="setup-totp">
                <div class="setup-totp-qr-box">${qrImage(step.enrolment.qr_svg)}</div>
                <div class="setup-totp-body">
                    <ol class="setup-totp-guide">${guide}</ol>
                    <p class="setup-hint">${esc(tr('two_factor.setup_manual'))}</p>
                    <code id="setup-totp-secret" class="setup-totp-secret">${esc(grouped(step.enrolment.secret))}</code>
                </div>
            </div>
            <p class="setup-hint setup-privacy">${esc(tr('setup.totp.qr_note'))}</p>
            <form id="setup-totp-form" autocomplete="off">
                <div class="input-group">
                    <label class="setup-label" for="setup-totp-code">${esc(tr('setup.totp.code_label'))}</label>
                    <input type="text" id="setup-totp-code" class="setup-totp-code" inputmode="numeric" maxlength="6"
                        autocomplete="one-time-code" spellcheck="false" placeholder="000000" required>
                </div>
                <div id="setup-totp-error" class="setup-error"${step.error ? '' : ' hidden'}>${esc(step.error || '')}</div>
                <div class="setup-step-foot">
                    <button type="button" id="setup-totp-back" class="btn btn-ghost">${esc(tr('setup.wizard.back'))}</button>
                    <button type="submit" id="setup-totp-submit" class="btn btn-primary"${step.busy ? ' disabled' : ''}>${esc(tr(step.busy ? 'setup.wizard.initializing' : 'setup.totp.finish'))}</button>
                </div>
            </form>`;
    }

    function showError(text) {
        const box = document.getElementById('setup-totp-error');
        box.textContent = text;
        box.hidden = !text;
    }

    function render(card, step) {
        card.innerHTML = markup(step);
        const input = document.getElementById('setup-totp-code');
        document.getElementById('setup-totp-back').addEventListener('click', step.onBack);
        document.getElementById('setup-totp-form').addEventListener('submit', event => {
            event.preventDefault();
            const code = String(input.value || '').replace(/\s+/g, '');
            if (!CODE.test(code)) return showError(tr('setup.totp.code_format'));
            showError('');
            return step.onSubmit(code);
        });
        if (typeof input.focus === 'function') input.focus();
    }

    window.OmniaSetupRecovery.totpStep = { render };
})();
