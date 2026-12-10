// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Network - First-run setup, last screen: the emergency rescue key (copy, download, confirm
// it is saved, then the automatic login). Moved out of js/setup_and_recovery.js (500-line limit),
// which loads it after a successful setup; no window global of its own: it joins OmniaSetupRecovery.
// Since session 4j it also shows the recovery codes of the two-step verification set up in the
// wizard, and enters with the session the setup opened (no second login, no second code).
// API: OmniaSetupRecovery.rescueKey = { show({ rescueKey, recoveryCodes, profile, username, password, organization }) }

(function () {
    const { t, getApiBase } = window.OmniaSetupRecovery;

    function tr(key) {
        const i18n = window.OmniaLoginI18n;
        return i18n ? i18n.t(key) : key;
    }

    function esc(value) {
        return String(value === null || value === undefined ? '' : value)
            .replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#039;' })[c]);
    }

    function markup(rescueKey, recoveryCodes) {
        const codes = (recoveryCodes || []).map(code => `<li>${esc(code)}</li>`).join('');
        return `
                <div class="setup-rescue-card">
                    <h2 class="setup-rescue-title">${t.rescueTitle}</h2>
                    <p class="rescue-installation">${t.installationLabel}: <strong id="rescue-installation-name"></strong></p>
                    <p class="setup-rescue-warning">${t.rescueWarning}</p>
                    <div id="rescue-http-slot"></div>
                    <div class="setup-rescue-key"><span id="rescue-key-text">${esc(rescueKey)}</span></div>
                    <div class="setup-rescue-actions">
                        <button type="button" id="copy-rescue-btn" class="btn">${t.copyBtn}</button>
                        <button type="button" id="download-rescue-btn" class="btn">${t.downloadBtn}</button>
                    </div>
                    ${codes ? `<h3 class="setup-rescue-subtitle">${esc(tr('two_factor.recovery_title'))}</h3>
                    <p class="setup-hint">${esc(tr('two_factor.recovery_notice'))}</p>
                    <ol id="rescue-recovery-codes" class="setup-recovery-codes">${codes}</ol>` : ''}
                    <label class="setup-rescue-confirm">
                        <input type="checkbox" id="confirm-saved-check">
                        <span>${t.confirmSaved}</span>
                    </label>
                    <button type="button" id="enter-omnia-btn" class="btn btn-primary btn-block" disabled>${t.accessBtn}</button>
                </div>`;
    }

    // what the downloaded file holds: the key, the username and the recovery codes
    function fileText(rescueKey, recoveryCodes, username) {
        const codes = (recoveryCodes || []).length ? `\nRecovery codes (two-step verification, each one once):\n${recoveryCodes.join('\n')}\n` : '';
        return 'OMNIA NETWORK - EMERGENCY RESCUE KEY\n' +
            '====================================\n' +
            `Rescue Key:  ${rescueKey}\n` +
            `Username:    ${username}\n` +
            `Generated:   ${new Date().toISOString()}\n${codes}\n` +
            `${t.rescueFileNote}\n`;
    }

    // The session the setup opened (password and code just proved); without it, the login
    function enter(profile, username, password) {
        if (profile && profile.username) {
            const kept = Object.assign({}, profile);
            // the session is the HttpOnly cookie: never keep a token where scripts read it
            delete kept.token;
            localStorage.setItem('omnia_user', JSON.stringify(kept));
            localStorage.setItem('omnia_login_time', new Date().toLocaleString());
            localStorage.setItem('omnia_login_timestamp', Date.now().toString());
            localStorage.setItem('omnia_active_sede', kept.assigned_location || '');
            // the first-run questions come next, in the app (js/views/neighbour_wizard.js)
            localStorage.setItem('omnia_first_run_wizard', '1');
            window.location.href = 'index.html';
            return Promise.resolve();
        }
        return legacyLogin(username, password);
    }

    async function legacyLogin(username, password) {
        try {
            const loginRes = await fetch(`${getApiBase()}/api/login`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ username, password })
            });
            const userData = loginRes.ok ? await loginRes.json() : null;
            // with two-step verification the login page asks the code
            if (userData && !userData.two_factor_required) {
                delete userData.token;
                localStorage.setItem('omnia_user', JSON.stringify(userData));
                window.location.href = 'index.html';
                return;
            }
        } catch (e) { /* the login page below */ }
        window.location.reload();
    }

    // opts = { rescueKey, recoveryCodes, profile, username, password, organization }
    function show(opts) {
        if (document.getElementById('rescue-key-modal')) return;
        const modal = document.createElement('div');
        modal.id = 'rescue-key-modal';
        modal.className = 'setup-rescue-overlay';
        modal.innerHTML = markup(opts.rescueKey, opts.recoveryCodes);
        document.body.appendChild(modal);
        // typed by the person: text only, never HTML
        document.getElementById('rescue-installation-name').textContent = opts.organization || '';
        showHttpNotice();

        const copyBtn = document.getElementById('copy-rescue-btn');
        copyBtn.onclick = () => {
            navigator.clipboard.writeText(opts.rescueKey);
            copyBtn.textContent = t.copied;
            setTimeout(() => { copyBtn.textContent = t.copyBtn; }, 2000);
        };
        document.getElementById('download-rescue-btn').onclick = () => {
            const blob = new Blob([fileText(opts.rescueKey, opts.recoveryCodes, opts.username)], { type: 'text/plain' });
            const a = document.createElement('a');
            a.href = URL.createObjectURL(blob);
            a.download = `omnia_rescue_key_${opts.username}.txt`;
            a.click();
        };
        const check = document.getElementById('confirm-saved-check');
        const enterBtn = document.getElementById('enter-omnia-btn');
        check.onchange = () => { enterBtn.disabled = !check.checked; };
        enterBtn.onclick = () => enter(opts.profile, opts.username, opts.password);
    }

    // Plain HTTP (js/plain_http_notice.js): what it means for this PC and for the others, right
    // after the first account exists (the login page language)
    function showHttpNotice() {
        const plain = window.OmniaSetupRecovery.plainHttp;
        const slot = document.getElementById('rescue-http-slot');
        const i18n = window.OmniaLoginI18n;
        if (!plain || !slot || window.location.protocol !== 'http:') return;
        slot.appendChild(plain.build(document, (key, params) => (i18n ? i18n.t(key, params) : key), window.location));
    }

    window.OmniaSetupRecovery.rescueKey = { show };
})();
