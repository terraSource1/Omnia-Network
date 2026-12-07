// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Login page script (was inline in login.html, moved out for the CSP)
// js/login_password_shield.js later replaces togglePassword and the password field.
// Texts come from js/login_i18n.js (window.OmniaLoginI18n, loaded just before this file).

function loginText(key) {
    return window.OmniaLoginI18n ? window.OmniaLoginI18n.t(key) : key;
}

function showCustomAlert(msg) {
    document.getElementById('custom-alert-text').innerText = msg;
    const overlay = document.getElementById('custom-alert-overlay');
    overlay.style.display = 'flex';
    // Trigger reflow for css transition
    void overlay.offsetWidth;
    overlay.style.opacity = '1';
    document.getElementById('custom-alert-box').style.transform = 'translateY(0)';
}

function togglePassword() {
    const pwd = document.getElementById('password');
    if (pwd.type === 'password') {
        pwd.type = 'text';
    } else {
        pwd.type = 'password';
    }
}

// A session was opened (password, or password then second factor): store the profile and enter.
// The session itself is only the HttpOnly cookie; a token field is never stored (scripts must not read it).
function completeLogin(userData) {
    const profile = Object.assign({}, userData);
    delete profile.token;
    // Save to local storage for the dashboard
    localStorage.setItem('omnia_user', JSON.stringify(profile));
    localStorage.setItem('omnia_login_time', new Date().toLocaleString());
    localStorage.setItem('omnia_login_timestamp', Date.now().toString());
    localStorage.setItem('omnia_active_sede', userData.assigned_location || '');

    // Play animation
    document.getElementById('login-form-container').style.display = 'none';
    document.getElementById('loading-container').style.display = 'flex';

    setTimeout(() => {
        window.location.href = 'index.html';
    }, 1200);
}

// login.html is frozen with a German error text; it is hidden, and emptied here so no language leaks
(document.getElementById('error-msg') || {}).textContent = '';

document.getElementById('login-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const uInput = document.getElementById('username');
    const pInput = document.getElementById('password');
    const u = uInput ? uInput.value : '';
    const p = pInput ? pInput.value : '';
    const errorMsg = document.getElementById('error-msg');
    
    errorMsg.style.display = 'none';

    // Immediately clears the password input field from the DOM to prevent browser auto-save
    if (pInput) pInput.value = '';

    try {
        const apiBase = (window.location.protocol.startsWith('http'))
            ? ''
            : 'http://127.0.0.1:8000';
        const response = await fetch(`${apiBase}/api/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username: u, password: p })
        });

        if (response.ok) {
            const userData = await response.json();

            // Clears the username input and destroys the form from the DOM
            if (uInput) uInput.value = '';

            // Second factor (code or Admin enrolment): js/login_two_factor.js syncs the language and
            // finishes with completeLogin; this answer carries no session token yet
            if (window.OmniaTwoFactorLogin && window.OmniaTwoFactorLogin.handle(userData)) return;

            // The app opens in the account's language (or the one just picked here)
            if (window.OmniaLoginI18n) await window.OmniaLoginI18n.syncAfterLogin();
            completeLogin(userData);
        } else {
            // plain HTTP from another PC while Omnia's own HTTPS is on (session 4n B): open the https:// address
            const refusal = response.status === 403 ? await response.json().catch(() => null) : null;
            errorMsg.style.display = 'block';
            errorMsg.innerText = loginText(refusal && refusal.code === 'https_required' ? 'login_i18n.https_required' : 'login_i18n.error_denied');
        }
    } catch (err) {
        console.error(err);
        errorMsg.style.display = 'block';
        errorMsg.innerText = loginText('login_i18n.error_connection');
    }
});

// The idle expiry notice (session_timer.js sends ?expired=1), in the login page language
function showSessionExpired() {
    const ready = window.OmniaLoginI18n ? window.OmniaLoginI18n.ready : Promise.resolve();
    ready.then(() => showCustomAlert(loginText('session.expiry.expired_notice')));
}

// Checks whether user was logged out due to expired security session and loads branding
window.addEventListener('DOMContentLoaded', async () => {
    const logoutReason = localStorage.getItem('omnia_logout_reason');
    if (logoutReason) {
        localStorage.removeItem('omnia_logout_reason');
        showCustomAlert(logoutReason);
    }
    if (new URLSearchParams(window.location.search).get('expired') === '1') showSessionExpired();

    try {
        const res = await fetch('/api/system/branding');
        if (res.ok) {
            const data = await res.json();
            const b = data.branding;
            if (b) {
                if (b.has_custom_logo && b.logo_url) {
                    const img = document.getElementById('login-logo-img');
                    if (img) {
                        img.src = b.logo_url;
                        img.alt = String(b.company_name || '');
                        img.hidden = false;
                    }
                }
                if (b.company_name && b.company_name !== 'Omnia-Network') {
                    const title = document.getElementById('login-company-title');
                    if (title) title.innerHTML = `<span class="us-fw-800 us-c-fg-white">${String(b.company_name).replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#039;'})[c])}</span>`;
                }
            }
        }
    } catch(e) {}
});

// Custom alert overlay: a click on the backdrop fades it out; any click on the overlay hides it
// 300 ms later, as the inline handler did
function dismissCustomAlertBackdrop(overlay, event) {
    if (event.target === overlay) overlay.style.opacity = 0;
    setTimeout(() => overlay.style.display = 'none', 300);
}

function closeCustomAlert() {
    document.getElementById('custom-alert-overlay').style.opacity = '0';
    setTimeout(() => document.getElementById('custom-alert-overlay').style.display = 'none', 300);
}

// Session 4j: the page only signs in, there is no free registration (anyone on the LAN could make
// an account). Under the form: "No account? Ask the administrator"; "Forgot your password?" opens
// an explanation (a user asks the administrator, only the administrator uses the emergency key).
// login.html is frozen byte for byte, so these parts are built here, as nodes with data-i18n keys
// that js/login_i18n.js translates on every language change.
const loginHelp = (function () {
    const HELP_ID = 'login-account-help';

    // the emergency key (Disaster Recovery modal of js/setup_recovery_modal.js): the administrator only
    function openRescueKey() {
        if (window.openDisasterRecoveryModal) {
            window.openDisasterRecoveryModal();
        } else {
            showCustomAlert(loginText('login_i18n.recovery_unavailable'));
        }
    }

    // a key not loaded yet stays empty: login_i18n.js fills it when the language arrives
    function node(tag, className, key) {
        const el = document.createElement(tag);
        if (className) el.className = className;
        if (key) {
            el.setAttribute('data-i18n', key);
            const text = loginText(key);
            el.textContent = text === key ? '' : text;
        }
        return el;
    }

    function button(className, key, onClick) {
        const el = node('button', className, key);
        el.type = 'button';
        el.addEventListener('click', onClick);
        return el;
    }

    function build() {
        const form = document.getElementById('login-form');
        if (!form || document.getElementById(HELP_ID)) return;
        const help = node('section', 'login-help', '');
        help.id = HELP_ID;
        help.hidden = true;
        const user = node('div', 'login-help-who', '');
        user.append(node('strong', '', 'login_i18n.help.user_title'), node('p', '', 'login_i18n.help.user_text'));
        const admin = node('div', 'login-help-who', '');
        admin.append(node('strong', '', 'login_i18n.help.admin_title'), node('p', '', 'login_i18n.help.admin_text'),
            button('btn btn-sm', 'login_i18n.help.use_rescue_key', openRescueKey));
        help.append(node('h2', 'login-help-title', 'login_i18n.forgot_password'), user, admin,
            // a plain kit button: a ghost one has the light theme's dark text, unseen on this dark card (V3-17)
            button('btn btn-sm login-help-close', 'login_i18n.help.close', () => toggle(false)));
        const options = form.querySelector('.options-row');
        if (options) options.insertAdjacentElement('afterend', help);
        else form.appendChild(help);
        form.appendChild(node('p', 'login-no-account', 'login_i18n.no_account'));
    }

    function toggle(open) {
        build();
        const help = document.getElementById(HELP_ID);
        if (!help) return;
        help.hidden = open === undefined ? !help.hidden : !open;
        const link = document.querySelector('[data-on-click="openRecoveryOrAlert"]');
        if (link) link.setAttribute('aria-expanded', String(!help.hidden));
    }

    build();
    return { build, toggle };
})();

// "Forgot your password?" link of login.html (its handler name is frozen with the page); false keeps
// its href="#" from changing the address
function openRecoveryOrAlert() {
    loginHelp.toggle();
    return false;
}
