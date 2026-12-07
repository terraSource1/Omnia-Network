// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
/**
 * Omnia Network - Login Password Shield
 * Browsers offer to save any field that is, or ever was, a password input (Chrome remembers the
 * original type even after it changes). login.html is frozen byte for byte by the parity tests, so
 * its password input is replaced here by a fresh text input masked with CSS (.omnia-secret), with the
 * shared show/hide button of js/components/secret_reveal.js.
 */

(function () {
    const old = document.getElementById('password');
    if (!old || old.type !== 'password') return;

    const field = document.createElement('input');
    for (const attr of old.attributes) {
        if (attr.name !== 'type') field.setAttribute(attr.name, attr.value);
    }
    field.type = 'text';
    field.className = 'omnia-secret';
    field.autocomplete = 'off';
    field.value = old.value;
    old.replaceWith(field);

    // The eye icon in login.html switches the input type, which would bring the password input back.
    // It gives way to the eye button every secret field gets (js/components/secret_reveal.js), which
    // only adds a class: the field stays a masked text input.
    const eye = document.querySelector('[data-testid="toggle-password"]');
    if (eye) eye.remove();
    window.togglePassword = function () {
        const home = window.Omnia || window.OmniaSetupRecovery;
        if (home && home.secretReveal) home.secretReveal.toggle(field);
    };
    const reveal = document.createElement('script');
    reveal.src = 'js/components/secret_reveal.js?v=1';
    document.body.appendChild(reveal);
})();
