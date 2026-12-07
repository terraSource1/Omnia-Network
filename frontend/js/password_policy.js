// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Network - Password strength meter (session 19k)
// Shows each rule of GET /api/security/password-policy as met / not met while a new password is
// typed: setup page, rescue and support resets, user create/edit. The server checks the same rule
// when the password is saved (refusal `weak_password` with `reasons`); the common-password list
// stays on the server, so that rule is shown as "checked when saving".
// Loaded by app.js and, on the login page (no i18n.js there), by js/setup_and_recovery.js.
// API: { load(), evaluate(policy, password, username), attach(input, options), refusalText(reasons) },
// published as Omnia.passwordPolicy in the app and OmniaSetupRecovery.passwordPolicy on the login page.

(function () {
    const MAX_LENGTH = 128;
    const DEFAULT_POLICY = { enabled: true, min_length: 12, min_classes: 3, block_common: true, block_username: true };
    // literal keys (test_i18n_unused_keys finds them here)
    // refusal texts of the self-defence tab (part D, keys self_defense.*), shared by every password form
    const REASON_KEYS = {
        too_short: 'self_defense.weak_reason.too_short',
        few_classes: 'self_defense.weak_reason.few_classes',
        common: 'self_defense.weak_reason.common',
        contains_username: 'self_defense.weak_reason.contains_username',
        too_long: 'self_defense.weak_reason.too_long'
    };
    const RULE_KEYS = {
        length: 'password_policy.rule.length',
        classes: 'password_policy.rule.classes',
        common: 'password_policy.rule.common',
        username: 'password_policy.rule.username',
        too_long: 'password_policy.rule.too_long'
    };
    let policyRequest = null;

    // App: i18n.js's t(); login page: OmniaLoginI18n.t(); both return plain text (textContent only)
    function tr(key, params) {
        if (typeof window.t === 'function') return window.t(key, params);
        if (window.OmniaLoginI18n) return window.OmniaLoginI18n.t(key, params);
        return key;
    }

    function load() {
        if (!policyRequest) {
            policyRequest = fetch('/api/security/password-policy', { credentials: 'same-origin' })
                .then(res => (res.ok ? res.json() : DEFAULT_POLICY))
                .then(policy => Object.assign({}, DEFAULT_POLICY, policy || {}))
                .catch(() => {
                    policyRequest = null;
                    return Object.assign({}, DEFAULT_POLICY);
                });
        }
        return policyRequest;
    }

    function classCount(password) {
        const tests = [/\p{Ll}/u, /\p{Lu}/u, /[0-9]/, /[^\p{L}\p{N}]/u];
        return tests.filter(re => re.test(password)).length;
    }

    // [{id, state: 'met' | 'unmet' | 'server' | 'pending', text}] for the rules the policy has switched
    // on; an empty field is neutral ('pending'): nothing is green or red before the first character
    function evaluate(policy, password, username) {
        if (!policy || !policy.enabled) return [];
        const value = String(password || '');
        const length = Array.from(value).length;
        const user = String(username || '').trim().toLowerCase();
        const verdict = met => (length === 0 ? 'pending' : met ? 'met' : 'unmet');
        const rules = [
            { id: 'length', state: verdict(length >= policy.min_length), text: tr(RULE_KEYS.length, { min: policy.min_length }) },
            { id: 'classes', state: verdict(classCount(value) >= policy.min_classes), text: tr(RULE_KEYS.classes, { min: policy.min_classes }) }
        ];
        if (policy.block_common) rules.push({ id: 'common', state: 'server', text: tr(RULE_KEYS.common) });
        if (policy.block_username) {
            const contains = Array.from(user).length >= 3 && value.toLowerCase().includes(user);
            rules.push({ id: 'username', state: verdict(!contains), text: tr(RULE_KEYS.username) });
        }
        if (length > MAX_LENGTH) rules.push({ id: 'too_long', state: 'unmet', text: tr(RULE_KEYS.too_long, { max: MAX_LENGTH }) });
        return rules;
    }

    function render(list, rules) {
        list.replaceChildren(...rules.map(rule => {
            const item = document.createElement('li');
            item.className = 'password-policy-rule';
            item.dataset.rule = rule.id;
            item.dataset.state = rule.state;
            item.textContent = rule.text;
            return item;
        }));
        list.hidden = rules.length === 0;
    }

    // options: { username: () => string, optional: true when an empty field means "unchanged" }
    function attach(input, options) {
        if (!input || input.dataset.passwordPolicy === 'on') return null;
        input.dataset.passwordPolicy = 'on';
        const opts = options || {};
        const list = document.createElement('ul');
        list.className = 'password-policy-meter';
        list.setAttribute('aria-live', 'polite');
        list.hidden = true;
        input.insertAdjacentElement('afterend', list);
        let policy = null;
        const update = () => {
            if (!policy || (opts.optional && !input.value)) {
                list.hidden = true;
                return;
            }
            render(list, evaluate(policy, input.value, typeof opts.username === 'function' ? opts.username() : ''));
        };
        input.addEventListener('input', update);
        if (opts.usernameInput) opts.usernameInput.addEventListener('input', update);
        load().then(loaded => {
            policy = loaded;
            update();
        });
        return list;
    }

    // The text for a `weak_password` refusal, with its reasons when the server sent known ones
    function refusalText(reasons) {
        const parts = (Array.isArray(reasons) ? reasons : [])
            .filter(reason => Object.prototype.hasOwnProperty.call(REASON_KEYS, reason))
            .map(reason => tr(REASON_KEYS[reason], { max: MAX_LENGTH }));
        if (parts.length === 0) return tr('self_defense.error.weak_password');
        return tr('self_defense.error.weak_password_reasons', { reasons: parts.join(', ') });
    }

    // no window global of its own: it joins the namespace of the page that loaded it
    const home = window.OmniaSetupRecovery || window.Omnia;
    if (home) home.passwordPolicy = { load, evaluate, attach, refusalText };
})();
