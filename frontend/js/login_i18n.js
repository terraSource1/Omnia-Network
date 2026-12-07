// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
/**
 * Omnia Network - Login page languages
 * login.html loads no i18n.js: this module gives the login page (and the modules it loads: setup,
 * recovery, two-factor step) the texts of js/locales/<lang>.json.
 *
 * The language is the one of the last user who logged in on this browser (only the language code
 * is kept, in localStorage), else the browser's; it is never guessed from the typed name. A picker
 * lets the user switch; a language picked here is saved to the account after the login, otherwise
 * the account's language (GET /api/auth/me/language) is the one the app opens in.
 *
 * API: window.OmniaLoginI18n = { lang, ready, t(key, params), apply(root), setLanguage(lang),
 * syncAfterLogin() }. Elements with data-i18n / data-i18n-placeholder / data-i18n-aria-label
 * are translated by apply(); after each language change the document gets an
 * `omnia-login-language` event so modules that build their own markup can re-render.
 *
 * login.html is frozen byte for byte and carries German placeholder texts: css/login.css keeps
 * them hidden until the first apply() marks <html> with `login-i18n-ready`. A language that cannot
 * be loaded falls back to English; a text found in neither keeps the page's own text.
 */

(function () {
    const SUPPORTED = ['it', 'de', 'en', 'fr', 'es'];
    // endonyms: each language is listed under its own name, whatever the page language
    const NAMES = { it: 'Italiano', de: 'Deutsch', en: 'English', fr: 'Français', es: 'Español' };
    const STORE_KEYS = ['omnia_language', 'omnia_lang'];
    const LANGUAGE_API = '/api/auth/me/language';
    const FALLBACK = 'en';
    const SHOW_TEXTS_AFTER_MS = 3000;

    function valid(raw) {
        const value = String(raw || '').trim().toLowerCase();
        return SUPPORTED.find(l => value.startsWith(l)) || null;
    }

    function stored() {
        try {
            return STORE_KEYS.map(k => valid(localStorage.getItem(k))).find(Boolean) || null;
        } catch (e) {
            return null;
        }
    }

    function remember(lang) {
        try {
            STORE_KEYS.forEach(k => localStorage.setItem(k, lang));
        } catch (e) { /* private mode: the page still works in the chosen language */ }
    }

    window.omniaLocales = window.omniaLocales || {};
    const loading = {};

    function load(lang) {
        if (window.omniaLocales[lang]) return Promise.resolve();
        if (!loading[lang]) {
            loading[lang] = fetch(`js/locales/${lang}.json`, { cache: 'no-cache' })
                .then(res => {
                    if (!res.ok) throw new Error(`HTTP ${res.status}`);
                    return res.json();
                })
                .then(dict => { window.omniaLocales[lang] = dict; })
                .catch(err => {
                    delete loading[lang];
                    console.warn(`[LoginI18n] locale ${lang} not loaded:`, err);
                    if (lang !== FALLBACK) return load(FALLBACK);
                });
        }
        return loading[lang];
    }

    const api = {
        lang: stored() || valid(navigator.language) || 'it',
        // true once the user switched language on this page
        picked: false,
        ready: null
    };

    // The text of the page language, else English, else null
    function lookup(key) {
        for (const lang of [api.lang, FALLBACK]) {
            const dict = window.omniaLocales[lang] || {};
            if (Object.prototype.hasOwnProperty.call(dict, key)) return String(dict[key]);
        }
        return null;
    }

    // Plain text: callers put it in textContent / attributes, never in innerHTML unescaped
    api.t = function (key, params) {
        const found = lookup(key);
        const text = found === null ? key : found;
        if (!params) return text;
        return text.replace(/\{(\w+)\}/g, (m, name) => (name in params ? String(params[name]) : m));
    };

    // A key missing from every loaded language leaves the element's own text
    api.apply = function (root) {
        const scope = root || document;
        document.documentElement.lang = api.lang;
        const each = (attr, set) => scope.querySelectorAll(`[${attr}]`).forEach(el => {
            const text = lookup(el.getAttribute(attr));
            if (text !== null) set(el, text);
        });
        each('data-i18n', (el, text) => { el.textContent = text; });
        each('data-i18n-placeholder', (el, text) => el.setAttribute('placeholder', text));
        each('data-i18n-aria-label', (el, text) => el.setAttribute('aria-label', text));
        document.documentElement.classList.add('login-i18n-ready');
    };

    // The tagline under the title in login.html has no data-i18n of its own
    function markTagline() {
        const tagline = document.querySelector('.login-logo p');
        if (tagline && !tagline.hasAttribute('data-i18n')) tagline.setAttribute('data-i18n', 'login_i18n.tagline');
    }

    function applyAll() {
        api.apply(document);
        document.dispatchEvent(new CustomEvent('omnia-login-language', { detail: { lang: api.lang } }));
    }

    api.setLanguage = function (lang, byUser) {
        const next = valid(lang);
        if (!next) return api.ready;
        api.lang = next;
        if (byUser) {
            api.picked = true;
            remember(next);
        }
        const picker = document.getElementById('login-language');
        if (picker) picker.value = next;
        api.ready = load(next).then(applyAll);
        return api.ready;
    };

    // After a successful login: a language picked on this page goes to the account; otherwise
    // the account's language wins. Either way it is remembered for the next visit and the app.
    // The session is the HttpOnly cookie the login just set.
    api.syncAfterLogin = async function () {
        const headers = { 'Content-Type': 'application/json' };
        try {
            if (api.picked) {
                await fetch(LANGUAGE_API, { method: 'PUT', headers, credentials: 'same-origin', body: JSON.stringify({ language: api.lang }) });
            } else {
                const res = await fetch(LANGUAGE_API, { headers, credentials: 'same-origin' });
                const lang = res.ok ? valid((await res.json()).language) : null;
                if (lang) api.lang = lang;
            }
        } catch (e) {
            console.warn('[LoginI18n] account language not synchronised:', e);
        }
        remember(api.lang);
        return api.lang;
    };

    function buildPicker() {
        const card = document.getElementById('login-form-container');
        if (!card || document.getElementById('login-language')) return;
        const wrap = document.createElement('div');
        wrap.className = 'login-language';
        const select = document.createElement('select');
        select.id = 'login-language';
        select.className = 'login-language-select';
        select.setAttribute('data-testid', 'login-language');
        select.setAttribute('data-i18n-aria-label', 'login_i18n.language_label');
        SUPPORTED.forEach(lang => {
            const option = document.createElement('option');
            option.value = lang;
            option.textContent = NAMES[lang];
            select.appendChild(option);
        });
        select.value = api.lang;
        select.addEventListener('change', () => api.setLanguage(select.value, true));
        wrap.appendChild(select);
        card.insertBefore(wrap, card.firstChild);
    }

    window.OmniaLoginI18n = api;
    markTagline();
    buildPicker();
    api.setLanguage(api.lang, false);
    // a stalled language download never leaves the login texts hidden
    setTimeout(() => document.documentElement.classList.add('login-i18n-ready'), SHOW_TEXTS_AFTER_MS);
})();
