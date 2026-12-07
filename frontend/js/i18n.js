// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia i18n Translation Engine
// used only in this module
let _omniaReverseDict;
window.omniaLocales = window.omniaLocales || {};

window.getSystemLanguage = function() {
    const raw = (window.currentLang || (typeof localStorage !== 'undefined' && (localStorage.getItem('omnia_lang') || localStorage.getItem('omnia_language'))) || (typeof document !== 'undefined' && document.documentElement && document.documentElement.lang) || 'it').toLowerCase();
    return ['de', 'en', 'fr', 'es', 'it'].find(l => raw.startsWith(l)) || 'it';
};

const initialLang = window.getSystemLanguage();
window.currentLang = initialLang;
if (typeof localStorage !== 'undefined') {
    localStorage.setItem('omnia_lang', initialLang);
    localStorage.setItem('omnia_language', initialLang);
}
window.i18n = window.omniaLocales;

// Only the active language is downloaded, plus English as fallback (RAM budget). app.js waits for
// this promise before loading the other modules. A failed download leaves t() returning the key.
function loadLocale(lang) {
    // a static file, not an API answer: plain fetch (test_i18n_placeholders injects it)
    return fetch(`js/locales/${lang}.json`, { cache: 'no-cache' })
        .then(res => {
            if (!res.ok) throw new Error(`HTTP ${res.status}`);
            return res.json();
        })
        .then(dict => { window.omniaLocales[lang] = dict; })
        .catch(err => console.error(`Failed to load locale ${lang}:`, err));
}
window.omniaI18nReady = Promise.all([...new Set([initialLang, 'en'])].map(loadLocale));

// Named placeholders: fillPlaceholders('Found {count}', { count: 3 }) -> 'Found 3'. A placeholder with no
// param stays visible. Values are inserted as they are: escape device, scan or user data before it reaches HTML.
function fillPlaceholders(text, params) {
    if (!params || typeof text !== 'string') return text;
    return text.replace(/\{(\w+)\}/g, (match, name) => (Object.prototype.hasOwnProperty.call(params, name) ? String(params[name]) : match));
}

function t(key, params) {
    const lang = window.currentLang || 'it';
    const currentDict = (window.omniaLocales && window.omniaLocales[lang]) || {};
    if (currentDict[key] !== undefined) {
        return fillPlaceholders(currentDict[key], params);
    }
    // Strict neutral fallback: English -> key
    const enDict = (window.omniaLocales && window.omniaLocales['en']) || {};
    if (enDict[key] !== undefined) {
        return fillPlaceholders(enDict[key], params);
    }
    return key;
}

// Canonical global _T helper supporting all 5 languages with smart dictionary bridge
window._T = function(deText, itText, enText, frText, esText) {
    const lang = (window.currentLang || (window.getSystemLanguage ? window.getSystemLanguage() : 'it')).toLowerCase();

    if (lang === 'it' && itText !== undefined) return itText;
    if (lang === 'de' && deText !== undefined) return deText;
    if (lang === 'en' && enText !== undefined) return enText;
    if (lang === 'fr' && frText !== undefined) return frText;
    if (lang === 'es' && esText !== undefined) return esText;

    // Smart Dictionary Bridge: if specific translation was not passed,
    // search current 1,263-key dictionaries for deText or itText
    if (window.omniaLocales) {
        if (!_omniaReverseDict) {
            _omniaReverseDict = {};
            ['it', 'de', 'en', 'fr', 'es'].forEach(srcLang => {
                const dict = window.omniaLocales[srcLang] || {};
                Object.keys(dict).forEach(k => {
                    const text = String(dict[k]).trim();
                    if (text && !_omniaReverseDict[text]) {
                        _omniaReverseDict[text] = k;
                    }
                });
            });
        }
        const lookupKey = _omniaReverseDict[String(itText || '').trim()] || _omniaReverseDict[String(deText || '').trim()] || _omniaReverseDict[String(enText || '').trim()];
        if (lookupKey && window.omniaLocales[lang] && window.omniaLocales[lang][lookupKey]) {
            return window.omniaLocales[lang][lookupKey];
        }
        if (lang !== 'en' && lookupKey && window.omniaLocales['en'] && window.omniaLocales['en'][lookupKey]) {
            return window.omniaLocales['en'][lookupKey];
        }
    }

    if (lang === 'it') return itText || enText || deText || '';
    if (lang === 'de') return deText || enText || itText || '';
    if (lang === 'en') return enText || itText || deText || '';
    if (lang === 'fr') return frText || enText || itText || deText || '';
    if (lang === 'es') return esText || enText || itText || deText || '';
    return enText || itText || deText || '';
};
window.t = t;

// Like t(), but returns '' when the key has no translation, so `tOpt(key) || fallback` uses the fallback
function tOpt(key, params) {
    const val = t(key, params);
    return val === key ? '' : val;
}
window.tOpt = tOpt;

// A server text in the user's language. The backend sends a text as a code ({code, params},
// backend/src/server_msg.rs) next to its old Italian/German text: serverText(msg, oldText) renders
// t('server_msg.' + code, params), a param that is itself a {code, params} first. Without a code,
// or with a code this build has no translation for, it returns the old text (a plain string as
// the first argument is returned as it is). The result is plain text: escape it before HTML.
function serverText(msgOrText, fallback) {
    if (typeof msgOrText === 'string') return msgOrText;
    const isMsg = value => value && typeof value === 'object' && typeof value.code === 'string';
    const render = msg => {
        const params = {};
        Object.entries(msg.params && typeof msg.params === 'object' ? msg.params : {}).forEach(([name, value]) => {
            params[name] = isMsg(value) ? render(value) : (value === null || value === undefined ? '' : value);
        });
        return tOpt('server_msg.' + msg.code, params);
    };
    const text = isMsg(msgOrText) ? render(msgOrText) : '';
    return text || (fallback === null || fallback === undefined ? '' : String(fallback));
}
window.serverText = serverText;

function applyStaticTranslations() {
    try {
        const lang = window.currentLang || (window.getSystemLanguage ? window.getSystemLanguage() : 'it');
        if (document.documentElement) {
            document.documentElement.lang = lang;
        }

        // 1. Data-i18n standard text translation
        document.querySelectorAll('[data-i18n]').forEach(el => {
            const key = el.getAttribute('data-i18n');
            const translation = t(key);
            if (translation && translation !== key) {
                el.textContent = translation;
            }
        });

        // 1b. Data-i18n-ph placeholder translation
        document.querySelectorAll('[data-i18n-ph]').forEach(el => {
            const key = el.getAttribute('data-i18n-ph');
            const translation = t(key);
            if (translation && translation !== key) {
                el.setAttribute('placeholder', translation);
            }
        });

        // 1c. Data-i18n-title native tooltip translation
        document.querySelectorAll('[data-i18n-title]').forEach(el => {
            const key = el.getAttribute('data-i18n-title');
            const translation = t(key);
            if (translation && translation !== key) {
                el.setAttribute('title', translation);
            }
        });

        // 2. Data-i18n-tooltip attributes translation
        document.querySelectorAll('[data-i18n-tooltip]').forEach(el => {
            const key = el.getAttribute('data-i18n-tooltip');
            const translation = t(key);
            if (translation && translation !== key) {
                el.setAttribute('data-tooltip', translation);
                el.removeAttribute('title');
            }
        });

        // 3. Topbar navigation buttons
        const btnBack = document.querySelector('button[aria-label="Back"], button[aria-label="Indietro"], button[data-action="back"]');
        if (btnBack) {
            btnBack.setAttribute('data-tooltip', tOpt('btn_back_tooltip') || 'Back');
            btnBack.removeAttribute('title');
        }
        const btnFwd = document.querySelector('button[aria-label="Forward"], button[aria-label="Avanti"], button[data-action="forward"]');
        if (btnFwd) {
            btnFwd.setAttribute('data-tooltip', tOpt('btn_forward_tooltip') || 'Forward');
            btnFwd.removeAttribute('title');
        }
        const btnReload = document.querySelector('button[aria-label="Reload application"], button[aria-label="Ricarica applicazione"], button[data-action="reload"]');
        if (btnReload) {
            btnReload.setAttribute('data-tooltip', tOpt('btn_reload_tooltip') || 'Reload');
            btnReload.removeAttribute('title');
        }
        const btnHome = document.querySelector('button[aria-label="Home"]');
        if (btnHome) {
            btnHome.setAttribute('data-tooltip', tOpt('btn_home_tooltip') || 'Home');
            btnHome.removeAttribute('title');
        }
        const btnMulti = document.getElementById('btn-open-multi-window');
        if (btnMulti) {
            btnMulti.setAttribute('data-tooltip', tOpt('btn_multi_window_tooltip') || 'Dual Monitor');
            btnMulti.removeAttribute('title');
        }
        const btnScale = document.getElementById('btn-screen-scale');
        if (btnScale) {
            btnScale.setAttribute('data-tooltip', tOpt('screen_scale_badge_tooltip') || 'Fit Monitor');
            btnScale.removeAttribute('title');
        }
        const btnFs = document.getElementById('btn-fullscreen');
        if (btnFs) {
            btnFs.setAttribute('data-tooltip', tOpt('btn_fullscreen_tooltip') || 'Fullscreen');
            btnFs.removeAttribute('title');
        }
        const searchInput = document.querySelector('.search-bar input');
        if (searchInput) {
            searchInput.setAttribute('placeholder', tOpt('topbar_search_ph') || 'Search...');
            searchInput.removeAttribute('title');
        }
        const profileBtn = document.getElementById('topbar-profile-btn');
        if (profileBtn) {
            profileBtn.setAttribute('data-tooltip', tOpt('user_profile_tooltip') || 'User Profile');
            profileBtn.removeAttribute('title');
        }
        const avatar = document.getElementById('user-avatar');
        if (avatar) {
            avatar.setAttribute('data-tooltip', tOpt('user_profile_tooltip') || 'User Profile');
            avatar.removeAttribute('title');
        }

        const agentBtn = document.getElementById('topbar-agent-hub-btn');
        if (agentBtn) {
            // the automations badge carries the real count (agent_hub.js)
            if (window.OmniaPowerTools && typeof window.OmniaPowerTools.renderAutomationBadge === 'function') {
                window.OmniaPowerTools.renderAutomationBadge();
            }
            agentBtn.setAttribute('data-tooltip', t('topbar_agents_tooltip'));
            agentBtn.removeAttribute('title');
        }

        // Spotlight search trigger
        const searchTriggerText = document.getElementById('topbar-search-trigger-text');
        if (searchTriggerText) {
            searchTriggerText.textContent = tOpt('spotlight_search_btn') || 'Suchen...';
        }
        const searchTrigger = document.getElementById('topbar-search-trigger');
        if (searchTrigger) {
            searchTrigger.setAttribute('data-tooltip', tOpt('spotlight_search_btn_tooltip') || 'Search views, devices, IPs or press Ctrl+K');
            searchTrigger.removeAttribute('title');
        }

        // Tour button
        const tourBtnText = document.getElementById('topbar-tour-btn-text');
        if (tourBtnText) {
            tourBtnText.textContent = tOpt('tour_btn') || 'Tour-Guide';
        }
        const tourBtn = document.getElementById('topbar-tour-btn');
        if (tourBtn) {
            tourBtn.setAttribute('data-tooltip', tOpt('tour_btn_tooltip') || 'Start Interactive Guided Tour');
            tourBtn.removeAttribute('title');
        }

        // Remove any remaining native title attributes to prevent duplicate browser tooltips
        document.querySelectorAll('.tooltip-btn, [data-tooltip]').forEach(el => {
            el.removeAttribute('title');
        });

        // 4. User Profile Topbar Dropdown
        const profileDropdown = document.getElementById('topbar-profile-dropdown');
        if (profileDropdown) {
            // Direct semantic ID updates
            const profileTitle = document.getElementById('dropdown-profile-title');
            const profileSub = document.getElementById('dropdown-profile-sub');
            if (profileTitle) profileTitle.textContent = tOpt('profile_view') || 'View Profile';
            if (profileSub) profileSub.textContent = tOpt('profile_view_sub') || 'Detailed card, permissions and network roles';

            const settingsTitle = document.getElementById('dropdown-settings-title');
            const settingsSub = document.getElementById('dropdown-settings-sub');
            if (settingsTitle) settingsTitle.textContent = tOpt('profile_settings') || 'Settings & Preferences';
            if (settingsSub) settingsSub.textContent = tOpt('profile_settings_sub') || 'System configuration';

            const myMenuTitle = document.getElementById('dropdown-mymenu-title');
            const myMenuSub = document.getElementById('dropdown-mymenu-sub');
            if (myMenuTitle) myMenuTitle.textContent = tOpt('settings.my_menu.title') || 'My menu';
            if (myMenuSub) myMenuSub.textContent = tOpt('profile_my_menu_sub') || 'Entries of the left menu';

            const passwordTitle = document.getElementById('dropdown-password-title');
            const passwordSub = document.getElementById('dropdown-password-sub');
            if (passwordTitle) passwordTitle.textContent = tOpt('my_password.menu_title') || 'Change password';
            if (passwordSub) passwordSub.textContent = tOpt('my_password.menu_sub') || 'Your login password';

            const aboutTitle = document.getElementById('dropdown-about-title');
            const aboutSub = document.getElementById('dropdown-about-sub');
            if (aboutTitle) aboutTitle.textContent = tOpt('about.menu_title') || 'About Omnia';
            if (aboutSub) aboutSub.textContent = tOpt('about.menu_sub') || 'Licence, version and source code';

            const logoutTitle = document.getElementById('dropdown-logout-title');
            const logoutSub = document.getElementById('dropdown-logout-sub');
            if (logoutTitle) logoutTitle.textContent = tOpt('logout') || 'Logout';
            if (logoutSub) logoutSub.textContent = tOpt('profile_logout_sub') || 'End work session';

            // Resilient index fallback if IDs are missing (0: Profile, 1: Settings, 2: Logout)
            const items = profileDropdown.querySelectorAll('.profile-dropdown-item');
            if (items[0] && !profileTitle) {
                const strong = items[0].querySelector('strong');
                const small = items[0].querySelector('small');
                if (strong) strong.textContent = tOpt('profile_view') || 'View Profile';
                if (small) small.textContent = tOpt('profile_view_sub') || 'Detailed card, permissions and network roles';
            }
            if (items[1] && !settingsTitle) {
                const strong = items[1].querySelector('strong');
                const small = items[1].querySelector('small');
                if (strong) strong.textContent = tOpt('profile_settings') || 'Settings & Preferences';
                if (small) small.textContent = tOpt('profile_settings_sub') || 'System configuration';
            }
            if (items[2] && !logoutTitle) {
                const strong = items[2].querySelector('strong');
                const small = items[2].querySelector('small');
                if (strong) strong.textContent = tOpt('logout') || 'Logout';
                if (small) small.textContent = tOpt('profile_logout_sub') || 'End work session';
            }

            const topUsername = document.getElementById('dropdown-top-username');
            if (topUsername && (!window.currentUser || !window.currentUser.username)) {
                topUsername.textContent = tOpt('user_label_default') || 'Utente';
            }
            const dropUsername = document.getElementById('dropdown-username');
            if (dropUsername && (!window.currentUser || !window.currentUser.username)) {
                dropUsername.textContent = tOpt('user_label_default') || 'Utente';
            }
            const dropUserRole = document.getElementById('dropdown-user-role');
            if (dropUserRole && (!window.currentUser || !window.currentUser.role)) {
                dropUserRole.textContent = tOpt('user_role_admin') || 'Administrator';
            }
            const dropUserSede = document.getElementById('dropdown-user-sede-val');
            if (dropUserSede && (!window.currentUser || !window.currentUser.assigned_location)) {
                dropUserSede.textContent = '—';
            }
        }

        // 5. Sidebar Footer Settings Button
        const settingsNavBtn = document.getElementById('nav-btn-settings');
        if (settingsNavBtn) {
            settingsNavBtn.setAttribute('data-tooltip', tOpt('settings') || 'Settings');
            const spanText = settingsNavBtn.querySelector('.nav-link-text');
            if (spanText) spanText.textContent = tOpt('settings') || 'Settings';
        }

        const nav = window.Omnia && window.Omnia.nav;
        if (nav && typeof nav.updateSidebarToggleUI === 'function') nav.updateSidebarToggleUI();
        if (typeof updateTopbarUserInfo === 'function') updateTopbarUserInfo();
        if (typeof updateTopbarSedeSwitcher === 'function') updateTopbarSedeSwitcher();
    } catch (e) {
        console.warn("applyStaticTranslations error:", e);
    }
}
window.applyStaticTranslations = applyStaticTranslations;

// The language belongs to the account (GET/PUT /api/auth/me/language): the login page applies
// it, a change here is saved there. keepalive lets the request finish across the reload.
window.saveUserLanguage = function(lang) {
    Omnia.api.put('/api/auth/me/language', { language: lang }, { keepalive: true }).catch(err => console.warn('Language not saved to the account:', err));
};

// Only the active dictionary is in memory, so a new language needs a page reload
function changeLanguage(lang) {
    lang = (lang || 'it').toLowerCase();
    const validLang = ['de', 'en', 'fr', 'es', 'it'].find(l => lang.startsWith(l)) || 'it';
    localStorage.setItem('omnia_lang', validLang);
    localStorage.setItem('omnia_language', validLang);
    window.saveUserLanguage(validLang);
    window.location.reload();
}
window.omniaChangeLanguage = changeLanguage;
window.changeLanguage = changeLanguage;
window.changeSystemLanguage = changeLanguage;

window.omniaI18nReady.then(() => {
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', applyStaticTranslations);
    } else {
        applyStaticTranslations();
    }
});

// Global Validation Handler: Provides localized HTML5 validation messages in all 5 languages
window.addEventListener('invalid', function(e) {
    const raw = (window.currentLang || (typeof localStorage !== 'undefined' && localStorage.getItem('omnia_lang')) || 'en').toLowerCase();
    const lang = ['de', 'en', 'fr', 'es', 'it'].find(l => raw.startsWith(l)) || 'en';

    const messages = {
        de: {
            missing: 'Bitte füllen Sie dieses Feld aus.',
            type: 'Bitte geben Sie einen gültigen Wert ein.',
            pattern: 'Bitte halten Sie sich an das vorgegebene Format.'
        },
        it: {
            missing: 'Compila questo campo.',
            type: 'Inserisci un valore valido.',
            pattern: 'Rispetta il formato richiesto.'
        },
        en: {
            missing: 'Please fill out this field.',
            type: 'Please enter a valid value.',
            pattern: 'Please match the requested format.'
        },
        fr: {
            missing: 'Veuillez remplir ce champ.',
            type: 'Veuillez saisir une valeur valide.',
            pattern: 'Veuillez respecter le format requis.'
        },
        es: {
            missing: 'Por favor, rellene este campo.',
            type: 'Por favor, introduzca un valor válido.',
            pattern: 'Por favor, respete el formato requerido.'
        }
    };

    const cur = messages[lang] || messages['en'];
    if (e.target.validity.valueMissing) {
        e.target.setCustomValidity(cur.missing);
    } else if (e.target.validity.typeMismatch) {
        e.target.setCustomValidity(cur.type);
    } else if (e.target.validity.patternMismatch) {
        e.target.setCustomValidity(cur.pattern);
    } else {
        e.target.setCustomValidity(cur.missing);
    }
}, true);

window.addEventListener('input', function(e) {
    if (e.target && typeof e.target.setCustomValidity === 'function') {
        e.target.setCustomValidity('');
    }
}, true);

window.addEventListener('change', function(e) {
    if (e.target && typeof e.target.setCustomValidity === 'function') {
        e.target.setCustomValidity('');
    }
}, true);

