// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Session 4h (automatic frontend checks, agent E). Checks:
// - every literal key given to t()/tOpt() exists in the five locales (A2 "status_broken", A4);
// - the LAN scanner settings follow the admin level (IT Manager too), not the "Administrator" role (A1);
// - the backup card and the Backup/Snapshot buttons are rendered for the admin level only (C1, C4);
// - texts that name a Configuration tab name one that exists, in every language (A3, C8, D1);
// - the login page: no German before the language is applied, English when the language cannot be
//   loaded, the tagline translated, no fixed "Disaster Recovery" (C2, C3).
//
//   node backend/tests/test_s4h_checker_fixes.js
const assert = require('assert');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');
const read = rel => fs.readFileSync(path.join(ROOT, rel), 'utf8');
const LANGS = ['it', 'de', 'en', 'fr', 'es'];

const LOCALES = {};
for (const lang of LANGS) {
    const host = {};
    new Function('window', read(`frontend/js/locales/${lang}.js`))(host);
    LOCALES[lang] = host.omniaLocales[lang];
}

// 1. literal keys exist (dynamic prefixes ending in "." or "_" are left out)
(function literalKeysExist() {
    // login_two_factor.js has its own t() that adds a prefix
    const SKIP = new Set(['login_two_factor.js']);
    const missing = [];
    const walk = dir => {
        for (const name of fs.readdirSync(dir)) {
            const full = path.join(dir, name);
            if (fs.statSync(full).isDirectory()) {
                if (name !== 'locales' && name !== 'vendor') walk(full);
                continue;
            }
            if (!name.endsWith('.js') || SKIP.has(name)) continue;
            for (const line of fs.readFileSync(full, 'utf8').split('\n')) {
                const code = line.replace(/^\s*(\/\/|\*).*$/, '').replace(/\s\/\/\s.*$/, '');
                for (const m of code.matchAll(/\b(?:tOpt|t)\(\s*['"]([A-Za-z0-9_.]+)['"]/g)) {
                    if (/[._]$/.test(m[1])) continue;
                    for (const lang of LANGS) {
                        if (!(m[1] in LOCALES[lang])) missing.push(`${path.relative(ROOT, full)}: ${m[1]} (${lang})`);
                    }
                }
            }
        }
    };
    walk(path.join(ROOT, 'frontend', 'js'));
    assert.deepStrictEqual(missing, [], 'keys used by the code but missing from a locale');
})();

// 2. scanner settings: the admin level of window.canDo, like the server (A1); no dead fallback (A6)
(function scannerAdminLevel() {
    for (const rel of ['frontend/js/views/fleet_scanner.js', 'frontend/js/views/fleet_scanner_modals.js']) {
        const src = read(rel);
        assert.ok(!/role === 'Administrator'/.test(src), `${rel} still checks the Administrator role only`);
        assert.ok(src.includes("window.canDo('admin')"), `${rel} does not use canDo('admin')`);
    }
    assert.ok(!read('frontend/js/views/fleet_scanner_modals.js').includes('scan-interval-input'));
})();

// 3. backups (C1, C4)
(function backupsAdminOnly() {
    global.Omnia = { settings: { placeLabel: s => s, scopeLabel: s => s, roleName: r => r } };
    global.t = key => {
        assert.ok(key in LOCALES.en, 'missing key ' + key);
        return LOCALES.en[key];
    };
    global.escapeHTML = s => String(s);
    global.window = global;
    new Function(read('frontend/js/views/settings_system.js'))();
    const render = level => {
        global.canDo = need => need !== 'admin' || level === 'admin';
        return Omnia.settings.renderSettingsSystemTab({ activeTab: 'system', currentLang: 'en', user: {} });
    };
    const admin = render('admin');
    assert.ok(admin.includes('openBackupRecoveryModal') && admin.includes('settings-backups-list'));
    const worker = render('operational');
    assert.ok(!worker.includes('openBackupRecoveryModal'), 'backup buttons shown below the admin level');
    assert.ok(!worker.includes('settingsDownloadBackup') && !worker.includes('settings-backups-list'));

    const settings = read('frontend/js/views/settings.js');
    assert.ok(!settings.includes('>Backup & Recovery<'), 'fixed English label in settings.js');
    // session 4i: the Backup/Snapshot buttons left the page header; they live in Sistema › Backup e
    // ripristino, which is drawn for Admins only
    assert.ok(!settings.includes('settings-teleporter-bar'), 'the old header bar is back');
    assert.ok(/canManageSystem \? sec\('backup', part\(S\.renderSettingsSystemTab, ctx\)\)/.test(settings),
        'the backup section is not limited to canManageSystem');
})();

// 4. texts that send the user to a Configuration tab name an existing tab (A3, C8, D1)
(function pathsNameExistingTabs() {
    const PATHS = {
        // session 4i: Configurazione → group → section (settings_catalog.js)
        'iot.advice.no_channel': ['config.group.alerts.name'],
        'digests.card.empty': ['config.group.security.name', 'config.sec.automations.name'],
        'digests.error.activity_off': ['config.group.security.name', 'config.sec.automations.name'],
        'updates.manual.windows_service': ['config.group.system.name', 'config.sec.backup.name']
    };
    for (const lang of LANGS) {
        const dict = LOCALES[lang];
        for (const [key, tabs] of Object.entries(PATHS)) {
            for (const tab of tabs) {
                assert.ok(dict[key].includes(`→ ${dict[tab]}`), `${lang} ${key} does not name "${dict[tab]}"`);
            }
        }
        assert.ok(!dict['login_i18n.forgot_password'].includes('Disaster Recovery'), `${lang} forgot_password`);
    }
    assert.notStrictEqual(LOCALES.es['role.name.worker'], LOCALES.en['role.name.worker'], 'es role.name.worker is English');
})();

// 5. login page texts (C2, C3)
(async function loginTexts() {
    assert.ok(!read('frontend/js/login_page.js').includes("showCustomAlert('Disaster Recovery')"));
    assert.ok(/html:not\(\.login-i18n-ready\) \[data-i18n\]/.test(read('frontend/css/login.css')),
        'login.css does not hide the frozen German texts before the language is applied');

    const el = (attrs, text) => ({
        attrs: { ...attrs }, textContent: text,
        getAttribute(n) { return n in this.attrs ? this.attrs[n] : null; },
        hasAttribute(n) { return n in this.attrs; },
        setAttribute(n, v) { this.attrs[n] = String(v); }
    });
    const signIn = el({ 'data-i18n': 'login_i18n.sign_in' }, 'Anmelden');
    const unknown = el({ 'data-i18n': 'login_i18n.no_such_key' }, 'Eigener Text');
    const user = el({ 'data-i18n-placeholder': 'login_i18n.username_placeholder', placeholder: 'Benutzername' }, '');
    const tagline = el({}, 'Enterprise Operations & Network Platform');
    const all = [signIn, unknown, user, tagline];
    const classes = new Set();
    const doc = {
        documentElement: { lang: '', classList: { add: c => classes.add(c) } },
        getElementById: () => null,
        querySelector: sel => (sel === '.login-logo p' ? tagline : null),
        querySelectorAll: sel => {
            const attr = sel.replace(/^\[|\]$/g, '');
            return all.filter(e => e.hasAttribute(attr));
        },
        dispatchEvent: () => true
    };
    const fetched = [];
    const fakeFetch = url => {
        fetched.push(url);
        if (url.includes('/de.json')) return Promise.resolve({ ok: false, status: 500 });
        const lang = url.match(/\/(\w+)\.json/)[1];
        return Promise.resolve({ ok: true, json: () => Promise.resolve(LOCALES[lang]) });
    };
    const win = { omniaLocales: {} };
    const storage = { getItem: () => 'de', setItem: () => {} };
    const quiet = { warn: () => {} };
    new Function('window', 'document', 'localStorage', 'navigator', 'fetch', 'CustomEvent', 'console',
        read('frontend/js/login_i18n.js'))(win, doc, storage, { language: 'de' }, fakeFetch, function () {}, quiet);
    assert.ok(!classes.has('login-i18n-ready'), 'texts shown before the language was applied');
    await win.OmniaLoginI18n.ready;
    assert.deepStrictEqual(fetched, ['js/locales/de.json', 'js/locales/en.json']);
    assert.ok(classes.has('login-i18n-ready'));
    assert.strictEqual(signIn.textContent, LOCALES.en['login_i18n.sign_in']);
    assert.strictEqual(user.attrs.placeholder, LOCALES.en['login_i18n.username_placeholder']);
    assert.strictEqual(unknown.textContent, 'Eigener Text', 'a missing key must keep the page text');
    assert.strictEqual(tagline.attrs['data-i18n'], 'login_i18n.tagline');
    assert.strictEqual(tagline.textContent, LOCALES.en['login_i18n.tagline']);
    console.log('test_s4h_checker_fixes: OK');
})().catch(err => {
    console.error(err);
    process.exit(1);
});
