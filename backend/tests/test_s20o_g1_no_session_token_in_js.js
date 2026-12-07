// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Security test 2026-11-16, M1: the session lives only in the HttpOnly cookie. No frontend script
// keeps a session token in localStorage or sends one as `Authorization: Bearer` (the only Bearer
// text left is the MCP token snippet the admin copies for an external AI client).
const assert = require('assert');
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const FRONTEND = path.join(__dirname, '..', '..', 'frontend');
const JS = path.join(FRONTEND, 'js');
// shows the command an admin pastes into an MCP client: a Bearer of an MCP token, never sent by Omnia
const MCP_SNIPPET = path.join(JS, 'views', 'mcp_token_form.js');

function walk(dir) {
    return fs.readdirSync(dir, { withFileTypes: true }).flatMap(entry => {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) return entry.name === 'locales' ? [] : walk(full);
        return /\.(js|html)$/.test(entry.name) ? [full] : [];
    });
}

const files = walk(FRONTEND);
const read = file => fs.readFileSync(file, 'utf8');

// 1. no script builds an Authorization: Bearer header
const bearer = files.filter(f => f !== MCP_SNIPPET && /Bearer/.test(read(f))).map(f => path.relative(FRONTEND, f));
assert.deepStrictEqual(bearer, [], `scripts that send a Bearer session token: ${bearer.join(', ')}`);

// 2. no script reads a token out of the user profile
const tokenReads = files
    .filter(f => /(?<!delete\s+)\b(userData|profile|currentUser|omniaUser)\.token\b/.test(read(f)))
    .map(f => path.relative(FRONTEND, f));
assert.deepStrictEqual(tokenReads, [], `scripts that read a session token from the profile: ${tokenReads.join(', ')}`);

// 3. every place that stores the profile drops a token field first (an older server, a cached answer)
const storers = files.filter(f => /localStorage\.setItem\(\s*['"]omnia_user['"]/.test(read(f)));
assert.ok(storers.length >= 3, `expected the login, the setup and core.js to store the profile, found ${storers.length}`);
for (const file of storers) {
    assert.ok(/delete\s+\w+\.token\s*;/.test(read(file)), `${path.relative(FRONTEND, file)} stores omnia_user without dropping a token field`);
}

// 4. behaviour: completeLogin stores no token, and the language sync after login sends no Authorization
function element() {
    return { style: {}, hidden: false, value: '', textContent: '', innerText: '', className: '', id: '', firstChild: null,
        classList: { add() {}, remove() {} },
        addEventListener() {}, appendChild() {}, insertBefore() {}, setAttribute() {}, querySelector() { return null; } };
}

function sandbox() {
    const store = new Map();
    const fetches = [];
    const elements = new Map();
    const document = {
        getElementById(id) {
            if (!elements.has(id)) elements.set(id, element());
            return elements.get(id);
        },
        createElement: () => element(),
        querySelector: () => null,
        querySelectorAll: () => [],
        addEventListener() {},
        dispatchEvent() {},
        documentElement: element()
    };
    const localStorage = {
        getItem: k => (store.has(k) ? store.get(k) : null),
        setItem: (k, v) => store.set(k, String(v)),
        removeItem: k => store.delete(k)
    };
    const fetch = async (url, options = {}) => {
        fetches.push({ url, options });
        return { ok: true, status: 200, json: async () => ({ language: 'en' }) };
    };
    const window = { location: { protocol: 'http:', search: '', href: 'http://omnia.lan/login.html' }, addEventListener() {}, omniaLocales: {} };
    const context = { window, document, localStorage, fetch, navigator: { language: 'en' }, console, setTimeout() {}, URLSearchParams,
        CustomEvent: function CustomEvent() {}, Event: function Event() {} };
    window.document = document;
    window.localStorage = localStorage;
    window.fetch = fetch;
    vm.createContext(context);
    return { context, store, fetches };
}

(async () => {
    const { context, store, fetches } = sandbox();
    vm.runInContext(read(path.join(JS, 'login_i18n.js')), context, { filename: 'login_i18n.js' });
    vm.runInContext(read(path.join(JS, 'login_page.js')), context, { filename: 'login_page.js' });

    vm.runInContext("completeLogin({ username: 'walt', role: 'Worker', assigned_location: 'Hannover', token: 'SECRET-TOKEN' })", context);
    const saved = JSON.parse(store.get('omnia_user'));
    assert.strictEqual(saved.username, 'walt', 'the profile is kept for the dashboard');
    assert.ok(!('token' in saved), 'completeLogin must not keep a session token in localStorage');
    for (const [key, value] of store) assert.ok(!String(value).includes('SECRET-TOKEN'), `token leaked into localStorage.${key}`);

    fetches.length = 0;
    await context.window.OmniaLoginI18n.syncAfterLogin('SECRET-TOKEN');
    const sync = fetches.filter(f => String(f.url).includes('/api/auth/me/language'));
    assert.strictEqual(sync.length, 1, 'the account language is read once after the login');
    const headers = sync[0].options.headers || {};
    assert.ok(!Object.keys(headers).some(h => h.toLowerCase() === 'authorization'), 'the language sync must rely on the cookie, not a Bearer');
    assert.strictEqual(sync[0].options.credentials, 'same-origin');

    console.log('OK: no session token in localStorage or in a Bearer header (M1)');
})().catch(err => {
    console.error(err);
    process.exit(1);
});
