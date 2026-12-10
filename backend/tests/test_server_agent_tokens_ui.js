// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Threat model 2026-12-10, T-013: the per-server agent tokens panel
// (frontend/js/views/server_agent_tokens.js) driven with /api/server/agent-tokens mocked. Checks:
// every key in the five languages; a token is created only for a named server id; the refusal
// codes become messages; a token without a server is shown as refused; every server value is escaped.
//
//   node backend/tests/test_server_agent_tokens_ui.js
const assert = require('assert');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');
const read = rel => fs.readFileSync(path.join(ROOT, rel), 'utf8');

new Function('window', read('frontend/js/core.js').match(/window\.escapeHTML = function[\s\S]*?\n\};/)[0])(global);

const LOCALES = {};
for (const lang of ['it', 'de', 'en', 'fr', 'es']) {
    const host = {};
    new Function('window', read(`frontend/js/locales/${lang}.js`))(host);
    LOCALES[lang] = host.omniaLocales[lang];
}
const EN = LOCALES.en;
global.t = (key, params = {}) => {
    if (!(key in EN)) throw new Error('missing key ' + key);
    return EN[key].replace(/\{(\w+)\}/g, (m, name) => (name in params ? String(params[name]) : m));
};
const E = (key, params) => escapeHTML(t(key, params));

const SRC = read('frontend/js/views/server_agent_tokens.js');
{
    const keys = new Set(SRC.match(/'server_tokens\.[a-z_.]+'/g).map(k => k.slice(1, -1)));
    for (const [lang, table] of Object.entries(LOCALES)) {
        for (const key of keys) assert.ok(typeof table[key] === 'string' && table[key].length > 0, `${lang} ${key}`);
    }
    assert.ok(!/type="password"/.test(SRC), 'no password field');
}

const EVIL = '"><img src=x onerror=alert(1)>';

// ---- browser stand-ins
const posts = [];
const toasts = [];
let listReply = { tokens: [], legacy_servers: [] };
let postReply = { ok: true, status: 200, data: { id: 3, token: 'omnia-srv-' + 'a'.repeat(64) } };
const inputs = { '#srv-tok-label': { value: '' }, '#srv-tok-server': { value: '' } };
const slot = { isConnected: true, innerHTML: '', querySelector: sel => inputs[sel] || null };

global.window = global;
global.canDo = () => true;
global.showToast = (message, type) => toasts.push([message, type]);
global.Omnia = {
    api: {
        get: async () => listReply,
        post: async (url, body) => { posts.push([url, body]); return postReply; },
        delete: async () => ({ ok: true, status: 200, data: {} })
    }
};
new Function('window', SRC)(global);
const panel = Omnia.serverAgentTokens;

(async () => {
    // a bound token, and one of an earlier build that never named a server
    listReply = { tokens: [{ id: 1, label: 'web' + EVIL, server_id: 'web-1' + EVIL }, { id: 2, label: '', server_id: null }], legacy_servers: ['old' + EVIL] };
    await panel.refresh(slot);
    const html = slot.innerHTML;
    assert.ok(!html.includes(EVIL), 'every server value is escaped');
    assert.ok(html.includes(E('server_tokens.bound', { id: 'web-1' + EVIL })));
    assert.ok(html.includes(E('server_tokens.unbound')), 'a token without a server is shown as refused');
    assert.ok(html.includes('id="srv-tok-server"') && html.includes(E('server_tokens.server_id')), 'the server id field');

    // no server id: nothing is sent
    inputs['#srv-tok-server'].value = '   ';
    await panel.create();
    assert.strictEqual(posts.length, 0);
    assert.deepStrictEqual(toasts.pop(), [t('server_tokens.server_required'), 'error']);

    // the token is created for the named server
    inputs['#srv-tok-server'].value = ' web-2 ';
    inputs['#srv-tok-label'].value = 'Web 2';
    await panel.create();
    assert.deepStrictEqual(posts.pop(), ['/api/server/agent-tokens', { label: 'Web 2', server_id: 'web-2' }]);
    assert.strictEqual(panel.state.created, 'omnia-srv-' + 'a'.repeat(64));

    // refusal codes become messages; an unknown code is the generic error
    for (const [code, key] of [['server_bound_to_other_token', 'server_tokens.server_taken'], ['server_id_required', 'server_tokens.server_required'], [EVIL, 'server_tokens.error'], ['__proto__', 'server_tokens.error']]) {
        postReply = { ok: false, status: 409, data: { code } };
        await panel.create();
        assert.deepStrictEqual(toasts.pop(), [t(key), 'error'], code);
    }
    console.log('server agent tokens UI: ok');
})().catch(e => { console.error(e); process.exit(1); });
