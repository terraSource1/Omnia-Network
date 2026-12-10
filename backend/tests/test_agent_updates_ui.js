// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Session 20b-conn C: agent updates (frontend/js/views/agent_updates.js) driven with
// /api/endpoint/agents/updates mocked. Checks: Admin only; releases, switch and agents drawn with
// every server value escaped and codes only through the key tables; the switch saves {auto};
// "update now" asks first and posts to the agent's route; server refusals map to their texts;
// the history of one agent opens and closes; every key exists in the five languages; each package
// says whether it is release-signed and an update done without it shows as a warning (T-014).
//
//   node backend/tests/test_agent_updates_ui.js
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
console.debug = () => {};

const SRC = read('frontend/js/views/agent_updates.js');
{
    const keys = new Set(SRC.match(/'agent_update\.[a-z_.0-9]+'/g).map(k => k.slice(1, -1)));
    assert.ok(keys.size > 40);
    for (const [lang, table] of Object.entries(LOCALES)) {
        for (const key of keys) assert.ok(typeof table[key] === 'string' && table[key].length > 0, `${lang} ${key}`);
    }
    assert.ok(!/style=/.test(SRC) && !/type="password"/.test(SRC));
}

const EVIL = '"><img src=x onerror=alert(1)>';
const DATA = {
    status: 'success', auto: false,
    releases: [
        { platform: 'linux-x86_64', os: 'linux', package: true, signed: true, release_signature: 'valid', version: '0.3.0' },
        { platform: 'windows-x86_64', os: 'windows', package: true, signed: false, release_signature: 'invalid', version: null },
        { platform: 'linux-arm64', os: 'other', package: true, signed: true, release_signature: EVIL, version: '0.3.0' }
    ],
    agents: [
        { id: 7, hostname: EVIL, os: 'linux', version: '0.2.0' + EVIL, latest: '0.3.0', update_available: true, requested: null,
          last_event: { at: 1700000000, event: 'rolled_back', from: '0.2.0', to: '0.3.0', detail: 'new_binary_did_not_report' } },
        { id: 8, hostname: 'pc-2', os: 'windows', version: '0.3.0', latest: null, update_available: false, requested: null,
          last_event: { at: 1700000000, event: 'failed', from: '0.2.0', to: '0.3.0', detail: '<b>bogus</b>' } },
        { id: 9, hostname: 'srv-3', os: 'linux', version: '0.2.0', latest: '0.3.0', update_available: true, requested: { at: 1700000100, by: 'admin' },
          last_event: { at: 1700000000, event: 'done', from: '0.1.0', to: '0.2.0', detail: 'not_release_signed' } }
    ]
};

let admin = true;
let confirmReply = true;
let postError = null;
const calls = [];
const toasts = [];
const checkbox = { checked: true };
const win = {
    canDo: () => admin,
    showToast: (message, type) => toasts.push([message, type]),
    showConfirmDialog: async () => confirmReply
};
global.Omnia = {
    endpoint: {},
    api: {
        get: async (url, opts) => {
            calls.push(['GET', url, opts]);
            if (url.endsWith('/update-history')) return { status: 'success', events: [{ at: 1700000000, event: 'requested', from: '0.2.0', to: '0.3.0', detail: '', actor: EVIL }] };
            return { ok: true, status: 200, data: DATA };
        },
        put: async (url, body) => {
            calls.push(['PUT', url, body]);
            return { status: 'success' };
        },
        post: async (url, body) => {
            calls.push(['POST', url, body]);
            if (postError) throw postError;
            return { status: 'success' };
        }
    }
};
new Function('window', SRC)(win);
const updates = Omnia.endpoint.updates;

(async () => {
    // ---- 1. Admin only: nothing drawn, nothing asked
    const slot = { innerHTML: 'old', querySelector: () => checkbox };
    admin = false;
    await updates.mount(slot);
    assert.strictEqual(slot.innerHTML, '');
    assert.strictEqual(calls.length, 0);
    admin = true;

    // ---- 2. releases, switch and rows, escaped
    await updates.mount(slot);
    const html = slot.innerHTML;
    assert.deepStrictEqual(calls[0].slice(0, 2), ['GET', '/api/endpoint/agents/updates']);
    assert.ok(html.includes(E('agent_update.release.signed', { os: 'Linux', version: '0.3.0' })));
    assert.ok(html.includes(E('agent_update.release.unsigned', { os: 'Windows' })));
    assert.ok(html.includes(`<small class="endpoint-ok">${E('agent_update.release.release_signed')}</small>`));
    assert.ok(html.includes(`<small class="endpoint-bad">${E('agent_update.release.release_sig_invalid')}</small>`));
    assert.ok(html.includes(`<small class="endpoint-warn">${E('agent_update.release.not_release_signed')}</small>`), 'an unknown status counts as missing');
    assert.ok(html.includes(`<td class="endpoint-warn">${E('agent_update.event.done', { from: '0.1.0', to: '0.2.0' })} (${E('agent_update.detail.not_release_signed')})`),
        'an update without a release signature is a warning');
    assert.ok(html.includes('id="agent-update-auto"') && !/id="agent-update-auto" checked/.test(html), 'off by default');
    assert.ok(!html.includes(EVIL) && html.includes(escapeHTML(EVIL)), 'hostnames and versions escaped');
    assert.ok(html.includes(E('agent_update.detail.new_binary_did_not_report')));
    assert.ok(!html.includes('<b>bogus</b>') && html.includes(E('agent_update.detail.other')), 'unknown codes are "other"');
    assert.ok(html.includes(E('agent_update.state.available')) && html.includes(E('agent_update.state.unknown')));
    assert.ok(html.includes(E('agent_update.state.requested', { when: new Date(1700000100 * 1000).toLocaleString() })));
    // "update now" only where an update is available and not requested yet
    assert.strictEqual((html.match(/Omnia\.endpoint\.updates\.updateNow/g) || []).length, 1);
    assert.ok(html.includes('data-args="[7]"'));

    // ---- 3. the switch saves {auto}
    checkbox.checked = true;
    await updates.toggleAuto();
    assert.deepStrictEqual(calls.find(c => c[0] === 'PUT'), ['PUT', '/api/endpoint/agents/updates/settings', { auto: true }]);
    assert.deepStrictEqual(toasts.pop(), [t('agent_update.auto_on'), 'success']);

    // ---- 4. update now: a refusal asks nothing; a yes posts to the agent's route
    confirmReply = false;
    await updates.updateNow(7);
    assert.ok(!calls.some(c => c[0] === 'POST'));
    confirmReply = true;
    await updates.updateNow(7);
    assert.deepStrictEqual(calls.filter(c => c[0] === 'POST').pop(), ['POST', '/api/endpoint/agents/7/update', {}]);
    assert.deepStrictEqual(toasts.pop(), [t('agent_update.requested_done'), 'success']);
    const refusal = new Error('agent_up_to_date');
    refusal.code = 'agent_up_to_date';
    refusal.status = 409;
    postError = refusal;
    await updates.updateNow(7);
    assert.deepStrictEqual(toasts.pop(), [t('agent_update.error.up_to_date'), 'error']);
    postError = null;

    // ---- 5. history opens (escaped) and closes
    await updates.showHistory(7);
    assert.ok(calls.some(c => c[1] === '/api/endpoint/agents/7/update-history'));
    assert.ok(slot.innerHTML.includes(E('agent_update.history_title', { host: EVIL })));
    assert.ok(slot.innerHTML.includes(escapeHTML(EVIL)) && !slot.innerHTML.includes(EVIL));
    updates.closeHistory();
    assert.ok(!slot.innerHTML.includes('agent-update-history-box'));

    console.log('agent updates UI: all checks passed');
})().catch(e => {
    console.error(e);
    process.exit(1);
});
