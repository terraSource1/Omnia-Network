// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Active response in the agent detail (frontend/js/views/endpoint_response.js) with /api/endpoint/
// mocked. Checks: every key in the five languages; no password field, no inline style; the module
// loads after the detail module; the local status (no report, off with its hint, on with the method,
// the firewalls found and the failure); escaped values from the agent (a hostile reason, firewall
// name and address); the refused list with readable reasons (an unknown reason is not shown); the
// block form for an Admin only (IP, duration choice, reason; blank IP refused without a request);
// unblock behind a confirmation; the server's refusal codes as texts.
//
//   node backend/tests/test_endpoint_response_ui.js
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

const SOURCE = 'frontend/js/views/endpoint_response.js';
const src = read(SOURCE);

// every key the module asks for exists in the five languages; no password field, no inline style
{
    const keys = new Set(src.match(/'endpoint\.response\.[a-z_.0-9]+'/g).map(k => k.slice(1, -1)));
    assert.ok(keys.size > 50, 'the keys are found in the code');
    for (const [lang, table] of Object.entries(LOCALES)) {
        for (const key of keys) assert.ok(typeof table[key] === 'string' && table[key].length > 0, `${lang} ${key}`);
    }
    assert.ok(!/type="password"/.test(src) && !/\bstyle\s*=/.test(src), 'no password field, no inline style');
    assert.ok(src.split('\n').length <= 500, 'at most 500 lines');
    const app = read('frontend/app.js');
    assert.ok(app.indexOf("'js/views/endpoint_agent_detail.js'") < app.indexOf("'js/views/endpoint_response.js'"), 'loads after the detail module');
    assert.ok(read('frontend/js/views/endpoint_agent_detail.js').includes('Omnia.endpoint.response.openAgent'), 'the detail opens the section');
}

const EVIL = '"><img src=x onerror=alert(1)>';
const NOW = Date.now() / 1000;
const ON = {
    enabled: true, method: 'nftables', detected: ['ufw', EVIL], applied: [{ ip: '203.0.113.9', until: NOW + 3600 }],
    refused: [{ ip: '10.0.0.7', reason: 'gateway' }, { ip: '10.0.0.8', reason: 'made_up_reason' }], error: 'nft_missing', checked_at: NOW - 5, received_at: NOW - 5
};
const BLOCKS = [{ id: 3, ip: '203.0.113.9', until: NOW + 3600, reason: EVIL, created_by: 'omnia_autopilot', created_at: NOW - 60 }];
let admin = true;
let report = ON;
let blocks = BLOCKS;
let getReply = null;
let writeReply = null;
let confirmReply = true;
const calls = [];
const toasts = [];
const answer = data => ({ ok: true, status: 200, data });
global.window = {
    canDo: () => admin,
    showToast: (message, type) => toasts.push([message, type]),
    showConfirmDialog: async opts => { calls.push(['CONFIRM', opts.message, opts.variant]); return confirmReply; }
};
global.Omnia = {
    endpoint: {},
    api: {
        get: async (url, opts) => {
            calls.push(['GET', url, opts]);
            if (getReply) return getReply;
            return answer({ status: 'success', agent_id: 7, hostname: 'pc7', revoked: false, state: report, blocks, limits: { max_blocks: 256, min_minutes: 5, max_minutes: 43200, default_minutes: 1440 } });
        },
        post: async (url, body) => { calls.push(['POST', url, body]); return writeReply || { ok: true, status: 200, data: { status: 'success' } }; },
        delete: async (url, body) => { calls.push(['DELETE', url, body]); return writeReply || { ok: true, status: 200, data: { status: 'success' } }; }
    }
};
new Function('window', read(SOURCE))(global.window);
const response = Omnia.endpoint.response;
const flush = () => new Promise(resolve => setImmediate(resolve));

/// A slot that records its HTML; the form fields are found by id and hold a value.
function slotWith(values = {}) {
    const parts = {};
    return {
        innerHTML: '',
        querySelector(sel) {
            const id = sel.replace(/^#/, '');
            if (!parts[id]) parts[id] = { value: values[id] !== undefined ? values[id] : '' };
            return parts[id];
        }
    };
}

async function openedHtml(extraCalls) {
    const slot = slotWith();
    response.openAgent(slot, 7);
    await flush();
    if (extraCalls) extraCalls();
    return slot;
}

(async () => {
    // ---- 1. the status and the blocks, escaped; the form for an Admin
    let slot = await openedHtml();
    let html = slot.innerHTML;
    assert.ok(html.includes(E('endpoint.response.on', { method: t('endpoint.response.method.nftables') })), 'on, with the method');
    assert.ok(html.includes(escapeHTML(EVIL)) && !html.includes(EVIL), 'a firewall name from the agent is escaped');
    assert.ok(html.includes(E('endpoint.response.error.nft_missing')), 'the failure is shown as its text');
    assert.ok(html.includes('203.0.113.9') && html.includes(escapeHTML(EVIL)) && !html.includes('<img'), 'the block reason is escaped');
    assert.ok(html.includes('data-on-click="Omnia.endpoint.response.unblock" data-args="[3]"'), 'an Unblock button for block 3');
    assert.ok(html.includes(E('endpoint.response.refused.gateway')), 'the refused gateway has its reason');
    assert.ok(!html.includes('made_up_reason') && !html.includes(E('endpoint.response.refused.limit')), 'an unknown reason is not shown');
    assert.ok(html.includes('id="endpoint-response-ip"') && html.includes('id="endpoint-response-minutes"'), 'the form is there for an Admin');
    assert.ok(html.includes(E('endpoint.response.blocks_title', { n: 1, max: 256 })), 'the count of active blocks');
    assert.ok(html.includes('data-on-click="Omnia.endpoint.response.block"'), 'the block button is wired');
    assert.ok(html.includes(E('endpoint.response.duration.d1')) && html.includes('value="1440" selected'), 'the 24 h choice is the default');

    // ---- 2. off and no report: a hint, no form change needed
    report = { enabled: false, received_at: NOW };
    slot = await openedHtml();
    html = slot.innerHTML;
    assert.ok(html.includes(E('endpoint.response.off')) && html.includes(E('endpoint.response.off_hint')), 'off, with the hint');
    report = null;
    slot = await openedHtml();
    assert.ok(slot.innerHTML.includes(E('endpoint.response.no_report')), 'no report yet');
    report = ON;

    // ---- 3. the Admin's rights: a Viewer sees the state but no form and no Unblock button
    admin = false;
    slot = await openedHtml();
    html = slot.innerHTML;
    assert.ok(!html.includes('endpoint-response-ip') && !html.includes('Omnia.endpoint.response.unblock'), 'no change for a non-Admin');
    assert.ok(html.includes('203.0.113.9'), 'the state is still shown');
    admin = true;

    // ---- 4. the block form: blank refused with no request; a valid one is posted and the section reloads
    calls.length = 0;
    slot = slotWith({ 'endpoint-response-ip': '   ', 'endpoint-response-minutes': '60', 'endpoint-response-reason': '' });
    response.openAgent(slot, 7);
    await flush();
    calls.length = 0;
    const blank = await response.block(7);
    assert.strictEqual(blank, false, 'blank address refused');
    assert.ok(!calls.some(c => c[0] === 'POST'), 'no request for a blank address');
    assert.deepStrictEqual(toasts.pop(), [t('endpoint.response.change.invalid'), 'error']);
    // the slot is rebuilt by openAgent, so the values are set on the same slot object
    const form = slotWith({ 'endpoint-response-ip': ' 198.51.100.77 ', 'endpoint-response-minutes': '60', 'endpoint-response-reason': '  scanner  ' });
    response.openAgent(form, 7);
    await flush();
    const ok = await response.block(7);
    assert.strictEqual(ok, true);
    const post = calls.find(c => c[0] === 'POST');
    assert.deepStrictEqual([post[1], post[2]], ['/api/endpoint/agents/7/response/blocks', { ip: '198.51.100.77', duration_minutes: 60, reason: 'scanner' }]);
    assert.deepStrictEqual(toasts.pop(), [t('endpoint.response.saved'), 'success']);
    assert.ok(calls.filter(c => c[0] === 'GET').length >= 2, 'the section reloads after a change');

    // ---- 5. the server's refusal codes are shown as their texts
    writeReply = { ok: false, status: 409, data: { code: 'already_blocked', detail: 'already_blocked' } };
    await response.block(7);
    assert.deepStrictEqual(toasts.pop(), [t('endpoint.response.change.already_blocked'), 'error']);
    writeReply = { ok: false, status: 500, data: {} };
    await response.block(7);
    assert.deepStrictEqual(toasts.pop(), [t('endpoint.response.save_error'), 'error'], 'an unknown failure: the generic text');
    writeReply = { ok: false, status: 403, data: { code: 'forbidden' } };
    toasts.length = 0;
    await response.block(7);
    assert.strictEqual(toasts.length, 0, 'a 403 is not shown here (the session error is)');
    writeReply = null;

    // ---- 6. unblock: a confirmation first, then the DELETE of that block
    calls.length = 0;
    confirmReply = false;
    assert.strictEqual(await response.unblock(3), false);
    assert.ok(!calls.some(c => c[0] === 'DELETE'), 'no request when the confirmation is refused');
    confirmReply = true;
    const lifted = await response.unblock(3);
    assert.strictEqual(lifted, true);
    const del = calls.find(c => c[0] === 'DELETE');
    assert.strictEqual(del[1], '/api/endpoint/agents/7/response/blocks/3');
    assert.ok(calls.some(c => c[0] === 'CONFIRM' && c[2] === 'danger'), 'the confirmation is a danger one');
    assert.deepStrictEqual(toasts.pop(), [t('endpoint.response.lifted'), 'success']);

    // ---- 7. a failed load shows the error text
    getReply = { ok: false, status: 500, data: {} };
    slot = await openedHtml();
    assert.ok(slot.innerHTML.includes(E('endpoint.response.load_error')), 'a failed read');
    console.log('OK: endpoint response UI checks pass');
})().catch(error => {
    console.error(error);
    process.exit(1);
});
