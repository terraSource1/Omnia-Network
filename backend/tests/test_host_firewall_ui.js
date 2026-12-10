// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// 0.3.0, ADR 0001 sections 3 and 4: the host firewall card of Settings → Autodifesa
// (frontend/js/views/settings_host_firewall.js) with /api/security/firewall and /api/security/stack
// mocked. Checks: the mode, the tools, the blocks and the proposals are shown and every server value
// is escaped; "own chain" asks first and a refusal sends nothing; a mode change PUTs {mode, block_hours};
// hours out of range are refused before sending; "Copy" puts the proposal's command on the clipboard.
//
//   node backend/tests/test_host_firewall_ui.js
const assert = require('assert');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');
const read = rel => fs.readFileSync(path.join(ROOT, rel), 'utf8');

new Function('window', read('frontend/js/core.js').match(/window\.escapeHTML = function[\s\S]*?\n\};/)[0])(global);
const EN = (() => {
    const host = {};
    new Function('window', read('frontend/js/locales/en.js'))(host);
    return host.omniaLocales.en;
})();
global.t = (key, params = {}) => {
    if (!(key in EN)) return key;
    return EN[key].replace(/\{(\w+)\}/g, (m, name) => (name in params ? String(params[name]) : m));
};

const EVIL = '<img src=x onerror=alert(1)>';
const toasts = [];
const confirmCalls = [];
let confirmAnswer = false;
const clipboard = [];
global.window = {
    navigator: { clipboard: { writeText: async text => { clipboard.push(text); } } },
    currentLang: 'en',
    canDo: () => true,
    showToast: (message, type) => toasts.push([message, type || 'success']),
    showConfirmDialog: async opts => { confirmCalls.push(opts); return confirmAnswer; },
};
global.Omnia = { api: {}, settings: {} };
global.window.Omnia = global.Omnia;

const FIREWALL = {
    mode: 'propose', block_hours: 24, chain: 'OMNIA-INPUT',
    blocks: [{ ip: '203.0.113.9', reason: EVIL, source: 'canary', created_at: 1794380000, expires_at: 1794466400, in_chain: 0 }],
    proposals: [{ ip: '203.0.113.9', tool: 'crowdsec', argv: ['cscli'], command: `cscli decisions add --ip 203.0.113.9 --reason '${EVIL}'`, reason: EVIL, created_at: 1, expires_at: 2 }],
};
const STACK = { tools: [{ id: 'crowdsec', name: 'CrowdSec', kind: 'ips', active: true, evidence: [`process ${EVIL}`] }] };
const requests = [];
Omnia.api.get = async (url) => {
    requests.push(['GET', url]);
    if (url === '/api/security/firewall') return { ok: true, status: 200, data: JSON.parse(JSON.stringify(FIREWALL)) };
    if (url === '/api/security/stack') return { ok: true, status: 200, data: STACK };
    return { ok: false, status: 404, data: {} };
};
Omnia.api.put = async (url, body) => {
    requests.push(['PUT', url, body]);
    return { ok: true, status: 200, data: { ...FIREWALL, ...body } };
};

new Function('window', read('frontend/js/views/settings_self_defense_labels.js'))(global.window);
new Function('window', read('frontend/js/views/settings_host_firewall.js'))(global.window);
const card = Omnia.selfDefense.firewall;

(async () => {
    assert(card.html().includes(EN['self_defense.loading']), 'loading first');
    await card.load();
    const html = card.html();
    assert(!html.includes(EVIL), 'every server value is escaped');
    assert(html.includes(escapeHTML(EVIL)));
    assert(html.includes('CrowdSec') && html.includes(EN['host_firewall.stack.active']));
    assert(html.includes(EN['host_firewall.source.canary']) && html.includes(EN['host_firewall.blocks.app_only']));
    assert(/value="propose" checked/.test(html), 'the stored mode is checked');
    assert(!html.includes(EN['host_firewall.own_chain_warning'].slice(0, 20)), 'no warning outside own chain');

    // own chain asks first; a "no" sends nothing
    await card.setMode('own_chain');
    assert.strictEqual(confirmCalls.length, 1);
    assert(!requests.some(r => r[0] === 'PUT'), 'refused: nothing sent');
    confirmAnswer = true;
    await card.setMode('own_chain');
    const put = requests.filter(r => r[0] === 'PUT').pop();
    assert.deepStrictEqual(put.slice(1), ['/api/security/firewall', { mode: 'own_chain', block_hours: 24 }]);
    assert(card.html().includes('omnia_backend_rust firewall clear'), 'own chain shows how to remove it');

    // off needs no confirmation; unknown modes are ignored
    await card.setMode('off');
    assert.strictEqual(confirmCalls.length, 2);
    assert.deepStrictEqual(requests.filter(r => r[0] === 'PUT').pop()[2], { mode: 'off', block_hours: 24 });
    const before = requests.length;
    await card.setMode('iptables');
    assert.strictEqual(requests.length, before);

    // hours
    card.setHours('0');
    assert.strictEqual(await card.saveHours(), false);
    assert.strictEqual(requests.length, before, 'out of range: nothing sent');
    card.setHours('4');
    await card.saveHours();
    assert.deepStrictEqual(requests.filter(r => r[0] === 'PUT').pop()[2], { mode: 'off', block_hours: 4 });

    // copy
    await card.copy(0);
    assert.strictEqual(clipboard[0], FIREWALL.proposals[0].command);
    assert.strictEqual(await card.copy(9), false);
    console.log('OK: host firewall card (modes, own-chain confirmation, hours, stack, blocks, proposals, copy, escaping)');
})().catch(e => { console.error(e); process.exit(1); });
