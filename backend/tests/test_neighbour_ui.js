// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// ADR 0001 (good neighbour), UI part: the two first-run questions (existing security stack, outbound
// consent) as panels and as the two wizard steps, driven with fetch stubs of GET /api/security/stack,
// /api/security/stack-ack and /api/egress/consent; a missing endpoint (404) skips the step; every
// server value is escaped; the way back from company to private use; texts in five languages.
//
//   node backend/tests/test_neighbour_ui.js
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
global.t = (key, params = {}) => (key in EN ? EN[key].replace(/\{(\w+)\}/g, (m, name) => (name in params ? String(params[name]) : m)) : key);

const EVIL = '<img src=x onerror=alert(1)>';
const toasts = [];
const store = {};
let reloads = 0;
let confirmAnswer = true;
global.localStorage = { getItem: k => (k in store ? store[k] : null), setItem: (k, v) => { store[k] = String(v); }, removeItem: k => { delete store[k]; } };

// ---- a tiny DOM: elements remember their innerHTML; the wizard overlay hands out its parts ----
function element() {
    const parts = {};
    const node = {
        innerHTML: '', className: '', removed: false, textContent: '', onclick: null,
        setAttribute() {},
        querySelector(selector) { return parts[selector] || (parts[selector] = element()); },
        remove() { node.removed = true; }
    };
    return node;
}
const body = element();
const appended = [];
body.appendChild = node => appended.push(node);
global.document = { createElement: () => element(), body };

let routes = {};
const calls = [];
global.window = global;
global.canDo = () => true;
global.showToast = (message, type) => toasts.push([message, type || 'success']);
global.showConfirmDialog = async opts => { calls.push(['confirm', opts]); return confirmAnswer; };
global.location = { reload: () => { reloads += 1; } };
global.window.location = global.location;
global.Omnia = {
    api: {
        get: async url => (url in routes ? routes[url] : null),
        put: async (url, payload) => { calls.push(['PUT', url, payload]); const r = routes['PUT ' + url]; return r === undefined ? { ok: true, status: 200, data: {} } : r; }
    },
    settings: {}
};

for (const file of ['neighbour_panels', 'neighbour_wizard', 'edition_switch']) {
    new Function('window', read(`frontend/js/views/${file}.js`))(global);
}
const N = Omnia.neighbour;

const STACK = { tools: [
    { id: 'crowdsec', name: 'CrowdSec', kind: 'ids', active: true, evidence: 'systemd: crowdsec.service' },
    { id: 'aide', name: 'AIDE', kind: 'fim', active: false, evidence: EVIL },
    { id: 'evil', name: EVIL, kind: 'x', active: false, evidence: '' }
] };
const CONSENT = { consent: 'unset', groups: [
    { id: 'threat_feeds', enabled: false, hosts: ['feodotracker.abuse.ch', EVIL] },
    { id: 'threat_news', enabled: false, hosts: ['www.cisa.gov'] },
    { id: 'vuln_lists', enabled: false, hosts: ['nvd.nist.gov'] },
    { id: 'update_check', enabled: false, hosts: ['api.github.com'] },
    { id: 'rules_auto', enabled: false, hosts: [] }
] };

(async () => {
    // ---- the security stack panel: pre-filled from the detection, escaped, saved ----
    routes = { '/api/security/stack': STACK, '/api/security/stack-ack': { acknowledged: false, tools: [], at: null } };
    let root = element();
    assert.strictEqual(await N.mountStack(root, {}), 'ok');
    assert.ok(root.innerHTML.includes('CrowdSec') && root.innerHTML.includes('AIDE'));
    assert.ok(!root.innerHTML.includes(EVIL), 'a hostile name or evidence never reaches the page as markup');
    assert.ok(root.innerHTML.includes('&lt;img'), 'it is shown as text');
    assert.deepStrictEqual([...N.state.stack.ticked], ['crowdsec'], 'the running tool is proposed');
    N.toggleTool('aide', true);
    N.toggleTool('crowdsec', false);
    await N.saveStack();
    assert.deepStrictEqual(calls.filter(c => c[0] === 'PUT').pop(), ['PUT', '/api/security/stack-ack', { tools: ['aide'] }]);
    assert.ok(toasts.some(([m]) => m === t('neighbour.stack.saved')));

    // a later visit shows the admin's own answer, not the proposal
    routes['/api/security/stack-ack'] = { acknowledged: true, tools: ['aide'], at: 'x' };
    await N.mountStack(root, {});
    assert.deepStrictEqual([...N.state.stack.ticked], ['aide']);
    // an empty detection says so
    routes['/api/security/stack'] = { tools: [] };
    await N.mountStack(root, {});
    assert.ok(root.innerHTML.includes(t('neighbour.stack.none')));
    // no endpoint (404): nothing drawn, the caller skips the step
    delete routes['/api/security/stack'];
    root = element();
    assert.strictEqual(await N.mountStack(root, {}), 'unavailable');
    assert.strictEqual(root.innerHTML, '');

    // ---- the outbound consent panel: nothing ticked by default, host names shown, escaped ----
    routes = { '/api/egress/consent': CONSENT };
    root = element();
    assert.strictEqual(await N.mountEgress(root, {}), 'ok');
    assert.ok(root.innerHTML.includes('feodotracker.abuse.ch') && root.innerHTML.includes('nvd.nist.gov'), 'the host names are shown');
    assert.ok(!root.innerHTML.includes(EVIL));
    assert.ok(!/ checked/.test(root.innerHTML), 'nothing is ticked, master switch included');
    assert.ok(root.innerHTML.includes(t('neighbour.egress.state.unset')));
    for (const group of ['threat_feeds', 'threat_news', 'vuln_lists', 'update_check', 'rules_auto']) {
        assert.ok(root.innerHTML.includes(t(`neighbour.group.${group}.name`)), group);
    }
    // saving with nothing ticked is a "denied", with every group off
    await N.saveEgress();
    let sent = calls.filter(c => c[0] === 'PUT').pop();
    assert.strictEqual(sent[1], '/api/egress/consent');
    assert.strictEqual(sent[2].consent, 'denied');
    assert.ok(sent[2].groups.every(g => g.enabled === false));
    // master on + one group: granted, only that group enabled
    N.toggleMaster(true);
    N.toggleGroup('update_check', true);
    await N.saveEgress();
    sent = calls.filter(c => c[0] === 'PUT').pop();
    assert.strictEqual(sent[2].consent, 'granted');
    assert.deepStrictEqual(sent[2].groups.filter(g => g.enabled).map(g => g.id), ['update_check']);
    // the master switch off wins over ticked groups
    N.toggleMaster(false);
    await N.saveEgress();
    sent = calls.filter(c => c[0] === 'PUT').pop();
    assert.ok(sent[2].consent === 'denied' && sent[2].groups.every(g => !g.enabled));
    // a refused save is said, not hidden
    routes['PUT /api/egress/consent'] = { ok: false, status: 500, data: {} };
    await N.saveEgress();
    assert.ok(root.innerHTML.includes(t('neighbour.egress.error')));
    delete routes['PUT /api/egress/consent'];
    delete routes['/api/egress/consent'];
    assert.strictEqual(await N.mountEgress(element(), {}), 'unavailable');

    // ---- the wizard: two steps after the setup, a missing endpoint is skipped, the flag is used once ----
    const W = Omnia.neighbourWizard;
    assert.strictEqual(await W.maybeOpen(), false, 'no flag, no wizard');
    store[W.FLAG] = '1';
    routes = { '/api/security/stack': STACK, '/api/security/stack-ack': { acknowledged: false, tools: [] }, '/api/egress/consent': CONSENT };
    assert.strictEqual(await W.maybeOpen(), true);
    assert.ok(!(W.FLAG in store), 'the flag is removed when the wizard opens');
    const overlay = appended.pop();
    assert.ok(overlay.querySelector('.neighbour-wizard-body').innerHTML.includes('neighbour-stack-panel'), 'step 1: the security stack');
    assert.strictEqual(overlay.querySelector('.neighbour-wizard-step').textContent, t('neighbour.wizard.step', { n: 1, total: 2 }));
    await N.saveStack();
    await new Promise(resolve => setTimeout(resolve, 0));
    assert.ok(overlay.querySelector('.neighbour-wizard-body').innerHTML.includes('neighbour-egress-panel'), 'step 2: outbound consent');
    overlay.querySelector('[data-neighbour-later]').onclick();
    await new Promise(resolve => setTimeout(resolve, 0));
    assert.ok(overlay.removed, 'the last step closes the wizard');
    assert.strictEqual(await W.maybeOpen(), false, 'it opens once');

    // both endpoints missing: the wizard shows nothing and closes by itself
    store[W.FLAG] = '1';
    routes = {};
    await W.maybeOpen();
    await new Promise(resolve => setTimeout(resolve, 0));
    assert.ok(appended.pop().removed, 'two 404s skip both steps');
    // only for an Administrator
    store[W.FLAG] = '1';
    global.canDo = () => false;
    assert.strictEqual(await W.maybeOpen(), false);
    global.canDo = () => true;
    delete store[W.FLAG];

    // ---- the way back from company to private use ----
    const card = Omnia.settings.renderEditionCard();
    assert.ok(card.includes('Omnia.edition.toPrivate') && !/ style=/.test(card));
    confirmAnswer = false;
    assert.strictEqual(await Omnia.edition.toPrivate(), false);
    assert.strictEqual(reloads, 0, 'no confirmation, no change');
    confirmAnswer = true;
    assert.strictEqual(await Omnia.edition.toPrivate(), true);
    assert.deepStrictEqual(calls.filter(c => c[0] === 'PUT').pop(), ['PUT', '/api/system/install-kind', { install_kind: 'private' }]);
    assert.strictEqual(reloads, 1, 'the page reloads to the private menu and home');

    // ---- texts in five languages ----
    const keys = [...new Set((read('frontend/js/views/neighbour_panels.js') + read('frontend/js/views/neighbour_wizard.js') + read('frontend/js/views/edition_switch.js')).match(/'((?:neighbour|edition)\.[a-z_.]+)'/g).map(k => k.slice(1, -1)))];
    assert.ok(keys.length > 30);
    for (const [lang, table] of Object.entries(LOCALES)) {
        for (const key of keys) assert.ok(typeof table[key] === 'string' && table[key].length > 2, `${lang}: ${key}`);
        for (const key of ['mcp.private_note', 'mcp.listener_warning', 'mcp.legacy_open', 'mcp.form.any_address', 'mcp.error.addresses_required', 'config.sec.neighbour.name', 'config.sec.edition.name']) {
            assert.ok(typeof table[key] === 'string', `${lang}: ${key}`);
        }
    }
    console.log('OK: first-run questions (security stack, outbound consent), wizard, 404 skip, escaping, way back to private use, five languages');
})().catch(e => { console.error(e); process.exit(1); });
