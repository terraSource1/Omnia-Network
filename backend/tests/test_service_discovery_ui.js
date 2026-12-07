// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Session 20b-conn, part D: "Services found" (frontend/js/views/service_discovery_view.js) with
// GET /api/host-inventory/hosts/:kind/:id/services and GET /api/servers/services mocked. Checks:
// the section answers at once and fills its slot when the answer arrives; the exposed warning,
// "already monitored", the notes; the one-click add posts the proposal's own body and reloads,
// for Admins only; refused and failed answers; escaping of hostile values; the one-line mounts in
// the inventory detail and the service checks tab, the module in app.js.
//
//   node backend/tests/test_service_discovery_ui.js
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
const EVIL = '<img src=x onerror=alert(1)>';
console.debug = () => {};
console.error = () => {};

// ---- a tiny DOM: the slots the sections render, found by id
const elements = new Map();
global.document = { getElementById: id => elements.get(id) || null };
function slotFrom(markup, id) {
    const m = new RegExp(`<div id="${id}" data-key="([^"]+)">`).exec(markup);
    assert(m, 'the section has its slot ' + id);
    const slot = { innerHTML: '', getAttribute: name => (name === 'data-key' ? m[1] : null) };
    elements.set(id, slot);
    return slot;
}

let admin = true;
global.canDo = level => level === 'admin' && admin;
const toasts = [];
global.showToast = (text, kind) => toasts.push([text, kind]);
const answers = [];
const calls = [];
const posts = [];
let checksReloads = 0;
global.Omnia = {
    api: {
        get: async (url, opts) => {
            calls.push(url);
            assert.deepStrictEqual(opts, { withStatus: true });
            return answers.shift();
        },
        post: async (url, body, opts) => {
            posts.push([url, body]);
            assert.deepStrictEqual(opts, { withStatus: true });
            return answers.shift();
        }
    },
    metricsChecks: { reload: () => { checksReloads += 1; } }
};
global.window = global;
new Function('window', read('frontend/js/views/service_discovery_view.js'))(global);
const S = Omnia.serviceDiscovery;
const flush = () => new Promise(r => setImmediate(r));

const proposal = (kind, host, port, monitored) => ({ check: { name: `nginx ${EVIL}:${port}`, kind, host, port, path: '/', interval_minutes: 5 }, monitored_by: monitored });
const HOST = {
    kind: 'agent', id: 4, name: EVIL, address: '10.0.0.4', exposed: 1,
    services: [
        { service: 'nginx', label: 'nginx', category: 'web', proto: 'tcp', port: 443, binds: ['0.0.0.0', '::'], seen_as: EVIL, evidence: 'process', exposed: false, note: null, monitored: false,
          proposals: [proposal('https', '10.0.0.4', 443, 12), proposal('tls', '10.0.0.4', 443, null)] },
        { service: 'postgresql', label: 'PostgreSQL', category: 'database', proto: 'tcp', port: 5432, binds: ['0.0.0.0'], seen_as: 'postgres', evidence: 'process', exposed: true, note: 'exposed', monitored: false, proposals: [] },
        { service: 'redis', label: 'Redis', category: 'database', proto: 'tcp', port: 6379, binds: ['127.0.0.1'], seen_as: null, evidence: 'package', exposed: false, note: 'local_only', monitored: false, proposals: [] },
        { service: 'ssh', label: 'SSH', category: 'remote', proto: 'tcp', port: 22, binds: ['0.0.0.0'], seen_as: 'sshd', evidence: 'process', exposed: false, note: null, monitored: true, proposals: [proposal('tcp', '10.0.0.4', 22, 3)] },
        { service: 'docker', label: 'Docker', category: 'container', proto: null, port: null, binds: [], seen_as: null, evidence: 'package', exposed: false, note: 'not_listening', monitored: false, proposals: [] }
    ]
};

(async () => {
    // ---- the server section: loading, then filled in place ------------------------------------------
    answers.push({ ok: true, status: 200, data: HOST });
    const first = S.html('agent', 4);
    assert(first.includes(E('service_discovery.title')) && first.includes(E('loading')), 'answers at once while loading');
    const slot = slotFrom(first, 'svc-disc-host');
    await flush();
    assert.deepStrictEqual(calls, ['/api/host-inventory/hosts/agent/4/services']);
    let html = slot.innerHTML;
    assert(!html.includes('<img'), 'every server value escaped');
    assert(html.includes(escapeHTML(EVIL)));
    assert(html.includes(E('service_discovery.exposed_summary', { count: 1 })));
    assert(html.includes(`srv-extras-bad" role="alert">⚠️ ${E('service_discovery.exposed')}`));
    assert(html.includes(E('service_discovery.monitored_check', { kind: t('service_discovery.kind.https') })), 'the HTTPS check exists');
    assert(html.includes(E('service_discovery.add', { kind: t('service_discovery.kind.tls') })), 'the certificate check is offered');
    assert(html.includes(`srv-extras-ok">✓ ${E('service_discovery.monitored')}`), 'a fully covered service says so');
    assert(html.includes(E('service_discovery.note.local_only')) && html.includes(E('service_discovery.note.not_listening')));
    assert(html.includes('[::]') === false && html.includes('0.0.0.0, ::'), 'bound addresses listed');
    assert(html.includes('tcp/443') && html.includes(E('service_discovery.evidence.package')));
    assert.strictEqual(html.split('data-on-click="Omnia.serviceDiscovery.add"').length - 1, 1, 'one button: the only proposal not yet monitored');
    assert(html.includes(`data-args="${escapeHTML(JSON.stringify(['agent:4', 0, 0, 1]))}"`));

    // ---- not an Admin: proposals are shown, no button ----------------------------------------------
    admin = false;
    html = S.html('agent', 4);
    assert(html.includes(E('service_discovery.proposed', { kind: t('service_discovery.kind.tls') })) && !html.includes('Omnia.serviceDiscovery.add'));
    await S.add('agent:4', 0, 0, 1);
    assert.strictEqual(posts.length, 0, 'only an Admin adds');
    admin = true;

    // ---- the one-click add: the proposal's own body, then everything reloads ------------------------
    answers.push({ ok: true, status: 201, data: { check: { id: 13 } } });
    answers.push({ ok: true, status: 200, data: HOST });
    await S.add('agent:4', 0, 0, 1);
    assert.deepStrictEqual(posts, [['/api/service-checks', HOST.services[0].proposals[1].check]]);
    assert.deepStrictEqual(toasts.pop(), [t('service_discovery.added'), 'success']);
    assert.deepStrictEqual(calls.slice(-1), ['/api/host-inventory/hosts/agent/4/services'], 'the section reloads');
    // a refused add says why; an unknown index posts nothing
    answers.push({ ok: false, status: 400, data: { code: 'too_many' } });
    answers.push({ ok: true, status: 200, data: HOST });
    await S.add('agent:4', 0, 0, 1);
    assert.deepStrictEqual(toasts.pop(), [t('metrics.error.too_many'), 'error']);
    await S.add('agent:4', 0, 9, 0);
    assert.strictEqual(posts.length, 2);

    // ---- refused and failed answers, empty server ---------------------------------------------------
    for (const [answer, key] of [[{ ok: false, status: 403 }, 'service_discovery.no_access'], [{ ok: false, status: 500 }, 'service_discovery.load_error'],
        [{ ok: true, status: 200, data: { kind: 'ssh', id: 7, name: 'x', services: [] } }, 'service_discovery.empty']]) {
        answers.push(answer);
        const s = slotFrom(S.html('ssh', 7 + calls.length), 'svc-disc-host');
        await flush();
        assert(s.innerHTML.includes(E(key)), key);
    }
    assert.strictEqual(S.html('ssh', 'x'), '', 'no section for a bad id');

    // ---- the list on the service checks tab: Admin only, nothing asked below -----------------------
    admin = false;
    const asked = calls.length;
    assert.strictEqual(S.listHtml(), '', 'no list below the Admin level');
    await flush();
    assert.strictEqual(calls.length, asked, 'nothing asked below the Admin level');
    admin = true;
    const LIST = { hosts: [HOST, { kind: 'scan', id: 'aa:bb', name: '192.168.1.20', address: '192.168.1.20', exposed: 0,
        services: [{ service: 'nginx', label: 'nginx', proto: 'tcp', port: 80, binds: [], seen_as: 'nginx/1.24', evidence: 'banner', exposed: false, note: null, monitored: false, proposals: [proposal('http', '192.168.1.20', 80, null)] }] }], truncated: true };
    answers.push({ ok: true, status: 200, data: LIST });
    const listSlot = slotFrom(S.listHtml(), 'svc-disc-list');
    await flush();
    assert.strictEqual(calls[calls.length - 1], '/api/servers/services');
    html = listSlot.innerHTML;
    assert(html.includes(E('service_discovery.source.agent')) && html.includes(E('service_discovery.source.scan')) && html.includes(E('service_discovery.evidence.banner')));
    assert(html.includes(E('service_discovery.truncated')) && !html.includes('<img'));
    assert(html.includes(`data-args="${escapeHTML(JSON.stringify(['list', 1, 0, 0]))}"`));
    answers.push({ ok: true, status: 201, data: {} });
    answers.push({ ok: true, status: 200, data: LIST });
    await S.add('list', 1, 0, 0);
    assert.deepStrictEqual(posts[posts.length - 1], ['/api/service-checks', LIST.hosts[1].services[0].proposals[0].check]);
    assert.strictEqual(checksReloads, 1, 'the checks above the list reload too');
    answers.push({ ok: true, status: 200, data: { hosts: [], truncated: false } });
    elements.clear();
    const emptySlot = slotFrom(S.listHtml(), 'svc-disc-list');
    await flush();
    // the add above reloaded the list into the cache: an empty answer needs a fresh load
    await S.load('list');
    assert(emptySlot.innerHTML.includes(E('service_discovery.list_empty')));

    // ---- mounts, module, texts ------------------------------------------------------------------------
    assert(read('frontend/js/views/host_inventory_detail.js').includes("Omnia.serviceDiscovery ? Omnia.serviceDiscovery.html(state.kind, state.id) : ''"));
    assert(read('frontend/js/views/metrics_checks.js').includes("Omnia.serviceDiscovery ? Omnia.serviceDiscovery.listHtml() : ''"));
    assert(read('frontend/app.js').includes("'js/views/service_discovery_view.js'"));
    const keys = Object.keys(EN).filter(k => k.startsWith('service_discovery.'));
    assert(keys.length >= 30);
    for (const lang of ['it', 'de', 'fr', 'es']) for (const k of keys) assert(LOCALES[lang][k], `${lang} ${k}`);
    console.log('service discovery UI: ok');
})().catch(e => {
    console.error = (...a) => process.stderr.write(a.join(' ') + '\n');
    console.error(e);
    process.exit(1);
});
