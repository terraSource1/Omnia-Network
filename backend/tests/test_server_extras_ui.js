// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Session 20b-srv, part D: the server page extras (frontend/js/views/server_extras_view.js) with
// GET /api/host-inventory/hosts/:kind/:id/extras mocked. Checks: the section answers at once and
// fills its place when the answer arrives; certificate expiry badges (expired, soon, fine, not
// checked); opened / closed ports with "alert sent"; the log links open the log collector searched
// by that name; refused and failed answers; escaping of hostile values; the one-line mount in the
// inventory detail, the module in app.js and the performance setting of the SSH settings.
//
//   node backend/tests/test_server_extras_ui.js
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

// ---- a tiny DOM: the slot the section renders, found by id
const elements = new Map();
global.document = {
    getElementById: id => elements.get(id) || null
};
function slotFrom(markup) {
    const m = /<div id="srv-extras" data-key="([^"]+)">/.exec(markup);
    assert(m, 'the section has its slot');
    const slot = { innerHTML: '', getAttribute: name => (name === 'data-key' ? m[1] : null) };
    elements.set('srv-extras', slot);
    return slot;
}

const answers = [];
const calls = [];
global.Omnia = {
    api: {
        get: async (url, opts) => {
            calls.push(url);
            assert.deepStrictEqual(opts, { withStatus: true });
            return answers.shift();
        }
    }
};
global.window = global;
new Function('window', read('frontend/js/views/server_extras_view.js'))(global);
const X = Omnia.serverExtras;
const flush = () => new Promise(r => setImmediate(r));

const DATA = {
    kind: 'ssh', id: 3, name: EVIL, log_terms: ['web-1', '192.0.2.10', EVIL],
    certificates: [
        { id: 1, name: 'site', host: 'web-1', port: 443, enabled: true, days_left: 80.4, error: null, last_checked_at: 1763200000 },
        { id: 2, name: 'mail', host: '2001:db8::1', port: 993, enabled: true, days_left: 6, error: null, last_checked_at: 1763200000 },
        { id: 3, name: EVIL, host: EVIL, port: 8443, enabled: false, days_left: -2, error: 'certificate_expired', last_checked_at: 1763200000 },
        { id: 4, name: 'new', host: 'web-1', port: 9443, enabled: true, days_left: null, error: null, last_checked_at: null },
        { id: 5, name: 'down', host: 'web-1', port: 7443, enabled: true, days_left: null, error: 'timeout', last_checked_at: 1763200000 }
    ],
    port_events: [
        { proto: 'tcp', port: 3306, event: 'opened', process: EVIL, at: '2026-11-15T10:00:00Z', alerted: true },
        { proto: 'udp', port: 161, event: 'closed', process: null, at: '2026-11-15T09:00:00Z', alerted: false }
    ],
    perf: { enabled: true, interval_minutes: 5 }
};

(async () => {
    // ---- loading, then filled in place -------------------------------------------------------------
    answers.push({ ok: true, status: 200, data: DATA });
    const first = X.html('ssh', 3);
    assert(first.includes(E('server_extras.title')));
    assert(first.includes(E('loading')), 'answers at once while loading');
    const slot = slotFrom(first);
    await flush();
    assert.deepStrictEqual(calls, ['/api/host-inventory/hosts/ssh/3/extras']);
    const html = slot.innerHTML;
    assert(!html.includes('<img'), 'every server value escaped');
    assert(html.includes(escapeHTML(EVIL)));
    assert(html.includes(E('server_extras.perf.on', { minutes: 5 })));
    // expiry badges
    assert(html.includes(`srv-extras-ok">${E('server_extras.certs.days_left', { days: 80 })}`));
    assert(html.includes(`srv-extras-warn">${E('server_extras.certs.days_left', { days: 6 })}`));
    assert(html.includes(`srv-extras-bad">${E('server_extras.certs.expired')}`));
    assert(html.includes(E('server_extras.certs.not_checked')) && html.includes(E('server_extras.certs.error')));
    assert(html.includes(E('server_extras.certs.disabled')));
    assert(html.includes('[2001:db8::1]:993'), 'an IPv6 host in brackets');
    assert(html.includes('data-on-click="Omnia.serverExtras.openChecks"'));
    // port changes
    assert(html.includes(E('server_extras.ports.opened')) && html.includes(E('server_extras.ports.closed')));
    assert(html.includes('tcp/3306') && html.includes('udp/161'));
    assert.strictEqual(html.split(E('server_extras.ports.alerted')).length - 1, 1, 'only the alerted opening says so');
    // log links: one per term, the term passed as data, escaped
    assert.strictEqual(html.split('data-on-click="Omnia.serverExtras.openLogs"').length - 1, 3);
    assert(html.includes(`data-args="${escapeHTML(JSON.stringify(['192.0.2.10']))}"`));

    // ---- a second render inside the cache time asks nothing -----------------------------------------
    const again = X.html('ssh', 3);
    assert(again.includes(E('server_extras.certs.title')) && !again.includes(E('loading')));
    await flush();
    assert.strictEqual(calls.length, 1);

    // ---- empty lists, no performance line for an agent ----------------------------------------------
    answers.push({ ok: true, status: 200, data: { kind: 'agent', id: 9, log_terms: ['pc-9'], certificates: [], port_events: [], perf: null } });
    const agentSlot = slotFrom(X.html('agent', 9));
    await flush();
    assert.strictEqual(calls[1], '/api/host-inventory/hosts/agent/9/extras');
    assert(agentSlot.innerHTML.includes(E('server_extras.certs.empty', { names: 'pc-9' })));
    assert(agentSlot.innerHTML.includes(E('server_extras.ports.empty')));
    assert(!agentSlot.innerHTML.includes('srv-extras-perf'));

    // ---- refused and failed answers -----------------------------------------------------------------
    answers.push({ ok: false, status: 403, data: {} });
    const refused = slotFrom(X.html('ssh', 4));
    await flush();
    assert(refused.innerHTML.includes(E('server_extras.no_access')));
    answers.push({ ok: false, status: 500, data: {} });
    const failed = slotFrom(X.html('ssh', 5));
    await flush();
    assert(failed.innerHTML.includes(E('server_extras.load_error')));
    assert.strictEqual(X.html('ssh', 'x'), '', 'no section for an id that is not a number');
    // a slot of another server is left alone
    answers.push({ ok: true, status: 200, data: DATA });
    X.html('ssh', 6);
    slotFrom(X.html('ssh', 5));
    await flush();
    assert.strictEqual(elements.get('srv-extras').innerHTML, '', 'the answer for server 6 does not fill the place of server 5');

    // ---- the log link opens the log collector searched by that term ---------------------------------
    const input = { value: '' };
    let searched = 0;
    global.loadView = async view => {
        global.currentActiveView = view;
        elements.set('logs-q', input);
    };
    Omnia.logs = { view: { search: () => { searched += 1; } } };
    await X.openLogs('web-1');
    assert.strictEqual(global.currentActiveView, 'registro-log');
    assert.strictEqual(input.value, 'web-1');
    assert.strictEqual(searched, 1);
    await X.openLogs('   ');
    assert.strictEqual(searched, 1, 'an empty term opens nothing');
    X.openChecks();
    assert.strictEqual(global.currentActiveView, 'metriche');

    // ---- wiring -----------------------------------------------------------------------------------
    const detail = read('frontend/js/views/host_inventory_detail.js');
    assert.strictEqual(detail.split('Omnia.serverExtras').length - 1, 2, 'mounted with one line');
    assert(read('frontend/app.js').includes("'js/views/server_extras_view.js'"));
    const ssh = read('frontend/js/views/ssh_hosts.js');
    assert(ssh.includes('id="ssh-perf-enabled"') && ssh.includes('id="ssh-perf-interval"'));
    assert(read('frontend/js/views/host_inventory_api.js').includes('perf_interval_minutes: Number(perf.minutes)'));
    for (const lang of Object.keys(LOCALES)) {
        assert(LOCALES[lang]['server_msg.server_extras.new_port'].includes('{ports}'), lang);
    }
    console.log('server extras UI: ok');
})().catch(e => {
    console.error(e);
    process.exit(1);
});
