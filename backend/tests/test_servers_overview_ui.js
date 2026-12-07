// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Session 20b-srv B: the overview of every server (frontend/js/views/servers_overview.js) driven with
// /api/servers/overview mocked. Checks: every key in the five languages; one card per server with
// status colour, bars only for measured values ("—" otherwise), alerts and PC badges; filters, search
// and sort; the empty state links to the Connect page; "Details" opens the right page; removal is
// Admin only, asks first and maps the error codes; auto-refresh skips a hidden tab and stops once the
// page is left; every server value is escaped.
//
//   node backend/tests/test_servers_overview_ui.js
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

// every key of the module exists in the five languages
{
    const src = read('frontend/js/views/servers_overview.js');
    const keys = new Set(src.match(/'servers_overview\.[a-z_.]+'/g).map(k => k.slice(1, -1)));
    keys.add('self_defense.event.server_node_deleted');
    for (const [lang, table] of Object.entries(LOCALES)) {
        for (const key of keys) assert.ok(typeof table[key] === 'string' && table[key].length > 0, `${lang} ${key}`);
    }
    assert.ok(!/type="password"/.test(src) && !/\bstyle\s*=/.test(src), 'no password field, no inline style');
}

const EVIL = '"><img src=x onerror=alert(1)>';
const NOW = Date.now() / 1000;
const metrics = (cpu, mem, disk, load1) => ({ cpu, mem, disk, load1 });
const SERVERS = [
    { source: 'node', id: 'local', name: 'omnia-box', site: '', ip: '127.0.0.1', os: 'Linux', kind: 'server', status: 'online', last_seen: NOW, metrics: metrics(5, 40, 50, 0.5), measured_at: NOW, alerts: 0, link: {} },
    { source: 'node', id: 'web' + EVIL, name: 'Web' + EVIL, site: 'Milano' + EVIL, ip: '10.0.0.5', os: 'Linux 6.8' + EVIL, kind: 'server', status: 'offline', last_seen: NOW - 7200, metrics: metrics(null, null, null, null), measured_at: null, alerts: 3, link: {} },
    { source: 'agent', id: '7', name: 'db-1', site: 'Roma', ip: '10.0.0.7', os: 'Ubuntu 24.04', kind: 'server', status: 'online', last_seen: NOW - 30, metrics: metrics(95.5, 80, 91, 2.25), measured_at: NOW - 3600, alerts: 0, link: {} },
    { source: 'ssh', id: '2', name: 'backup', site: '', ip: '10.0.0.9', os: '', kind: 'server', status: 'unknown', last_seen: null, metrics: metrics(20, null, 60, null), measured_at: NOW - 60, alerts: 0, link: {} }
];
const PC = { source: 'agent', id: '8', name: 'pc-office', site: 'Roma', ip: '10.0.0.8', os: 'Windows 11', kind: 'pc', status: 'online', last_seen: NOW, metrics: metrics(10, 20, 30, null), measured_at: NOW, alerts: 0, link: {} };

// ---- browser stand-ins
let admin = true;
let reply = () => ({ ok: true, status: 200, data: { status: 'success', servers: SERVERS, summary: { total: 4, online: 2, offline: 1, unknown: 1 } } });
let deleteReply = { ok: true, status: 200, data: { status: 'success' } };
let confirmReply = true;
const calls = [];
const toasts = [];
const opened = [];
const intervals = [];
const win = {
    canDo: () => admin,
    showToast: (message, type) => toasts.push([message, type]),
    showConfirmDialog: async message => { calls.push(['CONFIRM', message]); return confirmReply; },
    renderServerMonitorView: (slot, id) => opened.push(['server', id]),
    loadView: (view) => opened.push(['view', view])
};
global.setInterval = (fn, ms) => { intervals.push({ fn, ms, cleared: false }); return intervals.length; };
global.clearInterval = id => { if (intervals[id - 1]) intervals[id - 1].cleared = true; };
global.document = { hidden: false, querySelector: () => null };
global.Omnia = {
    endpoint: { agentDetail: { open: (slot, id, name) => opened.push(['agent', id, name]) } },
    hostInventory: { detail: { open: (slot, kind, id, name) => opened.push([kind, id, name]) } },
    api: {
        get: async (url, opts) => { calls.push(['GET', url, opts]); return reply(); },
        delete: async (url, body, opts) => { calls.push(['DELETE', url, opts]); return deleteReply; }
    }
};
new Function('window', read('frontend/js/views/servers_overview.js'))(win);
const ov = Omnia.serversOverview;

// a slot whose parts (found by id) are plain objects
function fakeSlot() {
    const parts = {};
    return {
        innerHTML: '', isConnected: true, parts,
        querySelector: sel => {
            const id = sel.replace(/^#/, '');
            if (!parts[id]) parts[id] = { innerHTML: '', value: '', checked: false };
            return parts[id];
        }
    };
}
const cards = slot => slot.parts['srv-ov-cards'].innerHTML;
const order = slot => [...cards(slot).matchAll(/<h3>([^<]*)<\/h3>/g)].map(m => m[1]);

(async () => {
    // ---- 1. first render: shell, summary, one card per server
    const slot = fakeSlot();
    await ov.render(slot);
    assert.deepStrictEqual(calls[0].slice(0, 2), ['GET', '/api/servers/overview']);
    assert.ok(slot.innerHTML.includes(E('servers_overview.title')) && slot.innerHTML.includes('data-on-click="Omnia.serversOverview.openConnect"'));
    assert.ok(slot.parts['srv-ov-summary'].innerHTML.includes('<strong>4</strong>'));
    const html = cards(slot);
    assert.strictEqual((html.match(/<article /g) || []).length, 4);
    assert.ok(!html.includes(EVIL) && !slot.innerHTML.includes(EVIL), 'server values escaped');
    assert.ok(html.includes(escapeHTML('Web' + EVIL)) && html.includes(escapeHTML('Milano' + EVIL)));
    assert.ok(html.includes(E('servers_overview.this_server', { name: 'omnia-box' })), 'this machine is named as such');
    // problems first: offline, unknown, then online
    assert.deepStrictEqual(order(slot).slice(0, 2), [escapeHTML('Web' + EVIL), 'backup']);
    // bars only for measured values, coloured by threshold
    assert.ok(html.includes('class="srv-ov-bar srv-ov-crit" min="0" max="100" low="75" high="90" optimum="0" value="95.5"'));
    assert.ok(html.includes('srv-ov-bar srv-ov-warn') && html.includes('srv-ov-bar srv-ov-ok'));
    assert.ok(html.includes('srv-ov-bar-none') && html.includes('>—<'), 'not measured: no bar, a dash');
    assert.ok(html.includes('<strong>2.25</strong>'), 'load average');
    assert.ok(html.includes(E('servers_overview.alerts', { n: 3 })));
    assert.ok(html.includes('srv-ov-card srv-ov-offline') && html.includes('srv-ov-card srv-ov-unknown'));
    assert.ok(html.includes(E('servers_overview.stale', { when: t('servers_overview.ago_hours', { n: 1 }) })), 'values an hour old are marked');
    assert.ok(!html.includes(E('servers_overview.empty.title')), 'servers connected: no empty state');

    // ---- 2. filters, search, sort
    ov.setFilter('status', 'online');
    assert.deepStrictEqual(order(slot), ['db-1', escapeHTML(t('servers_overview.this_server', { name: 'omnia-box' }))]);
    ov.setFilter('status', '');
    ov.setFilter('source', 'ssh');
    assert.deepStrictEqual(order(slot), ['backup']);
    ov.setFilter('source', '');
    ov.setFilter('site', 'Roma');
    assert.deepStrictEqual(order(slot), ['db-1']);
    ov.setFilter('site', '');
    slot.querySelector('#srv-ov-search').value = '10.0.0.9';
    ov.search();
    assert.deepStrictEqual(order(slot), ['backup']);
    slot.querySelector('#srv-ov-search').value = 'nothing-like-this';
    ov.search();
    assert.ok(cards(slot).includes(E('servers_overview.no_match')));
    slot.querySelector('#srv-ov-search').value = '';
    ov.search();
    ov.setSort('cpu');
    assert.deepStrictEqual(order(slot).slice(0, 3), ['db-1', 'backup', escapeHTML(t('servers_overview.this_server', { name: 'omnia-box' }))]);
    ov.setSort('not-a-sort');
    assert.strictEqual(ov.state.sort, 'cpu');
    ov.setSort('status');
    assert.ok(slot.parts['srv-ov-site'].innerHTML.includes('value="Roma"'), 'sites of the filter come from the servers');

    // ---- 3. PCs on request
    reply = () => ({ ok: true, status: 200, data: { servers: SERVERS.concat([PC]), summary: { total: 5 } } });
    slot.querySelector('#srv-ov-pcs').checked = true;
    await ov.togglePcs();
    assert.strictEqual(calls[calls.length - 1][1], '/api/servers/overview?pcs=1');
    assert.ok(cards(slot).includes(E('servers_overview.pc')));

    // ---- 4. details: the single-server page, the agent detail, the SSH inventory detail
    ov.details('node', 'local');
    ov.details('agent', '7');
    ov.details('ssh', '2');
    assert.deepStrictEqual(opened, [['server', 'local'], ['agent', 7, 'db-1'], ['ssh', 2, 'backup']]);
    assert.ok(intervals[0].cleared, 'opening a node stops this page refreshing');
    opened.length = 0;
    ov.openConnect();
    assert.deepStrictEqual(opened, [['view', 'endpoint']]);

    // ---- 5. removal: Admin only, asks first, error codes mapped
    await ov.render(slot);
    const removeArgs = escapeHTML(JSON.stringify(['node', 'web' + EVIL]));
    assert.ok(cards(slot).includes(`data-on-click="Omnia.serversOverview.remove" data-args="${removeArgs}"`));
    assert.ok(!cards(slot).includes('data-args="' + escapeHTML(JSON.stringify(['node', 'local'])) + '">' + E('servers_overview.remove')), 'this machine has no remove');
    confirmReply = false;
    await ov.remove('node', 'web' + EVIL);
    assert.ok(!calls.some(c => c[0] === 'DELETE'), 'not confirmed: nothing removed');
    confirmReply = true;
    await ov.remove('node', 'web' + EVIL);
    assert.deepStrictEqual(calls.filter(c => c[0] === 'DELETE').map(c => c[1]), ['/api/server/nodes/' + encodeURIComponent('web' + EVIL)]);
    assert.deepStrictEqual(toasts.pop(), [t('servers_overview.removed'), 'success']);
    deleteReply = { ok: false, status: 404, data: { code: 'node_not_found' } };
    await ov.remove('node', 'web' + EVIL);
    assert.deepStrictEqual(toasts.pop(), [t('servers_overview.error.node_not_found'), 'error']);
    await ov.remove('node', 'local');
    await ov.remove('agent', '7');
    admin = false;
    await ov.render(slot);
    assert.ok(!cards(slot).includes('Omnia.serversOverview.remove'), 'no remove button below Admin');
    await ov.remove('node', 'web' + EVIL);
    assert.strictEqual(calls.filter(c => c[0] === 'DELETE').length, 2, 'only the two confirmed Admin removals were sent');

    // ---- 6. auto-refresh: every 15 s, not while hidden, stops once the page is left
    const timer = intervals[intervals.length - 1];
    assert.strictEqual(timer.ms, 15000);
    const gets = () => calls.filter(c => c[0] === 'GET').length;
    let before = gets();
    document.hidden = true;
    await timer.fn();
    assert.strictEqual(gets(), before, 'hidden tab: no request');
    document.hidden = false;
    await timer.fn();
    assert.strictEqual(gets(), before + 1);
    slot.isConnected = false;
    before = gets();
    await timer.fn();
    assert.strictEqual(gets(), before);
    assert.ok(timer.cleared, 'page left: the timer stops');

    // ---- 7. only this machine: the empty state with the way to connect a server
    reply = () => ({ ok: true, status: 200, data: { servers: [SERVERS[0]], summary: { total: 1, online: 1 } } });
    const empty = fakeSlot();
    await ov.render(empty);
    assert.ok(cards(empty).includes(E('servers_overview.empty.title')) && cards(empty).includes(E('servers_overview.empty.connect')));

    // ---- 8. the server does not answer
    reply = () => ({ ok: false, status: 500, data: {} });
    const failed = fakeSlot();
    await ov.render(failed);
    assert.ok(cards(failed).includes(E('servers_overview.load_error')));

    console.log('servers overview UI: OK');
})().catch(err => {
    console.error(err);
    process.exit(1);
});
