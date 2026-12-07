// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Session 4f (Windows Server test, D10/D11/M2). Checks:
// - api_client.js: a 401 of the access check without the expired mark (session deleted by a role or
//   password change, or its expiry already reported to a parallel request) goes to the login page
//   like an expired one; a handler's own 401 (wrong confirmation password) does not.
// - The Endpoint page is Admin only: other roles get one line and no request, the menu hides it.
// - Agent updates and "Server on the internet" refused with 403 say "Admin only", not "load error".
// - Missing updates of an Omnia agent (posture `updates_pending`): a badge on its server card, read
//   at most every 10 minutes, and a line in the agent detail; values escaped, counts through Number().
//
//   node backend/tests/test_endpoint_admin_only_ui.js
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
const settle = () => new Promise(resolve => setImmediate(resolve));
console.debug = () => {};

// every new text in the five languages, with its placeholder
for (const [lang, table] of Object.entries(LOCALES)) {
    for (const key of ['endpoint.admin_only_page', 'endpoint.posture.updates_missing', 'endpoint.agents.heading']) {
        assert.ok(typeof table[key] === 'string' && table[key].length > 0, `${lang} ${key}`);
    }
    assert.ok(table['endpoint.posture.updates_missing'].includes('{n}'), `${lang} count placeholder`);
    assert.ok(/serv/i.test(table['endpoint.agents.heading']), `${lang}: the agents list names servers too`);
}

async function sessionGone() {
    const store = new Map();
    global.localStorage = { getItem: k => store.get(k) || null, setItem: (k, v) => store.set(k, String(v)), removeItem: k => store.delete(k) };
    let answer = null;
    const win = {
        Omnia: {},
        location: { href: 'http://127.0.0.1:8903/index.html', origin: 'http://127.0.0.1:8903' },
        addEventListener() {},
        fetch: async () => answer()
    };
    new Function('window', read('frontend/js/api_client.js'))(win);
    const json = (status, body, headers) => () => new Response(JSON.stringify(body), { status, headers });

    // a handler's own 401: a wrong password typed to confirm an action stays on the page
    answer = json(401, { detail: 'Password di autenticazione non corretta.' });
    const wrong = await win.Omnia.api.post('/api/calendar/items/1/run-now', {}, { withStatus: true });
    await settle();
    assert.strictEqual(wrong.status, 401);
    assert.strictEqual(win.location.href, 'http://127.0.0.1:8903/index.html', 'a wrong password is not a lost session');
    assert.ok(!win.Omnia.api.isRedirecting());

    // the access check's 401 without the expired mark: the session is gone, back to the login page
    store.set('omnia_user', '{"role":"Administrator"}');
    answer = json(401, { detail: 'Sessione non autenticata o scaduta. Effettuare il login.' }, { 'WWW-Authenticate': 'Bearer' });
    const gone = await win.Omnia.api.get('/api/endpoint/agents/updates', { withStatus: true });
    await settle();
    assert.strictEqual(gone.status, 401);
    assert.strictEqual(win.location.href, 'login.html?expired=1');
    assert.ok(win.Omnia.api.isRedirecting() && store.get('omnia_user') === undefined, 'the stale user is forgotten');

    // the expired mark keeps working as before
    const again = { Omnia: {}, location: { href: 'http://127.0.0.1:8903/index.html', origin: 'http://127.0.0.1:8903' }, addEventListener() {} };
    again.fetch = async () => new Response('{"detail":"Session expired"}', { status: 401, headers: { 'X-Omnia-Session': 'expired' } });
    new Function('window', read('frontend/js/api_client.js'))(again);
    await again.Omnia.api.get('/api/endpoint/agents', { orNull: true });
    assert.strictEqual(again.location.href, 'login.html?expired=1');
}

async function endpointPage() {
    let admin = false;
    const mounted = [];
    const mount = name => slot => mounted.push([name, slot]);
    const win = { canDo: level => level === 'admin' && admin };
    global.Omnia = {
        endpoint: { winrm: { mount: mount('winrm') }, agents: { mount: mount('agents') }, tunnel: { mount: mount('tunnel') }, updates: { mount: mount('updates') } },
        hostInventory: { ssh: { mount: mount('ssh') }, list: { mount: mount('list') } },
        agentConfig: { mountGlobal: mount('config') }
    };
    new Function('window', read('frontend/js/views/endpoint_view.js'))(win);
    const content = { innerHTML: '', querySelector: sel => sel };

    await win.renderEndpointView(content);
    assert.ok(content.innerHTML.includes(E('endpoint.admin_only_page')) && content.innerHTML.includes(E('endpoint.title')));
    assert.deepStrictEqual(mounted, [], 'no section (and no request) below Admin');
    assert.ok(!content.innerHTML.includes('endpoint-agents-slot'));

    admin = true;
    await win.renderEndpointView(content);
    assert.ok(!content.innerHTML.includes(E('endpoint.admin_only_page')));
    // session 4m: the central configuration lives in Configurazione › Moduli, the inventory in each PC's details
    assert.deepStrictEqual(mounted.map(m => m[0]).sort(), ['agents', 'ssh', 'tunnel', 'updates', 'winrm']);

    // the menu entry follows the same rule
    const nav = read('frontend/js/navigation.js');
    const entry = nav.slice(nav.indexOf("key: 'endpoint'"), nav.indexOf('}', nav.indexOf("key: 'endpoint'")));
    assert.ok(/visible: typeof window\.canDo === 'function' && window\.canDo\('admin'\)/.test(entry), 'Endpoint hidden in the menu below Admin');
}

// a slot whose innerHTML is kept and whose parts are found by id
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

async function refusedSections() {
    let reply = { ok: false, status: 403, data: { detail: 'Permessi insufficienti per questa operazione.' } };
    const win = { canDo: () => true, showToast() {}, showConfirmDialog: async () => true };
    global.Omnia = { endpoint: {}, api: { get: async () => reply } };
    new Function('window', read('frontend/js/views/agent_updates.js'))(win);
    new Function('window', read('frontend/js/views/server_tunnel.js'))(win);

    const updates = fakeSlot();
    await Omnia.endpoint.updates.mount(updates);
    assert.ok(updates.innerHTML.includes(E('endpoint.admin_only_view')) && !updates.innerHTML.includes(E('agent_update.load_error')), 'updates: 403 is "Admin only"');
    reply = { ok: false, status: 500, data: {} };
    await Omnia.endpoint.updates.load();
    assert.ok(updates.innerHTML.includes(E('agent_update.load_error')), 'updates: another failure stays an error');

    reply = { ok: false, status: 403, data: { detail: 'scope_not_allowed' } };
    const tunnel = fakeSlot();
    await Omnia.endpoint.tunnel.mount(tunnel);
    assert.ok(tunnel.innerHTML.includes(E('endpoint.admin_only_view')) && !tunnel.innerHTML.includes(E('server_tunnel.load_error')), 'tunnel: 403 is "Admin only"');
    reply = null;
    await Omnia.endpoint.tunnel.load();
    assert.ok(tunnel.innerHTML.includes(E('server_tunnel.load_error')) && !tunnel.innerHTML.includes(E('endpoint.admin_only_view')), 'tunnel: unreachable stays an error');
}

async function missingUpdates() {
    const EVIL = '"><img src=x onerror=alert(1)>';
    const postures = {
        7: { status: 'success', checks: [{ id: 'firewall_enabled', state: 'ok', value: true }, { id: 'updates_pending', state: 'warning', value: 5 }] },
        8: { status: 'success', checks: [{ id: 'updates_pending', state: 'ok', value: 0 }] },
        9: { status: 'success', checks: [{ id: 'updates_pending', state: 'warning', value: EVIL }] }
    };
    const calls = [];
    let now = 1_000_000;
    const realNow = Date.now;
    Date.now = () => now;
    global.Omnia = {
        api: {
            get: async (url, opts) => {
                calls.push([url, opts]);
                const m = url.match(/^\/api\/endpoint\/agents\/(\d+)\/posture$/);
                return m ? postures[m[1]] || null : null;
            }
        }
    };
    new Function('window', read('frontend/js/views/server_updates_badge.js'))({});
    const U = Omnia.serverUpdates;
    const servers = [
        { source: 'agent', id: '7' }, { source: 'agent', id: '8' }, { source: 'agent', id: '9' },
        { source: 'agent', id: 'x' + EVIL }, { source: 'ssh', id: '7' }, { source: 'node', id: 'local' }
    ];
    let changes = 0;
    await U.refresh(servers, () => { changes += 1; });
    assert.deepStrictEqual(calls.map(c => c[0]).sort(), ['/api/endpoint/agents/7/posture', '/api/endpoint/agents/8/posture', '/api/endpoint/agents/9/posture'],
        'only agent cards, by numeric id');
    assert.ok(calls.every(c => c[1].background === true && c[1].orNull === true), 'polling never keeps the session alive');
    assert.strictEqual(changes, 1, 'one redraw for the round');
    assert.strictEqual(U.badge(servers[0]), `<span class="srv-ov-updates">${E('endpoint.posture.updates_missing', { n: 5 })}</span>`);
    assert.strictEqual(U.badge(servers[1]), '', 'nothing missing: no badge');
    assert.strictEqual(U.badge(servers[2]), '', 'a value that is not a count: no badge');
    assert.strictEqual(U.badge(servers[4]), '', 'an SSH host with the same id is not the agent');

    // within 10 minutes nothing is asked again; afterwards once more
    await U.refresh(servers, () => { changes += 1; });
    assert.strictEqual(calls.length, 3);
    now += 11 * 60 * 1000;
    postures[8] = { checks: [{ id: 'updates_pending', state: 'warning', value: 2 }] };
    await U.refresh(servers, () => { changes += 1; });
    assert.strictEqual(calls.length, 6);
    assert.strictEqual(changes, 2);
    assert.ok(U.badge(servers[1]).includes(E('endpoint.posture.updates_missing', { n: 2 })));

    // the overview card carries the badge
    const win = { canDo: () => false, showToast() {}, showConfirmDialog: async () => false };
    global.setInterval = () => 1;
    global.clearInterval = () => {};
    global.document = { hidden: false, querySelector: () => null };
    const overview = { status: 'success', servers: [{ source: 'agent', id: '7', name: 'srv-7', status: 'online', kind: 'server', metrics: {}, alerts: 0 }], summary: { total: 1 } };
    Omnia.api.get = async url => (url.startsWith('/api/servers/overview') ? { ok: true, status: 200, data: overview } : null);
    new Function('window', read('frontend/js/views/servers_overview.js'))(win);
    const slot = fakeSlot();
    await Omnia.serversOverview.render(slot);
    await settle();
    assert.ok(slot.parts['srv-ov-cards'].innerHTML.includes(E('endpoint.posture.updates_missing', { n: 5 })), 'badge on the card');
    Date.now = realNow;

    // the agent detail says it above the inventory
    const detailCalls = [];
    Omnia.api.get = async (url, opts) => {
        detailCalls.push(url);
        if (url.endsWith('/posture')) return { ok: true, status: 200, data: postures[7] };
        return { ok: true, status: 200, data: {} };
    };
    Omnia.endpoint = {};
    new Function('window', read('frontend/js/views/endpoint_agent_detail.js'))(win);
    const detail = { innerHTML: '', querySelector: () => null };
    await Omnia.endpoint.agentDetail.open(detail, 7, 'srv-7', []);
    assert.ok(detail.innerHTML.includes(E('endpoint.posture.updates_missing', { n: 5 })) && detail.innerHTML.includes(E('endpoint.posture.updates_pending.help')));
    postures[7] = { checks: [{ id: 'updates_pending', state: 'ok', value: 0 }] };
    await Omnia.endpoint.agentDetail.open(detail, 7, 'srv-7', []);
    assert.ok(!detail.innerHTML.includes(E('endpoint.posture.updates_missing', { n: 0 })), 'nothing missing: no line');
}

(async () => {
    await sessionGone();
    await endpointPage();
    await refusedSections();
    await missingUpdates();
    console.log('OK: lost session goes to login, Endpoint page Admin only, 403 sections say so, missing updates badge and detail line');
})().catch(e => { console.error(e); process.exit(1); });
