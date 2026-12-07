// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Session 4m: the Endpoint page put in order (frontend/js/views/endpoint_view.js, endpoint_summary.js,
// endpoint_agents.js, endpoint_agent_list.js, agent_updates.js). Checks:
// - every new text in the five languages;
// - the four numbers with the owner's rules (2026-11-19): "Offline" counts only "offline" ("not recent"
//   stays in the list with its own colour), "To update" leaves macOS out, "With warnings" = security
//   not OK + suspicious files (also of an earlier agent of the same PC) + last agent error + duplicate name;
// - the list filters (chips and numbers), "shown n of m", one primary button in the PC tab;
// - a Mac older than the newest signed version says "update by hand", without "Update now";
// - four tabs (role=tablist, one selected, arrow keys / Home / End), the tab kept for the session
//   (sessionStorage in try/catch), a number opens its tab with its filter;
// - the server inventory is no longer a panel of the page (it opens from each PC's details), the
//   central agent settings are reached through the link to Configurazione › Moduli.
//
//   node backend/tests/test_endpoint_page_ui.js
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
const flush = () => new Promise(resolve => setImmediate(resolve));

// ---- 1. texts
const NEW_KEYS = ['endpoint.summary.label', 'endpoint.summary.online', 'endpoint.summary.online_help', 'endpoint.summary.offline',
    'endpoint.summary.offline_help', 'endpoint.summary.outdated', 'endpoint.summary.outdated_help', 'endpoint.summary.alerts',
    'endpoint.summary.alerts_help', 'endpoint.tabs.label', 'endpoint.tab.agents', 'endpoint.tab.updates', 'endpoint.tab.agentless',
    'endpoint.tab.internet', 'endpoint.agentless.intro', 'endpoint.central_settings', 'endpoint.filter.label', 'endpoint.filter.all',
    'endpoint.filter.shown', 'endpoint.filter.empty', 'endpoint.agents.duplicates_title', 'agent_update.filter.label',
    'agent_update.filter.empty', 'agent_update.state.manual', 'agent_update.state.manual_help', 'config.sec.agents.name', 'config.sec.agents.desc'];
for (const [lang, table] of Object.entries(LOCALES)) {
    for (const key of NEW_KEYS) assert.ok(typeof table[key] === 'string' && table[key].trim(), `${lang} ${key}`);
    assert.ok(table['endpoint.filter.shown'].includes('{n}') && table['endpoint.filter.shown'].includes('{total}'), `${lang} shown placeholders`);
    assert.ok(table['endpoint.agents.duplicates_title'].includes('{n}'), `${lang} duplicates count`);
    assert.ok(!('agent_config.global.title' in table), `${lang}: the old panel title is gone`);
}
assert.strictEqual(LOCALES.it['endpoint.tab.agents'], 'PC e server');
assert.strictEqual(LOCALES.it['endpoint.summary.outdated'], 'Da aggiornare');

// ---- browser stand-ins: an element whose parts (found by id in its markup) are plain elements
let focused = null;
function part(id, attrs) {
    const store = { ...attrs };
    return {
        id, innerHTML: '', textContent: '', hidden: /\shidden[\s>]/.test(attrs.raw || ''), open: false, value: '', checked: false,
        getAttribute: n => (n in store ? store[n] : null), setAttribute: (n, v) => { store[n] = String(v); },
        focus() { focused = id; }, scrollIntoView() {}
    };
}
function fakeElement() {
    const el = {
        innerHTML: '', isConnected: true, parts: {},
        querySelector: sel => {
            const id = sel.replace(/^#/, '');
            if (el.parts[id]) return el.parts[id];
            const m = new RegExp(`<[a-z]+([^>]*\\sid="${id}"[^>]*)>`).exec(el.innerHTML);
            if (!m) return null;
            const attrs = { raw: m[1] + '>' };
            for (const a of m[1].matchAll(/\s([\w-]+)="([^"]*)"/g)) attrs[a[1]] = a[2];
            el.parts[id] = part(id, attrs);
            return el.parts[id];
        }
    };
    return el;
}
function fakeMountSlot() {
    const first = fakeElement();
    const last = fakeElement();
    return { first, last, set innerHTML(v) { this._html = v; }, firstElementChild: first, lastElementChild: last };
}

const NOW = Date.now() / 1000;
const agent = (id, host, extra = {}) => ({ id, hostname: host, os: 'windows', os_family: 'windows', agent_version: '1.4.2', last_ip: '10.0.0.' + id,
    last_seen: NOW - 60, connection: 'online', revoked: false, posture_worst: 'ok', health: { last_error: 'none' }, ...extra });
const AGENTS = [
    agent(1, 'pc-ok'),
    agent(2, 'pc-posture', { posture_worst: 'warning' }),
    agent(3, 'pc-critical', { posture_worst: 'critical', connection: 'offline', last_seen: NOW - 9 * 86400 }),
    agent(4, 'pc-unknown', { posture_worst: 'unknown', connection: 'stale', last_seen: NOW - 3600 }),
    agent(5, 'pc-error', { health: { last_error: 'server_unreachable' } }),
    agent(6, 'srv-dup', { os: 'linux', os_family: 'linux', possible_duplicates: [7] }),
    agent(7, 'srv-dup', { os: 'linux', os_family: 'linux', possible_duplicates: [6], connection: 'offline', last_seen: NOW - 2 * 86400 }),
    agent(8, 'pc-files'),
    // an earlier agent of pc-files (replaced), whose suspicious file still counts for that PC
    { ...agent(9, 'pc-files'), revoked: true, revoked_by: 'replaced by agent 8', replaced_by: 8 },
    agent(10, 'mac-old', { os: 'macos', os_family: 'macos', agent_version: '1.3.0' }),
    // a retired agent of no live PC: not counted anywhere
    { ...agent(11, 'gone', { connection: 'offline', posture_worst: 'critical' }), revoked: true, revoked_by: 'admin' }
];
const HITS = [{ id: 1, agent_id: 9, hostname: 'pc-files', path: 'C:\\x.exe', rule_id: 'r', sha256: 'a'.repeat(64), detected_at: NOW }];
const UPDATES = {
    status: 'success', auto: false,
    releases: [{ platform: 'windows-x86_64', os: 'windows', package: true, signed: true, version: '1.4.2' },
        { platform: 'linux-x86_64', os: 'linux', package: true, signed: true, version: '1.4.2' }],
    agents: [
        { id: 1, hostname: 'pc-ok', os: 'windows', version: '1.4.2', latest: '1.4.2', update_available: false },
        { id: 3, hostname: 'pc-critical', os: 'windows', version: '1.3.9', latest: '1.4.2', update_available: true },
        { id: 6, hostname: 'srv-dup', os: 'linux', version: '1.3.9', latest: '1.4.2', update_available: true },
        { id: 10, hostname: 'mac-old', os: 'macos', version: '1.3.0', latest: null, update_available: false },
        // a Mac the server would call outdated: still left out of the number
        { id: 12, hostname: 'mac-2', os: 'macos', version: '1.0.0', latest: '1.4.2', update_available: true }
    ]
};

let store = new Map();
const sessionStorage = {
    getItem: k => (store.has(k) ? store.get(k) : null),
    setItem: (k, v) => store.set(k, String(v)),
    removeItem: k => store.delete(k)
};
const loaded = [];
const opened = [];
const win = {
    canDo: () => true, showToast() {}, showConfirmDialog: async () => true, sessionStorage,
    setInterval: () => 1, clearInterval() {},
    loadView: async (view, title) => { loaded.push([view, title]); }
};
global.document = { hidden: false, querySelector: sel => (sel === '.cfg-shell' ? {} : null) };
const answer = data => ({ ok: true, status: 200, data });
global.Omnia = {
    endpoint: {},
    settings: { nav: { open: (group, anchor) => opened.push([group, anchor]) } },
    api: {
        get: async url => {
            if (url === '/api/endpoint/agents') return answer({ status: 'success', settings: { active: true, enabled: true, env_enabled: true }, agents: AGENTS });
            if (url === '/api/endpoint/scan-hits') return answer({ hits: HITS });
            if (url === '/api/endpoint/signing-key') return answer({ key_id: 'k1', public_key: 'pk' });
            if (url === '/api/endpoint/agents/updates') return answer(UPDATES);
            return answer({});
        },
        post: async () => ({}), put: async () => ({}), delete: async () => ({})
    }
};
for (const f of ['endpoint_agent_list', 'endpoint_summary', 'endpoint_agents', 'agent_updates', 'endpoint_view']) {
    new Function('window', read(`frontend/js/views/${f}.js`))(win);
}
const S = Omnia.endpoint.summary;
const L = Omnia.endpoint.agentList;
const P = Omnia.endpoint.page;

(async () => {
    // ---- 2. the four numbers, with the owner's rules
    const alerts = S.alertIds(AGENTS, HITS);
    assert.deepStrictEqual([...alerts].sort((a, b) => a - b), [2, 3, 5, 6, 7, 8],
        'warning and critical security, last error, both duplicates, the suspicious file of an earlier agent; "unknown" security is not a warning');
    const n = S.counts(AGENTS, HITS, UPDATES.agents);
    assert.strictEqual(n.live, 9, 'revoked agents are not PCs');
    assert.strictEqual(n.online, 6);
    assert.strictEqual(n.offline, 2, 'only "offline": the "not recent" pc-unknown and the retired agent are not counted');
    assert.strictEqual(n.outdated, 2, 'Windows and Linux with an update; the Macs are left out');
    assert.strictEqual(n.alerts, 6);
    assert.deepStrictEqual(S.counts(null, [], null), { live: null, online: null, offline: null, alerts: null, outdated: null }, 'not loaded: no number');
    assert.ok(!S.needsUpdate({ os: 'macos', update_available: true }) && S.needsUpdate({ os: 'linux', update_available: true }));

    // ---- 3. the list filter and the colours
    const view = extra => ({ admin: true, busy: false, openHosts: new Set(), showRetired: false, alerts, ...extra });
    const rows = html => (html.match(/<tr class/g) || []).length;
    let html = L.html(AGENTS, view({ filter: 'all' }));
    assert.strictEqual(rows(html), 9);
    assert.ok(!html.includes(E('endpoint.filter.shown', { n: 9, total: 9 })), 'no "shown" line without a filter');
    assert.ok(/endpoint-warn">no recent contact/.test(html) && /endpoint-bad">offline/.test(html), '"not recent" amber, offline red');
    html = L.html(AGENTS, view({ filter: 'offline' }));
    assert.strictEqual(rows(html), 2);
    assert.ok(html.includes(E('endpoint.filter.shown', { n: 2, total: 9 })) && !html.includes('pc-unknown'), 'the not recent PC is not offline');
    assert.strictEqual(rows(L.html(AGENTS, view({ filter: 'online' }))), 6);
    html = L.html(AGENTS, view({ filter: 'alert' }));
    assert.strictEqual(rows(html), 6);
    assert.ok(html.includes('pc-files') && !html.includes('>pc-ok '), 'with warnings only');
    html = L.html([agent(1, 'pc-ok')], view({ filter: 'offline', alerts: new Set() }));
    assert.ok(html.includes(E('endpoint.filter.empty')), 'nothing with this filter: said so');
    html = L.html(AGENTS, view({ filter: 'all' }));
    assert.ok(/<details class="endpoint-fold"><summary class="endpoint-bad">⚠ /.test(html) && html.includes(E('endpoint.agents.duplicates_title', { n: 1 })),
        'the duplicate-name notice is a closed part');
    assert.ok(html.indexOf('endpoint-fold') > html.indexOf('</table>'), 'under the list');

    // ---- 4. the agents section: one primary button, chips, closed parts, filter from a number
    const slot = fakeMountSlot();
    Omnia.endpoint.agents.mount(slot);
    await flush();
    let sec = slot.first.innerHTML;
    assert.strictEqual((sec.match(/btn-primary/g) || []).length, 1, 'one primary button in the PC tab');
    assert.ok(sec.includes(`aria-controls="endpoint-connect-area"`) && sec.includes(E('endpoint.connect.title')));
    assert.ok(/id="endpoint-connect-area" class="endpoint-connect-area" hidden/.test(sec), 'the connect part opens on request');
    assert.ok(sec.includes('id="endpoint-agents-enabled"') && sec.includes(E('endpoint.settings.enabled')), 'the switch stays');
    assert.ok(sec.includes(`${E('endpoint.hits.title')} (1)`) && /<details class="endpoint-fold" id="endpoint-hits-part">/.test(sec), 'suspicious files closed under the list');
    assert.ok(sec.indexOf('endpoint-hits-part') > sec.indexOf('endpoint-agents-list'));
    assert.ok(/<details class="endpoint-fold"><summary>Show the public key/.test(sec), 'public key closed');
    assert.ok(sec.includes('data-on-click="Omnia.endpoint.agents.setFilter"') && sec.includes('aria-pressed="true"'));
    Omnia.endpoint.agents.toggleConnect();
    assert.ok(!/id="endpoint-connect-area" class="endpoint-connect-area" hidden/.test(slot.first.innerHTML) && slot.first.innerHTML.includes('aria-expanded="true"'));
    Omnia.endpoint.agents.toggleConnect();
    Omnia.endpoint.agents.setFilter('alert');
    assert.strictEqual(rows(slot.first.parts['endpoint-agents-list'].innerHTML), 6, 'the filter redraws the list');
    assert.ok(slot.first.parts['endpoint-agents-chips'].innerHTML.includes('aria-pressed="true"'));
    assert.strictEqual(slot.first.parts['endpoint-hits-part'].open, true, '"with warnings" opens the suspicious files');
    Omnia.endpoint.agents.setFilter('<bad>');
    assert.strictEqual(Omnia.endpoint.agents.state.filter, 'all', 'an unknown filter is "all"');

    // ---- 5. updates: the Mac by hand, the filter
    const up = fakeElement();
    await Omnia.endpoint.updates.mount(up);
    html = up.innerHTML;
    assert.ok(html.includes(E('agent_update.state.manual')) && html.includes(E('agent_update.state.manual_help')), 'an old Mac: update by hand');
    assert.ok(!html.includes('Omnia.endpoint.updates.updateNow" data-args="[10]"') && !html.includes('Omnia.endpoint.updates.updateNow" data-args="[12]"'), 'no "Update now" on a Mac');
    assert.ok(html.includes('Omnia.endpoint.updates.updateNow" data-args="[3]"'), 'a Windows PC can be updated');
    assert.ok(Omnia.endpoint.updates.isNewer('1.4.2', '1.3.0') && !Omnia.endpoint.updates.isNewer('1.4.2', '1.4.2') && !Omnia.endpoint.updates.isNewer('x', '1.0.0'));
    Omnia.endpoint.updates.setFilter('outdated');
    html = up.innerHTML;
    assert.strictEqual((html.match(/<tr><td>/g) || []).length, 2, 'to update: the Windows PC and the Linux server');
    assert.ok(!html.includes('mac-old') && !html.includes('mac-2'));

    // ---- 6. the page: numbers, tabs, keyboard, session memory, link to Configurazione
    store = new Map([['omnia_endpoint_tab', 'internet']]);
    const content = fakeElement();
    await win.renderEndpointView(content);
    await flush();
    await flush();
    html = content.innerHTML;
    assert.ok(/role="tablist" aria-label="Endpoint sections"/.test(html));
    assert.strictEqual((html.match(/role="tab"/g) || []).length, 4, 'four tabs');
    assert.strictEqual((html.match(/role="tabpanel"/g) || []).length, 4);
    assert.ok(/id="endpoint-tab-internet"[^>]*aria-selected="true" tabindex="0"/.test(html), 'the tab of the session comes back');
    assert.ok(/id="endpoint-panel-agents"[^>]*hidden/.test(html) && !/id="endpoint-panel-internet"[^>]*hidden/.test(html));
    assert.ok(!html.includes('endpoint-inventory-slot') && !html.includes('endpoint-agent-config-slot'), 'no inventory or central configuration panel');
    assert.ok(html.includes(E('endpoint.central_settings')) && html.includes(escapeHTML(t('config.title') + ' › ' + t('config.group.modules.name'))));
    assert.ok(html.includes(E('endpoint.agentless.intro')));
    for (const id of ['online', 'offline', 'outdated', 'alerts']) assert.ok(html.includes(`data-on-click="Omnia.endpoint.page.go" data-args="${escapeHTML(JSON.stringify([id]))}"`), id);
    P.changed();
    const num = id => content.querySelector('#endpoint-num-' + id).textContent;
    assert.deepStrictEqual(['online', 'offline', 'outdated', 'alerts'].map(num), ['6', '2', '2', '6'], 'the numbers from the loaded parts');
    assert.strictEqual(content.querySelector('#endpoint-pill-agents').textContent, '9');
    assert.strictEqual(content.querySelector('#endpoint-pill-updates').textContent, '2');
    assert.strictEqual(content.querySelector('#endpoint-pill-agentless').hidden, true, 'no number before WinRM and SSH answer');

    // arrow keys, Home and End
    const key = (from, k) => {
        let prevented = false;
        P.tabKey({ key: k, target: { getAttribute: () => from }, preventDefault: () => { prevented = true; } });
        return prevented;
    };
    assert.ok(key('internet', 'ArrowRight'));
    assert.strictEqual(P.state.tab, 'agents', 'past the last tab: the first');
    assert.strictEqual(focused, 'endpoint-tab-agents');
    key('agents', 'ArrowLeft');
    assert.strictEqual(P.state.tab, 'internet');
    key('internet', 'Home');
    assert.strictEqual(P.state.tab, 'agents');
    key('agents', 'End');
    assert.strictEqual(P.state.tab, 'internet');
    assert.ok(!key('internet', 'a'), 'other keys are left alone');
    assert.strictEqual(content.querySelector('#endpoint-tab-internet').getAttribute('aria-selected'), 'true');
    assert.strictEqual(content.querySelector('#endpoint-tab-agents').getAttribute('tabindex'), '-1');
    assert.strictEqual(content.querySelector('#endpoint-panel-internet').hidden, false);
    assert.strictEqual(content.querySelector('#endpoint-panel-agents').hidden, true);
    assert.strictEqual(store.get('omnia_endpoint_tab'), 'internet', 'kept for the session');

    // a number: its tab with its filter
    P.go('outdated');
    assert.strictEqual(P.state.tab, 'updates');
    assert.strictEqual(Omnia.endpoint.updates.state.filter, 'outdated');
    assert.strictEqual(focused, 'endpoint-tab-updates');
    P.go('offline');
    assert.strictEqual(P.state.tab, 'agents');
    assert.strictEqual(Omnia.endpoint.agents.state.filter, 'offline');
    P.go('nothing');
    assert.strictEqual(P.state.tab, 'agents');

    // a storage that refuses (private window): the page still works on the first tab
    win.sessionStorage = { getItem() { throw new Error('denied'); }, setItem() { throw new Error('denied'); } };
    await win.renderEndpointView(fakeElement());
    assert.strictEqual(P.state.tab, 'agents');
    P.showTab('updates');
    assert.strictEqual(P.state.tab, 'updates');
    win.sessionStorage = sessionStorage;

    // the link: Configurazione › Moduli at the agents section
    await P.openCentralSettings();
    assert.deepStrictEqual(loaded.pop(), ['settings', t('config.title')]);
    assert.deepStrictEqual(opened.pop(), ['modules', 'cfg-agent-config-card']);
    assert.strictEqual(store.get('omnia_settings_active_tab'), 'modules');

    // ---- 7. where the old parts went
    const settings = read('frontend/js/views/settings.js');
    assert.ok(settings.includes("secIn('modules', 'agents'") && settings.includes("Omnia.agentConfig.mountGlobal(document.getElementById('cfg-agent-config-slot'))"),
        'the central configuration is mounted in Configurazione › Moduli');
    assert.ok(read('frontend/js/views/endpoint_agent_detail.js').includes('data-on-click="Omnia.endpoint.agentDetail.openInventory"'), 'the inventory opens from the details');
    const app = read('frontend/app.js');
    assert.ok(app.indexOf("'js/views/endpoint_agent_list.js'") < app.indexOf("'js/views/endpoint_summary.js'")
        && app.indexOf("'js/views/endpoint_summary.js'") < app.indexOf("'js/views/endpoint_view.js'"), 'app.js loads the summary module');
    console.log('OK: Endpoint page with four numbers (owner rules), four tabs, filters, Mac by hand, moved inventory and central settings link');
})().catch(e => { console.error(e); process.exit(1); });
