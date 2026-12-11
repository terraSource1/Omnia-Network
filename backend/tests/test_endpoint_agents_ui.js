// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Session 4c (collaudo 2026-11-17): the Omnia agents list (frontend/js/views/endpoint_agents.js and
// endpoint_agent_list.js) driven with /api/endpoint/ mocked. Checks: every new key in the five
// languages; one row per live agent with the revoked agents of the same host folded under it
// (replacement chains and same name), the others in a "Retired agents" part closed by default;
// "Uninstall at next contact" in the row (Admin only, the same confirmation as in Details, or
// "Withdraw" while it waits), Delete asks first; one line each on what Revoke, Uninstall and
// Delete do, also on the buttons; the list reloads itself every 20 s in the background (only the
// table, not while the tab is hidden) and the timer stops once the page is left; every value from
// an agent is escaped.
//
//   node backend/tests/test_endpoint_agents_ui.js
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

// every key the two modules ask for exists in the five languages
{
    const src = read('frontend/js/views/endpoint_agents.js') + read('frontend/js/views/endpoint_agent_list.js');
    const keys = new Set(src.match(/'(?:endpoint|agent_config)\.[a-z_.]+'/g).map(k => k.slice(1, -1)));
    for (const [lang, table] of Object.entries(LOCALES)) {
        for (const key of keys) assert.ok(typeof table[key] === 'string' && table[key].length > 0, `${lang} ${key}`);
    }
    assert.ok(!/type="password"/.test(src) && !/\bstyle\s*=/.test(src), 'no password field, no inline style');
    assert.ok(read('frontend/app.js').indexOf("'js/views/endpoint_agent_list.js'") < read('frontend/app.js').indexOf("'js/views/endpoint_agents.js'"), 'the list module loads first');
}

const EVIL = '"><img src=x onerror=alert(1)>';
const NOW = Date.now() / 1000;
const agent = (id, hostname, extra = {}) => ({
    id, hostname, os: 'linux', os_family: 'linux', last_ip: '10.0.0.' + id, agent_version: '0.2.2', last_seen: NOW - 30,
    connection: 'online', revoked: false, revoked_by: null, replaced_by: null, possible_duplicates: [], health: null,
    posture_worst: null, uninstall_requested_at: null, ...extra
});
const retiredAgent = (id, hostname, revokedBy, replacedBy = null) =>
    agent(id, hostname, { revoked: true, revoked_by: revokedBy, replaced_by: replacedBy, connection: 'offline', last_seen: NOW - 86400 * 3 });
// the Debian test PC: live agent 20, replaced 14 (by 20) and 7 (by 14), revoked 8 with the name in
// other case; an uninstalled PC with no live agent; one replaced by an agent already deleted
const AGENTS = [
    agent(20, 'deb13' + EVIL, { health: { ram_mb: 12.5, cpu_percent: 0.4, bundle_status: 'valid', last_error: 'none', queue_len: 0 } }),
    agent(21, 'rocky9'),
    retiredAgent(14, 'deb13' + EVIL, 'replaced by agent 20', 20),
    retiredAgent(7, 'deb13' + EVIL, 'replaced by agent 14', 14),
    retiredAgent(8, 'DEB13' + EVIL, 'boss'),
    retiredAgent(3, 'old-pc', 'uninstalled'),
    retiredAgent(5, 'ghost', 'replaced by agent 99', 99)
];

// ---- browser stand-ins
let admin = true;
let confirmReply = true;
let agentsReply = AGENTS;
let enrolCodeReply = null;
const calls = [];
const toasts = [];
const opened = [];
const intervals = [];
const win = {
    canDo: () => admin,
    location: { origin: 'https://omnia.test:8000' },
    showToast: (message, type) => toasts.push([message, type]),
    showConfirmDialog: async opts => { calls.push(['CONFIRM', opts.message, opts.variant]); return confirmReply; },
    setInterval: (fn, ms) => { intervals.push({ fn, ms, cleared: false }); return intervals.length; },
    clearInterval: id => { if (intervals[id - 1]) intervals[id - 1].cleared = true; }
};
global.document = { hidden: false };
const answer = data => ({ ok: true, status: 200, data });
global.Omnia = {
    endpoint: { agentDetail: { open: (slot, id, host, dups) => opened.push([id, host, dups]) } },
    api: {
        get: async (url, opts) => {
            calls.push(['GET', url, opts]);
            if (url.endsWith('/agents')) return answer({ status: 'success', settings: { active: true, enabled: true, env_enabled: true }, count: agentsReply.length, agents: agentsReply });
            return url.endsWith('scan-hits') ? answer({ hits: [] }) : answer({ key_id: 'k1', public_key: 'pk' });
        },
        post: async (url, body) => { calls.push(['POST', url, body]); return url.endsWith('enrolment-codes') ? enrolCodeReply : { status: 'success' }; },
        put: async (url, body) => { calls.push(['PUT', url, body]); return { status: 'success' }; },
        delete: async url => { calls.push(['DELETE', url]); return { status: 'success' }; }
    }
};
new Function('window', read('frontend/js/views/endpoint_agent_list.js'))(win);
new Function('window', read('frontend/js/views/endpoint_agents.js'))(win);
const list = Omnia.endpoint.agentList;
const agents = Omnia.endpoint.agents;
const flush = () => new Promise(resolve => setImmediate(resolve));

/// An element whose parts (found by id, when its HTML holds that id) are plain elements.
function fakeElement() {
    const el = {
        innerHTML: '', isConnected: true, parts: {},
        querySelector: sel => {
            const id = sel.replace(/^#/, '');
            if (!el.innerHTML.includes(`id="${id}"`) && !el.parts[id]) return null;
            if (!el.parts[id]) el.parts[id] = { innerHTML: '', value: '', checked: false };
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
const rowsOf = html => (html.match(/<tr class/g) || []).length;
const view = (extra = {}) => ({ admin: true, busy: false, openHosts: new Set(), showRetired: false, ...extra });

(async () => {
    // ---- 1. grouping: one group per live agent, earlier agents under it, the rest retired
    const { groups, retired } = list.group(AGENTS);
    assert.deepStrictEqual(groups.map(g => g.agent.id), [20, 21]);
    assert.deepStrictEqual(groups[0].earlier.map(a => a.id), [14, 8, 7], 'chain 7 -> 14 -> 20 and the same name in other case, newest first');
    assert.deepStrictEqual(groups[1].earlier, []);
    assert.deepStrictEqual(retired.map(a => a.id), [5, 3], 'no live agent of that name');
    // a loop in replacement chains ends, junk is ignored
    const loop = list.group([retiredAgent(1, 'a', 'replaced by agent 2', 2), retiredAgent(2, 'b', 'replaced by agent 1', 1), null, 'x', { id: 'NaN' }]);
    assert.deepStrictEqual([loop.groups.length, loop.retired.map(a => a.id)], [0, [2, 1]]);

    // ---- 2. the table: one row per live agent, earlier and retired closed
    let html = list.html(AGENTS, view());
    assert.strictEqual(rowsOf(html), 2, 'one row per live agent');
    assert.ok(html.includes(E('endpoint.agents.title', { n: 2 })), 'the count is of live agents');
    assert.ok(html.includes(E('endpoint.agents.earlier', { n: 3 })) && html.includes('aria-expanded="false" data-on-click="Omnia.endpoint.agents.toggleHost" data-args="[20]"'));
    assert.ok(html.includes(E('endpoint.agents.retired', { n: 2 })) && html.includes('data-on-click="Omnia.endpoint.agents.toggleRetired"'));
    assert.ok(!html.includes('old-pc') && !html.includes(E('endpoint.agents.retired_note')), 'retired part closed by default');
    assert.ok(!html.includes(EVIL) && html.includes(escapeHTML('deb13' + EVIL)), 'hostnames escaped');
    assert.ok(html.includes('12.5 MB · 0.4 %'), 'resources of the live agent');

    html = list.html(AGENTS, view({ openHosts: new Set([20]), showRetired: true }));
    assert.strictEqual(rowsOf(html), 2 + 3 + 2, 'earlier rows under the host, retired rows in their part');
    assert.ok(html.includes('aria-expanded="true" data-on-click="Omnia.endpoint.agents.toggleHost"'));
    assert.strictEqual((html.match(/endpoint-earlier-row/g) || []).length, 3);
    assert.ok(html.includes(E('endpoint.agents.retired_note')) && html.includes('old-pc'));
    assert.ok(html.includes(E('endpoint.agent.uninstalled')), 'an uninstalled agent says so');
    assert.ok(html.includes('data-on-click="Omnia.endpoint.agents.details" data-args="[20]">' + E('endpoint.agent.replaced_by', { id: 20 })), 'a known replacement is a link');
    assert.ok(html.includes(E('endpoint.agent.replaced_by', { id: 99 })) && !html.includes('data-args="[99]"'), 'an unknown one is text');
    assert.ok(!html.includes(EVIL));

    // ---- 3. actions and their explanation
    const help = ['revoke', 'uninstall', 'delete'].map(k => E('endpoint.agents.help.' + k));
    assert.ok(html.includes('endpoint-actions-help') && help.every(h => html.includes(h)), 'one line each');
    const live = html.slice(0, html.indexOf('endpoint-earlier-row'));
    assert.ok(live.includes(`title="${help[1]}" data-on-click="Omnia.endpoint.agents.uninstall" data-args="[20]">${E('agent_config.uninstall.button')}</button>`), 'uninstall in the row');
    assert.ok(live.includes(`title="${help[0]}" data-on-click="Omnia.endpoint.agents.revoke" data-args="[20]">`));
    assert.ok(html.includes(`title="${help[2]}" data-on-click="Omnia.endpoint.agents.remove" data-args="[14]">`), 'delete on a revoked agent');
    assert.ok(!html.includes('Omnia.endpoint.agents.uninstall" data-args="[14]"') && !html.includes('Omnia.endpoint.agents.remove" data-args="[20]"'));
    // a pending uninstall shows its wait and the button to withdraw it
    const pending = [{ ...AGENTS[0], uninstall_requested_at: NOW - 60 }];
    html = list.html(pending, view());
    assert.ok(html.includes(E('agent_config.uninstall.requested', { when: new Date((NOW - 60) * 1000).toLocaleString() })));
    assert.ok(html.includes('data-on-click="Omnia.endpoint.agents.cancelUninstall" data-args="[20]"') && !html.includes('Omnia.endpoint.agents.uninstall"'));
    // not an Admin: Details only, no explanation of buttons that are not there
    html = list.html(AGENTS, view({ admin: false, openHosts: new Set([20]), showRetired: true }));
    assert.ok(!/agents\.(revoke|remove|uninstall|cancelUninstall)"/.test(html) && !html.includes('endpoint-actions-help'));
    assert.ok(html.includes('Omnia.endpoint.agents.details'));
    // busy: the action buttons are disabled
    assert.ok(list.html(AGENTS, view({ busy: true })).includes('class="btn btn-danger" disabled title='));
    // empty list
    assert.ok(list.html([], view()).includes(E('endpoint.agents.empty')));

    // ---- 4. mounted: the row actions call the server with the same confirmation as Details
    const slot = fakeMountSlot();
    agents.mount(slot);
    await flush();
    const part = slot.first;
    assert.ok(part.innerHTML.includes('id="endpoint-agents-list"') && part.innerHTML.includes(E('endpoint.agents.earlier', { n: 3 })));
    calls.length = 0;
    await agents.uninstall(20);
    assert.deepStrictEqual(calls[0], ['CONFIRM', t('agent_config.uninstall.confirm'), 'danger']);
    assert.deepStrictEqual(calls[1], ['POST', '/api/endpoint/agents/20/uninstall', { cancel: false }]);
    assert.deepStrictEqual(toasts.pop(), [t('agent_config.uninstall.done'), 'success']);
    calls.length = 0;
    await agents.cancelUninstall(20);
    assert.deepStrictEqual(calls[0], ['POST', '/api/endpoint/agents/20/uninstall', { cancel: true }]);
    calls.length = 0;
    confirmReply = false;
    await agents.uninstall(20);
    await agents.remove(14);
    assert.deepStrictEqual(calls.map(c => c[0]), ['CONFIRM', 'CONFIRM'], 'refused: nothing sent');
    confirmReply = true;
    calls.length = 0;
    await agents.remove(14);
    assert.deepStrictEqual(calls[0], ['CONFIRM', t('endpoint.agent.delete_confirm'), 'danger']);
    assert.deepStrictEqual(calls[1], ['DELETE', '/api/endpoint/agents/14']);
    admin = false;
    calls.length = 0;
    await agents.uninstall(20);
    assert.ok(!calls.some(c => c[0] === 'POST'), 'not an Admin: nothing sent');
    admin = true;

    // folding redraws the table only
    const before = part.innerHTML;
    agents.toggleHost(20);
    assert.strictEqual(part.innerHTML, before, 'the section is not redrawn');
    assert.strictEqual(rowsOf(part.parts['endpoint-agents-list'].innerHTML), 5);
    agents.toggleHost(20);
    agents.toggleRetired();
    assert.ok(part.parts['endpoint-agents-list'].innerHTML.includes('old-pc'));
    agents.toggleRetired();

    // ---- 5. auto-refresh every 20 s, table only, background, stops when the page is left
    const timer = intervals[intervals.length - 1];
    assert.strictEqual(timer.ms, 20000);
    assert.ok(!timer.cleared);
    agentsReply = [agent(20, 'deb13', { health: { ram_mb: 33.3, cpu_percent: 1.5 } })];
    calls.length = 0;
    await timer.fn();
    assert.deepStrictEqual(calls.map(c => [c[1], c[2]]), [['/api/endpoint/agents', { withStatus: true, background: true }]], 'the agents only, in the background');
    assert.ok(part.parts['endpoint-agents-list'].innerHTML.includes('33.3 MB · 1.5 %'), 'the new data shows without a manual reload');
    assert.strictEqual(part.innerHTML, before, 'only the table is redrawn');
    document.hidden = true;
    calls.length = 0;
    await timer.fn();
    assert.strictEqual(calls.length, 0, 'hidden tab: no request');
    document.hidden = false;
    // a remount stops the old timer
    agents.mount(fakeMountSlot());
    await flush();
    assert.ok(timer.cleared, 'remount: the old timer stops');
    const second = intervals[intervals.length - 1];
    assert.ok(!second.cleared && second !== timer);
    // the page is left: the next tick stops the timer and asks nothing
    agents.state.slot.isConnected = false;
    calls.length = 0;
    await second.fn();
    assert.ok(second.cleared && calls.length === 0, 'left the page: timer cleared');

    // ---- 6. the one-time enrolment code: shown outside the folded "Other ways" part, with a copy button
    const CODE = 'ABCDEF-GHIJKL-MNOPQR-STUVWX';
    enrolCodeReply = { code: CODE, expires_at: NOW + 900 };
    await agents.createCode();
    const inner = agents.state.slot.innerHTML; // the view was mounted again in section 5
    const detailsAt = inner.indexOf('<details class="endpoint-connect-manual"');
    const codeAt = inner.indexOf(`<code id="endpoint-enrol-code" class="endpoint-code">${CODE}</code>`);
    assert.ok(detailsAt > 0 && codeAt > 0 && codeAt < detailsAt, 'the code is shown before the folded part');
    const copyAt = inner.indexOf('data-on-click="Omnia.endpoint.agents.copyCode"');
    assert.ok(copyAt > 0 && copyAt < detailsAt, 'the copy button is before the folded part');
    assert.ok(inner.includes(`>${E('endpoint.connect.copy')}</button>`), 'the copy button is labelled');
    assert.ok(!inner.slice(detailsAt).includes(CODE) && inner.slice(detailsAt).includes(E('endpoint.enrol.create')), 'the folded part keeps the other enrolment controls');

    const clipboard = [];
    let clipboardRefuses = false;
    Object.defineProperty(global, 'navigator', { configurable: true, value: { clipboard: { writeText: async text => {
        if (clipboardRefuses) throw new Error('not allowed');
        clipboard.push(text);
    } } } });
    toasts.length = 0;
    await agents.copyCode();
    assert.deepStrictEqual(clipboard, [CODE], 'the code goes to the clipboard');
    assert.deepStrictEqual(toasts.pop(), [t('endpoint.enrol.code_copied'), 'success']);
    clipboardRefuses = true;
    // no clipboard (plain http): the shown code is selected so that Ctrl+C copies it
    const codeElement = { id: 'endpoint-enrol-code' };
    const selected = [];
    document.getElementById = id => (id === 'endpoint-enrol-code' ? codeElement : null);
    win.getSelection = () => ({ selectAllChildren: el => selected.push(el) });
    await agents.copyCode();
    assert.deepStrictEqual(clipboard, [CODE], 'refused: nothing copied');
    assert.deepStrictEqual(selected, [codeElement], 'refused: the code is selected for Ctrl+C');
    assert.deepStrictEqual(toasts.pop(), [t('endpoint.enrol.copy_failed'), 'warning']);

    console.log('test_endpoint_agents_ui: all checks passed');
})().catch(e => {
    console.error(e);
    process.exit(1);
});
