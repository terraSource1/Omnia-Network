// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Agent groups in the Endpoint page (frontend/js/views/endpoint_groups.js, endpoint_agents.js,
// endpoint_agent_list.js) with /api/endpoint/ mocked. Checks: every key in the five languages; the
// group filter (all / no group / one group) with the count line and the empty text; the group column;
// the Groups panel for an Admin only (create, rename, delete with a confirmation, file paths one per
// line, the server's refusal codes as texts, escaped names); an agent's group choice (PUT, one group,
// none for a revoked agent); the page's group filter reset to all when its group is gone.
//
//   node backend/tests/test_endpoint_groups_ui.js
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

const SOURCES = ['frontend/js/views/endpoint_groups.js', 'frontend/js/views/endpoint_agents.js', 'frontend/js/views/endpoint_agent_list.js', 'frontend/js/views/endpoint_agent_detail.js'];

// every key the new code asks for exists in the five languages; no password field, no inline style
{
    const src = SOURCES.map(read).join('\n');
    const keys = new Set(src.match(/'(?:endpoint\.groups|endpoint\.col\.group|logs\.error)\.[a-z_.]+'/g).map(k => k.slice(1, -1)));
    assert.ok(keys.size > 30, 'the keys are found in the code');
    for (const [lang, table] of Object.entries(LOCALES)) {
        for (const key of keys) assert.ok(typeof table[key] === 'string' && table[key].length > 0, `${lang} ${key}`);
    }
    const groupsSrc = read('frontend/js/views/endpoint_groups.js');
    assert.ok(!/type="password"/.test(groupsSrc) && !/\bstyle\s*=/.test(groupsSrc), 'no password field, no inline style');
    const app = read('frontend/app.js');
    assert.ok(app.indexOf("'js/views/endpoint_agent_detail.js'") < app.indexOf("'js/views/endpoint_groups.js'"), 'the groups module loads after the detail module');
}

const EVIL = '"><img src=x onerror=alert(1)>';
const NOW = Date.now() / 1000;
const agent = (id, hostname, extra = {}) => ({
    id, hostname, os: 'linux', os_family: 'linux', last_ip: '10.0.0.' + id, agent_version: '0.3.3', last_seen: NOW - 30,
    connection: 'online', revoked: false, revoked_by: null, replaced_by: null, possible_duplicates: [], health: null,
    posture_worst: null, uninstall_requested_at: null, group_id: null, group_name: null, ...extra
});
const GROUPS = [
    { id: 1, name: 'Web', fim_paths: ['/srv/app/'], members: 1, created_at: NOW },
    { id: 2, name: EVIL, fim_paths: [], members: 0, created_at: NOW }
];
const AGENTS = [
    agent(20, 'web01', { group_id: 1, group_name: 'Web' }),
    agent(21, 'pc-ufficio'),
    agent(22, 'old-web', { revoked: true, connection: 'offline', group_id: 1, group_name: 'Web', revoked_by: 'boss' })
];

// ---- browser stand-ins
let admin = true;
let confirmReply = true;
let writeReply = null;
let agentsReply = AGENTS;
let groupsReply = GROUPS;
const calls = [];
const toasts = [];
const win = {
    canDo: () => admin,
    location: { origin: 'https://omnia.test:8000' },
    showToast: (message, type) => toasts.push([message, type]),
    showConfirmDialog: async opts => { calls.push(['CONFIRM', opts.message, opts.variant]); return confirmReply; },
    setInterval: () => 1,
    clearInterval: () => {}
};
global.window = win;
global.document = { hidden: false, getElementById: () => null };
const answer = data => ({ ok: true, status: 200, data });
const write = (method, url, body) => {
    calls.push([method, url, body]);
    return writeReply || { ok: true, status: 200, data: { status: 'success' } };
};
global.Omnia = {
    endpoint: {},
    api: {
        get: async (url, opts) => {
            calls.push(['GET', url, opts]);
            if (url.endsWith('/agents')) return answer({ status: 'success', settings: { active: true, enabled: true, env_enabled: true }, count: agentsReply.length, agents: agentsReply });
            if (url.endsWith('/groups')) return answer({ status: 'success', count: groupsReply.length, max_groups: 100, max_name_chars: 60, max_paths: 64, groups: groupsReply });
            return url.endsWith('scan-hits') ? answer({ hits: [] }) : answer({ key_id: 'k1', public_key: 'pk' });
        },
        post: async (url, body) => write('POST', url, body),
        put: async (url, body) => write('PUT', url, body),
        delete: async (url, body) => write('DELETE', url, body)
    }
};
new Function('window', read('frontend/js/views/endpoint_summary.js'))(win);
new Function('window', read('frontend/js/views/endpoint_agent_list.js'))(win);
new Function('window', read('frontend/js/views/endpoint_groups.js'))(win);
new Function('window', read('frontend/js/views/endpoint_agents.js'))(win);
const list = Omnia.endpoint.agentList;
const groups = Omnia.endpoint.groups;
const agents = Omnia.endpoint.agents;
const flush = () => new Promise(resolve => setImmediate(resolve));
const rowsOf = html => (html.match(/<tr class/g) || []).length;
const view = (extra = {}) => ({ admin: true, busy: false, openHosts: new Set(), showRetired: false, filter: 'all', groupFilter: 'all', ...extra });

/// An element whose parts (found by id, when its HTML holds that id) are plain elements.
function fakeElement() {
    const el = {
        innerHTML: '', isConnected: true, parts: {},
        querySelector: sel => {
            const id = sel.replace(/^#/, '');
            if (!el.innerHTML.includes(`id="${id}"`) && !el.parts[id]) return null;
            if (!el.parts[id]) el.parts[id] = Object.assign(fakeElement(), { value: '', checked: false });
            return el.parts[id];
        }
    };
    return el;
}

(async () => {
    // ---- 1. the group filter of the list: all, no group, one group; the group column; the count line
    const all = list.html(AGENTS, view());
    assert.strictEqual(rowsOf(all), 2, 'live agents only, the revoked one is in the retired part');
    assert.ok(all.includes(E('endpoint.col.group')) && all.includes(E('endpoint.groups.none')), 'the group column and the "no group" text');
    assert.ok(all.includes('>Web</td>'), 'the group name is in the row');
    assert.ok(!all.includes(E('endpoint.filter.shown', { n: 2, total: 2 })), 'no count line without a narrowing filter');
    const inWeb = list.html(AGENTS, view({ groupFilter: '1' }));
    assert.strictEqual(rowsOf(inWeb), 1);
    assert.ok(inWeb.includes('web01') && !inWeb.includes('pc-ufficio'));
    assert.ok(inWeb.includes(E('endpoint.filter.shown', { n: 1, total: 2 })), 'the count line says how many are shown');
    const none = list.html(AGENTS, view({ groupFilter: 'none' }));
    assert.ok(none.includes('pc-ufficio') && !none.includes('web01') && rowsOf(none) === 1);
    const empty = list.html(AGENTS, view({ groupFilter: '2' }));
    assert.strictEqual(rowsOf(empty), 0);
    assert.ok(empty.includes(E('endpoint.filter.empty')), 'a group with no live agent: the empty text');
    // the status filter and the group filter together
    const both = list.html(AGENTS, view({ filter: 'offline', groupFilter: '1' }));
    assert.strictEqual(rowsOf(both), 0, 'web01 is online, so "offline" and group Web match nothing');
    // the retired agent of a group stays in the retired part whatever the filter is
    assert.ok(list.html(AGENTS, view({ groupFilter: 'none', showRetired: true })).includes('old-web'));

    // ---- 2. the page: the group filter is a select, reset when its group is gone
    const page = fakeElement();
    const mount = { firstElementChild: page, lastElementChild: fakeElement(), set innerHTML(v) { this._html = v; } };
    agents.mount(mount);
    await flush();
    assert.ok(page.innerHTML.includes('id="endpoint-agents-group-filter"'), 'the select is on the page');
    assert.ok(page.innerHTML.includes(`value="1"`) && page.innerHTML.includes(escapeHTML(EVIL)) && !page.innerHTML.includes(EVIL), 'options escaped');
    assert.ok(page.innerHTML.includes('data-on-change="Omnia.endpoint.agents.setGroupFilter"'));
    assert.ok(calls.some(c => c[0] === 'GET' && c[1] === '/api/endpoint/groups'), 'the groups are loaded with the agents');
    agents.setGroupFilter('1');
    assert.strictEqual(agents.state.groupFilter, '1');
    agents.setGroupFilter('99');
    assert.strictEqual(agents.state.groupFilter, 'all', 'a group that is not there: all');
    agents.setGroupFilter('none');
    assert.strictEqual(agents.state.groupFilter, 'none');
    agents.setGroupFilter('all');
    // the group is deleted elsewhere: the next load falls back to all
    agents.setGroupFilter('2');
    groupsReply = [GROUPS[0]];
    await agents.load();
    await flush();
    assert.strictEqual(agents.state.groupFilter, 'all', 'a group that no longer exists: back to all');
    groupsReply = GROUPS;
    await agents.load();
    await flush();
    assert.ok(page.innerHTML.includes('id="endpoint-groups-slot"'), 'the Groups panel has its place under the list');

    // ---- 3. the Groups panel: Admin only, escaped, create / rename / delete / paths
    // the panel is the page's own slot, as the page hands it over on every load
    const panel = page.querySelector('#endpoint-groups-slot');
    groups.attach(panel, { groups: GROUPS, max_groups: 100, max_name_chars: 60, max_paths: 64 });
    const html = panel.innerHTML;
    assert.ok(html.includes(E('endpoint.groups.title')) && html.includes('id="endpoint-group-new"'), 'the create form');
    assert.ok(html.includes(escapeHTML(EVIL)) && !html.includes(EVIL), 'a group name from the server is escaped');
    assert.strictEqual((html.match(/<tr><td>/g) || []).length, 2, 'one row per group');
    assert.ok(html.includes(E('endpoint.groups.count', { n: 2, max: 100 })));
    admin = false;
    groups.attach(fakeElement(), { groups: GROUPS });
    const hidden = fakeElement();
    groups.attach(hidden, { groups: GROUPS });
    assert.strictEqual(hidden.innerHTML, '', 'not an Admin: no panel');
    calls.length = 0;
    await groups.create();
    assert.ok(!calls.some(c => c[0] === 'POST'), 'not an Admin: nothing sent');
    admin = true;
    groups.attach(panel, { groups: GROUPS, max_groups: 100, max_name_chars: 60, max_paths: 64 });

    // create: the name goes to POST, the page reloads; a refused name shows its text
    const newBox = panel.querySelector('#endpoint-group-new');
    newBox.value = '  Ufficio  ';
    calls.length = 0;
    await groups.create();
    assert.deepStrictEqual(calls.filter(c => c[0] === 'POST').map(c => [c[1], c[2]]), [['/api/endpoint/groups', { name: '  Ufficio  ' }]]);
    assert.deepStrictEqual(toasts.pop(), [t('endpoint.groups.created'), 'success']);
    assert.ok(calls.some(c => c[0] === 'GET' && c[1] === '/api/endpoint/groups'), 'the page reloads after a change');
    writeReply = { ok: false, status: 409, data: { code: 'group_name_taken', detail: 'group_name_taken' } };
    newBox.value = 'WEB';
    await groups.create();
    assert.deepStrictEqual(toasts.pop(), [t('endpoint.groups.error.name_taken'), 'error']);
    writeReply = { ok: false, status: 500, data: {} };
    await groups.create();
    assert.deepStrictEqual(toasts.pop(), [t('endpoint.groups.save_error'), 'error'], 'an unknown refusal: the generic text');
    writeReply = null;

    // rename
    groups.editName(1);
    const renameBox = panel.querySelector('#endpoint-group-name-1');
    assert.ok(renameBox, 'the rename box is drawn');
    renameBox.value = 'Web 2';
    calls.length = 0;
    await groups.saveName(1);
    assert.deepStrictEqual(calls.filter(c => c[0] === 'PUT').map(c => [c[1], c[2]]), [['/api/endpoint/groups/1', { name: 'Web 2' }]]);

    // file paths: one per line, blank lines dropped; the body is the list of the group
    groups.editPaths(1);
    const pathsBox = panel.querySelector('#endpoint-group-paths-1');
    pathsBox.value = '/srv/app/\n\n  /etc/hosts  \n';
    calls.length = 0;
    await groups.savePaths(1);
    assert.deepStrictEqual(calls.filter(c => c[0] === 'PUT').map(c => [c[1], c[2]]), [['/api/endpoint/groups/1', { fim_paths: ['/srv/app/', '/etc/hosts'] }]]);
    // a refused path shows the Logs text for it
    groups.editPaths(1);
    panel.querySelector('#endpoint-group-paths-1').value = '../x';
    writeReply = { ok: false, status: 400, data: { code: 'bad_path' } };
    await groups.savePaths(1);
    assert.deepStrictEqual(toasts.pop(), [t('logs.error.bad_path'), 'error']);
    writeReply = null;
    groups.cancel();

    // delete asks first
    confirmReply = false;
    calls.length = 0;
    await groups.remove(2);
    assert.deepStrictEqual(calls[0], ['CONFIRM', t('endpoint.groups.delete_confirm'), 'danger']);
    assert.ok(!calls.some(c => c[0] === 'DELETE'), 'cancelled: nothing deleted');
    confirmReply = true;
    calls.length = 0;
    await groups.remove(2);
    assert.deepStrictEqual(calls.filter(c => c[0] === 'DELETE').map(c => c[1]), ['/api/endpoint/groups/2']);
    assert.deepStrictEqual(toasts.pop(), [t('endpoint.groups.deleted'), 'success']);

    // ---- 4. an agent's group: one select in its details; none for a revoked agent
    const picker = groups.agentPicker(21);
    assert.ok(picker.includes('data-on-change="Omnia.endpoint.groups.setAgentGroup"'));
    assert.ok(picker.includes('data-args="[&quot;$value&quot;,21]"'), 'the select sends its value and the agent id');
    assert.ok(picker.includes('<option value="" selected>'), 'pc-ufficio has no group');
    assert.ok(groups.agentPicker(20).includes('<option value="1" selected>'), 'web01 is in Web');
    assert.strictEqual(groups.agentPicker(22), '', 'a revoked agent gets no choice');
    assert.ok(groups.agentPicker(20).includes(escapeHTML(EVIL)) && !groups.agentPicker(20).includes(EVIL));
    admin = false;
    assert.strictEqual(groups.agentPicker(21), '', 'not an Admin: no choice');
    admin = true;
    calls.length = 0;
    await groups.setAgentGroup('2', 21);
    await groups.setAgentGroup('', 21);
    assert.deepStrictEqual(calls.filter(c => c[0] === 'PUT').map(c => [c[1], c[2]]), [
        ['/api/endpoint/agents/21/group', { group_id: 2 }],
        ['/api/endpoint/agents/21/group', { group_id: null }]
    ]);
    writeReply = { ok: false, status: 409, data: { code: 'agent_revoked' } };
    await groups.setAgentGroup('1', 22);
    assert.deepStrictEqual(toasts.pop(), [t('endpoint.groups.error.agent_revoked'), 'error']);
    writeReply = null;

    console.log('test_endpoint_groups_ui: all checks passed');
})().catch(e => {
    console.error(e);
    process.exit(1);
});
