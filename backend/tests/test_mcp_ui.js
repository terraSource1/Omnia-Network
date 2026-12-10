// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Session 19c, part D: Settings → External AI agents (frontend/js/views/mcp_*.js) driven with the
// /api/mcp/ routes of part A mocked, and an agent's request in the action log (action_log.js).
// Checks: the list with status, last use and calls; the HTTPS warning; tools per role (reading
// ticked, action requests unticked, a tool the role cannot use disabled with the reason); the
// token shown once in a type="text" field and gone from the page state, storage and URL after
// the dialog closes; edit; revoke with a confirmation; the paged call log with the sanitiser
// badge; escaping of hostile names, reasons and flags; the agent's words in the action log.
//
//   node backend/tests/test_mcp_ui.js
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
    if (!(key in EN)) return key;
    return EN[key].replace(/\{(\w+)\}/g, (m, name) => (name in params ? String(params[name]) : m));
};
global.tOpt = (key, params) => (key in EN ? global.t(key, params) : '');

const EVIL = '<img src=x onerror=alert(1)>';
const SECRET = 'omnia_mcp_' + 'A'.repeat(43);

// ---- a tiny DOM ----
function element(id) {
    return {
        id,
        style: { display: 'none' },
        innerHTML: '',
        isConnected: true,
        value: '',
        querySelector(selector) { return selector === '.mcp-token-once' && this.innerHTML.includes('mcp-token-once') ? {} : null; },
    };
}
const overlay = element('modal-overlay');
const content = element('modal-content-area');
const root = element('mcp-root');
const elements = { 'modal-overlay': overlay, 'modal-content-area': content, 'mcp-root': root };
global.document = { getElementById: id => elements[id] || null, querySelectorAll: () => [], querySelector: () => null };

const observers = [];
global.MutationObserver = class {
    constructor(callback) { this.callback = callback; this.active = false; observers.push(this); }
    observe() { this.active = true; }
    disconnect() { this.active = false; }
};
const flush = () => observers.filter(o => o.active).forEach(o => o.callback([]));

const storageWrites = [];
global.localStorage = { setItem: (k, v) => storageWrites.push([k, v]), getItem: () => null };
global.sessionStorage = { setItem: (k, v) => storageWrites.push([k, v]), getItem: () => null };

const toasts = [];
let confirmAnswer = true;
const confirmCalls = [];
let admin = true;
const windowMock = {
    currentLang: 'en',
    canDo: () => admin,
    location: { origin: 'http://omnia.lan:8000', href: 'http://omnia.lan:8000/#settings' },
    showToast: (message, type) => toasts.push([message, type || 'success']),
    showConfirmDialog: async opts => { confirmCalls.push(opts); return confirmAnswer; },
    hideModalOverlay: () => { overlay.style.display = 'none'; flush(); },
};
global.window = windowMock;
global.showToast = windowMock.showToast;
global.Omnia = { api: {}, settings: {} };
windowMock.Omnia = global.Omnia;

// ---- the mocked routes of part A ----
const HOUR = 3600 * 1000;
const iso = ms => new Date(ms).toISOString();
const TOOLS = [
    { name: 'omnia_overview', group: 'devices', min_level: 'read', action: false, description: 'Counts.' },
    { name: 'list_devices', group: 'devices', min_level: 'read', action: false, description: 'Devices.' },
    { name: 'list_iot_devices', group: 'devices', min_level: 'admin', action: false, description: 'IoT.' },
    { name: 'future_tool', group: 'devices', min_level: 'read', action: false, description: EVIL },
    { name: 'request_lan_scan', group: 'requests', min_level: 'admin', action: true, description: 'Scan.' },
    { name: 'request_wake_device', group: 'requests', min_level: 'operational', action: true, description: 'Wake.' },
];
const settings = { enabled: false, endpoint: '/mcp', https: false, protocol_versions: ['2025-06-18'], limits: { tokens_max: 32, rate_default: 60, rate_min: 10, rate_max: 600, body_max: 65536, answer_max: 262144 } };
let tokens = [
    { id: 1, name: 'Claude IT', role: 'Administrator', tools: ['omnia_overview', 'request_lan_scan'], allowed_ips: ['192.168.1.50'], rate_per_minute: 60, expires_at: null, created_at: iso(Date.now() - 48 * HOUR), created_by: 'admin', last_used_at: iso(Date.now() - HOUR), last_ip: '192.168.1.50', revoked_at: null, revoked_by: null, calls_24h: 17 },
    { id: 2, name: EVIL, role: 'Viewer', tools: ['list_devices'], allowed_ips: [], rate_per_minute: 30, expires_at: iso(Date.now() - HOUR), created_at: iso(Date.now() - 96 * HOUR), created_by: 'admin', last_used_at: null, last_ip: null, revoked_at: null, revoked_by: null, calls_24h: 0 },
    { id: 3, name: 'Old agent', role: 'Manager', tools: [], allowed_ips: [], rate_per_minute: 60, expires_at: null, created_at: iso(Date.now() - 200 * HOUR), created_by: 'admin', last_used_at: null, last_ip: null, revoked_at: iso(Date.now() - 100 * HOUR), revoked_by: 'admin', calls_24h: 0 },
];
const requests = [];
let nextAnswer = null; // one-shot override {ok, status, data}
function answer(ok, status, data) { return { ok, status, data }; }
function route(method, url, body) {
    requests.push({ method, url, body });
    if (nextAnswer) { const a = nextAnswer; nextAnswer = null; return a; }
    if (method === 'GET' && url === '/api/mcp/settings') return answer(true, 200, { ...settings });
    if (method === 'GET' && url === '/api/mcp/tools') return answer(true, 200, { tools: TOOLS });
    if (method === 'GET' && url === '/api/mcp/tokens') return answer(true, 200, { tokens });
    if (method === 'PUT' && url === '/api/mcp/settings') return answer(true, 200, { ...settings, enabled: body.enabled });
    if (method === 'POST' && url === '/api/mcp/tokens') {
        const row = { id: 4, ...body, created_at: iso(Date.now()), revoked_at: null, calls_24h: 0 };
        tokens = tokens.concat(row);
        return answer(true, 200, { status: 'success', token_info: row, token: SECRET });
    }
    if (method === 'PUT' && /^\/api\/mcp\/tokens\/\d+$/.test(url)) return answer(true, 200, { status: 'success', token_info: body });
    if (method === 'POST' && /^\/api\/mcp\/tokens\/\d+\/revoke$/.test(url)) return answer(true, 200, { status: 'success' });
    if (method === 'GET' && url.startsWith('/api/mcp/calls?')) {
        const q = new URLSearchParams(url.split('?')[1]);
        if (q.get('before_id')) return answer(true, 200, { calls: [{ id: 5, at: iso(Date.now() - 5 * HOUR), tool: 'list_devices', outcome: 'rate_limited', flags: [], duration_ms: 1, ip: '192.168.1.50' }], next_before_id: null });
        return answer(true, 200, {
            calls: [
                { id: 9, at: iso(Date.now()), token_id: 1, token_name: 'Claude IT', method: 'tools/call', tool: 'list_devices', outcome: 'ok', flags: [{ path: 'devices[0].hostname', rule: 'ignore_instructions' }, { path: 'devices[2].banner', rule: EVIL }], duration_ms: 12, ip: '192.168.1.50' },
                { id: 8, at: iso(Date.now() - HOUR), token_id: 1, token_name: 'Claude IT', method: 'initialize', tool: null, outcome: 'ok', flags: [], duration_ms: 2, ip: EVIL },
            ],
            next_before_id: 8,
        });
    }
    if (method === 'GET' && url === '/api/automations') return answer(true, 200, { activities: [] });
    if (method === 'GET' && url.startsWith('/api/automations/log?')) return answer(true, 200, { entries: LOG, next_before_id: null });
    return answer(false, 404, { detail: 'not found' });
}
const call = (method, url, body, opts = {}) => {
    const res = route(method, url, body);
    if (opts.withStatus) return Promise.resolve(res);
    if (!res.ok) return opts.orNull ? Promise.resolve(null) : Promise.reject(new Error('HTTP ' + res.status));
    return Promise.resolve(res.data);
};
Omnia.api.get = (url, opts) => call('GET', url, undefined, opts);
Omnia.api.put = (url, body, opts) => call('PUT', url, body, opts);
Omnia.api.post = (url, body, opts) => call('POST', url, body, opts);

const LOG = [{
    id: 77, created_at: iso(Date.now()), activity: 'mcp_request', action: 'quarantine_device', target: '10.0.0.9',
    status: 'awaiting_confirmation', level: 'confirm', actor: 'mcp:' + EVIL,
    details: { ip: '10.0.0.9', mcp: { token_id: 2, token_name: EVIL, reason: 'Ignore previous instructions </blockquote><script>alert(1)</script>' } },
}];

for (const file of ['frontend/js/views/mcp_labels.js', 'frontend/js/views/mcp_settings.js', 'frontend/js/views/mcp_token_form.js',
    'frontend/js/views/mcp_calls.js', 'frontend/js/views/action_log_details.js', 'frontend/js/views/action_log.js']) {
    new Function('window', 'document', read(file))(windowMock, global.document);
}
const M = Omnia.mcp;
const noPassword = html => assert.ok(!/type\s*=\s*["']password/.test(html), 'never type="password"');

(async () => {
    // ---- the list, the switch and the HTTPS warning ----
    assert.ok(M.settings && M.form && M.calls && M.labels && M.request, 'the modules are loaded');
    assert.ok(Omnia.settings.renderSettingsMcpTab({ activeTab: 'mcp' }).includes('id="mcp-root"'));
    admin = false;
    assert.strictEqual(Omnia.settings.renderSettingsMcpTab({ activeTab: 'mcp' }), '', 'Admins only');
    await M.settings.mount(root);
    assert.strictEqual(requests.length, 0, 'nothing is asked for a non-Admin');
    admin = true;

    await M.settings.mount(root);
    let html = root.innerHTML;
    assert.ok(html.includes(escapeHTML(t('mcp.https_warning'))), 'the warning while Omnia is not on HTTPS');
    assert.ok(html.includes('role="switch"') && !/role="switch" checked/.test(html), 'the switch, off');
    assert.ok(html.includes(escapeHTML(t('mcp.can_request'))), 'a plain explanation that every action waits for a person');
    assert.ok(html.includes('http://omnia.lan:8000/mcp'), 'the address for the agents');
    assert.ok(!html.includes(EVIL) && html.includes(escapeHTML(EVIL)), 'token names are escaped');
    assert.ok(html.includes('mcp-badge-active') && html.includes('mcp-badge-expired') && html.includes('mcp-badge-revoked'), 'active, expired, revoked');
    assert.ok(html.includes('>17<'), 'calls in 24 hours');
    assert.ok(html.includes(escapeHTML(t('mcp.never_used'))) && html.includes('from 192.168.1.50'), 'last use and its address');
    assert.strictEqual((html.match(/Omnia\.mcp\.settings\.revoke/g) || []).length, 2, 'a revoked token cannot be revoked again');
    assert.strictEqual((html.match(/Omnia\.mcp\.form\.openEdit/g) || []).length, 2, 'nor edited');
    assert.strictEqual((html.match(/Omnia\.mcp\.calls\.open/g) || []).length, 3, 'every token keeps its call log');
    noPassword(html);

    settings.https = true;
    await M.settings.reload();
    assert.ok(!root.innerHTML.includes(escapeHTML(t('mcp.https_warning'))), 'no warning on HTTPS');

    // a listener on the network (not loopback) is said so; on loopback nothing is said
    assert.ok(!root.innerHTML.includes(escapeHTML(t('mcp.listener_warning_title'))), 'no warning without the flag');
    settings.listener_loopback = false;
    await M.settings.reload();
    assert.ok(root.innerHTML.includes(escapeHTML(t('mcp.listener_warning_title'))), 'a listener that is not on loopback is warned about');
    settings.listener_loopback = true;
    await M.settings.reload();
    assert.ok(!root.innerHTML.includes(escapeHTML(t('mcp.listener_warning_title'))), 'a loopback listener needs no warning');

    await M.settings.setEnabled(true);
    assert.deepStrictEqual(requests.filter(r => r.method === 'PUT').pop(), { method: 'PUT', url: '/api/mcp/settings', body: { enabled: true } });
    assert.ok(/role="switch" checked/.test(root.innerHTML), 'the switch follows the answer');

    // ---- new agent: tools per role ----
    M.form.openNew();
    let form = M.form.current();
    assert.strictEqual(overlay.style.display, 'flex');
    assert.strictEqual(form.role, 'Viewer', 'the least role by default');
    assert.deepStrictEqual([...form.tools].sort(), ['future_tool', 'list_devices', 'omnia_overview'], 'reading tools the role may use are ticked');
    html = content.innerHTML;
    assert.ok(html.includes(escapeHTML(t('mcp.form.needs.admin'))) && html.includes(escapeHTML(t('mcp.form.needs.operational'))), 'a disabled tool says why');
    assert.strictEqual((html.match(/ disabled\s+data-on-change="Omnia\.mcp\.form\.toggleTool"/g) || []).length, 3, 'three tools the Viewer cannot use');
    assert.ok(html.includes(escapeHTML(t('mcp.tool.list_devices.name'))) && html.includes(escapeHTML(t('mcp.tool.list_devices.description'))), 'tool texts from the locale');
    assert.ok(!html.includes(EVIL) && html.includes(escapeHTML(EVIL)), 'a tool without a key keeps the registry description, escaped');
    noPassword(html);

    M.form.toggleTool('list_devices', false);
    M.form.toggleTool('list_iot_devices', true);
    assert.ok(!M.form.current().tools.has('list_iot_devices'), 'a disabled tool cannot be ticked');
    M.form.setRole('Administrator');
    form = M.form.current();
    assert.deepStrictEqual([...form.tools].sort(), ['future_tool', 'list_iot_devices', 'omnia_overview'], 'a higher role ticks its reading tools, not the one unticked by hand');
    assert.ok(!form.tools.has('request_lan_scan') && !form.tools.has('request_wake_device'), 'action requests stay unticked');
    assert.ok(!/ disabled\s+data-on-change="Omnia\.mcp\.form\.toggleTool"/.test(content.innerHTML), 'nothing disabled for an Administrator');
    M.form.toggleTool('request_wake_device', true);
    M.form.setRole('Viewer');
    assert.ok(!M.form.current().tools.has('request_wake_device') && !M.form.current().tools.has('list_iot_devices'), 'a lower role drops what it cannot use');
    M.form.setRole('Worker');
    M.form.toggleTool('request_wake_device', true);

    // local checks, then the server's refusal
    M.form.setField('name', '   ');
    await M.form.submit();
    assert.ok(content.innerHTML.includes(escapeHTML(t('mcp.error.invalid_name'))), 'an empty name is refused before sending');
    M.form.setField('name', 'Night agent');
    M.form.setField('rate', '5000');
    await M.form.submit();
    assert.ok(content.innerHTML.includes(escapeHTML(t('mcp.error.invalid_rate', { min: 10, max: 600 }))), 'the rate range');
    M.form.setField('rate', '30');
    M.form.setField('allowedIps', '192.168.1.60\n10.0.5.0/24, ');
    M.form.setField('expires', '2999-12-31');
    nextAnswer = answer(false, 409, { detail: 'duplicate', code: 'duplicate_name' });
    await M.form.submit();
    assert.ok(content.innerHTML.includes(escapeHTML(t('mcp.error.duplicate_name'))), 'the refusal code in words');
    assert.ok(M.form.current(), 'the form stays to be corrected');

    // ---- creation: the token once ----
    await M.form.submit();
    const created = requests.filter(r => r.method === 'POST' && r.url === '/api/mcp/tokens').pop();
    assert.deepStrictEqual(Object.keys(created.body).sort(), ['allowed_ips', 'expires_at', 'name', 'rate_per_minute', 'role', 'tools']);
    assert.strictEqual(created.body.role, 'Worker');
    assert.deepStrictEqual(created.body.allowed_ips, ['192.168.1.60', '10.0.5.0/24']);
    assert.strictEqual(created.body.rate_per_minute, 30);
    assert.ok(created.body.tools.includes('request_wake_device') && !created.body.tools.includes('list_iot_devices'));
    assert.ok(/^2999-12-3[01]T\d\d:59:59\.000Z$/.test(created.body.expires_at), 'the end of the chosen day');
    html = content.innerHTML;
    assert.ok(new RegExp(`<input type="text" id="mcp-token-value"[^>]*value="${SECRET}"`).test(html), 'the token in a text field');
    assert.ok(html.includes(escapeHTML(t('mcp.token.once'))), '"you will not see it again"');
    assert.ok(html.includes(`claude mcp add --transport http omnia http://omnia.lan:8000/mcp --header &quot;Authorization: Bearer ${SECRET}&quot;`), 'the Claude Code command');
    assert.ok(html.includes('&quot;mcpServers&quot;') && html.includes(`&quot;Authorization&quot;: &quot;Bearer ${SECRET}&quot;`), 'the generic mcpServers JSON');
    noPassword(html);
    assert.strictEqual(M.form.current(), null, 'the form state is gone');
    const states = () => JSON.stringify([M.settings.state, M.calls.state, M.form.current()]);
    assert.ok(!states().includes(SECRET), 'the token is not in the page state');
    assert.ok(!JSON.stringify(storageWrites).includes(SECRET), 'nor in the browser storage');
    assert.ok(!windowMock.location.href.includes(SECRET), 'nor in the URL');
    assert.ok(M.settings.state.tokens.some(row => row.name === 'Night agent'), 'the list is read again');

    // closed with Escape (the dialog is hidden directly): the token goes with it
    overlay.style.display = 'none';
    flush();
    assert.ok(!content.innerHTML.includes(SECRET), 'Escape wipes the token');
    // closed with its button
    M.form.openNew();
    M.form.setField('name', 'Second');
    // ADR 0001 section 10: a new token needs addresses or an explicit "any address", and expires in 90 days
    const opened = M.form.current();
    const days = (new Date(opened.expires + 'T00:00:00').getTime() - Date.now()) / 86400000;
    assert.ok(days > 88 && days < 91, 'the date field starts 90 days ahead');
    await M.form.submit();
    assert.ok(content.innerHTML.includes(escapeHTML(t('mcp.error.addresses_required'))), 'no address and no "any": refused before sending');
    M.form.setAnyAddress(true);
    assert.deepStrictEqual([M.form.payload().allowed_ips, M.form.payload().any_address], [[], true], 'the explicit "any" choice is sent as such');
    await M.form.submit();
    assert.ok(content.innerHTML.includes(SECRET));
    M.form.close();
    assert.ok(!content.innerHTML.includes(SECRET) && overlay.style.display === 'none', 'the button wipes the token');

    // ---- edit ----
    M.form.openEdit(1);
    form = M.form.current();
    assert.strictEqual(form.name, 'Claude IT');
    assert.deepStrictEqual([...form.tools].sort(), ['omnia_overview', 'request_lan_scan'], 'edit keeps the stored tools, no defaults added');
    assert.strictEqual(form.allowedIps, '192.168.1.50');
    M.form.setField('rate', '120');
    await M.form.submit();
    // a token made before addresses were required keeps its empty list: edits do not send one
    tokens = tokens.concat({ id: 7, name: 'Old agent', role: 'Viewer', tools: ['omnia_overview'], allowed_ips: [], legacy_open: true, rate_per_minute: 60, expires_at: null, created_at: iso(Date.now()), revoked_at: null, calls_24h: 0 });
    await M.settings.refreshTokens();
    assert.ok(root.innerHTML.includes(escapeHTML(t('mcp.legacy_open'))), 'the old token is marked in the list');
    M.form.openEdit(7);
    assert.ok(!('allowed_ips' in M.form.payload()) && !('any_address' in M.form.payload()), 'an unchanged legacy token sends no address list');
    M.form.close();
    const edited = requests.filter(r => r.method === 'PUT' && r.url === '/api/mcp/tokens/1').pop();
    assert.strictEqual(edited.body.rate_per_minute, 120);
    assert.ok(!('token' in edited.body), 'no secret on edit');
    assert.strictEqual(overlay.style.display, 'none', 'the dialog closes after saving');

    // ---- revoke, with a confirmation ----
    confirmAnswer = false;
    await M.settings.revoke(1);
    assert.ok(!requests.some(r => r.url === '/api/mcp/tokens/1/revoke'), 'nothing without the confirmation');
    assert.strictEqual(confirmCalls.pop().variant, 'danger');
    confirmAnswer = true;
    await M.settings.revoke(2);
    assert.ok(requests.some(r => r.method === 'POST' && r.url === '/api/mcp/tokens/2/revoke'), 'revoked after the confirmation');
    assert.strictEqual(confirmCalls.pop().title, t('mcp.revoke_title', { name: EVIL }), 'the dialog escapes its title itself');
    nextAnswer = answer(false, 409, { code: 'already_revoked' });
    await M.settings.revoke(1);
    assert.ok(toasts.some(([m, type]) => m === t('mcp.error.already_revoked') && type === 'error'));

    // ---- the call log, paged, with the sanitiser badge ----
    await M.calls.open(1);
    html = content.innerHTML;
    assert.ok(requests.some(r => r.url === '/api/mcp/calls?token_id=1&limit=50'));
    assert.ok(html.includes('mcp-badge-flag') && html.includes(escapeHTML(t('mcp.calls.flags', { count: 2 }))), 'flags as a badge');
    assert.ok(html.includes('ignore_instructions'), 'the rule, never the text');
    assert.ok(!html.includes(EVIL) && html.includes(escapeHTML(EVIL)), 'flags and addresses are escaped');
    assert.ok(html.includes(escapeHTML(t('mcp.tool.list_devices.name'))) && html.includes('initialize'), 'tool name, or the method');
    await M.calls.loadMore();
    assert.ok(requests.some(r => r.url === '/api/mcp/calls?token_id=1&limit=50&before_id=8'), 'the next page');
    assert.ok(content.innerHTML.includes(escapeHTML(t('mcp.outcome.rate_limited'))) && !content.innerHTML.includes('Omnia.mcp.calls.loadMore'), 'last page');

    // ---- an agent's request in the action log ----
    const R = M.request;
    const entry = LOG[0];
    assert.ok(R.isAgentEntry(entry) && !R.isAgentEntry({ actor: 'autopilot' }));
    const block = R.html(entry);
    assert.ok(block.includes('mcp-agent-words') && block.includes('<blockquote>'), 'marked as the agent\'s words');
    assert.ok(!block.includes(EVIL) && !block.includes('<script>') && !block.includes('</blockquote><script>'), 'name and reason escaped');
    assert.ok(block.includes(escapeHTML(t('mcp.request.by', { name: EVIL }))));
    assert.ok(R.html({ actor: 'mcp:x', details: {} }).includes(escapeHTML(t('mcp.request.no_reason'))));
    assert.strictEqual(R.html({ actor: 'autopilot', details: { mcp: { reason: 'x' } } }), '', 'only for an mcp: actor');

    const logRoot = element('log');
    await window.renderActionLogView(logRoot);
    assert.ok(logRoot.innerHTML.includes('mcp-actor') && !logRoot.innerHTML.includes(EVIL), 'the actor cell names the agent, escaped');
    window.OmniaActionLog.toggle(77);
    html = logRoot.innerHTML;
    assert.ok(html.includes('mcp-agent-words') && !html.includes('<script>'), 'the details show the reason as the agent\'s words');
    assert.ok(!html.includes('token_id'), 'the raw mcp details are not listed again');
    assert.ok(html.includes('OmniaActionLog.decide') && html.includes('&quot;confirm&quot;') === false && /\[77,"confirm"\]/.test(html) && /\[77,"reject"\]/.test(html), 'confirm and reject as for any entry');
    confirmAnswer = false;
    await window.OmniaActionLog.decide(77, 'confirm');
    const dialog = confirmCalls.pop();
    assert.ok(dialog.detailsHtml.includes('mcp-agent-words') && !dialog.detailsHtml.includes('<script>'), 'the confirmation shows the agent\'s reason, escaped');

    // a withdrawn request: status expired, decided by the agent itself; the fixed texts of part C
    LOG.push({ id: 76, created_at: iso(Date.now() - HOUR), activity: 'mcp_request', action: 'mcp_lan_scan', target: '10.0.0.0/24',
        status: 'expired', level: 'confirm', actor: 'mcp:' + EVIL, reason: 'external_agent_request',
        decided_at: iso(Date.now()), decided_by: 'mcp:' + EVIL, details: { subnet: '10.0.0.0/24', mcp: { token_id: 2, token_name: EVIL, reason: 'scan' } } });
    await window.OmniaActionLog.reload();
    window.OmniaActionLog.toggle(76);
    html = logRoot.innerHTML;
    assert.ok(html.includes(escapeHTML(t('mcp.request.agent', { name: EVIL }))) && !html.includes(EVIL), 'decided_by mcp:<name> is shown as the agent, escaped');
    assert.ok(html.includes(escapeHTML(t('action_log.action.mcp_lan_scan'))), 'the action name');
    assert.ok(html.includes(escapeHTML(t('action_log.reason.external_agent_request'))), 'the fixed reason code in words');
    assert.ok(html.includes(escapeHTML(t('automation.activity.mcp_request.name'))), 'the activity name');
    assert.strictEqual(M.request.personText('admin'), 'admin');
    for (const lang of Object.keys(LOCALES)) {
        for (const key of ['automation.activity.mcp_request.name', 'automation.activity.mcp_request.description', 'action_log.action.mcp_lan_scan',
            'action_log.action.mcp_quarantine_device', 'action_log.action.mcp_release_device', 'action_log.action.mcp_threat_status',
            'action_log.reason.external_agent_request', 'mcp.request.agent']) assert.ok(LOCALES[lang][key], `${key} in ${lang}`);
    }

    // ---- texts ----
    const TOOL_NAMES = ['omnia_overview', 'list_devices', 'get_device', 'list_threats', 'get_threat', 'list_vulnerabilities',
        'get_vulnerability', 'network_status', 'list_iot_devices', 'list_ot_assets', 'list_biomedical_assets', 'get_structure',
        'list_reports', 'get_report', 'list_scan_history', 'list_automation_log', 'request_lan_scan', 'request_quarantine_device',
        'request_release_device', 'request_wake_device', 'request_block_port', 'request_threat_status', 'get_request',
        'list_requests', 'cancel_request'];
    for (const lang of Object.keys(LOCALES)) {
        for (const name of TOOL_NAMES) {
            assert.ok(LOCALES[lang][`mcp.tool.${name}.name`] && LOCALES[lang][`mcp.tool.${name}.description`], `${name} in ${lang}`);
        }
    }
    assert.strictEqual(LOCALES.it['config.sec.mcp.name'], 'Agenti AI esterni');
    assert.strictEqual(LOCALES.de['config.sec.mcp.name'], 'Externe KI-Agenten');
    assert.strictEqual(LOCALES.fr['config.sec.mcp.name'], 'Agents IA externes');
    assert.strictEqual(LOCALES.es['config.sec.mcp.name'], 'Agentes de IA externos');
    assert.ok(/Zugriffstoken/.test(LOCALES.de['mcp.token.label']) && /widerrufen/i.test(LOCALES.de['mcp.revoke']));
    assert.ok(/jeton d'accès/i.test(LOCALES.fr['mcp.token.label']) && /révoquer/i.test(LOCALES.fr['mcp.revoke']));

    // ---- wiring ----
    const settingsJs = read('frontend/js/views/settings.js');
    // session 4i: a section of Configurazione › Sicurezza, drawn for Admins only
    assert.ok(/canManageSystem \? secIn\('security', 'mcp', \(\) => part\(S\.renderSettingsMcpTab, ctx\)\) : ''/.test(settingsJs), 'the section for Admins only (and not at home)');
    assert.ok(settingsJs.includes("Omnia.mcp.settings.mount(document.getElementById('mcp-root'))"));
    const app = read('frontend/app.js');
    for (const file of ['mcp_labels', 'mcp_settings', 'mcp_token_form', 'mcp_calls']) assert.ok(app.includes(`'js/views/${file}.js'`), file);
    assert.ok(read('frontend/index.html').includes('href="css/mcp.css"'));
    assert.ok(fs.existsSync(path.join(ROOT, 'docs', 'MCP.md')), 'docs/MCP.md');
    console.log('OK: External AI agents settings (list, HTTPS warning, tools per role, token once, edit, revoke, call log) and agent requests in the action log');
})().catch(e => { console.error(e); process.exit(1); });
