// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Agent Shield UI (frontend/js/views/agent_shield_*.js, session 14): every value a sandboxed agent
// controls (names, tool names, targets, args, log lines, audit details) is escaped, destructive
// actions ask first (stop all, kill, delete, activate a version), the upstream secret is an
// `omnia-secret` text field that is cleared after sending, the start command goes out as an argument
// list, error codes are translated without echoing markup, every fixed id has an English text, and
// the 5 s poll stops once the view has left the page.
//
//   node backend/tests/test_agent_shield_ui.js
const assert = require('assert');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');
const read = rel => fs.readFileSync(path.join(ROOT, rel), 'utf8');

new Function('window', read('frontend/js/core.js').match(/window\.escapeHTML = function[\s\S]*?\n\};/)[0])(global);

const localeHost = {};
new Function('window', read('frontend/js/locales/en.js'))(localeHost);
const EN = localeHost.omniaLocales.en;
global.t = (key, params = {}) => {
    if (!(key in EN)) return key;
    return EN[key].replace(/\{(\w+)\}/g, (m, name) => (name in params ? String(params[name]) : m));
};

const EVIL = '<img src=x onerror=alert(1)>';
let confirmAnswer = false;
let confirmCalls = 0;
const calls = [];
const toasts = [];
const windowMock = {
    currentLang: 'en',
    canDo: () => true,
    showConfirmDialog: async () => { confirmCalls += 1; return confirmAnswer; },
    showToast: (msg, type) => toasts.push([msg, type]),
};
global.window = windowMock;
let onPage = true;
global.document = { visibilityState: 'visible', body: { contains: () => onPage } };

const AGENT = {
    id: 7, name: EVIL, kind: 'managed', owner: EVIL, vendor: EVIL, description: EVIL, runs_where: EVIL,
    data_access: ['personal', EVIL], permissions: ['write'], review_due: null, risk: 'high',
    risk_reasons: ['personal_data', EVIL], current_version: { id: 3, version_no: 2, created_at: 1 },
    status: 'running', killed: false, integrity: 'ok', updated_at: 1,
    entry_command: ['python3', EVIL], mem_limit_mb: 256, nproc_limit: 32, max_runtime_min: 0
};
const REQUEST = {
    id: 11, agent_id: 7, run_id: 4, tool: EVIL, action: EVIL, target: EVIL, args_json: JSON.stringify({ q: EVIL }),
    flags: 'ignore_instructions,' + EVIL, decision: 'pending', reason: EVIL, created_at: 1, expires_at: 2
};
const ANSWERS = {
    '/api/agent-shield/agents': [AGENT],
    '/api/agent-shield/summary': { agents: 1, managed: 1, external: 0, running: 1, killed: 0, pending_approvals: 1, high_risk: 1, alerts_24h: 0,
        host: { supported: false, os: EVIL, kernel: EVIL, landlock_abi: 4, seccomp: true, systemd_scope: false, max_runs: 2, reasons: ['landlock_abi_too_old', EVIL] } },
    '/api/agent-shield/agents/7/runs': [{ id: 4, version_id: 3, started_at: 1, started_by: EVIL, stopped_at: null, stop_reason: EVIL, exit_code: null, peak_rss_kb: 2048 }],
    '/api/agent-shield/agents/7/runs/4/log?tail=200': { lines: [EVIL, '</pre><script>x</script>'] },
    '/api/agent-shield/agents/7/versions': [{ id: 3, version_no: 2, created_at: 1, created_by: EVIL, size_bytes: 1024, file_count: 3, note: EVIL, manifest_sha256: EVIL },
        { id: 2, version_no: 1, created_at: 1, created_by: 'admin', size_bytes: 1024, file_count: 3, note: '', manifest_sha256: 'ab' }],
    '/api/agent-shield/agents/7/egress': [{ id: 1, host: EVIL, port: 443, internal: 1 }],
    '/api/agent-shield/agents/7/upstreams': [{ id: 1, name: EVIL, base_url: EVIL, header_name: EVIL, has_secret: true }],
    '/api/agent-shield/agents/7/tool-rules': [{ id: 1, tool_pattern: EVIL, level: EVIL }],
    '/api/agent-shield/guard/requests?status=pending': [REQUEST],
    '/api/agent-shield/guard/requests?status=all&agent_id=7': [REQUEST],
    '/api/agent-shield/audit?limit=100': [{ id: 1, at: 1, agent_id: 7, kind: EVIL, actor: EVIL, detail_json: JSON.stringify({ host: EVIL }) }],
};
global.Omnia = {
    api: {
        get: async url => { calls.push(['GET', url]); return ANSWERS[url] === undefined ? [] : ANSWERS[url]; },
        post: async (url, body) => { calls.push(['POST', url, body]); return {}; },
        put: async (url, body) => { calls.push(['PUT', url, body]); return {}; },
        delete: async url => { calls.push(['DELETE', url]); return {}; },
    },
};

// a slot whose sub-elements are the given fake inputs (by selector); without them every module
// falls back to rendering the whole tab, which is what the escaping tests read
function makeSlot(elements = {}) {
    return {
        innerHTML: '',
        querySelector: sel => elements[sel] || null,
        querySelectorAll: sel => elements[sel] || [],
    };
}

const intervals = [];
global.setInterval = (fn, ms) => { intervals.push({ fn, ms, cleared: false }); return intervals.length; };
global.clearInterval = id => { if (intervals[id - 1]) intervals[id - 1].cleared = true; };

for (const file of ['labels', 'view', 'overview', 'inventory', 'detail', 'policy', 'guard', 'audit']) {
    new Function('window', read(`frontend/js/views/agent_shield_${file}.js`))(windowMock);
}
const S = Omnia.agentShield;

function assertSafe(html, where) {
    assert(!/<img|<script|onerror=alert\(1\)>/.test(html.replace(/&lt;img|&lt;script|&lt;\/pre&gt;&lt;script/g, '')), `${where}: unescaped agent data`);
    assert(!/type\s*=\s*["']password/.test(html), `${where}: no password field`);
}

async function main() {
    console.log('--- TEST 1: every tab escapes what the agent controls ---');
    const root = makeSlot({ '.as-view': {} });
    await S.view.render(root);
    assert.strictEqual(intervals.length, 1);
    assert.strictEqual(intervals[0].ms, 5000, 'polls every 5 s');
    const tabs = { overview: makeSlot(), inventory: makeSlot(), approvals: makeSlot(), audit: makeSlot() };
    await S.overview.mount(tabs.overview);
    S.inventory.mount(tabs.inventory);
    await S.guard.mount(tabs.approvals);
    await S.audit.mount(tabs.audit);
    for (const [name, slot] of Object.entries(tabs)) {
        assert(slot.innerHTML.length > 100, `${name} rendered`);
        assertSafe(slot.innerHTML, name);
    }
    assert(tabs.overview.innerHTML.includes('Landlock version 6'), 'host reason translated');
    assert(tabs.approvals.innerHTML.includes('&lt;img'), 'tool name shown escaped');
    S.view.openAgent(7);
    const detail = makeSlot();
    await S.detail.mount(detail);
    assertSafe(detail.innerHTML, 'detail');
    assert(detail.innerHTML.includes('class="as-log"') && detail.innerHTML.includes('&lt;/pre&gt;'), 'log lines escaped inside <pre>');
    const policy = makeSlot();
    await S.policy.mount(policy, 7);
    assertSafe(policy.innerHTML, 'policy');
    const agentGuard = makeSlot();
    await S.guard.mountAgent(agentGuard, 7);
    assertSafe(agentGuard.innerHTML, 'agent guard');
    console.log('✔ Test 1 PASSED');

    console.log('--- TEST 2: the upstream secret is write-only and never a password field ---');
    assert(/<input type="text" id="as-p-up-secret" class="omnia-secret" autocomplete="off" spellcheck="false"/.test(policy.innerHTML));
    assert(!policy.innerHTML.includes('secret_sealed'));
    const secret = { value: 'sk-test-123' };
    const fields = {
        '#as-p-up-name': { value: 'openai' }, '#as-p-up-url': { value: 'https://api.example.com' },
        '#as-p-up-header': { value: 'Authorization' }, '#as-p-up-secret': secret,
    };
    await S.policy.mount(makeSlot(fields), 7);
    calls.length = 0;
    await S.policy.addUpstream();
    const post = calls.find(c => c[0] === 'POST');
    assert.deepStrictEqual(post, ['POST', '/api/agent-shield/agents/7/upstreams', { name: 'openai', base_url: 'https://api.example.com', header_name: 'Authorization', secret: 'sk-test-123' }]);
    assert.strictEqual(secret.value, '', 'secret cleared after sending');
    fields['#as-p-up-url'].value = 'http://plain.example.com';
    secret.value = 'x';
    calls.length = 0;
    await S.policy.addUpstream();
    assert(!calls.some(c => c[0] === 'POST'), 'http base_url refused before sending');
    console.log('✔ Test 2 PASSED');

    console.log('--- TEST 3: destructive actions ask first ---');
    const cases = [
        ['stop all', () => S.overview.killAll(), '/api/agent-shield/kill-all'],
        ['kill', () => S.detail.kill(), '/api/agent-shield/agents/7/kill'],
        ['delete', () => S.inventory.remove(7), '/api/agent-shield/agents/7'],
        ['activate', () => S.detail.activate(2), '/api/agent-shield/agents/7/versions/2/activate'],
        ['remove rule', () => S.policy.remove('rules', 1), '/api/agent-shield/agents/7/tool-rules/1'],
    ];
    for (const [name, run, url] of cases) {
        confirmAnswer = false;
        calls.length = 0;
        const before = confirmCalls;
        await run();
        assert.strictEqual(confirmCalls, before + 1, `${name} asks`);
        assert(!calls.some(c => c[0] !== 'GET'), `${name}: nothing sent when cancelled`);
        confirmAnswer = true;
        calls.length = 0;
        await run();
        assert(calls.some(c => c[0] !== 'GET' && c[1] === url), `${name}: sent after yes`);
    }
    confirmAnswer = false;
    const before = confirmCalls;
    await S.guard.approve(11);
    assert.strictEqual(confirmCalls, before + 1, 'approving a flagged request asks first');
    console.log('✔ Test 3 PASSED');

    console.log('--- TEST 4: the start command goes out as an argument list ---');
    const box = name => ({ value: name, checked: true });
    const form = {
        '#as-inv-form': { innerHTML: '' }, '#as-inv-name': { value: ' bot ', focus() {} }, '#as-inv-kind': { value: 'managed' },
        '#as-inv-owner': { value: 'ops' }, '#as-inv-vendor': { value: '' }, '#as-inv-runs_where': { value: '' },
        '#as-inv-review_due': { value: '2027-01-01' }, '#as-inv-description': { value: '' },
        '#as-inv-entry': { value: 'python3\n  main.py \n\n--flag=a b' }, '#as-inv-mem': { value: '256' },
        '#as-inv-nproc': { value: '32' }, '#as-inv-runtime': { value: '0' }, '#as-inv-save': {}, '#as-inv-error': {},
        'input[name="as-inv-data_access"]:checked': [box('personal')], 'input[name="as-inv-permissions"]:checked': [box('read')],
    };
    S.inventory.mount(makeSlot(form));
    S.inventory.add();
    calls.length = 0;
    await S.inventory.save();
    const created = calls.find(c => c[0] === 'POST');
    assert(created, 'agent created');
    assert.deepStrictEqual(created[2].entry_command, ['python3', 'main.py', '--flag=a b']);
    assert.strictEqual(created[2].name, 'bot');
    assert.deepStrictEqual([created[2].mem_limit_mb, created[2].nproc_limit, created[2].max_runtime_min], [256, 32, 0]);
    form['#as-inv-mem'].value = '9999';
    calls.length = 0;
    await S.inventory.save();
    assert(!calls.some(c => c[0] === 'POST'), 'out-of-range limit refused before sending');
    console.log('✔ Test 4 PASSED');

    console.log('--- TEST 5: error codes are translated, unknown ones never echo markup ---');
    const ui = S.ui;
    assert.strictEqual(ui.errorText({ code: 'already_running' }), EN['agent_shield.error.already_running']);
    assert.strictEqual(ui.errorText({ code: 'brand_new_code' }), `${EN['agent_shield.error.generic']} (brand_new_code)`);
    assert.strictEqual(ui.errorText({ code: '<b>x</b>' }), EN['agent_shield.error.generic']);
    for (const [table, map] of Object.entries(S.labels)) {
        for (const key of Object.values(map)) assert(key in EN, `${table}: ${key} has an English text`);
    }
    for (const type of ['AGENT_TAMPERED', 'AGENT_SANDBOX_VIOLATION', 'AGENT_INJECTION_SUSPECTED', 'AGENT_EGRESS_BLOCKED', 'AGENT_LIMIT_EXCEEDED']) {
        assert(`threat_title_${type.toLowerCase()}` in EN, `${type} has a threat title`);
    }
    console.log('✔ Test 5 PASSED');

    console.log('--- TEST 6: the poll stops once the view is gone, pauses while hidden ---');
    const timer = intervals[0];
    document.visibilityState = 'hidden';
    calls.length = 0;
    await timer.fn();
    assert.strictEqual(calls.length, 0, 'no request while the page is hidden');
    document.visibilityState = 'visible';
    onPage = false;
    await timer.fn();
    assert(timer.cleared, 'interval cleared when the view left the page');
    assert.strictEqual(calls.length, 0);
    console.log('✔ Test 6 PASSED');

    console.log('All Agent Shield UI tests passed');
}

main().catch(err => {
    console.error(err);
    process.exit(1);
});
