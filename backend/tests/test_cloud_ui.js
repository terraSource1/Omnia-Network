// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Cloud UI (frontend/js/views/cloud_*.js, session 16b): static render of the "Cloud" view with
// mocked API answers. Every value a cloud API controls (names, ids, regions, tags, rule details) is
// escaped; other users see no control and send no request (every /api/cloud/ route is Admin only);
// secret fields are never password inputs and never prefilled; each provider form sends exactly the
// contract keys; the findings are most severe first with a text for every rule id of the backend; with
// nothing open the view says "no problems found by these rules", never "compliant"; what could not be
// read is listed as not checked; the server texts exist in 5 languages.
//
//   node backend/tests/test_cloud_ui.js
const assert = require('assert');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');
const read = rel => fs.readFileSync(path.join(ROOT, rel), 'utf8');

new Function('window', read('frontend/js/core.js').match(/window\.escapeHTML = function[\s\S]*?\n\};/)[0])(global);

function loadLocale(lang) {
    const host = {};
    new Function('window', read(`frontend/js/locales/${lang}.js`))(host);
    return host.omniaLocales[lang];
}
const EN = loadLocale('en');
global.t = (key, params = {}) => {
    if (!(key in EN)) return key;
    return EN[key].replace(/\{(\w+)\}/g, (m, name) => (name in params ? String(params[name]) : m));
};

// the fixed lists of the backend skeleton (backend/src/cloud/model.rs)
const MODEL = read('backend/src/cloud/model.rs');
const constList = name => MODEL.match(new RegExp(`pub const ${name}: \\[&str; \\d+\\] = \\[([\\s\\S]*?)\\];`))[1].match(/"(\w+)"/g).map(s => s.slice(1, -1));
const RULE_IDS = constList('RULE_IDS');
const KINDS = constList('KINDS');
const ERROR_CODES = [...MODEL.matchAll(/Self::\w+ => "(\w+)"/g)].map(m => m[1]);

const EVIL = '<img src=x onerror=alert(1)>';
const SECRET = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY';
let admin = true;
let confirmAnswer = false;
let confirmCalls = 0;
const toasts = [];
const windowMock = {
    currentLang: 'en',
    canDo: level => (level === 'admin' ? admin : true),
    showConfirmDialog: async () => { confirmCalls += 1; return confirmAnswer; },
    showToast: (msg, type) => toasts.push([msg, type]),
    serverText: () => '',
};
global.window = windowMock;

const ACCOUNTS = {
    accounts: [
        { id: 1, provider: 'aws', name: EVIL, enabled: true, config: { regions: ['eu-central-1', EVIL] }, credentials_set: true,
            last_sync_at: 1762600000, last_status: 'partial', last_error: 'permission_denied', counts: { resources: 12, findings_open: 3, not_checked: 1 } },
        { id: 2, provider: 'azure', name: 'Azure prod', enabled: false, config: { tenant_id: EVIL, client_id: '11111111-2222-3333-4444-555555555555', subscription_ids: [EVIL] },
            credentials_set: true, last_sync_at: null, last_status: EVIL, last_error: EVIL, counts: { resources: 0, findings_open: 0, not_checked: 0 } },
        { id: 3, provider: 'hetzner', name: 'Hetzner', enabled: true, config: {}, credentials_set: true, last_sync_at: null, last_status: null, last_error: null, counts: {} },
    ],
};
const fwRules = [
    { direction: 'in', protocol: 'tcp', port_from: 22, port_to: 22, sources: ['0.0.0.0/0'] },
    { direction: 'in', protocol: 'tcp', port_from: 443, port_to: 443, sources: [EVIL] },
    { direction: 'out', protocol: 'all', port_from: null, port_to: null, sources: ['0.0.0.0/0'] },
];
const RESOURCES = {
    vm: [{ id: 10, account_id: 1, kind: 'vm', provider_id: EVIL, region: EVIL, name: EVIL, first_seen: 1, last_seen: 2,
        data: { state: EVIL, instance_type: 't3.micro', image: EVIL, os: 'linux', public_ips: ['203.0.113.5', EVIL], private_ips: ['10.0.0.5'], hostname: EVIL, firewall_ids: [EVIL] },
        linked: { asset_id: 7, agent_id: 9 } },
    { id: 11, account_id: 1, kind: 'vm', provider_id: 'i-2', region: 'eu-central-1', name: 'plain', first_seen: 1, last_seen: 2, data: {}, linked: null }],
    firewall: [{ id: 20, account_id: 1, kind: 'firewall', provider_id: 'sg-1', region: 'eu-central-1', name: EVIL, first_seen: 1, last_seen: 2,
        data: { rules: fwRules, attached_to: [EVIL] }, linked: null }],
    bucket: [{ id: 30, account_id: 1, kind: 'bucket', provider_id: 'b', region: '', name: 'bucket', first_seen: 1, last_seen: 2, data: { public: true, encrypted: null }, linked: null }],
    key: [{ id: 40, account_id: 1, kind: 'key', provider_id: 'AKIA', region: '', name: 'k', first_seen: 1, last_seen: 2,
        data: { owner: EVIL, is_root: false, age_days: 120, last_used_days: null, active: true }, linked: null }],
};
const FINDINGS = {
    open: {
        findings: [
            { id: 1, account_id: 1, resource_id: 40, resource_name: EVIL, rule_id: 'key_old', severity: 'MEDIUM', detail: { age_days: 120, [EVIL]: EVIL }, first_seen: 1, last_seen: 2, resolved_at: null },
            { id: 2, account_id: 1, resource_id: 0, resource_name: '', rule_id: 'root_no_mfa', severity: 'CRITICAL', detail: {}, first_seen: 1, last_seen: 2, resolved_at: null },
            { id: 3, account_id: 1, resource_id: 20, resource_name: 'sg-1', rule_id: 'mgmt_port_open', severity: 'HIGH', detail: { port: 22, sources: ['0.0.0.0/0'] }, first_seen: 1, last_seen: 2, resolved_at: null },
            { id: 4, account_id: 1, resource_id: 20, resource_name: 'x', rule_id: EVIL, severity: EVIL, detail: EVIL, first_seen: 1, last_seen: 2, resolved_at: null },
        ],
        not_checked: [{ account_id: 1, api: EVIL, code: 'permission_denied' }, { account_id: 1, api: 'rds:DescribeDBInstances', code: EVIL },
            { account_id: 1, api: 'limit:max_resources', code: 'too_many' }, { account_id: 1, api: 'rule:disk_unencrypted', code: 'not_reported' },
            { account_id: 1, api: `rule:${EVIL}`, code: 'storage_error' }],
    },
    resolved: { findings: [], not_checked: [] },
};
let answers = {};
function resetAnswers() {
    answers = {
        '/api/cloud/accounts': { ok: true, status: 200, data: ACCOUNTS },
        '/api/cloud/findings?state=open': { ok: true, status: 200, data: FINDINGS.open },
        '/api/cloud/findings?state=resolved': { ok: true, status: 200, data: FINDINGS.resolved },
    };
    for (const kind of KINDS) answers[`/api/cloud/resources?kind=${kind}`] = { ok: true, status: 200, data: { resources: RESOURCES[kind] || [] } };
}
resetAnswers();
const calls = [];
let writeAnswer = { ok: true, status: 200, data: {} };
global.Omnia = {
    api: {
        get: async url => { calls.push(['GET', url]); return answers[url] || { ok: false, status: 404, data: {} }; },
        post: async (url, body) => { calls.push(['POST', url, body]); return writeAnswer; },
        put: async (url, body) => { calls.push(['PUT', url, body]); return writeAnswer; },
        delete: async url => { calls.push(['DELETE', url]); return writeAnswer; },
    },
};
new Function('window', read('frontend/js/list_pager.js'))(windowMock);

// a slot whose #cloud-* sub-elements are fake slots created on first use (or the given fake inputs)
function makeSlot(elements = {}) {
    const children = {};
    return {
        innerHTML: '',
        hidden: false,
        textContent: '',
        children,
        querySelector: sel => elements[sel] || children[sel] || (sel.startsWith('#cloud-') ? (children[sel] = makeSlot(elements)) : null),
    };
}
function allHtml(slot) {
    return [slot.innerHTML, ...Object.values(slot.children || {}).map(allHtml)].join('\n');
}
function assertSafe(html, where) {
    assert(!/<img|<script|onerror=alert\(1\)>/.test(html), `${where}: unescaped cloud data`);
    assert(!/type\s*=\s*["']?password/i.test(html), `${where}: no password field`);
}

for (const file of ['labels', 'view', 'accounts', 'account_form', 'inventory', 'findings']) {
    new Function('window', read(`frontend/js/views/cloud_${file}.js`))(windowMock);
}
const C = Omnia.cloud;
const tick = () => new Promise(resolve => setImmediate(resolve));

// fake form inputs for the form tests: {key: value}
function formSlot(values) {
    const elements = {};
    for (const [key, value] of Object.entries(values)) elements[`#cloud-f-${key}`] = { value };
    elements['#cloud-form-error'] = { textContent: '', hidden: true };
    return makeSlot(elements);
}

async function main() {
    console.log('--- TEST 1: other users see an explanation and send no request ---');
    admin = false;
    calls.length = 0;
    const denied = makeSlot();
    await C.view.render(denied);
    assert(denied.innerHTML.includes(escapeHTML(EN['cloud.admin_only'])), 'admin only text');
    assert.strictEqual(calls.length, 0, 'no /api/cloud/ request');
    C.form.open();
    await C.form.save();
    await C.accounts.sync(1);
    assert.strictEqual(calls.length, 0, 'no write either');
    const nav = read('frontend/js/navigation.js');
    assert(/key: 'cloud',[\s\S]{0,200}visible: typeof window\.canDo === 'function' && window\.canDo\('admin'\)/.test(nav), 'menu entry for Admins only');
    assert(/'inventario-hardware': \[[^\]]*'cloud'\]/.test(read('frontend/js/core_session.js')), 'cloud view in the hardware inventory area');
    assert(read('frontend/js/router.js').includes("view === 'cloud'"), 'router opens the view');
    assert(read('frontend/app.js').includes('js/views/cloud_view.js'), 'modules loaded');
    admin = true;
    console.log('✔ Test 1 PASSED');

    console.log('--- TEST 2: the accounts list escapes every value and explains the errors ---');
    calls.length = 0;
    const root = makeSlot();
    await C.view.render(root);
    await tick();
    assert.deepStrictEqual(calls.map(c => c[1]), ['/api/cloud/accounts']);
    const html = allHtml(root);
    assertSafe(html, 'accounts');
    assert(html.includes('&lt;img'), 'account name shown escaped');
    assert(html.includes(escapeHTML(EN['server_msg.cloud.error.permission_denied'])), 'error code as text');
    assert(html.includes(escapeHTML(t('cloud.error.unknown', { code: EVIL }))), 'unknown error code escaped');
    assert(html.includes(EN['cloud.status.partial']) && html.includes(EN['cloud.status.never']) && html.includes(EN['cloud.status.paused']), 'status labels');
    assert(html.includes(escapeHTML(EN['cloud.limit.no_proof'])) && html.includes(escapeHTML(EN['cloud.limit.read_only'])), 'honest limits box');
    assert(html.includes(escapeHTML(EN['cloud.agent_hint'])) && html.includes('Omnia.cloud.view.openAgentGuide'), 'server agent hint');
    assert(!html.includes(SECRET), 'no credential in the page');
    console.log('✔ Test 2 PASSED');

    console.log('--- TEST 3: one form per provider on the exact contract keys, secrets masked ---');
    const CONTRACT = {
        aws: [['access_key_id', 'secret_access_key'], ['regions']],
        azure: [['client_secret'], ['tenant_id', 'client_id', 'subscription_ids']],
        gcp: [['service_account_json'], ['project_ids']],
        hetzner: [['token'], []],
    };
    assert.deepStrictEqual(Object.keys(C.form.FORMS).sort(), Object.keys(CONTRACT).sort());
    for (const [provider, [creds, config]] of Object.entries(CONTRACT)) {
        const form = C.form.FORMS[provider];
        assert.deepStrictEqual(form.credentials.map(f => f.key), creds, `${provider} credentials keys`);
        assert.deepStrictEqual(form.config.map(f => f.key), config, `${provider} config keys`);
        const slot = makeSlot();
        C.form.mountInto(slot);
        C.form.open();
        assert(slot.innerHTML.includes('Omnia.cloud.form.pick'), 'provider choice first');
        C.form.pick(provider);
        const formHtml = slot.innerHTML;
        assertSafe(formHtml, `${provider} form`);
        for (const key of creds.concat(config)) assert(formHtml.includes(`id="cloud-f-${key}"`), `${provider}: field ${key}`);
        for (const f of form.credentials.filter(x => x.secret)) {
            const tag = formHtml.match(new RegExp(`<(input|textarea)[^>]*id="cloud-f-${f.key}"[^>]*>`))[0];
            assert(/class="omnia-secret/.test(tag) && /autocomplete="off"/.test(tag) && /spellcheck="false"/.test(tag), `${provider}: ${f.key} masked`);
            if (tag.startsWith('<input')) assert(/type="text"/.test(tag), `${provider}: ${f.key} is a text field`);
            assert(!/value=/.test(tag), `${provider}: ${f.key} never prefilled`);
        }
        for (const step of form.guide) assert(formHtml.includes(escapeHTML(EN[step])), `${provider}: guide ${step}`);
        assert(formHtml.includes(escapeHTML(EN['cloud.form.never_write'])), `${provider}: never give write permissions`);
    }
    assert(EN['cloud.guide.aws.step2'].includes('SecurityAudit') && EN['cloud.guide.azure.step3'].includes('Reader')
        && EN['cloud.guide.gcp.step2'].includes('Viewer') && EN['cloud.guide.gcp.step2'].includes('Security Reviewer')
        && EN['cloud.guide.hetzner.step2'].includes('"Read"'), 'read-only roles named in the guides');
    console.log('✔ Test 3 PASSED');

    console.log('--- TEST 4: the request bodies, checked before sending ---');
    const saJson = JSON.stringify({ type: 'service_account', client_email: 'omnia@p.iam.gserviceaccount.com', private_key: SECRET });
    const cases = [
        ['aws', { name: ' AWS prod ', access_key_id: 'AKIAIOSFODNN7EXAMPLE', secret_access_key: SECRET, regions: 'eu-central-1, us-east-1\neu-central-1' },
            { provider: 'aws', name: 'AWS prod', config: { regions: ['eu-central-1', 'us-east-1'] }, credentials: { access_key_id: 'AKIAIOSFODNN7EXAMPLE', secret_access_key: SECRET } }],
        ['aws', { name: 'all regions', access_key_id: 'AKIAIOSFODNN7EXAMPLE', secret_access_key: SECRET, regions: '' },
            { provider: 'aws', name: 'all regions', config: { regions: [] }, credentials: { access_key_id: 'AKIAIOSFODNN7EXAMPLE', secret_access_key: SECRET } }],
        ['azure', { name: 'Az', tenant_id: 'contoso.onmicrosoft.com', client_id: '11111111-2222-3333-4444-555555555555', subscription_ids: '66666666-7777-8888-9999-000000000000', client_secret: SECRET },
            { provider: 'azure', name: 'Az', config: { tenant_id: 'contoso.onmicrosoft.com', client_id: '11111111-2222-3333-4444-555555555555', subscription_ids: ['66666666-7777-8888-9999-000000000000'] }, credentials: { client_secret: SECRET } }],
        ['gcp', { name: 'G', project_ids: 'my-company-prod', service_account_json: saJson },
            { provider: 'gcp', name: 'G', config: { project_ids: ['my-company-prod'] }, credentials: { service_account_json: saJson } }],
        ['hetzner', { name: 'H', token: SECRET }, { provider: 'hetzner', name: 'H', config: {}, credentials: { token: SECRET } }],
    ];
    for (const [provider, values, expected] of cases) {
        C.form.mountInto(formSlot(values));
        C.form.pick(provider);
        const result = C.form.collect();
        assert.deepStrictEqual(result, { body: expected }, `${provider} body`);
    }
    const refused = [
        ['aws', { name: 'x', access_key_id: 'AKIAIOSFODNN7EXAMPLE', secret_access_key: SECRET, regions: EVIL }],
        ['aws', { name: '', access_key_id: 'AKIAIOSFODNN7EXAMPLE', secret_access_key: SECRET, regions: '' }],
        ['aws', { name: 'x', access_key_id: 'AKIAIOSFODNN7EXAMPLE', secret_access_key: '', regions: '' }],
        ['azure', { name: 'x', tenant_id: 'not a tenant', client_id: '11111111-2222-3333-4444-555555555555', subscription_ids: '66666666-7777-8888-9999-000000000000', client_secret: SECRET }],
        ['azure', { name: 'x', tenant_id: 'contoso.onmicrosoft.com', client_id: '11111111-2222-3333-4444-555555555555', subscription_ids: '', client_secret: SECRET }],
        ['gcp', { name: 'x', project_ids: 'my-company-prod', service_account_json: `{"type":"user","secret":"${SECRET}"}` }],
        ['gcp', { name: 'x', project_ids: 'UPPER', service_account_json: saJson }],
        ['hetzner', { name: 'y'.repeat(101), token: SECRET }],
    ];
    for (const [provider, values] of refused) {
        const slot = formSlot(values);
        C.form.mountInto(slot);
        C.form.pick(provider);
        calls.length = 0;
        const result = C.form.collect();
        assert(result.error && !result.body, `${provider}: refused ${JSON.stringify(Object.keys(values))}`);
        assert(!result.error.includes(SECRET), 'a secret is never echoed in an error');
        await C.form.save();
        assert(!calls.some(c => c[0] !== 'GET'), 'nothing sent');
        assert.strictEqual(slot.querySelector('#cloud-form-error').textContent, result.error, 'error shown');
    }
    console.log('✔ Test 4 PASSED');

    console.log('--- TEST 5: editing keeps the saved key unless every key field is filled ---');
    const editSlot = makeSlot();
    C.form.mountInto(editSlot);
    C.form.open(2);
    const editHtml = editSlot.innerHTML;
    assertSafe(editHtml, 'edit form');
    assert(editHtml.includes(`value="${escapeHTML(EVIL)}"`), 'saved config shown escaped');
    assert(editHtml.includes(escapeHTML(EN['cloud.form.keep_secret'])), 'keep placeholder');
    const keep = formSlot({ name: 'Azure prod', tenant_id: 'contoso.onmicrosoft.com', client_id: '11111111-2222-3333-4444-555555555555', subscription_ids: '66666666-7777-8888-9999-000000000000', client_secret: '' });
    C.form.mountInto(keep);
    C.form.open(2);
    const keptBody = C.form.collect().body;
    assert.deepStrictEqual(Object.keys(keptBody).sort(), ['config', 'name'], 'no provider, no credentials: the key is kept');
    calls.length = 0;
    writeAnswer = { ok: true, status: 200, data: {} };
    await C.form.save();
    assert.deepStrictEqual(calls[0], ['PUT', '/api/cloud/accounts/2', keptBody]);
    const partial = formSlot({ name: 'A', access_key_id: 'AKIAIOSFODNN7EXAMPLE', secret_access_key: '', regions: '' });
    C.form.mountInto(partial);
    C.form.open(1);
    assert.strictEqual(C.form.collect().error, EN['cloud.form.key_all_or_none'], 'half a key is refused');
    console.log('✔ Test 5 PASSED');

    console.log('--- TEST 6: a refused key is explained with the fixed text, never echoed ---');
    const addSlot = formSlot({ name: 'H', token: SECRET });
    C.form.mountInto(addSlot);
    C.form.pick('hetzner');
    writeAnswer = { ok: false, status: 400, data: { detail: 'auth_failed', msg: { code: 'cloud.error.auth_failed' } } };
    calls.length = 0;
    await C.form.save();
    assert.deepStrictEqual(calls[0], ['POST', '/api/cloud/accounts', { provider: 'hetzner', name: 'H', config: {}, credentials: { token: SECRET } }]);
    assert.strictEqual(addSlot.querySelector('#cloud-form-error').textContent, EN['server_msg.cloud.error.auth_failed']);
    writeAnswer = { ok: true, status: 200, data: {} };
    console.log('✔ Test 6 PASSED');

    console.log('--- TEST 7: test, sync now (202/409) and delete with confirmation ---');
    assert(read('frontend/js/navigation_threats.js').includes('`threat_title_${String(threatType || \'\').toLowerCase()}`'), 'threat title key = lowercased type');
    await C.view.render(makeSlot());
    toasts.length = 0;
    writeAnswer = { ok: true, status: 200, data: {} };
    await C.accounts.test(1);
    writeAnswer = { ok: true, status: 202, data: {} };
    await C.accounts.sync(1);
    writeAnswer = { ok: false, status: 409, data: {} };
    await C.accounts.sync(1);
    writeAnswer = { ok: false, status: 409, data: { detail: 'account_disabled', msg: {} } };
    await C.accounts.sync(1);
    assert.deepStrictEqual(toasts.map(x => x[0]), [EN['cloud.toast.test_ok'], EN['cloud.toast.sync_started'], EN['cloud.toast.sync_running'], EN['server_msg.cloud.error.account_disabled']]);
    writeAnswer = { ok: true, status: 200, data: {} };
    calls.length = 0;
    confirmAnswer = false;
    const asked = confirmCalls;
    await C.accounts.remove(1);
    assert.strictEqual(confirmCalls, asked + 1, 'asks first');
    assert(!calls.some(c => c[0] === 'DELETE'), 'nothing deleted when cancelled');
    confirmAnswer = true;
    await C.accounts.remove(1);
    assert(calls.some(c => c[0] === 'DELETE' && c[1] === '/api/cloud/accounts/1'), 'deleted after yes');
    assert(/inventory/.test(EN['cloud.delete.message']) && /problems/.test(EN['cloud.delete.message']), 'the question says inventory and findings go too');
    console.log('✔ Test 7 PASSED');

    console.log('--- TEST 8: inventory per kind, escaped, null is "not readable", links to device and agent ---');
    const inv = makeSlot();
    await C.inventory.mount(inv);
    await tick();
    let invHtml = allHtml(inv);
    assertSafe(invHtml, 'inventory vm');
    for (const kind of KINDS) assert(invHtml.includes(escapeHTML(EN[`cloud.kind.${kind}`])), `tab ${kind}`);
    assert(invHtml.includes('Omnia.cloud.inventory.openDevice') && invHtml.includes('Omnia.cloud.inventory.openAgent'), 'linked device and agent');
    assert(invHtml.includes(escapeHTML(t('cloud.link.agent', { id: 9 }))), 'agent link text');
    assert(invHtml.includes(EN['cloud.link.none']), 'unlinked VM said so');
    for (const kind of KINDS) {
        await C.inventory.showKind(kind);
        invHtml = allHtml(inv);
        assertSafe(invHtml, `inventory ${kind}`);
        for (const [key] of C.inventory.FIELDS[kind]) assert(key in EN, `${kind}: column ${key} has a text`);
    }
    await C.inventory.showKind('firewall');
    invHtml = allHtml(inv);
    assert(/<li class="cloud-bad">[^<]*22[^<]*0\.0\.0\.0\/0/.test(invHtml), 'SSH open to the world highlighted');
    await C.inventory.showKind('bucket');
    invHtml = allHtml(inv);
    assert(invHtml.includes(EN['cloud.value.unknown']), 'null encryption is "not readable"');
    assert(invHtml.includes(`<span class="cloud-bad">${EN['cloud.value.yes']}</span>`), 'public bucket in red');
    assert.deepStrictEqual(Object.keys(C.inventory.FIELDS), KINDS, 'a column set for every kind');
    console.log('✔ Test 8 PASSED');

    console.log('--- TEST 9: findings most severe first, with what to do; not checked listed ---');
    const fnd = makeSlot();
    await C.findings.mount(fnd);
    await tick();
    const fHtml = allHtml(fnd);
    assertSafe(fHtml, 'findings');
    const at = id => fHtml.indexOf(escapeHTML(EN[`cloud.rule.${id}`]), fHtml.indexOf('<tbody>'));
    assert(at('root_no_mfa') > 0 && at('root_no_mfa') < at('mgmt_port_open') && at('mgmt_port_open') < at('key_old'), 'CRITICAL, HIGH, MEDIUM');
    assert(fHtml.includes(escapeHTML(EN['cloud.rule_fix.key_old'])) && fHtml.includes(escapeHTML(EN['cloud.rule_why.key_old'])), 'why and what to do');
    assert(fHtml.includes(EN['cloud.findings.whole_account']), 'account-level finding');
    assert(fHtml.includes(escapeHTML(t('cloud.not_checked.title', { n: 5 }))), 'not checked list');
    assert(fHtml.includes(escapeHTML(EN['cloud.api.max_resources'])) && fHtml.includes(escapeHTML(EN['cloud.code.too_many'])), 'resource limit in words');
    assert(fHtml.includes(escapeHTML(t('cloud.api.rule', { rule: EN['cloud.rule.disk_unencrypted'] }))) && fHtml.includes(escapeHTML(EN['cloud.code.not_reported'])), 'rule not reported in words');
    assert(fHtml.includes(escapeHTML(EN['server_msg.cloud.error.storage_error'])), 'storage error in words');
    assert(fHtml.includes(escapeHTML(EN['server_msg.cloud.error.permission_denied'])), 'not checked reason');
    for (const id of RULE_IDS) assert(fHtml.includes(escapeHTML(EN[`cloud.rule_fix.${id}`])), `rule ${id} listed with what to do`);
    calls.length = 0;
    answers['/api/cloud/findings?state=open'] = { ok: true, status: 200, data: { findings: [], not_checked: FINDINGS.open.not_checked } };
    await C.findings.showState('open');
    const none = allHtml(fnd);
    assert(none.includes(escapeHTML(EN['cloud.findings.none_open'])) && none.includes(escapeHTML(EN['cloud.findings.none_but_not_checked'])), 'honest empty state');
    await C.findings.showState('resolved');
    assert(allHtml(fnd).includes(escapeHTML(EN['cloud.findings.none_resolved'])), 'no resolved finding');
    assert(calls.some(c => c[1] === '/api/cloud/findings?state=resolved'), 'resolved requested');
    resetAnswers();
    console.log('✔ Test 9 PASSED');

    console.log('--- TEST 10: every backend id has a text; server messages in 5 languages ---');
    assert.strictEqual(RULE_IDS.length, 13);
    assert.deepStrictEqual(Object.keys(C.labels.RULE).sort(), RULE_IDS.slice().sort(), 'RULE table = RULE_IDS');
    assert.deepStrictEqual(Object.keys(C.labels.KIND), KINDS, 'KIND table = KINDS');
    for (const code of ERROR_CODES) assert(code in C.labels.ERROR, `CollectError ${code} has a text`);
    // the route refusals and the sync codes of part C (backend/src/cloud/routes.rs, sync.rs)
    const ROUTE_CODES = ['not_found', 'sync_running', 'account_disabled', 'storage_error'];
    for (const code of ROUTE_CODES) assert(code in C.labels.ERROR, `route refusal ${code} has a text`);
    for (const code of ['too_many', 'not_reported']) assert(!C.ui.errorText(code).includes(code), `sync code ${code} in words`);
    assert.strictEqual(C.ui.when('2026-11-09T10:00:00Z'), new Date('2026-11-09T10:00:00Z').toLocaleString('en'), 'ISO dates shown in the user language');
    for (const table of ['PROVIDER', 'KIND', 'RULE', 'SEVERITY', 'ERROR', 'STATUS']) {
        for (const value of Object.values(C.labels[table])) {
            for (const key of [].concat(value)) assert(key in EN, `${table}: ${key} has an English text`);
        }
    }
    const SERVER = {};
    for (const id of RULE_IDS) SERVER[`server_msg.cloud.threat.${id}`] = ['account', 'resource'];
    for (const code of ERROR_CODES.concat(ROUTE_CODES)) SERVER[`server_msg.cloud.error.${code}`] = [];
    // threat titles: threat type CLOUD_<RULE_ID>, title key threat_title_<type lowercased> (navigation_threats.js)
    for (const id of RULE_IDS) SERVER[`threat_title_cloud_${id}`] = [];
    for (const lang of ['en', 'it', 'de', 'fr', 'es']) {
        const texts = loadLocale(lang);
        for (const [key, params] of Object.entries(SERVER)) {
            assert(key in texts && texts[key].trim(), `${lang}: ${key}`);
            const found = [...texts[key].matchAll(/\{(\w+)\}/g)].map(m => m[1]).sort();
            assert.deepStrictEqual(found, params.slice().sort(), `${lang}: ${key} placeholders`);
        }
        for (const [key, text] of Object.entries(texts)) {
            if (key.startsWith('cloud.') || key.startsWith('server_msg.cloud.')) {
                assert(!/compliant|conforme|konform|cumple/i.test(text), `${lang}: ${key} never says compliant`);
            }
        }
    }
    assert.strictEqual(C.ui.ruleTitle(EVIL), EVIL, 'an unknown rule id is plain text (escaped by the caller)');
    console.log('✔ Test 10 PASSED');

    console.log('All Cloud UI tests passed');
}

main().catch(err => {
    console.error(err);
    process.exit(1);
});
