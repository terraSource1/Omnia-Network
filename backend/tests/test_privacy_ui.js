// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Session 20a part D (GDPR), privacy UI with the API mocked:
// - Settings → Privacy (settings_privacy.js): Admin only, values escaped, the retention body sent,
//   export posts the name in the body, erasure stops on a mismatched name, asks first (danger),
//   cancel sends nothing, the report is shown escaped, refusal codes show their own text.
// - The employee-monitoring notice (monitoring_notice.js): shown before an agent install unless
//   already confirmed, the confirmation is posted once, cancel shows nothing, a user who cannot
//   read the state sees the notice each time and records nothing; texts in all five languages.
//
//   node backend/tests/test_privacy_ui.js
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
    assert(key in EN, `missing locale key ${key}`);
    return EN[key].replace(/\{(\w+)\}/g, (m, name) => (name in params ? String(params[name]) : m));
};

// ---- mocks ----
const calls = [];
const answers = {};
let admin = true;
let confirmAnswer = true;
const dialogs = [];
const toasts = [];
const downloads = [];
const elements = {};
let dayInputs = [];
function el(id) {
    if (!elements[id]) elements[id] = { id, innerHTML: '', value: '', checked: false };
    return elements[id];
}
const windowMock = {
    canDo: level => level === 'admin' && admin,
    showConfirmDialog: async options => { dialogs.push(options); return confirmAnswer; },
    showToast: (text, kind) => toasts.push([text, kind]),
};
global.window = windowMock;
global.document = {
    getElementById: el,
    querySelectorAll: selector => (selector === '.privacy-days' ? dayInputs : []),
    createElement: () => ({ click() { downloads.push(this.download); }, remove() {} }),
    body: { appendChild() {} },
};
global.Blob = class { constructor(parts) { this.text = parts.join(''); } };
global.URL.createObjectURL = () => 'blob:x';
global.URL.revokeObjectURL = () => {};
global.setTimeout = () => 0;
function answer(method, url) {
    const found = answers[`${method} ${url}`];
    if (found instanceof Error) throw found;
    return found;
}
function refusal(code) {
    const err = new Error(code);
    err.code = code;
    return err;
}
global.Omnia = {
    settings: {},
    api: {
        get: async url => { calls.push(['GET', url]); return answer('GET', url); },
        post: async (url, body) => { calls.push(['POST', url, body]); return answer('POST', url); },
        put: async (url, body) => { calls.push(['PUT', url, body]); return answer('PUT', url); },
    },
};

for (const file of ['settings_privacy.js', 'monitoring_notice.js']) {
    new Function('window', read(`frontend/js/views/${file}`))(windowMock);
}
const privacy = Omnia.settings.privacy;
const notice = Omnia.monitoringNotice;

const EVIL = '<img src=x onerror=alert(1)>';
const RETENTION = {
    enabled: true, max_days: 3650,
    kinds: [
        { id: 'sessions', days: 365, default_days: 365, min_days: 30 },
        { id: EVIL, days: EVIL, default_days: 1, min_days: 1 },
    ],
    last_run: { at: '2026-11-08T03:30:00Z', result: 'ok', deleted: { sessions: 2, print_log: 3 } },
};

function reset() {
    calls.length = 0;
    toasts.length = 0;
    dialogs.length = 0;
    downloads.length = 0;
    confirmAnswer = true;
    admin = true;
    for (const key of Object.keys(answers)) delete answers[key];
    el('privacy-person-name').value = '';
    el('privacy-person-confirm').value = '';
}

async function main() {
    console.log('--- TEST 1: the Privacy tab loads for Admins only, escaped ---');
    reset();
    const pane = Omnia.settings.renderSettingsPrivacyTab({ activeTab: 'privacy' });
    assert(pane.includes('id="privacy-root"') && pane.includes('active'));
    admin = false;
    await privacy.load();
    assert.strictEqual(calls.length, 0, 'nothing is asked below Admin');
    admin = true;
    answers['GET /api/privacy/retention'] = RETENTION;
    await privacy.load();
    const html = el('privacy-root').innerHTML;
    assert(!html.includes('<img'), 'kinds and values are escaped');
    assert(html.includes(EN['privacy.kind.sessions']) && html.includes('data-kind="sessions"'));
    assert(html.includes(EN['privacy.retention.last_run'].replace('{when}', '').split('{count}')[0].trim().slice(0, 10)));
    assert(html.includes('5'), 'the last run counts every deleted row');
    assert(!/type="password"/.test(html), 'never a password field');
    console.log('✔ Test 1 PASSED');

    console.log('--- TEST 2: saving retention sends the switch and the days of every kind ---');
    reset();
    dayInputs = [
        { value: '400', getAttribute: () => 'sessions' },
        { value: '0', getAttribute: () => 'audit_chain' },
    ];
    el('privacy-retention-enabled').checked = false;
    answers['PUT /api/privacy/retention'] = RETENTION;
    await privacy.saveRetention();
    assert.deepStrictEqual(calls[0], ['PUT', '/api/privacy/retention', { enabled: false, days: { sessions: 400, audit_chain: 0 } }]);
    assert(toasts.some(([text, kind]) => kind === 'success' && text === EN['privacy.retention.saved']));
    reset();
    answers['PUT /api/privacy/retention'] = refusal('invalid_input');
    await privacy.saveRetention();
    assert(toasts.some(([text, kind]) => kind === 'error' && text === EN['privacy.retention.invalid']), 'a retention refusal names the days, not the user name');
    console.log('✔ Test 2 PASSED');

    console.log('--- TEST 3: export posts the name in the body and downloads the JSON ---');
    reset();
    await privacy.exportPerson();
    assert.strictEqual(calls.length, 0, 'no name, no request');
    el('privacy-person-name').value = ' mario/../x ';
    answers['POST /api/privacy/person/export'] = { username: 'mario' };
    await privacy.exportPerson();
    assert.deepStrictEqual(calls[0], ['POST', '/api/privacy/person/export', { username: 'mario/../x' }]);
    assert.deepStrictEqual(downloads, ['omnia-personal-data-mario..x.json']);
    reset();
    el('privacy-person-name').value = 'nobody';
    answers['POST /api/privacy/person/export'] = refusal('person_not_found');
    await privacy.exportPerson();
    assert(toasts.some(([text]) => text === EN['privacy.error.person_not_found']));
    console.log('✔ Test 3 PASSED');

    console.log('--- TEST 4: erasure needs the same name twice and asks first ---');
    reset();
    el('privacy-person-name').value = 'mario';
    el('privacy-person-confirm').value = 'Mario';
    await privacy.erasePerson();
    assert(dialogs.length === 0 && calls.length === 0, 'a mismatch stops before the dialog');
    assert(toasts.some(([text]) => text === EN['privacy.error.confirm_mismatch']));
    el('privacy-person-confirm').value = 'mario';
    confirmAnswer = false;
    await privacy.erasePerson();
    assert.strictEqual(dialogs[0].variant, 'danger');
    assert(dialogs[0].message.includes('mario'));
    assert.strictEqual(calls.length, 0, 'cancel sends nothing');
    console.log('✔ Test 4 PASSED');

    console.log('--- TEST 5: the erasure report is shown escaped; refusals have their text ---');
    reset();
    el('privacy-person-name').value = 'mario';
    el('privacy-person-confirm').value = 'mario';
    answers['POST /api/privacy/person/erase'] = { pseudonym: EVIL, rows_deleted: 3, rows_pseudonymised: 4, audit_rows_pseudonymised: 2, audit_chain_verified: true };
    await privacy.erasePerson();
    assert.deepStrictEqual(calls[0], ['POST', '/api/privacy/person/erase', { username: 'mario', confirm: 'mario' }]);
    const result = el('privacy-person-result').innerHTML;
    assert(!result.includes('<img') && result.includes('&lt;img'));
    assert(result.includes(EN['privacy.person.chain_ok']));
    assert.strictEqual(el('privacy-person-name').value, '', 'the typed name is cleared');
    for (const code of ['last_admin', 'cannot_erase_self', 'reserved_name', 'ambiguous_name', 'audit_chain_broken', 'storage_error']) {
        reset();
        el('privacy-person-name').value = 'root';
        el('privacy-person-confirm').value = 'root';
        answers['POST /api/privacy/person/erase'] = refusal(code);
        await privacy.erasePerson();
        assert(toasts.some(([text, kind]) => kind === 'error' && text === EN[`privacy.error.${code}`]), code);
    }
    reset();
    el('privacy-person-name').value = 'root';
    el('privacy-person-confirm').value = 'root';
    answers['POST /api/privacy/person/erase'] = refusal('something_else');
    await privacy.erasePerson();
    assert(toasts.some(([text]) => text === EN['privacy.error.generic']));
    console.log('✔ Test 5 PASSED');

    console.log('--- TEST 6: the monitoring notice before an agent install ---');
    const API = '/api/privacy/monitoring-notice';
    reset();
    answers[`GET ${API}`] = { endpoint: { confirmed: true }, server: { confirmed: false } };
    assert.strictEqual(await notice.ensure('endpoint'), true);
    assert.strictEqual(dialogs.length, 0, 'confirmed once, not asked again');
    assert.strictEqual(await notice.ensure('server'), true);
    assert.strictEqual(dialogs[0].variant, 'warning');
    assert.strictEqual(dialogs[0].message, EN['privacy.notice.message_server']);
    assert(dialogs[0].detailsHtml.includes(escapeHTML(EN['privacy.notice.italy'])));
    assert(dialogs[0].detailsHtml.includes(escapeHTML(EN['privacy.notice.germany'])));
    assert.deepStrictEqual(calls.filter(c => c[0] === 'POST'), [['POST', API, { kind: 'server' }]]);
    reset();
    answers[`GET ${API}`] = { endpoint: { confirmed: false } };
    confirmAnswer = false;
    assert.strictEqual(await notice.ensure('endpoint'), false, 'cancel: no command');
    assert(!calls.some(c => c[0] === 'POST'));
    reset();
    answers[`GET ${API}`] = { endpoint: { confirmed: false } };
    answers[`POST ${API}`] = refusal('storage_error');
    assert.strictEqual(await notice.ensure('endpoint'), false, 'not recorded: no command');
    assert(toasts.some(([text]) => text === EN['privacy.notice.save_error']));
    reset();
    answers[`GET ${API}`] = refusal('forbidden');
    assert.strictEqual(await notice.ensure('endpoint'), true);
    assert.strictEqual(dialogs.length, 1, 'shown to someone who cannot record it');
    assert(!calls.some(c => c[0] === 'POST'), 'and nothing recorded');
    assert.strictEqual(await notice.ensure('printer'), false, 'unknown kind');
    assert(notice.shortHtml().includes(escapeHTML(EN['privacy.notice.short'])));
    console.log('✔ Test 6 PASSED');

    console.log('--- TEST 7: the install pages show the notice and wait for it ---');
    const endpointView = read('frontend/js/views/endpoint_agents.js');
    const serverView = read('frontend/js/views/server_monitor_actions.js');
    assert(/await Omnia\.monitoringNotice\.ensure\('endpoint'\)/.test(endpointView));
    assert(/await Omnia\.monitoringNotice\.ensure\('server'\)/.test(serverView));
    assert(endpointView.includes('Omnia.monitoringNotice.shortHtml()') && serverView.includes('Omnia.monitoringNotice.shortHtml()'));
    for (const [lang, table] of Object.entries(LOCALES)) {
        for (const key of ['privacy.notice.italy', 'privacy.notice.germany', 'privacy.notice.elsewhere', 'privacy.notice.short']) {
            assert(table[key] && table[key].trim(), `${lang} ${key}`);
        }
        assert(/Statuto|art\. 4/.test(table['privacy.notice.italy']), `${lang}: Italian rule named`);
        assert(/87/.test(table['privacy.notice.germany']) && /BetrVG/.test(table['privacy.notice.germany']), `${lang}: §87 BetrVG named`);
    }
    console.log('✔ Test 7 PASSED');

    console.log('\nAll privacy UI tests passed.');
}

main().catch(err => {
    console.error(err);
    process.exit(1);
});
