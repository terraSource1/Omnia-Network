// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Session 19k, part D: Settings → Autodifesa (frontend/js/views/settings_self_defense*.js) driven with
// the /api/security/self-defense/ and /api/security/audit routes of parts A, B, C and D mocked.
// Checks: every section rendered with its switches and numbers; a switch sends its whole section (the
// integrity PUT only its two settings); numbers out of range are refused before sending; a refusal
// shows the code's text and puts the saved values back; a missing route (404) shows "not available"
// while the rest works; bans and locked accounts unlock with the right DELETE; "Accept current files"
// asks first; the audit log pages, filters and verifies the chain; every server value is escaped;
// the pane sits inside the Settings container next to the other tabs.
//
//   node backend/tests/test_self_defense_ui.js
const assert = require('assert');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');
const read = rel => fs.readFileSync(path.join(ROOT, rel), 'utf8');

new Function('window', read('frontend/js/core.js').match(/window\.escapeHTML = function[\s\S]*?\n\};/)[0])(global);

const EN = (() => {
    const host = {};
    new Function('window', read('frontend/js/locales/en.js'))(host);
    return host.omniaLocales.en;
})();
global.t = (key, params = {}) => {
    if (!(key in EN)) return key;
    return EN[key].replace(/\{(\w+)\}/g, (m, name) => (name in params ? String(params[name]) : m));
};
global.tOpt = (key, params) => (key in EN ? global.t(key, params) : '');

const EVIL = '<img src=x onerror=alert(1)>';
const esc = s => escapeHTML(String(s));

// ---- a tiny DOM ----
const root = { id: 'self-defense-root', innerHTML: '' };
const lockField = { id: 'sd-lock-username', value: '' };
global.document = { getElementById: id => (id === root.id ? root : id === lockField.id ? lockField : null), querySelectorAll: () => [], querySelector: () => null };
global.localStorage = { setItem: () => {}, getItem: () => null };
global.sessionStorage = { setItem: () => {}, getItem: () => null };

const toasts = [];
let confirmAnswer = true;
const confirmCalls = [];
let admin = true;
const windowMock = {
    currentLang: 'en',
    canDo: () => admin,
    showToast: (message, type) => toasts.push([message, type || 'success']),
    showConfirmDialog: async opts => { confirmCalls.push(opts); return confirmAnswer; },
};
global.window = windowMock;
global.Omnia = { api: {}, settings: {} };
windowMock.Omnia = global.Omnia;

// ---- the mocked routes ----
const BASE = '/api/security/self-defense/';
const SECTIONS = {
    login: { ban_enabled: true, ban_after_failures: 20, ban_window_minutes: 60, ban_minutes: 1440, trusted_networks: ['10.0.0.0/8'], new_ip_alert_enabled: true },
    integrity: { enabled: true, interval_minutes: 60, status: 'changed', checked_at: '2026-11-11T10:00:00Z', baseline_at: 1794380000, changed: ['frontend/js/app.js', EVIL] },
    passwords: { enabled: true, min_length: 12, min_classes: 3, block_common: true, block_username: true },
    'rate-limit': { enabled: true, per_minute: 600 },
    traps: { waf_enabled: true, canary_block_enabled: true, decoy_ports_enabled: true },
};
const BANS = [{ ip: '203.0.113.9', reason: EVIL, since: 1794380000, until: 1794466400, firewall: false }];
const ACCOUNTS = [{ username: EVIL, until: '2026-11-11T12:00:00Z' }, { username: 'by-hand', until: null }];
const AUDIT = Array.from({ length: 25 }, (_, i) => ({ id: 60 - i, at: '2026-11-11T09:00:00Z', actor: i ? 'admin' : EVIL, ip: i ? '10.0.0.5' : EVIL, event: i % 2 ? 'login_failed' : 'settings_changed:traps', details: i ? 'ok' : EVIL }));
let missing = new Set();
let failing = new Set();
let verifyAnswer = { ok: true, checked: 60, broken_at: null };
const requests = [];
let nextAnswer = null;
const answer = (ok, status, data) => ({ ok, status, data });

function route(method, url, body) {
    requests.push({ method, url, body });
    if (nextAnswer) { const a = nextAnswer; nextAnswer = null; return a; }
    const bare = url.split('?')[0];
    if ([...missing].some(prefix => bare.startsWith(prefix))) return answer(false, 404, { detail: 'Not Found' });
    if (failing.has(bare)) return answer(false, 500, { detail: 'boom' });
    if (bare.startsWith(BASE)) {
        const rest = bare.slice(BASE.length);
        if (method === 'GET' && rest in SECTIONS) return answer(true, 200, { ...SECTIONS[rest] });
        if (method === 'PUT' && rest in SECTIONS) return answer(true, 200, { ...SECTIONS[rest], ...body });
        if (method === 'GET' && rest === 'bans') return answer(true, 200, { bans: BANS });
        if (method === 'GET' && rest === 'locked-accounts') return answer(true, 200, { accounts: ACCOUNTS });
        if (method === 'DELETE' && (rest.startsWith('bans/') || rest.startsWith('locked-accounts/'))) return answer(true, 200, { status: 'removed' });
        if (method === 'POST' && rest.startsWith('locked-accounts/')) return answer(true, 200, { status: 'locked' });
        if (method === 'POST' && rest === 'integrity/accept') return answer(true, 200, { status: 'accepted' });
    }
    if (method === 'GET' && bare === '/api/security/audit') return answer(true, 200, { items: AUDIT, total: 60 });
    if (method === 'GET' && bare === '/api/security/audit/verify') return answer(true, 200, verifyAnswer);
    if (method === 'GET' && bare === '/api/warehouses') return answer(true, 200, []);
    return answer(false, 404, { detail: 'Not Found' });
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
Omnia.api.delete = (url, body, opts) => call('DELETE', url, body, opts);

const FILES = ['settings_self_defense_labels.js', 'settings_self_defense.js', 'settings_self_defense_lists.js', 'settings_self_defense_audit.js'];
for (const file of FILES) new Function('window', 'document', read('frontend/js/views/' + file))(windowMock, global.document);
const SD = Omnia.selfDefense;
const lastPut = () => requests.filter(r => r.method === 'PUT').pop();
const noPassword = html => assert.ok(!/type\s*=\s*["']password/.test(html), 'never type="password"');
function balanced(html, what) {
    const open = (html.match(/<div\b/g) || []).length;
    const close = (html.match(/<\/div>/g) || []).length;
    assert.strictEqual(open, close, `${what}: every <div> is closed (${open} open, ${close} closed)`);
}

(async () => {
    // ---- the pane: Admins only ----
    assert.ok(SD.labels && SD.view && SD.lists && SD.audit, 'the modules are loaded');
    const pane = Omnia.settings.renderSettingsSelfDefenseTab({ activeTab: 'selfdefense' });
    assert.ok(pane.includes('id="settings-tab-selfdefense"') && pane.includes('settings-tab-pane active') && pane.includes('id="self-defense-root"'));
    balanced(pane, 'the pane');
    admin = false;
    assert.strictEqual(Omnia.settings.renderSettingsSelfDefenseTab({ activeTab: 'selfdefense' }), '', 'Admins only');
    await SD.view.mount(root);
    assert.strictEqual(requests.length, 0, 'nothing is asked for a non-Admin');
    admin = true;

    // ---- every section rendered ----
    await SD.view.mount(root);
    let html = root.innerHTML;
    for (const card of ['login', 'integrity', 'passwords', 'rate_limit', 'traps', 'blocked', 'audit']) {
        assert.ok(html.includes(`id="sd-card-${card}"`), `card ${card}`);
    }
    for (const [section, fields] of Object.entries(SD.labels.FIELDS)) {
        for (const field of fields) {
            const handler = field.kind === 'switch' ? 'setSwitch' : field.kind === 'list' ? 'setList' : 'setNumber';
            assert.ok(html.includes(`Omnia.selfDefense.view.${handler}" data-args="${esc(JSON.stringify([section, field.key, field.kind === 'switch' ? '$checked' : '$value']))}"`), `${section}.${field.key}`);
            assert.ok(html.includes(esc(t(field.label))), `${section}.${field.key} label`);
        }
    }
    assert.strictEqual((html.match(/role="switch" checked/g) || []).length, 10, 'every switch on, as served');
    assert.ok(!html.includes('account_lock_'), 'wrong passwords never lock an account: no automatic lock settings (I6)');
    assert.ok(html.includes(esc(t('self_defense.locked.until_unlocked'))), 'a lock made by hand has no end');
    assert.ok(html.includes('id="sd-lock-username"') && html.includes('Omnia.selfDefense.lists.lockAccount'), 'an admin locks an account by hand');
    assert.ok(html.includes('value="1440"') && html.includes('value="600"') && html.includes('>10.0.0.0/8</textarea>'), 'numbers and networks as served');
    assert.ok(html.includes('sd-badge-changed') && html.includes(esc(t('self_defense.integrity.changed_files', { count: 2 }))), 'integrity: changed, with the files');
    assert.ok(html.includes('Omnia.selfDefense.lists.acceptIntegrity'), 'Accept current files');
    assert.ok(html.includes(esc(t('self_defense.bans.omnia_only'))), 'a ban kept by Omnia says so');
    assert.ok(html.includes('Omnia.selfDefense.lists.unban') && html.includes('Omnia.selfDefense.lists.unlockAccount'), 'unlock buttons');
    assert.ok(html.includes(esc(t('self_defense.event.settings_changed_section', { section: t('self_defense.traps.title') }))), 'settings_changed:<section> named');
    assert.ok(html.includes(esc(t('self_defense.audit.page', { page: 1, pages: 3, total: 60 }))), 'the audit pager');
    assert.ok(!html.includes(EVIL) && html.includes(esc(EVIL)), 'every server value is escaped');
    assert.ok(!html.includes('style='), 'no inline styles');
    assert.ok(!/\son[a-z]+\s*=/.test(html.replace(/onerror=alert\(1\)&gt;/g, '')), 'no inline handlers');
    noPassword(html);
    balanced(html, 'the page');

    // ---- switches send their whole section ----
    await SD.view.setSwitch('traps', 'waf_enabled', false);
    assert.deepStrictEqual(lastPut(), { method: 'PUT', url: BASE + 'traps', body: { waf_enabled: false, canary_block_enabled: true, decoy_ports_enabled: true } });
    assert.strictEqual((root.innerHTML.match(/role="switch" checked/g) || []).length, 9, 'the switch follows the answer');
    await SD.view.setSwitch('traps', 'decoy_ports_enabled', false);
    assert.deepStrictEqual(lastPut().body, { waf_enabled: false, canary_block_enabled: true, decoy_ports_enabled: false }, 'the earlier change stays');
    await SD.view.setSwitch('integrity', 'enabled', false);
    assert.deepStrictEqual(lastPut(), { method: 'PUT', url: BASE + 'integrity', body: { enabled: false, interval_minutes: 60 } }, 'integrity sends its two settings only');
    await SD.view.setSwitch('login', 'new_ip_alert_enabled', false);
    assert.deepStrictEqual(lastPut().body, { ...SECTIONS.login, new_ip_alert_enabled: false }, 'login: the whole section');
    await SD.view.setSwitch('passwords', 'block_username', false);
    assert.deepStrictEqual(lastPut(), { method: 'PUT', url: BASE + 'passwords', body: { ...SECTIONS.passwords, block_username: false } });
    await SD.view.setSwitch('rate_limit', 'enabled', false);
    assert.deepStrictEqual(lastPut(), { method: 'PUT', url: BASE + 'rate-limit', body: { enabled: false, per_minute: 600 } });
    assert.ok(toasts.pop()[0] === t('self_defense.saved', { section: t('self_defense.rate_limit.title') }));

    // ---- numbers and networks ----
    let puts = requests.filter(r => r.method === 'PUT').length;
    SD.view.setNumber('rate_limit', 'per_minute', '30');
    assert.strictEqual(await SD.view.save('rate_limit'), false);
    assert.strictEqual(requests.filter(r => r.method === 'PUT').length, puts, 'out of range: nothing sent');
    assert.deepStrictEqual(toasts.pop(), [t('self_defense.invalid_value', { field: t('self_defense.rate_limit.per_minute'), min: 60, max: 100000 }), 'error']);
    assert.strictEqual(await SD.view.setSwitch('rate_limit', 'enabled', true), false, 'a switch with a bad number in its card is not sent');
    assert.ok(/data-args="[^"]*rate_limit&quot;,&quot;enabled[^"]*"/.test(root.innerHTML) && SD.view.state.drafts.rate_limit.enabled === false, 'and goes back');
    SD.view.setNumber('rate_limit', 'per_minute', '1200');
    await SD.view.save('rate_limit');
    assert.deepStrictEqual(lastPut().body, { enabled: false, per_minute: 1200 });
    SD.view.setList('login', 'trusted_networks', '192.168.10.0/24\n 10.1.0.0/16 , ');
    SD.view.setNumber('login', 'ban_after_failures', '5');
    await SD.view.save('login');
    assert.deepStrictEqual(lastPut().body.trusted_networks, ['192.168.10.0/24', '10.1.0.0/16']);
    assert.strictEqual(lastPut().body.ban_after_failures, 5);
    SD.view.setNumber('passwords', 'min_length', 'twelve');
    assert.strictEqual(await SD.view.save('passwords'), false, 'not a number');
    SD.view.setNumber('passwords', 'min_length', '12');

    // ---- a refusal ----
    nextAnswer = answer(false, 400, { detail: 'invalid_request', code: 'invalid_request', error: 'invalid_request' });
    await SD.view.setSwitch('traps', 'canary_block_enabled', false);
    assert.deepStrictEqual(toasts.pop(), [t('self_defense.error.invalid_request'), 'error']);
    assert.strictEqual(SD.view.state.drafts.traps.canary_block_enabled, true, 'the saved value comes back');
    for (const code of ['invalid_request', 'weak_password', 'rate_limited', 'account_locked', 'ip_banned', 'not_found', 'storage_failed']) {
        assert.notStrictEqual(SD.labels.errorText(code), t('self_defense.error.generic'), `a text for ${code}`);
        assert.ok(`self_defense.error.${code}` in EN, code);
    }
    const reasons = ['too_short', 'few_classes', 'common', 'contains_username', 'too_long'];
    const weak = SD.labels.errorText('weak_password', reasons);
    for (const reason of reasons) assert.ok(weak.includes(t('self_defense.weak_reason.' + reason)), reason);
    assert.strictEqual(SD.labels.errorText('something_new'), t('self_defense.error.generic'));

    // ---- unlock ----
    await SD.lists.unban('203.0.113.9');
    assert.deepStrictEqual(requests.filter(r => r.method === 'DELETE').pop().url, BASE + 'bans/203.0.113.9');
    await SD.lists.unban('fe80::1');
    assert.deepStrictEqual(requests.filter(r => r.method === 'DELETE').pop().url, BASE + 'bans/fe80%3A%3A1');
    await SD.lists.unlockAccount('mario rossi/1');
    assert.deepStrictEqual(requests.filter(r => r.method === 'DELETE').pop().url, BASE + 'locked-accounts/mario%20rossi%2F1');
    assert.ok(toasts.pop()[0] === t('self_defense.locked.removed', { username: 'mario rossi/1' }));

    // ---- accept current files ----
    confirmAnswer = false;
    assert.strictEqual(await SD.lists.acceptIntegrity(), false);
    assert.ok(!requests.some(r => r.method === 'POST'), 'nothing without the confirmation');
    confirmAnswer = true;
    assert.strictEqual(await SD.lists.acceptIntegrity(), true);
    assert.deepStrictEqual(requests.filter(r => r.method === 'POST').pop(), { method: 'POST', url: BASE + 'integrity/accept', body: {} });
    assert.strictEqual(confirmCalls.length, 2);

    // ---- lock by hand ----
    const posts = () => requests.filter(r => r.method === 'POST' && r.url.includes('locked-accounts/'));
    lockField.value = '   ';
    await SD.lists.lockAccount();
    assert.strictEqual(posts().length, 0, 'an empty name sends nothing');
    lockField.value = ' anna/b ';
    await SD.lists.lockAccount();
    assert.strictEqual(posts().pop().url, BASE + 'locked-accounts/anna%2Fb');
    assert.ok(toasts.pop()[0] === t('self_defense.locked.locked', { username: 'anna/b' }));
    nextAnswer = answer(false, 409, { detail: 'already_locked', code: 'already_locked' });
    await SD.lists.lockAccount();
    assert.deepStrictEqual(toasts.pop(), [t('self_defense.error.already_locked'), 'error']);

    // ---- the audit log ----
    await SD.audit.setEvent('login_failed');
    let get = requests.filter(r => r.method === 'GET' && r.url.startsWith('/api/security/audit?')).pop();
    assert.strictEqual(get.url, '/api/security/audit?page=1&per_page=25&event=login_failed');
    await SD.audit.goTo(2);
    get = requests.filter(r => r.method === 'GET' && r.url.startsWith('/api/security/audit?')).pop();
    assert.strictEqual(get.url, '/api/security/audit?page=2&per_page=25&event=login_failed');
    await SD.audit.setEvent('settings_changed:traps');
    assert.ok(requests.pop().url.endsWith('event=settings_changed%3Atraps'));
    await SD.audit.setEvent('<script>');
    assert.strictEqual(requests.pop().url, '/api/security/audit?page=1&per_page=25', 'an unknown event is no filter');
    await SD.audit.verify();
    assert.ok(root.innerHTML.includes(esc(t('self_defense.audit.verify_ok', { count: 60 }))));
    verifyAnswer = { ok: false, checked: 41, broken_at: 42 };
    await SD.audit.verify();
    assert.ok(root.innerHTML.includes(esc(t('self_defense.audit.verify_broken', { id: 42, count: 41 }))) && root.innerHTML.includes('sd-verify-broken'));

    // ---- routes this server does not have ----
    missing = new Set([BASE + 'login', BASE + 'bans', BASE + 'locked-accounts', '/api/security/audit']);
    await SD.view.mount(root);
    html = root.innerHTML;
    const notAvailable = esc(t('self_defense.not_available'));
    assert.strictEqual(html.split(notAvailable).length - 1, 4, 'login, bans, locked accounts and the audit log say "not available"');
    assert.ok(html.includes('data-args="' + esc(JSON.stringify(['traps', 'waf_enabled', '$checked'])) + '"'), 'the other sections still work');
    assert.ok(!html.includes(esc(t('self_defense.load_error'))), 'a missing route is not an error');
    await SD.audit.verify();
    assert.ok(root.innerHTML.split(notAvailable).length - 1 === 5, 'verify too');
    balanced(root.innerHTML, 'the page with missing routes');
    missing = new Set();
    failing = new Set([BASE + 'passwords']);
    await SD.view.mount(root);
    assert.ok(root.innerHTML.includes(esc(t('self_defense.load_error'))) && root.innerHTML.includes('Omnia.selfDefense.view.reload'), 'a failed section offers a retry');

    // ---- the section inside Configurazione › Sicurezza (session 4i) ----
    const content = { innerHTML: '', querySelector: () => null };
    global.API_URL = '';
    global.currentUser = { username: EVIL, role: 'Administrator' };
    windowMock.currentLang = 'en';
    for (const file of ['settings_catalog.js', 'settings_nav.js', 'settings_sections.js', 'mcp_labels.js', 'mcp_settings.js']) {
        new Function('window', 'document', read('frontend/js/views/' + file))(windowMock, global.document);
    }
    new Function('window', 'document', read('frontend/js/views/settings.js') + '\nwindow.__render = renderSettingsView;')(windowMock, global.document);
    const starts = [];
    Omnia.settings.nav.mount = (root, start) => starts.push(start);
    sessionStorage.getItem = () => 'selfdefense';
    sessionStorage.removeItem = () => {};
    await windowMock.__render(content);
    const page = content.innerHTML;
    assert.ok(page.includes('data-cfg-section="selfdefense"') && page.includes(esc(t('config.sec.selfdefense.name'))), 'the section and its title');
    // the section sits in the Security group, like the other admin sections of that group
    const paneOf = id => {
        const at = page.indexOf(`id="${id}"`);
        assert.ok(at > 0, id);
        const before = page.slice(0, at);
        const m = [...before.matchAll(/data-cfg-pane="(\w+)"/g)].pop();
        return m && m[1];
    };
    assert.strictEqual(paneOf('settings-tab-selfdefense'), 'security');
    assert.strictEqual(paneOf('settings-tab-mcp'), 'security');
    assert.strictEqual(paneOf('settings-tab-warehouses'), 'org');
    assert.strictEqual(paneOf('settings-tab-users'), 'org');
    assert.strictEqual(paneOf('email-alerts-settings-card'), 'alerts');
    assert.ok(page.includes('class="settings-tab-pane'), 'the pane keeps its markup');
    assert.deepStrictEqual(starts.pop(), { group: 'security', anchor: 'settings-tab-selfdefense' }, 'the saved tab opens its group');
    admin = false;
    await windowMock.__render(content);
    assert.ok(!content.innerHTML.includes('data-cfg-section="selfdefense"') && !content.innerHTML.includes('settings-tab-selfdefense'), 'no section for a non-Admin');
    assert.ok(!content.innerHTML.includes('data-args="' + esc(JSON.stringify(['security', 'settings-tab-selfdefense'])) + '"'), 'no menu entry for a non-Admin');
    assert.deepStrictEqual(starts.pop(), { group: 'org', anchor: 'settings-tab-warehouses' }, 'a non-Admin falls back to the sites');

    console.log('OK: Autodifesa settings (sections, switches, refusals, missing routes, unlock, integrity, audit, escaping, pane)');
})().catch(err => {
    console.error(err);
    process.exit(1);
});
