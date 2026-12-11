// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia updates UI (frontend/js/views/updates_*.js, session 19): static render of Settings → "Updates"
// with mocked API answers. Other users get no tab and send no request (every /api/updates/ route is
// Admin only); every version, note, date and history value (data from a downloaded release) is escaped;
// a security release is announced before anything else in its card; the notes follow the user's
// language; every install state and every manual-update reason has its own text; the install asks
// first and then waits for the restart; the writes send exactly the contract keys; the topbar badge
// makes no request; every UpdateError code has a server text in 5 languages; no password field and
// no "automatic install" anywhere.
//
//   node backend/tests/test_updates_ui.js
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
const LANGS = ['en', 'it', 'de', 'fr', 'es'];
const EN = loadLocale('en');
global.t = (key, params = {}) => {
    if (!(key in EN)) return key;
    return EN[key].replace(/\{(\w+)\}/g, (m, name) => (name in params ? String(params[name]) : m));
};
const tx = (key, params) => escapeHTML(t(key, params));

// the fixed codes of the backend skeleton (backend/src/updates/mod.rs)
const ERROR_CODES = [...read('backend/src/updates/mod.rs').matchAll(/Self::\w+ => "(\w+)"/g)].map(m => m[1]);
const MANUAL_REASONS = ['docker', 'windows_service', 'not_writable', 'no_service_manager', 'system_package'];
// refusal codes of the routes beyond UpdateError (backend/src/updates/routes.rs, part A)
const ROUTE_CODES = ['invalid_input', 'backup_failed', 'install_failed', 'storage_error',
    // refusals of the imports from a file (session 19g; covered by test_updates_import_ui.js)
    'not_newer', 'wrong_platform', 'bad_bundle', 'pack_entry_not_allowed', 'pack_wrong_installation', 'pack_decrypt_failed',
    'wrong_year', 'bad_year', 'unknown_feed', 'bad_meta', 'bad_format', 'upload_failed', 'bad_pack', 'pack_entry_invalid'];
// server notices raised in the threat centre: code -> [params, threat type]
const NOTICES = { security_release: [['version'], 'OMNIA_SECURITY_UPDATE'], rolled_back: [['from', 'to'], 'OMNIA_UPDATE_ROLLED_BACK'] };

const EVIL = '<img src=x onerror=alert(1)>';

// ------------------------------------------------------------------ browser mocks

const timers = [];
global.setTimeout = (fn, ms) => { timers.push({ fn, ms }); return timers.length; };
global.clearTimeout = () => {};
async function runTimers() {
    const due = timers.splice(0);
    for (const timer of due) await timer.fn();
}

const storage = () => {
    const data = {};
    return { getItem: k => (k in data ? data[k] : null), setItem: (k, v) => { data[k] = String(v); }, removeItem: k => { delete data[k]; }, data };
};
const badgeEl = { hidden: true, title: '', classes: new Set(), classList: { toggle(name, on) { if (on) badgeEl.classes.add(name); else badgeEl.classes.delete(name); } } };
global.document = { getElementById: id => (id === 'topbar-update-badge' ? badgeEl : null) };

let admin = true;
let confirmAnswer = false;
let confirmOptions = null;
let reloads = 0;
const toasts = [];
const views = [];
const windowMock = {
    currentLang: 'en',
    canDo: level => (level === 'admin' ? admin : true),
    showConfirmDialog: async opts => { confirmOptions = opts; return confirmAnswer; },
    showToast: (msg, type) => toasts.push([msg, type]),
    serverText: () => '',
    localStorage: storage(),
    sessionStorage: storage(),
    location: { reload: () => { reloads += 1; } },
    loadView: (view, title) => views.push([view, title]),
};
global.window = windowMock;

const calls = [];
let answers = {};
let rawUp = [];
global.Omnia = {
    api: {
        get: async url => { calls.push(['GET', url]); return answers[`GET ${url}`] || { ok: false, status: 404, data: {} }; },
        post: async (url, body) => { calls.push(['POST', url, body]); return answers[`POST ${url}`] || { ok: true, status: 200, data: {} }; },
        put: async (url, body) => { calls.push(['PUT', url, body]); return answers[`PUT ${url}`] || { ok: true, status: 200, data: {} }; },
        raw: async url => {
            calls.push(['RAW', url]);
            const up = rawUp.length ? rawUp.shift() : true;
            if (!up) throw new TypeError('Failed to fetch');
            return { ok: true, status: 200 };
        },
    },
};

for (const file of ['labels', 'cards', 'panels', 'restart', 'badge', 'view']) {
    new Function('window', read(`frontend/js/views/updates_${file}.js`))(windowMock);
}
const U = Omnia.updates;

// ------------------------------------------------------------------ answers

const NOTES = { it: 'Note IT', de: 'Hinweise DE', en: `English notes ${EVIL}\nsecond line`, fr: 'Notes FR', es: 'Notas ES' };
function status(extra = {}) {
    return {
        version: '1.1.0', platform: 'linux-x86_64', channel: 'stable', check_enabled: true, rules_auto: true,
        last_check_at: '2026-11-10T09:00:00Z', last_check_code: '',
        latest: { version: '1.2.0', channel: 'stable', published_at: '2026-11-09T09:00:00Z', security: false, notes: NOTES, size: 12 * 1024 * 1024 },
        state: 'idle', can_self_update: true, manual_reason: null,
        rules: { version: '2026.11', installed_at: '2026-11-01T10:00:00Z', source: 'bundle', verified: true },
        housekeeping: null,
        ...extra,
    };
}
const HISTORY = {
    items: [
        { id: 3, kind: 'app', from_version: '1.0.0', to_version: EVIL, started_at: '2026-11-08T10:00:00Z', finished_at: null, result: 'rolled_back', code: '' },
        { id: 2, kind: 'rules', from_version: '', to_version: '2026.11', started_at: '2026-11-01T10:00:00Z', finished_at: null, result: 'failed', code: 'bad_signature' },
        { id: 1, kind: EVIL, from_version: EVIL, to_version: '', started_at: EVIL, finished_at: null, result: EVIL, code: EVIL },
    ],
};
const HK = { enabled: true, threat_days: 365, log_days: 90, last_run_at: '2026-11-08T03:30:00Z', next_run_at: '2026-11-15T03:30:00Z',
    last_report: { threats_deleted: 4, bytes_freed: 3 * 1024 * 1024, vacuum: false, [EVIL]: 7, note: EVIL } };

function setAnswers(st) {
    answers = {
        'GET /api/updates/status': { ok: true, status: 200, data: st },
        'GET /api/updates/history?limit=20': { ok: true, status: 200, data: HISTORY },
        'GET /api/updates/housekeeping': { ok: true, status: 200, data: HK },
    };
}

function makeRoot(elements = {}) {
    return { innerHTML: '', isConnected: true, querySelector: sel => elements[sel] || null };
}
function assertSafe(html, where) {
    assert(!/<img|<script|onerror=alert\(1\)>/.test(html), `${where}: unescaped release data`);
    assert(!/type\s*=\s*["']?password/i.test(html), `${where}: no password field`);
}
async function mounted(st, elements) {
    setAnswers(st);
    const root = makeRoot(elements);
    await U.view.mount(root);
    assertSafe(root.innerHTML, `state ${st.state}`);
    return root;
}

async function main() {
    console.log('--- TEST 1: other users get no tab and send no request ---');
    admin = false;
    calls.length = 0;
    assert.strictEqual(Omnia.settings.renderSettingsUpdatesTab({ activeTab: 'updates' }), '', 'no pane');
    await U.view.mount(makeRoot());
    windowMock.localStorage.setItem('omnia_update_badge', JSON.stringify({ version: '9.9.9', security: true }));
    U.badge.refresh();
    assert.strictEqual(badgeEl.hidden, true, 'no badge for other users');
    assert.strictEqual(calls.length, 0, 'no /api/updates/ request');
    const settings = read('frontend/js/views/settings.js');
    // session 4i: a section of Configurazione › Sistema, drawn for Admins only (catalog level 'admin' hides it in the menu)
    assert(/canManageSystem \? sec\('updates', part\(S\.renderSettingsUpdatesTab, ctx\)\) : ''/.test(settings), 'section for Admins only');
    assert(/\['updates', 'settings-tab-updates', 'admin'\]/.test(read('frontend/js/views/settings_catalog.js')), 'menu entry for Admins only');
    assert(/canManageSystem && Omnia\.updates && Omnia\.updates\.view\) Omnia\.updates\.view\.mount/.test(settings), 'mounted for Admins only');
    assert(/savedTab === 'updates' && !canManageSystem/.test(settings) || /\[[^\]]*'updates'[^\]]*\]\.includes\(savedTab\) && !canManageSystem/.test(settings), 'a stored Updates tab falls back for others');
    for (const f of ['labels', 'cards', 'panels', 'restart', 'badge', 'view']) assert(read('frontend/app.js').includes(`js/views/updates_${f}.js`), `module ${f} loaded`);
    assert(read('frontend/index.html').includes('css/updates.css') && read('frontend/index.html').includes('id="topbar-update-badge"'), 'CSS and badge markup');
    admin = true;
    windowMock.localStorage.removeItem('omnia_update_badge');
    console.log('✔ Test 1 PASSED');

    console.log('--- TEST 2: the Admin view escapes release data, security notice first, notes in the user language ---');
    calls.length = 0;
    assert(Omnia.settings.renderSettingsUpdatesTab({ activeTab: 'updates' }).includes('id="updates-root"'), 'pane for Admins');
    const evilStatus = status({ version: EVIL, platform: EVIL, latest: { version: EVIL, channel: 'beta', published_at: EVIL, security: true, notes: NOTES, size: 'x' } });
    let root = await mounted(evilStatus);
    assert.deepStrictEqual(calls.map(c => c[1]).sort(), ['/api/updates/history?limit=20', '/api/updates/housekeeping', '/api/updates/status']);
    let html = root.innerHTML;
    assert(html.includes('&lt;img'), 'versions escaped');
    assert(html.includes(escapeHTML(NOTES.en)), 'notes as escaped plain text');
    const sec = html.indexOf('updates-security-badge');
    assert(sec > 0 && sec < html.indexOf('id="updates-latest-title"') && sec < html.indexOf('updates-notes'), 'security badge first');
    assert(html.includes(tx('updates.latest.security_text')) && html.includes(tx('updates.latest.channel_beta')), 'security and beta texts');
    assert(html.includes(tx('updates.privacy')), 'privacy line');
    windowMock.currentLang = 'de';
    root = await mounted(status());
    assert(root.innerHTML.includes(NOTES.de) && !root.innerHTML.includes('English notes'), 'German notes for a German user');
    assert(!root.innerHTML.includes('updates-security-badge'), 'no security badge on a normal release');
    windowMock.currentLang = 'pt';
    root = await mounted(status());
    assert(root.innerHTML.includes('English notes'), 'English as fallback');
    windowMock.currentLang = 'en';
    assert(root.innerHTML.includes(tx('updates.latest.size', { size: '12.0 MB' })), 'package size');
    console.log('✔ Test 2 PASSED');

    console.log('--- TEST 3: every install state ---');
    root = await mounted(status());
    assert(root.innerHTML.includes('id="updates-download"') && !root.innerHTML.includes('id="updates-install"'), 'idle: download first');
    root = await mounted(status({ state: 'downloading' }));
    assert(root.innerHTML.includes(tx('updates.state.downloading', { version: '1.2.0' })) && !root.innerHTML.includes('id="updates-download"'), 'downloading');
    root.isConnected = false;
    timers.length = 0;
    root = await mounted(status({ state: 'ready' }));
    assert(root.innerHTML.includes(tx('updates.state.ready', { version: '1.2.0' })) && root.innerHTML.includes('id="updates-install"'), 'ready: install button');
    root = await mounted(status({ state: 'installed' }));
    assert(root.innerHTML.includes(tx('updates.state.installed')) && !root.innerHTML.includes('id="updates-install"'), 'installed: health check banner');
    root = await mounted(status({ state: 'rolled_back', latest: null }));
    const rb = root.innerHTML;
    assert(rb.indexOf('id="updates-rolled-back"') >= 0 && rb.indexOf('id="updates-rolled-back"') < rb.indexOf('updates-overview'), 'rolled back banner on top');
    assert(rb.includes(tx('updates.state.rolled_back_text', { version: '1.1.0' })) && rb.includes('Omnia.updates.view.dismiss'), 'rolled back text and OK');
    calls.length = 0;
    await U.view.dismiss();
    assert(calls.some(c => c[0] === 'POST' && c[1] === '/api/updates/dismiss'), 'OK dismisses');
    root = await mounted(status({ latest: null }));
    assert(root.innerHTML.includes('id="updates-up-to-date"'), 'up to date');
    root = await mounted(status({ latest: null, last_check_at: null }));
    assert(root.innerHTML.includes(tx('updates.last_check_never')) && !root.innerHTML.includes('id="updates-up-to-date"'), 'never checked');
    root = await mounted(status({ last_check_code: 'rate_limited' }));
    assert(root.innerHTML.includes(tx('server_msg.updates.error.rate_limited')), 'last check problem in words');
    // the server stores "ok" after a check that worked: no problem banner
    root = await mounted(status({ last_check_code: 'ok' }));
    assert(!root.innerHTML.includes('updates-banner-warn') && !root.innerHTML.includes(tx('updates.error.unknown', { code: 'ok' })), 'a check that worked is no problem');
    timers.length = 0;
    root = await mounted(status({ state: 'installing' }));
    assert(root.innerHTML.includes('id="updates-restarting"') && U.restart.isRunning(), 'installing: waits for the restart');
    U.restart.stop();
    timers.length = 0;
    console.log('✔ Test 3 PASSED');

    console.log('--- TEST 4: manual update instructions per reason ---');
    for (const reason of MANUAL_REASONS) {
        root = await mounted(status({ can_self_update: false, manual_reason: reason }));
        assert(root.innerHTML.includes(`data-reason="${reason}"`) && root.innerHTML.includes(tx(`updates.manual.${reason}`, { version: '1.2.0' })), `manual ${reason}`);
        assert(!root.innerHTML.includes('id="updates-download"') && !root.innerHTML.includes('id="updates-install"'), `${reason}: no download/install`);
    }
    root = await mounted(status({ can_self_update: false, manual_reason: EVIL }));
    assert(root.innerHTML.includes('data-reason="unknown"') && root.innerHTML.includes(tx('updates.manual.unknown')), 'unknown reason');
    console.log('✔ Test 4 PASSED');

    console.log('--- TEST 5: history, rules and cleanup panels ---');
    root = await mounted(status());
    html = root.innerHTML;
    assert(html.includes(tx('updates.result.rolled_back')) && html.includes(tx('server_msg.updates.error.bad_signature')), 'history labels');
    assert(html.includes(tx('updates.error.unknown', { code: EVIL })), 'unknown code escaped');
    assert(html.includes(tx('updates.rules.source.bundle')) && html.includes(tx('updates.rules.verified_yes')), 'rules source and signature');
    assert(html.includes('id="updates-rules-auto" checked'), 'rules switch');
    assert(html.includes(tx('updates.hk.report.threats_deleted')) && html.includes('3.0 MB') && html.includes(tx('updates.no')), 'cleanup report');
    assert(html.includes('min="90"') && html.includes('min="30"') && html.includes('value="365"'), 'retention fields with minimums');
    calls.length = 0;
    await U.view.setHistoryKind('rules');
    assert(calls.some(c => c[1] === '/api/updates/history?limit=20&kind=rules'), 'history filter');
    await U.view.setHistoryKind(EVIL);
    assert(calls[calls.length - 1][1] === '/api/updates/history?limit=20', 'unknown kind ignored');
    answers['GET /api/updates/history?limit=20'] = { ok: true, status: 200, data: { items: [] } };
    await U.view.setHistoryKind('');
    assert(root.innerHTML.includes(tx('updates.history.empty')), 'empty history');
    setAnswers(status({ rules: { version: null, installed_at: null, source: 'builtin', verified: false } }));
    answers['GET /api/updates/housekeeping'] = { ok: false, status: 500, data: {} };
    root = makeRoot();
    await U.view.mount(root);
    assert(root.innerHTML.includes(tx('updates.rules.source.builtin')) && root.innerHTML.includes(`<strong>${tx('updates.rules.builtin')}</strong>`)
        && !root.innerHTML.includes(tx('updates.rules.verified_no')) && !root.innerHTML.includes(tx('updates.rules.verified_yes')), 'built-in rules: "built-in", never "not verified"');
    assert(root.innerHTML.includes(tx('updates.hk.load_error')), 'cleanup load error');
    setAnswers(status({ rules: { version: '2026.12', installed_at: '2026-12-01T10:00:00Z', source: 'bundle', verified: false } }));
    root = makeRoot();
    await U.view.mount(root);
    assert(root.innerHTML.includes(tx('updates.rules.verified_no')) && root.innerHTML.includes('<strong>2026.12</strong>'), 'unverified bundle says "not verified"');
    console.log('✔ Test 5 PASSED');

    console.log('--- TEST 6: the writes send exactly the contract keys ---');
    root = await mounted(status());
    calls.length = 0;
    answers['PUT /api/updates/settings'] = { ok: true, status: 200, data: status({ channel: 'beta' }) };
    await U.view.setChannel('beta');
    await U.view.setCheckEnabled(false);
    await U.view.setRulesAuto(false);
    await U.view.setChannel(EVIL);
    const puts = calls.filter(c => c[0] === 'PUT');
    assert.strictEqual(puts.length, 3, 'an unknown channel is not sent');
    for (const c of puts) assert.deepStrictEqual(Object.keys(c[2]).sort(), ['channel', 'check_enabled', 'rules_auto']);
    assert.strictEqual(puts[0][2].channel, 'beta');
    assert.strictEqual(puts[1][2].check_enabled, false);
    assert.strictEqual(puts[2][2].rules_auto, false);
    const inputs = days => ({
        '#updates-hk-threat-days': { value: String(days[0]) }, '#updates-hk-log-days': { value: String(days[1]) }, '#updates-hk-enabled': { checked: true },
    });
    for (const bad of [[89, 90], [365, 29], ['1e3', 90], ['', 90], [365, '30.5']]) {
        root = await mounted(status(), inputs(bad));
        calls.length = 0;
        toasts.length = 0;
        await U.view.saveHousekeeping();
        assert(!calls.some(c => c[0] === 'PUT'), `refused ${bad}`);
        assert(toasts.length && toasts[0][1] === 'error', 'minimum explained');
    }
    root = await mounted(status(), inputs([180, 30]));
    calls.length = 0;
    await U.view.saveHousekeeping();
    assert.deepStrictEqual(calls.find(c => c[0] === 'PUT'), ['PUT', '/api/updates/housekeeping', { enabled: true, threat_days: 180, log_days: 30 }]);
    calls.length = 0;
    await U.view.runHousekeeping();
    assert(calls.some(c => c[0] === 'POST' && c[1] === '/api/updates/housekeeping/run'), 'run now');
    timers.length = 0;
    console.log('✔ Test 6 PASSED');

    console.log('--- TEST 7: check, download, refusals ---');
    root = await mounted(status({ latest: null }));
    answers['POST /api/updates/check'] = { ok: true, status: 200, data: status({ latest: { ...status().latest, security: true } }) };
    toasts.length = 0;
    await U.view.checkNow();
    assert(toasts.some(([m]) => m === t('updates.toast.check_new', { version: '1.2.0' })), 'new version toast');
    assert(root.innerHTML.includes('updates-security-badge'), 'card shown after the check');
    answers['POST /api/updates/check'] = { ok: true, status: 200, data: status({ last_check_code: 'ok' }) };
    toasts.length = 0;
    await U.view.checkNow();
    assert(toasts.some(([m]) => m === t('updates.toast.check_new', { version: '1.2.0' })) && !toasts.some(([, type]) => type === 'error'), 'a check that worked ("ok") shows the new version');
    answers['POST /api/updates/check'] = { ok: true, status: 200, data: status({ last_check_code: 'ok', latest: null }) };
    toasts.length = 0;
    await U.view.checkNow();
    assert(toasts.some(([m]) => m === t('updates.up_to_date')) && !toasts.some(([, type]) => type === 'error'), 'a check that worked ("ok") and found nothing: up to date');
    answers['POST /api/updates/check'] = { ok: false, status: 409, data: { detail: 'busy', msg: { code: 'updates.error.busy' } } };
    toasts.length = 0;
    await U.view.checkNow();
    assert.deepStrictEqual(toasts[0], [EN['server_msg.updates.error.busy'], 'error'], 'busy refusal in words');
    root = await mounted(status());
    calls.length = 0;
    answers['POST /api/updates/download'] = { ok: true, status: 202, data: { started: true } };
    await U.view.download();
    assert.deepStrictEqual(calls.find(c => c[0] === 'POST'), ['POST', '/api/updates/download', { version: '1.2.0' }]);
    assert(root.innerHTML.includes(tx('updates.state.downloading', { version: '1.2.0' })), 'downloading after the click');
    setAnswers(status({ state: 'ready' }));
    toasts.length = 0;
    await runTimers();
    assert(root.innerHTML.includes('id="updates-install"') && toasts.some(([m]) => m === t('updates.toast.ready', { version: '1.2.0' })), 'ready after polling');
    console.log('✔ Test 7 PASSED');

    console.log('--- TEST 8: install asks first, then waits for the restart and reloads ---');
    root = await mounted(status({ state: 'ready' }));
    calls.length = 0;
    confirmAnswer = false;
    await U.view.install();
    assert(!calls.some(c => c[0] === 'POST'), 'nothing sent without the confirm');
    for (const key of ['updates.confirm.backup', 'updates.confirm.restart', 'updates.confirm.rollback']) {
        assert(confirmOptions.detailsHtml.includes(tx(key)), `confirm explains ${key}`);
    }
    assert.strictEqual(confirmOptions.message, t('updates.confirm.message', { from: '1.1.0', to: '1.2.0' }));
    answers['POST /api/updates/install'] = { ok: false, status: 422,
        data: { detail: 'manual_update_needed', reason: 'system_package', msg: { code: 'updates.error.manual_update_needed', params: { reason: 'system_package' } } } };
    confirmAnswer = true;
    toasts.length = 0;
    await U.view.install();
    assert.deepStrictEqual(toasts[0], [EN['server_msg.updates.error.manual_update_needed'], 'error'], '422 in words');
    assert(root.innerHTML.includes('data-reason="system_package"') && root.innerHTML.includes(tx('updates.manual.system_package', { version: '1.2.0' })),
        'manual steps from the reason of a 422');
    root = await mounted(status({ state: 'ready' }));
    answers['POST /api/updates/install'] = { ok: false, status: 500, data: { detail: 'backup_failed', msg: {} } };
    toasts.length = 0;
    await U.view.install();
    assert.deepStrictEqual(toasts[0], [EN['server_msg.updates.error.backup_failed'], 'error'], 'failed backup in words');
    assert(root.innerHTML.includes('id="updates-install"'), 'still ready after a refused install');
    root = await mounted(status({ state: 'ready' }));
    answers['POST /api/updates/install'] = { ok: true, status: 202, data: { restarting: true } };
    windowMock.localStorage.setItem('omnia_update_badge', JSON.stringify({ version: '1.2.0', security: false }));
    calls.length = 0;
    timers.length = 0;
    await U.view.install();
    assert.deepStrictEqual(calls.find(c => c[0] === 'POST'), ['POST', '/api/updates/install', { version: '1.2.0' }]);
    assert(root.innerHTML.includes('id="updates-restarting"') && !root.innerHTML.includes('id="updates-history"'), 'restart box only');
    calls.length = 0;
    root = makeRoot();
    await U.view.mount(root);
    assert(root.innerHTML.includes('id="updates-restarting"') && U.restart.isRunning() && !calls.length, 'Settings drawn again: still waiting, no request');
    rawUp = [true];
    await runTimers();
    assert.strictEqual(reloads, 0, 'the old process answering at once does not count');
    rawUp = [false, true];
    await runTimers();
    assert.strictEqual(reloads, 0, 'still down');
    await runTimers();
    assert.strictEqual(reloads, 1, 'reloaded once the server is back');
    assert(calls.filter(c => c[0] === 'RAW').every(c => c[1] === '/api/status'), 'polls /api/status only');
    assert.strictEqual(windowMock.localStorage.getItem('omnia_update_badge'), null, 'badge forgotten after the install');
    timers.length = 0;
    console.log('✔ Test 8 PASSED');

    console.log('--- TEST 9: the topbar badge uses only what the page loaded ---');
    calls.length = 0;
    U.badge.remember(status({ latest: { ...status().latest, version: EVIL, security: true } }));
    assert.strictEqual(badgeEl.hidden, false, 'shown for a newer version');
    assert(badgeEl.classes.has('topbar-update-badge-security'), 'security in red');
    assert.strictEqual(badgeEl.title, t('updates.badge.security_hint', { version: EVIL }), 'title is a text attribute, not HTML');
    U.badge.remember(status({ latest: null }));
    assert.strictEqual(badgeEl.hidden, true, 'hidden when up to date');
    U.badge.remember(status({ latest: { ...status().latest, version: '1.1.0' } }));
    assert.strictEqual(badgeEl.hidden, true, 'hidden when the latest is the running version');
    U.badge.open();
    assert.strictEqual(windowMock.sessionStorage.getItem('omnia_settings_active_tab'), 'updates');
    assert.strictEqual(views[views.length - 1][0], 'settings', 'opens Settings → Updates');
    assert.strictEqual(calls.length, 0, 'no request of its own');
    assert(!/setInterval|Omnia\.api/.test(read('frontend/js/views/updates_badge.js')), 'no polling in the badge');
    console.log('✔ Test 9 PASSED');

    console.log('--- TEST 10: server texts in 5 languages, plain words, no password field ---');
    assert.strictEqual(ERROR_CODES.length, 14, 'UpdateError codes read from mod.rs');
    assert.deepStrictEqual(Object.keys(U.labels.ERROR).sort(), ERROR_CODES.concat(ROUTE_CODES).sort(), 'every UpdateError and route code has a text');
    assert.deepStrictEqual(Object.keys(U.labels.MANUAL).sort(), MANUAL_REASONS.slice().sort(), 'every manual reason has steps');
    for (const lang of LANGS) {
        const texts = loadLocale(lang);
        for (const code of ERROR_CODES.concat(ROUTE_CODES)) { const key = U.labels.ERROR[code]; assert(texts[key] && texts[key].trim(), `${lang}: ${code}`); }
        for (const [code, [params, type]] of Object.entries(NOTICES)) {
            const text = texts[`server_msg.updates.notice.${code}`];
            assert(text && text.trim(), `${lang}: notice ${code}`);
            assert.deepStrictEqual([...text.matchAll(/\{(\w+)\}/g)].map(m => m[1]).sort(), params.slice().sort(), `${lang}: notice ${code} placeholders`);
            // threat title key as navigation_threats.js builds it: threat_title_<type lowercased>
            assert(texts[`threat_title_${type.toLowerCase()}`], `${lang}: threat title ${type}`);
        }
        for (const reason of MANUAL_REASONS) assert(texts[`updates.manual.${reason}`], `${lang}: manual ${reason}`);
        for (const [key, text] of Object.entries(texts)) {
            if (!key.startsWith('updates.') && !key.startsWith('server_msg.updates.')) continue;
            assert(!/automatic install|auto-install|installazione automatica|automatische installation|installation automatique|instalación automática/i.test(text), `${lang}: ${key} never says automatic install`);
        }
    }
    for (const f of ['labels', 'cards', 'panels', 'restart', 'badge', 'view']) {
        const src = read(`frontend/js/views/updates_${f}.js`);
        assert(!/type\s*=\s*["']?password/i.test(src) && !/\son[a-z]+\s*=/.test(src) && !/style\s*=\s*["']/.test(src), `${f}: no password field, inline handler or style`);
    }
    console.log('✔ Test 10 PASSED');

    console.log('All Updates UI tests passed');
}

main().catch(err => {
    console.error(err);
    process.exit(1);
});
