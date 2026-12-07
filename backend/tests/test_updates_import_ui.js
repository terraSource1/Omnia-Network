// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia updates, "Import from file" (frontend/js/views/updates_import*.js, session 19g part D): static
// render of Settings → Updates with the routes of parts A–C mocked. Checks: the page opens without any
// new request; the section and its four parts sit inside the Updates card, every part opens (its body
// inside its own container: the whole page must nest, lesson of 19c) and closes again; uploads are
// XMLHttpRequest with a raw octet-stream body and progress; a new version from file is then installed
// through the usual confirm + install route; the rules, each vulnerability list (with the NVD .meta
// first and the "not verified" note) and the packs (list, remove with confirmation, local size cap)
// call their routes; the installation key loads only on request and copies the public key; every
// refusal code of the imports has a text in five languages; every pack, version and key value is
// escaped; no password field, inline handler or inline style.
//
//   node backend/tests/test_updates_import_ui.js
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
    if (!(key in EN)) throw new Error('missing key ' + key);
    return EN[key].replace(/\{(\w+)\}/g, (m, name) => (name in params ? String(params[name]) : m));
};
const tx = (key, params) => escapeHTML(t(key, params));
console.debug = () => {};

// the refusal codes of the imports (session19g-spec.md, parts A–C and "API shapes")
const IMPORT_CODES = ['bad_signature', 'bad_checksum', 'disk_full', 'busy', 'too_large', 'not_newer', 'wrong_platform', 'bad_bundle',
    'pack_entry_not_allowed', 'pack_wrong_installation', 'pack_decrypt_failed'];
const FEEDS = ['kev', 'nvd_modified', 'nvd_year', 'osv_almalinux', 'osv_rocky', 'osv_alpine'];
const PARTS = ['app', 'rules', 'vuln', 'packs'];
const EVIL = '<img src=x onerror=alert(1)>';

// ------------------------------------------------------------------ browser mocks

const timers = [];
global.setTimeout = (fn, ms) => { timers.push({ fn, ms }); return timers.length; };
global.clearTimeout = () => {};
global.document = { getElementById: () => null };

let confirmAnswer = true;
const confirms = [];
const toasts = [];
const clipboard = [];
const windowMock = {
    currentLang: 'en',
    canDo: () => true,
    showConfirmDialog: async opts => { confirms.push(opts); return confirmAnswer; },
    showToast: (msg, type) => toasts.push([msg, type]),
    serverText: () => '',
    localStorage: { getItem: () => null, setItem: () => {}, removeItem: () => {} },
    sessionStorage: { getItem: () => null, setItem: () => {}, removeItem: () => {} },
    location: { reload: () => {} },
};
global.window = windowMock;
Object.defineProperty(global, 'navigator', { value: { clipboard: { writeText: async text => { clipboard.push(text); } } }, configurable: true });

const calls = [];
let answers = {};
let expired = 0;
global.Omnia = {
    api: {
        get: async url => { calls.push(['GET', url]); return answers[`GET ${url}`] || { ok: false, status: 404, data: {} }; },
        post: async (url, body) => { calls.push(['POST', url, body]); return answers[`POST ${url}`] || { ok: true, status: 200, data: {} }; },
        put: async (url, body) => { calls.push(['PUT', url, body]); return { ok: true, status: 200, data: {} }; },
        delete: async url => { calls.push(['DELETE', url]); return answers[`DELETE ${url}`] || { ok: true, status: 200, data: { status: 'removed' } }; },
        raw: async () => ({ ok: true, status: 200 }),
        expireSession: () => { expired += 1; },
    },
};

// XMLHttpRequest: each send() takes the next planned answer; progress at 50 % and 100 %
const xhrs = [];
let xhrPlan = [];
const progressSeen = [];
const stubs = {};
class FakeXHR {
    constructor() {
        this.headers = {};
        this.listeners = {};
        const up = {};
        this.upload = { addEventListener: (type, fn) => { up[type] = fn; } };
        this.uploadListeners = up;
        xhrs.push(this);
    }
    open(method, url) { this.method = method; this.url = url; }
    setRequestHeader(k, v) { this.headers[k] = v; }
    addEventListener(type, fn) { this.listeners[type] = fn; }
    getResponseHeader(name) { return (this.answerHeaders || {})[name] || null; }
    send(body) {
        this.body = body;
        const plan = xhrPlan.length ? xhrPlan.shift() : { status: 200, body: {} };
        return Promise.resolve().then(() => {
            for (const loaded of [50, 100]) {
                if (this.uploadListeners.progress) this.uploadListeners.progress({ lengthComputable: true, loaded, total: 100 });
                progressSeen.push(stubs['#updates-import-progress-text'] ? stubs['#updates-import-progress-text'].textContent : null);
            }
            if (plan.fail) return this.listeners.error();
            this.status = plan.status;
            this.responseText = typeof plan.body === 'string' ? plan.body : JSON.stringify(plan.body);
            this.answerHeaders = plan.headers;
            return this.listeners.load();
        });
    }
}
global.XMLHttpRequest = FakeXHR;

for (const file of ['labels', 'cards', 'panels', 'restart', 'import_panels', 'import', 'badge', 'view']) {
    new Function('window', read(`frontend/js/views/updates_${file}.js`))(windowMock);
}
const U = Omnia.updates;
const I = U.importer;

// ------------------------------------------------------------------ answers and page

function status(extra = {}) {
    return {
        version: '1.1.0', platform: 'linux-x86_64', channel: 'stable', check_enabled: false, rules_auto: true,
        last_check_at: null, last_check_code: '', latest: null, state: 'idle', can_self_update: true, manual_reason: null,
        rules: { version: '2026.10', installed_at: '2026-10-01T10:00:00Z', source: 'bundle', verified: true }, housekeeping: null,
        ...extra,
    };
}
const PACKS = [
    { pack_id: 'acme', version: '2', label: EVIL, installed_at: '2026-11-10T10:00:00Z', contents: ['branding/logo.png', EVIL], encrypted: true },
    { pack_id: `x${EVIL}`, version: EVIL, label: '', installed_at: EVIL, contents: 'nope', encrypted: false },
];
const VULN = { sources: [
    { id: 'kev', manual_import_at: '2026-11-09T08:00:00Z' },
    { id: 'nvd_2023', manual_import_at: 1762000000 },
    { id: 'nvd_2025', manual_import_at: 1762600000 },
    { id: 'osv_rocky', manual_import_at: null },
    { id: EVIL, manual_import_at: '2026-11-09T08:00:00Z' },
] };
function setAnswers(st) {
    answers = {
        'GET /api/updates/status': { ok: true, status: 200, data: st },
        'GET /api/updates/history?limit=20': { ok: true, status: 200, data: { items: [
            { id: 1, kind: 'app', from_version: '1.0.0', to_version: '1.1.0', started_at: '2026-11-08T10:00:00Z', result: 'ok', code: '', source: 'import' },
        ] } },
        'GET /api/updates/housekeeping': { ok: true, status: 200, data: { enabled: true, threat_days: 365, log_days: 90 } },
        'GET /api/updates/packs': { ok: true, status: 200, data: { packs: PACKS } },
        'GET /api/vuln/status': { ok: true, status: 200, data: VULN },
        'GET /api/updates/packs/installation-key': { ok: true, status: 200, data: { public_key: `AAAA${EVIL}`, fingerprint: `ab12${EVIL}` } },
    };
}

function makeRoot() {
    return { innerHTML: '', isConnected: true, querySelector: sel => (stubs[sel] = stubs[sel] || { value: 0, textContent: '' }) };
}
let root = null;
async function mount(st = status()) {
    setAnswers(st);
    root = makeRoot();
    await U.view.mount(root);
    return root.innerHTML;
}
function assertSafe(html, where) {
    assert(!/<img|<script|onerror=alert\(1\)>/.test(html), `${where}: unescaped value`);
    assert(!/type\s*=\s*["']?password/i.test(html), `${where}: no password field`);
    assert(!/<[^>]*\s(on[a-z]+|style)\s*=/.test(html), `${where}: no inline handler or style`);
}

// ---- tag nesting: fails on a closing tag that does not match; returns the ancestors of each id
const VOID = new Set(['input', 'br', 'img', 'hr', 'meta', 'link', 'col', 'source', 'wbr']);
function nesting(html) {
    const stack = [];
    const ancestors = {};
    for (const m of html.matchAll(/<(\/?)([a-zA-Z][\w-]*)([^>]*)>/g)) {
        const [, closing, tag, attrs] = m;
        const name = tag.toLowerCase();
        const id = (/\sid="([^"]+)"/.exec(attrs) || [])[1];
        if (id && !closing) ancestors[id] = stack.map(s => s.id || s.cls);
        if (VOID.has(name)) continue;
        if (closing) {
            const top = stack.pop();
            assert.ok(top && top.tag === name, `</${name}> closes <${top ? top.tag : 'nothing'}> near: ${html.slice(Math.max(0, m.index - 80), m.index + 20)}`);
            continue;
        }
        stack.push({ tag: name, id, cls: (/\sclass="([^"]+)"/.exec(attrs) || [])[1] || '' });
    }
    assert.strictEqual(stack.length, 0, 'every tag is closed: ' + stack.map(s => s.tag).join(','));
    return ancestors;
}
function inside(html, id, ...containers) {
    const chain = nesting(html)[id];
    assert.ok(chain, `#${id} is on the page`);
    for (const c of containers) assert.ok(chain.includes(c), `#${id} is inside ${c} (ancestors: ${chain.join(' > ')})`);
}
const bodyOf = (html, id) => {
    const m = new RegExp(`<div class="updates-import-body" id="updates-import-body-${id}"([^>]*)>`).exec(html);
    assert.ok(m, `body of ${id}`);
    return m[1];
};
const file = (name, size) => ({ name, size });

async function main() {
    console.log('--- TEST 1: the page opens without new requests; the section and its four parts sit inside the Updates card ---');
    calls.length = 0;
    let html = await mount();
    assert.deepStrictEqual(calls.map(c => c[1]).sort(), ['/api/updates/history?limit=20', '/api/updates/housekeeping', '/api/updates/status']);
    assertSafe(html, 'closed');
    inside(html, 'updates-import', 'updates-card');
    for (const id of PARTS) {
        inside(html, `updates-import-body-${id}`, `updates-import-part-${id}`, 'updates-import-parts', 'updates-import', 'updates-card');
        assert(html.includes(`id="updates-import-toggle-${id}" aria-expanded="false"`), `${id} closed at first`);
        assert(/\shidden/.test(bodyOf(html, id)), `${id} body hidden`);
    }
    for (const after of ['updates-hk', 'updates-history']) inside(html, after, 'updates-card');
    assert(html.indexOf('id="updates-rules"') < html.indexOf('id="updates-import"') && html.indexOf('id="updates-import"') < html.indexOf('id="updates-hk"'),
        'between the rules and the cleanup');
    assert(html.includes(tx('updates.history.source_import')), 'history row imported from a file is marked');
    for (const f of ['import_panels', 'import']) assert(read('frontend/app.js').includes(`js/views/updates_${f}.js`), `module ${f} loaded`);
    assert(read('frontend/app.js').indexOf('updates_import.js') < read('frontend/app.js').indexOf('updates_view.js'), 'loaded before the view');
    console.log('✔ Test 1 PASSED');

    console.log('--- TEST 2: every part opens inside its container, loads only what it needs, and closes ---');
    const contentIds = {
        app: ['updates-import-file-app', 'updates-import-go-app'],
        rules: ['updates-import-file-rules', 'updates-import-go-rules'],
        vuln: [...FEEDS.map(f => `updates-import-feed-${f}`), 'updates-import-file-vuln_kev', 'updates-import-file-meta_nvd_modified', 'updates-import-file-meta_nvd_year'],
        packs: ['updates-import-file-pack', 'updates-import-packs-table', 'updates-import-key', 'updates-import-key-show'],
    };
    const loads = { app: [], rules: [], vuln: ['/api/vuln/status'], packs: ['/api/updates/packs'] };
    for (const id of PARTS) {
        calls.length = 0;
        await I.toggle(id);
        html = root.innerHTML;
        assertSafe(html, `open ${id}`);
        assert(html.includes(`id="updates-import-toggle-${id}" aria-expanded="true"`), `${id} open`);
        assert(!/\shidden/.test(bodyOf(html, id)), `${id} body shown`);
        for (const el of contentIds[id]) inside(html, el, `updates-import-body-${id}`, `updates-import-part-${id}`, 'updates-import-parts', 'updates-import', 'updates-card');
        assert.deepStrictEqual(calls.map(c => c[1]), loads[id], `${id}: requests on opening`);
        for (const after of ['updates-hk', 'updates-history']) inside(html, after, 'updates-card');
    }
    for (const id of PARTS) {
        await I.toggle(id);
        assert(root.innerHTML.includes(`id="updates-import-toggle-${id}" aria-expanded="false"`) && /\shidden/.test(bodyOf(root.innerHTML, id)), `${id} closes`);
    }
    calls.length = 0;
    await I.toggle('packs');
    await I.toggle('vuln');
    assert.strictEqual(calls.length, 0, 'opened again: nothing loaded twice');
    await I.toggle(EVIL);
    assert(!root.innerHTML.includes('updates-import-body-<'), 'unknown part ignored');
    console.log('✔ Test 2 PASSED');

    console.log('--- TEST 3: new version from file: raw upload with progress, then the usual install ---');
    html = await mount();
    await I.toggle('app');
    assert(root.innerHTML.includes(tx('updates.import.app.platform', { platform: 'linux-x86_64' })), 'platform shown');
    assert(root.innerHTML.includes('id="updates-import-go-app"') && /id="updates-import-go-app"[^>]*disabled/.test(root.innerHTML), 'no file: Import disabled');
    const pkg = file('omnia-update-1.3.0-linux-x86_64.tar', 30 * 1024 * 1024);
    I.pick('app', { files: [pkg] });
    assert(root.innerHTML.includes(tx('updates.import.chosen', { name: pkg.name, size: '30.0 MB' })), 'chosen file shown');
    assert(!/id="updates-import-go-app"[^>]*disabled/.test(root.innerHTML), 'file chosen: Import enabled');
    xhrs.length = 0;
    progressSeen.length = 0;
    calls.length = 0;
    xhrPlan = [{ status: 200, body: { status: 'ready', version: `1.3.0${EVIL}` } }];
    await I.upload('app');
    assert.strictEqual(xhrs.length, 1, 'one upload');
    assert.deepStrictEqual([xhrs[0].method, xhrs[0].url, xhrs[0].headers['Content-Type']], ['POST', '/api/updates/import', 'application/octet-stream']);
    assert.strictEqual(xhrs[0].body, pkg, 'the file itself is the body (streamed by the browser, no FormData)');
    assert.deepStrictEqual(progressSeen, [t('updates.import.uploading', { percent: 50 }), t('updates.import.checking')], 'progress, then "checking"');
    assert(calls.some(c => c[1] === '/api/updates/status'), 'status loaded again after the import');
    html = root.innerHTML;
    assertSafe(html, 'imported');
    assert(html.includes('id="updates-import-install"') && html.includes(tx('updates.install', { version: `1.3.0${EVIL}` })), 'install button for the imported version');
    inside(html, 'updates-import-install', 'updates-import-body-app', 'updates-import-part-app');
    assert(I.snapshot().files.app === undefined, 'file forgotten after the import');
    calls.length = 0;
    confirmAnswer = false;
    await I.installImported();
    assert(!calls.some(c => c[0] === 'POST'), 'nothing installed without the confirm');
    confirmAnswer = true;
    answers['POST /api/updates/install'] = { ok: true, status: 202, data: { restarting: true } };
    await I.installImported();
    assert.deepStrictEqual(calls.find(c => c[0] === 'POST'), ['POST', '/api/updates/install', { version: `1.3.0${EVIL}` }], 'the usual install route');
    U.restart.stop();
    timers.length = 0;
    html = await mount(status({ can_self_update: false, manual_reason: 'docker' }));
    await I.toggle('app');
    assert(root.innerHTML.includes('id="updates-import-app-manual"') && !root.innerHTML.includes('id="updates-import-file-app"'), 'no import where Omnia cannot replace itself');
    console.log('✔ Test 3 PASSED');

    console.log('--- TEST 4: every refusal of an import is shown in words ---');
    await mount();
    await I.toggle('app');
    for (const code of IMPORT_CODES) {
        I.pick('app', { files: [pkg] });
        toasts.length = 0;
        xhrPlan = [{ status: code === 'too_large' ? 413 : 422, body: { detail: code, code, error: code } }];
        await I.upload('app');
        assert.deepStrictEqual(toasts[0], [EN[U.labels.ERROR[code]], 'error'], `${code} in words`);
        assert(I.snapshot().files.app === pkg, `${code}: the file stays chosen for another try`);
        assert(!I.snapshot().uploading && root.innerHTML.includes('id="updates-import-go-app"'), `${code}: ready again`);
    }
    toasts.length = 0;
    xhrPlan = [{ status: 413, body: 'length limit exceeded' }];
    await I.upload('app');
    assert.deepStrictEqual(toasts[0], [EN['server_msg.updates.error.too_large'], 'error'], 'a 413 without JSON is "too large"');
    toasts.length = 0;
    xhrPlan = [{ fail: true }];
    await I.upload('app');
    assert.deepStrictEqual(toasts[0], [t('updates.import.network_error'), 'error'], 'interrupted upload');
    toasts.length = 0;
    xhrPlan = [{ status: 422, body: { detail: EVIL } }];
    await I.upload('app');
    assert.deepStrictEqual(toasts[0], [t('updates.error.generic'), 'error'], 'unknown refusal: generic text');
    toasts.length = 0;
    xhrPlan = [{ status: 401, body: {}, headers: { 'X-Omnia-Session': 'expired' } }];
    await I.upload('app');
    assert.strictEqual(expired, 1, 'an expired session goes back to the login');
    for (const lang of LANGS) {
        const texts = loadLocale(lang);
        for (const code of IMPORT_CODES) { const key = U.labels.ERROR[code]; assert(texts[key] && texts[key].trim(), `${lang}: ${code}`); }
    }
    for (const code of IMPORT_CODES) assert(/^(server_msg\.updates\.error|updates\.import_error)\./.test(U.labels.ERROR[code] || ""), `label table knows ${code}`);
    console.log('✔ Test 4 PASSED');

    console.log('--- TEST 5: malware rules from file ---');
    await mount();
    await I.toggle('rules');
    const rulesFile = file('omnia-rules-2026.11.tar', 2 * 1024 * 1024);
    I.pick('rules', { files: [rulesFile] });
    xhrs.length = 0;
    calls.length = 0;
    toasts.length = 0;
    xhrPlan = [{ status: 200, body: { status: 'installed', version: '2026.11' } }];
    await I.upload('rules');
    assert.deepStrictEqual([xhrs[0].url, xhrs[0].body], ['/api/updates/rules/import', rulesFile]);
    assert.deepStrictEqual(toasts[0], [t('updates.import.rules.done', { version: '2026.11' }), 'success']);
    assert(calls.some(c => c[1] === '/api/updates/status') && root.innerHTML.includes('id="updates-import-rules-done"'), 'rules panel loaded again, result shown');
    console.log('✔ Test 5 PASSED');

    console.log('--- TEST 6: vulnerability lists: one row per feed, official addresses, .meta first, "not verified" ---');
    await mount();
    await I.toggle('vuln');
    html = root.innerHTML;
    assertSafe(html, 'vuln');
    const year = new Date().getFullYear();
    for (const url of ['https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
        'https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-modified.json.gz', 'https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-modified.meta',
        `https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-${year}.json.gz`, `https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-${year}.meta`,
        'https://storage.googleapis.com/osv-vulnerabilities/AlmaLinux/all.zip', 'https://storage.googleapis.com/osv-vulnerabilities/Rocky%20Linux/all.zip',
        'https://storage.googleapis.com/osv-vulnerabilities/Alpine/all.zip']) {
        assert(html.includes(`<code>${escapeHTML(url)}</code>`), `address ${url}`);
    }
    for (const feed of FEEDS) {
        assert(html.includes(`data-feed="${feed}"`) && html.includes(tx(`updates.import.vuln.feed.${feed}`)), `row ${feed}`);
        assert.strictEqual(html.includes(`id="updates-import-file-meta_${feed}"`), feed.startsWith('nvd_'), `${feed}: .meta picker only for NVD`);
    }
    assert(html.includes(tx('updates.import.vuln.unsigned')), 'unsigned lists explained');
    const feedHtml = id => html.slice(html.indexOf(`id="updates-import-feed-${id}"`), html.indexOf('</h6>', html.indexOf(`id="updates-import-feed-${id}"`)));
    assert(feedHtml('kev').includes(tx('updates.import.vuln.last_manual', { when: U.ui.when('2026-11-09T08:00:00Z') })), 'KEV imported by hand');
    assert(feedHtml('nvd_year').includes(tx('updates.import.vuln.last_manual', { when: U.ui.when(1762600000) })), 'NVD years: the latest import');
    assert(feedHtml('osv_rocky').includes(tx('updates.import.vuln.never_manual')), 'never imported');
    const list = file('nvdcve-2.0-modified.json.gz', 9 * 1024 * 1024);
    const meta = file('nvdcve-2.0-modified.meta', 300);
    I.pick('vuln_nvd_modified', { files: [list] });
    I.pick('meta_nvd_modified', { files: [meta] });
    xhrs.length = 0;
    toasts.length = 0;
    xhrPlan = [{ status: 200, body: { status: 'stored' } }, { status: 200, body: { status: 'imported', feed: 'nvd_modified', records: 1234, verified: true } }];
    await I.upload('vuln_nvd_modified');
    assert.deepStrictEqual(xhrs.map(x => [x.url, x.body]), [['/api/vuln/import/nvd_modified/meta', meta], ['/api/vuln/import/nvd_modified', list]], '.meta first, then the list');
    assert.deepStrictEqual(toasts, [[t('updates.import.vuln.done', { records: 1234 }), 'success']], 'records, verified: no warning');
    assert(root.innerHTML.includes(tx('updates.import.vuln.verified')), 'verified shown');
    I.pick('vuln_nvd_year', { files: [file('nvdcve-2.0-2024.json.gz', 1000)] });
    xhrs.length = 0;
    toasts.length = 0;
    xhrPlan = [{ status: 200, body: { status: 'imported', feed: 'nvd_year', records: 7, verified: false } }];
    await I.upload('vuln_nvd_year');
    assert.deepStrictEqual(xhrs.map(x => x.url), ['/api/vuln/import/nvd_year'], 'no .meta chosen: the list only');
    assert(toasts.some(([m, type]) => m === t('updates.import.vuln.not_verified') && type === 'warning') && root.innerHTML.includes(tx('updates.import.vuln.not_verified')),
        'NVD without .meta: "could not be verified"');
    I.pick('vuln_kev', { files: [file('kev.json', 1000)] });
    xhrs.length = 0;
    toasts.length = 0;
    xhrPlan = [{ status: 200, body: { status: 'imported', feed: 'kev', records: 1400, verified: false } }];
    await I.upload('vuln_kev');
    assert.deepStrictEqual(xhrs.map(x => x.url), ['/api/vuln/import/kev']);
    assert(!toasts.some(([m]) => m === t('updates.import.vuln.not_verified')), 'KEV has no .meta: no "not verified" warning');
    I.pick('meta_nvd_modified', { files: [meta] });
    I.pick('vuln_nvd_modified', { files: [list] });
    xhrs.length = 0;
    toasts.length = 0;
    xhrPlan = [{ status: 400, body: { detail: 'too_large', code: 'too_large', error: 'too_large' } }];
    await I.upload('vuln_nvd_modified');
    assert.strictEqual(xhrs.length, 1, 'a refused .meta stops before the list is sent');
    assert.deepStrictEqual(toasts[0], [EN['server_msg.updates.error.too_large'], 'error']);
    xhrs.length = 0;
    await I.upload(`vuln_${EVIL}`);
    await I.upload('meta_nvd_modified');
    assert.strictEqual(xhrs.length, 0, 'unknown slot or a .meta alone: nothing sent');
    console.log('✔ Test 6 PASSED');

    console.log('--- TEST 7: customisation packs: list, import, local cap, remove with confirmation ---');
    await mount();
    await I.toggle('packs');
    html = root.innerHTML;
    assertSafe(html, 'packs');
    assert(html.includes(escapeHTML(EVIL)) && html.includes('<code>branding/logo.png</code>') && html.includes(tx('updates.import.packs.encrypted')), 'pack shown, escaped');
    xhrs.length = 0;
    toasts.length = 0;
    I.pick('pack', { files: [file('acme.omnia-pack', 10 * 1024 * 1024 + 1)] });
    await I.upload('pack');
    assert.strictEqual(xhrs.length, 0, 'over 10 MiB: refused before sending');
    assert.deepStrictEqual(toasts[0], [EN['server_msg.updates.error.too_large'], 'error']);
    const pack = file('acme.omnia-pack', 200 * 1024);
    I.pick('pack', { files: [pack] });
    calls.length = 0;
    toasts.length = 0;
    xhrPlan = [{ status: 200, body: { status: 'installed', pack_id: 'acme', version: '3', contents: ['branding/theme.json'], encrypted: true } }];
    await I.upload('pack');
    assert.deepStrictEqual([xhrs[0].url, xhrs[0].body, xhrs[0].headers['Content-Type']], ['/api/updates/packs/import', pack, 'application/octet-stream']);
    assert.deepStrictEqual(toasts[0], [t('updates.import.packs.done', { pack: 'acme', version: '3' }), 'success']);
    assert(calls.some(c => c[1] === '/api/updates/packs'), 'list loaded again');
    calls.length = 0;
    confirmAnswer = false;
    await I.removePack(1);
    assert(!calls.some(c => c[0] === 'DELETE'), 'nothing removed without the confirm');
    assert(confirms[confirms.length - 1].title === t('updates.import.packs.confirm_title', { pack: `x${EVIL}` }), 'confirm names the pack');
    await I.removePack(0);
    assert(confirms[confirms.length - 1].detailsHtml.includes('<code>branding/logo.png</code>') && !confirms[confirms.length - 1].detailsHtml.includes('<img'),
        'confirm lists what goes, escaped');
    confirmAnswer = true;
    toasts.length = 0;
    await I.removePack(1);
    assert.deepStrictEqual(calls.find(c => c[0] === 'DELETE'), ['DELETE', `/api/updates/packs/${encodeURIComponent(`x${EVIL}`)}`], 'id encoded in the path');
    assert.deepStrictEqual(toasts[0], [t('updates.import.packs.removed'), 'success']);
    calls.length = 0;
    await I.removePack(99);
    await I.removePack(EVIL);
    assert(!calls.some(c => c[0] === 'DELETE'), 'unknown row: nothing sent');
    await mount();
    answers['GET /api/updates/packs'] = { ok: true, status: 200, data: { packs: [] } };
    await I.toggle('packs');
    assert(root.innerHTML.includes('id="updates-import-packs-empty"'), 'no pack');
    await mount();
    answers['GET /api/updates/packs'] = { ok: false, status: 500, data: {} };
    await I.toggle('packs');
    assert(root.innerHTML.includes(tx('updates.import.packs.load_error')), 'list load error');
    console.log('✔ Test 7 PASSED');

    console.log('--- TEST 8: the installation key: only on request, escaped, copy of the public key ---');
    await mount();
    calls.length = 0;
    await I.toggle('packs');
    assert(!calls.some(c => c[1] === '/api/updates/packs/installation-key'), 'opening the part does not create the key');
    assert(root.innerHTML.includes(tx('updates.import.key.desc')), 'why it is sent to TerraSource');
    await I.loadKey();
    html = root.innerHTML;
    assertSafe(html, 'key');
    inside(html, 'updates-import-key-public', 'updates-import-key', 'updates-import-body-packs');
    assert(/<textarea id="updates-import-key-public"[^>]*readonly/.test(html) && html.includes(escapeHTML(`AAAA${EVIL}`)), 'public key, read-only and escaped');
    assert(html.includes(`<code id="updates-import-key-fingerprint">${escapeHTML(`ab12${EVIL}`)}</code>`), 'fingerprint');
    await I.copyKey();
    assert.deepStrictEqual(clipboard, [`AAAA${EVIL}`], 'copies the public key');
    answers['GET /api/updates/packs/installation-key'] = { ok: true, status: 200, data: { public_key: 7 } };
    await I.loadKey();
    assert(root.innerHTML.includes(tx('updates.import.key.load_error')), 'bad answer: load error');
    console.log('✔ Test 8 PASSED');

    console.log('--- TEST 9: texts in 5 languages, sources without password field, inline handler or style ---');
    const keys = Object.keys(EN).filter(k => k.startsWith('updates.import.'));
    assert(keys.length > 50, 'import texts');
    for (const lang of LANGS) {
        const texts = loadLocale(lang);
        for (const key of keys.concat(['updates.history.source_import'])) assert(texts[key] && texts[key].trim(), `${lang}: ${key}`);
    }
    for (const f of ['import', 'import_panels']) {
        const src = read(`frontend/js/views/updates_${f}.js`);
        assert(!/type\s*=\s*["']?password/i.test(src) && !/\son[a-z]+\s*=/.test(src) && !/style\s*=\s*["']/.test(src), `${f}: no password field, inline handler or style`);
        assert(!/FormData/.test(src), `${f}: raw body, no FormData`);
    }
    const src = read('frontend/js/views/updates_import.js');
    assert(/new XMLHttpRequest\(\)/.test(src) && /xhr\.upload\.addEventListener\('progress'/.test(src) && /application\/octet-stream/.test(src), 'XHR upload with progress');
    console.log('✔ Test 9 PASSED');

    console.log('All Updates import UI tests passed');
}

main().catch(err => {
    console.error(err);
    process.exit(1);
});
