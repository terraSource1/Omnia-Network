// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Network configurations UI (frontend/js/views/netconfig_*.js, session 4e) with mocked API answers:
// other users see no control and send no request, the menu entry is for Admins only; the device list
// shows the four states (ok / failing with its error / host key to accept / never run) with every
// device value escaped; the form's secret is a masked text field (never a password input), empty when
// editing and left out of the body when empty; the host key step shows type and fingerprint and accepts
// only after the admin ticks the comparison; a configuration line written by a hostile device reaches
// the page only as textContent (diff and full view), long texts are drawn in chunks; the texts exist in
// the 5 languages with the same placeholders.
//
//   node backend/tests/test_netconfig_ui.js
const assert = require('assert');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');
const read = rel => fs.readFileSync(path.join(ROOT, rel), 'utf8');
const LANGS = ['it', 'en', 'de', 'fr', 'es'];
const FILES = ['view', 'form', 'history'];

new Function('window', read('frontend/js/core.js').match(/window\.escapeHTML = function[\s\S]*?\n\};/)[0])(global);

function loadLocale(lang) {
    const host = {};
    new Function('window', read(`frontend/js/locales/${lang}.js`))(host);
    return host.omniaLocales[lang];
}
const LOCALES = Object.fromEntries(LANGS.map(lang => [lang, loadLocale(lang)]));
const EN = LOCALES.en;
global.t = (key, params = {}) => {
    if (!(key in EN)) return key;
    return EN[key].replace(/\{(\w+)\}/g, (m, name) => (name in params ? String(params[name]) : m));
};
global.tOpt = () => '';

// ---------------------------------------------------------------- a tiny DOM for the textContent nodes

class FakeNode {
    constructor(tag) {
        this.tagName = tag;
        this.children = [];
        this.className = '';
        this.hidden = false;
        this.listeners = {};
        this.parentNode = null;
        this.ownText = '';
    }
    // config text must never be parsed as HTML
    set innerHTML(v) { throw new Error(`innerHTML set on a <${this.tagName}> config node: ${v}`); }
    get innerHTML() { return ''; }
    set textContent(v) { this.ownText = String(v); this.children = []; }
    get textContent() { return this.children.length ? this.children.map(c => c.textContent).join('') : this.ownText; }
    appendChild(child) {
        if (child.isFragment) {
            child.children.forEach(c => this.appendChild(c));
            child.children = [];
            return child;
        }
        child.parentNode = this;
        this.children.push(child);
        return child;
    }
    replaceChildren() { this.children = []; }
    remove() { if (this.parentNode) this.parentNode.children = this.parentNode.children.filter(c => c !== this); }
    addEventListener(event, fn) { this.listeners[event] = fn; }
    click() { if (this.listeners.click) this.listeners.click(); }
}
function allNodes(node) {
    return [node, ...(node.children || []).flatMap(allNodes)];
}
const downloads = [];
global.document = {
    createElement: tag => new FakeNode(tag),
    createTextNode: text => ({ textContent: String(text), nodeType: 3 }),
    createDocumentFragment: () => Object.assign(new FakeNode('#fragment'), { isFragment: true }),
    body: { appendChild: link => { if (link.tagName === 'a') downloads.push(link); } },
};
global.URL = { createObjectURL: () => 'blob:x', revokeObjectURL: () => {} };

// ---------------------------------------------------------------- mocks

const EVIL = '<img src=x onerror=alert(1)>';
const PASSWORD = 'S3cret pass ';
let admin = true;
let confirmAnswer = false;
const confirms = [];
const toasts = [];
const windowMock = {
    currentLang: 'en',
    escapeHTML: global.escapeHTML,
    canDo: level => (level === 'admin' ? admin : true),
    showConfirmDialog: async opts => { confirms.push(opts); return confirmAnswer; },
    showToast: (msg, type) => toasts.push([msg, type]),
    serverText: () => '',
};
global.window = windowMock;

const DEVICES = [
    { id: 1, asset_id: null, name: EVIL, address: '10.0.0.1', port: 22, username: 'omnia-ro', auth: 'key', has_secret: true, profile: 'cisco_ios',
        legacy_algorithms: false, enabled: true, host_key_accepted: true, last_status: 'ok', last_error: null, last_run_at: 1762600000, versions_count: 3, last_change_at: 1762500000 },
    { id: 2, asset_id: 7, name: 'core-sw', address: EVIL, port: 2222, username: EVIL, auth: 'password', has_secret: true, profile: EVIL,
        legacy_algorithms: true, enabled: false, host_key_accepted: true, last_status: 'error', last_error: EVIL, last_run_at: 1762600000, versions_count: 1, last_change_at: null },
    { id: 3, asset_id: null, name: 'new-fw', address: '10.0.0.3', port: 22, username: 'ro', auth: 'key', has_secret: false, profile: 'cisco_asa',
        legacy_algorithms: false, enabled: true, host_key_accepted: false, last_status: null, last_error: null, last_run_at: null, versions_count: 0, last_change_at: null },
    { id: 4, asset_id: null, name: 'edge', address: 'edge.example.test', port: 22, username: 'ro', auth: 'key', has_secret: true, profile: 'mikrotik',
        legacy_algorithms: false, enabled: true, host_key_accepted: true, last_status: null, last_error: null, last_run_at: null, versions_count: 0, last_change_at: null },
];
const VERSIONS = [
    { id: 11, taken_at: 1762300000, sha256: 'a'.repeat(64), size: 900, lines_added: 0, lines_removed: 0 },
    { id: 13, taken_at: 1762500000, sha256: EVIL, size: 4096, lines_added: 2, lines_removed: 1 },
    { id: 12, taken_at: 1762400000, sha256: 'b'.repeat(64), size: 950, lines_added: 1, lines_removed: 1 },
];
const UNIFIED = [
    '--- a/running-config', '+++ b/running-config',
    '@@ -10,3 +10,4 @@',
    ' interface GigabitEthernet0/1',
    `- description ${EVIL}`,
    `+ description </span><script>alert(1)</script>`,
    '+ switchport access vlan 20',
    ' !',
    '\\ No newline at end of file', ''
].join('\n');

let answers = {};
let writeAnswers = {};
const calls = [];
function reset() {
    answers = {
        '/api/netconfig/devices': { ok: true, status: 200, data: DEVICES },
        '/api/netconfig/settings': { ok: true, status: 200, data: { hour: 2, enabled: true } },
        '/api/netconfig/devices/1/versions': { ok: true, status: 200, data: VERSIONS },
        '/api/netconfig/versions/13': { ok: true, status: 200, data: { id: 13, device_id: 1, taken_at: 1762500000, content: `hostname sw1\n description ${EVIL}\nend` } },
        '/api/netconfig/versions/13/diff?against=previous': { ok: true, status: 200, data: { from: 12, to: 13, unified: UNIFIED, added: 2, removed: 1 } },
        '/api/netconfig/versions/13/diff?against=11': { ok: true, status: 200, data: { from: { id: 11, taken_at: 1762300000 }, to: 13, unified: '', added: 0, removed: 0 } },
    };
    writeAnswers = {};
    calls.length = 0;
    toasts.length = 0;
}
reset();
const write = (method, url, body) => {
    calls.push([method, url, body]);
    return writeAnswers[`${method} ${url}`] || { ok: true, status: 200, data: {} };
};
global.Omnia = {
    api: {
        get: async url => { calls.push(['GET', url]); return answers[url] || { ok: false, status: 404, data: {} }; },
        post: async (url, body) => write('POST', url, body),
        put: async (url, body) => write('PUT', url, body),
        delete: async url => write('DELETE', url),
        raw: async url => { calls.push(['RAW', url]); return { ok: true, status: 200, blob: async () => 'config' }; },
    },
};

for (const file of FILES) new Function('window', read(`frontend/js/views/netconfig_${file}.js`))(windowMock);
const NC = Omnia.netconfig;
const tick = () => new Promise(resolve => setImmediate(resolve));

// a slot whose #nc-* sub-elements are fake slots created on first use, or the given elements
function makeSlot(elements) {
    const children = {};
    return {
        innerHTML: '',
        hidden: false,
        textContent: '',
        children,
        querySelector: sel => elements[sel] || children[sel] || (sel.startsWith('#nc-') ? (children[sel] = makeSlot(elements)) : null),
    };
}
function allHtml(slot) {
    return [slot.innerHTML, ...Object.values(slot.children || {}).map(c => (c instanceof FakeNode ? '' : allHtml(c)))].join('\n');
}
function assertSafe(html, where) {
    assert(!/<img|<script|onerror=alert\(1\)>/.test(html), `${where}: unescaped device data`);
    assert(!/type\s*=\s*["']?password/i.test(html), `${where}: no password field`);
}
function inputs(values) {
    const elements = { '#nc-form-error': { textContent: '', hidden: true }, '#nc-hist-output': new FakeNode('div') };
    for (const [key, value] of Object.entries(values)) {
        elements[`#nc-f-${key}`] = typeof value === 'boolean' ? { checked: value } : { value };
    }
    return elements;
}
async function mountPage(values = {}) {
    const elements = inputs(values);
    const root = makeSlot(elements);
    await NC.view.render(root);
    await tick();
    return { root, elements };
}

async function main() {
    console.log('--- TEST 1: other users see an explanation, no menu entry and send no request ---');
    admin = false;
    reset();
    const denied = makeSlot({});
    await NC.view.render(denied);
    assert(denied.innerHTML.includes(escapeHTML(EN['netconfig.admin_only'])), 'admin only text');
    NC.form.open();
    await NC.form.save();
    await NC.view.backupNow(1);
    await NC.history.open(1);
    await NC.form.checkHostKey(1);
    assert.strictEqual(calls.length, 0, 'no /api/netconfig/ request');

    new Function(read('frontend/js/navigation.js'))();
    const entry = () => Omnia.nav.menuItems().find(item => item.key === 'configurazioni-rete');
    assert(entry(), 'menu entry exists');
    assert.strictEqual(entry().visible, false, 'hidden below Admin');
    admin = true;
    assert.strictEqual(entry().visible, true, 'shown to Admins');
    assert.strictEqual(entry().action, 'configurazioni-rete');
    const router = read('frontend/js/router.js');
    assert(router.includes("view === 'configurazioni-rete'"), 'router opens the view');
    const openList = router.match(/const openFleetViews = \[([\s\S]*?)\];/)[1];
    assert(!openList.includes('configurazioni-rete') && !openList.includes('network-configs'), 'the router keeps the view at Admin level');
    const app = read('frontend/app.js');
    FILES.forEach(f => assert(app.includes(`js/views/netconfig_${f}.js`), `app.js loads netconfig_${f}.js`));
    assert(read('frontend/index.html').includes('css/netconfig.css'), 'stylesheet linked');
    assert(read('backend/src/user_menu.rs').includes('"configurazioni-rete"'), 'menu key in MENU_KEYS');
    console.log('✔ Test 1 PASSED');

    console.log('--- TEST 2: the device list shows the four states and escapes every value ---');
    reset();
    const { root } = await mountPage();
    assert.deepStrictEqual(calls.map(c => c[1]).sort(), ['/api/netconfig/devices', '/api/netconfig/settings']);
    const html = allHtml(root);
    assertSafe(html, 'device list');
    assert(html.includes('&lt;img'), 'device values shown escaped');
    for (const key of ['ok', 'failing', 'hostkey', 'never', 'paused']) {
        assert(html.includes(`>${escapeHTML(EN[`netconfig.status.${key}`])}<`), `status ${key} shown`);
    }
    assert(html.includes('nc-error-text">&lt;img'), 'failing device shows its error, escaped');
    assert(html.includes('Omnia.netconfig.form.checkHostKey') && html.includes(escapeHTML(JSON.stringify([3]))), 'host key action for device 3');
    assert(html.includes(escapeHTML(EN['netconfig.read_only_notice'])), 'the page says Omnia only reads');
    assert(html.includes(escapeHTML(EN['netconfig.profile.cisco_ios'])), 'profile name');
    assert(html.includes('<option value="2" selected>'), 'settings hour shown');
    assert(!html.includes(PASSWORD), 'no secret on the page');
    console.log('✔ Test 2 PASSED');

    console.log('--- TEST 3: backup now, delete with confirmation, settings ---');
    reset();
    await NC.view.backupNow(1);
    assert.deepStrictEqual(calls[0], ['POST', '/api/netconfig/devices/1/backup-now', {}]);
    assert(toasts.some(([m]) => m === EN['netconfig.toast.backup_done']), 'backup toast');
    reset();
    writeAnswers['POST /api/netconfig/devices/1/backup-now'] = { ok: false, status: 409, data: { detail: 'backup_running' } };
    await NC.view.backupNow(1);
    assert(toasts.some(([m, type]) => m.startsWith(EN['netconfig.toast.backup_running']) && type === 'warning'), '409 explained');
    reset();
    confirmAnswer = false;
    await NC.view.remove(1);
    assert(!calls.some(c => c[0] === 'DELETE'), 'no delete without confirmation');
    assert(/history/i.test(confirms[confirms.length - 1].message), 'the confirmation says the history is deleted too');
    confirmAnswer = true;
    await NC.view.remove(1);
    assert(calls.some(c => c[0] === 'DELETE' && c[1] === '/api/netconfig/devices/1'), 'delete after confirmation');
    reset();
    const page = await mountPage({});
    page.elements['#nc-set-hour'] = { value: '3' };
    page.elements['#nc-set-enabled'] = { checked: false };
    await NC.view.saveSettings();
    assert.deepStrictEqual(calls.filter(c => c[0] === 'PUT'), [['PUT', '/api/netconfig/settings', { hour: 3, enabled: false }]]);
    console.log('✔ Test 3 PASSED');

    console.log('--- TEST 4: the form: masked secret field, secret left out when empty ---');
    reset();
    let p = await mountPage({ name: 'sw-new', address: '192.0.2.10', port: '22', username: 'omnia-ro', profile: 'cisco_ios',
        asset_id: '', password: '', private_key: '', legacy_algorithms: false, enabled: true });
    NC.form.open();
    let formHtml = allHtml(p.root);
    assertSafe(formHtml, 'add form');
    assert(/<input type="text" id="nc-f-password" class="omnia-secret" autocomplete="off" spellcheck="false">/.test(formHtml), 'password: masked text input');
    assert(/<textarea id="nc-f-private_key" class="omnia-secret[^"]*" autocomplete="off" spellcheck="false"/.test(formHtml), 'private key: masked textarea');
    assert(formHtml.includes(escapeHTML(EN['netconfig.form.auth_key_help'])) && formHtml.includes(escapeHTML(EN['netconfig.form.auth_password_help'])), 'key vs password explained');
    assert(formHtml.includes(escapeHTML(EN['netconfig.form.pubkey_missing'])), 'no public key exposed: says so');
    NC.form.setAuth('password');
    const formSlot = p.root.children['#nc-form-slot'].children;
    assert.strictEqual(formSlot['#nc-f-help-password'].hidden, false, 'password help shown');
    assert.strictEqual(formSlot['#nc-f-help-key'].hidden, true, 'key help hidden');
    assert.strictEqual(formSlot['#nc-f-key-row'].hidden, true, 'private key field hidden');
    let result = NC.form.collect();
    assert(result.error && result.error.includes(EN['netconfig.form.password']), 'a new password device needs its password');
    p.elements['#nc-f-password'].value = PASSWORD;
    result = NC.form.collect();
    assert.deepStrictEqual(result.body, { name: 'sw-new', address: '192.0.2.10', port: 22, username: 'omnia-ro', auth: 'password', profile: 'cisco_ios',
        legacy_algorithms: false, enabled: true, asset_id: null, secret: PASSWORD }, 'add body, password not trimmed');
    p.elements['#nc-f-port'].value = '70000';
    assert(NC.form.collect().error === EN['netconfig.form.bad_port'], 'bad port refused');
    p.elements['#nc-f-port'].value = '22';
    p.elements['#nc-f-address'].value = 'a b';
    assert(NC.form.collect().error === EN['netconfig.form.bad_address'], 'bad address refused');
    assert(!NC.form.collect().error.includes(PASSWORD), 'an error never echoes the secret');

    // edit: secret empty = keep
    reset();
    p = await mountPage({ name: 'core-sw', address: '10.0.0.2', port: '2222', username: 'ro', profile: 'hp_procurve',
        asset_id: '7', password: '', private_key: '', legacy_algorithms: true, enabled: false });
    NC.form.open(2);
    formHtml = allHtml(p.root);
    assertSafe(formHtml, 'edit form');
    assert(formHtml.includes(`placeholder="${escapeHTML(EN['netconfig.form.keep_secret'])}"`), 'leave empty to keep it');
    assert(!/id="nc-f-password"[^>]*value=/.test(formHtml), 'secret never prefilled');
    assert(/id="nc-f-auth-password" value="password" checked/.test(formHtml), 'saved auth method selected');
    await NC.form.save();
    const put = calls.find(c => c[0] === 'PUT');
    assert(put && put[1] === '/api/netconfig/devices/2', 'PUT to the device');
    assert(!('secret' in put[2]), 'empty secret left out');
    assert.deepStrictEqual(put[2], { name: 'core-sw', address: '10.0.0.2', port: 2222, username: 'ro', auth: 'password', profile: 'hp_procurve',
        legacy_algorithms: true, enabled: false, asset_id: 7 });
    // switching an existing password device to key auth needs a key (no Omnia public key exposed)
    reset();
    p = await mountPage({ name: 'core-sw', address: '10.0.0.2', port: '22', username: 'ro', profile: 'cisco_ios', asset_id: '', password: '', private_key: '' });
    NC.form.open(2);
    NC.form.setAuth('key');
    assert(NC.form.collect().error, 'key auth without a key and without Omnia key: refused');
    // with an Omnia public key exposed by the server, key auth needs no pasted key and shows the key
    answers['/api/netconfig/settings'] = { ok: true, status: 200, data: { hour: 2, enabled: true, public_key: `ssh-ed25519 AAAA ${EVIL}` } };
    p = await mountPage({ name: 'x', address: '10.0.0.9', port: '22', username: 'ro', profile: 'cisco_ios', asset_id: '', password: '', private_key: '' });
    NC.form.open();
    formHtml = allHtml(p.root);
    assertSafe(formHtml, 'public key');
    assert(formHtml.includes('ssh-ed25519 AAAA &lt;img'), 'Omnia public key shown escaped');
    assert(!('secret' in NC.form.collect().body), 'key auth with the Omnia key: no secret sent');
    console.log('✔ Test 4 PASSED');

    console.log('--- TEST 5: host key: type and fingerprint shown, accepted only after the comparison ---');
    reset();
    p = await mountPage({ name: 'fw', address: '10.0.0.3', port: '22', username: 'ro', profile: 'cisco_asa', asset_id: '', password: '', private_key: 'KEY', hostkey_match: false });
    writeAnswers['POST /api/netconfig/devices'] = { ok: true, status: 201, data: { id: 3, host_key_accepted: false } };
    writeAnswers['POST /api/netconfig/devices/3/hostkey/scan'] = { ok: true, status: 200, data: { fingerprint_sha256: `SHA256:${EVIL}`, key_type: 'ssh-ed25519' } };
    NC.form.open();
    await NC.form.save();
    const post = calls.find(c => c[0] === 'POST' && c[1] === '/api/netconfig/devices');
    assert.strictEqual(post[2].secret, 'KEY', 'private key sent on add');
    assert(calls.some(c => c[1] === '/api/netconfig/devices/3/hostkey/scan'), 'a new device goes on to the host key step');
    const hk = allHtml(p.root);
    assertSafe(hk, 'host key step');
    assert(hk.includes('ssh-ed25519') && hk.includes('SHA256:&lt;img'), 'key type and fingerprint shown escaped');
    assert(hk.includes(escapeHTML(EN['netconfig.hostkey.warning'])), 'compare-before-accepting warning');
    await NC.form.acceptHostKey();
    assert(!calls.some(c => c[1].endsWith('/hostkey/accept')), 'not accepted before the box is ticked');
    assert.strictEqual(p.elements['#nc-form-error'].textContent, EN['netconfig.hostkey.confirm_first']);
    p.elements['#nc-f-hostkey_match'].checked = true;
    await NC.form.acceptHostKey();
    assert.deepStrictEqual(calls.find(c => c[1].endsWith('/hostkey/accept')), ['POST', '/api/netconfig/devices/3/hostkey/accept', { fingerprint_sha256: `SHA256:${EVIL}` }]);
    assert(toasts.some(([m]) => m === EN['netconfig.toast.hostkey_accepted']), 'accepted toast');
    // scan failure is explained, with a retry
    reset();
    writeAnswers['POST /api/netconfig/devices/3/hostkey/scan'] = { ok: false, status: 502, data: { detail: 'connect_failed' } };
    await NC.form.checkHostKey(3);
    const failed = allHtml(p.root);
    assert(failed.includes(escapeHTML(EN['netconfig.hostkey.scan_failed'])) && failed.includes('connect_failed'), 'scan error shown');
    console.log('✔ Test 5 PASSED');

    console.log('--- TEST 6: history, diff and view: hostile config lines only as textContent ---');
    reset();
    p = await mountPage({});
    const out = p.elements['#nc-hist-output'];
    await NC.history.open(1);
    assert(calls.some(c => c[1] === '/api/netconfig/devices/1/versions'), 'versions loaded');
    const hist = allHtml(p.root);
    assertSafe(hist, 'versions list');
    assert(hist.indexOf('Omnia.netconfig.history.showVersion" data-args="[13]') < hist.indexOf('data-args="[12]'), 'newest first');
    assert(/disabled data-on-click="Omnia\.netconfig\.history\.diffPrevious" data-args="\[11\]"/.test(hist), 'the oldest has no previous');

    await NC.history.diffPrevious(13);
    assert(calls.some(c => c[1] === '/api/netconfig/versions/13/diff?against=previous'), 'diff against previous');
    const rows = allNodes(out).filter(n => /\bnc-diff-row\b/.test(n.className || ''));
    const kinds = rows.map(r => r.className.replace('nc-diff-row nc-diff-', ''));
    assert.deepStrictEqual(kinds, ['hunk', 'ctx', 'del', 'add', 'add', 'ctx', 'note']);
    const cells = r => r.children.map(c => c.textContent);
    assert.deepStrictEqual(cells(rows[1]), ['10', '10', ' ', 'interface GigabitEthernet0/1']);
    assert.deepStrictEqual(cells(rows[2]), ['11', '', '−', ` description ${EVIL}`], 'removed line, raw text via textContent');
    assert.deepStrictEqual(cells(rows[3]), ['', '11', '+', ' description </span><script>alert(1)</script>'], 'added line, raw text via textContent');
    assert.deepStrictEqual(cells(rows[5]), ['12', '13', ' ', '!']);
    assert(out.textContent.includes(t('netconfig.history.diff_summary', { added: 2, removed: 1 })), 'diff summary');

    NC.history.compare();
    p.root.children['#nc-history-slot'].children['#nc-hist-from'] = { value: '11' };
    p.root.children['#nc-history-slot'].children['#nc-hist-to'] = { value: '13' };
    await NC.history.compare();
    assert(calls.some(c => c[1] === '/api/netconfig/versions/13/diff?against=11'), 'diff against a chosen version');
    assert(out.textContent.includes(EN['netconfig.history.no_changes']), 'no differences said in words');

    await NC.history.showVersion(13);
    const pre = allNodes(out).find(n => n.className === 'nc-config');
    assert(pre && pre.textContent.includes(` description ${EVIL}`), 'full config drawn as text');

    // a long config: drawn in chunks with a "show more" button
    const big = Array.from({ length: 7000 }, (_, i) => `line ${i}`).join('\n');
    answers['/api/netconfig/versions/13'] = { ok: true, status: 200, data: { id: 13, content: big } };
    await NC.history.showVersion(13);
    let more = allNodes(out).find(n => /nc-more/.test(n.className || ''));
    let bigPre = allNodes(out).find(n => n.className === 'nc-config');
    assert.strictEqual(bigPre.children.length, 1, 'first chunk only');
    assert(more && more.textContent === t('netconfig.history.show_more', { shown: 3000, total: 7000 }), 'show more counts lines');
    more.click();
    more = allNodes(out).find(n => /nc-more/.test(n.className || ''));
    assert.strictEqual(bigPre.children.length, 2, 'second chunk after a click');
    more.click();
    assert.strictEqual(bigPre.children.length, 3);
    assert(!allNodes(out).some(n => /nc-more/.test(n.className || '')), 'no button once everything is shown');
    assert.strictEqual(bigPre.textContent.split('\n').filter(Boolean).length, 7000);

    const longDiff = ['@@ -1,5000 +1,5000 @@', ...Array.from({ length: 5000 }, (_, i) => `+x${i}`)].join('\n');
    answers['/api/netconfig/versions/13/diff?against=previous'] = { ok: true, status: 200, data: { from: 12, to: 13, unified: longDiff, added: 5000, removed: 0 } };
    await NC.history.diffPrevious(13);
    assert.strictEqual(allNodes(out).filter(n => /\bnc-diff-row\b/.test(n.className || '')).length, 2000, 'first 2000 diff rows only');

    downloads.length = 0;
    await NC.history.download(13);
    assert(calls.some(c => c[0] === 'RAW' && c[1] === '/api/netconfig/versions/13/download'), 'download request');
    assert(/^[A-Za-z0-9._-]+_config_13\.txt$/.test(downloads[0].download), `safe file name: ${downloads[0].download}`);
    console.log('✔ Test 6 PASSED');

    console.log('--- TEST 7: five languages, same placeholders ---');
    const used = new Set();
    for (const file of FILES) for (const m of read(`frontend/js/views/netconfig_${file}.js`).matchAll(/'(netconfig\.[a-z0-9_.]+)'/g)) used.add(m[1]);
    used.add('netconfig.nav');
    const holders = s => (s.match(/\{\w+\}/g) || []).sort().join(',');
    for (const key of used) {
        for (const lang of LANGS) {
            const value = LOCALES[lang][key];
            assert(typeof value === 'string' && value.trim(), `${lang} ${key} missing`);
            assert.strictEqual(holders(value), holders(EN[key]), `${lang} ${key} placeholders`);
        }
    }
    assert.strictEqual(LOCALES.it['netconfig.nav'], 'Configurazioni di rete');
    for (const lang of LANGS) assert(!/type="password"/.test(Object.values(LOCALES[lang]).join('')), 'no password markup in texts');
    console.log('✔ Test 7 PASSED');

    console.log('ALL NETCONFIG UI TESTS PASSED');
}

main().catch(err => {
    console.error(err);
    process.exit(1);
});
