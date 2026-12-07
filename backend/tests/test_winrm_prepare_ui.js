// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Session 20a-ssh, part B: the Windows part of the Endpoint page (frontend/js/views/winrm_hosts.js)
// and "Prepare a PC" (winrm_prepare.js) driven with /api/winrm/ mocked. Checks: the agent / without
// agent choice at the top for every role; the Admin-only button and panel; the address prefilled
// from the server and the exact PowerShell command following the field live; anything that is not
// one IPv4/IPv6 address or network never reaches the command; hostile server values escaped; the
// warnings (test PCs, local administrator, Private network, undo); the downloads (only the two
// scripts, the server's refusal code translated); the panel nests inside its section and survives
// a reload of the list.
//
//   node backend/tests/test_winrm_prepare_ui.js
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

const EVIL = '"><img src=x onerror=alert(1)>';
console.debug = () => {};

// ---- a tiny DOM: an element with an id in a parent's markup becomes a child the first time it is
// asked for (its attributes parsed), and is dropped when the parent's markup changes.
const VOID = new Set(['input', 'br', 'img', 'hr', 'meta', 'link', 'textarea']);
const unescape = s => s.replace(/&quot;/g, '"').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&#39;/g, "'").replace(/&amp;/g, '&');
class El {
    constructor(id, tag, attrs) {
        this.id = id;
        this.tag = tag || 'div';
        this._html = '';
        this.kids = new Map();
        const value = /\svalue="([^"]*)"/.exec(attrs || '');
        this.value = value ? unescape(value[1]) : '';
        this.hidden = /\shidden\b/.test(attrs || '');
        this.disabled = /\sdisabled\b/.test(attrs || '');
        this.selected = false;
    }
    get innerHTML() { return this._html; }
    set innerHTML(v) { this._html = String(v); this.kids.clear(); }
    querySelector(selector) { const m = /^#([\w-]+)$/.exec(selector); return m ? find(this, m[1]) : null; }
    focus() { focused = this.id; }
    select() { this.selected = true; }
}
let focused = null;
function find(el, id) {
    if (el.kids.has(id)) return el.kids.get(id);
    const m = new RegExp(`<([a-z0-9]+)([^>]*\\sid="${id}"[^>]*)>`).exec(el._html);
    if (m) {
        const kid = new El(id, m[1], m[2]);
        if (m[1] === 'textarea') kid.value = unescape(el._html.slice(m.index + m[0].length).split('</textarea>')[0]);
        el.kids.set(id, kid);
        return kid;
    }
    for (const kid of el.kids.values()) {
        const found = find(kid, id);
        if (found) return found;
    }
    return null;
}
function full(el) {
    let html = el._html;
    for (const [id, kid] of el.kids) {
        if (VOID.has(kid.tag)) continue;
        html = html.replace(new RegExp(`(<[a-z0-9]+[^>]*\\sid="${id}"[^>]*>)`), all => all + full(kid));
    }
    return html;
}
/// Walks the tags: fails on a closing tag that does not match; returns the ancestors of each id.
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
            assert.ok(top && top.tag === name, `</${name}> closes <${top ? top.tag : 'nothing'}>`);
            continue;
        }
        stack.push({ tag: name, id, cls: (/\sclass="([^"]+)"/.exec(attrs) || [])[1] || '' });
    }
    assert.strictEqual(stack.length, 0, 'every tag is closed: ' + stack.map(s => s.tag).join(','));
    return ancestors;
}

const slot = new El('endpoint-winrm-slot');
const links = [];
global.document = {
    getElementById: id => find(slot, id),
    body: { contains: () => true, appendChild: () => {}, removeChild: () => {} },
    createElement: () => { const a = { click() { links.push({ href: a.href, download: a.download }); } }; return a; },
};
global.URL = { createObjectURL: () => 'blob:omnia', revokeObjectURL: () => {} };

const toasts = [];
let role = 'admin';
const LEVELS = { read: 0, operational: 1, management: 2, admin: 3 };
const clipboard = [];
let clipboardWorks = true;
const windowMock = {
    canDo: level => LEVELS[role] >= LEVELS[level],
    showToast: (message, type) => toasts.push([message, type]),
};
global.window = windowMock;
Object.defineProperty(global, 'navigator', {
    value: { clipboard: { writeText: async text => { if (!clipboardWorks) throw new Error('insecure context'); clipboard.push(text); } } },
    configurable: true,
});
global.Omnia = { api: {} };
windowMock.Omnia = global.Omnia;

// ---- the mocked /api/winrm/ routes ----
const requests = [];
let omniaAddress = '192.168.1.10';
let scriptAnswer = { ok: true, status: 200 };
const hostsBody = () => ({ settings: { enabled: true, env_enabled: true, interval_minutes: 60 }, hosts: [] });
Omnia.api.get = async (url, opts) => {
    requests.push(['GET', url]);
    if (url === '/api/winrm/hosts') {
        return opts && opts.withStatus ? { ok: true, status: 200, data: hostsBody() } : hostsBody();
    }
    if (url === '/api/winrm/prepare') {
        if (role !== 'admin') return null;
        return { omnia_address: omniaAddress, scripts: ['setup_winrm_https.ps1', 'undo_winrm_https.ps1'] };
    }
    throw new Error('unexpected GET ' + url);
};
Omnia.api.raw = async url => {
    requests.push(['RAW', url]);
    const a = scriptAnswer;
    return { ok: a.ok, status: a.status, json: async () => a.body, blob: async () => ({ size: 10 }) };
};

for (const file of ['winrm_form.js', 'winrm_prepare.js', 'winrm_hosts.js']) {
    new Function('window', read(`frontend/js/views/${file}`))(windowMock);
}
const W = Omnia.endpoint.winrm;
const P = Omnia.endpoint.winrmPrepare;
const tick = () => new Promise(resolve => setImmediate(resolve));
const page = () => full(slot);
const SETUP_CMD = address => `powershell -ExecutionPolicy Bypass -File "$env:USERPROFILE\\Downloads\\setup_winrm_https.ps1" -OmniaServer ${address}`;
const UNDO_CMD = 'powershell -ExecutionPolicy Bypass -File "$env:USERPROFILE\\Downloads\\undo_winrm_https.ps1"';

async function run() {
    // ---- every role: the choice at the top of the Windows part; only the Admin gets the button
    role = 'operational';
    W.mount(slot);
    await tick();
    let html = page();
    assert.ok(html.includes(E('winrm.choice.agent')) && html.includes(E('winrm.choice.winrm')), 'the choice is explained');
    assert.ok(html.indexOf(E('winrm.choice.title')) < html.indexOf(E('winrm.intro')), 'the choice comes first');
    assert.ok(!html.includes('Omnia.endpoint.winrmPrepare.open'), 'no "Prepare a PC" below Admin');
    await P.open();
    assert.ok(!requests.some(r => r[1] === '/api/winrm/prepare'), 'below Admin nothing is asked');
    assert.ok(!page().includes('winrm-prepare-command'));

    // ---- the Admin opens the panel: address prefilled, exact command, warnings, downloads
    role = 'admin';
    await W.load();
    html = page();
    assert.ok(html.includes(`data-on-click="Omnia.endpoint.winrmPrepare.open">${E('winrm.prepare.button')}`));
    await P.open();
    html = page();
    assert.strictEqual(document.getElementById('winrm-prepare-address').value, '192.168.1.10');
    assert.strictEqual(focused, 'winrm-prepare-address');
    assert.strictEqual(document.getElementById('winrm-prepare-command').value, SETUP_CMD('192.168.1.10'));
    assert.strictEqual(document.getElementById('winrm-prepare-undo').value, UNDO_CMD);
    assert.ok(html.includes('readonly'), 'the command boxes are readonly');
    for (const key of ['winrm.prepare.warn_test', 'winrm.prepare.warn_admin', 'winrm.prepare.warn_private', 'winrm.prepare.undo_text', 'winrm.prepare.step_copy']) {
        assert.ok(html.includes(E(key)), key);
    }
    assert.ok(/local administrator|Administrators/.test(EN['winrm.prepare.warn_admin']) && /Private/.test(EN['winrm.prepare.warn_private']));
    assert.ok(/Home/.test(EN['winrm.prepare.warn_private']), 'Windows Home is named');
    const ancestors = nesting(html);
    for (const id of ['winrm-prepare-address', 'winrm-prepare-command', 'winrm-prepare-undo']) {
        assert.ok(ancestors[id].includes('winrm-prepare-slot'), `#${id} inside the panel slot`);
    }
    assert.ok(!html.includes('type="password"'));

    // ---- the command follows the field live; the field keeps its focus (no re-render)
    const field = document.getElementById('winrm-prepare-address');
    P.setAddress('10.20.0.0/16');
    assert.strictEqual(document.getElementById('winrm-prepare-address'), field, 'no re-render while typing');
    assert.strictEqual(document.getElementById('winrm-prepare-command').value, SETUP_CMD('10.20.0.0/16'));
    assert.strictEqual(document.getElementById('winrm-prepare-command-copy').disabled, false);
    assert.strictEqual(document.getElementById('winrm-prepare-address-error').hidden, true);
    P.setAddress(' fd00::5 ');
    assert.strictEqual(document.getElementById('winrm-prepare-command').value, SETUP_CMD('fd00::5'));

    // ---- anything else never reaches the command
    for (const bad of ['', '1.2.3', '256.1.1.1', '1.2.3.4/33', '1.2.3.4/24/8', '1.2.3.4 -Account x', '1.2.3.4;calc', '$(calc)',
        '1.2.3.4"', "1.2.3.4'", 'pc.lan', '2001:db8::1::2', '1:2:3:4:5:6:7', '1.2.3.4`', EVIL]) {
        P.setAddress(bad);
        assert.strictEqual(document.getElementById('winrm-prepare-command').value, '', `refused: ${bad}`);
        assert.strictEqual(document.getElementById('winrm-prepare-command-copy').disabled, true, bad);
        assert.strictEqual(document.getElementById('winrm-prepare-address-error').hidden, false, bad);
    }
    for (const good of ['192.168.1.10', '192.168.1.0/24', '::1', 'fe80::1', '2001:db8::/32', '1:2:3:4:5:6:7:8', '10.0.0.1/32']) {
        assert.ok(P.validAddress(good), good);
    }
    assert.strictEqual(P.command('undo_winrm_https.ps1'), UNDO_CMD);

    // ---- the list reloads: the panel stays with what was typed, escaped
    P.setAddress(EVIL);
    await W.load();
    html = page();
    assert.ok(html.includes('id="winrm-prepare-address"'), 'the panel survives a reload');
    assert.ok(!html.includes('<img'), 'the typed value is escaped');
    assert.strictEqual(document.getElementById('winrm-prepare-address').value, EVIL);
    assert.strictEqual(document.getElementById('winrm-prepare-command').value, '');
    P.setAddress('192.168.1.10');

    // ---- copy: to the clipboard, or selected when the page is not on HTTPS
    await P.copy('winrm-prepare-command');
    assert.deepStrictEqual(clipboard, [SETUP_CMD('192.168.1.10')]);
    clipboardWorks = false;
    await P.copy('winrm-prepare-undo');
    assert.ok(document.getElementById('winrm-prepare-undo').selected);
    assert.deepStrictEqual(toasts.pop(), [t('winrm.prepare.copy_failed'), 'warning']);
    clipboardWorks = true;

    // ---- downloads: only the two scripts, the refusal code translated
    requests.length = 0;
    await P.download('setup_winrm_https.ps1');
    await P.download('undo_winrm_https.ps1');
    await P.download('../../data/omnia_database.db');
    assert.deepStrictEqual(requests, [['RAW', '/api/winrm/prepare/setup_winrm_https.ps1'], ['RAW', '/api/winrm/prepare/undo_winrm_https.ps1']]);
    assert.deepStrictEqual(links.map(l => l.download), ['setup_winrm_https.ps1', 'undo_winrm_https.ps1']);
    scriptAnswer = { ok: false, status: 404, body: { detail: 'script_not_found' } };
    await P.download('setup_winrm_https.ps1');
    assert.deepStrictEqual(toasts.pop(), [t('winrm.prepare.error.script_not_found'), 'error']);
    scriptAnswer = { ok: false, status: 500, body: null };
    await P.download('setup_winrm_https.ps1');
    assert.deepStrictEqual(toasts.pop(), [t('winrm.prepare.download_failed'), 'error']);

    // ---- the add form and the panel take turns; close empties the slot
    Omnia.endpoint.winrmForm.open();
    assert.ok(!page().includes('id="winrm-prepare-address"') && page().includes('id="winrm-form-host"'));
    await P.open();
    assert.ok(page().includes('id="winrm-prepare-address"') && !page().includes('id="winrm-form-host"'));
    P.close();
    assert.ok(!page().includes('id="winrm-prepare-address"'));

    // ---- a hostile address from the server is escaped and kept out of the command
    const fresh = new El('endpoint-winrm-slot');
    omniaAddress = EVIL;
    P.state.loaded = false;
    P.state.address = '';
    W.mount(fresh);
    global.document.getElementById = id => find(fresh, id);
    await tick();
    await P.open();
    assert.ok(!full(fresh).includes('<img'));
    assert.strictEqual(find(fresh, 'winrm-prepare-command').value, '');

    // ---- every language has every text of the panel
    for (const key of Object.keys(EN).filter(k => k.startsWith('winrm.prepare.') || k.startsWith('winrm.choice.'))) {
        for (const lang of ['it', 'de', 'fr', 'es']) assert.ok(LOCALES[lang][key], `${lang} ${key}`);
    }
    console.log('test_winrm_prepare_ui: all checks passed');
}

run().catch(e => {
    console.error(e);
    process.exit(1);
});
