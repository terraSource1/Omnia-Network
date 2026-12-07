// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// "Unencrypted connection" notice (frontend/js/plain_http_notice.js, session 20x Q1). Omnia speaks
// plain HTTP and never switches HTTPS on by itself, so the person is told:
// - a page opened over http:// from another machine (not localhost / 127.x / ::1 / *.localhost) gets
//   the notice: what it means, how HTTPS is switched on (the guide), a link to https://<same host>/;
// - over https:// or on this machine the app shows nothing; the rescue-key screen of the first setup
//   shows the "this machine is fine, other PCs are not" text on this machine too;
// - every text is textContent (the host name never becomes markup); "Hide" keeps it hidden for the
//   browser session (and still works when sessionStorage is blocked);
// - wiring: app.js loads it and starts it after the login, the login page and the rescue screen use it;
// - every key exists in the five languages with the same placeholders.
//
//   node backend/tests/test_plain_http_notice_ui.js
const assert = require('assert');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');
const read = rel => fs.readFileSync(path.join(ROOT, rel), 'utf8');
const LANGS = ['it', 'de', 'en', 'fr', 'es'];
const LOCALES = Object.fromEntries(LANGS.map(lang => {
    const host = {};
    new Function('window', read(`frontend/js/locales/${lang}.js`))(host);
    return [lang, host.omniaLocales[lang]];
}));
const EN = LOCALES.en;
const t = (key, params = {}) => {
    assert(key in EN, `missing key ${key}`);
    return EN[key].replace(/\{(\w+)\}/g, (m, n) => (n in params ? String(params[n]) : m));
};

class El {
    constructor(tag) {
        this.tagName = tag.toUpperCase();
        this.children = [];
        this.attrs = {};
        this.listeners = {};
        this.textContent = '';
        this.className = '';
        this.classList = { add: c => { this.className = `${this.className} ${c}`.trim(); } };
        this.parent = null;
    }
    set innerHTML(v) { throw new Error('plain_http_notice.js must not write innerHTML'); }
    setAttribute(k, v) { this.attrs[k] = String(v); }
    appendChild(kid) { kid.parent = this; this.children.push(kid); return kid; }
    addEventListener(type, fn) { this.listeners[type] = fn; }
    remove() { if (this.parent) this.parent.children = this.parent.children.filter(c => c !== this); }
    all() { return [this, ...this.children.flatMap(c => c.all())]; }
    text() { return this.all().map(e => e.textContent).join(' '); }
}

function load(location, storage) {
    const body = new El('body');
    const document = {
        body,
        createElement: tag => new El(tag),
        getElementById: id => body.all().find(e => e.id === id) || null,
    };
    const win = { document, location, Omnia: {}, sessionStorage: storage };
    new Function('window', read('frontend/js/plain_http_notice.js'))(win);
    return { win, body, api: win.Omnia.plainHttp };
}

function memoryStorage() {
    const data = {};
    return { getItem: k => (k in data ? data[k] : null), setItem: (k, v) => { data[k] = String(v); } };
}

const at = (protocol, hostname) => ({ protocol, hostname });

// Which addresses are this machine.
{
    const { api } = load(at('http:', 'x'), memoryStorage());
    for (const host of ['localhost', 'LOCALHOST', '127.0.0.1', '127.1.2.3', '[::1]', '::1', 'omnia.localhost']) assert(api.isLocalHost(host), host);
    for (const host of ['192.168.1.10', 'omnia.lan', '10.0.0.1', 'localhost.evil.example', '128.0.0.1']) assert(!api.isLocalHost(host), host);
    assert(api.remotePlainHttp(at('http:', '192.168.1.10')));
    assert(!api.remotePlainHttp(at('https:', '192.168.1.10')), 'https: nothing to say');
    assert(!api.remotePlainHttp(at('http:', '127.0.0.1')), 'this machine: nothing to say in the app');
    assert.strictEqual(api.httpsUrl(at('http:', '192.168.1.10')), 'https://192.168.1.10/');
}

// The app over http:// from another PC: the card, its texts and link, then "Hide" for the session.
{
    const storage = memoryStorage();
    const evilHost = 'omnia.lan';
    const { api, body } = load(at('http:', evilHost), storage);
    const box = api.mountApp(t);
    assert(box && body.children.includes(box), 'card shown');
    assert.strictEqual(box.attrs.role, 'note');
    const text = box.text();
    assert(text.includes(EN['https_notice.title']));
    assert(text.includes(t('https_notice.how', { guide: 'backend/deploy/https/README.md' })), 'how to switch HTTPS on');
    const link = box.all().find(e => e.tagName === 'A');
    assert.strictEqual(link.href, 'https://omnia.lan/');
    assert(link.textContent.includes('https://omnia.lan/'));
    assert(text.includes(EN['https_notice.open_hint']), 'the link works only once HTTPS is on');
    assert.strictEqual(api.mountApp(t), null, 'only one card');
    const hide = box.all().find(e => e.tagName === 'BUTTON');
    hide.listeners.click();
    assert(!body.children.includes(box), 'hidden');
    assert.strictEqual(storage.getItem('omnia_http_notice_hidden'), '1');
    assert.strictEqual(api.mountApp(t), null, 'stays hidden in this browser session');
}

// sessionStorage blocked: the card still shows and hides.
{
    const blocked = { getItem() { throw new Error('blocked'); }, setItem() { throw new Error('blocked'); } };
    const { api, body } = load(at('http:', '192.168.1.10'), blocked);
    const box = api.mountApp(t);
    assert(box);
    box.all().find(e => e.tagName === 'BUTTON').listeners.click();
    assert(!body.children.includes(box));
}

// HTTPS or this machine: no card in the app.
for (const loc of [at('https:', '192.168.1.10'), at('http:', 'localhost'), at('http:', '127.0.0.1')]) {
    const { api, body } = load(loc, memoryStorage());
    assert.strictEqual(api.mountApp(t), null, `${loc.protocol}//${loc.hostname}`);
    assert.strictEqual(body.children.length, 0);
}

// The rescue screen on this machine: the "other PCs" text, no link.
{
    const { api, win } = load(at('http:', '127.0.0.1'), memoryStorage());
    const box = api.build(win.document, t, win.location, {});
    assert(box.text().includes(t('https_notice.local', { guide: 'backend/deploy/https/README.md' })));
    assert(!box.all().some(e => e.tagName === 'A' || e.tagName === 'BUTTON'), 'no link and no hide button');
}

// On the login page it joins OmniaSetupRecovery (the login page may also have its own small Omnia).
{
    const win = { document: {}, location: at('http:', 'x'), Omnia: {}, OmniaSetupRecovery: {} };
    new Function('window', read('frontend/js/plain_http_notice.js'))(win);
    assert(win.OmniaSetupRecovery.plainHttp && !win.Omnia.plainHttp);
}

// Wiring.
{
    const app = read('frontend/app.js');
    assert(app.indexOf("'js/plain_http_notice.js'") > app.indexOf("'js/api_client.js'"), 'app.js loads it after api_client.js');
    assert(app.includes('if (Omnia.plainHttp) Omnia.plainHttp.mountApp(t);'), 'started after the login');
    const setup = read('frontend/js/setup_and_recovery.js');
    assert(setup.includes("loadScript('js/plain_http_notice.js?v=2', 'plainHttp')"), 'login page loads it');
    assert(setup.includes("document.addEventListener('omnia-login-language', showPlainHttpNotice)"), 'follows the login page language');
    const rescue = read('frontend/js/setup_rescue_key.js');
    assert(rescue.includes('<div id="rescue-http-slot"></div>') && rescue.includes('showHttpNotice();'), 'rescue screen shows it');
    assert(!/\.innerHTML\s*=/.test(read('frontend/js/plain_http_notice.js')), 'no innerHTML');
}

// Every key in the five languages, same placeholders.
for (const key of Object.keys(EN).filter(k => k.startsWith('https_notice.'))) {
    const ph = lang => (LOCALES[lang][key].match(/\{\w+\}/g) || []).sort().join();
    for (const lang of LANGS) {
        assert(typeof LOCALES[lang][key] === 'string' && LOCALES[lang][key].trim(), `${lang}: ${key}`);
        assert.strictEqual(ph(lang), ph('en'), `${lang}: placeholders of ${key}`);
    }
}
console.log('plain HTTP notice UI: ok');
