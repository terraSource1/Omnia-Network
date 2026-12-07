// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Session 20b-win: Omnia on several monitors (frontend/js/multi_window.js, multi_wall.js) with a
// fake window, BroadcastChannel and DOM. Checks: "open this page in another window" opens
// index.html#view/<view> under its own window name; a new window starts on the page of its hash;
// logout, session expiry and language reach the other windows and nothing else is sent or obeyed;
// no channel, no error; remembered windows (cleaned, capped) and "Restore my windows"; the control
// wall offers only the pages the user may open, rotates, pauses, skips while hidden, stops with Esc
// or when full screen ends; quick tools entries and texts.
//
//   node backend/tests/test_multi_window_ui.js
const assert = require('assert');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');
const read = rel => fs.readFileSync(path.join(ROOT, rel), 'utf8');

const LOCALES = {};
for (const lang of ['it', 'de', 'en', 'fr', 'es']) {
    const host = {};
    new Function('window', read(`frontend/js/locales/${lang}.js`))(host);
    LOCALES[lang] = host.omniaLocales[lang];
}
const EN = LOCALES.en;

// ---- fakes ---------------------------------------------------------------------------------------
class Storage {
    constructor() { this.map = new Map(); }
    getItem(k) { return this.map.has(k) ? this.map.get(k) : null; }
    setItem(k, v) { this.map.set(k, String(v)); }
    removeItem(k) { this.map.delete(k); }
}

const channels = [];
class FakeChannel {
    constructor(name) { this.name = name; this.sent = []; this.onmessage = null; channels.push(this); }
    postMessage(data) {
        this.sent.push(JSON.parse(JSON.stringify(data)));
        for (const other of channels) {
            if (other !== this && other.name === this.name && other.onmessage) other.onmessage({ data: JSON.parse(JSON.stringify(data)) });
        }
    }
}

function makeEl(id) {
    return {
        id, innerHTML: '', className: '', parentNode: null, attrs: {}, children: [],
        setAttribute(k, v) { this.attrs[k] = String(v); }, getAttribute(k) { return this.attrs[k]; },
        querySelectorAll() { return this.inputs || []; },
        querySelector(sel) { return (this.inputs || []).find(i => '#' + i.id === sel) || null; },
        appendChild(c) { c.parentNode = this; this.children.push(c); },
        removeChild(c) { this.children = this.children.filter(x => x !== c); c.parentNode = null; },
        style: {}, classList: { set: new Set(), add(c) { this.set.add(c); }, remove(c) { this.set.delete(c); }, contains(c) { return this.set.has(c); } }
    };
}

// One app window: its own globals, the shared localStorage of the browser
function makeWindow(shared, options = {}) {
    const listeners = {};
    const docListeners = {};
    const elements = new Map();
    const body = makeEl('body');
    const opened = [];
    const toasts = [];
    const views = [];
    const win = {
        name: options.name || '',
        location: { hash: options.hash || '', pathname: '/index.html', search: '', href: 'index.html', reload() { win.reloaded = (win.reloaded || 0) + 1; } },
        history: { replaceState(_s, _t, url) { win.location.hash = ''; win.replacedWith = url; } },
        localStorage: shared,
        sessionStorage: new Storage(),
        screen: { availWidth: 1920, availHeight: 1080 },
        screenX: 100, screenY: 50, outerWidth: 1200, outerHeight: 800,
        crypto: { getRandomValues(a) { for (let i = 0; i < a.length; i++) a[i] = Math.floor(Math.random() * 256); return a; } },
        addEventListener(type, fn) { (listeners[type] = listeners[type] || []).push(fn); },
        fire(type, e) { (listeners[type] || []).forEach(fn => fn(e || {})); },
        open(url, name, features) {
            if (options.blockAfter !== undefined && opened.length >= options.blockAfter) return null;
            opened.push({ url, name, features });
            return { focus() {} };
        },
        showToast(text, type) { toasts.push({ text, type }); },
        loadView(view, title) { win.currentActiveView = view; views.push({ view, title }); },
        closeModal() { elements.get('modal-overlay').style.display = 'none'; },
        logout() { win.loggedOut = (win.loggedOut || 0) + 1; },
        omniaChangeLanguage(lang) { win.changedTo = lang; },
        currentActiveView: options.view || '',
        opened, toasts, views
    };
    if (options.channel !== false) win.BroadcastChannel = FakeChannel;
    const document = {
        hidden: false, fullscreenElement: null, body,
        documentElement: { requestFullscreen() { document.fullscreenElement = this; return Promise.resolve(); } },
        exitFullscreen() { document.fullscreenElement = null; return Promise.resolve(); },
        getElementById(id) { return elements.get(id) || (body.children.find(c => c.id === id) || null); },
        createElement() { return makeEl(''); },
        addEventListener(type, fn) { (docListeners[type] = docListeners[type] || []).push(fn); },
        fire(type, e) { (docListeners[type] || []).forEach(fn => fn(e || {})); }
    };
    elements.set('modal-content-area', makeEl('modal-content-area'));
    elements.set('modal-overlay', makeEl('modal-overlay'));
    win.document = document;
    const t = (key, params = {}) => {
        if (!(key in EN)) throw new Error('missing key ' + key);
        return EN[key].replace(/\{(\w+)\}/g, (m, n) => (n in params ? String(params[n]) : m));
    };
    const escapeHTML = s => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
    const Omnia = {
        nav: {
            menuItems: () => [
                { key: 'monitor-struttura', action: 'monitor-struttura', title: 'Structure monitor', label: 'Monitor', visible: true },
                { key: 'metriche', action: 'metriche', title: 'Metrics title', label: 'Metrics', visible: true },
                { key: 'settings', action: 'settings', title: 'Settings', label: 'Settings', visible: true },
                { key: 'hidden', action: 'hidden', title: 'Hidden', label: 'Hidden', visible: false },
                { key: 'logs', action: 'registro-log', title: 'Logs <b>', label: 'Logs <b>', visible: true }
            ]
        },
        access: { canOpenView: v => v !== 'settings' }
    };
    win.Omnia = Omnia;
    const timers = [];
    const fakeSetInterval = (fn, ms) => { timers.push({ fn, ms }); return timers.length; };
    const fakeClearInterval = id => { if (timers[id - 1]) timers[id - 1].fn = () => {}; };
    for (const file of options.files || ['frontend/js/multi_window.js', 'frontend/js/multi_wall.js']) {
        new Function('window', 'document', 'Omnia', 't', 'escapeHTML', 'setInterval', 'clearInterval', read(file))(win, document, Omnia, t, escapeHTML, fakeSetInterval, fakeClearInterval);
    }
    win.timers = timers;
    return win;
}

const shared = new Storage();

// ---- open this page in another window --------------------------------------------------------------
const a = makeWindow(shared, { view: 'metriche' });
assert(/^omnia-win-[0-9a-f]{16}$/.test(a.name), 'each window gets its own name');
const firstName = a.name;
a.Omnia.multiWindow.openCurrent();
assert.strictEqual(a.opened.length, 1);
assert.strictEqual(a.opened[0].url, 'index.html#view/metriche');
assert(/^omnia-win-[0-9a-f]{16}$/.test(a.opened[0].name) && a.opened[0].name !== firstName, 'a new window, not this one');
assert(/width=\d+,height=\d+,left=130,top=80/.test(a.opened[0].features));
assert.strictEqual(a.Omnia.multiWindow.urlFor('x/../y'), 'index.html', 'never a view outside the fixed shape');
assert.strictEqual(a.Omnia.multiWindow.urlFor('a"b'), 'index.html');

// a blocked pop-up says so
const blocked = makeWindow(new Storage(), { view: 'metriche', blockAfter: 0 });
blocked.Omnia.multiWindow.openCurrent();
assert.deepStrictEqual(blocked.toasts.map(x => x.text), [EN['multi_window.popup_blocked']]);

// ---- the new window starts on the page of its hash --------------------------------------------------
const b = makeWindow(shared, { hash: '#view/metriche', name: a.opened[0].name });
assert.strictEqual(b.name, a.opened[0].name, 'the name given by the opener is kept');
assert.strictEqual(b.sessionStorage.getItem('omnia_active_view'), 'metriche');
assert.strictEqual(b.sessionStorage.getItem('omnia_active_title'), 'Metrics title');
assert.strictEqual(b.location.hash, '', 'the hash is removed once read');
for (const hash of ['#view/../x', '#view/a b', '#vuln/ssh/3', '#view/' + 'x'.repeat(41)]) {
    const w = makeWindow(new Storage(), { hash });
    assert.strictEqual(w.sessionStorage.getItem('omnia_active_view'), null, hash);
}
// a hash changed in an open window opens that page
b.location.hash = '#view/registro-log';
b.fire('hashchange');
assert.deepStrictEqual(b.views.pop(), { view: 'registro-log', title: 'Logs <b>' });

// ---- sync: logout, expiry, language; nothing else ---------------------------------------------------
shared.setItem('omnia_user', '{"username":"x"}');
a.logout();
assert.strictEqual(a.loggedOut, 1, 'the original logout still runs');
assert.deepStrictEqual(channels.find(c => c === channels[0]).sent, [{ type: 'logout' }]);
assert.strictEqual(b.location.href, 'login.html', 'the other window follows to the login page');
assert.strictEqual(shared.getItem('omnia_user'), null);
assert.strictEqual(a.location.href, 'index.html', 'the sender is not sent back to itself');

const c = makeWindow(shared);
const d = makeWindow(shared);
c.Omnia.multiWindow.announce('expired');
assert.strictEqual(d.location.href, 'login.html?expired=1');
c.omniaChangeLanguage('FR-ch');
assert.strictEqual(c.changedTo, 'FR-ch', 'the original language switch still runs');
assert.strictEqual(d.reloaded, 1, 'the other windows reload in the new language');
// only the fixed events, never data: a message with anything else is ignored or reduced
const e = makeWindow(shared);
const before = { href: e.location.href, reloaded: e.reloaded };
e.Omnia.multiWindow.onMessage({ type: 'navigate', url: 'https://evil.example' });
e.Omnia.multiWindow.onMessage({ type: 'language', lang: 'xx' });
e.Omnia.multiWindow.onMessage('logout');
e.Omnia.multiWindow.onMessage(null);
assert.deepStrictEqual({ href: e.location.href, reloaded: e.reloaded }, before);
const sentByC = channels[channels.indexOf(c.Omnia.multiWindow.state.channel)].sent;
assert.deepStrictEqual(sentByC, [{ type: 'expired' }, { type: 'language', lang: 'fr' }]);
c.Omnia.multiWindow.announce('token', 'secret');
c.Omnia.multiWindow.announce('language', 'xx');
assert.strictEqual(sentByC.length, 2, 'unknown events and languages are never sent');
const src = read('frontend/js/multi_window.js');
assert(!/postMessage\([^)]*(token|user|password)/i.test(src));

// without BroadcastChannel nothing breaks
const old = makeWindow(new Storage(), { channel: false });
old.logout();
old.Omnia.multiWindow.announce('expired');
assert.strictEqual(old.loggedOut, 1);

// ---- remembered windows and restore ---------------------------------------------------------------
const store = new Storage();
const w1 = makeWindow(store, { view: 'metriche' });
w1.Omnia.multiWindow.remember(false);
const w2 = makeWindow(store, { view: 'registro-log' });
w2.screenX = 2000;
w2.fire('pagehide');
let all = w1.Omnia.multiWindow.readAll();
assert.deepStrictEqual(all[w2.name], { view: 'registro-log', x: 2000, y: 50, w: 1200, h: 800, at: all[w2.name].at, closedAt: all[w2.name].closedAt });
assert(all[w2.name].closedAt !== null && all[w1.name].closedAt === null);
// garbage in the store is cleaned
const raw = JSON.parse(store.getItem('omnia_windows'));
raw['not-a-window'] = { view: 'x', at: Date.now() };
raw['omnia-win-abcdef12'] = { view: '<script>', x: 'a', w: 5, at: Date.now(), closedAt: 1 };
store.setItem('omnia_windows', JSON.stringify(raw));
all = w1.Omnia.multiWindow.readAll();
assert(!('not-a-window' in all));
assert.deepStrictEqual([all['omnia-win-abcdef12'].view, all['omnia-win-abcdef12'].x, all['omnia-win-abcdef12'].w], ['', null, 320]);
// restore opens the closed ones (not itself) with their name, page and place
const opened = w1.Omnia.multiWindow.restore();
assert.strictEqual(opened, 2);
const again = w1.opened.find(o => o.name === w2.name);
assert.strictEqual(again.url, 'index.html#view/registro-log');
assert(again.features.includes('left=2000,top=50') && again.features.includes('width=1200,height=800'));
assert(w1.opened.every(o => o.name !== w1.name));
assert.strictEqual(w1.toasts.pop().text, 'Windows opened again: 2');
// a browser that allows one window per click
const w3 = makeWindow(store, { blockAfter: 1 });
w3.Omnia.multiWindow.restore();
assert.strictEqual(w3.toasts.pop().text, EN['multi_window.restore_blocked'].replace('{opened}', '1').replace('{total}', '2'));
// at most 8 remembered, broken storage is harmless
for (let i = 0; i < 12; i++) makeWindow(store).Omnia.multiWindow.remember(false);
assert(Object.keys(JSON.parse(store.getItem('omnia_windows'))).length <= 8);
const broken = new Storage();
broken.setItem = () => { throw new Error('quota'); };
broken.getItem = () => { throw new Error('blocked'); };
const w4 = makeWindow(broken);
w4.Omnia.multiWindow.remember(false);
assert.strictEqual(w4.Omnia.multiWindow.restore(), 0);
assert(w4.timers.some(x => x.ms === 5000), 'the place is saved every few seconds');

// ---- control wall ---------------------------------------------------------------------------------
const wall = makeWindow(new Storage(), { view: 'monitor-struttura' });
const W = wall.Omnia.multiWall;
assert.deepStrictEqual(W.available().map(p => p.view), ['monitor-struttura', 'metriche', 'registro-log'], 'only visible pages the user may open');
W.open();
const area = wall.document.getElementById('modal-content-area');
assert(area.innerHTML.includes('Logs &lt;b&gt;') && !area.innerHTML.includes('Logs <b>'), 'labels escaped');
assert(!area.innerHTML.includes('value="settings"'), 'a page outside the areas is not offered');
assert.strictEqual(wall.document.getElementById('modal-overlay').style.display, 'flex');
// nothing chosen: a warning, no wall
area.inputs = [{ name: 'omnia-wall-page', value: 'metriche', checked: false }, { id: 'omnia-wall-seconds', value: '30' }];
area.querySelectorAll = () => area.inputs.filter(i => i.name === 'omnia-wall-page');
W.start();
assert(!W.state.running && wall.toasts.pop().text === EN['multi_wall.choose_pages']);
// two pages (and a forged one), 5 s asked: bounded to 10
area.inputs = [
    { name: 'omnia-wall-page', value: 'metriche', checked: true },
    { name: 'omnia-wall-page', value: 'registro-log', checked: true },
    { name: 'omnia-wall-page', value: 'settings', checked: true },
    { id: 'omnia-wall-seconds', value: '5' }
];
W.start();
assert(W.state.running);
assert.deepStrictEqual(W.state.pages.map(p => p.view), ['metriche', 'registro-log']);
assert.strictEqual(W.state.seconds, 10);
assert(wall.timers.some(x => x.ms === 10000));
assert(wall.document.fullscreenElement, 'full screen asked on the click');
assert(wall.document.body.classList.contains('omnia-wall-mode'));
assert.strictEqual(wall.views.pop().view, 'metriche');
assert.deepStrictEqual(JSON.parse(wall.localStorage.getItem('omnia_wall')), { views: ['metriche', 'registro-log'], seconds: 10 });
const bar = wall.document.getElementById('omnia-wall-bar');
assert(bar && bar.innerHTML.includes('Omnia.multiWall.pause') && bar.innerHTML.includes('Omnia.multiWall.stop'));
W.tick();
assert.strictEqual(wall.views.pop().view, 'registro-log');
W.tick();
assert.strictEqual(wall.views.pop().view, 'metriche', 'round and round');
W.pause();
assert(bar.innerHTML.includes('Omnia.multiWall.resume'));
W.tick();
assert.strictEqual(wall.views.length, 0, 'paused: no rotation');
W.resume();
wall.document.hidden = true;
W.tick();
assert.strictEqual(wall.views.length, 0, 'hidden window: no rotation');
wall.document.hidden = false;
// a page whose area was taken away meanwhile is not opened
wall.Omnia.access.canOpenView = v => v === 'metriche';
W.tick();
assert.strictEqual(wall.views.length, 0);
wall.Omnia.access.canOpenView = () => true;
wall.document.fire('keydown', { key: 'Escape' });
assert(!W.state.running && !wall.document.fullscreenElement && !wall.document.body.classList.contains('omnia-wall-mode'));
assert.strictEqual(wall.document.getElementById('omnia-wall-bar'), null, 'the bar is gone');
// leaving full screen ends it too; the saved choice comes back
W.open();
assert(area.innerHTML.includes('value="registro-log" checked') && area.innerHTML.includes('value="10"'));
W.start();
assert(W.state.running);
wall.document.fullscreenElement = null;
wall.document.fire('fullscreenchange');
assert(!W.state.running);

// ---- wiring and texts -----------------------------------------------------------------------------
const app = read('frontend/app.js');
assert(app.indexOf("'js/multi_window.js'") > app.indexOf("'js/core_session.js'") && app.indexOf("'js/multi_wall.js'") < app.indexOf("'js/router.js'"));
const qt = read('frontend/js/quick_tools.js');
assert(qt.includes('data-args=\'["restoreWindows"]\'') && qt.includes('data-args=\'["openControlWall"]\''));
assert(qt.includes("if (Omnia.multiWindow) return Omnia.multiWindow.openCurrent();"));
assert(read('frontend/js/api_client.js').includes("window.Omnia.multiWindow.announce('expired')"));
assert(read('frontend/index.html').includes('css/multi_window.css'));
// the visible entries are in the top bar's View menu (the quick tools dropdown is not mounted in index.html)
const indexHtml = read('frontend/index.html');
const toolbars = read('frontend/js/navigation_toolbars.js');
for (const [action, key] of [['new_window', 'multi_window.open_here'], ['restore_windows', 'multi_window.restore'], ['control_wall', 'multi_wall.menu']]) {
    assert(indexHtml.includes(`data-on-click="triggerMenuAction" data-args='["${action}"]'`), action);
    assert(indexHtml.includes(`data-i18n="${key}"`), key);
    assert(toolbars.includes(`case '${action}':`), action);
}
// the pill dock forces the sidebar with !important: the wall must hide it the same way
assert(/body\.omnia-wall-mode #main-topbar \{\s*display: none !important;/.test(read('frontend/css/multi_window.css')));
for (const lang of Object.keys(LOCALES)) {
    for (const key of ['multi_window.open_here', 'multi_window.restore', 'multi_wall.menu', 'multi_wall.help']) assert(LOCALES[lang][key], `${lang} ${key}`);
}
console.log('multi window UI: ok');
