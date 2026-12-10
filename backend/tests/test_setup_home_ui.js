// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Session 4j: what Omnia shows after the first run (frontend/js/views/setup_home.js), from
// GET /api/system/first-steps mocked. Checks: a private installation's menu keeps the entries the
// server lists (Home, Devices, Alerts) under their simple names and keeps the others in "My menu";
// its home view is "Your home network" with three steps and the switch to company only when the
// server allows it; a company's home view is the Structure Monitor with the "First steps" on top,
// for the Admin level only, until all are done or hidden; texts in five languages; kit buttons only.
//
//   node backend/tests/test_setup_home_ui.js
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
const fill = (text, params) => text.replace(/\{(\w+)\}/g, (m, name) => (name in params ? String(params[name]) : m));
const esc = v => String(v).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#039;' })[c]);
global.t = (key, params = {}) => (key in EN ? fill(EN[key], params) : key);
global.escapeHTML = esc;
global.currentUser = null;
let admin = true;
const win = { canDo: level => (level === 'admin' ? admin : true) };

// a home view root: what is inserted on top, and the few elements the module wires
function stub() {
    return { hidden: false, listeners: {}, addEventListener(type, fn) { this.listeners[type] = fn; }, focus() {} };
}
function rootOf(html, banners) {
    return {
        html, inserted: [],
        insertAdjacentHTML(where, markup) { this.inserted.push([where, markup]); },
        querySelector: sel => (sel.startsWith('#setup-home-switch') ? null : Object.assign(stub(), { querySelectorAll: () => [], querySelector: () => stub() })),
        querySelectorAll: sel => (sel.includes('alert-channel-banner') ? banners || [] : [])
    };
}
function content(banners) {
    return { nodeType: 1, _html: '', firstElementChild: null, querySelector: () => null,
        set innerHTML(v) { this._html = v; this.firstElementChild = rootOf(v, banners); }, get innerHTML() { return this._html; } };
}
global.getAppContentArea = () => null;
global.document = { getElementById: () => null, createElement: () => ({}), head: { appendChild() {} } };
global.sessionStorage = { setItem() {} };

let answer = null;
const baseRendered = [];
let baseFails = false;
win.renderStructureMonitorView = async target => { if (baseFails) throw new Error('boom'); baseRendered.push(target); target.innerHTML = '<div class="structure"></div>'; };
const MENU = ['monitor-struttura', 'registro-disconnessioni', 'scanner-lan', 'conformita', 'dispositivi-non-autorizzati', 'incidenti-nis2']
    .map(key => ({ key, label: `L:${key}`, title: `T:${key}`, visible: true }));
global.Omnia = { api: { get: async () => answer, put: async () => ({}) }, nav: { menuItems: () => MENU.map(item => Object.assign({}, item)) } };
new Function('window', read('frontend/js/views/setup_home.js'))(win);

const PRIVATE = { install_kind: 'private', hidden: false, can_switch: true, menu: ['monitor-struttura', 'scanner-lan', 'dispositivi-non-autorizzati'],
    steps: [{ id: 'first_scan', done: true }, { id: 'agents', done: false }, { id: 'alerts', done: false }] };
const COMPANY = { install_kind: 'company', hidden: false, can_switch: false, menu: null,
    steps: ['sites', 'colleagues', 'agents', 'first_scan', 'alerts'].map((id, i) => ({ id, done: i === 1 })) };

(async () => {
    // private use: the home network page instead of the Structure Monitor
    answer = PRIVATE;
    const home = content();
    await win.renderStructureMonitorView(home);
    assert.strictEqual(baseRendered.length, 0, 'no Structure Monitor for private use');
    const page = home.innerHTML;
    assert.ok(page.includes(esc(EN['setup_home.home.title'])) && page.includes(esc(fill(EN['setup_home.home.intro'], { count: 3 }))));
    for (const key of ['setup_home.home.scan', 'setup_home.home.agent', 'setup_home.home.alerts']) assert.ok(page.includes(esc(EN[key])), key);
    assert.strictEqual((page.match(/data-setup-step="/g) || []).length, 2, 'a done step has no button');
    assert.ok(page.includes(esc(EN['setup_home.done'])));
    assert.ok(page.includes(esc(EN['setup_home.switch.open'])) && /id="setup-home-org"[^>]*autocomplete="off"/.test(page), 'switch to company for an administrator');
    assert.ok(!/style="/.test(page) && !/class="(panel-btn|btn primary)/.test(page), 'kit buttons, no inline styles');
    const cards = page.slice(page.indexOf('setup-home-steps'), page.indexOf('setup-home-switch'));
    assert.deepStrictEqual(cards.match(/class="btn btn-sm btn-primary" data-setup-step="(\w+)"/g).length, 1, 'one main action');
    assert.ok(cards.includes('btn-primary" data-setup-step="agents"'), 'the first step left is the main action');
    answer = Object.assign({}, PRIVATE, { can_switch: false });
    admin = false;
    await win.renderStructureMonitorView(home);
    assert.ok(!home.innerHTML.includes('setup-home-switch'), 'no switch below Admin');
    // V3-18: connecting a PC and the alerts are an administrator's: the others are told so, no button
    assert.strictEqual((home.innerHTML.match(/data-setup-step="/g) || []).length, 0, 'no buttons below Admin');
    assert.strictEqual((home.innerHTML.match(new RegExp(esc(EN['setup_home.ask_admin']), 'g')) || []).length, 2);
    admin = true;
    console.log('ok   private use: "Your home network", three steps, switch for administrators only');

    // the simplified menu: the server's entries under their simple names; every other area stays
    // offered in "My menu" (the server's hidden list hides it until the user brings it back)
    const items = Omnia.nav.menuItems();
    const renamed = items.filter(item => item.label !== `L:${item.key}`).map(item => [item.key, item.label]);
    assert.deepStrictEqual(renamed, [['monitor-struttura', EN['setup_home.menu.home']], ['scanner-lan', EN['setup_home.menu.devices']],
        ['dispositivi-non-autorizzati', EN['setup_home.menu.alerts']]]);
    assert.deepStrictEqual(items.filter(item => item.visible).map(item => item.key), MENU.map(item => item.key), 'no area leaves My menu');
    console.log('ok   private menu: Home, Devices, Alerts renamed, every area still offered');

    // never a blank page: when drawing the home view fails, a message and a retry take its place
    answer = COMPANY;
    const failing = content();
    const quiet = console.error;
    console.error = () => {};
    baseFails = true;
    await win.renderStructureMonitorView(failing);
    baseFails = false;
    console.error = quiet;
    assert.ok(failing.innerHTML.includes(esc(EN['setup_home.render_failed'])) && failing.innerHTML.includes('setup-home-retry'), 'a failed home view says so, it is not blank');
    console.log('ok   a failed home view is not blank');

    // company: the Structure Monitor with the first steps on top, for the Admin level
    answer = COMPANY;
    const view = content();
    await win.renderStructureMonitorView(view);
    assert.strictEqual(baseRendered.length, 1);
    const [[where, list]] = view.firstElementChild.inserted;
    assert.strictEqual(where, 'afterbegin');
    assert.ok(list.includes(esc(EN['setup_home.first_steps.title'])) && list.includes(esc(fill(EN['setup_home.first_steps.progress'], { done: 1, total: 5 }))));
    assert.ok(/<progress max="5" value="1"><\/progress>/.test(list));
    for (const id of ['sites', 'colleagues', 'agents', 'first_scan', 'alerts']) assert.ok(list.includes(esc(EN[`setup_home.step.${id}`])), id);
    assert.strictEqual((list.match(/data-setup-step="/g) || []).length, 4);
    // V3-18: the sites open the sites, the sector templates have their own button
    assert.ok(list.includes(`data-setup-extra="sites">${esc(EN['setup_home.step.sites_templates'])}`));
    // V3-19: always right below the alert banner, wherever it arrived first
    const banner = { inserted: [], insertAdjacentHTML(where, markup) { this.inserted.push([where, markup]); } };
    const withBanner = content([banner]);
    await win.renderStructureMonitorView(withBanner);
    assert.strictEqual(withBanner.firstElementChild.inserted.length, 0);
    assert.strictEqual(banner.inserted.length, 1);
    assert.strictEqual(banner.inserted[0][0], 'afterend');
    assert.ok(!/style="/.test(list) && list.includes('btn btn-ghost btn-sm'), 'kit buttons');
    assert.strictEqual(Omnia.nav.menuItems().filter(item => item.visible).length, MENU.length, 'the full menu');
    for (const [label, data, isAdmin] of [['hidden', Object.assign({}, COMPANY, { hidden: true }), true],
        ['all done', Object.assign({}, COMPANY, { steps: COMPANY.steps.map(s => ({ id: s.id, done: true })) }), true],
        ['below Admin', COMPANY, false]]) {
        answer = data;
        admin = isAdmin;
        const again = content();
        await win.renderStructureMonitorView(again);
        assert.strictEqual(again.firstElementChild.inserted.length, 0, label);
    }
    console.log('ok   company: first steps on the Structure Monitor, not when hidden, done or below Admin');

    // the click event of the view's refresh button is not a target
    admin = true;
    answer = COMPANY;
    await win.renderStructureMonitorView({ type: 'click' });
    console.log('ok   refresh with an event does not throw');

    const keys = Object.keys(EN).filter(key => key.startsWith('setup_home.'));
    assert.strictEqual(keys.length, 44, keys.join(' '));
    for (const lang of Object.keys(LOCALES)) for (const key of keys) assert.ok(String(LOCALES[lang][key] || '').trim(), `${lang}: ${key}`);
    console.log('ok   texts in five languages');
    console.log('\nsetup home: all tests passed');
})().catch(err => {
    console.error(err);
    process.exit(1);
});
