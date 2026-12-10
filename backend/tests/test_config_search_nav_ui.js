#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Configurazione (session 4i): the search box "Cerca un'impostazione" (accents, technical words, role
// filter, the place it opens), the six groups and the old tab names, the side menu per role, the
// warning on unsaved changes, the scanner's short interval list, the "Registra" button of the action
// log and the departments inside the site cards (escaped, sectors not removable).
//
//   node backend/tests/test_config_search_nav_ui.js

const assert = require('assert');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');
const read = rel => fs.readFileSync(path.join(ROOT, rel), 'utf8');
const LOCALES = {};
for (const lang of ['it', 'en', 'de', 'fr', 'es']) LOCALES[lang] = JSON.parse(read(`frontend/js/locales/${lang}.json`));

let lang = 'it';
global.t = (key, params) => {
    assert.ok(key in LOCALES[lang], 'missing key ' + key);
    return LOCALES[lang][key].replace(/\{(\w+)\}/g, (m, n) => (params && n in params ? String(params[n]) : m));
};
global.tOpt = (key, params) => (key in LOCALES[lang] ? t(key, params) : '');
global.escapeHTML = s => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#039;');
let level = 'admin';
const LEVELS = ['read', 'operational', 'management', 'admin'];
global.window = global;
global.canDo = need => LEVELS.indexOf(level) >= LEVELS.indexOf(need);
global.Omnia = { settings: {}, nav: {} };

// ---- a small DOM: elements by id and by attribute, enough for nav.open() ----
function el(attrs) {
    const classes = new Set();
    return {
        attrs: { ...attrs }, id: attrs.id || '', hidden: false, isConnected: true, offsetWidth: 1,
        getAttribute(n) { return n in this.attrs ? this.attrs[n] : null; },
        setAttribute(n, v) { this.attrs[n] = String(v); },
        removeAttribute(n) { delete this.attrs[n]; },
        hasAttribute(n) { return n in this.attrs; },
        classList: {
            add: c => classes.add(c), remove: c => classes.delete(c), contains: c => classes.has(c),
            toggle: (c, on) => (on ? classes.add(c) : classes.delete(c))
        },
        scrollIntoView() { this.scrolled = true; }
    };
}
const nodes = [];
const byId = {};
const root = {
    ...el({}),
    listeners: {},
    addEventListener(type, fn) { this.listeners[type] = fn; },
    querySelectorAll(selector) {
        const attr = selector.replace(/^\[|\]$/g, '');
        return nodes.filter(n => n.hasAttribute(attr));
    },
    querySelector(selector) {
        const m = selector.match(/^\[([\w-]+)="([^"]*)"\]$/);
        return m ? nodes.find(n => n.getAttribute(m[1]) === m[2]) || null : null;
    },
    contains: node => nodes.includes(node)
};
global.document = { getElementById: id => byId[id] || null };

for (const file of ['settings_catalog.js', 'settings_nav.js']) new Function(read('frontend/js/views/' + file))();
const C = Omnia.settings.catalog;
const N = Omnia.settings.nav;

// 1. six groups, in the order of the approved draft
assert.deepStrictEqual(C.groupIds(), ['org', 'account', 'alerts', 'security', 'system', 'modules']);
for (const l of Object.keys(LOCALES)) {
    lang = l;
    for (const id of C.groupIds()) assert.ok(t('config.group.' + id + '.name') && t('config.group.' + id + '.desc'), `${l} ${id}`);
    // every entry has a name and one explanation line in every language
    for (const e of C.entries()) assert.ok(e.name && e.desc && e.where, `${l} ${e.id}`);
}
lang = 'it';

// 2. search: case and accents do not matter, every word must match, names first
const ids = query => C.search(query).map(e => e.id);
assert.strictEqual(ids('verifica')[0], 'sec-twofa', 'verifica → verifica in due passaggi');
assert.deepStrictEqual(ids('VERIFICA DUE'), ids('verifica due'));
assert.ok(ids('privacy').includes('sec-privacy'));
lang = 'de';
assert.ok(ids('datenschutz').includes('sec-privacy'), 'German name');
assert.ok(ids('sicherung').includes('sec-backup'), 'German, no accents needed');
lang = 'fr';
assert.ok(ids('securite').some(id => id.startsWith('sec-')), 'sécurité found without the accent');
lang = 'it';
// technical words match in every language
assert.ok(ids('smtp').includes('item-smtp'));
assert.ok(ids('2fa').includes('sec-twofa'));
assert.ok(ids('gdpr').includes('sec-privacy'));
assert.ok(ids('netflow').includes('mod-flows'));
assert.deepStrictEqual(ids('zzzz nothing'), []);
// V4-12: a word matches from its start only ("tema" is not "sistema")
assert.deepStrictEqual(ids('tema'), [], 'no match inside a word');
assert.ok(ids('sist').some(id => id.startsWith('sec-')), 'the start of a word matches');
assert.ok(ids('autom').includes('sec-automations'));
assert.deepStrictEqual(ids('   '), []);
assert.ok(C.search('a', 5).length <= 5, 'limit');
// the place a hit opens: the group and the element on the page
const smtp = C.search('smtp')[0];
assert.strictEqual(smtp.group, 'alerts');
assert.strictEqual(smtp.anchor, 'email-alerts-settings-card');
const lang_ = C.search('lingua')[0];
assert.deepStrictEqual([lang_.group, lang_.anchor], ['account', 'cfg-lang-select']);
const sched = C.search('scansione automatica')[0];
assert.deepStrictEqual([sched.group, sched.anchor], ['modules', 'cfg-mod-scanner'], 'the scan schedule leads to the scanner link');

// 3. role filter: a Worker does not find the Admin sections and links
level = 'operational';
for (const q of ['smtp', 'privacy', 'autodifesa', 'backup', 'agenti ai']) {
    assert.deepStrictEqual(ids(q).filter(id => !id.startsWith('mod-')), [], `${q} hidden below Admin`);
}
assert.ok(ids('lingua').includes('item-language'), 'own account stays findable');
assert.ok(ids('reparti').includes('item-departments'), 'sites and departments readable by all');
assert.deepStrictEqual(C.sections('security').map(s => s.id), ['automations', 'baseline']);
assert.deepStrictEqual(C.sections('alerts').map(s => s.id), ['desktop', 'more'], 'system notifications are per browser, offered to every role');
assert.deepStrictEqual(C.sections('system').map(s => s.id), ['maintenance']);
// session 4m: the central configuration of the Omnia agents is a section of "Moduli", for Admins only
assert.deepStrictEqual(C.sections('modules').map(s => s.id), ['links'], 'the agents section is hidden below Admin');
assert.deepStrictEqual(ids('heartbeat'), [], 'and not found');
// V4-6: a Local user (one site) is refused the network-wide routes by the server: those sections go
Omnia.access = { reachesWholeNetwork: () => false };
assert.deepStrictEqual(C.sections('org').map(s => s.id), ['sites', 'users']);
assert.deepStrictEqual(C.sections('security').map(s => s.id), ['automations']);
Omnia.access = { reachesWholeNetwork: () => true };
assert.deepStrictEqual(C.sections('org').map(s => s.id), ['sites', 'users', 'assign']);
delete Omnia.access;
// links of "Moduli" follow the pages the user can open; Admin-only saving is told
Omnia.access = { canOpenView: view => view !== 'snmp' };
const links = C.moduleLinks();
assert.ok(!links.some(l => l.id === 'snmp'), 'a page the user cannot open is not linked');
assert.ok(links.every(l => l.adminOnly), 'a Worker sees that an Admin saves these');
level = 'admin';
assert.ok(C.moduleLinks().every(l => !l.adminOnly));
delete Omnia.access;
assert.deepStrictEqual(C.sections('security').map(s => s.id), ['twofa_policy', 'selfdefense', 'automations', 'baseline', 'privacy', 'mcp', 'neighbour']);
assert.deepStrictEqual(C.moduleLinks(C.ALERT_LINKS).map(l => l.id), ['iot', 'servers', 'digests', 'metrics']);
assert.deepStrictEqual(C.sections('modules'), [{ id: 'agents', anchor: 'cfg-agent-config-card' }, { id: 'links', anchor: 'cfg-module-links' }],
    'Moduli: the central agent settings (moved from Endpoint, session 4m), then the links');
const agentHit = C.search('heartbeat')[0];
assert.deepStrictEqual([agentHit.id, agentHit.group, agentHit.anchor], ['sec-agents', 'modules', 'cfg-agent-config-card'], 'found by its technical words');
assert.ok(ids('agenti omnia').includes('sec-agents'), 'and by its name');
assert.ok(!C.entries().some(e => e.id === 'sec-links'), 'the links section itself stays out of the search, its links are found one by one');

// a home install leaves out sites, departments, assignment rules and NIS2; the external AI agents page stays
// (it explains itself there) and the way back from company to private use is a company-only card
C.setPrivate(true);
assert.deepStrictEqual(C.sections('org').map(s => s.id), ['users']);
assert.ok(C.sections('security').some(s => s.id === 'mcp'), 'the MCP page is visible in private use too');
assert.ok(!C.sections('system').some(s => s.id === 'edition'), 'the switch back to private is a company card');
assert.ok(!C.moduleLinks().some(l => l.id === 'compliance'));
assert.deepStrictEqual(ids('reparti'), [], 'departments are not searched at home');
assert.ok(ids('lingua').includes('item-language'));
C.setPrivate(false);
assert.ok(C.sections('system').some(s => s.id === 'edition'), 'a company install offers the way back to private use');
assert.ok(C.moduleLinks().some(l => l.id === 'compliance'));

// 4. old tab names open the group that holds them now
assert.deepStrictEqual(C.LEGACY_TABS.selfdefense, ['security', 'settings-tab-selfdefense']);
assert.deepStrictEqual(C.LEGACY_TABS.network, ['alerts', 'email-alerts-settings-card']);
assert.deepStrictEqual(C.LEGACY_TABS.system, ['system', 'cfg-backup-card']);
assert.deepStrictEqual(C.LEGACY_TABS.warehouses, ['org', 'settings-tab-warehouses']);
for (const [tab, [group, anchor]] of Object.entries(C.LEGACY_TABS)) {
    assert.ok(C.groupIds().includes(group), tab);
    assert.ok(C.group(group).sections.some(s => s[1] === anchor), `${tab}: ${anchor} is a section of ${group}`);
}

// 5. the page frame: home first, a pane per group, the side menu per role, escaped texts
level = 'operational';
let html = N.renderShell({ org: N.section('sites', '<p>x</p>'), security: N.section('automations', '<p>y</p>') });
assert.ok(html.includes('id="cfg-search"') && html.includes('role="combobox"') && !/type="password"/.test(html));
assert.ok(html.includes(`placeholder="${escapeHTML(t('config.search.placeholder'))}"`), 'search box text');
for (const id of C.groupIds()) {
    assert.ok(html.includes(`data-cfg-pane="${id}" hidden`), `pane ${id} starts hidden`);
    assert.ok(html.includes(`id="cfg-tile-status-${id}"`), `tile ${id}`);
}
assert.ok(html.includes('data-cfg-pane="home"'));
assert.ok(!html.includes('settings-tab-selfdefense'), 'no Admin sub-entry in the side menu of a Worker');
assert.ok(html.includes(escapeHTML(JSON.stringify(['security', 'automations-settings-card']))));
assert.strictEqual(N.section('empty', ''), '', 'a section without content is left out');
level = 'admin';
html = N.renderShell({});
assert.ok(html.includes(escapeHTML(JSON.stringify(['security', 'settings-tab-selfdefense']))), 'Admin sub-entry');
for (const btn of html.match(/<button\b[^>]*>/g)) {
    assert.ok(!/\sstyle=/.test(btn), 'no inline style on a button: ' + btn);
}

// 6. navigation: open a group, mark the element, home again
const panes = ['home', ...C.groupIds()].map(id => el({ 'data-cfg-pane': id }));
const sideButtons = ['home', ...C.groupIds()].map(id => el({ 'data-cfg-go': id }));
const sideGroups = C.groupIds().map(id => el({ 'data-cfg-side': id }));
const card = el({ id: 'email-alerts-settings-card' });
nodes.push(...panes, ...sideButtons, ...sideGroups, card);
byId['email-alerts-settings-card'] = card;
N.mount(root, null);
assert.strictEqual(N.current(), 'home', 'the page opens on the summary');
assert.deepStrictEqual(panes.filter(p => !p.hidden).map(p => p.getAttribute('data-cfg-pane')), ['home']);
N.open('alerts', 'email-alerts-settings-card');
assert.strictEqual(N.current(), 'alerts');
assert.deepStrictEqual(panes.filter(p => !p.hidden).map(p => p.getAttribute('data-cfg-pane')), ['alerts']);
assert.strictEqual(sideButtons.find(b => b.getAttribute('data-cfg-go') === 'alerts').getAttribute('aria-current'), 'true');
assert.ok(sideGroups.find(g => g.getAttribute('data-cfg-side') === 'alerts').classList.contains('is-open'));
assert.ok(card.classList.contains('cfg-flash') && card.scrolled, 'the element is marked and shown');
N.open('nonsense');
assert.strictEqual(N.current(), 'home', 'an unknown group falls back to the summary');
N.mount(root, { group: 'security', anchor: 'nowhere' });
assert.strictEqual(N.current(), 'security', 'a start group (old tab, language change) opens');

// a search hit opens its place and empties the box
const box = el({ id: 'cfg-search-results' });
box.innerHTML = '';
box.querySelectorAll = () => [];
const input = el({ id: 'cfg-search' });
input.value = 'posta';
byId['cfg-search-results'] = box;
byId['cfg-search'] = input;
N.search('posta');
assert.ok(!box.hidden && box.innerHTML.includes('Server di <mark>posta</mark>'), 'the matching part is marked');
assert.strictEqual(input.getAttribute('aria-expanded'), 'true');
N.pick(0);
assert.strictEqual(N.current(), 'alerts');
assert.strictEqual(input.value, '');
assert.ok(box.hidden);
// a query is escaped in the "nothing found" line and in the marked names
N.search('<img src=x onerror=alert(1)>');
assert.ok(!box.innerHTML.includes('<img'), 'query escaped');
assert.ok(box.innerHTML.includes('&lt;img'));

// 7. unsaved changes: a typed field marks its section, its save button clears it, leaving asks first
const section = el({ 'data-cfg-section': 'email' });
nodes.push(section);
const field = { ...el({ id: 'smtp-host' }), tagName: 'INPUT', closest: sel => (sel === '[data-cfg-section]' ? section : null) };
const instant = { ...el({ 'data-on-change': 'x' }), tagName: 'INPUT', closest: () => section };
const filter = { ...el({ id: 'user-filter' }), tagName: 'INPUT', closest: () => section };
N.mount(root, null);
root.listeners.input({ isTrusted: true, target: instant });
root.listeners.input({ isTrusted: true, target: filter });
assert.strictEqual(N.hasUnsaved(), false, 'switches saved at once and filters do not count');
root.listeners.input({ isTrusted: false, target: field });
assert.strictEqual(N.hasUnsaved(), false, 'a value set by code does not count');
root.listeners.input({ isTrusted: true, target: field });
assert.strictEqual(N.hasUnsaved(), true);
assert.strictEqual(Omnia.nav.hasUnsavedChanges, N.hasUnsaved, 'the router asks the page');
assert.strictEqual(Omnia.nav.confirmLeave, N.confirmLeave);
const asked = [];
let answer = false;
window.showConfirmDialog = async opts => { asked.push(opts); return answer; };
(async () => {
    assert.strictEqual(await N.confirmLeave(), false, 'Stay keeps the user on the page');
    // V4-11: the sections by name; leaving is the red choice, "Resta qui" the safe one
    assert.strictEqual(asked[0].variant, 'danger');
    assert.strictEqual(asked[0].confirmText, t('config.unsaved.leave'));
    assert.strictEqual(asked[0].cancelText, t('config.unsaved.stay'));
    assert.ok(asked[0].message.includes(t('config.sec.email.name')), asked[0].message);
    assert.strictEqual(N.hasUnsaved(), true);
    // a click on a non-save button of the section keeps the mark, the save button clears it
    const other = { ...el({ 'data-on-click': 'settingsTestEmail' }), closest: sel => (sel.startsWith('button') ? other : section) };
    root.listeners.click({ target: other });
    assert.strictEqual(N.hasUnsaved(), true);
    const save = { ...el({ 'data-on-click': 'Omnia.settings.saveEmailSettings' }), closest: sel => (sel.startsWith('button') ? save : section) };
    root.listeners.click({ target: save });
    assert.strictEqual(N.hasUnsaved(), false, 'saving clears the mark');
    root.listeners.input({ isTrusted: true, target: field });
    answer = true;
    assert.strictEqual(await N.confirmLeave(), true, 'Leave goes on');
    assert.strictEqual(N.hasUnsaved(), false);
    asked.length = 0;
    assert.strictEqual(await N.confirmLeave(), true);
    assert.strictEqual(asked.length, 0, 'nothing to save: no question');

    // the router asks before another page opens (router.js)
    const router = read('frontend/js/router.js');
    assert.ok(/Omnia\.nav\.hasUnsavedChanges\(\)\s*&& !\(await Omnia\.nav\.confirmLeave\(view\)\)\) return;/.test(router), 'router hook');

    // 8. scanner: a short list of intervals and a choice instead of a checkbox
    global.OmniaNightlyScan = undefined;
    Omnia.fleet = {};
    new Function(read('frontend/js/views/fleet_scanner_modals.js'))();
    assert.deepStrictEqual(Omnia.fleet.SCAN_INTERVALS, [5, 10, 15, 30, 60, 120, 240, 360, 720, 1440]);
    let options = Omnia.fleet.buildScanIntervalOptionsHtml(60);
    assert.strictEqual((options.match(/<option/g) || []).length, 10, 'ten choices, not 1440');
    assert.ok(options.includes('<option value="60" selected>1 ora</option>'));
    assert.ok(options.includes('<option value="1440">1 giorno</option>'));
    options = Omnia.fleet.buildScanIntervalOptionsHtml(45);
    assert.ok(options.includes('<option value="45" selected>'), 'a stored value outside the list is kept');
    // V4-8: plain words instead of minutes
    assert.strictEqual(Omnia.fleet.everyText(1440), 'ogni giorno');
    assert.strictEqual(Omnia.fleet.everyText(60), 'ogni ora');
    assert.strictEqual(Omnia.fleet.everyText(120), 'ogni 2 ore');
    assert.strictEqual(Omnia.fleet.everyText(15), 'ogni 15 minuti');
    const later = Omnia.fleet.calcNextRunText(new Date().toISOString(), 1440, true);
    assert.ok(!/min/.test(later) && /\d\d.\d\d/.test(later), 'a day away: the date and the time, not "1440 min": ' + later);
    assert.ok(/min/.test(Omnia.fleet.calcNextRunText(new Date().toISOString(), 30, true)), 'soon: minutes');
    const realNext = Omnia.fleet.calcNextRunText;
    Omnia.fleet.calcNextRunText = () => '—';
    // V4-19: the interval counts only for "Ripeti in automatico"
    assert.ok(/<select id="scan-interval-select" disabled/.test(Omnia.fleet.renderScanSchedulePanel({ auto_enabled: false, interval_minutes: 30 }, true)));
    assert.ok(/<select id="scan-interval-select"  aria-label/.test(Omnia.fleet.renderScanSchedulePanel({ auto_enabled: true, interval_minutes: 30 }, true)));
    const saved = [];
    window.showToast = (message) => saved.push(message);
    const select = { value: '1440', disabled: false };
    const mode = { value: 'manual' };
    byId['scan-interval-select'] = select;
    global.document.querySelector = sel => (sel === 'input[name="scan-mode"]:checked' ? mode : null);
    Omnia.api = { post: async (url, body) => { saved.push(body); return { ok: true, data: { status: 'success' } }; } };
    await window.saveScanConfig();
    assert.strictEqual(select.disabled, true, 'manual: the interval menu is off');
    assert.deepStrictEqual(saved[0], { auto_enabled: false, interval_minutes: 1440 });
    assert.strictEqual(saved[1], t('scanner.schedule.saved_manual'));
    mode.value = 'auto';
    await window.saveScanConfig();
    assert.strictEqual(select.disabled, false);
    assert.strictEqual(saved[3], t('scanner.schedule.saved_auto', { every: 'ogni giorno' }));
    Omnia.fleet.calcNextRunText = realNext;
    Omnia.fleet.calcNextRunText = () => '—';
    const panel = Omnia.fleet.renderScanSchedulePanel({ auto_enabled: true, interval_minutes: 120, last_run: null }, true);
    assert.ok(panel.includes('name="scan-mode" value="auto" checked'), 'auto chosen');
    assert.ok(panel.includes(t('scanner.schedule.manual')) && panel.includes(t('scanner.schedule.auto')));
    assert.ok(panel.includes('id="nightly-scan-hour-slot"'), 'the nightly hour moved here');
    assert.ok(!/type="checkbox"/.test(panel));
    const locked = Omnia.fleet.renderScanSchedulePanel({ auto_enabled: false, interval_minutes: 30 }, false);
    assert.ok(/<fieldset class="scan-schedule-mode" disabled>/.test(locked), 'read-only below Admin');
    assert.ok(locked.includes('name="scan-mode" value="manual" checked'));
    // the old place in Sicurezza › Regole automatiche points to the scanner
    const automations = read('frontend/js/views/settings_automations.js');
    assert.ok(automations.includes("t('config.scan_moved')") && !automations.includes('OmniaNightlyScan.render'));

    // 9. action log: a "Registra" button on a device registration proposal
    const actionLog = read('frontend/js/views/action_log.js');
    assert.ok(/entry\.action === 'register_device' && entry\.status === 'proposed'/.test(actionLog));
    assert.ok(/window\.canDo\('management'\)/.test(actionLog));
    assert.ok(/Omnia\.hardwareTriage\.open\(\{ ip: text\(d\.ip\), mac: text\(d\.mac\), hostname: text\(d\.hostname\), vendor: text\(d\.vendor\) \}\)/.test(actionLog));
    assert.ok(actionLog.includes("t('action_log.button.register')"));

    // 10. sites with their departments: escaped names, sectors not removable, a site's form posts its id
    let apiCalls = [];
    let departments = [];
    Omnia.api = {
        get: async url => { apiCalls.push(['GET', url]); return { ok: true, data: departments }; },
        post: async (url, body) => { apiCalls.push(['POST', url, body]); return { ok: true, status: 200 }; },
        delete: async url => { apiCalls.push(['DELETE', url]); return { ok: true, status: 200 }; }
    };
    window.showToast = () => {};
    new Function(read('frontend/js/views/settings_sites.js'))();
    const S = Omnia.settings.sites;
    const EVIL = '<img src=x onerror=alert(1)>';
    level = 'management';
    const grid = S.gridHtml([{ id: 7, name: EVIL, city: 'Hannover', address: EVIL }]);
    assert.ok(!grid.includes('<img'), 'site fields escaped');
    assert.ok(grid.includes('id="cfg-site-depts-7"') && grid.includes('id="cfg-site-depts-none"'));
    const slot7 = el({ id: 'cfg-site-depts-7' });
    const none = el({ id: 'cfg-site-depts-none' });
    byId['cfg-site-depts-7'] = slot7;
    byId['cfg-site-depts-none'] = none;
    departments = [
        { name: EVIL, warehouse_id: 7, source: 'department' },
        { name: 'Office', warehouse_id: null, source: 'department' },
        { name: 'Shipping', warehouse_id: null, source: 'sector' },
        'Old plain name'
    ];
    await S.load();
    assert.deepStrictEqual(apiCalls[0], ['GET', '/api/departments?detail=1']);
    assert.ok(!slot7.innerHTML.includes('<img') && slot7.innerHTML.includes('&lt;img'), 'department names escaped');
    assert.ok(slot7.innerHTML.includes('data-on-submit="Omnia.settings.sites.add"'), 'add form for Managers');
    assert.ok(!none.hidden && none.innerHTML.includes('Office') && none.innerHTML.includes('Old plain name'));
    const shippingChip = none.innerHTML.split('<li').find(li => li.includes('Shipping'));
    assert.ok(shippingChip.includes(t('config.dept.from_structure')) && !shippingChip.includes('sites.remove'), 'a sector is removed in Structure Monitor only');
    assert.ok(/class="btn btn-icon btn-ghost btn-sm" aria-label="/.test(slot7.innerHTML), 'icon button with its label');
    byId['cfg-dept-new-7'] = { value: '  Lab  ' };
    await S.add(7, { preventDefault() {} });
    assert.deepStrictEqual(apiCalls.find(c => c[0] === 'POST'), ['POST', '/api/departments', { name: 'Lab', warehouse_id: 7 }]);
    apiCalls = [];
    byId['cfg-dept-new-7'] = { value: 'office' };
    await S.add(7, {});
    assert.ok(!apiCalls.some(c => c[0] === 'POST'), 'an existing name is not sent again');
    window.showConfirmDialog = async opts => { asked.push(opts); return true; };
    await S.remove('A/B');
    assert.strictEqual(asked.pop().variant, 'danger');
    assert.ok(apiCalls.some(c => c[0] === 'DELETE' && c[1] === '/api/departments/A%2FB'));
    level = 'read';
    await S.load();
    assert.ok(!slot7.innerHTML.includes('cfg-dept-add') && !slot7.innerHTML.includes('sites.remove'), 'read-only below Manager');

    // 12. V4-1: `hidden` wins over the display rules of config.css (one group at a time); V3-23: nothing
    // in the page forces a horizontal scroll
    const css = read('frontend/css/config.css');
    assert.match(css, /\.cfg-shell \[hidden\],\s*\.scan-schedule \[hidden\] \{ display: none !important; \}/);
    assert.ok(css.indexOf('.cfg-shell [hidden]') > css.indexOf('.cfg-group { display: flex'), 'after the display rules');
    assert.match(css, /grid-template-columns: repeat\(auto-fill, minmax\(min\(16em, 100%\), 1fr\)\)/);
    assert.match(css, /\.cfg-shell \.settings-card \{ overflow-x: auto; \}/);
    assert.match(css, /@container \(max-width: 760px\)/);

    // 13. V4-18: a Local user gets a calm line in the action log, no request and no error
    const logRoot = { innerHTML: '', isConnected: true };
    const logCalls = [];
    Omnia.api = { get: async url => { logCalls.push(url); return { ok: false, status: 403, data: {} }; } };
    Omnia.access = { reachesWholeNetwork: () => false };
    global.showToast = () => {};
    new Function(read('frontend/js/views/action_log.js'))();
    await window.renderActionLogView(logRoot);
    assert.deepStrictEqual(logCalls, [], 'no refused request');
    assert.ok(logRoot.innerHTML.includes(escapeHTML(t('login_i18n.scope_denied_toast'))));
    assert.ok(!logRoot.innerHTML.includes(t('action_log.error.load')));
    Omnia.access = { reachesWholeNetwork: () => true };
    await window.renderActionLogView(logRoot);
    assert.ok(logRoot.innerHTML.includes(escapeHTML(t('login_i18n.scope_denied_toast'))), 'a 403 is told calmly too');
    delete Omnia.access;

    // 14. the summary: backups from the files and the automatic backup (V4-9), the scan schedule only
    // for users who reach the whole network (V4-6), one tile again on demand (V4-3, V4-10)
    level = 'admin';
    const answers = {};
    const asked2 = [];
    Omnia.api = { get: async url => { asked2.push(url); return url in answers ? { ok: true, data: answers[url] } : { ok: false, status: 404 }; } };
    window.currentUser = { username: 'a', role: 'Administrator' };
    Omnia.settings.roleName = r => r;
    new Function(read('frontend/js/views/settings_status.js'))();
    const tiles = {};
    for (const g of ['org', 'account', 'alerts', 'security', 'system', 'modules']) byId['cfg-tile-status-' + g] = tiles[g] = { innerHTML: '' };
    byId['cfg-attention'] = { hidden: true, textContent: '' };
    answers['/api/system/backup/list'] = { backups: [] };
    answers['/api/system/backup/auto'] = { enabled: true, hour: 2, minute: 30, last: { status: 'ok', at: '2026-11-19T06:05:00Z' } };
    await Omnia.settings.status.load({ warehouses: [{ id: 1 }], user: { username: 'a', role: 'Administrator' } });
    assert.ok(!tiles.system.innerHTML.includes(escapeHTML(t('config.status.backup_none'))), 'an automatic backup counts');
    assert.ok(tiles.system.innerHTML.includes(escapeHTML(t('config.status.backup_last', { date: '' })).slice(0, 10)));
    answers['/api/system/backup/auto'] = { enabled: true, hour: 2, minute: 30, last: { status: 'failed', at: '2026-11-19T06:05:00Z' } };
    await Omnia.settings.status.refresh('system');
    assert.ok(tiles.system.innerHTML.includes('cfg-st-warn'), 'a failed automatic backup is something to look at');
    level = 'operational';
    window.currentUser = { username: 'w', role: 'Worker', scope: 'Local' };
    Omnia.access = { reachesWholeNetwork: () => false, canOpenView: () => true };
    asked2.length = 0;
    await Omnia.settings.status.refresh('modules');
    assert.ok(!asked2.includes('/api/it-assets/scan-config'), 'no network-wide request for a Local user');
    Omnia.access = { reachesWholeNetwork: () => true, canOpenView: () => true };
    answers['/api/it-assets/scan-config'] = { auto_enabled: true, interval_minutes: 1440 };
    await Omnia.settings.status.refresh('modules');
    assert.ok(tiles.modules.innerHTML.includes(escapeHTML(t('config.status.autoscan_on', { interval: 'ogni giorno' }))));
    delete Omnia.access;
    level = 'admin';

    // 15. V4-2: "Nuovo hardware" offers the departments of Sedi e reparti and sends them by name
    Omnia.hardwareTriage = {};
    new Function(read('frontend/js/views/hardware_triage_api.js'))();
    const HT = Omnia.hardwareTriage.api;
    Omnia.api = { get: async url => (url === '/api/fleet/sectors'
        ? { sectors: [{ ID: 4, Nome: 'Cardiologia', Icona: '❤️' }] }
        : [{ name: 'Cardiologia', warehouse_id: null, source: 'sector' }, { name: 'Ufficio', warehouse_id: 7, source: 'department' }, { name: 'cardiologia', source: 'department' }]) };
    const offered = await HT.loadSectors();
    assert.deepStrictEqual(offered.map(o => o.id), [4, 'dept:Ufficio'], 'sectors first, then departments that are not a sector');
    assert.deepStrictEqual(HT.assignBody({ area: 'it', type: 'PC Fisso', name: 'PC', sectorId: 'dept:Ufficio' }),
        { area: 'it', type: 'PC Fisso', name: 'PC', department: 'Ufficio' });
    assert.deepStrictEqual(HT.assignBody({ area: 'it', type: 'PC Fisso', name: 'PC', sectorId: '4' }),
        { area: 'it', type: 'PC Fisso', name: 'PC', department_id: 4 });
    for (const l of Object.keys(LOCALES)) {
        assert.ok(LOCALES[l]['hardware_triage.no_departments'].includes(LOCALES[l]['config.sec.sites.name']), `${l} no_departments`);
    }

    // 16. V4-4: a saved site keeps Configurazione on Organizzazione
    const whModals = read('frontend/js/views/settings_warehouse_modals.js');
    assert.ok(!whModals.includes("loadView('settings'") && (whModals.match(/Omnia\.settings\.redraw\('org', 'settings'/g) || []).length === 2);
    // V4-5: the notice shows the ping counts only for a ping
    assert.match(read('frontend/js/views/it_assets_tables.js'), /\$\{params\.scanned === undefined \? '' : `<div/);
    // V4-17: no technical scope badges left in Configurazione
    for (const f of ['settings_sections.js', 'settings_session_timeout.js', 'settings_defence_watch.js', 'settings_my_menu.js']) {
        assert.ok(!read('frontend/js/views/' + f).includes('scope-badge'), f);
    }

    // 11. texts that point to a place name the new groups
    for (const l of Object.keys(LOCALES)) {
        const d = LOCALES[l];
        assert.ok(d['assignment_rules.no_departments'].includes(d['config.group.org.name']), `${l} no_departments names Organizzazione`);
        assert.ok(d['assignment_rules.no_departments'].includes(d['config.sec.sites.name']), `${l} no_departments names Sedi e reparti`);
    }

    console.log('OK: Configurazione search, groups, old tab names, unsaved changes, scanner schedule, Registra and departments');
})().catch(err => {
    console.error(err);
    process.exit(1);
});
