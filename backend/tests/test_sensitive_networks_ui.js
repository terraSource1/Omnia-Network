// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Session 19e, part D: the sensitive networks list (frontend/js/views/sensitive_networks.js), the
// automations hub that refreshes the topbar count however it closes (components/agent_hub.js) and
// "My menu" opened from the user menu of the top bar (views/settings_my_menu.js). No password field
// is involved.
//
//   node backend/tests/test_sensitive_networks_ui.js
const assert = require('assert');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');
const read = rel => fs.readFileSync(path.join(ROOT, rel), 'utf8');

new Function('window', read('frontend/js/core.js').match(/window\.escapeHTML = function[\s\S]*?\n\};/)[0])(global);

const host = {};
new Function('window', read('frontend/js/locales/en.js'))(host);
const EN = host.omniaLocales.en;
global.t = (key, params = {}) => {
    if (!(key in EN)) return key;
    return EN[key].replace(/\{(\w+)\}/g, (m, name) => (name in params ? String(params[name]) : m));
};

const EVIL = '<img src=x onerror=alert(1)>';

// ---- a tiny DOM: the shared dialog and the query selectors the modules use ----
function element(id) {
    const listeners = {};
    return {
        id,
        style: { display: 'none' },
        innerHTML: '',
        addEventListener(type, fn) { (listeners[type] = listeners[type] || []).push(fn); },
        removeEventListener(type, fn) { listeners[type] = (listeners[type] || []).filter(f => f !== fn); },
        dispatch(type, event) { (listeners[type] || []).forEach(fn => fn(event)); },
        listeners,
        querySelector(selector) { return selector === '.agent-cards-grid' && this.innerHTML.includes('agent-cards-grid') ? {} : null; },
    };
}
const overlay = element('modal-overlay');
const content = element('modal-content-area');
const menuRoot = element('my-menu-root'); // the <div class="my-menu-root"> inside the dialog
const elements = { 'modal-overlay': overlay, 'modal-content-area': content };
global.document = {
    getElementById: id => elements[id] || null,
    querySelectorAll: selector => (selector === '.my-menu-root' && content.innerHTML.includes('class="my-menu-root"') ? [menuRoot] : []),
    querySelector: () => null,
};

// MutationObserver stand-in: style changes are reported when the test calls flush()
const observers = [];
global.MutationObserver = class {
    constructor(callback) { this.callback = callback; this.active = false; observers.push(this); }
    observe() { this.active = true; }
    disconnect() { this.active = false; }
};
const flush = () => observers.filter(o => o.active).forEach(o => o.callback([]));

const windowMock = { currentLang: 'en', canDo: () => true, hideModalOverlay: () => { overlay.style.display = 'none'; flush(); } };
global.window = windowMock;
global.Omnia = { api: {}, nav: {}, access: {}, settings: {} };
windowMock.Omnia = global.Omnia;
for (const file of ['frontend/js/views/sensitive_networks.js', 'frontend/js/components/agent_hub.js', 'frontend/js/views/settings_my_menu.js']) {
    new Function('window', 'document', read(file))(windowMock, global.document);
}

// ---- sensitive networks ----
const S = Omnia.sensitiveNetworks;
assert.deepStrictEqual(S.cleanRow({ network: ' 10.20.0.0/16 ', kind: 'medical', gentle_identification: true }), { network: '10.20.0.0/16', kind: 'medical', gentle: true });
assert.deepStrictEqual(S.cleanRow({ network: '172.16.0.0/24', kind: 'industrial', gentle_identification: true }), { network: '172.16.0.0/24', kind: 'industrial', gentle: false }, 'industrial rows never keep the gentle identification');
assert.strictEqual(S.cleanRow({ network: 'x', kind: 'office' }).kind, 'medical', 'an unknown kind is read as medical (the safest)');
assert.deepStrictEqual(S.payload([{ network: '', kind: 'medical' }, { network: '10.1.0.0/16', kind: 'industrial', gentle: true }]),
    [{ network: '10.1.0.0/16', kind: 'industrial', gentle_identification: false }], 'empty rows are left out');

Object.assign(S.state, { rows: [S.cleanRow({ network: '10.20.0.0/16', kind: 'medical', gentle_identification: true }), S.cleanRow({ network: EVIL, kind: 'industrial' })], error: EVIL, message: EVIL });
let html = S.html();
assert.ok(!html.includes(EVIL), 'networks, errors and messages are escaped');
assert.ok(!/type="password"/.test(html));
assert.ok(html.includes(escapeHTML(t('sensitive_networks.gentle_never'))), 'industrial rows say the gentle identification never runs there');
assert.strictEqual((html.match(/role="switch"/g) || []).length, 1, 'only the medical row has the switch');
assert.ok(html.includes(escapeHTML(t('sensitive_networks.kind.industrial_help'))) && html.includes(escapeHTML(t('sensitive_networks.kind.medical_help'))), 'a short explanation per kind');
S.setKind(0, 'industrial');
assert.deepStrictEqual(S.state.rows[0], { network: '10.20.0.0/16', kind: 'industrial', gentle: false }, 'switching to industrial turns the gentle identification off');
S.state.rows = Array.from({ length: 64 }, (_, i) => S.cleanRow({ network: `10.${i}.0.0/16` }));
S.state.max = 64;
S.addRow();
assert.strictEqual(S.state.rows.length, 64, 'no row beyond the maximum');
assert.ok(/disabled data-on-click="Omnia.sensitiveNetworks.addRow"/.test(S.html()));
for (const key of Object.keys(EN).filter(k => k.startsWith('sensitive_networks.'))) {
    for (const lang of ['it', 'de', 'fr', 'es']) {
        const other = {};
        new Function('window', read(`frontend/js/locales/${lang}.js`))(other);
        assert.ok(other.omniaLocales[lang][key], `${key} in ${lang}`);
    }
}

// ---- automations hub: Escape or a click outside refresh the count once ----
const P = windowMock.OmniaPowerTools;
let refreshed = 0;
P.refreshAutomationCount = () => { refreshed += 1; };
overlay.style.display = 'flex';
content.innerHTML = '<div class="agent-cards-grid"></div>';
P.watchAgentHubClose(overlay, content);
P.watchAgentHubClose(overlay, content);
assert.strictEqual(overlay.listeners.click.length, 1, 'one watcher per opening');
overlay.style.display = 'none'; // Escape: power_tools.js hides the dialog directly
flush();
assert.strictEqual(refreshed, 1, 'closing with Escape refreshes the count');
assert.strictEqual(overlay.listeners.click.length, 0, 'the watcher is gone once closed');
flush();
assert.strictEqual(refreshed, 1, 'only once');

overlay.style.display = 'flex';
P.watchAgentHubClose(overlay, content);
overlay.dispatch('click', { target: content });
assert.strictEqual(overlay.style.display, 'flex', 'a click inside the dialog does not close it');
overlay.dispatch('click', { target: overlay });
assert.strictEqual(overlay.style.display, 'none', 'a click outside closes the hub');
assert.strictEqual(refreshed, 2, 'and refreshes the count');

overlay.style.display = 'flex';
P.watchAgentHubClose(overlay, content);
P.closeAgentHub();
assert.strictEqual(refreshed, 3, 'the close button refreshes it once, not twice');
P.closeAgentHub(); // no watcher, dialog already closed: still a fresh count
assert.strictEqual(refreshed, 4);

// ---- My menu from the user menu of the top bar ----
let saved = null;
Omnia.nav.menuItems = () => [
    { key: 'monitor-struttura', label: 'Structure', visible: true, action: 'monitor' },
    { key: 'iot', label: EVIL, visible: true, action: 'iot' },
];
Omnia.access.canOpenView = () => true;
Omnia.api.get = async () => ({ hidden: ['iot'] });
Omnia.api.put = async (url, body) => { saved = body; return body; };
(async () => {
    overlay.style.display = 'none';
    await Omnia.settings.myMenu.openModal();
    assert.strictEqual(overlay.style.display, 'flex', 'the dialog opens');
    assert.ok(menuRoot.innerHTML.includes('my-menu-card') && content.innerHTML.includes('data-on-click="hideModalOverlay"'), 'the card and a close button');
    assert.ok(!menuRoot.innerHTML.includes(EVIL), 'menu labels are escaped');
    assert.ok(menuRoot.innerHTML.includes('my-menu-row-hidden'), 'the stored choice is shown');
    await Omnia.settings.myMenu.toggle('iot', true);
    assert.deepStrictEqual(saved, { hidden: [] }, 'the choice is saved for the user');
    const index = read('frontend/index.html');
    assert.ok(/id="dropdown-item-mymenu"[^>]*data-on-click="runProfileMenuItem" data-args='\["mymenu"\]'/.test(index), 'the user menu of the top bar has the entry');
    assert.ok(/item === 'mymenu'[\s\S]*?myMenu\.openModal\(\)/.test(read('frontend/js/shell_actions.js')), 'and opens the dialog');
    console.log('OK: sensitive networks UI, automations hub close, My menu from the user menu');
})().catch(e => { console.error(e); process.exit(1); });
