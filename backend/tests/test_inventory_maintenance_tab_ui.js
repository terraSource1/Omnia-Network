// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Session 20x C: maintenance inside the hardware inventory, with mocked API answers.
//  1. The menu has no Maintenance entry any more (the inventory entry is lit on the maintenance
//     tab); a user given the maintenance area without the inventory one keeps an entry.
//  2. Old links: loadView('manutenzione' | 'maintenance' | 'valutazioni' | 'manutenzione-operativa')
//     opens the inventory page on its Maintenance tab (router.js); the calendar badge still calls
//     loadView('manutenzione').
//  3. The inventory page: two tabs for a user with both rights, one tab and no bar otherwise, no
//     maintenance request below Operator; the devices saved on other pages, escaped, 0 hidden.
//  4. The device window: "Details" / "Maintenance" tabs, the device's next due item, signals and
//     history from its key `it:<MAC>`, escaped; "Record a check" opens the maintenance form, which
//     comes back to the device once saved; read only below Management; no tab without the rights.
//  5. Delete asks first and never says "deleted" when the server refused (404 or 403).
//  6. Every new text in five languages.
//
//   node backend/tests/test_inventory_maintenance_tab_ui.js
const assert = require('assert');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');
const read = rel => fs.readFileSync(path.join(ROOT, rel), 'utf8');

new Function('window', read('frontend/js/core.js').match(/window\.escapeHTML = function[\s\S]*?\n\};/)[0])(global);
const LANGS = ['it', 'de', 'en', 'fr', 'es'];
const LOCALES = {};
for (const lang of LANGS) {
    const host = {};
    new Function('window', read(`frontend/js/locales/${lang}.js`))(host);
    LOCALES[lang] = host.omniaLocales[lang];
}
const EN = LOCALES.en;
global.t = (key, params = {}) => {
    if (!(key in EN)) throw new Error('missing key ' + key);
    return EN[key].replace(/\{(\w+)\}/g, (m, name) => (name in params ? String(params[name]) : m));
};
global.tOpt = () => '';
const EVIL = '<img src=x onerror=alert(1)>';
const MAC = 'aa-bb-cc-00-00-01';
const KEY = 'it:AA:BB:CC:00:00:01';

// ---- a tiny DOM: an element with an id in an element's markup becomes a child when asked for ----
class El {
    constructor(id, parent, attrs) {
        this.id = id;
        this.parent = parent || null;
        this._html = '';
        this.kids = new Map();
        this.style = {};
        this.hidden = /\shidden[\s>]|\shidden$/.test(attrs || '');
        this.isConnected = true;
        const classes = new Set();
        this.classList = { add: c => classes.add(c), remove: c => classes.delete(c), toggle: (c, on) => (on ? classes.add(c) : classes.delete(c)), contains: c => classes.has(c) };
        this.attrs = {};
    }
    get innerHTML() { return this._html; }
    set innerHTML(v) { this._html = String(v); this.kids.clear(); }
    setAttribute(k, v) { this.attrs[k] = String(v); }
    querySelector(selector) { const m = /^#([\w-]+)$/.exec(selector); return m ? find(this, m[1]) : null; }
    insertAdjacentHTML(where, html) { (this.parent || this)._html += html; }
    replaceChildren() { this.innerHTML = ''; }
}
function find(el, id) {
    if (el.kids.has(id)) return el.kids.get(id);
    const m = new RegExp(`<[a-z]+([^>]*\\sid="${id}"[^>]*)>`).exec(el._html);
    if (m) {
        const kid = new El(id, el, m[1]);
        el.kids.set(id, kid);
        return kid;
    }
    for (const kid of el.kids.values()) {
        const found = find(kid, id);
        if (found) return found;
    }
    return null;
}
const root = new El('root');
root._html = '<div id="content"></div><div id="modal-content-area"></div><div id="modal-overlay"></div>';
global.document = {
    getElementById: id => find(root, id),
    querySelector: sel => (sel === '.content-view' ? find(root, 'content') : null),
    querySelectorAll: () => [],
    createElement: () => new El('made', find(root, 'content')),
    body: { appendChild() {} },
};
const modalArea = () => find(root, 'modal-content-area');

// ---- the app around the modules ---------------------------------------------------------------------
const LEVELS = { read: 0, operational: 1, management: 2, admin: 3 };
let role = 'management';
let areas = null; // null: every view
const views = [];
const toasts = [];
let confirmAnswer = true;
global.window = global;
global.canDo = level => LEVELS[role] >= LEVELS[level];
global.showToast = (msg, type) => toasts.push([msg, type]);
global.showConfirmDialog = async opts => { confirms.push(opts); return confirmAnswer; };
const confirms = [];
global.closeModal = () => { find(root, 'modal-overlay').style.display = 'none'; };
global.getAppContentArea = () => find(root, 'content');
global.addEventListener = () => {};
global.currentLang = 'en';
global.currentUser = { username: 'mario', role: 'Administrator' };
global.sessionStorage = { setItem() {}, getItem: () => null };
global.Omnia = {
    access: { canOpenView: view => areas === null || areas.some(a => (view === a) || (a === 'manutenzione' && ['manutenzione', 'maintenance'].includes(view))) },
    nav: {}, fleet: {}, api: {}, status: { isOnline: () => true },
};
new Function('window', read('frontend/js/icons.js'))(global); // the views draw their icon buttons with Omnia.icons

// ---- mocked API -------------------------------------------------------------------------------------
const gets = [];
const writes = [];
let deleteStatus = 200;
const answer = (data, status = 200) => ({ ok: status < 400, status, data });
Omnia.api.get = async url => {
    gets.push(url);
    const [p, q] = url.split('?');
    const params = new URLSearchParams(q || '');
    if (p === '/api/maintenance/assets') return answer({ items: [], total: { snmp: 3, ot: 0, ssh: 1, winrm: 0, agent: 0 }[params.get('kind')] });
    if (p === '/api/maintenance/due') {
        return answer({ items: [
            { id: 7, plan_id: 1, asset_key: KEY, kind: 'cleaning', due_date: '2026-12-01', state: 'scheduled' },
            { id: 6, plan_id: 2, asset_key: KEY, kind: 'inspection', due_date: '2026-11-01', state: 'overdue' },
        ], counts: {} });
    }
    if (p === '/api/maintenance/signals') return answer({ items: [{ key: KEY, code: 'printer_supply_low', severity: 'warning', params: {} }] });
    if (p === '/api/maintenance/checks') return answer({ items: [{ id: 3, asset_key: KEY, state: 'ok', score: 4, notes: EVIL, operator: EVIL, checked_on: '2026-10-01' }], total: 1 });
    if (p === '/api/it-assets/devices') return answer({ devices: inventory });
    return answer(null);
};
const write = method => async (url, body, opts) => {
    writes.push([method, url, body]);
    if (method === 'DELETE' && opts && opts.withStatus) return answer({ detail: 'x' }, deleteStatus);
    return { item: { id: 99 } };
};
Omnia.api.post = write('POST');
Omnia.api.put = write('PUT');
Omnia.api.delete = write('DELETE');

const inventory = [{ ID: 1, MAC_Address: MAC, Nome: EVIL, Tipo_Dispositivo: 'Stampante', Reparto: 'Office', IP_Address: '192.0.2.10' }];
global.__inventoryAssets = inventory;

for (const file of ['fleet_areas_labels.js', 'fleet_inventory_modals.js', 'maintenance_codes.js', 'maintenance_api.js', 'fleet_maintenance.js',
    'fleet_maintenance_modals.js', 'inventory_page.js', 'inventory_device_maintenance.js']) {
    new Function('window', read('frontend/js/views/' + file))(global);
}
// the devices table itself is fleet_inventory.js (tested elsewhere): recorded here
const drawn = [];
Omnia.fleet.renderInventoryDevices = async el => { drawn.push('devices'); el.innerHTML = '<table id="inventory-tbody"></table>'; };
const realMaintenance = window.renderMaintenanceView;
window.renderMaintenanceView = async el => { drawn.push('maintenance'); return realMaintenance(el); };
global.loadView = async (view, title) => { views.push([view, title]); };

let failures = 0;
async function check(name, fn) {
    try {
        await fn();
        console.log(`ok   ${name}`);
    } catch (e) {
        failures++;
        console.log(`FAIL ${name}\n     ${e.stack || e.message}`);
    }
}
function reset() {
    gets.length = 0; writes.length = 0; views.length = 0; toasts.length = 0; drawn.length = 0; confirms.length = 0;
    role = 'management'; areas = null; confirmAnswer = true; deleteStatus = 200;
    find(root, 'content').innerHTML = '';
    modalArea().innerHTML = '';
}
const contentHtml = () => { const c = find(root, 'content'); let html = c._html; for (const kid of c.kids.values()) html += kid._html + [...kid.kids.values()].map(k => k._html).join(''); return html; };

(async () => {
    // ---------------------------------------------------------------- 1. the menu
    await check('the menu has no Maintenance entry; the inventory entry is lit on its tab', async () => {
        reset();
        let navHtml = '';
        const nav = { set innerHTML(v) { navHtml = v; }, get innerHTML() { return navHtml; }, setAttribute() {}, querySelectorAll: () => [] };
        const getById = document.getElementById;
        document.getElementById = id => (id === 'sidebar-nav' ? nav : getById(id));
        global.localStorage = { getItem: () => null, setItem: () => {} };
        new Function(read('frontend/js/navigation.js'))();
        const item = key => Omnia.nav.menuItems().find(i => i.key === key);
        assert.strictEqual(item('manutenzione').visible, false, 'no separate entry for a user with the inventory');
        window.currentActiveView = 'manutenzione';
        window.renderSidebar();
        assert(!navHtml.includes('data-view="manutenzione"'), 'not drawn');
        assert(/class="nav-link-btn active[ "][^>]*data-view="inventario-hardware"/.test(navHtml), 'the inventory entry is active on the maintenance tab');
        // the maintenance area alone: the entry stays, the inventory one is not offered
        areas = ['manutenzione'];
        assert.strictEqual(item('manutenzione').visible, true, 'a maintenance-only user keeps an entry');
        window.renderSidebar();
        assert(navHtml.includes('data-view="manutenzione"') && !navHtml.includes('data-view="inventario-hardware"'));
        document.getElementById = getById;
        window.currentActiveView = '';
    });

    // ---------------------------------------------------------------- 2. old links
    await check('old maintenance links open the inventory page on its Maintenance tab', async () => {
        reset();
        const opened = [];
        const page = window.renderInventarioHardwareView;
        window.renderInventarioHardwareView = async (content, opts) => { opened.push(opts && opts.tab); };
        const loadViewMock = global.loadView;
        try {
            new Function(read('frontend/js/router.js'))();
            for (const view of ['manutenzione', 'maintenance', 'valutazioni', 'manutenzione-operativa']) await window.loadView(view, 'x');
            await window.loadView('inventario-hardware', 'x');
            assert.deepStrictEqual(opened, ['maintenance', 'maintenance', 'maintenance', 'maintenance', undefined]);
            // a user without the maintenance area is still refused, as before
            areas = ['inventario-hardware'];
            await window.loadView('manutenzione', 'x');
            assert.strictEqual(opened.length, 5, 'no page drawn outside the areas');
        } finally {
            window.renderInventarioHardwareView = page;
            global.loadView = loadViewMock;
        }
        // the calendar badge and the shortcuts still name the old view
        assert(read('frontend/js/views/calendar_maintenance.js').includes("loadView('manutenzione'"));
        assert(read('frontend/js/components/power_tools_commands.js').includes("loadView('manutenzione'"));
    });

    // ---------------------------------------------------------------- 3. the page
    await check('two tabs for a user with both rights; the maintenance tab draws the maintenance page', async () => {
        reset();
        await window.renderInventarioHardwareView(null, { tab: 'maintenance' });
        const html = find(root, 'content').innerHTML;
        assert(html.includes('id="inventory-tab-devices"') && html.includes('id="inventory-tab-maintenance"'));
        assert(/class="mnt-tab active"[^>]*id="inventory-tab-maintenance"/.test(html), 'maintenance is the active tab');
        assert.deepStrictEqual(drawn, ['maintenance']);
        assert(gets.some(u => u.startsWith('/api/maintenance/assets?limit=')), 'the overview loads every device');
        await Omnia.inventory.page.showTab('devices');
        assert.deepStrictEqual(views.at(-1)[0], 'inventario-hardware');
        await Omnia.inventory.page.showTab('maintenance');
        assert.deepStrictEqual(views.at(-1)[0], 'manutenzione', 'a tab is its own view (history, reload, toolbar)');
    });

    await check('the devices tab lists the devices saved on other pages, 0 hidden', async () => {
        reset();
        await window.renderInventarioHardwareView();
        assert.deepStrictEqual(drawn, ['devices']);
        const other = find(root, 'inventory-other-slot').innerHTML;
        assert(other.includes(`${escapeHTML(EN['maintenance.kind.snmp'])}: <strong>3</strong>`), other);
        assert(other.includes(`${escapeHTML(EN['maintenance.kind.ssh'])}: <strong>1</strong>`));
        assert(!other.includes(EN['maintenance.kind.ot']), 'a kind with no device is not shown');
        Omnia.inventory.page.openKind('snmp');
        assert.strictEqual(views.at(-1)[0], 'snmp', 'each kind opens its own page');
    });

    await check('one tab and no bar for a user with one right; no maintenance request below Operator', async () => {
        reset();
        areas = ['manutenzione'];
        role = 'operational';
        await window.renderInventarioHardwareView();
        assert(!find(root, 'content').innerHTML.includes('role="tablist" aria-label="' + escapeHTML(EN['inventory.tabs_label'])), 'no tab bar');
        assert.deepStrictEqual(drawn, ['maintenance'], 'maintenance-only: the maintenance tab');
        reset();
        role = 'read';
        await window.renderInventarioHardwareView(null, { tab: 'maintenance' });
        assert.deepStrictEqual(drawn, ['devices'], 'a Viewer gets the devices');
        assert(!gets.some(u => u.startsWith('/api/maintenance/')), 'no maintenance request');
    });

    // ---------------------------------------------------------------- 4. the device window
    await check('the device window has Details / Maintenance tabs with the device maintenance', async () => {
        reset();
        await Omnia.inventory.deviceTabs.open(MAC, 'maintenance');
        const html = modalArea().innerHTML;
        assert(html.includes('id="edit-hw-form"') && html.includes('id="inv-dev-tab-maintenance"'), 'the edit window with its tabs');
        assert(find(root, 'edit-hw-form').hidden === true, 'the form is hidden on the maintenance tab');
        assert.deepStrictEqual(gets.filter(u => u.startsWith('/api/maintenance/')).sort(), [
            `/api/maintenance/checks?limit=100&key=${encodeURIComponent(KEY)}`,
            `/api/maintenance/due?state=open&limit=500&key=${encodeURIComponent(KEY)}`,
            `/api/maintenance/signals?key=${encodeURIComponent(KEY)}&limit=500`,
        ].sort());
        const pane = find(root, 'inv-dev-maint').innerHTML;
        assert(!pane.includes('<img'), 'scanned and typed values are escaped');
        assert(pane.includes(escapeHTML(EVIL)));
        const next = pane.slice(pane.indexOf('id="inv-dev-next-due"'), pane.indexOf('</p>', pane.indexOf('id="inv-dev-next-due"')));
        assert(next.includes(EN['maintenance.due.overdue']) && next.includes(EN['maintenance.plan_kind.inspection']), 'the nearest due item first');
        assert(pane.includes(EN['maintenance.signal.printer_supply_low']));
        Omnia.inventory.deviceTabs.show('details');
        assert(find(root, 'edit-hw-form').hidden === false && find(root, 'inv-dev-maint').hidden === true);
    });

    await check('"Record a check" opens the maintenance form and comes back to the device once saved', async () => {
        reset();
        await Omnia.inventory.deviceTabs.open(MAC, 'maintenance');
        Omnia.inventory.deviceTabs.addEntry();
        let html = modalArea().innerHTML;
        assert(html.includes('id="mnt-check-form"') && html.includes(escapeHTML(EVIL)) && !html.includes('<img'), 'the form names the device, escaped');
        assert(html.includes('value="Office"'), 'the area of the device');
        gets.length = 0;
        await Omnia.maintenance.panel.submitCheck();
        assert.strictEqual(writes.at(-1)[0], 'POST');
        assert.strictEqual(writes.at(-1)[2].asset_key, KEY);
        html = modalArea().innerHTML;
        assert(html.includes('id="edit-hw-form"'), 'the device window is open again');
        assert(gets.some(u => u.startsWith('/api/maintenance/checks?')), 'its history is read again');
        assert(!gets.some(u => u.startsWith('/api/maintenance/assets')), 'the maintenance page is not reloaded behind it');
        // a due item: the form closes it
        await Omnia.inventory.deviceTabs.recordDue(6);
        await Omnia.maintenance.panel.submitCheck();
        assert.strictEqual(writes.at(-1)[2].due_id, 6);
    });

    await check('below Management the window is read only; without the maintenance rights no tab', async () => {
        reset();
        role = 'operational';
        await Omnia.inventory.deviceTabs.open(MAC);
        let html = modalArea().innerHTML;
        assert(!html.includes('id="edit-hw-form"') && html.includes('id="inv-dev-window"') && !html.includes('<img'));
        assert(find(root, 'inv-dev-maint').innerHTML.includes('id="inv-dev-next-due"'), 'the maintenance is shown');
        reset();
        areas = ['inventario-hardware'];
        await Omnia.inventory.deviceTabs.open(MAC, 'maintenance');
        html = modalArea().innerHTML;
        assert(html.includes('id="edit-hw-form"') && !html.includes('inv-dev-tab'), 'no maintenance tab without the area');
        assert(!gets.some(u => u.startsWith('/api/maintenance/')));
    });

    // ---------------------------------------------------------------- 5. delete
    await check('delete asks first and never says "deleted" after a refusal', async () => {
        reset();
        confirmAnswer = false;
        await window.deleteHardware(MAC, EVIL);
        assert.strictEqual(writes.length, 0, 'nothing sent without the confirmation');
        assert(confirms[0].message.includes(EN['fleet.inventory.delete.message'].split('{mac}')[1].trim().slice(0, 20)), 'the dialog says what goes with it');
        for (const [status, key] of [[404, 'fleet.inventory.delete.not_found'], [403, 'fleet.inventory.delete.failed'], [200, 'fleet.inventory.delete.done']]) {
            reset();
            deleteStatus = status;
            await window.deleteHardware(MAC, 'x');
            assert.deepStrictEqual(writes.at(-1).slice(0, 2), ['DELETE', `/api/it-assets/devices/${MAC}`]);
            assert.strictEqual(toasts.at(-1)[0], EN[key], `${status}: ${toasts.at(-1)[0]}`);
        }
    });

    // ---------------------------------------------------------------- 6. texts
    await check('every new text in five languages; the delete text names the maintenance', async () => {
        const keys = [...new Set((read('frontend/js/views/inventory_page.js') + read('frontend/js/views/inventory_device_maintenance.js')
            + read('frontend/js/views/fleet_inventory_modals.js') + read('frontend/js/views/fleet_inventory.js'))
            .match(/'(?:inventory|fleet\.inventory\.delete)\.[a-z_.]+'/g).map(k => k.slice(1, -1)))];
        assert(keys.length >= 14, keys.join());
        for (const lang of LANGS) {
            for (const key of keys) assert(typeof LOCALES[lang][key] === 'string' && LOCALES[lang][key], `${lang} ${key}`);
        }
        const word = { it: 'manutenzione', de: 'Wartung', en: 'maintenance', fr: 'maintenance', es: 'mantenimiento' };
        for (const lang of LANGS) assert(LOCALES[lang]['fleet.inventory.delete.message'].includes(word[lang]), lang);
        assert(read('frontend/app.js').indexOf("'js/views/inventory_page.js'") > read('frontend/app.js').indexOf("'js/views/fleet_inventory.js'"),
            'the page module loads after the devices table');
    });

    if (failures) {
        console.log(`\n${failures} check(s) failed`);
        process.exit(1);
    }
    console.log('\nAll inventory maintenance tab checks passed');
})();
