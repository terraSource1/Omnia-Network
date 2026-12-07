// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// The entry points of the "New hardware" window (session 19h, part D): every place that shows new
// hardware opens Omnia.hardwareTriage.open(...) with the device it shows, the button markup is
// escaped, the live banner shows the proposed category and area, the four old register windows are
// gone, and after an assign the window sends its refresh event, which the lists that opened it act on.
//
// The buttons are rendered by the real view code, their data-on-click / data-args are resolved like
// core_actions.js does, and the window is really opened (paths answered by a fake API).
//
//   node backend/tests/test_hardware_triage_ui.js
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
global.tOpt = (key, params) => (key in EN ? global.t(key, params) : '');

const EVIL = '<img src=x onerror=alert(1)>';
const MAC = 'AA:BB:CC:DD:EE:0F';
const IP = '10.0.0.9';
const EVENT = 'omnia:hardware-assigned';

// ---- a tiny DOM -------------------------------------------------------------------------------------
const elements = {};
function element(id) {
    const el = {
        id, innerHTML: '', value: '', style: {}, inserted: [],
        focus() {}, querySelectorAll: () => [], querySelector: () => null,
        insertAdjacentHTML(pos, html) { this.inserted.push(html); this.innerHTML = html + this.innerHTML; },
        remove() { delete elements[id]; }
    };
    elements[id] = el;
    return el;
}
const reset = () => {
    Object.keys(elements).forEach(id => delete elements[id]);
    element('modal-content-area');
    element('modal-overlay');
};
reset();
global.document = { getElementById: id => elements[id] || null, querySelector: () => null, querySelectorAll: () => [] };
global.localStorage = { getItem: () => null, setItem() {} };
global.getAppContentArea = () => elements['content-area'] || null;
global.locDeviceType = value => value;

// ---- the API: answers per (method, path), every call recorded ---------------------------------------
const calls = [];
const ok = data => ({ ok: true, status: 200, data });
let answers = {};
const request = method => async (url, bodyOrOpts, opts) => {
    const body = method === 'GET' ? undefined : bodyOrOpts;
    const options = (method === 'GET' ? bodyOrOpts : opts) || {};
    calls.push({ method, url, body });
    const value = answers[method + ' ' + url.split('?')[0]];
    const res = value === undefined ? { ok: false, status: 404, data: {} } : (typeof value === 'function' ? value(url) : value);
    if (options.withStatus) return res;
    return res.ok ? res.data : (options.orNull ? null : Promise.reject(new Error('http')));
};
const ITEM = {
    mac: MAC, ip: IP, hostname: 'cam-01', vendor: 'Hikvision', category: 'camera', confidence: 82,
    evidence: ['port 554 RTSP + vendor Hikvision → camera'], proposed_area: 'iot', proposed_type: 'camera', manual: false,
};
const TYPES = [{ key: 'pc', area: 'it', label_key: '' }, { key: 'camera', area: 'iot', label_key: 'iot.category.camera' }, { key: 'monitor', area: 'biomed', label_key: '' }];
function baseAnswers() {
    answers = {
        'GET /api/hardware/new': ok({ items: [ITEM], total: 1 }),
        'GET /api/hardware/types': ok({ types: TYPES }),
        'GET /api/fleet/sectors': ok({ sectors: [{ ID: 3, Nome: 'ICU', Icona: '🏥' }] }),
        // what the lists reload after the event
        'GET /api/it-assets/overview': ok({ stats: {} }),
        'GET /api/it-assets/scan-history/latest': ok({ found: false }),
    };
}
baseAnswers();

// ---- window: listeners and events like the browser's ------------------------------------------------
const listeners = {};
const fired = [];
const windowMock = {
    currentLang: 'en', currentActiveView: 'fleet-monitor', locSectorName: name => name,
    addEventListener: (type, fn) => (listeners[type] = listeners[type] || []).push(fn),
    dispatchEvent: event => { fired.push(event); (listeners[event.type] || []).forEach(fn => fn(event)); return true; },
    CustomEvent: class { constructor(type, init) { this.type = type; this.detail = init && init.detail; } },
};
global.window = windowMock;
global.Omnia = { api: { get: request('GET'), post: request('POST'), put: request('PUT') }, fleet: {}, it: { renderNetworkMonitorView() {} } };
windowMock.Omnia = global.Omnia;
new Function('window', read('frontend/js/icons.js'))(global); // the views draw their icon buttons with Omnia.icons

// The view modules in app.js order (the IT page's own scan tab is gone since session 4d: the
// LAN scanner is the one scan list). A local renderer can be handed out for the test (source hook).
const HOOKS = {};
const MODULES = ['it_assets', 'it_assets_modals', 'sector_suggest', 'vertical_device_manager',
    'fleet_scanner_modals', 'fleet_scanner', 'fleet_scanner_results', 'fleet_inventory_modals', 'fleet_monitor_alerts',
    'fleet_monitor_ws', 'iot_labels', 'hardware_triage_api', 'hardware_triage_modal'];
for (const file of MODULES) {
    let src = read(`frontend/js/views/${file}.js`);
    if (HOOKS[file]) {
        assert(src.includes(HOOKS[file][0]), `${file}: source hook not found`);
        src = src.replace(HOOKS[file][0], HOOKS[file][1]);
    }
    new Function('window', src)(windowMock);
}
const HT = Omnia.hardwareTriage;

// ---- markup helpers ---------------------------------------------------------------------------------
const unescape = s => s.replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');

/// Every [handler, args] of the markup's data-on-click buttons, args decoded like core_actions.js.
function handlers(html) {
    const out = [];
    const re = /data-on-click="([^"]+)"(?:\s+data-args="([^"]*)"|\s+data-args='([^']*)')?/g;
    let m;
    while ((m = re.exec(html))) {
        const raw = m[2] !== undefined ? unescape(m[2]) : m[3];
        out.push([m[1], raw ? JSON.parse(raw) : []]);
    }
    return out;
}

function resolve(name) {
    let owner = null;
    let fn = windowMock;
    for (const part of name.split('.')) {
        owner = fn;
        fn = fn == null ? undefined : fn[part];
    }
    assert.strictEqual(typeof fn, 'function', `handler ${name} resolves`);
    return { fn, owner: owner === windowMock ? null : owner };
}

/// Clicks the triage button of `html` (the n-th one) and waits for the window.
async function clickTriage(html, n = 0) {
    const found = handlers(html).filter(([name]) => name === 'Omnia.hardwareTriage.open');
    assert(found.length > n, 'a button opens the "New hardware" window');
    const [name, args] = found[n];
    const { fn, owner } = resolve(name);
    await fn.apply(owner, args);
    return args[0];
}

function assertOpened(mac, area) {
    const html = elements['modal-content-area'].innerHTML;
    assert(html.includes('id="hwt-window"'), 'the window is on screen');
    assert.strictEqual(elements['modal-overlay'].style.display, 'flex');
    assert.strictEqual(HT.state.device.mac, mac, 'the device of the row');
    assert.strictEqual(HT.state.mode, mac ? 'scan' : 'manual');
    assert.strictEqual(HT.state.area, area);
    assert.strictEqual((html.match(/data-area="/g) || []).length, 7, 'all seven areas are offered');
}

function assertSafe(html, where) {
    assert(!html.includes(EVIL), `${where}: a scanned value is escaped`);
    assert(!/<img/i.test(html), `${where}: no injected tag`);
}

const SCANNED = { ip_address: IP, mac_address: MAC, ip: IP, mac: MAC, hostname: EVIL, vendor: EVIL, suggested_type: EVIL, suggested_name: EVIL };

(async () => {
    console.log('--- TEST 1: live banner "New hardware detected": proposal shown, button opens the window ---');
    element('fleet-live-alerts-container');
    Omnia.fleet.showNewHardwareAlert([Object.assign({}, SCANNED, { category: EVIL, proposed_area: 'iot' })]);
    let html = elements['fleet-live-alerts-container'].inserted[0];
    assertSafe(html, 'banner');
    assert(html.includes(escapeHTML(t('fleet.monitor.alert.proposal', { category: EVIL, area: t('hardware_triage.area.iot') }))), 'proposed category and area, escaped');
    assert(html.includes(`data-hw-mac="${MAC}"`), 'the card carries its MAC for the refresh');
    assert.deepStrictEqual(await clickTriage(html), { ip: IP, mac: MAC, hostname: EVIL, vendor: EVIL });
    assertOpened(MAC, 'iot');
    Omnia.fleet.showNewHardwareAlert([Object.assign({}, SCANNED, { proposed_area: 'not-an-area' })]);
    html = elements['fleet-live-alerts-container'].inserted[1];
    assert(!html.includes('hwt-banner-proposal'), 'no proposal line when the event carries none');
    console.log('✔ Test 1 PASSED');

    console.log('--- TEST 3: LAN scanner results "Register" and 🏥 (Biomedical chosen) ---');
    const results = element('scan-results-tbody-container');
    Omnia.fleet.renderDiscoveredDevicesTable([SCANNED], results);
    assertSafe(results.innerHTML, 'scan results');
    await clickTriage(results.innerHTML, 0);
    assertOpened(MAC, 'iot');
    assert.strictEqual((await clickTriage(results.innerHTML, 1)).area, 'biomed');
    assertOpened(MAC, 'biomed');
    console.log('✔ Test 3 PASSED');

    console.log('--- TEST 4: "Unregistered devices" panel "Add", 🏥 and the device inspector ---');
    answers['GET /api/it-assets/scan-config'] = ok({ auto_enabled: false, interval_minutes: 30 });
    answers['GET /api/it-assets/exceptions'] = ok([]);
    answers['GET /api/it-assets/unregistered-devices'] = ok({ devices: [{ ip: IP, mac: MAC, hostname: EVIL, vendor: EVIL, suggested_type: EVIL }], count: 1 });
    const content = element('content-area');
    await windowMock.renderScannerLANView(content);
    assertSafe(content.innerHTML, 'unregistered panel');
    assert(content.innerHTML.includes('id="unregistered-devices-panel"'));
    assert.deepStrictEqual(await clickTriage(content.innerHTML, 0), { ip: IP, mac: MAC, hostname: EVIL, vendor: EVIL });
    assertOpened(MAC, 'iot');
    assert.strictEqual((await clickTriage(content.innerHTML, 1)).area, 'biomed');
    answers[`GET /api/it-assets/ping-single/${IP}`] = ok({ online: true, rtt_ms: 1 });
    await windowMock.inspectUnregisteredDevice(IP, MAC, EVIL);
    const inspector = handlers(elements['modal-content-area'].innerHTML).find(([name]) => name === 'registerFromInspector');
    assert.deepStrictEqual(inspector[1], [IP, MAC, EVIL], 'the inspector hands on the vendor');
    await windowMock.registerFromInspector(...inspector[1]);
    assertOpened(MAC, 'iot');
    console.log('✔ Test 4 PASSED');

    console.log('--- TEST 5: the sector suggestion chip ---');
    Object.assign(Omnia.sectorSuggest.state, {
        byMac: { [MAC]: { mac: MAC.toLowerCase(), ip: IP, category: 'camera', kind: null, vendor: EVIL, hostname: EVIL, confidence: 70 } },
        templates: {}, sectors: [], loadedAt: Date.now()
    });
    const chip = Omnia.sectorSuggest.chipHtml(Omnia.sectorSuggest.suggestionFor(Omnia.sectorSuggest.state.byMac[MAC], {}, []));
    const [chipName, chipArgs] = handlers(chip)[0];
    assert.strictEqual(chipName, 'Omnia.sectorSuggest.open');
    Omnia.sectorSuggest.open(...chipArgs);
    await new Promise(resolve => setImmediate(resolve));
    assertOpened(MAC, 'iot');
    console.log('✔ Test 5 PASSED');

    console.log('--- TEST 6: "➕ New hardware" of the inventory (empty) and openNewAssetModal (prefill) ---');
    await windowMock.openCreateHardwareModal();
    assertOpened('', '');
    assert.deepStrictEqual([HT.state.form.mac, HT.state.form.ip, HT.state.form.name], ['', '', ''], 'nothing filled in');
    await windowMock.openNewAssetModal({ IP_Address: IP, MAC_Address: MAC.toLowerCase(), Nome: 'Desk PC' });
    assertOpened(MAC, 'iot');
    await windowMock.openNewAssetModal();
    assertOpened('', '');
    console.log('✔ Test 6 PASSED');

    console.log('--- TEST 7: the old register windows are gone ---');
    const OLD = ['quickRegisterMuletto', 'saveNewMulettoAsset', 'promptRegisterHardware', 'submitRegisterDiscoveredDevice',
        'openSectorManagerFromModal', 'saveNewAsset', 'showOmniaHardwareSuccessModal', 'closeHardwareSuccessModal'];
    OLD.forEach(name => assert.strictEqual(windowMock[name], undefined, `${name} is not defined`));
    assert(!(Omnia.hospital && Omnia.hospital.assign), 'hospital assign dialog is gone');
    assert(!fs.existsSync(path.join(ROOT, 'frontend/js/views/hospital_assign.js')));
    assert(!read('frontend/app.js').includes('hospital_assign'), 'app.js no longer loads it');
    const walk = dir => fs.readdirSync(dir, { withFileTypes: true }).flatMap(e => {
        const full = path.join(dir, e.name);
        if (e.isDirectory()) return ['vendor', 'locales'].includes(e.name) ? [] : walk(full);
        return /\.(js|html)$/.test(e.name) ? [full] : [];
    });
    const sources = walk(path.join(ROOT, 'frontend')).map(file => [path.relative(ROOT, file), fs.readFileSync(file, 'utf8')]);
    for (const name of [...OLD, 'Omnia.hospital.assign']) {
        const users = sources.filter(([, text]) => new RegExp(`\\b${name.replace(/\./g, '\\.')}\\b`).test(text)).map(([file]) => file);
        assert.deepStrictEqual(users, [], `${name} is not used anywhere`);
    }
    const override = read('frontend/js/views/vertical_device_manager.js');
    assert(!/window\.openNewAssetModal\s*=/.test(override), 'the smart device modal no longer takes over openNewAssetModal');
    assert.strictEqual(windowMock.openSmartDeviceModal, undefined, 'the smart device modal is gone: departments and rooms open the New hardware window');
    for (const [file, args] of [['frontend/js/views/places_view.js', "data-args='[{}]'"], ['frontend/js/views/hospital_structure.js', 'department_id: sec.ID }'], ['frontend/js/views/hospital_structure.js', 'department_id: sec.ID, room_id: room.id }']]) {
        const text = read(file);
        assert(!/openSmartDeviceModal/.test(text), `${file} no longer opens the smart device modal`);
        assert(text.includes('data-on-click="Omnia.hardwareTriage.open"') && text.includes(args), `${file} opens the New hardware window with ${args}`);
    }
    console.log('✔ Test 7 PASSED');

    console.log('--- TEST 8: after an assign the refresh event fires and each list acts on it ---');
    reset();
    calls.length = 0;
    fired.length = 0;
    // the lists on screen: the banner with two cards, the scanner, the IT view, the inventory
    const cards = [MAC, '11:22:33:44:55:66'].map(mac => ({ mac, removed: false, getAttribute: () => mac, remove() { this.removed = true; } }));
    const banner = element('fleet-new-hw-alert-box');
    banner.querySelectorAll = () => cards.filter(c => !c.removed);
    banner.querySelector = () => cards.find(c => !c.removed) || null;
    element('unregistered-devices-panel');
    element('content-area');
    element('it-tab-content-area');
    element('inventory-tbody');
    let inventoryRedrawn = 0;
    windowMock.renderInventarioHardwareView = () => { inventoryRedrawn += 1; };

    await HT.open({ ip: IP, mac: MAC, hostname: 'cam-01', vendor: 'Hikvision' });
    HT.pickArea('it');
    Object.assign(element('hwt-name'), { value: 'Front camera' });
    Object.assign(element('hwt-type'), { value: 'pc' });
    answers[`POST /api/hardware/new/${encodeURIComponent(MAC)}/assign`] = { ok: false, status: 409, data: { code: 'already_registered' } };
    await HT.confirm();
    assert.strictEqual(fired.length, 0, 'no event when the server refuses');
    assert.strictEqual(HT.sortedArea(MAC), '');
    answers[`POST /api/hardware/new/${encodeURIComponent(MAC)}/assign`] = ok({ status: 'assigned', area: 'it', id: 7, prefill: null });
    await HT.confirm();
    assert.strictEqual(fired.length, 1, 'one refresh event');
    assert.strictEqual(fired[0].type, EVENT);
    assert.deepStrictEqual(fired[0].detail, { mac: MAC, ip: IP, area: 'it', id: 7 });
    assert.strictEqual(HT.sortedArea(MAC.toLowerCase()), 'it', 'the MAC is remembered for stored scan lists');
    assert(HT.sortedBadge(MAC).includes(escapeHTML(t('hardware_triage.list.sorted', { area: t('hardware_triage.area.it') }))));
    assert.deepStrictEqual(cards.map(c => c.removed), [true, false], 'the banner drops the sorted card only');
    assert(elements['fleet-new-hw-alert-box'], 'the banner stays while a card is left');
    await new Promise(resolve => setImmediate(resolve));
    assert(calls.some(c => c.url === '/api/it-assets/unregistered-devices'), 'the scanner reloads its lists');
    assert(calls.some(c => c.url === '/api/it-assets/overview'), 'the IT view reloads');
    assert.strictEqual(inventoryRedrawn, 1, 'the inventory redraws');

    // the banner goes with its last card; a list not on screen does nothing
    calls.length = 0;
    ['unregistered-devices-panel', 'it-tab-content-area', 'inventory-tbody'].forEach(id => delete elements[id]);
    windowMock.dispatchEvent(new windowMock.CustomEvent(EVENT, { detail: { mac: '11:22:33:44:55:66', area: 'iot' } }));
    assert(!elements['fleet-new-hw-alert-box'], 'the banner is gone with its last card');
    await new Promise(resolve => setImmediate(resolve));
    assert.deepStrictEqual(calls, [], 'no list on screen: nothing reloads');
    assert.strictEqual(inventoryRedrawn, 1);

    // a stored scan shows where the sorted device went, without the register buttons
    const stored = element('scan-results-tbody-container');
    Omnia.fleet.renderDiscoveredDevicesTable([SCANNED], stored);
    assert(stored.innerHTML.includes('hwt-sorted-badge'), 'the sorted badge');
    assert(!handlers(stored.innerHTML).some(([name]) => name === 'Omnia.hardwareTriage.open'), 'no register button on a sorted row');
    // a device sorted before the scan: the stored row names its area (sorted_area), never "New hardware" (4h V1-1)
    Omnia.fleet.renderDiscoveredDevicesTable([{ ...SCANNED, mac: '11:22:33:44:55:99', sorted_area: 'iot' }], stored);
    assert(stored.innerHTML.includes(escapeHTML(t('hardware_triage.list.sorted', { area: t('hardware_triage.area.iot') }))), 'the stored sorted area');
    assert(!stored.innerHTML.includes(t('scanner.results.new_hardware')), 'not shown as new hardware');
    assert(!handlers(stored.innerHTML).some(([name]) => name === 'Omnia.hardwareTriage.open'), 'no register button on a stored sorted row');

    // Biomedical: the card opens first, then the lists refresh
    const order = [];
    Omnia.biomed = { card: { openNew: () => order.push('card') } };
    windowMock.addEventListener(EVENT, () => order.push('event'));
    await HT.open({ ip: IP, mac: '11:22:33:44:55:77' });
    HT.pickArea('biomed');
    Object.assign(element('hwt-name'), { value: 'Monitor' });
    Object.assign(element('hwt-type'), { value: 'monitor' });
    Object.assign(element('hwt-sector'), { value: '3' });
    answers[`POST /api/hardware/new/${encodeURIComponent('11:22:33:44:55:77')}/assign`] = ok({ status: 'assigned', area: 'biomed', id: 9 });
    await HT.confirm();
    assert.deepStrictEqual(order, ['card', 'event'], 'the event comes after the biomedical card opened');
    console.log('✔ Test 8 PASSED');

    console.log('--- TEST 9: every new text in 5 languages ---');
    const KEYS = ['fleet.monitor.alert.proposal', 'fleet.monitor.alert.proposal_area', 'fleet.monitor.alert.proposal_category',
        'hardware_triage.list.sorted', 'hardware_triage.error.invalid_ip', 'hardware_triage.error.invalid_category',
        'hardware_triage.error.category_not_iot', 'hardware_triage.error.invalid_request'];
    for (const lang of ['it', 'de', 'en', 'fr', 'es']) {
        const h = {};
        new Function('window', read(`frontend/js/locales/${lang}.js`))(h);
        KEYS.forEach(key => assert(typeof h.omniaLocales[lang][key] === 'string' && h.omniaLocales[lang][key], `${lang}: ${key}`));
    }
    for (const code of ['invalid_mac', 'invalid_ip', 'invalid_category', 'category_not_iot', 'invalid_json', 'invalid_is_iot']) {
        assert.notStrictEqual(HT.api.refusalText(code, 400), t('hardware_triage.error.generic'), `a text for ${code}`);
    }
    console.log('✔ Test 9 PASSED');

    console.log('OK: "New hardware" entry points, old windows removed, refresh event');
})().catch(err => {
    console.error(err);
    process.exit(1);
});
