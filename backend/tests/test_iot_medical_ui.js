// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Medical devices in the "Smart devices (IoT)" section (frontend/js/views/iot_*.js, session 19b):
// a device the fixed rules call medical is listed by default with its kind, and its detail proposes
// the biomedical card of part B. The action is shown only when that part is in the build
// (Omnia.biomed.card.openNew) and the device is registered in the inventory; it hands the card the
// registered id and what the network told (vendor, model, firmware) and creates nothing itself.
// Device values are attacker data: never in the markup unescaped, and never inside data-args.
//
//   node backend/tests/test_iot_medical_ui.js
const assert = require('assert');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');
const read = rel => fs.readFileSync(path.join(ROOT, rel), 'utf8');
const LANGS = ['it', 'de', 'en', 'fr', 'es'];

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

const EVIL = '<img src=x onerror=alert(1)>';
const windowMock = { currentLang: 'en', canDo: () => false, showToast: () => {} };
global.window = windowMock;

const NO_VULNS = { total: 0, kev: 0, critical: 0, high: 0, max_severity: null };
const device = extra => ({ ip: '10.30.0.21', category: 'medical', medical_kind: 'patient_monitor', vendor: 'Philips Healthcare', model: '', firmware: '',
    confidence: 15, is_iot: false, first_seen: 1, last_classified: 2, asset_id: null, exposure: [], vulns: NO_VULNS, ...extra });
const REGISTERED = device({ mac: '00:09:FB:00:00:01', asset_id: 7, vendor: EVIL, model: `MX800 ${EVIL}`, firmware: `M.00.03 ${EVIL}` });
const UNREGISTERED = device({ mac: '00:09:FB:00:00:02', medical_kind: null });
const UNKNOWN_KIND = device({ mac: '00:09:FB:00:00:03', asset_id: 8, medical_kind: EVIL });
const CAMERA = device({ mac: '00:09:FB:00:00:04', asset_id: 9, category: 'camera', medical_kind: null, is_iot: true });
const LAPTOP = device({ mac: '00:09:FB:00:00:05', category: 'computer', medical_kind: 'imaging' });
const ALL = [REGISTERED, UNREGISTERED, UNKNOWN_KIND, CAMERA, LAPTOP];

global.Omnia = {
    api: {
        get: async url => {
            if (url === '/api/iot/devices') return { devices: ALL, probes_enabled: true, last_probe_at: null };
            const found = ALL.find(d => url === `/api/iot/devices/${encodeURIComponent(d.mac)}`);
            return found ? { device: found, evidence: [], findings: [], advice: [], threats: [] } : null;
        },
    },
};

function makeSlot() {
    const children = {};
    return {
        innerHTML: '',
        children,
        querySelector: sel => children[sel] || (sel.startsWith('#iot-') ? (children[sel] = makeSlot()) : null),
        querySelectorAll: () => [],
    };
}

for (const file of ['labels', 'devices', 'device_detail']) {
    new Function('window', read(`frontend/js/views/iot_${file}.js`))(windowMock);
}
const I = Omnia.iot;
const tick = () => new Promise(resolve => setImmediate(resolve));

function assertSafe(html, where) {
    const stripped = html.replace(/&lt;img/g, '');
    assert(!/<img|onerror=alert\(1\)>/.test(stripped), `${where}: unescaped device data`);
}

async function detailOf(d) {
    const slot = makeSlot();
    await I.detail.mount(slot, d.mac);
    return slot.innerHTML;
}

const ACTION = 'data-on-click="Omnia.iot.detail.addBiomedCard"';

async function main() {
    console.log('--- TEST 1: medical devices are listed by default, with their kind ---');
    const root = makeSlot();
    await I.devices.mount(root);
    await tick();
    const table = root.children['#iot-table'].innerHTML;
    assertSafe(table, 'table');
    for (const d of [REGISTERED, UNREGISTERED, UNKNOWN_KIND]) assert(table.includes(d.mac), `${d.mac} listed without "show all"`);
    assert(!table.includes(LAPTOP.mac), 'a plain computer stays hidden by default');
    assert(table.includes(EN['iot.category.medical']) && table.includes(EN['iot.medical_kind.patient_monitor']), 'category and kind labels');
    assert(!I.ui.categoryCell('computer', 'imaging').includes(EN['iot.medical_kind.imaging']), 'a kind is shown for medical devices only');
    assert(I.ui.categoryCell('medical', 'imaging').includes(escapeHTML(EN['iot.medical_kind.imaging'])), 'the kind follows the category');
    console.log('✔ Test 1 PASSED');

    console.log('--- TEST 2: without part B there is no proposal at all ---');
    for (const d of ALL) {
        const html = await detailOf(d);
        assertSafe(html, `detail ${d.mac}`);
        assert(!html.includes(ACTION) && !html.includes('iot-medical'), `${d.mac}: nothing proposed without the biomedical card`);
    }
    I.detail.addBiomedCard();
    console.log('✔ Test 2 PASSED');

    console.log('--- TEST 3: with part B, only a registered medical device gets the action ---');
    const opened = [];
    Omnia.biomed = { card: { openNew(defaults) { opened.push([this === Omnia.biomed.card, defaults]); } } };
    const registered = await detailOf(REGISTERED);
    assertSafe(registered, 'registered detail');
    assert(registered.includes(ACTION), 'action shown');
    assert(registered.includes(escapeHTML(EN['iot.medical.firmware_note'])), 'honest note about the firmware');
    assert(registered.includes(escapeHTML(EN['iot.medical.note'])), 'a hint, not a certainty');
    const button = registered.match(/<button[^>]*addBiomedCard[^>]*>/)[0];
    assert(!/data-args/.test(button), 'no device value travels through the markup');
    assert.strictEqual(opened.length, 0, 'rendering opens nothing');

    I.detail.addBiomedCard();
    assert.deepStrictEqual(opened, [[true, { hardware_id: 7, name: `${EVIL} MX800 ${EVIL}`, vendor: EVIL, model: `MX800 ${EVIL}`, firmware: `M.00.03 ${EVIL}` }]],
        'the card gets the registered id and the raw values (it escapes them itself)');

    const unregistered = await detailOf(UNREGISTERED);
    assert(!unregistered.includes(ACTION), 'no action before the device is in the inventory');
    assert(unregistered.includes(escapeHTML(EN['iot.medical.register_first'])), 'the way to get there is said');
    I.detail.addBiomedCard();
    assert.strictEqual(opened.length, 1, 'nothing opens for an unregistered device');

    const camera = await detailOf(CAMERA);
    assert(!camera.includes(ACTION) && !camera.includes('iot-medical'), 'other categories get no proposal');
    I.detail.addBiomedCard();
    assert.strictEqual(opened.length, 1, 'nothing opens for another category');

    const unknownKind = await detailOf(UNKNOWN_KIND);
    assertSafe(unknownKind, 'unknown kind');
    assert(unknownKind.includes(ACTION) && !unknownKind.includes('onerror'), 'a kind this build does not know is not shown');

    // a detail that failed to load leaves no device behind for the action
    await detailOf({ mac: 'ff:ff:ff:ff:ff:01' });
    I.detail.addBiomedCard();
    assert.strictEqual(opened.length, 1, 'no stale device');

    // part B present but without the function
    Omnia.biomed = { card: {} };
    assert(!(await detailOf(REGISTERED)).includes('iot-medical'), 'hidden when openNew is missing');
    console.log('✔ Test 3 PASSED');

    console.log('--- TEST 4: texts in 5 languages, kinds as the server names them ---');
    const kinds = [...read('backend/src/iot/rules.rs').match(/pub const MEDICAL_KINDS[\s\S]*?\n\];/)[0].matchAll(/^\s+\(?\s*"([a-z_]+)",/gm)].map(m => m[1]);
    assert.deepStrictEqual(kinds.slice().sort(), Object.keys(I.labels.MEDICAL_KIND).sort(), 'iot_labels.js knows every kind of rules.rs');
    const keys = ['iot.category.medical', 'iot.medical.title', 'iot.medical.note', 'iot.medical.firmware_note', 'iot.medical.add_card', 'iot.medical.register_first',
        ...Object.values(I.labels.MEDICAL_KIND)];
    for (const lang of LANGS) {
        for (const key of keys) assert(typeof LOCALES[lang][key] === 'string' && LOCALES[lang][key].length > 0, `${lang} ${key}`);
    }
    assert(read('backend/src/iot/mod.rs').includes('"medical"'), 'the category exists on the server');
    console.log('✔ Test 4 PASSED');

    console.log('test_iot_medical_ui: ok');
}

main().catch(err => {
    console.error(err);
    process.exit(1);
});
