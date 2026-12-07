// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// The suggestion after a scan (frontend/js/views/sector_suggest.js, session 19e part B): for a device
// the fixed rules recognised, the scan views show the device type of the sector catalogue and a
// department that exists and fits, next to the "New hardware" buttons. Nothing is applied by
// itself: the chip opens the "New hardware" window for the device. Device values (vendor, model, MAC), catalogue
// names and department names are never in the markup unescaped, and only the scan's MAC travels
// through data-args. Without the catalogue (part A's route missing) only the classifier's label shows.
//
//   node backend/tests/test_sector_suggest_ui.js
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

const PRINTER = { mac: 'aa:bb:cc:00:00:01', ip: '10.0.0.1', category: 'printer', kind: 'label_printer', sector: 'logistics', vendor: `Zebra ${EVIL}`, model: `ZT410 ${EVIL}`, confidence: 63, ot_inventory: null };
const PLC = { mac: 'AA:BB:CC:00:00:02', ip: '10.0.0.2', category: 'industrial', kind: 'plc', sector: 'manufacturing', vendor: 'Siemens', model: '', confidence: 15, ot_inventory: 'proposed' };
const NO_KIND = { mac: 'AA:BB:CC:00:00:03', ip: '10.0.0.3', category: 'logistics', kind: null, sector: 'logistics', vendor: 'Zebra', model: '', confidence: 12, ot_inventory: null };
const EVIL_KIND = { mac: 'AA:BB:CC:00:00:04', ip: '10.0.0.4', category: 'industrial', kind: EVIL, sector: 'manufacturing', vendor: '', model: '', confidence: 40, ot_inventory: null };
const UNKNOWN = { mac: 'AA:BB:CC:00:00:05', ip: '10.0.0.5', category: 'unknown', kind: null, sector: null, vendor: '', model: '', confidence: 0, ot_inventory: null };
const DEVICES = [PRINTER, PLC, NO_KIND, EVIL_KIND, UNKNOWN];

let catalogues = true;
const calls = [];
const TEMPLATES = {
    logistics: { equipment: [{ key: 'label_printer', name: `Label printer ${EVIL}`, areas: ['outbound'] }] },
    manufacturing: { equipment: [{ key: 'plc', name: 'PLC', areas: ['production'] }, { key: 'label_printer', name: 'Label printer (plant)', areas: ['stores'] }] },
    corporate: { equipment: [] },
    hospital: { equipment: [] },
};
const SECTORS = [
    { ID: 4, Nome: `Shipping ${EVIL}`, area: 'logistics:outbound' },
    { ID: 9, Nome: 'Raw material store', area: 'manufacturing:stores' },
    { ID: 11, Nome: 'Emergency', area: 'er' },
];
global.Omnia = {
    api: {
        get: async url => {
            calls.push(url);
            if (url === '/api/iot/devices') return { devices: DEVICES };
            if (url === '/api/fleet/sectors') return { sectors: SECTORS };
            const m = url.match(/^\/api\/fleet\/vertical-presets\/(\w+)\/template\?lang=en$/);
            if (m) return catalogues ? TEMPLATES[m[1]] : null;
            throw new Error(`unexpected ${url}`);
        },
    },
};

for (const file of ['iot_labels', 'sector_suggest']) {
    new Function('window', read(`frontend/js/views/${file}.js`))(windowMock);
}
const S = Omnia.sectorSuggest;

function slot(mac, mode) {
    const html = S.slotHtml(mac, mode);
    const attr = name => {
        const m = html.match(new RegExp(`${name}="([^"]*)"`));
        return m ? m[1].replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'") : null;
    };
    return { html, innerHTML: '', getAttribute: attr };
}

function rootWith(slots) {
    return { querySelectorAll: sel => (sel === '.sector-suggest-slot' ? slots : []) };
}

function assertSafe(html, where) {
    const stripped = html.replace(/&lt;img/g, '');
    assert(!/<img|onerror=alert\(1\)>/.test(stripped), `${where}: unescaped value`);
}

async function main() {
    console.log('--- TEST 1: the placeholder escapes the MAC ---');
    const evilSlot = S.slotHtml(`"><script>x</script>`);
    assert(!evilSlot.includes('<script>'), 'MAC escaped in the placeholder');
    console.log('✔ Test 1 PASSED');

    console.log('--- TEST 2: catalogue type and an existing department, escaped ---');
    const slots = DEVICES.map(d => slot(d.mac));
    await S.fill(rootWith(slots));
    const [printer, plc, noKind, evilKind, unknown] = slots.map(s => s.innerHTML);
    for (const html of [printer, plc, noKind, evilKind]) assertSafe(html, 'chip');
    assert(printer.includes(escapeHTML(`Label printer ${EVIL}`)) && printer.includes(escapeHTML(`Shipping ${EVIL}`)), 'type and department of the kind\'s own catalogue');
    assert(printer.includes('data-on-click="Omnia.sectorSuggest.open"'), 'a chip, not a save');
    const args = printer.match(/data-args="([^"]*)"/)[1];
    assert.strictEqual(args, escapeHTML(JSON.stringify(['AA:BB:CC:00:00:01'])), 'only the MAC goes through data-args');
    assert(plc.includes('PLC') && !plc.includes('Shipping') && !plc.includes('Raw material'), 'no department fits: none is proposed');
    assert(plc.includes(escapeHTML(EN['sector_suggest.ot_proposed'])), 'the OT inventory proposal is shown');
    assert(noKind.includes(escapeHTML(EN['iot.category.logistics'])), 'without a kind: the classifier label');
    assert(evilKind.includes(escapeHTML(EN['iot.category.industrial'])), 'a kind no catalogue has: the classifier label');
    assert.strictEqual(unknown, '', 'nothing for an unrecognised device');
    console.log('✔ Test 2 PASSED');

    console.log('--- TEST 3: a kind in two catalogues finds the department that exists ---');
    const factory = S.suggestionFor(PRINTER, TEMPLATES, [SECTORS[1]]);
    assert.deepStrictEqual([factory.type, factory.department], ['Label printer (plant)', { id: 9, name: 'Raw material store' }]);
    const nowhere = S.suggestionFor(PRINTER, TEMPLATES, [SECTORS[2]]);
    assert.deepStrictEqual([nowhere.type, nowhere.department], [`Label printer ${EVIL}`, null], 'the own catalogue first, no department invented');
    console.log('✔ Test 3 PASSED');

    console.log('--- TEST 4: the chip opens the "New hardware" window for the device, and saves nothing ---');
    const opened = [];
    Omnia.hardwareTriage = { open: device => opened.push(device) };
    S.open('aa-bb-cc-00-00-01');
    assert.strictEqual(opened.length, 1);
    assert.deepStrictEqual(opened[0], { ip: '10.0.0.1', mac: 'aa:bb:cc:00:00:01', hostname: '', vendor: `Zebra ${EVIL}` }, 'raw values: the window escapes them');
    S.open('AA:BB:CC:00:00:05');
    S.open('nope');
    assert.strictEqual(opened.length, 1, 'nothing opens without a suggestion');
    assert(!calls.some(url => /apply|POST|room/.test(url)), 'only reads');
    console.log('✔ Test 4 PASSED');

    console.log('--- TEST 5: text mode (the triage proposal) has no button ---');
    const text = slot(PRINTER.mac, 'text');
    await S.fill(rootWith([text]));
    assertSafe(text.innerHTML, 'text');
    assert(text.innerHTML.includes('sector-suggest-text') && !text.innerHTML.includes('<button'), 'words only');
    console.log('✔ Test 5 PASSED');

    console.log('--- TEST 6: without part A\'s catalogues, the classifier label only ---');
    catalogues = false;
    S.state.loadedAt = 0;
    const bare = slot(PRINTER.mac);
    await S.fill(rootWith([bare]));
    assertSafe(bare.innerHTML, 'bare');
    assert(bare.innerHTML.includes(escapeHTML(EN['iot.category.printer'])) && bare.innerHTML.includes(escapeHTML(EN['iot.kind.label_printer'])), 'category and kind words');
    assert(!bare.innerHTML.includes('Shipping'), 'no department without a catalogue');
    console.log('✔ Test 6 PASSED');

    console.log('--- TEST 7: every text in 5 languages ---');
    const keys = Object.keys(EN).filter(k => k.startsWith('sector_suggest.') || k.startsWith('iot.kind.') || k.startsWith('iot.industrial.'));
    assert(keys.length > 50, `${keys.length} keys`);
    for (const lang of LANGS) for (const key of keys) assert(typeof LOCALES[lang][key] === 'string' && LOCALES[lang][key].trim(), `${lang}: ${key}`);
    for (const id of Object.keys(Omnia.iot.labels.DEVICE_KIND)) assert(`iot.kind.${id}` in EN, `kind ${id} has a text`);
    console.log('✔ Test 7 PASSED');
    console.log('test_sector_suggest_ui: ok');
}

main().catch(e => {
    console.error(e);
    process.exit(1);
});
