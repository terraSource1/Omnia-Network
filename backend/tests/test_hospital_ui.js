// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia hospital structure UI (frontend/js/views/hospital_*.js, session 19b part A): the template
// wizard's quick choices and area toggle, the summary counts, the department/room/device markup
// with hostile names (escaped everywhere), the "Other" group. A device found by a scan is sorted in
// the "New hardware" window (test_hardware_triage_ui.js). No password field is involved (the
// sensitive networks are in test_sensitive_networks_ui.js).
//
//   node backend/tests/test_hospital_ui.js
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
let manager = true;
const windowMock = { currentLang: 'en', canDo: () => manager };
global.window = windowMock;
global.Omnia = { api: {}, status: { isOnline: () => true } };
windowMock.Omnia = global.Omnia;
new Function('window', read('frontend/js/icons.js'))(global); // the views draw their icon buttons with Omnia.icons
for (const file of ['hospital_wizard', 'hospital_structure']) {
    new Function('window', read(`frontend/js/views/${file}.js`))(windowMock);
}
const H = Omnia.hospital;

// A template shaped like GET /api/fleet/vertical-presets/hospital/template, with hostile names.
const TEMPLATE = {
    areas: [
        { key: 'emergency', name: EVIL, icon: '🚑', departments: [
            { key: 'er', name: EVIL, sets: ['full'], rooms: [{ key: 'triage', name: EVIL }, { key: 'box', name: 'Box' }] },
            { key: 'obi', name: 'OBI', sets: ['full'], rooms: [{ key: 'bay', name: 'Bay' }] },
        ] },
        { key: 'outpatient', name: 'Outpatient', icon: '🩺', departments: [
            { key: 'clinics', name: 'Clinics', sets: ['full', 'clinic', 'polyclinic'], rooms: [{ key: 'room', name: 'Room' }] },
            { key: 'dialysis', name: 'Dialysis', sets: ['full', 'polyclinic'], rooms: [] },
        ] },
    ],
};

// Quick choices: each set selects exactly its departments.
assert.deepStrictEqual([...H.wizard.selectionFor(TEMPLATE, 'full')].sort(), ['clinics', 'dialysis', 'er', 'obi']);
assert.deepStrictEqual([...H.wizard.selectionFor(TEMPLATE, 'clinic')], ['clinics']);
assert.deepStrictEqual([...H.wizard.selectionFor(TEMPLATE, 'polyclinic')].sort(), ['clinics', 'dialysis']);
assert.strictEqual(H.wizard.selectionFor(null, 'full').size, 0, 'no template, nothing selected');

// Area toggle: all departments of the area on or off, the old set untouched.
const some = new Set(['clinics']);
const on = H.wizard.toggleAreaIn(TEMPLATE, some, 'emergency', true);
assert.deepStrictEqual([...on].sort(), ['clinics', 'er', 'obi']);
assert.deepStrictEqual([...some], ['clinics'], 'the previous selection is not changed');
const off = H.wizard.toggleAreaIn(TEMPLATE, on, 'emergency', false);
assert.deepStrictEqual([...off], ['clinics']);
assert.strictEqual(H.wizard.areaState(TEMPLATE.areas[0], on), 'all');
assert.strictEqual(H.wizard.areaState(TEMPLATE.areas[1], on), 'some');
assert.strictEqual(H.wizard.areaState(TEMPLATE.areas[0], off), 'none');

// Summary: N departments, M rooms (no rooms when "create rooms too" is off).
assert.deepStrictEqual(H.wizard.summary(TEMPLATE, on, true), { departments: 3, rooms: 4 });
assert.deepStrictEqual(H.wizard.summary(TEMPLATE, on, false), { departments: 3, rooms: 0 });

// The wizard markup: three quick choices, hostile names escaped, an indeterminate area, the
// create button only for managers.
Object.assign(H.wizard.state, { template: TEMPLATE, selected: new Set(['er', 'clinics']), rooms: true, preset: '', busy: false, result: null, error: '' });
let html = H.wizard.html();
const NOT_MEDICAL = escapeHTML(t('biomed.not_medical_device'));
assert.ok(html.includes(NOT_MEDICAL) && html.includes('class="medical-device-notice"'), 'the hospital wizard says Omnia is not a medical device');
H.wizard.state.sector = 'logistics';
assert.ok(!H.wizard.html().includes(NOT_MEDICAL), 'the other sectors do not show the medical notice');
H.wizard.state.sector = 'hospital';
assert.strictEqual((html.match(/class="hosp-quick-btn/g) || []).length, 3);
assert.ok(!html.includes(EVIL) && html.includes(escapeHTML(EVIL)), 'template names are escaped in the wizard');
assert.ok(html.includes('data-indeterminate="1"'), 'a partly ticked area is indeterminate');
assert.ok(html.includes(t('hospital.wizard.summary', { departments: 2, rooms: 3 })));
assert.ok(html.includes('data-on-click="Omnia.hospital.wizard.apply"'));
assert.ok(!/\son[a-z]+=/i.test(html.replace(/&lt;img src=x onerror=alert\(1\)&gt;/g, '')), 'no inline handler');
manager = false;
html = H.wizard.html();
assert.ok(!html.includes('Omnia.hospital.wizard.apply') && html.includes(escapeHTML(t('hospital.wizard.managers_only'))));
manager = true;
Object.assign(H.wizard.state, { result: { sectors_created: 2, sectors_existing: 1, rooms_created: 3 } });
html = H.wizard.html();
assert.ok(html.includes('>2<') && html.includes('>1<') && html.includes('>3<'), 'the true counts are shown');
H.wizard.state.result = null;

// Monitor Struttura: grouped by area in template order, "Other" for the rest, every value escaped.
const SECTORS = [
    { ID: 1, Nome: EVIL, Codice: EVIL, Tipo: EVIL, Descrizione: EVIL, Icona: EVIL, area: 'outpatient', device_count: 1, online_count: 1,
        devices: [{ ID: 7, Nome: EVIL, Tipo_Dispositivo: EVIL, IP_Address: EVIL, room_id: 5 }, { ID: 8, Nome: 'Loose', Tipo_Dispositivo: 'PC', IP_Address: '10.0.0.8', room_id: null }] },
    { ID: 2, Nome: 'Warehouse', Codice: 'WH', area: null, device_count: 0, online_count: 0, devices: [] },
    { ID: 3, Nome: 'ER', Codice: 'ER', area: 'emergency', device_count: 0, online_count: 0, devices: [] },
];
const groups = H.structure.groupSectors(SECTORS, TEMPLATE);
assert.deepStrictEqual(groups.map(g => g.key), ['emergency', 'outpatient', 'other']);
assert.deepStrictEqual(H.structure.groupSectors([SECTORS[1]], TEMPLATE).map(g => g.key), [null], 'no header when nothing has an area');
html = H.structure.sectorsHtml(SECTORS, TEMPLATE);
assert.ok(!html.includes(EVIL), 'department names, codes and devices are escaped');
assert.ok(html.startsWith('<p class="medical-device-notice" role="note">' + NOT_MEDICAL), 'the hospital structure starts with the not-a-medical-device notice');
assert.ok(!H.structure.sectorsHtml([SECTORS[1]], TEMPLATE).includes(NOT_MEDICAL), 'no notice without hospital areas');
assert.ok(html.indexOf('hosp-dept-3') < html.indexOf('hosp-dept-1') && html.indexOf('hosp-dept-1') < html.indexOf('hosp-dept-2'), 'template order, Other last');

H.structure.state.rooms[1] = [{ id: 5, name: EVIL }, { id: 6, name: '"><script>x</script>' }];
html = H.structure.roomsHtml(SECTORS[0]);
assert.ok(!html.includes(EVIL) && !html.includes('<script>'), 'room names are escaped');
assert.ok(html.includes(escapeHTML(t('hospital.rooms.no_room'))), 'devices without a room go under "No room"');
assert.strictEqual((html.match(/class="hosp-products"/g) || []).length, 3, 'a products slot per room and one for "No room"');
assert.ok(html.includes('data-room=""'), 'the "No room" slot has no room id');
assert.ok(html.indexOf('10.0.0.8') > html.indexOf('is-unassigned'), 'the device without a room is listed under "No room"');
manager = false;
html = H.structure.roomsHtml(SECTORS[0]);
assert.ok(!html.includes('Omnia.hospital.structure.addRoom') && !html.includes('Omnia.hospital.structure.deleteRoom'), 'read-only for non-managers');
manager = true;

console.log('OK: hospital wizard and structure UI');
