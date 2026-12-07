// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Biomedical card UI (frontend/js/views/biomed_*.js, session 19b B): static render with mocked
// API answers. Every product value (names, vendor, model, codes, department, room, addresses,
// notes, maintenance) is escaped; a manual product reads "manual — not monitored" and never
// online/offline, a networked one shows its device; the vulnerability hint is shown and the
// fields the check still needs are highlighted; maintenance due within 7 days is amber, overdue
// red; the calendar badges are read only; a Worker sees the card without save or delete.
//
//   node backend/tests/test_biomed_ui.js
const assert = require('assert');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');
const read = rel => fs.readFileSync(path.join(ROOT, rel), 'utf8');

new Function('window', read('frontend/js/core.js').match(/window\.escapeHTML = function[\s\S]*?\n\};/)[0])(global);

function loadLocale(lang) {
    const host = {};
    new Function('window', read(`frontend/js/locales/${lang}.js`))(host);
    return host.omniaLocales[lang];
}
const EN = loadLocale('en');
global.t = (key, params = {}) => {
    if (!(key in EN)) return key;
    return EN[key].replace(/\{(\w+)\}/g, (m, name) => (name in params ? String(params[name]) : m));
};

const EVIL = '<img src=x onerror=alert(1)>';
let manager = true;
const elements = {};
function element(id) {
    if (!elements[id]) elements[id] = { id, innerHTML: '', value: '', style: {}, textContent: '', classList: { toggle() {} } };
    return elements[id];
}
global.document = { getElementById: element };
const windowMock = { currentLang: 'en', canDo: level => (level === 'management' ? manager : true), showToast: () => {}, hideModalOverlay: () => {} };
global.window = windowMock;

const today = new Date();
const day = n => { const d = new Date(today.getFullYear(), today.getMonth(), today.getDate() + n); return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`; };

const NETWORKED = {
    id: 1, name: EVIL, kind: 'networked', hardware_id: 10, sector_id: 1, sector_name: EVIL, room_id: 2, room_name: EVIL, status: 'active',
    vendor: EVIL, model: EVIL, serial: EVIL, udi: EVIL, emdn: EVIL, gmdn: EVIL, civab: EVIL, os: EVIL, firmware: '', comm_vendor: EVIL, comm_model: '',
    comm_firmware: '', connected_via_id: null, connected_via: EVIL, connected_via_name: null, notes: `</textarea>${EVIL}`, next_maintenance: day(3),
    device: { ip: EVIL, mac: EVIL, online: true }, vuln: { count: 3, kev: 1, probable: 2 },
    nics: [{ id: 5, ip: EVIL, mac: EVIL, connection: 'wifi', ssid: EVIL, vlan: 40, switch_port: EVIL, protocol: 'other', protocol_other: EVIL, service_port: 104 }],
    maintenance: [
        { id: 7, kind: 'calibration', due_date: day(-2), done_at: null, notes: EVIL },
        { id: 8, kind: 'preventive', due_date: day(3), done_at: null, notes: '' },
        { id: 9, kind: 'safety_check', due_date: day(-30), done_at: day(-29), notes: '' },
    ],
};
const MANUAL = {
    id: 2, name: 'Syringe pump', kind: 'manual', hardware_id: null, sector_id: 1, sector_name: 'ICU', room_id: null, room_name: null, status: 'maintenance',
    vendor: 'B. Braun', model: 'Perfusor', serial: '1', udi: '', emdn: '', gmdn: '', civab: '', os: '', firmware: '1.2', comm_vendor: '', comm_model: '',
    comm_firmware: '', connected_via_id: 1, connected_via: '', connected_via_name: EVIL, notes: '', next_maintenance: null, device: null, vuln: null,
    nics: [], maintenance: [],
};
const ANSWERS = {
    '/api/biomed/assets': { items: [NETWORKED, MANUAL] },
    '/api/biomed/assets?sector_id=1&room_id=none': { items: [MANUAL] },
    '/api/biomed/assets/1': NETWORKED,
    '/api/biomed/assets/2': MANUAL,
    '/api/fleet/sectors': { sectors: [{ ID: 1, Nome: EVIL }] },
    '/api/fleet/sectors/1/rooms': { rooms: [{ id: 2, name: EVIL }] },
    '/api/fleet/vertical-presets/hospital/template?lang=en': { equipment: [{ key: 'ct', name: EVIL }, { key: 'pump', names: { en: 'Infusion pump' } }] },
    '/api/it-assets/devices': { devices: [{ ID: 10, Nome: EVIL, IP_Address: EVIL, MAC_Address: EVIL },
        { ID: 11, Nome: 'free-device', IP_Address: '10.0.0.11', MAC_Address: 'AA:BB:CC:00:00:11', Reparto: EVIL }] },
};
const calls = [];
global.Omnia = {
    api: {
        get: async (url, opts) => {
            calls.push(url);
            if (url.startsWith('/api/biomed/maintenance?')) {
                return { items: [{ id: 7, biomed_id: 1, name: EVIL, kind: 'calibration', due_date: day(-2), done_at: null, manual: false },
                    { id: 8, biomed_id: 2, name: 'Pump', kind: 'preventive', due_date: day(3), done_at: null, manual: true }] };
            }
            const data = ANSWERS[url] === undefined ? null : ANSWERS[url];
            return opts && opts.withStatus ? { ok: data !== null, status: data ? 200 : 404, data: data || {} } : data;
        },
    },
};
windowMock.Omnia = global.Omnia;

for (const file of ['biomed_list', 'biomed_card', 'biomed_card_parts']) {
    new Function('window', read(`frontend/js/views/${file}.js`))(windowMock);
}
const B = Omnia.biomed;
const tick = () => new Promise(resolve => setImmediate(resolve));

function assertSafe(html, where) {
    const stripped = html.replace(/&lt;img|&lt;\/textarea&gt;/g, '');
    assert(!/<img|onerror=alert\(1\)>|<\/textarea><img/.test(stripped), `${where}: unescaped product data`);
    assert(!/type\s*=\s*["']password/.test(html), `${where}: no password field`);
    assert(!/\sstyle\s*=/.test(html), `${where}: no inline style`);
    assert(!/\son[a-z]+\s*=/.test(html.replace(/onerror=alert\(1\)&gt;/g, '')), `${where}: no inline handler`);
}

function slot() {
    const children = {};
    return { innerHTML: '', isConnected: true, querySelector: sel => (children[sel] = children[sel] || slot()), children };
}

async function main() {
    console.log('--- TEST 1: inventory section escapes every value, manual products marked ---');
    const inv = slot();
    await B.list.mountInventory(inv);
    const table = inv.children['#biomed-inv-table'].innerHTML;
    assertSafe(inv.innerHTML + table, 'inventory');
    assert(inv.innerHTML.includes('class="medical-device-notice"') && inv.innerHTML.includes(EN['biomed.not_medical_device']), 'the biomedical inventory says Omnia is not a medical device');
    assert(table.includes('&lt;img'), 'values shown escaped');
    assert(table.includes(EN['biomed.kind.manual']), 'manual product marked as not monitored');
    const manualRow = table.split('<tr').find(r => r.includes('Syringe pump'));
    assert(!manualRow.includes(EN['biomed.device.online']) && !manualRow.includes(EN['biomed.device.offline']), 'a manual product is never online or offline');
    assert(manualRow.includes('biomed-row-manual'), 'manual row styled apart');
    const netRow = table.split('<tr').find(r => r.includes('biomed-net-on'));
    assert(netRow && netRow.includes('biomed-row-kev'), 'networked product: online state and KEV row');
    assert(table.includes(t('biomed.summary', { total: 2, manual: 1 })), 'summary counts');
    assert(table.includes('biomed-due-soon'), 'maintenance within 7 days is amber');
    B.list.setFilter('kind', 'manual');
    const manualOnly = inv.children['#biomed-inv-table'].innerHTML;
    assert(manualOnly.includes('Syringe pump') && !manualOnly.includes('biomed-net-on'), 'the manual filter');
    B.list.setFilter('kind', 'all');
    B.list.setFilter('q', 'perfusor');
    assert(!inv.children['#biomed-inv-table'].innerHTML.includes('biomed-net-on'), 'search');
    B.list.setFilter('q', '');
    console.log('✔ Test 1 PASSED');

    console.log('--- TEST 2: Monitor Struttura list of a room ---');
    const room = slot();
    await B.list.render(room, { sector_id: 1, room_id: null });
    assert(calls.includes('/api/biomed/assets?sector_id=1&room_id=none'), 'room_id null asks for the products without a room');
    await B.list.render(slot(), { sector_id: 1, room_id: undefined });
    await B.list.render(slot(), { sector_id: 1 });
    assert.strictEqual(calls.filter(u => u === '/api/biomed/assets?sector_id=1').length, 2, 'room_id left out or undefined: the whole department');
    await B.list.render(slot(), { sector_id: 1, room_id: 2 });
    assert(calls.includes('/api/biomed/assets?sector_id=1&room_id=2'), 'one room');
    assertSafe(room.innerHTML, 'room list');
    assert(room.innerHTML.includes('Syringe pump') && room.innerHTML.includes(EN['biomed.add']), 'products and the add button');
    manager = false;
    await B.list.render(room, { sector_id: 1, room_id: null });
    assert(!room.innerHTML.includes(EN['biomed.add']), 'no add button without the Manager level');
    manager = true;
    console.log('✔ Test 2 PASSED');

    console.log('--- TEST 3: networked card: device, network cards, hint and missing fields ---');
    await B.card.open(1);
    let html = element('modal-content-area').innerHTML;
    assertSafe(html, 'networked card');
    assert(element('modal-overlay').style.display === 'flex', 'modal shown');
    assert(html.includes('biomed-net-on') && !html.includes(EN['biomed.network.manual_note']), 'the device, not the manual note');
    assert(html.includes(escapeHTML(EN['biomed.vuln_hint.text'])), 'vulnerability hint next to the fields');
    assert(/id="biomed-f-firmware" class=" biomed-missing"/.test(html), 'missing firmware highlighted');
    assert(/id="biomed-f-comm_firmware" class=" biomed-missing"/.test(html), 'module named without its version: highlighted');
    assert(/id="biomed-f-vendor" class=""/.test(html), 'a filled field is not highlighted');
    assert(html.includes(escapeHTML(EN['biomed.vuln_hint.probable'])), 'without a version: probable');
    assert(html.includes(escapeHTML(t('biomed.vuln_hint.missing', { fields: [EN['biomed.field.firmware'], EN['biomed.field.comm_firmware']].join(', ') }))), 'missing list');
    assert(html.includes('data-on-click="Omnia.biomed.parts.saveNic"') && html.includes('VLAN'), 'network cards table and form');
    assert(html.includes('biomed-due-overdue') && html.includes('biomed-due-soon') && html.includes('biomed-maint-done'), 'overdue red, soon amber, done');
    assert(html.includes(EN['biomed.maint.mark_done']) && html.includes(EN['biomed.save']) && html.includes(EN['biomed.delete']), 'Manager actions');
    assert(html.includes('<option value="Infusion pump">'), 'name suggestions from the equipment catalogue');
    assert(element('biomed-vulns-slot').innerHTML.includes(EN['biomed.vuln_hint.unavailable']), "without part C's renderer the slot says so");
    console.log('✔ Test 3 PASSED');

    console.log('--- TEST 4: manual card; the vulnerability renderer of part C is mounted when present ---');
    let mounted = null;
    B.vulns = { render: (container, id) => { mounted = id; container.innerHTML = 'C'; } };
    await B.card.open(2);
    html = element('modal-content-area').innerHTML;
    assertSafe(html, 'manual card');
    assert(html.includes(EN['biomed.network.manual_note']) && html.includes(EN['biomed.kind.manual']), 'manual — not monitored, with the note');
    assert(!html.includes('biomed-net-on') && !html.includes('biomed-net-off'), 'no online/offline for a manual product');
    assert(!/class=" biomed-missing"/.test(html), 'vendor, model and version given: nothing highlighted');
    assert(!html.includes(escapeHTML(EN['biomed.vuln_hint.probable'])), 'a version is there: no probable warning');
    assert(mounted === 2, 'part C renderer called with the product id');
    delete B.vulns;
    console.log('✔ Test 4 PASSED');

    console.log('--- TEST 5: new card from a scan, read-only card for a Worker ---');
    await B.card.openNew({ hardware_id: 11 });
    html = element('modal-content-area').innerHTML;
    assertSafe(html, 'new card');
    assert(html.includes(escapeHTML(EN['biomed.card.title_new'])) && html.includes(EN['biomed.nic.save_first']), 'new: save first for cards and maintenance');
    assert(/<option value="11" selected>/.test(html), 'the device is preselected');
    assert(!/<option value="10"/.test(html), 'a device that already has a card is not offered');
    assert(/id="biomed-f-sector_id"[^>]*><option value="" >[^<]*<\/option><option value="1" selected>/.test(html), "the card starts in the device's department");
    manager = false;
    await B.card.open(1);
    html = element('modal-content-area').innerHTML;
    assert(html.includes('fieldset class="biomed-plain" disabled') && !html.includes(EN['biomed.save'] + '</button>') && !html.includes(EN['biomed.delete']), 'read only');
    assert(html.includes(EN['biomed.read_only']), 'says why');
    manager = true;
    console.log('✔ Test 5 PASSED');

    console.log('--- TEST 6: calendar badges are read only and escaped ---');
    await B.calendar.load(today.getFullYear(), today.getMonth() + 1);
    const overdue = B.calendar.badges(day(-2));
    const soon = B.calendar.badges(day(3));
    assertSafe(overdue + soon, 'calendar');
    assert(overdue.includes('biomed-cal-overdue') && soon.includes('biomed-cal-soon'), 'due states');
    assert(!overdue.includes('draggable') && overdue.includes('Omnia.biomed.card.open'), 'not draggable, opens the card');
    assert(B.calendar.badges('1999-01-01') === '', 'empty day');
    assert.strictEqual(B.ui.dueState(day(-1)), 'overdue');
    assert.strictEqual(B.ui.dueState(day(7)), 'soon');
    assert.strictEqual(B.ui.dueState(day(8)), '');
    assert.deepStrictEqual(B.card.missingFields({ vendor: 'x', model: 'y', firmware: 'z', comm_model: 'm' }), ['comm_firmware']);
    console.log('✔ Test 6 PASSED');

    console.log('--- TEST 7: a user without the Monitor Struttura area is never asked ---');
    Omnia.access = { canOpenView: view => view !== 'monitor-struttura' };
    const before = calls.length;
    await B.calendar.load(today.getFullYear(), today.getMonth() + 1);
    const hidden = slot();
    await B.list.mountInventory(hidden);
    assert.strictEqual(calls.length, before, 'no biomedical request');
    assert(B.calendar.badges(day(3)) === '' && hidden.innerHTML === '', 'nothing shown');
    delete Omnia.access;
    console.log('✔ Test 7 PASSED');

    await tick();
    console.log('ALL BIOMEDICAL UI TESTS PASSED');
}

main().catch(e => {
    console.error(e);
    process.exit(1);
});
