// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Fleet inventory edit window (frontend/js/views/fleet_inventory_modals.js): the device type select
// offers the printer types (generic, multifunction, label, mobile, office) and keeps the stored
// type selected exactly as it is, escaped, also when it is not one of the offered types, so saving
// the window without touching the select never clears or changes the type.
//
//   node backend/tests/test_fleet_inventory_edit_type.js
const assert = require('assert');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');
const read = rel => fs.readFileSync(path.join(ROOT, rel), 'utf8');

new Function('window', read('frontend/js/core.js').match(/window\.escapeHTML = function[\s\S]*?\n\};/)[0])(global);
const escapeHTML = global.escapeHTML;

const host = {};
new Function('window', read('frontend/js/locales/en.js'))(host);
const EN = host.omniaLocales.en;
global.t = (key, params = {}) => {
    if (!(key in EN)) return key;
    return EN[key].replace(/\{(\w+)\}/g, (m, name) => (name in params ? String(params[name]) : m));
};

const EVIL = '<img src=x onerror=alert(1)>"\'&';
const MAC = 'AA:BB:CC:DD:EE:0F';

// ---- a tiny DOM: elements by id ---------------------------------------------------------------------
const elements = {};
const element = id => (elements[id] = elements[id] || { id, innerHTML: '', value: '', style: {}, classList: { add() {}, remove() {} }, focus() {} });
element('modal-content-area');
element('modal-overlay');
global.document = { getElementById: id => elements[id] || null, querySelectorAll: () => [] };

const puts = [];
global.Omnia = {
    api: {
        get: async () => null,
        put: async (url, body) => {
            puts.push({ url, body });
            return { ok: true, status: 200, data: { status: 'success' } };
        },
    },
};
global.window = global;
global.addEventListener = () => {};
global.closeModal = () => {};
global.showToast = () => {};
new Function(read('frontend/js/views/fleet_areas_labels.js'))();
new Function(read('frontend/js/views/fleet_inventory_modals.js'))();

const unescape = text => text.replace(/&quot;/g, '"').replace(/&#39;|&#039;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
const selectedValues = html => [...html.matchAll(/<option value="([^"]*)"\s*selected>/g)].map(m => unescape(m[1]));
const values = html => [...html.matchAll(/<option value="([^"]*)"/g)].map(m => unescape(m[1]));

// ---- the options --------------------------------------------------------------------------------------
const offered = values(Omnia.fleet.editTypeOptions(''));
for (const printer of ['Stampante', 'Stampante Multifunzione', 'Stampante Etichette', 'Stampante Mobile', 'Stampante Ufficio']) {
    assert.ok(offered.includes(printer), `the printer type ${printer} is offered`);
}
assert.deepStrictEqual(selectedValues(Omnia.fleet.editTypeOptions('')), [''], 'no stored type: "—" is selected');

const stored = ['Stampante', 'Stampante Multifunzione', 'Stampante Mobile', 'Stampante Etichette Zebra', 'Bürodrucker', 'Carrello Elevatore', 'Pompa Infusionale', 'camera', EVIL];
for (const type of stored) {
    const html = Omnia.fleet.editTypeOptions(type);
    assert.deepStrictEqual(selectedValues(html), [type], `exactly the stored type ${JSON.stringify(type)} is selected`);
    assert.strictEqual(values(html).filter(v => v === type).length, 1, `${JSON.stringify(type)} is listed once`);
}
const evil = Omnia.fleet.editTypeOptions(EVIL);
assert.ok(!evil.includes('<img'), 'a stored type is escaped');
assert.ok(evil.includes(`(${EN['fleet.inventory.edit.current']})`), 'a type outside the list is marked as the current one');

// ---- open the window, save without touching the select: the type is kept -------------------------------
async function saveUntouched(type) {
    global.__inventoryAssets = [{ MAC_Address: MAC, Nome: 'Device 1', Tipo_Dispositivo: type, Reparto: 'Office', IP_Address: '192.0.2.10' }];
    await global.openEditHardwareModal(MAC);
    const html = elements['modal-content-area'].innerHTML;
    const select = html.slice(html.indexOf('<select id="edit-tipo"'), html.indexOf('</select>', html.indexOf('<select id="edit-tipo"')));
    // the browser's select value is the selected option's value
    element('edit-tipo').value = selectedValues(select)[0];
    element('edit-nome').value = 'Device 1';
    element('edit-reparto').value = 'Office';
    element('edit-ip').value = '192.0.2.10';
    puts.length = 0;
    await global.saveEditedHardware({ preventDefault() {} }, MAC);
    assert.strictEqual(puts.length, 1, 'the window saved');
    return puts[0].body.Tipo_Dispositivo;
}

(async () => {
    for (const type of ['Stampante Multifunzione', 'Stampante Mobile', 'Stampante', 'PC Fisso', 'Bürodrucker', 'Carrello Elevatore', EVIL]) {
        assert.strictEqual(await saveUntouched(type), type, `saving keeps ${JSON.stringify(type)}`);
    }
    console.log('OK: the edit window offers every printer type and never clears or changes a stored type');
})().catch(e => {
    console.error(e);
    process.exit(1);
});
