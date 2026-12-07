// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// "Models" of the places page (frontend/js/views/structure_kit_wizard.js, session 4p): one list that opens
// the ready-made environments (choose the model, choose the place, preview the rooms with their labels,
// apply) and the sector templates; every model title is escaped and no building or floor level is mentioned.
//
//   node backend/tests/test_places_models_ui.js
const assert = require('assert');
const { setup, EVIL } = require('./places_test_harness');

const ESCAPED = '&lt;img src=x onerror=alert(1)&gt;';

(async () => {
    const env = setup();
    env.load(['structure_kit_wizard']);
    // the kit wizard lives under Omnia.structure
    const kit = Omnia.structure.kit;
    let sectorsOpened = 0;
    global.window.openVerticalPresetModal = () => { sectorsOpened += 1; };
    const slot = { innerHTML: '', querySelector: () => null };
    env.handler = (m, u) => {
        if (m === 'GET' && u === '/api/structure/kits') return { data: { kits: [{ id: 'warehouse', title: { en: `Warehouse ${EVIL}` }, rooms: 6 }] } };
        if (m === 'POST' && u.endsWith('/preview')) {
            return { data: { fits: true, site: { name: 'Depot', exists: false }, create: { sites: 1, rooms: 1 }, zones: [
                { name: `Picking ${EVIL}`, label: 'Hall A · Ground floor', exists: false }, { name: 'Shipping', label: 'Hall A · Ground floor', exists: true }] } };
        }
        return undefined;
    };
    let done = 'pending';
    await kit.open(slot, { sites: [{ id: 2, name: 'Warehouse north' }] }, result => { done = result; });
    assert(slot.innerHTML.includes('6 rooms') && slot.innerHTML.includes(`Warehouse ${ESCAPED}`), 'a model lists its rooms, title escaped');
    assert(slot.innerHTML.includes('Sector templates') && slot.innerHTML.includes('Omnia.structure.kit.openSectors'), 'the same list opens the sector templates');
    assert(!/buildings|floors/i.test(slot.innerHTML), 'no building or floor level is mentioned');
    kit.openSectors();
    assert.strictEqual(sectorsOpened, 1, 'the sector templates open from the list');
    assert.strictEqual(done, null, 'and the models panel closes');
    console.log('ok   one list for models and sector templates');
    console.log('places models: all tests passed');
})().catch(err => {
    console.error(err);
    process.exit(1);
});
