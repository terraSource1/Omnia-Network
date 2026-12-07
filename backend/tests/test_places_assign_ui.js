// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Giving devices a room (frontend/js/views/places_assign.js, session 4p): the "No room" list with a
// grouped room select per device; a suggestion (from the server's suggested_zone_id, or the department a
// scan proposes when exactly one room has it) is only SHOWN and never applied without a click; "Use" for
// one device, "Use the N suggestions" in one bulk request (200 at most per call); the "Move to" menu of a
// device inside a room and optional drag and drop, with the menu as the way for keyboard and phone.
//
//   node backend/tests/test_places_assign_ui.js
const assert = require('assert');
const { setup, EVIL, TREE } = require('./places_test_harness');

const ESCAPED = '&lt;img src=x onerror=alert(1)&gt;';

(async () => {
    const env = setup();
    env.load(['places_view', 'places_edit', 'places_assign']);
    const assign = Omnia.places.assign;
    const body = () => env.el('places-body').innerHTML;
    await Omnia.places.render(env.root, {});

    // --- the list: suggestions are shown, nothing is written ---
    env.calls.length = 0;
    assign.open();
    await new Promise(resolve => setTimeout(resolve, 0));
    let html = body();
    assert(env.calls.some(c => c[1] === '/api/structure/unplaced?q='), 'the list asks the server for the devices without a room');
    assert(html.includes('Devices without a room') && html.includes('TERM-9') && html.includes('PLC-9'), 'the devices are listed');
    assert(html.includes(`PC-AMM ${ESCAPED}`) && !html.includes('<img src=x'), 'device names are escaped');
    assert(html.includes('Suggested: Archive (HQ ' + ESCAPED + ')'), 'the server suggestion is written out with its room and place');
    assert(!html.includes('Suggested: undefined') && (html.match(/Suggested:/g) || []).length === 1, 'a suggestion for a room that does not exist is ignored, and none is invented');
    assert(html.includes('Use the 1 suggestions'), 'the bulk button counts the suggestions');
    assert.strictEqual(env.writes().length, 0, 'nothing is applied until a person clicks');
    assert(/<select class="places-select"[^>]*aria-label="Move TERM-9 to a room"/.test(html) && html.includes('<optgroup label="Warehouse">') && html.includes('Choose the room…'), 'every device has a room select grouped by place (the keyboard path)');
    console.log('ok   the list shows suggestions and applies none');

    // --- one click, one request ---
    env.calls.length = 0;
    await assign.useOne('hardware', 7, 14);
    assert.deepStrictEqual(env.writes()[0], ['PUT', '/api/structure/devices/hardware/7', { zone_id: 14 }], '"Use" places one device in the suggested room');
    env.calls.length = 0;
    await assign.choose('ot', 9, '21');
    assert.deepStrictEqual(env.writes()[0], ['PUT', '/api/structure/devices/ot/9', { zone_id: 21 }], 'choosing a room in the select places the device');
    env.calls.length = 0;
    assert.strictEqual(assign.choose('ot', 9, ''), undefined);
    assert.strictEqual(env.writes().length, 0, 'the empty option does nothing');
    await assign.choose('hardware', 1, 'none');
    assert.deepStrictEqual(env.writes()[0], ['PUT', '/api/structure/devices/hardware/1', { zone_id: null }], 'taking a device out of its room sends null');
    env.calls.length = 0;
    await assign.useOne('printer', 1, 14);
    assert.strictEqual(env.writes().length, 0, 'only hardware and OT devices are placed');
    console.log('ok   one device at a time');

    // --- bulk ---
    env.calls.length = 0;
    await assign.useAll();
    assert.deepStrictEqual(env.writes()[0], ['PUT', '/api/structure/devices', { items: [{ kind: 'hardware', id: 7, zone_id: 14 }] }], 'one bulk request with kind, id and room');
    const big = { total: 450, limit: 500, devices: Array.from({ length: 450 }, (_, i) => ({ kind: 'hardware', id: 1000 + i, name: `D${i}`, device_type: 'PC', ip: '10.1.0.1', department: 'Ops', suggested_zone_id: 14 })) };
    env.unplaced = big;
    assign.open();
    await new Promise(resolve => setTimeout(resolve, 0));
    env.calls.length = 0;
    await assign.useAll();
    const bulk = env.writes().filter(c => c[1] === '/api/structure/devices');
    assert.deepStrictEqual(bulk.map(c => c[2].items.length), [200, 200, 50], 'the bulk call is cut in groups of 200 at most');
    env.unplaced = null;
    console.log('ok   bulk "Use the N suggestions"');

    // --- suggestions by department after a scan: exactly one room, else none ---
    env.tree = TREE();
    await Omnia.places.view.reload();
    const device = { kind: 'hardware', id: 5, name: 'X', mac: 'AA:BB:CC:DD:EE:FF' };
    Omnia.sectorSuggest = { departmentFor: () => `QA ${EVIL}` };
    assert.strictEqual(assign.suggestionFor(device).room.id, 12, 'one room has the department: it is suggested');
    Omnia.sectorSuggest = { departmentFor: () => 'Ops' };
    assert.strictEqual(assign.suggestionFor(device), null, 'two rooms have it: nothing is suggested');
    Omnia.sectorSuggest = { departmentFor: () => '' };
    assert.strictEqual(assign.suggestionFor(device), null, 'no department, no suggestion');
    delete Omnia.sectorSuggest;
    console.log('ok   department suggestions never guess');

    // --- inside a room: the menu and optional dragging ---
    await Omnia.places.view.toggle(1);
    html = body();
    assert(/aria-label="Move PC-RECEPTION to a room"/.test(html), 'a device in a room has the Move to menu');
    assert(html.includes('draggable="true"') && html.includes('data-on-drop="Omnia.places.assign.drop"') && html.includes('data-on-dragover'), 'rows can be dragged onto a room as well');
    assert(html.indexOf('<select class="places-select"') < html.lastIndexOf('draggable="true"') || html.includes('<select class="places-select"'), 'the select does not depend on dragging');
    env.calls.length = 0;
    await assign.drop(21, { preventDefault() {} });
    assert.strictEqual(env.writes().length, 0, 'a drop without a drag does nothing');
    assign.dragStart('hardware', 1, { dataTransfer: { setData() {} } });
    let prevented = false;
    assign.dragOver({ preventDefault() { prevented = true; } });
    assert(prevented, 'a room accepts the drag');
    await assign.drop(21, { preventDefault() {} });
    assert.deepStrictEqual(env.writes()[0], ['PUT', '/api/structure/devices/hardware/1', { zone_id: 21 }], 'dropping a row on a room places the device there');
    env.manage = false;
    assert(!Omnia.places.view.bodyHtml().includes('draggable') && !Omnia.places.view.bodyHtml().includes('places-select'), 'a viewer gets neither the menu nor dragging');
    env.manage = true;
    console.log('ok   Move to menu and optional dragging');

    // --- refusals ---
    env.handler = (m, u) => (m === 'PUT' ? { status: 403, data: { code: 'scope_not_allowed' } } : undefined);
    env.toasts.length = 0;
    await assign.useOne('hardware', 7, 14);
    assert.strictEqual(env.toasts.length, 0, '403 is explained by the API client');
    env.handler = (m, u) => (m === 'PUT' ? { status: 409, data: { code: 'bad_move' } } : undefined);
    await assign.useOne('hardware', 7, 14);
    assert(env.toasts.some(t => t[0] === 'error' && /not possible/.test(t[1])), 'other refusals show their text');
    env.handler = null;
    console.log('places assign: all tests passed');
})().catch(err => {
    console.error(err);
    process.exit(1);
});
void EVIL;
