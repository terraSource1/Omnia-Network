// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// The places page (frontend/js/views/places_view.js, session 4p), against a mocked structure API:
// one card per place with a status that is a TEXT as well as a colour class, rooms grouped by label
// (rooms without a label first), devices only when a card is open (GET /sites/:id/devices), the filters
// (All / To look at, department, search), the "No room" banner, dashed cards for sites without a place
// (Admin only), the read-only department rooms box while pending, the Models / Add place buttons by
// role, and every name, label, department and device value escaped.
//
//   node backend/tests/test_places_view_ui.js
const assert = require('assert');
const { setup, read, EVIL, TREE, dev } = require('./places_test_harness');

const ESCAPED = '&lt;img src=x onerror=alert(1)&gt;';
const raw = html => assert(!html.includes('<img src=x'), 'an <img> from server data reached the markup unescaped');

(async () => {
    const env = setup();
    env.load(['places_view', 'places_edit', 'places_assign']);
    const view = Omnia.places.view;
    const body = () => env.el('places-body').innerHTML;

    // --- the page opens on the places, closed ---
    await Omnia.places.render(env.root, { subnet: '10.20.0.0/16' });
    let html = body();
    assert(html.includes('places-status-ok') && html.includes('places-status-warning') && html.includes('places-status-critical'), 'a colour class per status');
    assert(html.includes('All online') && html.includes('Some offline (2 offline)') && html.includes('None online'), 'the status is also written as text');
    assert(html.includes('Rooms: 4 · Devices: 3'), 'rooms and device count on each card');
    assert(!html.includes('Reception'), 'rooms stay closed until the card is open');
    assert(!env.calls.some(c => c[1].includes('/devices')), 'no device request while every card is closed');
    assert(env.el('places-summary').textContent.includes('Places: 3 · Rooms: 6') && env.el('places-summary').textContent.includes('network 10.20.0.0/16'), 'the header line counts places, rooms and the subnet');
    raw(html);
    assert(html.includes(ESCAPED), 'the place name is escaped');
    assert(html.includes('9 devices have no room yet.') && html.includes('Give a room'), 'the banner with its button');
    console.log('ok   cards with colour and text status, closed by default');

    // --- open a card: devices and groups ---
    await view.toggle(1);
    html = body();
    assert(env.calls.some(c => c[0] === 'GET' && c[1] === '/api/structure/sites/1/devices'), 'opening a card asks for its devices once');
    assert(html.includes('<details class="places-card places-status-ok" data-site="1" open>'), 'the card is open');
    assert(html.indexOf('Reception') < html.indexOf('Tower'), 'rooms without a label come first');
    assert(html.includes('places-group-label">Tower · Floor 1<'), 'consecutive rooms share one label heading');
    assert(html.includes('PC-RECEPTION') && html.includes('10.0.0.1') && html.includes('>Online<') && html.includes('>Offline<'), 'device rows with a state word');
    assert(html.includes('Department: Ops'), 'the department chip');
    assert(env.storage.omnia_places_open === '[1]', 'open cards are remembered for the session');
    assert(html.includes('<optgroup label="Warehouse">') && html.includes('Take out of the room'), 'the move menu is grouped by place and can take a device out');
    raw(html);
    assert(html.includes(`Lab ${ESCAPED}`) && html.includes(`PRINTER ${ESCAPED}`) && html.includes(`QA ${ESCAPED}`), 'room, device and department values are escaped');
    assert(!/onerror=alert/.test(html.replace(/onerror=alert\(1\)&gt;/g, '')), 'no live handler text');
    console.log('ok   open card: devices, label groups, escaping');

    // --- many devices: a preview and "more" ---
    const many = { site_id: 1, zones: { 11: Array.from({ length: 9 }, (_, i) => dev('hardware', 100 + i, `PC-${i}`, 'online')) } };
    env.handler = (m, u) => (u === '/api/structure/sites/1/devices' ? { data: many } : undefined);
    await view.reload();
    assert(body().includes('… 3 more') && !body().includes('PC-8'), 'only a preview of a long room, with a button for the rest');
    view.showAll(1, 11);
    assert(body().includes('PC-8'), 'the button shows them all');
    env.handler = null;
    await view.reload();

    // --- filters ---
    view.setFilter('attention');
    html = body();
    assert(html.includes('Warehouse') && html.includes('Branch') && !html.includes('Reception'), '"To look at" keeps only the places that are not green');
    assert(env.el('places-filters').innerHTML.includes('To look at (2)'), 'the filter shows how many');
    view.setFilter('all');
    view.setDept('Ops');
    html = body();
    assert(html.includes('Archive') && html.includes('Warehouse') && !html.includes('Branch') && !html.includes('Reception'), 'the department filter keeps only the places and rooms of that department');
    view.setDept('');
    view.setQuery('shop');
    html = body();
    assert(html.includes('Branch') && !html.includes('Warehouse'), 'search finds a room and shows its place');
    view.setQuery('');
    console.log('ok   filters: To look at, department, search');

    // --- roles ---
    let head = view.html();
    assert(head.includes('Add place') && head.includes('>Models<') && head.includes('Add device'), 'the Admin sees Add place and Models');
    env.admin = false;
    head = view.html();
    assert(!head.includes('Add place') && !head.includes('>Models<') && head.includes('Add device'), 'Management does not see Add place or Models');
    env.admin = true;
    env.manage = false;
    assert(!view.bodyHtml().includes('Give a room'), 'a viewer reads the banner without the button');
    env.manage = true;
    console.log('ok   buttons by role');

    // --- sites without a place (Admin only) and department rooms ---
    env.tree = Object.assign(TREE(), { sedi_without_place: [{ name: `Depot ${EVIL}`, city: 'Ulm' }], pending_departments: { rooms: 5, devices: 12 } });
    await view.reload();
    html = body();
    assert(html.includes('places-card-dashed') && html.includes('has no place yet') && html.includes('>Create<'), 'a dashed card for a Sede without a place');
    raw(html);
    assert(html.includes('Department rooms') && html.includes('5 rooms with 12 devices') && /<button[^>]*disabled[^>]*>Bring into the places/.test(html) && html.includes('Coming soon.'), 'the department rooms box with a disabled button and a note');
    env.admin = false;
    assert(!view.bodyHtml().includes('places-card-dashed') && !view.bodyHtml().includes('Bring into the places'), 'dashed cards and the import button are for the Admin only');
    env.admin = true;
    console.log('ok   dashed cards and department rooms box');

    // --- empty and error ---
    env.tree = Object.assign(TREE(), { sites: [], unassigned: { total: 0 } });
    await view.reload();
    assert(body().includes('There is no place yet.'), 'empty page, Admin wording');
    env.handler = (m, u) => (u === '/api/structure/tree' ? { status: 500, data: {} } : undefined);
    await view.reload();
    assert(body().includes('role="alert"') && body().includes('could not be loaded'), 'a load error is shown as an alert');
    console.log('ok   empty and error states');

    // --- source rules ---
    const src = ['places_view', 'places_edit', 'places_assign', 'places_home'].map(n => read(`frontend/js/views/${n}.js`)).join('\n');
    assert(!/type="password"/.test(src), 'no password field');
    assert(src.includes('Omnia.places.view.toggle'), 'cards toggle through the summary');
    console.log('places view: all tests passed');
})().catch(err => {
    console.error(err);
    process.exit(1);
});
