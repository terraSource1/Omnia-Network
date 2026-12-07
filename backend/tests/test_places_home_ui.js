// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// The rooms of a private installation (frontend/js/views/places_home.js, session 4p): rooms only, no word
// "place" in any of the five languages, no place card and no "Add place"; the place "Casa" is created by
// the FIRST room a person saves (and never when the page loads); a second room does not create it again;
// the company wording of the first step is "Places and rooms"; setup_home.js mounts the rooms.
//
//   node backend/tests/test_places_home_ui.js
const assert = require('assert');
const { setup, read, locale, LANGS, EVIL } = require('./places_test_harness');

const ESCAPED = '&lt;img src=x onerror=alert(1)&gt;';
const WORDS = { it: /luogh?i/i, en: /\bplaces?\b/i, de: /\bOrt(e|es)?\b/, fr: /\blieux?\b/i, es: /\blugar(es)?\b/i };

(async () => {
    const env = setup();
    env.load(['places_view', 'places_edit', 'places_assign', 'places_home']);
    const home = Omnia.places.home;
    const slot = env.el('places-home-slot');

    // --- loading never creates anything ---
    env.tree = { counts: { online: 0, offline: 0, total: 0 }, status: 'empty', unassigned: { total: 4 }, pending_departments: null, sedi_without_place: [], sites: [] };
    await home.mount(env.root);
    assert.strictEqual(env.writes().length, 0, 'the page makes no place when it loads');
    let html = slot.innerHTML;
    assert(html.includes('Your rooms') && html.includes('There is no room yet.') && html.includes('+ Room'), 'an empty home asks for the first room');
    assert(html.includes('4 devices have no room yet.') && html.includes('Give a room'), 'the banner for devices without a room');
    assert(!/add place|new place|edit place/i.test(html) && !html.includes('places-card') && !html.includes('Department'), 'no place card, no Add place, no departments');
    console.log('ok   empty home: nothing is created at load');

    // --- the first room creates "Casa", the second does not ---
    home.start();
    html = slot.innerHTML;
    assert.strictEqual(html.split(' required').length - 1, 1, 'one required field');
    assert(/<details class="places-form-more"><summary>More \(optional\)<\/summary>[\s\S]*places-home-label/.test(html), 'the label stays under More');
    env.field('places-home-name', 'Living room');
    env.field('places-home-label', '');
    env.calls.length = 0;
    env.tree = { counts: { online: 3, offline: 0, total: 3 }, status: 'ok', unassigned: { total: 0 }, pending_departments: null, sedi_without_place: [],
        sites: [{ id: 5, name: 'Home', legacy_location: '', status: 'ok', counts: { online: 3, offline: 0, total: 3 }, zones: [{ id: 51, name: `Study ${EVIL}`, label: '', department: '', status: 'ok', counts: { online: 3, offline: 0, total: 3 } }] }] };
    env.handler = (m, u) => (u === '/api/structure/sites' && m === 'POST' ? { status: 201, data: { id: 5 } } : undefined);
    await home.save();
    const writes = env.writes();
    assert.deepStrictEqual(writes[0], ['POST', '/api/structure/sites', { name: 'Home', legacy_location: '' }], 'the first room makes the place Casa (localised name, no location)');
    assert.deepStrictEqual(writes[1], ['POST', '/api/structure/sites/5/zones', { name: 'Living room', label: '' }], 'then the room goes into it');
    html = slot.innerHTML;
    assert(html.includes(`Study ${ESCAPED}`) && !html.includes('<img src=x'), 'rooms are shown, names escaped');
    assert(!html.includes('places-card') && !html.includes('Add place'), 'still no place card');
    env.calls.length = 0;
    home.start();
    env.field('places-home-name', 'Bedroom');
    await home.save();
    assert.deepStrictEqual(env.writes().map(c => c[1]), ['/api/structure/sites/5/zones'], 'a second room does not create the place again');
    console.log('ok   Casa is made by the first room only');

    // --- a user who cannot create places ---
    env.tree = { counts: {}, status: 'empty', unassigned: { total: 0 }, sites: [] };
    env.handler = (m, u) => (u === '/api/structure/sites' && m === 'POST' ? { status: 403, data: { code: 'forbidden' } } : undefined);
    await home.mount(env.root);
    home.start();
    env.field('places-home-name', 'Hall');
    env.calls.length = 0;
    await home.save();
    assert.strictEqual(env.writes().length, 1, 'a refused place stops the first room: no room is written without it');
    env.handler = null;
    env.manage = false;
    await home.mount(env.root);
    assert(!slot.innerHTML.includes('+ Room'), 'a viewer cannot add rooms');
    env.manage = true;
    console.log('ok   refusals');

    // --- no "place" word in any language ---
    for (const lang of LANGS) {
        const L = locale(lang);
        const keys = ['places.home.title', 'places.home.none', 'places.home.new_room', 'places.home.empty_room', 'places.action.add_room', 'places.banner.text', 'places.banner.give',
            'places.assign.title', 'places.assign.use_all', 'places.form.cancel', 'places.form.save', 'places.form.label', 'places.form.more'];
        for (const key of keys) assert(!WORDS[lang].test(L[key]), `${lang} ${key}: the home never says "place" ("${L[key]}")`);
        assert(L['places.home.site_name'], `${lang}: the name of the home place`);
    }
    console.log('ok   the word "place" is not in the home texts (5 languages)');

    // --- company first step and the private mount ---
    const EN = locale('en');
    assert.strictEqual(EN['setup_home.step.sites'], 'Places and rooms', 'the first step is named Places and rooms');
    assert.strictEqual(locale('it')['setup_home.step.sites'], 'Luoghi e stanze');
    const setupHome = read('frontend/js/views/setup_home.js');
    assert(setupHome.includes('Omnia.places.home.mount(root.querySelector(\'#places-rooms-slot\'))'), 'the private home mounts the rooms');
    assert(setupHome.includes('Omnia.places.edit.startSite()'), 'the company first step opens the Add place form');
    console.log('places home: all tests passed');
})().catch(err => {
    console.error(err);
    process.exit(1);
});
