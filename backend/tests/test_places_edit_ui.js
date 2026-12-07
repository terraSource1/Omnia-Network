// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// The inline forms of the places page (frontend/js/views/places_edit.js, session 4p): one required field
// each (the name), the rest under "More" or optional, the label field with a datalist of the labels the
// place already uses, the department as a select under "More", save and add another, rename, move to
// another place, order, delete (a room with devices asks where they go; none leaves the inventory), the
// Admin-only place writes against the Management-level room writes, refusal codes with their own text.
//
//   node backend/tests/test_places_edit_ui.js
const assert = require('assert');
const { setup, EVIL, TREE } = require('./places_test_harness');

const ESCAPED = '&lt;img src=x onerror=alert(1)&gt;';
const count = (text, needle) => text.split(needle).length - 1;

(async () => {
    const env = setup();
    env.load(['places_view', 'places_edit', 'places_assign']);
    const edit = Omnia.places.edit;
    const view = Omnia.places.view;
    const body = () => env.el('places-body').innerHTML;
    await Omnia.places.render(env.root, {});
    await view.toggle(1);

    // --- new place: one required field ---
    await edit.startSite();
    let html = body();
    assert.strictEqual(count(html, ' required'), 1, 'the place form has exactly one required field');
    assert(/<details class="places-form-more"><summary>More \(optional\)<\/summary>[\s\S]*places-f-extra/.test(html), 'the location for Local users is under More');
    assert(html.includes('<option value="Berlin ' + ESCAPED + '">') || html.includes(ESCAPED), 'location suggestions are escaped');
    env.calls.length = 0;
    env.field('places-f-name', '');
    env.field('places-f-extra', '');
    await edit.save();
    assert.strictEqual(env.writes().length, 0, 'an empty name sends nothing');
    assert(env.toasts.some(t => t[1] === 'Enter a name.'), 'and says why');
    env.field('places-f-name', ' Depot ');
    await edit.save();
    assert.deepStrictEqual(env.writes()[0], ['POST', '/api/structure/sites', { name: 'Depot', legacy_location: '' }], 'the place is created with its name; the location stays empty');
    assert(env.calls.some(c => c[1] === '/api/structure/tree' && c[0] === 'GET'), 'the page reloads after a write');
    assert(!body().includes('places-form-title'), 'the form closes');
    console.log('ok   new place: one required field');

    // --- new room: label datalist, department under More ---
    env.calls.length = 0;
    await edit.startRoom(1);
    html = body();
    assert.strictEqual(count(html, ' required'), 1, 'the room form has exactly one required field');
    assert(/<datalist id="places-f-labels">/.test(html) && html.includes(`<option value="Tower ${ESCAPED} · Floor 1">`) && html.includes('<option value="Tower · Floor 1">'), 'the label datalist lists the labels of this place, escaped');
    assert(/<details class="places-form-more"[^>]*><summary>More \(optional\)<\/summary>[\s\S]*<select id="places-f-extra">/.test(html) && html.includes('<option value="QA">'), 'the department is a select under More');
    assert(html.includes('Save and add another'), 'save and add another is offered for a new room');
    env.field('places-f-name', 'Kitchen');
    env.field('places-f-label', 'Tower · Floor 1');
    env.field('places-f-extra', 'Ops');
    await edit.saveAndAnother();
    assert.deepStrictEqual(env.writes()[0], ['POST', '/api/structure/sites/1/zones', { name: 'Kitchen', label: 'Tower · Floor 1', department: 'Ops' }], 'room body: name, label, department');
    assert(body().includes('places-form-title') && edit.state.form.name === '' && edit.state.form.label === 'Tower · Floor 1', 'the form stays open with an empty name and the same label');
    edit.cancel();
    assert(!body().includes('places-form-title'), 'cancel closes it');
    console.log('ok   new room and save-and-add-another');

    // --- refusal codes ---
    env.toasts.length = 0;
    await edit.startRoom(1);
    env.field('places-f-name', 'Reception');
    env.handler = (m) => (m === 'POST' ? { status: 409, data: { code: 'duplicate' } } : undefined);
    await edit.save();
    assert(env.toasts.some(t => t[0] === 'error' && /already exists/.test(t[1])), 'a refusal shows its own text');
    env.handler = (m) => (m === 'POST' ? { status: 403, data: { code: 'forbidden' } } : undefined);
    env.toasts.length = 0;
    await edit.save();
    assert.strictEqual(env.toasts.length, 0, '403 is explained once by the API client, not here');
    env.handler = null;
    edit.cancel();

    // --- rename / label / department ---
    env.calls.length = 0;
    await edit.startRoomEdit(12);
    html = body();
    assert(html.includes(`value="Lab ${ESCAPED}"`) && html.includes(`value="Tower ${ESCAPED} · Floor 1"`), 'the edit form shows the current values, escaped');
    env.field('places-f-name', 'Lab 2');
    env.field('places-f-label', '');
    env.field('places-f-extra', '');
    await edit.save();
    assert.deepStrictEqual(env.writes()[0], ['PUT', '/api/structure/zones/12', { name: 'Lab 2', label: '', department: '' }], 'a room is renamed and relabelled in one PUT');
    console.log('ok   edit a room');

    // --- move to another place and order ---
    env.calls.length = 0;
    await edit.startRoomMove(11);
    assert(/<select id="places-f-target">[\s\S]*Warehouse[\s\S]*Branch/.test(body()) && !/places-f-target">[^]*HQ[^]*<\/select>/.test(body().split('</select>')[0]), 'only the other places are offered');
    env.field('places-f-target', '2');
    await edit.saveMove();
    assert.deepStrictEqual(env.writes()[0], ['POST', '/api/structure/zones/11/move', { parent_id: 2 }], 'a room moves under another place');
    env.calls.length = 0;
    await edit.stepRoom(11, 1);
    assert.deepStrictEqual(env.writes()[0], ['POST', '/api/structure/zones/11/move', { position: 1 }], 'order by position');
    await edit.stepRoom(11, -5);
    assert.strictEqual(env.writes().length, 1, 'no move past the first room');
    env.calls.length = 0;
    await edit.stepSite(1, 1);
    assert.deepStrictEqual(env.writes()[0], ['POST', '/api/structure/sites/1/move', { position: 1 }], 'places are ordered by position');
    console.log('ok   move and order');

    // --- delete a room ---
    env.calls.length = 0;
    await edit.removeRoom(14);
    assert.deepStrictEqual(env.writes()[0], ['DELETE', '/api/structure/zones/14', undefined], 'an empty room is deleted after the confirm dialog');
    env.calls.length = 0;
    env.confirm = false;
    await edit.removeRoom(14);
    assert.strictEqual(env.writes().length, 0, 'declining the dialog deletes nothing');
    env.confirm = true;
    env.calls.length = 0;
    await edit.removeRoom(12);
    html = body();
    assert.strictEqual(env.writes().length, 0, 'a room with devices is not deleted straight away');
    assert(html.includes('has 2 devices') && html.includes('Take them out of every room') && html.includes('No device leaves the inventory.'), 'it asks where the devices go');
    assert(/name="places-delete-devices" value="move" checked/.test(html) && html.includes('<optgroup label="Warehouse">') && !/id="places-f-target"[^]*?<\/select>/.exec(html)[0].includes('value="12"'), 'they can move to any other room, grouped by place');
    env.checked = { value: 'unplace' };
    await edit.saveDelete();
    assert.deepStrictEqual(env.writes()[0], ['DELETE', '/api/structure/zones/12?devices=unplace', undefined], 'taking them out of every room');
    await edit.removeRoom(12);
    env.checked = { value: 'move' };
    env.field('places-f-target', '21');
    env.calls.length = 0;
    await edit.saveDelete();
    assert.deepStrictEqual(env.writes()[0], ['DELETE', '/api/structure/zones/12?devices=move&to=21', undefined], 'moving them to another room');
    // the server may still ask for the choice (has_devices)
    env.checked = null;
    env.handler = (m, u) => (m === 'DELETE' && u === '/api/structure/zones/14' ? { status: 409, data: { code: 'has_devices' } } : undefined);
    await edit.removeRoom(14);
    assert(body().includes('Delete the room'), 'a has_devices answer opens the choice');
    env.handler = null;
    edit.cancel();
    console.log('ok   delete a room, devices never leave the inventory');

    // --- places: delete, from a Sede ---
    env.calls.length = 0;
    await edit.removeSite(3);
    assert.deepStrictEqual(env.writes()[0], ['DELETE', '/api/structure/sites/3', undefined], 'a place is deleted after the confirm dialog');
    env.tree = Object.assign(TREE(), { sedi_without_place: [{ name: 'Depot', city: 'Ulm' }] });
    await view.reload();
    env.calls.length = 0;
    await edit.createFromSede(0);
    assert.deepStrictEqual(env.writes()[0], ['POST', '/api/structure/sites', { name: 'Depot', legacy_location: 'Ulm' }], 'a Sede becomes a place with its name and city');
    console.log('ok   delete a place, create from a Sede');

    // --- who can write ---
    env.admin = false;
    env.calls.length = 0;
    await edit.startSite();
    await edit.startSiteEdit(1);
    await edit.removeSite(1);
    await edit.stepSite(1, 1);
    await edit.createFromSede(0);
    assert.strictEqual(env.writes().length, 0, 'Management cannot write places');
    assert(!view.bodyHtml().includes('Delete place') && !view.bodyHtml().includes('Edit place') && view.bodyHtml().includes('+ Room'), 'and sees only the room buttons');
    await edit.startRoom(1);
    env.field('places-f-name', 'Hall');
    await edit.save();
    assert.strictEqual(env.writes().length, 1, 'but can add a room');
    env.manage = false;
    env.calls.length = 0;
    await edit.startRoom(1);
    await edit.removeRoom(14);
    assert.strictEqual(env.writes().length, 0, 'a viewer writes nothing');
    assert(!view.bodyHtml().includes('+ Room') && !view.bodyHtml().includes('places-menu'), 'and sees no room buttons or menu');
    console.log('ok   roles');
    console.log('places edit: all tests passed');
})().catch(err => {
    console.error(err);
    process.exit(1);
});
void EVIL;
