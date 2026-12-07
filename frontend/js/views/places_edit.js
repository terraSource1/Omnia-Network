// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia places and rooms, session 4p: the inline forms of places_view.js. Each form has ONE required
// field (the name); the rest is optional and the less usual part sits under "More".
//   Places (Admin):  POST /api/structure/sites {name, legacy_location}   PUT|DELETE /api/structure/sites/:id
//                    POST /api/structure/sites/:id/move {position}
//   Rooms (Management): POST /api/structure/sites/:id/zones {name, label, department} -> 201 {id}
//                    PUT /api/structure/zones/:id {name, label, department}
//                    POST /api/structure/zones/:id/move {parent_id: place id} | {position}
//                    DELETE /api/structure/zones/:id[?devices=unplace | ?devices=move&to=<room id>]
//   Suggestions:     GET /api/departments (names), GET /api/structure/legacy-locations
// A room with devices is never deleted without a choice: the devices move to another room or leave
// every room, and none leaves the inventory. Names are user text: always escaped.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    Omnia.places = Omnia.places || {};

    const NAME_MAX = 80;
    // form: {type: site-new|site-edit|room-new|room-edit|room-move|room-delete, siteId, roomId, name, label, extra}
    const state = { form: null, busy: false, departments: null, locations: null };

    const u = () => Omnia.places.util;
    const esc = value => u().esc(value);
    const tree = () => (Omnia.places.treeOf ? Omnia.places.treeOf() : null);
    const sites = () => (tree() && tree().sites) || [];
    const byId = id => (typeof document !== 'undefined' ? document.getElementById(id) : null);
    const fieldValue = id => String((byId(id) || {}).value || '').trim();

    function changed() {
        const active = Omnia.places.active;
        return active && typeof active.reload === 'function' ? active.reload() : undefined;
    }

    function repaint() {
        const active = Omnia.places.active;
        if (active && typeof active.refresh === 'function') active.refresh();
    }

    const findSite = id => sites().find(s => Number(s.id) === Number(id)) || null;
    const findRoom = id => {
        for (const s of sites()) {
            const r = (s.zones || []).find(z => Number(z.id) === Number(id));
            if (r) return { site: s, room: r };
        }
        return null;
    };

    // --- suggestions --------------------------------------------------------------------------

    async function loadSuggestions() {
        try {
            if (!state.departments) {
                const list = await Omnia.api.get('/api/departments', { orNull: true });
                state.departments = Array.isArray(list) ? list.map(String) : [];
            }
            if (!state.locations) {
                const body = await Omnia.api.get('/api/structure/legacy-locations', { orNull: true });
                state.locations = body && Array.isArray(body.locations) ? body.locations.map(l => String(l.location || '')).filter(Boolean) : [];
            }
        } catch (e) {
            console.debug('Place suggestions not loaded', e);
        }
    }

    function datalist(id, values) {
        return `<datalist id="${id}">${(values || []).map(v => `<option value="${esc(v)}"></option>`).join('')}</datalist>`;
    }

    // --- forms --------------------------------------------------------------------------------

    function actionsRow(extraButton) {
        return `<div class="places-form-actions">
                <button type="button" class="panel-btn" data-on-click="Omnia.places.edit.cancel">${esc(t('places.form.cancel'))}</button>
                ${extraButton || ''}
                <button type="button" class="panel-btn primary" data-on-click="Omnia.places.edit.save" ${state.busy ? 'disabled' : ''}>${esc(t('places.form.save'))}</button>
            </div>`;
    }

    function nameField(form) {
        return `<label class="places-field"><span>${esc(t('places.form.name'))}</span>
                <input type="text" id="places-f-name" maxlength="${NAME_MAX}" autocomplete="off" spellcheck="false" required value="${esc(form.name)}"></label>`;
    }

    function placeForm(form) {
        const title = t(form.type === 'site-new' ? 'places.form.new_place' : 'places.form.edit_place');
        return `<section class="places-form" aria-labelledby="places-form-title">
                <h3 id="places-form-title">${esc(title)}</h3>
                ${nameField(form)}
                <details class="places-form-more"><summary>${esc(t('places.form.more'))}</summary>
                    <label class="places-field"><span>${esc(t('places.form.location'))}</span>
                        <input type="text" id="places-f-extra" maxlength="${NAME_MAX}" autocomplete="off" spellcheck="false" list="places-f-locations" value="${esc(form.extra)}" aria-describedby="places-f-extra-help"></label>
                    ${datalist('places-f-locations', state.locations)}
                    <p id="places-f-extra-help" class="places-hint">${esc(t('places.form.location_help'))}</p>
                </details>
                ${actionsRow()}
            </section>`;
    }

    function labelsOf(siteId) {
        const site = findSite(siteId);
        return Array.from(new Set(((site && site.zones) || []).map(z => String(z.label || '')).filter(Boolean)));
    }

    function roomForm(form) {
        const creating = form.type === 'room-new';
        const title = creating ? t('places.form.new_room', { place: (findSite(form.siteId) || {}).name || '' }) : t('places.form.edit_room');
        const depts = state.departments || [];
        const options = depts.concat(form.extra && !depts.includes(form.extra) ? [form.extra] : [])
            .map(d => `<option value="${esc(d)}"${d === form.extra ? ' selected' : ''}>${esc(d)}</option>`).join('');
        const another = creating ? `<button type="button" class="panel-btn" data-on-click="Omnia.places.edit.saveAndAnother" ${state.busy ? 'disabled' : ''}>${esc(t('places.form.save_another'))}</button>` : '';
        return `<section class="places-form" aria-labelledby="places-form-title">
                <h3 id="places-form-title">${esc(title)}</h3>
                ${nameField(form)}
                <label class="places-field"><span>${esc(t('places.form.label'))}</span>
                    <input type="text" id="places-f-label" maxlength="${NAME_MAX}" autocomplete="off" spellcheck="false" list="places-f-labels" value="${esc(form.label)}" aria-describedby="places-f-label-help"></label>
                ${datalist('places-f-labels', labelsOf(form.siteId))}
                <p id="places-f-label-help" class="places-hint">${esc(t('places.form.label_help'))}</p>
                <details class="places-form-more"${form.extra ? ' open' : ''}><summary>${esc(t('places.form.more'))}</summary>
                    <label class="places-field"><span>${esc(t('places.form.department'))}</span>
                        <select id="places-f-extra"><option value="">${esc(t('places.form.no_department'))}</option>${options}</select></label>
                    <p class="places-hint">${esc(t('places.form.department_help'))}</p>
                </details>
                ${actionsRow(another)}
            </section>`;
    }

    function moveForm(form) {
        const found = findRoom(form.roomId);
        const targets = sites().filter(s => !found || Number(s.id) !== Number(found.site.id));
        const body = targets.length
            ? `<label class="places-field"><span>${esc(t('places.move.to'))}</span>
                    <select id="places-f-target">${targets.map(s => `<option value="${Number(s.id)}">${esc(s.name)}</option>`).join('')}</select></label>
                <p class="places-hint">${esc(t('places.move.help'))}</p>`
            : `<p class="places-hint">${esc(t('places.move.no_target'))}</p>`;
        return `<section class="places-form" aria-labelledby="places-form-title">
                <h3 id="places-form-title">${esc(t('places.move.title', { name: form.name }))}</h3>
                ${body}
                <div class="places-form-actions">
                    <button type="button" class="panel-btn" data-on-click="Omnia.places.edit.cancel">${esc(t('places.form.cancel'))}</button>
                    ${targets.length ? `<button type="button" class="panel-btn primary" data-on-click="Omnia.places.edit.saveMove" ${state.busy ? 'disabled' : ''}>${esc(t('places.move.save'))}</button>` : ''}
                </div>
            </section>`;
    }

    // Every room but the one deleted, grouped by place (shared with places_assign.js).
    function roomOptions(exceptId, selectedId) {
        return sites().map(s => {
            const rooms = (s.zones || []).filter(r => Number(r.id) !== Number(exceptId));
            if (!rooms.length) return '';
            const text = r => esc(r.label ? `${r.name} (${r.label})` : r.name);
            return `<optgroup label="${esc(s.name)}">${rooms.map(r => `<option value="${Number(r.id)}"${Number(r.id) === Number(selectedId) ? ' selected' : ''}>${text(r)}</option>`).join('')}</optgroup>`;
        }).join('');
    }

    function deleteForm(form) {
        const options = roomOptions(form.roomId);
        const moveChoice = options
            ? `<label class="places-choice"><input type="radio" name="places-delete-devices" value="move" checked> ${esc(t('places.delete.move'))}</label>
                <select id="places-f-target" aria-label="${esc(t('places.delete.move'))}">${options}</select>` : '';
        return `<section class="places-form" aria-labelledby="places-form-title">
                <h3 id="places-form-title">${esc(t('places.delete.title', { name: form.name }))}</h3>
                <p>${esc(t('places.delete.question', { name: form.name, count: Number(form.count) || 0 }))}</p>
                <fieldset class="places-choices"><legend class="places-hint">${esc(t('places.delete.legend'))}</legend>
                    ${moveChoice}
                    <label class="places-choice"><input type="radio" name="places-delete-devices" value="unplace"${options ? '' : ' checked'}> ${esc(t('places.delete.unplace'))}</label>
                </fieldset>
                <p class="places-hint">${esc(t('places.delete.keep'))}</p>
                <div class="places-form-actions">
                    <button type="button" class="panel-btn" data-on-click="Omnia.places.edit.cancel">${esc(t('places.form.cancel'))}</button>
                    <button type="button" class="panel-btn danger" data-on-click="Omnia.places.edit.saveDelete" ${state.busy ? 'disabled' : ''}>${esc(t('places.delete.button'))}</button>
                </div>
            </section>`;
    }

    function formHtml(form) {
        if (form.type === 'site-new' || form.type === 'site-edit') return placeForm(form);
        if (form.type === 'room-move') return moveForm(form);
        if (form.type === 'room-delete') return deleteForm(form);
        return roomForm(form);
    }

    // --- what places_view.js asks for ---------------------------------------------------------

    function addPlaceBlock() {
        if (!u().isAdmin()) return '';
        if (state.form && state.form.type === 'site-new') return formHtml(state.form);
        return `<button type="button" class="places-add" data-on-click="Omnia.places.edit.startSite">+ ${esc(t('places.action.add_place'))}</button>`;
    }

    function siteForm(site) {
        const f = state.form;
        if (!f || Number(f.siteId) !== Number(site.id)) return '';
        return f.type === 'site-edit' || f.type === 'room-new' ? formHtml(f) : '';
    }

    function roomForm_(room) {
        const f = state.form;
        return f && Number(f.roomId) === Number(room.id) && ['room-edit', 'room-move', 'room-delete'].includes(f.type) ? formHtml(f) : '';
    }

    function siteTools(site) {
        const id = Number(site.id);
        const args = esc(JSON.stringify([id]));
        const list = sites();
        const at = list.findIndex(s => Number(s.id) === id);
        const btn = (handler, label, extra) => `<button type="button" class="panel-btn" data-on-click="Omnia.places.edit.${handler}" data-args="${args}" ${extra || ''}>${label}</button>`;
        const order = u().isAdmin() ? [
            at > 0 ? `<button type="button" class="panel-btn" data-on-click="Omnia.places.edit.stepSite" data-args="${esc(JSON.stringify([id, -1]))}" aria-label="${esc(t('places.menu.up'))}" title="${esc(t('places.menu.up'))}">▲</button>` : '',
            at >= 0 && at < list.length - 1 ? `<button type="button" class="panel-btn" data-on-click="Omnia.places.edit.stepSite" data-args="${esc(JSON.stringify([id, 1]))}" aria-label="${esc(t('places.menu.down'))}" title="${esc(t('places.menu.down'))}">▼</button>` : ''
        ].join('') : '';
        return `<div class="places-tools">
                ${u().canManage() ? btn('startRoom', `+ ${esc(t('places.action.add_room'))}`) : ''}
                ${u().isAdmin() ? btn('startSiteEdit', esc(t('places.action.edit_place'))) + btn('removeSite', esc(t('places.action.delete_place'))) + order : ''}
            </div>`;
    }

    function roomMenu(room) {
        const id = Number(room.id);
        const item = (handler, label, extra) => `<button type="button" class="panel-btn" data-on-click="Omnia.places.edit.${handler}" data-args="${esc(JSON.stringify([id].concat(extra || [])))}">${esc(label)}</button>`;
        const found = findRoom(id);
        const list = found ? found.site.zones || [] : [];
        const at = list.findIndex(z => Number(z.id) === id);
        return `<details class="places-menu"><summary aria-label="${esc(t('places.menu.room', { name: room.name }))}" title="${esc(t('places.menu.room', { name: room.name }))}">…</summary>
                <div class="places-menu-list">
                    ${item('startRoomEdit', t('places.menu.edit'))}
                    ${sites().length > 1 ? item('startRoomMove', t('places.menu.move')) : ''}
                    ${at > 0 ? item('stepRoom', t('places.menu.up'), [-1]) : ''}
                    ${at >= 0 && at < list.length - 1 ? item('stepRoom', t('places.menu.down'), [1]) : ''}
                    ${item('removeRoom', t('places.menu.delete'))}
                </div></details>`;
    }

    // --- opening and closing forms ------------------------------------------------------------

    async function open(form, focusId) {
        state.form = form;
        await loadSuggestions();
        repaint();
        const input = byId(focusId || 'places-f-name');
        if (input && typeof input.focus === 'function') input.focus();
    }

    const startSite = () => (u().isAdmin() ? open({ type: 'site-new', siteId: 0, roomId: 0, name: '', label: '', extra: '' }) : undefined);

    function startSiteEdit(id) {
        const site = findSite(id);
        return u().isAdmin() && site ? open({ type: 'site-edit', siteId: Number(id), roomId: 0, name: site.name || '', label: '', extra: site.legacy_location || '' }) : undefined;
    }

    // Used by the first "+ Room" of a private home too (places_home.js), where the place may not exist yet.
    function startRoom(siteId) {
        return u().canManage() ? open({ type: 'room-new', siteId: Number(siteId), roomId: 0, name: '', label: '', extra: '' }) : undefined;
    }

    function startRoomEdit(id) {
        const found = findRoom(id);
        if (!u().canManage() || !found) return undefined;
        const r = found.room;
        return open({ type: 'room-edit', siteId: Number(found.site.id), roomId: Number(id), name: r.name || '', label: r.label || '', extra: r.department || '' });
    }

    function startRoomMove(id) {
        const found = findRoom(id);
        if (!u().canManage() || !found) return undefined;
        return open({ type: 'room-move', siteId: Number(found.site.id), roomId: Number(id), name: found.room.name || '', label: '', extra: '' }, 'places-f-target');
    }

    function cancel() {
        state.form = null;
        repaint();
    }

    function reset() {
        state.form = null;
        state.busy = false;
    }

    // --- writes -------------------------------------------------------------------------------

    function formBody(form) {
        const name = fieldValue('places-f-name');
        form.name = name;
        if (form.type === 'site-new' || form.type === 'site-edit') {
            form.extra = fieldValue('places-f-extra');
            return { name, legacy_location: form.extra };
        }
        form.label = fieldValue('places-f-label');
        form.extra = fieldValue('places-f-extra');
        return { name, label: form.label, department: form.extra };
    }

    // Runs one write: busy while it runs, a refusal shows its text, success reloads the page.
    async function write(request, doneKey, keepForm) {
        if (state.busy) return null;
        state.busy = true;
        try {
            const res = await request();
            if (!res.ok) {
                u().refused(res);
                if (res.data && res.data.code === 'has_devices') return { needsChoice: true };
                return null;
            }
            if (!keepForm) state.form = null;
            u().toast(t(doneKey), 'success');
            return res;
        } catch (e) {
            console.debug('Places change not saved', e);
            u().toast(t('places.error.generic'), 'error');
            return null;
        } finally {
            state.busy = false;
        }
    }

    async function save(another) {
        const form = state.form;
        if (!form || state.busy || !['site-new', 'site-edit', 'room-new', 'room-edit'].includes(form.type)) return;
        const body = formBody(form);
        if (!body.name) {
            u().toast(u().errorText('name_required'), 'error');
            return;
        }
        const id = encodeURIComponent(form.type.endsWith('edit') ? (form.type === 'site-edit' ? form.siteId : form.roomId) : form.siteId);
        const requests = {
            'site-new': () => Omnia.api.post('/api/structure/sites', body, { withStatus: true }),
            'site-edit': () => Omnia.api.put(`/api/structure/sites/${id}`, body, { withStatus: true }),
            'room-new': () => Omnia.api.post(`/api/structure/sites/${id}/zones`, body, { withStatus: true }),
            'room-edit': () => Omnia.api.put(`/api/structure/zones/${id}`, body, { withStatus: true })
        };
        const res = await write(requests[form.type], form.type.endsWith('new') ? 'places.form.created' : 'places.form.saved', another === true);
        if (!res) {
            repaint();
            return;
        }
        // "Save and add another": the same form again, name empty, label and department kept
        if (another === true) state.form = Object.assign({}, form, { name: '' });
        await changed();
        if (another === true) {
            repaint();
            const input = byId('places-f-name');
            if (input && typeof input.focus === 'function') input.focus();
        }
    }

    const saveAndAnother = () => save(true);

    async function saveMove() {
        const form = state.form;
        const target = Number(fieldValue('places-f-target')) || 0;
        if (!form || form.type !== 'room-move' || !target) return;
        const res = await write(() => Omnia.api.post(`/api/structure/zones/${encodeURIComponent(form.roomId)}/move`, { parent_id: target }, { withStatus: true }), 'places.move.moved');
        if (res) await changed(); else repaint();
    }

    async function step(kind, id, delta) {
        const list = kind === 'site' ? sites() : ((findRoom(id) || {}).site || {}).zones || [];
        const at = list.findIndex(x => Number(x.id) === Number(id));
        const to = at + Number(delta);
        if (at < 0 || to < 0 || to >= list.length) return;
        const path = kind === 'site' ? 'sites' : 'zones';
        const res = await write(() => Omnia.api.post(`/api/structure/${path}/${encodeURIComponent(id)}/move`, { position: to }, { withStatus: true }), 'places.move.ordered', true);
        if (res) await changed(); else repaint();
    }

    const stepSite = (id, delta) => (u().isAdmin() ? step('site', id, delta) : undefined);
    const stepRoom = (id, delta) => (u().canManage() ? step('room', id, delta) : undefined);

    async function removeSite(id) {
        const site = findSite(id);
        if (!u().isAdmin() || !site || state.busy) return;
        const ok = await window.showConfirmDialog({ message: t('places.action.delete_place_confirm', { name: site.name }), danger: true, confirmText: t('places.menu.delete') });
        if (!ok) return;
        const res = await write(() => Omnia.api.delete(`/api/structure/sites/${encodeURIComponent(id)}`, undefined, { withStatus: true }), 'places.form.deleted', true);
        if (res) await changed(); else repaint();
    }

    function startDeleteChoice(found) {
        return open({ type: 'room-delete', siteId: Number(found.site.id), roomId: Number(found.room.id), name: found.room.name || '', label: '', extra: '', count: Number(found.room.counts && found.room.counts.total) || 0 }, 'places-f-target');
    }

    async function removeRoom(id) {
        const found = findRoom(id);
        if (!u().canManage() || !found || state.busy) return;
        if (Number(found.room.counts && found.room.counts.total) > 0) {
            await startDeleteChoice(found);
            return;
        }
        const ok = await window.showConfirmDialog({ message: t('places.menu.delete_confirm', { name: found.room.name }), danger: true, confirmText: t('places.menu.delete') });
        if (!ok) return;
        const res = await write(() => Omnia.api.delete(`/api/structure/zones/${encodeURIComponent(id)}`, undefined, { withStatus: true }), 'places.form.deleted', true);
        if (res && res.needsChoice) await startDeleteChoice(found);
        else if (res) await changed();
        else repaint();
    }

    async function saveDelete() {
        const form = state.form;
        if (!form || form.type !== 'room-delete') return;
        const checked = typeof document !== 'undefined' && document.querySelector ? document.querySelector('input[name="places-delete-devices"]:checked') : null;
        const choice = checked ? checked.value : '';
        const target = Number(fieldValue('places-f-target')) || 0;
        let query;
        if (choice === 'move' && target) query = `devices=move&to=${encodeURIComponent(target)}`;
        else if (choice === 'unplace') query = 'devices=unplace';
        else return;
        const res = await write(() => Omnia.api.delete(`/api/structure/zones/${encodeURIComponent(form.roomId)}?${query}`, undefined, { withStatus: true }), 'places.form.deleted');
        if (res) await changed(); else repaint();
    }

    // A Sede (warehouse) that has no place yet becomes one with its name and city.
    async function createFromSede(index) {
        const sede = ((tree() && tree().sedi_without_place) || [])[Number(index)];
        if (!u().isAdmin() || !sede) return;
        const body = { name: String(sede.name || ''), legacy_location: String(sede.city || '') };
        const res = await write(() => Omnia.api.post('/api/structure/sites', body, { withStatus: true }), 'places.form.created', true);
        if (res) await changed(); else repaint();
    }

    Omnia.places.edit = {
        addPlaceBlock, siteForm, roomForm: roomForm_, siteTools, roomMenu, roomOptions, startSite, startSiteEdit, startRoom,
        startRoomEdit, startRoomMove, cancel, reset, save, saveAndAnother, saveMove, stepSite, stepRoom, removeSite, removeRoom,
        saveDelete, createFromSede, state
    };
})(window);
