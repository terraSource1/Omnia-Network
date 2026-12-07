// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia places and rooms, session 4p: how a device gets its room. Three ways, one request:
//   the "No room" list (GET /api/structure/unplaced?q= -> {devices:[{kind,id,name,device_type,ip,
//        department,mac?,suggested_zone_id?}], total, limit}), the "Move to" menu of a device row, and
//        dragging a row onto a room (a convenience: the menu stays the way for keyboard and phone).
//   PUT /api/structure/devices/:kind/:id {zone_id | null}      one device
//   PUT /api/structure/devices {items:[{kind,id,zone_id}]}     "Use the N suggestions" (<= 200 per call)
// A suggestion is never applied by itself: a person clicks "Use" or "Use the N suggestions". The
// suggestion comes from the server (the device Reparto is the department of exactly one room) or, after a
// scan, from sector_suggest.js (the department it proposes, when exactly one room has it).
// Every device value is scan data: escaped. Management level (the server decides).
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    Omnia.places = Omnia.places || {};

    const BULK_MAX = 200;
    const SEARCH_MAX = 80;
    const state = { open: false, devices: null, total: 0, query: '', error: false, busy: false, drag: null };

    const u = () => Omnia.places.util;
    const esc = value => u().esc(value);
    const sites = () => (Omnia.places.treeOf && Omnia.places.treeOf() && Omnia.places.treeOf().sites) || [];

    function allRooms() {
        const out = [];
        sites().forEach(s => (s.zones || []).forEach(r => out.push({ site: s, room: r })));
        return out;
    }

    function changed() {
        const active = Omnia.places.active;
        return active && typeof active.reload === 'function' ? active.reload() : undefined;
    }

    function repaint() {
        const active = Omnia.places.active;
        if (active && typeof active.refresh === 'function') active.refresh();
    }

    // --- suggestions --------------------------------------------------------------------------

    // The room proposed for a device, or null: nothing is proposed when it is not exactly one room.
    function suggestionFor(d) {
        const rooms = allRooms();
        const byServer = rooms.find(x => Number(x.room.id) === Number(d.suggested_zone_id));
        if (byServer) return byServer;
        const ss = Omnia.sectorSuggest;
        const department = ss && d.mac && typeof ss.departmentFor === 'function' ? ss.departmentFor(d.mac) : '';
        if (!department) return null;
        const matches = rooms.filter(x => x.room.department === department);
        return matches.length === 1 ? matches[0] : null;
    }

    function suggestions() {
        return (state.devices || []).map(d => ({ d, s: suggestionFor(d) })).filter(x => x.s);
    }

    // --- rendering ----------------------------------------------------------------------------

    function roomName(x) {
        return x.room.label ? `${x.room.name} (${x.room.label})` : x.room.name;
    }

    function selectHtml(d, currentRoomId, placeholderKey, extraOption) {
        const edit = Omnia.places.edit;
        const options = edit ? edit.roomOptions(currentRoomId) : '';
        return `<select class="places-select" aria-label="${esc(t('places.move.device_label', { name: d.name }))}" data-on-change="Omnia.places.assign.choose" data-args="${esc(JSON.stringify([String(d.kind), Number(d.id), '$value']))}" ${state.busy ? 'disabled' : ''}>
                <option value="">${esc(t(placeholderKey))}</option>${extraOption || ''}${options}</select>`;
    }

    // The "Move to" menu of a device inside a room.
    function moveSelect(d, roomId) {
        return selectHtml(d, roomId, 'places.move.device', `<option value="none">${esc(t('places.move.take_out'))}</option>`);
    }

    function unplacedRow(d) {
        const s = suggestionFor(d);
        const suggestion = s
            ? `<span class="places-suggest">${esc(t('places.assign.suggested', { room: roomName(s), place: s.site.name }))}
                <button type="button" class="panel-btn" data-on-click="Omnia.places.assign.useOne" data-args="${esc(JSON.stringify([String(d.kind), Number(d.id), Number(s.room.id)]))}" ${state.busy ? 'disabled' : ''}>${esc(t('places.assign.use'))}</button></span>` : '';
        return `<li class="places-device">
                <strong class="places-device-name">${esc(d.name)}</strong>
                <span class="places-mono">${esc(d.ip)}</span>
                <span class="places-hint">${esc(d.device_type)}${d.department ? ` · ${esc(t('places.assign.department', { department: d.department }))}` : ` · ${esc(t('places.assign.no_department'))}`}</span>
                ${suggestion}
                ${selectHtml(d, 0, 'places.assign.choose_room')}
            </li>`;
    }

    // The "No room" panel, shown under the banner while it is open.
    function panel() {
        if (!state.open || !u().canManage()) return '';
        let list;
        if (state.error) list = `<p class="places-error" role="alert">${esc(t('places.assign.error'))}</p>`;
        else if (!state.devices) list = `<p class="places-hint">${esc(t('loading'))}</p>`;
        else if (!state.devices.length) list = `<p class="places-hint">${esc(t('places.assign.none'))}</p>`;
        else {
            const more = state.total > state.devices.length ? `<p class="places-hint">${esc(t('places.assign.more', { shown: state.devices.length, total: state.total }))}</p>` : '';
            list = `<ul class="places-devices">${state.devices.map(unplacedRow).join('')}</ul>${more}`;
        }
        const n = suggestions().length;
        return `<section class="places-assign" aria-labelledby="places-assign-title">
                <h2 id="places-assign-title">${esc(t('places.assign.title'))}</h2>
                <div class="places-assign-tools">
                    <label class="places-field"><span>${esc(t('places.filter.search'))}</span>
                        <input type="search" id="places-assign-query" maxlength="${SEARCH_MAX}" autocomplete="off" spellcheck="false" value="${esc(state.query)}"></label>
                    <button type="button" class="panel-btn" data-on-click="Omnia.places.assign.search">${esc(t('places.assign.search'))}</button>
                    ${n ? `<button type="button" class="panel-btn primary" data-on-click="Omnia.places.assign.useAll" ${state.busy ? 'disabled' : ''}>${esc(t('places.assign.use_all', { n }))}</button>` : ''}
                    <button type="button" class="panel-btn" data-on-click="Omnia.places.assign.close">${esc(t('places.assign.close'))}</button>
                </div>
                <div aria-live="polite">${list}</div>
            </section>`;
    }

    // --- data ---------------------------------------------------------------------------------

    async function load() {
        state.devices = null;
        state.error = false;
        repaint();
        try {
            if (Omnia.sectorSuggest && typeof Omnia.sectorSuggest.load === 'function') await Omnia.sectorSuggest.load().catch(() => null);
            const res = await Omnia.api.get(`/api/structure/unplaced?q=${encodeURIComponent(state.query)}`, { withStatus: true });
            state.devices = res.ok ? ((res.data && res.data.devices) || []) : null;
            state.total = res.ok ? Number(res.data && res.data.total) || 0 : 0;
            state.error = !res.ok;
        } catch (e) {
            console.debug('Devices without a room not loaded', e);
            state.error = true;
        }
        repaint();
    }

    function open() {
        if (!u().canManage()) return;
        state.open = true;
        state.query = '';
        load();
    }

    function close() {
        state.open = false;
        repaint();
    }

    function search() {
        const input = typeof document !== 'undefined' ? document.getElementById('places-assign-query') : null;
        state.query = String((input && input.value) || '').trim().slice(0, SEARCH_MAX);
        load();
    }

    function reset() {
        state.open = false;
        state.devices = null;
        state.busy = false;
        state.drag = null;
    }

    // --- writes -------------------------------------------------------------------------------

    async function put(url, body, doneKey) {
        if (state.busy) return false;
        state.busy = true;
        try {
            const res = await Omnia.api.put(url, body, { withStatus: true });
            if (!res.ok) {
                u().refused(res);
                return false;
            }
            u().toast(t(doneKey), 'success');
            return true;
        } catch (e) {
            console.debug('Placement not saved', e);
            u().toast(t('places.error.generic'), 'error');
            return false;
        } finally {
            state.busy = false;
        }
    }

    async function afterWrite(ok) {
        if (ok) {
            await changed();
            if (state.open) await load();
        } else {
            repaint();
        }
    }

    async function place(kind, id, zoneId) {
        if (!u().canManage() || !['hardware', 'ot'].includes(kind) || !Number(id)) return;
        const ok = await put(`/api/structure/devices/${encodeURIComponent(kind)}/${encodeURIComponent(id)}`, { zone_id: zoneId }, zoneId === null ? 'places.move.taken_out' : 'places.move.device_moved');
        await afterWrite(ok);
    }

    // A choice in a menu: '' nothing, 'none' out of every room, else a room id.
    function choose(kind, id, value) {
        if (value === '' || value === null || value === undefined) return undefined;
        if (value === 'none') return place(String(kind), Number(id), null);
        const room = Number(value);
        return room ? place(String(kind), Number(id), room) : undefined;
    }

    const useOne = (kind, id, roomId) => place(String(kind), Number(id), Number(roomId));

    async function useAll() {
        const items = suggestions().map(x => ({ kind: String(x.d.kind), id: Number(x.d.id), zone_id: Number(x.s.room.id) }));
        if (!u().canManage() || !items.length) return;
        let ok = true;
        for (let i = 0; i < items.length && ok; i += BULK_MAX) {
            ok = await put('/api/structure/devices', { items: items.slice(i, i + BULK_MAX) }, 'places.assign.bulk_done');
        }
        await afterWrite(ok);
    }

    // --- dragging (optional: the menu above is the accessible way) ----------------------------

    function dragAttrs(d) {
        return ` draggable="true" data-on-dragstart="Omnia.places.assign.dragStart" data-args="${esc(JSON.stringify([String(d.kind), Number(d.id), '$event']))}"`;
    }

    function dropAttrs(roomId) {
        return ` data-on-dragover="Omnia.places.assign.dragOver" data-args-dragover="${esc(JSON.stringify(['$event']))}" data-on-drop="Omnia.places.assign.drop" data-args-drop="${esc(JSON.stringify([Number(roomId), '$event']))}"`;
    }

    function dragStart(kind, id, event) {
        state.drag = { kind: String(kind), id: Number(id) };
        if (event && event.dataTransfer) {
            event.dataTransfer.effectAllowed = 'move';
            try { event.dataTransfer.setData('text/plain', `${kind}:${id}`); } catch (e) { /* the module keeps the drag itself */ }
        }
    }

    function dragOver(event) {
        if (state.drag && event && typeof event.preventDefault === 'function') event.preventDefault();
    }

    function drop(roomId, event) {
        if (!state.drag) return undefined;
        if (event && typeof event.preventDefault === 'function') event.preventDefault();
        const dragged = state.drag;
        state.drag = null;
        return place(dragged.kind, dragged.id, Number(roomId));
    }

    Omnia.places.assign = {
        panel, moveSelect, dragAttrs, dropAttrs, open, close, search, reset, choose, useOne, useAll, dragStart, dragOver, drop, suggestionFor, state
    };
})(window);
