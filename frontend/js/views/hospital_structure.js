// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Monitor Struttura grouped by area -> department -> room (session 19b part A; every sector since
// 19e part A). fleet_sectors.js asks loadTemplatesFor(sectors) for the areas of the sectors in use
// and sectorsHtml(sectors, template) for the department cards, and calls mount(root, sectors)
// after rendering. Areas follow the template order, sector by sector; departments without an area
// go under "Other" (no header at all when no department has an area).
// A department opens to its rooms: each room lists its devices (Asset_Hardware.room_id) and its
// biomedical products (part B's Omnia.biomed.list.render, when it is loaded); the department's
// devices without a room go under "No room". Rooms are added, renamed and deleted here.
//   GET    /api/fleet/sectors/:id/rooms         POST /api/fleet/sectors/:id/rooms {name}
//   PUT    /api/fleet/sector-rooms/:id {name}   DELETE /api/fleet/sector-rooms/:id
//   PUT    /api/it-assets/devices/:id/room {room_id|null}
// Names are user text and device data comes from scans: always escaped.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    Omnia.hospital = Omnia.hospital || {};

    const ERROR_KEYS = {
        duplicate: 'hospital.rooms.error.duplicate',
        name_required: 'hospital.rooms.error.name_required',
        invalid_name: 'hospital.rooms.error.invalid_name',
        limit_reached: 'hospital.rooms.error.limit',
        room_not_in_department: 'hospital.rooms.error.other_department',
        not_found: 'hospital.rooms.error.not_found',
        room_not_found: 'hospital.rooms.error.not_found'
    };
    const state = { sectors: [], rooms: {}, open: new Set(), errors: {} };

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    function canManage() {
        return typeof window.canDo === 'function' && window.canDo('management');
    }

    function biomed() {
        return (window.Omnia && window.Omnia.biomed) || {};
    }

    function sectorName(sec) {
        return typeof window.locSectorName === 'function' ? window.locSectorName(sec.Nome) : sec.Nome;
    }

    // The sector of a stored area key: 'logistics' for 'logistics:inbound', the hospital for the
    // bare keys of 19b, null for no area.
    function sectorOfArea(area) {
        const key = String(area || '');
        if (!key) return null;
        const colon = key.indexOf(':');
        return colon < 0 ? 'hospital' : key.slice(0, colon);
    }

    // The areas of the sectors the departments use, in sector order (one template fetch per
    // sector in use; null when no department has an area).
    async function loadTemplatesFor(sectors) {
        const used = new Set((sectors || []).map(s => sectorOfArea(s.area)));
        const wanted = (Omnia.hospital.sectorKeys || []).filter(k => used.has(k));
        const loaded = await Promise.all(wanted.map(k => Omnia.hospital.loadTemplate(k).catch(() => null)));
        const areas = loaded.flatMap(tpl => (tpl && tpl.areas) || []);
        return areas.length > 0 ? { areas } : null;
    }

    // Groups in template order, then "Other"; one group without a header when nothing has an area.
    function groupSectors(sectors, template) {
        const areas = (template && template.areas) || [];
        const known = new Set(areas.map(a => a.key));
        const groups = areas
            .map(a => ({ key: a.key, name: a.name, icon: a.icon || '', sectors: sectors.filter(s => s.area === a.key) }))
            .filter(g => g.sectors.length > 0);
        const rest = sectors.filter(s => !s.area || !known.has(s.area));
        if (groups.length === 0) return [{ key: null, name: '', icon: '', sectors: rest }];
        if (rest.length > 0) groups.push({ key: 'other', name: t('hospital.area.other'), icon: '🏢', sectors: rest });
        return groups;
    }

    function deviceRow(d, rooms, sectorId) {
        const online = Omnia.status && typeof Omnia.status.isOnline === 'function' && Omnia.status.isOnline(d);
        const name = typeof window.locDeviceName === 'function' ? window.locDeviceName(d.Nome) : d.Nome;
        const kind = typeof window.locDeviceType === 'function' ? window.locDeviceType(d.Tipo_Dispositivo) : d.Tipo_Dispositivo;
        const move = rooms && canManage() ? `
            <select class="panel-select hosp-device-move" aria-label="${esc(t('hospital.rooms.move_label'))}" data-on-change="Omnia.hospital.structure.moveDevice" data-args="${esc(JSON.stringify([d.ID, '$value', sectorId]))}">
                <option value="" ${d.room_id ? '' : 'selected'}>${esc(t('hospital.rooms.no_room'))}</option>
                ${rooms.map(r => `<option value="${esc(r.id)}" ${Number(d.room_id) === Number(r.id) ? 'selected' : ''}>${esc(r.name)}</option>`).join('')}
            </select>` : '';
        return `
            <div class="hosp-device">
                <span class="hosp-device-name">
                    <span class="tech-status-dot ${online ? 'green' : 'red'}"></span>
                    <strong>${esc(name)}</strong>
                    <span class="hosp-device-type">(${esc(kind)})</span>
                </span>
                <span class="hosp-device-ip">${esc(d.IP_Address || '')}</span>
                ${move}
            </div>`;
    }

    function deptCard(sec) {
        const devices = sec.devices || [];
        const name = sectorName(sec);
        const open = state.open.has(Number(sec.ID));
        const manage = canManage();
        const editArgs = [sec.ID, sec.Nome || '', sec.Codice || '', sec.Tipo || '', sec.Descrizione || '', sec.Icona || '🏢'];
        return `
            <div class="workspace-panel hosp-dept ${open ? 'is-open' : ''}" id="hosp-dept-${esc(sec.ID)}">
                <div class="workspace-panel-header hosp-dept-head">
                    <h2 class="workspace-panel-title hosp-dept-title"><span>${esc(sec.Icona || '🏢')}</span> ${esc(name)}</h2>
                    <div class="hosp-dept-actions">
                        <span class="tech-badge ${sec.online_count === sec.device_count && sec.device_count > 0 ? 'success' : 'warning'}">${t('fleet.sectors.online_ratio', { online: esc(sec.online_count), total: esc(sec.device_count) })}</span>
                        ${manage ? `
                        <button class="panel-btn hosp-icon-btn" data-requires="management" data-on-click="Omnia.hardwareTriage.open" data-args="${esc(JSON.stringify([{ department_id: sec.ID }]))}" title="${esc(t('fleet.sectors.add_device'))}" aria-label="${esc(t('fleet.sectors.add_device'))}">${Omnia.icons.get('plus', 14)}</button>
                        <button class="panel-btn hosp-icon-btn" data-on-click="openEditSectorModal" data-args="${esc(JSON.stringify(editArgs))}" title="${esc(t('fleet.sectors.edit_tooltip'))}" aria-label="${esc(t('fleet.sectors.edit_tooltip'))}">${Omnia.icons.get('edit', 14)}</button>
                        <button class="panel-btn hosp-icon-btn" data-on-click="deleteSector" data-args="${esc(JSON.stringify([sec.ID, name || '']))}" aria-label="${esc(t('hospital.rooms.delete_department'))}">${Omnia.icons.get('trash', 14)}</button>` : ''}
                    </div>
                </div>
                <div class="hosp-dept-meta">
                    <strong>${t('fleet.sectors.code_label')}</strong> <code>${esc(sec.Codice || 'N/D')}</code> |
                    <strong>${t('fleet.sectors.type_label')}</strong> ${esc((typeof window.locSectorName === 'function' ? window.locSectorName(sec.Tipo) : sec.Tipo) || t('fleet.sectors.default_type'))}
                    <div>${esc((typeof window.locSectorDesc === 'function' ? window.locSectorDesc(sec.Descrizione) : sec.Descrizione) || t('fleet.sectors.no_description'))}</div>
                </div>
                ${open ? '' : `<div class="hosp-dept-devices">${devices.length === 0
                    ? `<div class="hosp-empty">${esc(t('fleet.sectors.no_devices'))}</div>`
                    : devices.map(d => deviceRow(d, null, sec.ID)).join('')}</div>`}
                <button type="button" class="panel-btn hosp-rooms-toggle" aria-expanded="${open ? 'true' : 'false'}" data-on-click="Omnia.hospital.structure.toggleRooms" data-args="${esc(JSON.stringify([sec.ID]))}">
                    ${esc(t(open ? 'hospital.rooms.close' : 'hospital.rooms.open'))}
                </button>
                <div class="hosp-rooms" id="hosp-rooms-${esc(sec.ID)}" ${open ? '' : 'hidden'}>${open ? roomsHtml(sec) : ''}</div>
            </div>`;
    }

    // "N departments" in the words of the group's sector ("Other" follows the hospital when the
    // hospital's areas are shown).
    function countKey(group, groups) {
        const hospital = group.key === 'other'
            ? groups.some(g => g.key && g.key !== 'other' && sectorOfArea(g.key) === 'hospital')
            : sectorOfArea(group.key) === 'hospital';
        return hospital ? 'hospital.area.count' : 'sector_template.area.count';
    }

    // The department cards, grouped by area (HTML for fleet_sectors.js). Where hospital areas are
    // shown, the structure starts with the notice that Omnia is not a medical device (session 20a).
    function sectorsHtml(sectors, template) {
        state.sectors = sectors;
        const groups = groupSectors(sectors, template);
        const hospital = groups.some(g => g.key && g.key !== 'other' && sectorOfArea(g.key) === 'hospital');
        const notice = hospital ? `<p class="medical-device-notice" role="note">${esc(t('biomed.not_medical_device'))}</p>` : '';
        return `${notice}<div class="hosp-groups">${groups.map(g => `
            <section class="hosp-group" ${g.key ? `aria-label="${esc(g.name)}"` : ''}>
                ${g.key ? `<h2 class="hosp-group-title">${esc(g.icon)} ${esc(g.name)} <span class="hosp-group-count">${esc(t(countKey(g, groups), { count: g.sectors.length }))}</span></h2>` : ''}
                <div class="hosp-dept-grid">${g.sectors.map(deptCard).join('')}</div>
            </section>`).join('')}</div>`;
    }

    function productsSlot(sectorId, roomId) {
        return `<div class="hosp-products" data-sector="${esc(sectorId)}" data-room="${esc(roomId === null ? '' : roomId)}"></div>`;
    }

    function roomSection(room, devices, sec, rooms) {
        const manage = canManage();
        const newProduct = typeof biomed().card?.openNew === 'function';
        return `
            <section class="hosp-room" aria-label="${esc(room.name)}">
                <div class="hosp-room-head">
                    <strong>🚪 ${esc(room.name)}</strong>
                    <span class="hosp-room-actions">
                        ${manage ? `<button type="button" class="panel-btn hosp-icon-btn" data-requires="management" data-on-click="Omnia.hardwareTriage.open" data-args="${esc(JSON.stringify([{ department_id: sec.ID, room_id: room.id }]))}" title="${esc(t('hospital.rooms.add_device'))}" aria-label="${esc(t('hospital.rooms.add_device'))}">${Omnia.icons.get('plus', 14)}</button>` : ''}
                        ${manage && newProduct ? `<button type="button" class="panel-btn hosp-icon-btn" data-on-click="Omnia.hospital.structure.newProduct" data-args="${esc(JSON.stringify([sec.ID, room.id]))}" title="${esc(t('hospital.rooms.add_product'))}" aria-label="${esc(t('hospital.rooms.add_product'))}">${Omnia.icons.get('package', 14)}</button>` : ''}
                        ${manage ? `<button type="button" class="panel-btn hosp-icon-btn" data-on-click="Omnia.hospital.structure.editRoom" data-args="${esc(JSON.stringify([room.id]))}" aria-label="${esc(t('hospital.rooms.rename'))}" title="${esc(t('hospital.rooms.rename'))}">${Omnia.icons.get('edit', 14)}</button>
                        <button type="button" class="panel-btn hosp-icon-btn" data-on-click="Omnia.hospital.structure.deleteRoom" data-args="${esc(JSON.stringify([room.id, sec.ID]))}" aria-label="${esc(t('hospital.rooms.delete'))}" title="${esc(t('hospital.rooms.delete'))}">${Omnia.icons.get('trash', 14)}</button>` : ''}
                    </span>
                </div>
                ${manage ? `
                <form class="hosp-room-form" id="hosp-room-rename-${esc(room.id)}" hidden data-on-submit="Omnia.hospital.structure.renameRoom" data-args="${esc(JSON.stringify([room.id, sec.ID, '$event']))}">
                    <input type="text" class="panel-search-input" name="name" maxlength="80" value="${esc(room.name)}" aria-label="${esc(t('hospital.rooms.name_label'))}">
                    <button type="submit" class="panel-btn">${esc(t('hospital.rooms.save'))}</button>
                </form>` : ''}
                ${devices.length === 0 ? `<div class="hosp-empty">${esc(t('hospital.rooms.no_devices'))}</div>` : devices.map(d => deviceRow(d, rooms, sec.ID)).join('')}
                ${productsSlot(sec.ID, room.id)}
            </section>`;
    }

    function roomsHtml(sec) {
        const id = Number(sec.ID);
        const rooms = state.rooms[id];
        if (!rooms) return `<div class="loader"></div>`;
        const devices = sec.devices || [];
        const ids = new Set(rooms.map(r => Number(r.id)));
        const inRoom = r => devices.filter(d => Number(d.room_id) === Number(r.id));
        const loose = devices.filter(d => !d.room_id || !ids.has(Number(d.room_id)));
        const error = state.errors[id];
        return `
            ${error ? `<div class="hosp-error" role="alert">${esc(error)}</div>` : ''}
            <div class="hosp-room-grid">
                ${rooms.map(r => roomSection(r, inRoom(r), sec, rooms)).join('')}
                <section class="hosp-room is-unassigned" aria-label="${esc(t('hospital.rooms.no_room'))}">
                    <div class="hosp-room-head"><strong>${esc(t('hospital.rooms.no_room'))}</strong></div>
                    ${loose.length === 0 ? `<div class="hosp-empty">${esc(t('hospital.rooms.no_devices'))}</div>` : loose.map(d => deviceRow(d, rooms, sec.ID)).join('')}
                    ${productsSlot(sec.ID, null)}
                </section>
            </div>
            ${rooms.length === 0 ? `<div class="hosp-empty">${esc(t('hospital.rooms.none_yet'))}</div>` : ''}
            ${canManage() ? `
            <form class="hosp-room-form" data-on-submit="Omnia.hospital.structure.addRoom" data-args="${esc(JSON.stringify([sec.ID, '$event']))}">
                <input type="text" class="panel-search-input" name="name" maxlength="80" required placeholder="${esc(t('hospital.rooms.new_placeholder'))}" aria-label="${esc(t('hospital.rooms.name_label'))}">
                <button type="submit" class="panel-btn primary">${esc(t('hospital.rooms.add'))}</button>
            </form>` : ''}`;
    }

    // Part B's product list in each room slot, when part B is loaded.
    function mountProducts(container) {
        const render = biomed().list && biomed().list.render;
        if (typeof render !== 'function' || !container) return;
        container.querySelectorAll('.hosp-products').forEach(slot => {
            const room = slot.getAttribute('data-room');
            try {
                render(slot, { sector_id: Number(slot.getAttribute('data-sector')), room_id: room ? Number(room) : null });
            } catch (e) {
                console.error('biomedical list:', e);
            }
        });
    }

    function sectorById(id) {
        return state.sectors.find(s => Number(s.ID) === Number(id));
    }

    function refreshCard(sectorId) {
        const sec = sectorById(sectorId);
        const card = document.getElementById('hosp-dept-' + Number(sectorId));
        if (!sec || !card) return;
        card.outerHTML = deptCard(sec);
        mountProducts(document.getElementById('hosp-rooms-' + Number(sectorId)));
    }

    async function loadRooms(sectorId) {
        const data = await Omnia.api.get('/api/fleet/sectors/' + Number(sectorId) + '/rooms', { orNull: true });
        state.rooms[Number(sectorId)] = (data && data.rooms) || [];
    }

    async function toggleRooms(sectorId) {
        const id = Number(sectorId);
        if (state.open.has(id)) {
            state.open.delete(id);
            refreshCard(id);
            return;
        }
        state.open.add(id);
        refreshCard(id);
        await loadRooms(id);
        refreshCard(id);
    }

    function failure(sectorId, data) {
        state.errors[Number(sectorId)] = t(ERROR_KEYS[(data && data.code) || ''] || 'hospital.rooms.error.generic');
    }

    async function afterWrite(sectorId, result) {
        if (result.ok) delete state.errors[Number(sectorId)];
        else failure(sectorId, result.data);
        await loadRooms(sectorId);
        refreshCard(sectorId);
    }

    async function addRoom(sectorId, event) {
        if (event) event.preventDefault();
        const input = event && event.target && event.target.querySelector('input[name="name"]');
        const name = input ? input.value.trim() : '';
        if (!name) return;
        const result = await Omnia.api.post('/api/fleet/sectors/' + Number(sectorId) + '/rooms', { name }, { withStatus: true });
        await afterWrite(sectorId, result);
    }

    function editRoom(roomId) {
        const form = document.getElementById('hosp-room-rename-' + Number(roomId));
        if (!form) return;
        form.hidden = !form.hidden;
        if (!form.hidden) {
            const input = form.querySelector('input');
            if (input) input.focus();
        }
    }

    async function renameRoom(roomId, sectorId, event) {
        if (event) event.preventDefault();
        const input = event && event.target && event.target.querySelector('input[name="name"]');
        const name = input ? input.value.trim() : '';
        const result = await Omnia.api.put('/api/fleet/sector-rooms/' + Number(roomId), { name }, { withStatus: true });
        await afterWrite(sectorId, result);
    }

    async function deleteRoom(roomId, sectorId) {
        const room = (state.rooms[Number(sectorId)] || []).find(r => Number(r.id) === Number(roomId));
        const message = t('hospital.rooms.delete_confirm', { name: room ? room.name : '' });
        const confirmed = await window.showConfirmDialog({ title: t('hospital.rooms.delete'), message, danger: true, icon: '🗑️', confirmText: t('hospital.rooms.delete'), cancelText: t('hospital.wizard.cancel') });
        if (!confirmed) return;
        const result = await Omnia.api.delete('/api/fleet/sector-rooms/' + Number(roomId), undefined, { withStatus: true });
        if (result.ok) {
            const sec = sectorById(sectorId);
            (sec ? sec.devices || [] : []).forEach(d => { if (Number(d.room_id) === Number(roomId)) d.room_id = null; });
        }
        await afterWrite(sectorId, result);
    }

    async function moveDevice(deviceId, value, sectorId) {
        const roomId = value ? Number(value) : null;
        const result = await Omnia.api.put('/api/it-assets/devices/' + encodeURIComponent(deviceId) + '/room', { room_id: roomId }, { withStatus: true });
        if (result.ok) {
            const sec = sectorById(sectorId);
            const device = sec && (sec.devices || []).find(d => Number(d.ID) === Number(deviceId));
            if (device) device.room_id = roomId;
            delete state.errors[Number(sectorId)];
        } else {
            failure(sectorId, result.data);
        }
        refreshCard(sectorId);
    }

    function newProduct(sectorId, roomId) {
        const card = biomed().card;
        if (card && typeof card.openNew === 'function') card.openNew({ sector_id: Number(sectorId), room_id: roomId === null ? null : Number(roomId) });
    }

    // After fleet_sectors.js rendered the view: the open departments get their product lists.
    function mount(root, sectors) {
        if (Array.isArray(sectors)) state.sectors = sectors;
        const known = new Set(state.sectors.map(s => Number(s.ID)));
        state.open.forEach(id => { if (!known.has(id)) state.open.delete(id); });
        mountProducts(root);
    }

    Omnia.hospital.structure = {
        sectorsHtml, mount, toggleRooms, addRoom, editRoom, renameRoom, deleteRoom, moveDevice, newProduct,
        groupSectors, roomsHtml, loadTemplatesFor, sectorOfArea, state
    };
})(window);
