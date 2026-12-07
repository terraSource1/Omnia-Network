// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Monitor struttura, session 4p: two levels only, places (Luoghi) and rooms (Stanze). A
// building or a floor is a free label of a room. The page opens on the places, each one a card with
// a status colour AND a status text (green / yellow / red), its rooms grouped by label and, when the
// card is open, the devices of every room.
//   GET /api/structure/tree                 {sites:[{id,name,legacy_location,counts,status,zones:[{id,name,
//        label,department,sort_order,counts,status}]}], counts, status, unassigned:{total},
//        pending_departments:{rooms,devices}|null, sedi_without_place:[{name,city}] (Admin only), report|null}
//   GET /api/structure/sites/:id/devices    {site_id, zones:{<room id>:[device]}, truncated?}
// The server cuts the tree to the user's scope; this view draws what it receives. Forms:
// places_edit.js (Omnia.places.edit); devices without a room and moves: places_assign.js.
// fleet_sectors.js calls Omnia.places.render(content, {subnet}). Names, labels, departments and device
// values come from people and scans: always escaped.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    Omnia.places = Omnia.places || {};

    const OPEN_KEY = 'omnia_places_open';
    const ROOM_PREVIEW = 6;
    const STATUS_KEYS = {
        ok: 'places.status.ok', warning: 'places.status.warning', critical: 'places.status.critical',
        unknown: 'places.status.unknown', empty: 'places.status.empty'
    };
    const DEVICE_KEYS = { online: 'places.device.online', offline: 'places.device.offline', unknown: 'places.device.unknown' };
    // refusal code of the structure routes -> its text (403 is explained by api_client.js)
    const ERRORS = {
        duplicate: 'places.error.duplicate', limit_reached: 'places.error.limit_reached', has_children: 'places.error.has_children',
        not_found: 'places.error.not_found', name_required: 'places.error.name_required', too_long: 'places.error.too_long',
        bad_text: 'places.error.bad_text', bad_json: 'places.error.bad_json', storage: 'places.error.storage',
        has_devices: 'places.error.has_devices', bad_move: 'places.error.bad_move', levels_removed: 'places.error.reload',
        conversion_pending: 'places.error.conversion_pending', scope_not_allowed: 'places.error.scope_not_allowed'
    };
    const state = {
        tree: null, error: false, filter: 'all', dept: '', query: '', open: new Set(), devices: {}, devicesError: {},
        allRooms: new Set(), subnet: '', root: null, wizard: false
    };

    const esc = value => escapeHTML(String(value === null || value === undefined ? '' : value));
    const isAdmin = () => typeof window.canDo === 'function' && window.canDo('admin');
    const canManage = () => typeof window.canDo === 'function' && window.canDo('management');
    const num = value => Number(value) || 0;
    const attention = x => Boolean(x) && (x.status === 'warning' || x.status === 'critical');

    function toast(message, type) {
        if (typeof window.showToast === 'function') window.showToast(message, type, 4500);
    }

    function errorText(code) {
        return t(Object.prototype.hasOwnProperty.call(ERRORS, code) ? ERRORS[code] : 'places.error.generic');
    }

    // a refused write: 403 is explained once by api_client.js
    function refused(res) {
        if (res.status !== 403) toast(errorText(res.data && res.data.code), 'error');
    }

    function storedOpen() {
        try {
            const raw = JSON.parse(window.sessionStorage.getItem(OPEN_KEY) || '[]');
            return new Set(Array.isArray(raw) ? raw.map(Number) : []);
        } catch (e) {
            return new Set();
        }
    }

    function saveOpen() {
        try { window.sessionStorage.setItem(OPEN_KEY, JSON.stringify(Array.from(state.open))); } catch (e) { /* not remembered */ }
    }

    const sites = () => (state.tree && state.tree.sites) || [];
    const roomsOf = site => (site && site.zones) || [];

    // --- status and counts --------------------------------------------------------------------

    function statusBadge(x) {
        const key = STATUS_KEYS[x.status] ? x.status : 'unknown';
        const c = x.counts || {};
        const extra = key === 'warning' && num(c.offline) > 0 ? ` (${esc(t('places.offline_n', { n: num(c.offline) }))})` : '';
        return `<span class="places-status places-status-${key}">${esc(t(STATUS_KEYS[key]))}${extra}</span>`;
    }

    function summaryText() {
        const list = sites();
        const rooms = list.reduce((n, s) => n + roomsOf(s).length, 0);
        const c = (state.tree && state.tree.counts) || {};
        const base = t('places.summary', { places: list.length, rooms, total: num(c.total), online: num(c.online) });
        return state.subnet ? `${base} · ${t('places.summary_net', { subnet: state.subnet })}` : base;
    }

    // --- filters ------------------------------------------------------------------------------

    function departments() {
        const set = new Set();
        sites().forEach(s => roomsOf(s).forEach(r => { if (r.department) set.add(String(r.department)); }));
        return Array.from(set).sort((a, b) => a.localeCompare(b));
    }

    function hit(text, q) {
        return String(text || '').toLowerCase().includes(q);
    }

    function deviceHit(site, room, q) {
        const list = ((state.devices[site.id] || {})[room.id]) || [];
        return list.some(d => hit(d.name, q) || hit(d.ip, q));
    }

    // The rooms of a site that pass the filters, and whether the site itself shows.
    function visibleRooms(site) {
        const q = state.query.trim().toLowerCase();
        const siteHit = Boolean(q) && hit(site.name, q);
        return roomsOf(site).filter(r => (!state.dept || r.department === state.dept)
            && (state.filter !== 'attention' || attention(r))
            && (!q || siteHit || hit(r.name, q) || hit(r.label, q) || hit(r.department, q) || deviceHit(site, r, q)));
    }

    function siteShows(site, rooms) {
        const q = state.query.trim().toLowerCase();
        if (rooms.length) return true;
        if (state.dept || state.filter === 'attention') return false;
        return !q || hit(site.name, q);
    }

    // Rooms without a label first, then the labels in order of appearance.
    function groupByLabel(rooms) {
        const groups = [];
        const none = rooms.filter(r => !r.label);
        if (none.length) groups.push({ label: '', rooms: none });
        rooms.filter(r => r.label).forEach(r => {
            let g = groups.find(x => x.label === r.label);
            if (!g) { g = { label: r.label, rooms: [] }; groups.push(g); }
            g.rooms.push(r);
        });
        return groups;
    }

    // --- rendering ----------------------------------------------------------------------------

    function deviceRow(site, room, d) {
        const known = DEVICE_KEYS[d.state] ? d.state : 'unknown';
        const move = canManage() && Omnia.places.assign ? Omnia.places.assign.moveSelect(d, room.id) : '';
        const drag = canManage() && Omnia.places.assign ? Omnia.places.assign.dragAttrs(d) : '';
        return `<li class="places-device"${drag}>
                <span class="places-dot places-dot-${known}" aria-hidden="true"></span><span class="places-device-state">${esc(t(DEVICE_KEYS[known]))}</span>
                <strong class="places-device-name">${esc(d.name)}</strong>
                <span class="places-mono">${esc(d.ip)}</span>
                <span class="places-hint">${esc(d.device_type)}${d.department ? ` · ${esc(d.department)}` : ''}</span>
                ${move}
            </li>`;
    }

    function devicesHtml(site, room) {
        if (state.devicesError[site.id]) return '';
        const all = state.devices[site.id];
        if (!all) return `<p class="places-hint">${esc(t('loading'))}</p>`;
        const list = all[room.id] || [];
        if (!list.length) return `<p class="places-hint">${esc(t('places.room.no_devices'))}</p>`;
        const key = `${site.id}:${room.id}`;
        const shown = state.allRooms.has(key) ? list : list.slice(0, ROOM_PREVIEW);
        const more = list.length > shown.length
            ? `<button type="button" class="places-link" data-on-click="Omnia.places.view.showAll" data-args="${esc(JSON.stringify([site.id, room.id]))}">${esc(t('places.room.more', { n: list.length - shown.length }))}</button>` : '';
        return `<ul class="places-devices">${shown.map(d => deviceRow(site, room, d)).join('')}</ul>${more}`;
    }

    function roomHtml(site, room) {
        const edit = Omnia.places.edit;
        const menu = canManage() && edit ? edit.roomMenu(room) : '';
        const form = edit ? edit.roomForm(room) : '';
        const dropAttrs = canManage() && Omnia.places.assign ? Omnia.places.assign.dropAttrs(room.id) : '';
        return `<section class="places-room places-status-${esc(STATUS_KEYS[room.status] ? room.status : 'unknown')}" aria-label="${esc(room.name)}"${dropAttrs}>
                <header class="places-room-head">
                    <h4 class="places-room-name">${esc(room.name)}</h4>
                    ${room.department ? `<span class="places-chip">${esc(t('places.room.department', { department: room.department }))}</span>` : ''}
                    ${num(room.counts && room.counts.total) ? `<span class="places-count">${esc(num(room.counts.total))}</span>` : ''}
                    ${statusBadge(room)}
                    ${menu}
                </header>
                ${form}
                ${devicesHtml(site, room)}
            </section>`;
    }

    function cardBody(site, rooms) {
        const edit = Omnia.places.edit;
        const groups = groupByLabel(rooms).map(g => `<div class="places-group">
                ${g.label ? `<h3 class="places-group-label">${esc(g.label)}</h3>` : ''}
                ${g.rooms.map(r => roomHtml(site, r)).join('')}</div>`).join('');
        const empty = rooms.length ? '' : `<p class="places-hint">${esc(t('places.card.no_rooms'))}</p>`;
        const tools = edit ? edit.siteTools(site) : '';
        const form = edit ? edit.siteForm(site) : '';
        const err = state.devicesError[site.id] ? `<p class="places-error" role="alert">${esc(t('places.devices_error'))}</p>` : '';
        return `${err}${empty}${groups}${form}${tools}`;
    }

    function siteCard(site) {
        const rooms = visibleRooms(site);
        if (!siteShows(site, rooms)) return '';
        const open = state.open.has(num(site.id));
        const cls = STATUS_KEYS[site.status] ? site.status : 'unknown';
        return `<details class="places-card places-status-${cls}" data-site="${num(site.id)}"${open ? ' open' : ''}>
                <summary class="places-card-head" id="places-summary-${num(site.id)}" data-on-click="Omnia.places.view.toggle" data-args="${esc(JSON.stringify([num(site.id)]))}">
                    <span class="places-card-name">${esc(site.name)}</span>
                    ${statusBadge(site)}
                    <span class="places-hint">${esc(t('places.card.meta', { rooms: roomsOf(site).length, devices: num(site.counts && site.counts.total) }))}</span>
                </summary>
                <div class="places-card-body">${open ? cardBody(site, rooms) : ''}</div>
            </details>`;
    }

    function sedeCards() {
        const list = (state.tree && state.tree.sedi_without_place) || [];
        if (!isAdmin() || !list.length) return '';
        return list.map((s, i) => `<div class="places-card places-card-dashed">
                <p>${esc(t('places.sede.text', { name: s.name }))}</p>
                <button type="button" class="panel-btn" data-on-click="Omnia.places.edit.createFromSede" data-args="${esc(JSON.stringify([i]))}">${esc(t('places.sede.create'))}</button>
            </div>`).join('');
    }

    function bannerHtml() {
        const n = num(state.tree && state.tree.unassigned && state.tree.unassigned.total);
        if (!n) return '';
        const button = canManage() && Omnia.places.assign
            ? `<button type="button" class="panel-btn primary" data-on-click="Omnia.places.assign.open">${esc(t('places.banner.give'))}</button>` : '';
        return `<div class="places-banner" role="status"><span>${esc(t('places.banner.text', { n }))}</span>${button}</div>`;
    }

    function departmentsBox() {
        const pending = state.tree && state.tree.pending_departments;
        if (!pending) return '';
        return `<section class="places-departments" aria-labelledby="places-dept-title">
                <h2 id="places-dept-title">${esc(t('places.dept.title'))}</h2>
                <p class="places-hint">${esc(t('places.dept.text', { rooms: num(pending.rooms), devices: num(pending.devices) }))}</p>
                ${isAdmin() ? `<button type="button" class="panel-btn" disabled aria-describedby="places-dept-soon">${esc(t('places.dept.bring'))}</button> <span id="places-dept-soon" class="places-hint">${esc(t('places.dept.soon'))}</span>` : ''}
                <div id="places-dept-body"></div>
            </section>`;
    }

    function filtersHtml() {
        const attentionCount = sites().filter(attention).length;
        const depts = departments();
        const btn = (value, label) => `<button type="button" class="places-filter" aria-pressed="${state.filter === value ? 'true' : 'false'}" data-on-click="Omnia.places.view.setFilter" data-args="${esc(JSON.stringify([value]))}">${esc(label)}</button>`;
        return `<div class="places-filters" role="group" aria-label="${esc(t('places.filter.label'))}">
                ${btn('all', t('places.filter.all'))}${btn('attention', t('places.filter.attention', { n: attentionCount }))}
                ${depts.length ? `<label class="places-filter-field"><span>${esc(t('places.filter.department'))}</span>
                    <select data-on-change="Omnia.places.view.setDept" data-args='["$value"]'><option value="">${esc(t('places.filter.all_departments'))}</option>
                    ${depts.map(d => `<option value="${esc(d)}"${d === state.dept ? ' selected' : ''}>${esc(d)}</option>`).join('')}</select></label>` : ''}
                <label class="places-filter-field"><span>${esc(t('places.filter.search'))}</span>
                    <input type="search" maxlength="80" autocomplete="off" spellcheck="false" value="${esc(state.query)}" data-on-input="Omnia.places.view.setQuery" data-args='["$value"]'></label>
            </div>`;
    }

    function actionsHtml() {
        const admin = isAdmin();
        return `<div class="places-actions">
                <button type="button" class="panel-btn primary" data-requires="management" data-on-click="Omnia.hardwareTriage.open" data-args='[{}]'>${esc(t('places.action.add_device'))}</button>
                ${admin ? `<button type="button" class="panel-btn" data-on-click="Omnia.places.edit.startSite">${esc(t('places.action.add_place'))}</button>
                <button type="button" class="panel-btn" data-on-click="Omnia.places.view.openModels">${esc(t('places.action.models'))}</button>` : ''}
                <details class="places-more"><summary class="panel-btn">${esc(t('places.action.more'))}</summary>
                    <div class="places-more-menu">
                        <button type="button" class="panel-btn" data-requires="management" data-on-click="openBatchRangeModal">${esc(t('places.action.batch_ip'))}</button>
                        <button type="button" class="panel-btn" data-requires="management" data-on-click="openVerticalCsvModal">${esc(t('places.action.csv'))}</button>
                    </div></details>
                <button type="button" class="panel-btn" data-on-click="Omnia.places.view.reload" aria-label="${esc(t('places.action.refresh'))}" title="${esc(t('places.action.refresh'))}">${Omnia.icons.get('refresh', 14)}</button>
            </div>`;
    }

    function bodyHtml() {
        if (state.error) return `<p class="places-error" role="alert">${esc(t('places.load_error'))}</p>`;
        if (!state.tree) return `<p class="places-hint">${esc(t('loading'))}</p>`;
        const edit = Omnia.places.edit;
        const cards = sites().map(siteCard).join('');
        const assign = Omnia.places.assign ? Omnia.places.assign.panel() : '';
        const empty = !sites().length && !sedeCards()
            ? `<p class="places-hint">${esc(t(isAdmin() ? 'places.empty_admin' : 'places.empty'))}</p>` : '';
        const add = isAdmin() && edit ? edit.addPlaceBlock() : '';
        return `${bannerHtml()}${assign}${departmentsBox()}${cards}${sedeCards()}${empty}${add}`;
    }

    function pageHtml() {
        return `<div class="places-page">
                <header class="places-head">
                    <div>
                        <h1 class="places-title">${esc(t('places.title'))}</h1>
                        <p class="places-summary" id="places-summary">${esc(state.tree ? summaryText() : '')}</p>
                    </div>
                    ${actionsHtml()}
                </header>
                <div id="home-digest-slot"></div>
                <div id="places-wizard"></div>
                <div id="places-filters">${filtersHtml()}</div>
                <div id="places-body" aria-live="polite">${bodyHtml()}</div>
            </div>`;
    }

    // --- drawing into the page ----------------------------------------------------------------

    function slot(id) {
        return state.root && state.root.querySelector ? state.root.querySelector(`#${id}`) : null;
    }

    function refresh() {
        const body = slot('places-body');
        if (!body) return;
        body.innerHTML = bodyHtml();
        const filters = slot('places-filters');
        if (filters && !(document.activeElement && filters.contains(document.activeElement))) filters.innerHTML = filtersHtml();
        const summary = slot('places-summary');
        if (summary && state.tree) summary.textContent = summaryText();
        fillDepartments();
    }

    // The old read-only department rooms (hospital_structure.js) while they are not in places yet.
    async function fillDepartments() {
        const target = slot('places-dept-body');
        const hospital = Omnia.hospital && Omnia.hospital.structure;
        if (!target || !hospital) return;
        try {
            const res = await Omnia.api.get('/api/fleet/sectors', { withStatus: true });
            const list = res.ok ? ((res.data && res.data.sectors) || []) : [];
            const template = await hospital.loadTemplatesFor(list).catch(() => null);
            if (slot('places-dept-body') !== target) return;
            target.innerHTML = hospital.sectorsHtml(list, template);
            hospital.mount(target, list);
        } catch (e) {
            console.debug('Department rooms not loaded', e);
        }
    }

    // --- data ---------------------------------------------------------------------------------

    async function loadTree() {
        try {
            const res = await Omnia.api.get('/api/structure/tree', { withStatus: true });
            state.tree = res.ok ? res.data : null;
            state.error = !res.ok;
        } catch (e) {
            console.debug('Places not loaded', e);
            state.tree = null;
            state.error = true;
        }
    }

    async function loadDevices(siteId) {
        try {
            const res = await Omnia.api.get(`/api/structure/sites/${encodeURIComponent(siteId)}/devices`, { withStatus: true });
            state.devicesError[siteId] = !res.ok;
            if (res.ok) state.devices[siteId] = (res.data && res.data.zones) || {};
        } catch (e) {
            console.debug('Devices of the place not loaded', e);
            state.devicesError[siteId] = true;
        }
    }

    async function reload() {
        await loadTree();
        const known = new Set(sites().map(s => num(s.id)));
        state.open.forEach(id => { if (!known.has(id)) state.open.delete(id); });
        state.devices = {};
        refresh();
        await Promise.all(Array.from(state.open).map(loadDevices));
        refresh();
    }

    // --- actions ------------------------------------------------------------------------------

    async function toggle(siteId) {
        const id = num(siteId);
        const wasOpen = state.open.has(id);
        if (wasOpen) state.open.delete(id); else state.open.add(id);
        saveOpen();
        if (!wasOpen && !state.devices[id]) {
            refresh();
            await loadDevices(id);
        }
        refresh();
        const summary = slot(`places-summary-${id}`);
        if (summary && typeof summary.focus === 'function') summary.focus();
    }

    function setFilter(value) {
        state.filter = value === 'attention' ? 'attention' : 'all';
        const filters = slot('places-filters');
        if (filters) filters.innerHTML = filtersHtml();
        refresh();
    }

    function setDept(value) {
        state.dept = String(value || '');
        refresh();
    }

    function setQuery(value) {
        state.query = String(value || '').slice(0, 80);
        const body = slot('places-body');
        if (body) body.innerHTML = bodyHtml();
    }

    function showAll(siteId, roomId) {
        state.allRooms.add(`${num(siteId)}:${num(roomId)}`);
        refresh();
    }

    function openModels() {
        const target = slot('places-wizard');
        if (!isAdmin() || !target || !Omnia.structure || !Omnia.structure.kit) return;
        Omnia.structure.kit.open(target, state.tree, async applied => {
            target.innerHTML = '';
            if (applied) await reload();
        });
    }

    // Page entry: fleet_sectors.js renders the view with the main subnet it found.
    async function render(content, options) {
        if (!content) return;
        state.root = content;
        state.subnet = String((options && options.subnet) || '');
        state.open = storedOpen();
        state.filter = 'all';
        state.dept = '';
        state.query = '';
        state.allRooms = new Set();
        if (Omnia.places.edit) Omnia.places.edit.reset();
        if (Omnia.places.assign) Omnia.places.assign.reset();
        content.innerHTML = pageHtml();
        Omnia.places.active = { reload, refresh };
        Omnia.places.treeOf = () => state.tree;
        await reload();
        if (Omnia.digests && typeof Omnia.digests.mountDashboardCard === 'function') {
            Omnia.digests.mountDashboardCard(content.querySelector('#home-digest-slot'));
        }
    }

    function statusText(status) {
        return t(STATUS_KEYS[status] || STATUS_KEYS.unknown);
    }

    Omnia.places.util = { esc, num, isAdmin, canManage, toast, errorText, refused, groupByLabel, statusText };
    Omnia.places.view = {
        html: pageHtml, bodyHtml, render, reload, refresh, toggle, setFilter, setDept, setQuery, showAll, openModels,
        tree: () => state.tree, loadTree, state
    };
    Omnia.places.render = render;
    Omnia.places.treeOf = () => state.tree;
})(window);
