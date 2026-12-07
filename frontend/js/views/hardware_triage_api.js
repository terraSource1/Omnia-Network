// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia "New hardware" window (session 19h, part C): the one place that knows the paths and field
// names of the sorting API (parts A and B) and the department/room source of session 19b. The
// window (hardware_triage_modal.js) reads only the shapes returned here, so a renamed field is
// fixed in this file alone. Every string kept here still comes from a scanned device (names,
// vendors, evidence are attacker data): the window escapes it; numbers go through num().
//   GET  /api/hardware/new?page=&per_page=   {items: [{mac, ip, hostname, vendor, category, confidence,
//                                             evidence, proposed_area, proposed_type, manual}], total}
//   GET  /api/hardware/types                 {types: [{key, area, label_key}]}
//   POST /api/hardware/new/:mac/assign       {area, type, name, department_id?, room_id?, notes?}
//                                            -> {status: "assigned", area, id, prefill}
//   GET  /api/fleet/sectors, /api/fleet/sectors/:id/rooms (departments and rooms, session 19b)
//   GET  /api/departments?detail=1 (session 4i: departments made in Configurazione › Sedi e reparti;
//        those that are not also a sector are offered with the id "dept:<name>" and sent by name)
// Refusals: 4xx {detail, code, error} with a fixed code (REFUSAL_KEYS); a 409 already_registered
// also names the area the device is in (REGISTERED_PLACES).
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    // literal paths (the API path check reads them as written)
    const NEW = '/api/hardware/new';
    const TYPES = '/api/hardware/types';
    const SECTORS = '/api/fleet/sectors';
    const DEPARTMENTS = '/api/departments?detail=1';
    const DEPT_PREFIX = 'dept:';
    const PAGE_SIZE = 100;
    // the list is paginated and capped by the server: never walk more pages than this
    const MAX_PAGES = 20;
    const MAX_EVIDENCE = 20;

    // the seven areas, in the order the window shows them: [icon, label key, help key]
    const AREAS = ['it', 'iot', 'ot', 'biomed', 'printer', 'snmp', 'exception'];
    const AREA_INFO = {
        it: ['💻', 'hardware_triage.area.it', 'hardware_triage.area_help.it'],
        iot: ['📡', 'hardware_triage.area.iot', 'hardware_triage.area_help.iot'],
        ot: ['🏭', 'hardware_triage.area.ot', 'hardware_triage.area_help.ot'],
        biomed: ['🩺', 'hardware_triage.area.biomed', 'hardware_triage.area_help.biomed'],
        printer: ['🖨️', 'hardware_triage.area.printer', 'hardware_triage.area_help.printer'],
        snmp: ['📶', 'hardware_triage.area.snmp', 'hardware_triage.area_help.snmp'],
        exception: ['🚫', 'hardware_triage.area.exception', 'hardware_triage.area_help.exception']
    };
    // areas registered in the hardware inventory: they get the department and room pickers
    const PLACE_AREAS = ['it', 'biomed', 'printer'];

    // refusal codes of the sorting API (part A) and of the IoT category route (part B), literal key table
    const REFUSAL_KEYS = {
        invalid_area: 'hardware_triage.error.invalid_area', invalid_type: 'hardware_triage.error.invalid_type',
        already_registered: 'hardware_triage.error.already_registered', not_found: 'hardware_triage.error.not_found',
        storage: 'hardware_triage.error.storage', invalid_mac: 'hardware_triage.error.invalid_mac',
        invalid_ip: 'hardware_triage.error.invalid_ip', invalid_category: 'hardware_triage.error.invalid_category',
        category_not_iot: 'hardware_triage.error.category_not_iot', invalid_json: 'hardware_triage.error.invalid_request',
        invalid_is_iot: 'hardware_triage.error.invalid_request', invalid_input: 'hardware_triage.error.invalid_request',
        invalid_room: 'hardware_triage.error.invalid_room', name_required: 'hardware_triage.error.name_required',
        department_required: 'hardware_triage.error.department_required', forbidden: 'hardware_triage.error.forbidden'
    };

    // where an already registered device is (409 {detail: "already_registered", area}):
    // [text key, view of that page, locale key of its title]
    const REGISTERED_PLACES = {
        inventory: ['hardware_triage.error.already_in.inventory', 'inventario-hardware', 'nav_area_inventario_hardware_title'],
        exception: ['hardware_triage.error.already_in.exception', 'scanner-lan', 'nav_area_scanner_lan_title'],
        iot: ['hardware_triage.error.already_in.iot', 'dispositivi-smart', 'iot.title'],
        ot: ['hardware_triage.error.already_in.ot', 'macchinari-ot', 'ot.title'],
        snmp: ['hardware_triage.error.already_in.snmp', 'snmp', 'snmp.title']
    };

    const MAC_RE = /^([0-9A-F]{2}:){5}[0-9A-F]{2}$/;
    const IPV4_RE = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;

    const has = (table, key) => Object.prototype.hasOwnProperty.call(table, key);

    function num(value) {
        const n = Number(value);
        return value === null || value === undefined || value === '' || !Number.isFinite(n) ? null : n;
    }

    function text(value) {
        return value === null || value === undefined ? '' : String(value).trim();
    }

    function list(value) {
        return Array.isArray(value) ? value : [];
    }

    function obj(value) {
        return value && typeof value === 'object' && !Array.isArray(value) ? value : {};
    }

    /// The MAC in the form the server stores (AA:BB:CC:DD:EE:FF), or '' when it is not a real one.
    function normalMac(raw) {
        const mac = text(raw).toUpperCase().replace(/-/g, ':');
        return MAC_RE.test(mac) ? mac : '';
    }

    function realIp(raw) {
        const ip = text(raw);
        return IPV4_RE.test(ip) ? ip : '';
    }

    /// Confidence 0..100 (the classifier's scale), null when the server sent none.
    function confidence(value) {
        const n = num(value);
        return n === null ? null : Math.max(0, Math.min(100, Math.round(n)));
    }

    // ---- shapes -----------------------------------------------------------------------------------
    // one row of GET /api/hardware/new
    function item(raw) {
        const r = obj(raw);
        return {
            mac: normalMac(r.mac), ip: text(r.ip), hostname: text(r.hostname), vendor: text(r.vendor), category: text(r.category),
            confidence: confidence(r.confidence),
            evidence: list(r.evidence).slice(0, MAX_EVIDENCE).map(text).filter(Boolean),
            proposedArea: AREAS.includes(r.proposed_area) ? r.proposed_area : '', proposedType: text(r.proposed_type),
            manual: r.manual === true
        };
    }

    // one entry of GET /api/hardware/types; an area this build does not know is dropped
    function typeEntry(raw) {
        const r = obj(raw);
        return { key: text(r.key), area: AREAS.includes(r.area) ? r.area : '', labelKey: text(r.label_key), presets: list(r.presets).map(text).filter(Boolean) };
    }

    function typesFor(types, area) {
        return list(types).filter(entry => entry.area === area);
    }

    /// The type's text in the user's language, or its key when this build has no text for it.
    function typeLabel(entry) {
        return (entry.labelKey && tOpt(entry.labelKey)) || entry.key;
    }

    /// What the classifier's category means: an IoT category (iot_labels.js), a type of the
    /// catalogue, else the category as the server sent it (escaped by the caller).
    function categoryText(category, types) {
        if (!category) return t('hardware_triage.guess.unknown');
        const iot = window.Omnia && Omnia.iot;
        if (iot && iot.labels && iot.ui && has(iot.labels.CATEGORY, category)) return iot.ui.categoryText(category);
        const entry = list(types).find(e => e.key === category);
        return entry ? typeLabel(entry) : category;
    }

    function areaLabel(area) {
        return has(AREA_INFO, area) ? t(AREA_INFO[area][1]) : '';
    }

    function sector(raw) {
        const s = obj(raw);
        // a department made by hand is 'universal': its kind is unknown
        const facility = text(s.facility_type);
        return { id: num(s.ID), name: text(s.Nome), icon: text(s.Icona), facility: facility === 'universal' ? '' : facility };
    }

    function room(raw) {
        const r = obj(raw);
        return { id: num(r.id), name: text(r.name) };
    }

    /// The body of POST /api/hardware/new/:mac/assign (fixed shape). A device typed by hand also
    /// sends the IP it was given (the server has no scan row to read it from).
    function assignBody(form) {
        const f = obj(form);
        const body = { area: String(f.area || ''), type: text(f.type), name: text(f.name) };
        if (PLACE_AREAS.includes(body.area)) {
            const department = Number(f.sectorId);
            const roomId = Number(f.roomId);
            if (department > 0) body.department_id = department;
            if (department > 0 && roomId > 0) body.room_id = roomId;
            const byName = String(f.sectorId || '');
            if (byName.startsWith(DEPT_PREFIX) && byName.length > DEPT_PREFIX.length) body.department = byName.slice(DEPT_PREFIX.length);
        }
        const notes = text(f.notes);
        if (notes) body.notes = notes;
        if (f.manual && realIp(f.ip)) body.ip = realIp(f.ip);
        return body;
    }

    // POST .../assign -> {status, area, id, prefill}; prefill only for SNMP ({address, name})
    function assignResult(raw) {
        const r = obj(raw);
        const p = r.prefill && typeof r.prefill === 'object' ? r.prefill : null;
        return { area: text(r.area), id: num(r.id), prefill: p ? { address: text(p.address), name: text(p.name) } : null };
    }

    /// A refusal body -> {text, view, title}: the text, and the page to open when the device is
    /// already registered in a known area (view '' otherwise)
    function refusal(data, status) {
        const d = obj(data);
        const code = text(d.code || d.detail);
        const area = text(d.area);
        if (code === 'already_registered' && has(REGISTERED_PLACES, area)) {
            const [key, view, titleKey] = REGISTERED_PLACES[area];
            return { text: t(key), view, title: t(titleKey) };
        }
        return { text: refusalText(code, status), view: '', title: '' };
    }

    function refusalText(code, status) {
        if (has(REFUSAL_KEYS, code)) return t(REFUSAL_KEYS[code]);
        if (status === 403) return t('hardware_triage.error.forbidden');
        if (!status) return t('hardware_triage.error.unreachable');
        return t('hardware_triage.error.generic');
    }

    // ---- requests ---------------------------------------------------------------------------------
    const api = () => Omnia.api;

    /// The proposal for one MAC: walks the pages of the list until the device is found.
    async function findNew(mac) {
        for (let page = 1; page <= MAX_PAGES; page++) {
            const res = await api().get(NEW + '?page=' + page + '&per_page=' + PAGE_SIZE, { withStatus: true });
            if (!res.ok) return { status: res.status === 403 ? 'forbidden' : 'error', item: null };
            const data = obj(res.data);
            const items = list(data.items).map(item);
            const hit = items.find(entry => entry.mac === mac);
            if (hit) return { status: 'ok', item: hit };
            if (!items.length || page * PAGE_SIZE >= (num(data.total) || 0)) break;
        }
        return { status: 'ok', item: null };
    }

    async function loadTypes() {
        const res = await api().get(TYPES, { withStatus: true });
        if (!res.ok) return { status: 'error', types: [] };
        return { status: 'ok', types: list(obj(res.data).types).map(typeEntry).filter(entry => entry.key && entry.area) };
    }

    // the Structure Monitor sectors, then the departments of Sedi e reparti that are not a sector too
    async function loadSectors() {
        const [data, depts] = await Promise.all([
            api().get(SECTORS, { orNull: true }),
            api().get(DEPARTMENTS, { orNull: true }).catch(() => null)
        ]);
        const sectors = list(obj(data).sectors).map(sector).filter(s => s.id !== null);
        const known = new Set(sectors.map(s => s.name.toLowerCase()));
        const extra = list(depts)
            .map(d => (typeof d === 'string' ? { name: d, source: 'department' } : obj(d)))
            .filter(d => d.source !== 'sector' && text(d.name) && !known.has(text(d.name).toLowerCase()))
            .map(d => ({ id: DEPT_PREFIX + text(d.name), name: text(d.name), icon: '', facility: '' }));
        return sectors.concat(extra);
    }

    async function loadRooms(sectorId) {
        const id = Number(sectorId);
        if (!(id > 0)) return [];
        const data = await api().get(SECTORS + '/' + id + '/rooms', { orNull: true });
        return list(obj(data).rooms).map(room).filter(r => r.id !== null);
    }

    function assign(mac, body) {
        const m = encodeURIComponent(mac);
        return api().post(`/api/hardware/new/${m}/assign`, body, { withStatus: true });
    }

    // what Omnia's recognition rules already stored about an address (no port is opened)
    function identifyIp(ip) {
        return api().post('/api/fleet/assets/fingerprint-ip', { ip: String(ip) }, { withStatus: true });
    }

    Omnia.hardwareTriage = Omnia.hardwareTriage || {};
    Omnia.hardwareTriage.api = {
        AREAS, AREA_INFO, PLACE_AREAS, PAGE_SIZE,
        normalMac, realIp, typesFor, typeLabel, categoryText, areaLabel, refusal, refusalText,
        findNew, loadTypes, loadSectors, loadRooms, assign, identifyIp,
        // pure shape readers and builders, for the tests
        item, typeEntry, assignBody, assignResult
    };
})(window);
