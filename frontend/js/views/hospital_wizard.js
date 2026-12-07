// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia sector template wizard (session 19b part A for the hospital, 19e part A for warehouses,
// plants and offices): three quick choices, the areas with an area checkbox that toggles all its
// departments, every department pre-ticked, "create rooms too", a live summary and the true
// counts the server answers. One wizard for the four sectors of SECTORS.
//   GET  /api/fleet/vertical-presets/<sector>/template?lang=xx
//   POST /api/fleet/vertical-presets/<sector>/apply {lang, departments: [keys], rooms: bool}
// Area, department and room names come from the server template; they are escaped like any other
// server value. vertical_presets_wizard.js opens this wizard for its four presets.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    Omnia.hospital = Omnia.hospital || {};

    // The texts that name departments and rooms: the hospital's own words, and one set for the
    // other sectors (a warehouse has zones and docks, not wards).
    const HOSPITAL_TEXT = {
        intro: 'hospital.wizard.intro',
        rooms_count: 'hospital.wizard.rooms_count',
        create_rooms: 'hospital.wizard.create_rooms',
        summary: 'hospital.wizard.summary',
        created: 'hospital.wizard.result.created',
        existing: 'hospital.wizard.result.existing',
        rooms: 'hospital.wizard.result.rooms',
        after_hint: 'hospital.wizard.after_hint',
        load: 'hospital.wizard.error.load',
        no_departments: 'hospital.wizard.error.no_departments',
        unknown_department: 'hospital.wizard.error.unknown_department'
    };
    const SITE_TEXT = {
        intro: 'sector_template.wizard.intro',
        rooms_count: 'sector_template.wizard.rooms_count',
        create_rooms: 'sector_template.wizard.create_rooms',
        summary: 'sector_template.wizard.summary',
        created: 'sector_template.wizard.result.created',
        existing: 'sector_template.wizard.result.existing',
        rooms: 'sector_template.wizard.result.rooms',
        after_hint: 'sector_template.wizard.after_hint',
        load: 'sector_template.wizard.error.load',
        no_departments: 'sector_template.wizard.error.no_departments',
        unknown_department: 'sector_template.wizard.error.unknown_department'
    };
    // The four sectors, in display order: routes, title and quick choices [set, label, description].
    const SECTORS = {
        hospital: {
            icon: '🏥', title: 'hospital.wizard.title', text: HOSPITAL_TEXT,
            template: '/api/fleet/vertical-presets/hospital/template', apply: '/api/fleet/vertical-presets/hospital/apply',
            sets: [
                ['full', 'hospital.wizard.set.full', 'hospital.wizard.set.full_desc'],
                ['clinic', 'hospital.wizard.set.clinic', 'hospital.wizard.set.clinic_desc'],
                ['polyclinic', 'hospital.wizard.set.polyclinic', 'hospital.wizard.set.polyclinic_desc']
            ]
        },
        logistics: {
            icon: '📦', title: 'sector_template.logistics.title', text: SITE_TEXT,
            template: '/api/fleet/vertical-presets/logistics/template', apply: '/api/fleet/vertical-presets/logistics/apply',
            sets: [
                ['distribution_centre', 'sector_template.logistics.set.distribution_centre', 'sector_template.logistics.set.distribution_centre_desc'],
                ['small_warehouse', 'sector_template.logistics.set.small_warehouse', 'sector_template.logistics.set.small_warehouse_desc'],
                ['cross_dock', 'sector_template.logistics.set.cross_dock', 'sector_template.logistics.set.cross_dock_desc']
            ]
        },
        manufacturing: {
            icon: '🏭', title: 'sector_template.manufacturing.title', text: SITE_TEXT,
            template: '/api/fleet/vertical-presets/manufacturing/template', apply: '/api/fleet/vertical-presets/manufacturing/apply',
            sets: [
                ['factory', 'sector_template.manufacturing.set.factory', 'sector_template.manufacturing.set.factory_desc'],
                ['workshop', 'sector_template.manufacturing.set.workshop', 'sector_template.manufacturing.set.workshop_desc'],
                ['process_plant', 'sector_template.manufacturing.set.process_plant', 'sector_template.manufacturing.set.process_plant_desc']
            ]
        },
        corporate: {
            icon: '🏢', title: 'sector_template.corporate.title', text: SITE_TEXT,
            template: '/api/fleet/vertical-presets/corporate/template', apply: '/api/fleet/vertical-presets/corporate/apply',
            sets: [
                ['office_building', 'sector_template.corporate.set.office_building', 'sector_template.corporate.set.office_building_desc'],
                ['small_office', 'sector_template.corporate.set.small_office', 'sector_template.corporate.set.small_office_desc'],
                ['campus', 'sector_template.corporate.set.campus', 'sector_template.corporate.set.campus_desc']
            ]
        }
    };
    const templates = {};
    const state = { sector: 'hospital', template: null, selected: new Set(), rooms: true, preset: 'full', busy: false, result: null, error: '' };

    function config() {
        return SECTORS[state.sector] || SECTORS.hospital;
    }

    function text(name) {
        return config().text[name];
    }

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    function lang() {
        const l = String(window.currentLang || 'it').slice(0, 2).toLowerCase();
        return ['it', 'de', 'en', 'fr', 'es'].includes(l) ? l : 'en';
    }

    function canManage() {
        return typeof window.canDo === 'function' && window.canDo('management');
    }

    // A sector's template in the interface language, fetched once per sector and language (null
    // when unavailable or for an unknown sector).
    async function loadTemplate(sector = 'hospital') {
        const cfg = SECTORS[sector];
        if (!cfg) return null;
        const l = lang();
        const cacheKey = sector + ':' + l;
        if (templates[cacheKey]) return templates[cacheKey];
        const data = await Omnia.api.get(cfg.template + '?lang=' + encodeURIComponent(l), { orNull: true });
        if (data && Array.isArray(data.areas)) templates[cacheKey] = data;
        return templates[cacheKey] || null;
    }

    function departments(template) {
        return ((template && template.areas) || []).flatMap(a => a.departments || []);
    }

    // The department keys of a quick choice.
    function selectionFor(template, set) {
        return new Set(departments(template).filter(d => (d.sets || []).includes(set)).map(d => d.key));
    }

    // The quick choice that ticks every department ('' when none does): the wizard opens with all
    // departments ticked and that choice highlighted.
    function fullSet(template, sets) {
        const all = departments(template);
        const found = sets.find(set => all.length > 0 && all.every(d => (d.sets || []).includes(set)));
        return found || '';
    }

    // Ticks or unticks every department of an area (a new Set, the old one is left as it was).
    function toggleAreaIn(template, selected, areaKey, on) {
        const next = new Set(selected);
        const area = ((template && template.areas) || []).find(a => a.key === areaKey);
        (area ? area.departments : []).forEach(d => (on ? next.add(d.key) : next.delete(d.key)));
        return next;
    }

    // What an apply will create: N departments and M rooms (rooms only when asked for).
    function summary(template, selected, rooms) {
        const chosen = departments(template).filter(d => selected.has(d.key));
        const roomCount = rooms ? chosen.reduce((n, d) => n + (d.rooms || []).length, 0) : 0;
        return { departments: chosen.length, rooms: roomCount };
    }

    // 'all', 'some' or 'none' of an area's departments ticked.
    function areaState(area, selected) {
        const keys = (area.departments || []).map(d => d.key);
        const ticked = keys.filter(k => selected.has(k)).length;
        if (ticked === 0) return 'none';
        return ticked === keys.length ? 'all' : 'some';
    }

    function quickHtml() {
        return config().sets.map(([set, label, desc]) => `
            <button type="button" class="hosp-quick-btn ${state.preset === set ? 'is-active' : ''}" data-on-click="Omnia.hospital.wizard.pick" data-args="${esc(JSON.stringify([set]))}" aria-pressed="${state.preset === set ? 'true' : 'false'}">
                <span class="hosp-quick-label">${esc(t(label))}</span>
                <span class="hosp-quick-desc">${esc(t(desc))}</span>
            </button>`).join('');
    }

    function areaHtml(area) {
        const status = areaState(area, state.selected);
        const depts = (area.departments || []).map(d => `
            <label class="hosp-check">
                <input type="checkbox" ${state.selected.has(d.key) ? 'checked' : ''} data-on-change="Omnia.hospital.wizard.toggleDept" data-args="${esc(JSON.stringify([d.key, '$checked']))}">
                <span>${esc(d.name)} <span class="hosp-check-rooms">${esc(t(text('rooms_count'), { count: (d.rooms || []).length }))}</span></span>
            </label>`).join('');
        return `
            <fieldset class="hosp-area">
                <legend class="hosp-area-legend">
                    <label class="hosp-check">
                        <input type="checkbox" ${status === 'all' ? 'checked' : ''} ${status === 'some' ? 'data-indeterminate="1"' : ''} data-on-change="Omnia.hospital.wizard.toggleArea" data-args="${esc(JSON.stringify([area.key, '$checked']))}">
                        <span>${esc(area.icon || '')} ${esc(area.name)}</span>
                    </label>
                </legend>
                ${depts}
            </fieldset>`;
    }

    function resultHtml() {
        const r = state.result;
        return `
            <div class="hosp-ok">${esc(t('hospital.wizard.done'))}</div>
            <div class="hosp-result">
                <div class="hosp-result-item"><span class="hosp-result-value">${esc(r.sectors_created)}</span>${esc(t(text('created')))}</div>
                <div class="hosp-result-item"><span class="hosp-result-value">${esc(r.sectors_existing)}</span>${esc(t(text('existing')))}</div>
                <div class="hosp-result-item"><span class="hosp-result-value">${esc(r.rooms_created)}</span>${esc(t(text('rooms')))}</div>
            </div>
            <div class="hosp-footer">
                <span class="hosp-hint">${esc(t(text('after_hint')))}</span>
                <div class="hosp-footer-actions">
                    <button type="button" class="panel-btn primary" data-on-click="Omnia.hospital.wizard.finish">${esc(t('hospital.wizard.close'))}</button>
                </div>
            </div>`;
    }

    // The whole wizard as HTML (exported for the tests).
    function html() {
        const head = `
            <div class="hosp-wizard-head">
                <h2 class="hosp-wizard-title">${esc(config().icon)} ${esc(t(config().title))}</h2>
                <button type="button" class="panel-btn" data-on-click="hideModalOverlay" aria-label="${esc(t('hospital.wizard.close'))}">✕</button>
            </div>`;
        if (!state.template) {
            return `<div class="hosp-wizard">${head}<div class="hosp-error">${esc(t(text('load')))}</div></div>`;
        }
        if (state.result) return `<div class="hosp-wizard">${head}${resultHtml()}</div>`;
        const s = summary(state.template, state.selected, state.rooms);
        const manage = canManage();
        return `
            <div class="hosp-wizard">
                ${head}
                <p class="hosp-hint">${esc(t(text('intro')))}</p>
                ${state.sector === 'hospital' ? `<p class="medical-device-notice" role="note">${esc(t('biomed.not_medical_device'))}</p>` : ''}
                <div class="hosp-quick" role="group" aria-label="${esc(t('hospital.wizard.quick_label'))}">${quickHtml()}</div>
                <div class="hosp-areas">${state.template.areas.map(areaHtml).join('')}</div>
                <label class="hosp-check">
                    <input type="checkbox" ${state.rooms ? 'checked' : ''} data-on-change="Omnia.hospital.wizard.toggleRooms" data-args='["$checked"]'>
                    <span>${esc(t(text('create_rooms')))}</span>
                </label>
                ${state.error ? `<div class="hosp-error" role="alert">${esc(state.error)}</div>` : ''}
                <div class="hosp-footer">
                    <span class="hosp-summary" aria-live="polite">${esc(t(text('summary'), { departments: s.departments, rooms: s.rooms }))}</span>
                    <div class="hosp-footer-actions">
                        <button type="button" class="panel-btn" data-on-click="hideModalOverlay">${esc(t('hospital.wizard.cancel'))}</button>
                        ${manage
                            ? `<button type="button" class="panel-btn primary" data-on-click="Omnia.hospital.wizard.apply" ${state.busy || s.departments === 0 ? 'disabled' : ''}>${esc(t(state.busy ? 'hospital.wizard.applying' : 'hospital.wizard.apply'))}</button>`
                            : `<span class="hosp-hint">🔒 ${esc(t('hospital.wizard.managers_only'))}</span>`}
                    </div>
                </div>
            </div>`;
    }

    function render() {
        const area = document.getElementById('modal-content-area');
        if (!area) return;
        area.innerHTML = html();
        area.querySelectorAll('[data-indeterminate="1"]').forEach(el => { el.indeterminate = true; });
    }

    async function open(sector = 'hospital') {
        const area = document.getElementById('modal-content-area');
        const overlay = document.getElementById('modal-overlay');
        if (!area || !overlay || !SECTORS[sector]) return;
        area.innerHTML = `<div class="hosp-wizard"><div class="loader"></div></div>`;
        overlay.style.display = 'flex';
        let template = null;
        try {
            template = await loadTemplate(sector);
        } catch (e) {
            template = null;
        }
        Object.assign(state, { sector, template, rooms: true, busy: false, result: null, error: '' });
        state.preset = fullSet(template, SECTORS[sector].sets.map(s => s[0]));
        state.selected = new Set(departments(template).map(d => d.key));
        render();
    }

    function pick(set) {
        if (!config().sets.some(s => s[0] === set)) return;
        state.preset = set;
        state.selected = selectionFor(state.template, set);
        state.error = '';
        render();
    }

    function toggleArea(areaKey, on) {
        state.selected = toggleAreaIn(state.template, state.selected, areaKey, !!on);
        state.preset = '';
        render();
    }

    function toggleDept(key, on) {
        const next = new Set(state.selected);
        if (on) next.add(key); else next.delete(key);
        state.selected = next;
        state.preset = '';
        render();
    }

    function toggleRooms(on) {
        state.rooms = !!on;
        render();
    }

    // The text of a refusal code (`code` of the apply answer).
    function errorKey(code) {
        if (code === 'no_departments' || code === 'unknown_department') return text(code);
        return 'hospital.wizard.error.generic';
    }

    // The keys in template order, so the departments are created area by area.
    function chosenKeys() {
        return departments(state.template).filter(d => state.selected.has(d.key)).map(d => d.key);
    }

    async function apply() {
        if (state.busy || !state.template) return;
        state.busy = true;
        state.error = '';
        render();
        try {
            const { ok, data } = await Omnia.api.post(config().apply,
                { lang: lang(), departments: chosenKeys(), rooms: state.rooms }, { withStatus: true });
            if (ok && data && data.status === 'success') {
                state.result = data;
            } else {
                state.error = t(errorKey(data && data.code));
            }
        } catch (e) {
            state.error = t('hospital.wizard.error.generic');
        }
        state.busy = false;
        render();
    }

    function finish() {
        const overlay = document.getElementById('modal-overlay');
        if (overlay) overlay.style.display = 'none';
        if (typeof window.renderMonitorStrutturaView === 'function') window.renderMonitorStrutturaView();
    }

    Omnia.hospital.loadTemplate = loadTemplate;
    Omnia.hospital.sectorKeys = Object.keys(SECTORS);
    Omnia.hospital.wizard = { open, pick, toggleArea, toggleDept, toggleRooms, apply, finish, html, state, selectionFor, toggleAreaIn, summary, areaState, fullSet };
})(window);
