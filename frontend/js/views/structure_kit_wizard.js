// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Structure kits (session 10, "Models" of the places page since 4p): ready-made environments
// (office, warehouse, production hall, retail, school/clinic) applied to a place in three steps:
// choose the model, choose the place (an existing one or a new one), preview the rooms that will be
// created (building and floor of a model are the room's label), then apply. Applying never changes an
// existing room: rooms with the same label and name are kept and only the missing ones are added.
// The list of models also opens the sector templates (departments with rooms) of
// vertical_presets_wizard.js, so there is one place to look for a model.
//   GET  /api/structure/kits                 the kits (titles in the 5 languages, sizes)
//   POST /api/structure/kits/:id/preview     {lang, site_id | site: {name, legacy_location}} (Admin)
//   POST /api/structure/kits/:id/apply       same body, 201 with the plan (Admin, audited)
// places_view.js opens it with Omnia.structure.kit.open(slot, tree, onDone).
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    Omnia.structure = Omnia.structure || {};

    const BASE = '/api/structure/kits';
    const STEPS = 3;
    const ERRORS = {
        duplicate: 'structkit.error.duplicate', limit_reached: 'structkit.error.limit_reached',
        site_not_found: 'structkit.error.site_not_found', kit_not_found: 'structkit.error.kit_not_found',
        name_required: 'structkit.error.name_required', too_long: 'structkit.error.too_long',
        bad_text: 'structkit.error.bad_text', bad_site: 'structkit.error.bad_site', bad_json: 'structkit.error.bad_site'
    };
    const state = { slot: null, step: 1, kits: null, sites: [], kitId: '', mode: 'new', siteId: 0, siteName: '', legacy: '', plan: null, busy: false, onDone: null };

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    function toast(message, type) {
        if (typeof window.showToast === 'function') window.showToast(message, type, 4500);
    }

    function lang() {
        const l = String(window.currentLang || 'en').toLowerCase();
        return ['it', 'de', 'en', 'fr', 'es'].includes(l) ? l : 'en';
    }

    function titleOf(kit) {
        const titles = (kit && kit.title) || {};
        return titles[lang()] || titles.en || (kit && kit.id) || '';
    }

    function errorText(code) {
        return t(ERRORS[code] || 'structkit.error.generic');
    }

    function q(selector) {
        return state.slot && state.slot.querySelector(selector);
    }

    // --- steps --------------------------------------------------------------------------------

    function stepKit() {
        if (!state.kits) return `<p class="structure-hint">${esc(t('loading'))}</p>`;
        if (!state.kits.length) return `<p class="structure-error" role="alert">${esc(t('structkit.no_kits'))}</p>`;
        return `<fieldset class="structkit-choices">
                <legend>${esc(t('structkit.choose_kit'))}</legend>
                ${state.kits.map(k => `
                    <label class="structkit-choice">
                        <input type="radio" name="structkit-kit" value="${esc(k.id)}" ${k.id === state.kitId ? 'checked' : ''}>
                        <strong>${esc(titleOf(k))}</strong>
                        <span class="structure-hint">${esc(t('structkit.sizes', { rooms: Number(k.rooms ?? k.zones) || 0 }))}</span>
                    </label>`).join('')}
            </fieldset>
            <p class="structure-hint">${esc(t('structkit.sectors_text'))}</p>
            <button type="button" class="panel-btn" data-on-click="Omnia.structure.kit.openSectors">${esc(t('structkit.sectors_button'))}</button>`;
    }

    function stepSite() {
        const hasSites = state.sites.length > 0;
        const existing = hasSites ? `
                <label class="structkit-choice">
                    <input type="radio" name="structkit-mode" value="existing" ${state.mode === 'existing' ? 'checked' : ''}>
                    <strong>${esc(t('structkit.existing_site'))}</strong>
                </label>
                <label class="structkit-field">
                    <span>${esc(t('structkit.place'))}</span>
                    <select id="structkit-site">${state.sites.map(s => `<option value="${Number(s.id)}" ${Number(s.id) === state.siteId ? 'selected' : ''}>${esc(s.name)}</option>`).join('')}</select>
                </label>` : '';
        return `<fieldset class="structkit-choices">
                <legend>${esc(t('structkit.choose_site'))}</legend>
                ${existing}
                <label class="structkit-choice">
                    <input type="radio" name="structkit-mode" value="new" ${state.mode === 'new' || !hasSites ? 'checked' : ''}>
                    <strong>${esc(t('structkit.new_site'))}</strong>
                </label>
                <label class="structkit-field">
                    <span>${esc(t('structkit.site_name'))}</span>
                    <input type="text" id="structkit-site-name" maxlength="80" autocomplete="off" spellcheck="false" value="${esc(state.siteName)}">
                </label>
                <label class="structkit-field">
                    <span>${esc(t('structkit.legacy_location'))}</span>
                    <input type="text" id="structkit-legacy" maxlength="80" autocomplete="off" spellcheck="false" value="${esc(state.legacy)}" aria-describedby="structkit-legacy-help">
                </label>
                <p id="structkit-legacy-help" class="structure-hint">${esc(t('structkit.legacy_help'))}</p>
            </fieldset>`;
    }

    function badge(exists) {
        return exists
            ? `<span class="structkit-badge structkit-badge-kept">${esc(t('structkit.kept'))}</span>`
            : `<span class="structkit-badge structkit-badge-new">${esc(t('structkit.new'))}</span>`;
    }

    // The rooms of a plan: a flat list {name, label, exists} (the old nested plan is flattened).
    function planRooms(plan) {
        if (Array.isArray(plan.zones)) return plan.zones;
        const out = [];
        (plan.buildings || []).forEach(b => (b.floors || []).forEach(f => (f.zones || []).forEach(z => {
            out.push({ name: z.name, label: `${b.name} \u00b7 ${f.name}`, exists: z.exists });
        })));
        return out;
    }

    function planList(plan) {
        const rooms = planRooms(plan);
        return `<p><strong>${esc(plan.site && plan.site.name)}</strong> ${badge(plan.site && plan.site.exists)}</p>
            <table class="structkit-plan"><thead><tr><th scope="col">${esc(t('structkit.col.room'))}</th><th scope="col">${esc(t('structkit.col.label'))}</th><th scope="col">${esc(t('structkit.col.state'))}</th></tr></thead>
            <tbody>${rooms.map(r => `<tr><td>${esc(r.name)}</td><td>${esc(r.label)}</td><td>${badge(r.exists)}</td></tr>`).join('')}</tbody></table>`;
    }

    function stepPreview() {
        const p = state.plan;
        if (!p) return `<p class="structure-hint">${esc(t('loading'))}</p>`;
        const c = p.create || {};
        const rooms = Number(c.rooms ?? c.zones) || 0;
        const nothing = !(Number(c.sites) || rooms);
        return `
            <p>${esc(t('structkit.will_create', { sites: Number(c.sites) || 0, rooms }))}</p>
            <p class="structure-hint">${esc(t('structkit.never_overwrites'))}</p>
            ${p.fits ? '' : `<p class="structure-error" role="alert">${esc(t('structkit.error.limit_reached'))}</p>`}
            ${nothing ? `<p class="structure-hint">${esc(t('structkit.nothing_to_create'))}</p>` : ''}
            ${planList(p)}`;
    }

    function canApply() {
        const p = state.plan;
        if (!p || !p.fits || state.busy) return false;
        const c = p.create || {};
        return !!(Number(c.sites) || Number(c.rooms ?? c.zones));
    }

    function render() {
        if (!state.slot) return;
        const content = [stepKit, stepSite, stepPreview][state.step - 1]();
        const last = state.step === STEPS;
        const nextOff = state.busy || (state.step === 1 && !(state.kits || []).length);
        state.slot.innerHTML = `
            <section class="structkit-wizard" aria-labelledby="structkit-title">
                <h3 id="structkit-title">${esc(t('structkit.title'))}</h3>
                <p class="structure-hint">${esc(t('structkit.step', { n: state.step, total: STEPS }))}</p>
                ${content}
                <div class="structkit-actions">
                    <button type="button" class="panel-btn" data-on-click="Omnia.structure.kit.cancel">${esc(t('structkit.cancel'))}</button>
                    ${state.step > 1 ? `<button type="button" class="panel-btn" data-on-click="Omnia.structure.kit.back" ${state.busy ? 'disabled' : ''}>${esc(t('structkit.back'))}</button>` : ''}
                    ${last
                        ? `<button type="button" class="panel-btn primary" data-on-click="Omnia.structure.kit.apply" ${canApply() ? '' : 'disabled'}>${esc(t('structkit.apply'))}</button>`
                        : `<button type="button" class="panel-btn primary" data-on-click="Omnia.structure.kit.next" ${nextOff ? 'disabled' : ''}>${esc(t('structkit.next'))}</button>`}
                </div>
            </section>`;
    }

    // --- reading the form ---------------------------------------------------------------------

    function readStep() {
        if (state.step === 1) {
            const checked = q('input[name="structkit-kit"]:checked');
            state.kitId = checked ? checked.value : '';
        } else if (state.step === 2) {
            const mode = q('input[name="structkit-mode"]:checked');
            state.mode = mode && mode.value === 'existing' ? 'existing' : 'new';
            state.siteId = Number((q('#structkit-site') || {}).value) || 0;
            state.siteName = String((q('#structkit-site-name') || {}).value || '').trim();
            state.legacy = String((q('#structkit-legacy') || {}).value || '').trim();
        }
    }

    function stepError() {
        if (state.step === 1 && !state.kitId) return t('structkit.error.no_kit');
        if (state.step === 2 && state.mode === 'existing' && !state.siteId) return t('structkit.error.bad_site');
        if (state.step === 2 && state.mode === 'new' && !state.siteName) return t('structkit.error.name_required');
        return '';
    }

    function requestBody() {
        return state.mode === 'existing'
            ? { lang: lang(), site_id: state.siteId }
            : { lang: lang(), site: { name: state.siteName, legacy_location: state.legacy } };
    }

    // --- actions ------------------------------------------------------------------------------

    async function loadPreview() {
        state.plan = null;
        state.busy = true;
        render();
        try {
            const res = await Omnia.api.post(`${BASE}/${encodeURIComponent(state.kitId)}/preview`, requestBody(), { withStatus: true });
            state.busy = false;
            if (res.ok) {
                state.plan = res.data;
            } else {
                if (res.status !== 403) toast(errorText(res.data && res.data.code), 'error');
                state.step = 2;
            }
        } catch (e) {
            console.debug('Structure kit preview failed', e);
            state.busy = false;
            toast(t('structkit.error.generic'), 'error');
            state.step = 2;
        }
        render();
    }

    function next() {
        if (state.busy) return;
        readStep();
        const error = stepError();
        if (error) {
            toast(error, 'error');
            return;
        }
        state.step = Math.min(STEPS, state.step + 1);
        if (state.step === STEPS) {
            loadPreview();
            return;
        }
        render();
    }

    function back() {
        if (state.busy) return;
        readStep();
        state.step = Math.max(1, state.step - 1);
        render();
    }

    function finish(result) {
        const done = state.onDone;
        state.slot = null;
        state.plan = null;
        if (typeof done === 'function') done(result);
    }

    function cancel() {
        finish(null);
    }

    // The sector templates (departments with rooms) are listed with the models: close this and open them.
    function openSectors() {
        finish(null);
        if (typeof window.openVerticalPresetModal === 'function') window.openVerticalPresetModal();
    }

    async function apply() {
        if (!canApply()) return;
        state.busy = true;
        render();
        try {
            const res = await Omnia.api.post(`${BASE}/${encodeURIComponent(state.kitId)}/apply`, requestBody(), { withStatus: true });
            state.busy = false;
            if (res.ok) {
                toast(t('structkit.applied'), 'success');
                finish(res.data);
                return;
            }
            if (res.status !== 403) toast(errorText(res.data && res.data.code), 'error');
        } catch (e) {
            console.debug('Structure kit not applied', e);
            state.busy = false;
            toast(t('structkit.error.generic'), 'error');
        }
        render();
    }

    async function open(slot, tree, onDone) {
        state.slot = slot;
        state.onDone = onDone;
        state.step = 1;
        state.busy = false;
        state.plan = null;
        state.sites = ((tree && tree.sites) || []).map(s => ({ id: Number(s.id), name: s.name }));
        state.mode = state.sites.length ? 'existing' : 'new';
        state.siteId = state.sites.length ? state.sites[0].id : 0;
        state.siteName = '';
        state.legacy = '';
        state.kits = null;
        render();
        try {
            const data = await Omnia.api.get(BASE);
            state.kits = (data && data.kits) || [];
        } catch (e) {
            console.debug('Structure kits not loaded', e);
            state.kits = [];
        }
        if (!state.kitId && state.kits.length) state.kitId = state.kits[0].id;
        if (state.slot === slot) render();
    }

    Omnia.structure.kit = { open, next, back, cancel, apply, openSectors };
})(window);
