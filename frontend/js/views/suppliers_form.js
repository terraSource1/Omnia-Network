// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia NIS2: the supplier forms (Admin). POST /api/suppliers creates, PUT /api/suppliers/:id
// changes; PUT /api/suppliers/:id/override {level, reason} sets the risk level by hand, or
// {level: null} returns to the computed one. Server values go into inputs through `.value`,
// never through HTML. Opened by views/suppliers_view.js.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const BASE = '/api/suppliers';
    // literal key table (the unused-key check reads keys as written)
    const INPUT_ERRORS = {
        name_required: 'suppliers.error.name_required', too_long: 'suppliers.error.too_long', bad_text: 'suppliers.error.bad_text',
        bad_date: 'suppliers.error.bad_date', review_before_assessment: 'suppliers.error.review_before_assessment',
        reason_required: 'suppliers.error.reason_required', too_many_suppliers: 'suppliers.error.too_many'
    };
    const form = { id: null, saving: false, mode: null };

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    function field(name) {
        return document.getElementById('suppliers-form-' + name);
    }

    function options(table) {
        return Object.keys(table).map(k => `<option value="${esc(k)}">${esc(t(table[k]))}</option>`).join('');
    }

    function input(name, labelKey, maxlength, type) {
        return `<label><span>${esc(t(labelKey))}</span><input type="${esc(type || 'text')}" id="suppliers-form-${esc(name)}" ${maxlength ? `maxlength="${esc(maxlength)}"` : ''} autocomplete="off"></label>`;
    }

    function select(name, labelKey, table) {
        return `<label><span>${esc(t(labelKey))}</span><select id="suppliers-form-${esc(name)}">${options(table)}</select></label>`;
    }

    function buttons() {
        return `<p class="endpoint-bad" id="suppliers-form-error" role="alert"></p>
            <div class="endpoint-actions">
                <button type="submit" class="btn btn-primary" id="suppliers-form-save">${esc(t('suppliers.save'))}</button>
                <button type="button" class="btn" data-on-click="Omnia.suppliers.form.close">${esc(t('suppliers.cancel'))}</button>
            </div>`;
    }

    function editHtml(editing) {
        const s = Omnia.suppliers;
        const clauses = Object.keys(s.CLAUSE_KEYS).map(k =>
            `<label><input type="checkbox" id="suppliers-form-clause-${esc(k)}"> ${esc(t(s.CLAUSE_KEYS[k]))}</label>`).join('');
        return `
            <form class="glass-panel endpoint-form" data-on-submit="Omnia.suppliers.form.save" data-prevent="1" autocomplete="off">
                <h4>${esc(editing ? t('suppliers.form.edit_title') : t('suppliers.form.add_title'))}</h4>
                <div class="endpoint-grid">
                    ${input('name', 'suppliers.form.name', 120)}
                    ${input('service', 'suppliers.form.service', 200)}
                    ${input('contact', 'suppliers.form.contact', 200)}
                    ${select('access_type', 'suppliers.form.access_type', s.ACCESS_TYPE_KEYS)}
                    ${select('access_level', 'suppliers.form.access_level', s.ACCESS_LEVEL_KEYS)}
                    ${select('data_access', 'suppliers.form.data_access', s.DATA_KEYS)}
                    ${input('last_assessment', 'suppliers.form.last_assessment', 0, 'date')}
                    ${input('next_review', 'suppliers.form.next_review', 0, 'date')}
                </div>
                <fieldset><legend>${esc(t('suppliers.form.clauses'))}</legend>${clauses}</fieldset>
                <label><span>${esc(t('suppliers.form.notes'))}</span><textarea id="suppliers-form-notes" rows="3" maxlength="2000"></textarea></label>
                <p class="endpoint-muted">${esc(t('suppliers.form.personal_data_note'))}</p>
                ${buttons()}
            </form>`;
    }

    function overrideHtml(supplier) {
        const r = supplier.risk || {};
        return `
            <form class="glass-panel endpoint-form" data-on-submit="Omnia.suppliers.form.save" data-prevent="1" autocomplete="off">
                <h4>${esc(t('suppliers.form.override_title', { name: String(supplier.name || '') }))}</h4>
                <p class="endpoint-muted">${esc(t('suppliers.form.override_help', { computed: t(Omnia.suppliers.LEVEL_KEYS[r.level] || 'suppliers.level.low') }))}</p>
                <div class="endpoint-grid">
                    <label><span>${esc(t('suppliers.form.level'))}</span><select id="suppliers-form-level">
                        <option value="">${esc(t('suppliers.form.level_computed'))}</option>${options(Omnia.suppliers.LEVEL_KEYS)}</select></label>
                </div>
                <label><span>${esc(t('suppliers.form.reason'))}</span><textarea id="suppliers-form-reason" rows="3" maxlength="500"></textarea></label>
                ${buttons()}
            </form>`;
    }

    function target() {
        return Omnia.suppliers.formSlot();
    }

    function open(supplier) {
        const slot = target();
        if (!slot) return;
        const editing = !!(supplier && supplier.id);
        form.id = editing ? supplier.id : null;
        form.mode = 'edit';
        slot.innerHTML = editHtml(editing);
        if (editing) {
            for (const k of ['name', 'service', 'contact', 'access_type', 'access_level', 'data_access', 'notes']) field(k).value = supplier[k] || '';
            field('last_assessment').value = supplier.last_assessment || '';
            field('next_review').value = supplier.next_review || '';
            const c = supplier.clauses || {};
            for (const k of Object.keys(Omnia.suppliers.CLAUSE_KEYS)) field('clause-' + k).checked = !!c[k];
        }
        field('name').focus();
    }

    function openOverride(supplier) {
        const slot = target();
        if (!slot || !supplier) return;
        form.id = supplier.id;
        form.mode = 'override';
        slot.innerHTML = overrideHtml(supplier);
        field('level').value = supplier.override ? supplier.override.level : '';
        field('reason').value = supplier.override ? supplier.override.reason || '' : '';
        field('level').focus();
    }

    function close() {
        const slot = target();
        if (slot) slot.innerHTML = '';
        form.id = null;
        form.mode = null;
    }

    function editBody() {
        const clauses = {};
        for (const k of Object.keys(Omnia.suppliers.CLAUSE_KEYS)) clauses[k] = field('clause-' + k).checked;
        const body = { clauses };
        for (const k of ['name', 'service', 'contact', 'access_type', 'access_level', 'data_access', 'notes', 'last_assessment', 'next_review']) body[k] = field(k).value.trim();
        return body;
    }

    async function send() {
        if (form.mode === 'override') {
            const level = field('level').value;
            const body = level ? { level, reason: field('reason').value.trim() } : { level: null };
            return Omnia.api.put(`${BASE}/${Number(form.id)}/override`, body);
        }
        if (form.id) return Omnia.api.put(`${BASE}/${Number(form.id)}`, editBody());
        return Omnia.api.post(BASE, editBody());
    }

    async function save() {
        if (form.saving || !form.mode) return;
        form.saving = true;
        field('save').disabled = true;
        try {
            await send();
            if (typeof window.showToast === 'function') window.showToast(t('suppliers.saved'), 'success', 4500);
            close();
            Omnia.suppliers.changed();
        } catch (e) {
            console.debug('Supplier not saved', e);
            const key = e && INPUT_ERRORS[e.code];
            const error = field('error');
            if (error) error.textContent = key ? t(key) : t('suppliers.save_error');
            if (field('save')) field('save').disabled = false;
        }
        form.saving = false;
    }

    Omnia.suppliers = Omnia.suppliers || {};
    Omnia.suppliers.form = { open, openOverride, close, save };
})(window);
