// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia NIS2: the supplier register (art. 21(2)(d), supply-chain security), shown in the
// compliance view for Admins only (the server refuses every other role, reads included).
// GET /api/suppliers: each supplier with its risk computed by fixed rules (points shown) and the
// level that counts (an Admin override with its reason, the computed level beside it).
// DELETE /api/suppliers/:id; CSV: GET /api/suppliers/export.csv. The add/edit and override forms
// are views/suppliers_form.js. Every server value is escaped.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const BASE = '/api/suppliers';
    // literal key tables (the unused-key check reads keys as written)
    const LEVEL_KEYS = { low: 'suppliers.level.low', medium: 'suppliers.level.medium', high: 'suppliers.level.high', critical: 'suppliers.level.critical' };
    const ACCESS_TYPE_KEYS = { none: 'suppliers.access_type.none', onsite: 'suppliers.access_type.onsite', remote: 'suppliers.access_type.remote', both: 'suppliers.access_type.both' };
    const ACCESS_LEVEL_KEYS = { none: 'suppliers.access_level.none', read: 'suppliers.access_level.read', user: 'suppliers.access_level.user', admin: 'suppliers.access_level.admin' };
    const DATA_KEYS = { none: 'suppliers.data.none', internal: 'suppliers.data.internal', personal: 'suppliers.data.personal', sensitive: 'suppliers.data.sensitive' };
    const CLAUSE_KEYS = {
        security: 'suppliers.clause.security', incident_notification: 'suppliers.clause.incident_notification',
        audit_right: 'suppliers.clause.audit_right', data_location: 'suppliers.clause.data_location', subcontractors: 'suppliers.clause.subcontractors'
    };
    const state = { slot: null, data: null, error: false, onChange: null };

    function isAdmin() {
        return typeof window.canDo === 'function' && window.canDo('admin');
    }

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    function label(table, key) {
        return table[key] ? t(table[key]) : String(key || '');
    }

    function day(iso) {
        if (!iso) return '—';
        const d = new Date(String(iso) + 'T00:00:00');
        return Number.isNaN(d.getTime()) ? '—' : d.toLocaleDateString(window.currentLang || undefined);
    }

    function levelBadge(level) {
        const key = LEVEL_KEYS[level] ? level : 'low';
        return `<span class="vuln-sev vuln-sev-${esc(key)}">${esc(t(LEVEL_KEYS[key]))}</span>`;
    }

    function clausesCell(clauses) {
        const c = clauses || {};
        const missing = Object.keys(CLAUSE_KEYS).filter(k => !c[k]);
        const have = Object.keys(CLAUSE_KEYS).length - missing.length;
        const title = missing.length ? t('suppliers.clauses_missing', { list: missing.map(k => t(CLAUSE_KEYS[k])).join(', ') }) : '';
        return `<span class="${missing.length ? 'compliance-missing' : 'compliance-ok'}" title="${esc(title)}">${esc(have)}/5</span>`;
    }

    function riskCell(s) {
        const r = s.risk || {};
        const why = t('suppliers.points', { access: Number(r.access_level || 0) + Number(r.access_type || 0), data: Number(r.data_access || 0), clauses: Number(r.missing_clauses || 0), assessment: Number(r.assessment || 0), score: Number(r.score || 0) });
        if (!s.override) return `${levelBadge(s.level)}<br><small class="vuln-muted">${esc(why)}</small>`;
        return `${levelBadge(s.level)} <small>${esc(t('suppliers.override_mark'))}</small><br>
            <small class="vuln-muted">${esc(t('suppliers.override_detail', { computed: label(LEVEL_KEYS, r.level), reason: s.override.reason, user: s.override.by }))}</small><br>
            <small class="vuln-muted">${esc(why)}</small>`;
    }

    function row(s) {
        const id = esc(JSON.stringify([Number(s.id)]));
        const review = s.review_overdue ? `<span class="compliance-missing">${esc(day(s.next_review))} — ${esc(t('suppliers.overdue'))}</span>` : esc(day(s.next_review));
        return `<tr>
            <td><strong>${esc(s.name)}</strong><br><small class="vuln-muted">${esc(s.service)}</small></td>
            <td>${esc(label(ACCESS_TYPE_KEYS, s.access_type))}<br><small class="vuln-muted">${esc(label(ACCESS_LEVEL_KEYS, s.access_level))}</small></td>
            <td>${esc(label(DATA_KEYS, s.data_access))}</td>
            <td>${clausesCell(s.clauses)}</td>
            <td>${s.last_assessment ? esc(day(s.last_assessment)) : `<span class="compliance-missing">${esc(t('suppliers.never_assessed'))}</span>`}</td>
            <td>${review}</td>
            <td>${riskCell(s)}</td>
            <td class="endpoint-actions">
                <button type="button" class="btn" data-on-click="Omnia.suppliers.edit" data-args="${id}">${esc(t('suppliers.edit'))}</button>
                <button type="button" class="btn" data-on-click="Omnia.suppliers.override" data-args="${id}">${esc(t('suppliers.override'))}</button>
                <button type="button" class="btn btn-danger" data-on-click="Omnia.suppliers.remove" data-args="${id}">${esc(t('suppliers.remove'))}</button>
            </td>
        </tr>`;
    }

    function rulesText() {
        const r = (state.data && state.data.rules) || {};
        const th = r.thresholds || {};
        return t('suppliers.rules', { medium: Number(th.medium || 4), high: Number(th.high || 7), critical: Number(th.critical || 10), days: Number(r.assessment_max_age_days || 365) });
    }

    function table() {
        if (state.error) return `<p class="vuln-banner vuln-banner-warn" role="alert">${esc(t('suppliers.load_error'))}</p>`;
        if (!state.data) return `<p>${esc(t('loading'))}</p>`;
        const list = Array.isArray(state.data.suppliers) ? state.data.suppliers : [];
        if (!list.length) return `<p class="compliance-missing">${esc(t('suppliers.empty'))}</p>`;
        const head = ['suppliers.col.name', 'suppliers.col.access', 'suppliers.col.data', 'suppliers.col.clauses', 'suppliers.col.assessed', 'suppliers.col.review', 'suppliers.col.risk', 'suppliers.col.actions']
            .map(k => `<th scope="col">${esc(t(k))}</th>`).join('');
        return `<div class="vuln-table-wrap"><table class="vuln-table"><thead><tr>${head}</tr></thead><tbody>${list.map(row).join('')}</tbody></table></div>`;
    }

    function render() {
        if (!state.slot) return;
        if (!isAdmin()) {
            state.slot.innerHTML = '';
            return;
        }
        state.slot.innerHTML = `
            <section class="settings-card">
                <h3>${esc(t('suppliers.title'))}</h3>
                <p class="vuln-muted">${esc(t('suppliers.help'))}</p>
                <details><summary>${esc(t('suppliers.rules_title'))}</summary><p class="vuln-muted">${esc(rulesText())}</p></details>
                <div class="endpoint-actions">
                    <button type="button" class="btn btn-primary" data-on-click="Omnia.suppliers.add">${esc(t('suppliers.add'))}</button>
                    <a class="btn" href="${BASE}/export.csv" download="omnia_suppliers.csv">${esc(t('suppliers.export_csv'))}</a>
                </div>
                <div id="suppliers-form-slot"></div>
                ${table()}
            </section>`;
    }

    function find(id) {
        const list = (state.data && Array.isArray(state.data.suppliers)) ? state.data.suppliers : [];
        return list.find(s => Number(s.id) === Number(id)) || null;
    }

    function formSlot() {
        return state.slot ? state.slot.querySelector('#suppliers-form-slot') : null;
    }

    async function load() {
        if (!isAdmin()) {
            render();
            return;
        }
        state.data = await Omnia.api.get(BASE).catch(() => null);
        state.error = !state.data;
        render();
    }

    // after a change: the list and the compliance evidence
    function changed() {
        load();
        if (typeof state.onChange === 'function') state.onChange();
    }

    function add() {
        if (Omnia.suppliers.form) Omnia.suppliers.form.open(null);
    }

    function edit(id) {
        const s = find(id);
        if (s && Omnia.suppliers.form) Omnia.suppliers.form.open(s);
    }

    function override(id) {
        const s = find(id);
        if (s && Omnia.suppliers.form) Omnia.suppliers.form.openOverride(s);
    }

    async function remove(id) {
        const s = find(id);
        if (!s) return;
        if (!(await window.showConfirmDialog({ message: t('suppliers.remove_confirm', { name: String(s.name || '') }), variant: 'danger' }))) return;
        try {
            await Omnia.api.delete(`${BASE}/${Number(id)}`);
            if (typeof window.showToast === 'function') window.showToast(t('suppliers.removed'), 'success', 4500);
        } catch (e) {
            console.debug('Supplier not removed', e);
            if (typeof window.showToast === 'function') window.showToast(t('suppliers.save_error'), 'error', 4500);
        }
        changed();
    }

    async function mount(slot, onChange) {
        state.slot = slot;
        state.onChange = onChange;
        if (state.data) render();
        await load();
    }

    Omnia.suppliers = Omnia.suppliers || {};
    Object.assign(Omnia.suppliers, { mount, load, changed, add, edit, override, remove, formSlot, LEVEL_KEYS, ACCESS_TYPE_KEYS, ACCESS_LEVEL_KEYS, DATA_KEYS, CLAUSE_KEYS });
})(window);
