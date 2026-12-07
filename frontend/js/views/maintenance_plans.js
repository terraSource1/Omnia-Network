// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Automatic maintenance (session 20a-man): the "Plans" tab, for Administrators only (the server
// refuses the plan routes below Admin). A plan covers a category (every current and future device
// of it) or one device; its due items are created by the server. The suggested plans are shown
// apart and become plans only when the Administrator enables them; medical devices keep their
// plans in the biomedical card. Paths and shapes: views/maintenance_api.js.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const A = () => Omnia.maintenance.api;
    const state = { slot: null, status: 'loading', code: '', plans: [], suggested: [], editing: null, formOpen: false };

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    function scopeText(p) {
        if (p.scopeKind === 'category') return t('maintenance.plans.scope_category', { category: A().label(A().CATEGORY_KEYS, p.scopeValue) });
        const asset = Omnia.maintenance.page.state.assets.find(a => a.key === p.scopeValue);
        return t('maintenance.plans.scope_asset', { device: asset ? (asset.name || asset.address || asset.key) : p.scopeValue });
    }

    function planRow(p) {
        return `<tr>
            <td>${esc(scopeText(p))}</td>
            <td>${esc(A().label(A().PLAN_KIND_KEYS, p.kind))}</td>
            <td>${esc(t('maintenance.plans.every_days', { days: p.intervalDays }))}</td>
            <td>${esc(t('maintenance.plans.notice_value', { days: p.noticeDays }))}</td>
            <td>${esc(p.checklist.length)}</td>
            <td>${esc(t(p.active ? 'maintenance.plans.active' : 'maintenance.plans.paused'))}</td>
            <td class="mnt-right mnt-nowrap">
                <button type="button" class="panel-btn" data-requires="admin" data-on-click="Omnia.maintenance.plans.edit" data-args="${esc(JSON.stringify([p.id]))}" aria-label="${esc(t('maintenance.plans.edit'))}" title="${esc(t('maintenance.plans.edit'))}">${Omnia.icons.get('edit', 14)}</button>
                <button type="button" class="panel-btn mnt-danger" data-requires="admin" data-on-click="Omnia.maintenance.plans.remove" data-args="${esc(JSON.stringify([p.id]))}" aria-label="${esc(t('maintenance.plans.delete'))}" title="${esc(t('maintenance.plans.delete'))}">${Omnia.icons.get('trash', 14)}</button>
            </td>
        </tr>`;
    }

    function plansTable() {
        if (!state.plans.length) return `<p class="mnt-notice" id="mnt-plans-empty">${esc(t('maintenance.empty.no_plans'))}</p>`;
        return `<div class="mnt-table-wrap"><table class="tech-table" id="mnt-plans-table"><thead><tr>
            <th scope="col">${esc(t('maintenance.plans.scope'))}</th><th scope="col">${esc(t('maintenance.plans.kind'))}</th>
            <th scope="col">${esc(t('maintenance.plans.interval'))}</th><th scope="col">${esc(t('maintenance.plans.notice'))}</th>
            <th scope="col">${esc(t('maintenance.check.checklist'))}</th><th scope="col">${esc(t('maintenance.plans.status'))}</th>
            <th scope="col" class="mnt-right">${esc(t('maintenance.col.actions'))}</th>
            </tr></thead><tbody>${state.plans.map(p => planRow(p)).join('')}</tbody></table></div>`;
    }

    /// A suggestion is "enabled" when the server says so or a plan with its scope and kind exists.
    function isEnabled(s) {
        return s.enabled || state.plans.some(p => p.scopeKind === s.scopeKind && p.scopeValue === s.scopeValue && p.kind === s.kind);
    }

    function suggestionItem(s) {
        const action = isEnabled(s)
            ? `<span class="mnt-muted">✔ ${esc(t('maintenance.plans.suggested_enabled'))}</span>`
            : `<button type="button" class="panel-btn" data-requires="admin" data-on-click="Omnia.maintenance.plans.enableSuggested" data-args="${esc(JSON.stringify([s.suggestionId]))}">${esc(t('maintenance.plans.enable'))}</button>`;
        return `<li class="mnt-suggestion">
            <div><strong>${esc(scopeText(s))}</strong> · ${esc(A().label(A().PLAN_KIND_KEYS, s.kind))} · ${esc(t('maintenance.plans.every_days', { days: s.intervalDays }))}
                ${s.checklist.length ? `<br><small class="mnt-muted">${esc(s.checklist.join(' · '))}</small>` : ''}</div>
            ${action}
        </li>`;
    }

    function suggestions() {
        const suggestedList = state.suggested.length ? `<ul class="mnt-list" id="mnt-suggested">${state.suggested.map(s => suggestionItem(s)).join('')}</ul>` : '';
        return `<h3>${esc(t('maintenance.plans.suggested_title'))}</h3>
            <p class="mnt-muted">${esc(t('maintenance.plans.suggested_intro'))}</p>
            ${suggestedList}
            <p class="mnt-muted">${esc(t('maintenance.plans.medical_note'))}
                <button type="button" class="panel-btn" data-on-click="Omnia.maintenance.page.openDevicePage" data-args='["biomed"]'>↗ ${esc(t('maintenance.plans.medical_link'))}</button></p>`;
    }

    function categoryOptions(selected) {
        return Object.keys(A().CATEGORY_KEYS).filter(c => c !== 'medical').map(c =>
            `<option value="${esc(c)}"${c === selected ? ' selected' : ''}>${esc(t(A().CATEGORY_KEYS[c]))}</option>`).join('');
    }

    function assetOptions(selected) {
        const assets = Omnia.maintenance.page.state.assets;
        // the plan's device stays selectable when the loaded list does not hold it
        const missing = selected && !assets.some(a => a.key === selected) ? `<option value="${esc(selected)}" selected>${esc(selected)}</option>` : '';
        return missing + assets.map(a =>
            `<option value="${esc(a.key)}"${a.key === selected ? ' selected' : ''}>${esc(a.name || a.address || a.key)}</option>`).join('');
    }

    function form() {
        if (!state.formOpen) return `<button type="button" class="panel-btn primary" data-requires="admin" data-on-click="Omnia.maintenance.plans.edit" data-args="[0]">${esc(t('maintenance.plans.new'))}</button>`;
        const p = state.editing || { scopeKind: 'category', scopeValue: 'computer', kind: 'preventive', intervalDays: 180, noticeDays: 14, checklist: [], active: true };
        const kinds = Object.keys(A().PLAN_KIND_KEYS).map(k => `<option value="${esc(k)}"${k === p.kind ? ' selected' : ''}>${esc(t(A().PLAN_KIND_KEYS[k]))}</option>`).join('');
        const scopeCategory = p.scopeKind === 'category';
        return `<form class="workspace-panel mnt-form-grid" id="mnt-plan-form" data-on-submit="Omnia.maintenance.plans.save" data-prevent="1">
            <h3 class="mnt-field-wide">${esc(t(state.editing ? 'maintenance.plans.edit' : 'maintenance.plans.new'))}</h3>
            <label class="mnt-field">${esc(t('maintenance.plans.scope'))}<select id="mnt-plan-scope-kind" class="panel-select" data-on-change="Omnia.maintenance.plans.changeScope">
                <option value="category"${scopeCategory ? ' selected' : ''}>${esc(t('maintenance.plans.scope_kind_category'))}</option>
                <option value="asset"${scopeCategory ? '' : ' selected'}>${esc(t('maintenance.plans.scope_kind_asset'))}</option></select></label>
            <label class="mnt-field"><span id="mnt-plan-scope-label">${esc(t(scopeCategory ? 'maintenance.col.category' : 'maintenance.col.device'))}</span><select id="mnt-plan-scope-value" class="panel-select">
                ${scopeCategory ? categoryOptions(p.scopeValue) : assetOptions(p.scopeValue)}</select></label>
            <label class="mnt-field">${esc(t('maintenance.plans.kind'))}<select id="mnt-plan-kind" class="panel-select">${kinds}</select></label>
            <label class="mnt-field">${esc(t('maintenance.plans.interval_days'))}<input type="number" id="mnt-plan-interval" class="panel-search-input" min="1" max="3650" value="${esc(p.intervalDays)}" required></label>
            <label class="mnt-field">${esc(t('maintenance.plans.notice_days'))}<input type="number" id="mnt-plan-notice" class="panel-search-input" min="0" max="365" value="${esc(p.noticeDays)}"></label>
            <label class="mnt-field mnt-check-row"><input type="checkbox" id="mnt-plan-active"${p.active ? ' checked' : ''}> ${esc(t('maintenance.plans.active'))}</label>
            <label class="mnt-field mnt-field-wide">${esc(t('maintenance.plans.checklist_help'))}<textarea id="mnt-plan-checklist" class="panel-search-input" rows="5">${esc(p.checklist.join('\n'))}</textarea></label>
            <p class="mnt-bad mnt-field-wide" id="mnt-plan-error" role="alert"></p>
            <div class="mnt-actions mnt-field-wide mnt-right">
                <button type="button" class="panel-btn" data-on-click="Omnia.maintenance.plans.cancel">${esc(t('maintenance.cancel'))}</button>
                <button type="submit" class="panel-btn primary">${esc(t('maintenance.save'))}</button>
            </div>
        </form>`;
    }

    function render() {
        if (!state.slot) return;
        let inner;
        if (state.status === 'loading') inner = `<p>${esc(t('maintenance.loading'))}</p>`;
        else if (state.status === 'forbidden') inner = `<p class="mnt-muted">🔒 ${esc(t('maintenance.no_access'))}</p>`;
        else if (state.status !== 'ok') inner = `<p class="mnt-bad" role="alert">${esc(A().refusalText(state.code))}</p>`;
        else inner = `${form()}${plansTable()}${suggestions()}`;
        state.slot.innerHTML = `<section class="workspace-panel mnt-plans" id="mnt-plans">
            <h2>${esc(t('maintenance.plans.title'))}</h2>
            <p class="mnt-muted">${esc(t('maintenance.plans.intro'))}</p>
            ${inner}
        </section>`;
    }

    async function load() {
        state.status = 'loading';
        render();
        const [plans, suggested] = await Promise.all([A().loadPlans(), A().loadSuggested()]);
        state.status = plans.ok ? 'ok' : (plans.status === 403 ? 'forbidden' : 'error');
        state.code = plans.code;
        state.plans = plans.items;
        state.suggested = suggested.ok ? suggested.items.filter(s => s.scopeValue !== 'medical') : [];
        render();
    }

    function mount(slot) {
        Object.assign(state, { slot, editing: null, formOpen: false });
        return load();
    }

    /// Opens the form: id 0 for a new plan, else the plan to change.
    function edit(id) {
        state.editing = Number(id) ? state.plans.find(p => p.id === Number(id)) || null : null;
        if (Number(id) && !state.editing) return;
        state.formOpen = true;
        render();
    }

    function cancel() {
        Object.assign(state, { editing: null, formOpen: false });
        render();
    }

    /// Switches the scope value between a category and a device list without losing the rest.
    function changeScope() {
        const kind = document.getElementById('mnt-plan-scope-kind');
        const value = document.getElementById('mnt-plan-scope-value');
        if (!kind || !value) return;
        value.innerHTML = kind.value === 'asset' ? assetOptions('') : categoryOptions('computer');
        const label = document.getElementById('mnt-plan-scope-label');
        if (label) label.textContent = t(kind.value === 'asset' ? 'maintenance.col.device' : 'maintenance.col.category');
    }

    function field(id) {
        const el = document.getElementById(id);
        return el ? String(el.value || '').trim() : '';
    }

    async function save() {
        const checklist = field('mnt-plan-checklist').split('\n').map(s => s.trim()).filter(Boolean);
        const active = document.getElementById('mnt-plan-active');
        const body = {
            scope_kind: field('mnt-plan-scope-kind'), scope_value: field('mnt-plan-scope-value'), kind: field('mnt-plan-kind'),
            interval_days: Number(field('mnt-plan-interval')), notice_days: Number(field('mnt-plan-notice') || 14),
            checklist, active: !!(active && active.checked)
        };
        const error = document.getElementById('mnt-plan-error');
        try {
            await A().savePlan(state.editing ? state.editing.id : null, body);
            if (typeof window.showToast === 'function') window.showToast(t('maintenance.plans.saved'), 'success');
            Object.assign(state, { editing: null, formOpen: false });
            await load();
        } catch (err) {
            if (error) error.textContent = A().refusalText(err && err.code, 'maintenance.error.save');
        }
    }

    async function remove(id) {
        const confirmed = await window.showConfirmDialog({
            title: t('maintenance.plans.delete_title'), message: t('maintenance.plans.delete_message'),
            confirmText: t('maintenance.plans.delete'), cancelText: t('maintenance.cancel')
        });
        if (!confirmed) return;
        try {
            await A().deletePlan(id);
        } catch (err) {
            if (typeof window.showToast === 'function') window.showToast(A().refusalText(err && err.code, 'maintenance.error.save'), 'error');
        }
        await load();
    }

    async function enableSuggested(id) {
        try {
            await A().enableSuggested(String(id));
            if (typeof window.showToast === 'function') window.showToast(t('maintenance.plans.saved'), 'success');
        } catch (err) {
            if (typeof window.showToast === 'function') window.showToast(A().refusalText(err && err.code, 'maintenance.error.save'), 'error');
        }
        await load();
    }

    Omnia.maintenance = Omnia.maintenance || {};
    Omnia.maintenance.plans = { state, mount, load, edit, cancel, changeScope, save, remove, enableSuggested };
})(window);
