// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Configurazione › Organizzazione › Sedi e reparti (session 4i): every site card shows its departments,
// with "Aggiungi reparto" and a remove button for Managers and up (the server checks the role too).
//   GET    /api/departments?detail=1   [{name, warehouse_id, source: "department" | "sector"}]
//          (an older server answers plain names: they are shown as departments without a site)
//   POST   /api/departments            {name, warehouse_id}
//   DELETE /api/departments/:name
// Departments of no site (the ones created before 4i) and the sectors of Structure Monitor, which count
// as departments, are listed under "Reparti senza sede"; a sector is removed in Structure Monitor only.
// Names come from users and scanned data: always escaped.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const API = '/api/departments';
    const esc = value => escapeHTML(String(value === null || value === undefined ? '' : value));
    const args = list => esc(JSON.stringify(list));
    const state = { sites: [], departments: [], loaded: false, busy: false };

    const canManage = () => typeof window.canDo === 'function' && window.canDo('management');

    function toast(message, type) {
        if (typeof window.showToast === 'function') window.showToast(message, type || 'success', 4500);
    }

    // ------------------------------------------------------------------ site cards

    function siteCard(wh, activeSede) {
        const isCur = activeSede === String(wh.city || '').toLowerCase() || activeSede === String(wh.name || '').toLowerCase();
        const manage = canManage() ? `
                <button type="button" class="btn btn-sm" data-on-click="requestAdminAuthForWarehouse" data-args="${args(['edit', wh])}" title="${esc(t('settings.view.edit_site_admin_password'))}">${esc(t('settings.view.edit'))}</button>
                <button type="button" class="btn btn-sm btn-danger" data-on-click="requestAdminAuthForWarehouse" data-args="${args(['delete', wh])}" title="${esc(t('settings.view.delete_site_admin_password'))}">${esc(t('settings.view.delete'))}</button>` : '';
        return `
            <div class="warehouse-card cfg-site ${isCur ? 'active-hub' : ''}">
                <div class="warehouse-card-header">
                    <div>
                        <h4 class="warehouse-card-title">🏢 ${esc(wh.name)}</h4>
                        <span class="cfg-site-meta">📍 ${esc(t('settings.view.city'))}: <strong>${esc(wh.city)}</strong></span>
                    </div>
                    <span class="warehouse-badge">${esc(wh.code || String(wh.city || '').substring(0, 3).toUpperCase())}</span>
                </div>
                <div class="warehouse-meta">
                    <div>🏠 ${esc(wh.address || t('settings.view.standard_location'))}</div>
                    ${wh.notes ? `<div class="cfg-site-notes">📝 ${esc(wh.notes)}</div>` : ''}
                </div>
                <div class="cfg-site-depts" id="cfg-site-depts-${esc(wh.id)}" aria-live="polite">
                    <span class="cfg-muted">${esc(t('config.home.loading'))}</span>
                </div>
                <div class="warehouse-footer">
                    <button type="button" class="btn btn-sm" aria-pressed="${isCur}" data-on-click="selectWarehouseAndOpenMonitor" data-args="${args([String(wh.city ?? '')])}">
                        ${esc(isCur ? t('settings.view.active_site') : t('settings.view.filter_site'))}
                    </button>
                    ${manage}
                </div>
            </div>`;
    }

    function emptyHtml() {
        return `
            <div class="cfg-empty">
                <h4>${esc(t('settings.view.no_registered_warehouses_sites'))}</h4>
                <p>${esc(t('settings.view.add_first_territorial_site'))}</p>
                ${canManage() ? `<button type="button" class="btn btn-primary" data-on-click="openWarehouseModal">${esc(t('settings.view.create_first_site'))}</button>` : ''}
            </div>`;
    }

    // the cards of every site plus the block of departments without a site
    function gridHtml(warehouses) {
        state.sites = Array.isArray(warehouses) ? warehouses : [];
        const activeSede = String(window.activeSede || '').trim().toLowerCase();
        const cards = state.sites.length ? state.sites.map(wh => siteCard(wh, activeSede)).join('') : emptyHtml();
        return `
            <div class="warehouse-grid">${cards}</div>
            <div class="cfg-unassigned" id="cfg-site-depts-none" hidden></div>`;
    }

    // ------------------------------------------------------------------ departments

    function normalise(list) {
        if (!Array.isArray(list)) return [];
        return list.map(d => (typeof d === 'string'
            ? { name: d, warehouse_id: null, source: 'department' }
            : { name: String(d && d.name || ''), warehouse_id: d && d.warehouse_id !== undefined ? d.warehouse_id : null, source: d && d.source === 'sector' ? 'sector' : 'department' }))
            .filter(d => d.name);
    }

    function chip(d) {
        const fromStructure = d.source === 'sector';
        const remove = canManage() && !fromStructure
            ? `<button type="button" class="btn btn-icon btn-ghost btn-sm" aria-label="${esc(t('config.dept.remove_label', { name: d.name }))}" title="${esc(t('config.dept.remove_label', { name: d.name }))}"
                    data-on-click="Omnia.settings.sites.remove" data-args="${args([d.name])}">✕</button>` : '';
        return `<li class="cfg-dept${fromStructure ? ' cfg-dept-sector' : ''}"><span>${esc(d.name)}</span>${fromStructure ? `<small>${esc(t('config.dept.from_structure'))}</small>` : ''}${remove}</li>`;
    }

    function addForm(siteId) {
        if (!canManage()) return '';
        const key = siteId === null ? 'none' : String(siteId);
        return `
            <form class="cfg-dept-add" data-on-submit="Omnia.settings.sites.add" data-args="${args([siteId, '$event'])}" data-prevent="1">
                <input type="text" id="cfg-dept-new-${esc(key)}" class="cfg-input" maxlength="120" autocomplete="off" data-cfg-no-dirty="1"
                    placeholder="${esc(t('config.dept.add_placeholder'))}" aria-label="${esc(t('config.dept.add_placeholder'))}">
                <button type="submit" class="btn btn-sm" ${state.busy ? 'disabled' : ''}>${esc(t('config.dept.add'))}</button>
            </form>`;
    }

    function listHtml(items, emptyKey) {
        return items.length ? `<ul class="cfg-dept-list">${items.map(chip).join('')}</ul>` : `<p class="cfg-muted">${esc(t(emptyKey))}</p>`;
    }

    function paint() {
        const known = new Set(state.sites.map(s => String(s.id)));
        state.sites.forEach(site => {
            const el = document.getElementById('cfg-site-depts-' + site.id);
            if (!el) return;
            const mine = state.departments.filter(d => d.warehouse_id !== null && String(d.warehouse_id) === String(site.id));
            el.innerHTML = `<div class="cfg-dept-title">${esc(t('config.dept.title'))}</div>${listHtml(mine, 'config.dept.none')}${addForm(site.id)}`;
        });
        const free = state.departments.filter(d => d.warehouse_id === null || !known.has(String(d.warehouse_id)));
        const box = document.getElementById('cfg-site-depts-none');
        if (!box) return;
        box.hidden = !free.length && !(canManage() && !state.sites.length);
        box.innerHTML = `
            <h4>${esc(t('config.dept.unassigned_title'))}</h4>
            <p class="cfg-muted">${esc(t('config.dept.unassigned_hint'))}</p>
            ${listHtml(free, 'config.dept.none')}
            ${state.sites.length ? '' : addForm(null)}`;
    }

    async function load() {
        try {
            const res = await Omnia.api.get(API + '?detail=1', { withStatus: true });
            state.departments = res.ok ? normalise(res.data) : [];
        } catch (e) {
            console.debug('Departments: loading failed', e);
            state.departments = [];
        }
        state.loaded = true;
        paint();
    }

    // after a change: the list again, then what depends on it on the same page (the summary tile and
    // the department menu of the assignment rules)
    async function changed() {
        await load();
        if (Omnia.settings.status) Omnia.settings.status.refresh('org');
        if (typeof Omnia.settings.loadAssignmentRules === 'function' && document.getElementById('assignment-rules-section')) {
            Omnia.settings.loadAssignmentRules();
        }
    }

    async function add(siteId, event) {
        if (event && typeof event.preventDefault === 'function') event.preventDefault();
        if (!canManage() || state.busy) return;
        const input = document.getElementById('cfg-dept-new-' + (siteId === null ? 'none' : siteId));
        const name = input ? String(input.value || '').trim() : '';
        if (!name) {
            toast(t('config.dept.empty_name'), 'warning');
            return;
        }
        if (state.departments.some(d => d.name.toLowerCase() === name.toLowerCase())) {
            toast(t('config.dept.exists'), 'warning');
            return;
        }
        state.busy = true;
        try {
            const body = siteId === null ? { name } : { name, warehouse_id: Number(siteId) };
            const res = await Omnia.api.post(API, body, { withStatus: true });
            if (res.ok) toast(t('config.dept.added', { name }));
            else if (res.status !== 403) toast(t('config.dept.save_error'), 'error');
        } catch (e) {
            toast(t('config.dept.save_error'), 'error');
        }
        state.busy = false;
        await changed();
    }

    async function remove(name) {
        if (!canManage() || state.busy) return;
        const ok = await window.showConfirmDialog({
            title: t('config.dept.remove_title'),
            message: t('config.dept.remove_message', { name }),
            confirmText: t('config.dept.remove'),
            variant: 'danger'
        });
        if (!ok) return;
        state.busy = true;
        try {
            const res = await Omnia.api.delete(API + '/' + encodeURIComponent(name), undefined, { withStatus: true });
            if (res.ok) toast(t('config.dept.removed', { name }));
            else if (res.status !== 403) toast(t('config.dept.save_error'), 'error');
        } catch (e) {
            toast(t('config.dept.save_error'), 'error');
        }
        state.busy = false;
        await changed();
    }

    Omnia.settings = Omnia.settings || {};
    Omnia.settings.sites = { gridHtml, load, add, remove, state };
})(window);
