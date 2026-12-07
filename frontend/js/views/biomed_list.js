// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia hospital structure (session 19b B): the biomedical products as lists.
//  - Omnia.biomed.ui: shared helpers of the biomedical views (labels, badges, due dates)
//  - Omnia.biomed.list.render(container, {sector_id, room_id}): the products of a department or
//    room, for the Monitor Struttura (room_id null = the products of the department without a
//    room; room_id left out = the whole department)
//  - Omnia.biomed.list.mountInventory(slot): the "Biomedical" section of Inventario hardware
//    (fleet_inventory.js), with the manual / networked filter and the PDF report
//  - Omnia.biomed.calendar: maintenance as a separate, read-only source of the calendar grid
// GET /api/biomed/assets, GET /api/biomed/maintenance. Every product value is user text: escaped.
// A manual product (no network device) is never monitored: it shows "manual — not monitored",
// never online or offline.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';
    const Omnia = window.Omnia;
    Omnia.biomed = Omnia.biomed || {};

    // literal key tables (the unused-key check reads keys as written)
    const STATUS_KEYS = { active: 'biomed.status.active', maintenance: 'biomed.status.maintenance', retired: 'biomed.status.retired' };
    const KIND_FILTER_KEYS = { all: 'biomed.filter.all_kinds', manual: 'biomed.filter.manual', networked: 'biomed.filter.networked' };
    const DAY_MS = 86400000;
    const SOON_DAYS = 7;

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    function localDate(d) {
        return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
    }

    // Days from today to a YYYY-MM-DD date (negative: past), null without a date
    function daysUntil(date, today) {
        if (typeof date !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(date)) return null;
        const base = today || localDate(new Date());
        return Math.round((Date.parse(date + 'T00:00:00Z') - Date.parse(base + 'T00:00:00Z')) / DAY_MS);
    }

    // '' (later), 'soon' (within 7 days) or 'overdue'
    function dueState(date, today) {
        const days = daysUntil(date, today);
        if (days === null) return '';
        if (days < 0) return 'overdue';
        return days <= SOON_DAYS ? 'soon' : '';
    }

    function dueBadge(date) {
        if (!date) return '<span class="biomed-muted">—</span>';
        const state = dueState(date);
        const title = state === 'overdue' ? t('biomed.maint.overdue') : (state === 'soon' ? t('biomed.maint.soon') : '');
        return `<span class="biomed-due ${state ? 'biomed-due-' + state : ''}" title="${esc(title)}">${esc(date)}</span>`;
    }

    function statusBadge(status) {
        const key = STATUS_KEYS[status] || STATUS_KEYS.active;
        return `<span class="biomed-status biomed-status-${esc(STATUS_KEYS[status] ? status : 'active')}">${esc(t(key))}</span>`;
    }

    // A manual product never gets an online/offline state
    function networkCell(p) {
        if (p.kind !== 'networked') return `<span class="biomed-manual-badge">${esc(t('biomed.kind.manual'))}</span>`;
        if (!p.device) return `<span class="biomed-bad">${esc(t('biomed.device.missing'))}</span>`;
        const state = p.device.online ? t('biomed.device.online') : t('biomed.device.offline');
        return `<code>${esc(p.device.ip)}</code> <span class="biomed-net ${p.device.online ? 'biomed-net-on' : 'biomed-net-off'}">${esc(state)}</span>`;
    }

    function vulnCell(v) {
        if (!v || !Number(v.count)) return `<span class="biomed-muted">${esc(t('biomed.vuln_summary.none'))}</span>`;
        const parts = [esc(t('biomed.vuln_summary.count', { count: Number(v.count) }))];
        if (Number(v.kev) > 0) parts.push(`<span class="biomed-kev">${esc(t('biomed.vuln_summary.kev', { kev: Number(v.kev) }))}</span>`);
        if (Number(v.probable) > 0) parts.push(`<span class="biomed-muted">${esc(t('biomed.vuln_summary.probable', { probable: Number(v.probable) }))}</span>`);
        return parts.join(' · ');
    }

    function locationText(p) {
        const department = p.sector_name || t('biomed.no_department');
        const room = p.room_name || t('biomed.no_room');
        return `${department} / ${room}`;
    }

    function productCell(p) {
        const sub = [p.vendor, p.model].filter(v => typeof v === 'string' && v).join(' ');
        return `<button type="button" class="biomed-link" data-on-click="Omnia.biomed.card.open" data-args="${esc(JSON.stringify([p.id]))}">${esc(p.name)}</button>
            ${sub ? `<div class="biomed-muted">${esc(sub)}</div>` : ''}`;
    }

    function canEdit() {
        return typeof window.canDo === 'function' && window.canDo('management');
    }

    // The biomedical routes belong to the Monitor Struttura area: a user without it is not asked
    // (a refused request would show the "area not allowed" toast)
    function allowed() {
        return !(Omnia.access && typeof Omnia.access.canOpenView === 'function') || Omnia.access.canOpenView('monitor-struttura');
    }

    function toast(message, type) {
        if (typeof window.showToast === 'function') window.showToast(message, type || 'info');
    }

    Omnia.biomed.ui = { esc, localDate, daysUntil, dueState, dueBadge, statusBadge, networkCell, vulnCell, locationText, canEdit, allowed, toast, STATUS_KEYS };

    // ---------- list of a department / room (Monitor Struttura) ----------

    const mounted = [];

    function compactRow(p) {
        return `<li class="biomed-item ${p.kind === 'manual' ? 'biomed-item-manual' : ''}">
            ${productCell(p)}
            <span class="biomed-item-meta">${networkCell(p)} ${statusBadge(p.status)} ${dueBadge(p.next_maintenance)}</span>
        </li>`;
    }

    function query(opts) {
        const params = [];
        if (opts && opts.sector_id) params.push('sector_id=' + encodeURIComponent(opts.sector_id));
        // room_id null: the products of the department that have no room; left out (undefined): every room
        if (opts && opts.room_id !== undefined) {
            params.push('room_id=' + (opts.room_id ? encodeURIComponent(opts.room_id) : 'none'));
        }
        return params.length ? '?' + params.join('&') : '';
    }

    async function fetchItems(opts) {
        const data = await Omnia.api.get('/api/biomed/assets' + query(opts));
        return data && Array.isArray(data.items) ? data.items : [];
    }

    function compactHtml(items, opts) {
        const add = canEdit()
            ? `<button type="button" class="btn biomed-add" data-on-click="Omnia.biomed.card.openNew" data-args="${esc(JSON.stringify([{ sector_id: opts.sector_id || null, room_id: opts.room_id || null }]))}">＋ ${esc(t('biomed.add'))}</button>`
            : '';
        const list = items.length ? `<ul class="biomed-items">${items.map(compactRow).join('')}</ul>` : `<p class="biomed-muted">${esc(t('biomed.empty'))}</p>`;
        return `<div class="biomed-list">${list}${add}</div>`;
    }

    async function render(container, opts) {
        if (!container) return;
        const options = opts || {};
        if (!mounted.some(m => m.container === container)) mounted.push({ container, opts: options });
        else mounted.find(m => m.container === container).opts = options;
        container.innerHTML = `<p class="biomed-muted">${esc(t('loading'))}</p>`;
        try {
            container.innerHTML = compactHtml(await fetchItems(options), options);
        } catch (e) {
            console.debug('Biomedical products not loaded', e);
            container.innerHTML = `<p class="biomed-bad" role="alert">${esc(t('biomed.load_error'))}</p>`;
        }
    }

    // ---------- inventory section ----------

    const inv = { slot: null, items: null, error: false, kind: 'all', status: 'all', q: '' };

    function matches(p) {
        if (inv.kind !== 'all' && p.kind !== inv.kind) return false;
        if (inv.status !== 'all' && p.status !== inv.status) return false;
        if (!inv.q) return true;
        const hay = [p.name, p.vendor, p.model, p.serial, p.udi, p.emdn, p.sector_name, p.room_name, p.device && p.device.ip]
            .filter(Boolean).join(' ').toLowerCase();
        return hay.includes(inv.q.toLowerCase());
    }

    function inventoryRow(p) {
        return `<tr class="${p.kind === 'manual' ? 'biomed-row-manual' : ''} ${p.vuln && Number(p.vuln.kev) > 0 ? 'biomed-row-kev' : ''}">
            <td>${productCell(p)}</td>
            <td>${esc(locationText(p))}</td>
            <td>${networkCell(p)}</td>
            <td>${statusBadge(p.status)}</td>
            <td>${dueBadge(p.next_maintenance)}</td>
            <td>${vulnCell(p.vuln)}</td>
        </tr>`;
    }

    function inventoryTable() {
        if (inv.error) return `<p class="biomed-bad" role="alert">${esc(t('biomed.load_error'))}</p>`;
        if (!inv.items) return `<p class="biomed-muted">${esc(t('loading'))}</p>`;
        if (!inv.items.length) return `<p class="biomed-muted">${esc(t('biomed.empty'))}</p>`;
        const shown = inv.items.filter(matches);
        const manual = inv.items.filter(p => p.kind === 'manual').length;
        const head = ['biomed.col.name', 'biomed.col.location', 'biomed.col.network', 'biomed.col.status', 'biomed.col.maintenance', 'biomed.col.vulns']
            .map(k => `<th scope="col">${esc(t(k))}</th>`).join('');
        const body = shown.length ? shown.map(inventoryRow).join('') : `<tr><td colspan="6" class="biomed-muted">${esc(t('biomed.empty_filtered'))}</td></tr>`;
        return `<p class="biomed-muted">${esc(t('biomed.summary', { total: inv.items.length, manual }))}</p>
            <div class="biomed-table-wrap"><table class="biomed-table"><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table></div>`;
    }

    function options(table, selected) {
        return Object.keys(table).map(k => `<option value="${esc(k)}" ${k === selected ? 'selected' : ''}>${esc(t(table[k]))}</option>`).join('');
    }

    function toolbar() {
        const statuses = Object.assign({ all: 'biomed.filter.all_statuses' }, STATUS_KEYS);
        const add = canEdit() ? `<button type="button" class="btn btn-primary" data-on-click="Omnia.biomed.card.openNew" data-args="[{}]">＋ ${esc(t('biomed.add'))}</button>` : '';
        return `<div class="biomed-toolbar">
            <input type="text" id="biomed-inv-q" class="panel-search-input" autocomplete="off" maxlength="200" placeholder="${esc(t('biomed.search_placeholder'))}" value="${esc(inv.q)}" data-on-input="Omnia.biomed.list.setFilter" data-args='["q", "$value"]'>
            <select id="biomed-inv-kind" class="panel-select" aria-label="${esc(t('biomed.col.network'))}" data-on-change="Omnia.biomed.list.setFilter" data-args='["kind", "$value"]'>${options(KIND_FILTER_KEYS, inv.kind)}</select>
            <select id="biomed-inv-status" class="panel-select" aria-label="${esc(t('biomed.col.status'))}" data-on-change="Omnia.biomed.list.setFilter" data-args='["status", "$value"]'>${options(statuses, inv.status)}</select>
            <span class="biomed-toolbar-actions">
                ${add}
                <button type="button" class="btn" data-on-click="Omnia.biomed.list.downloadReport">${esc(t('biomed.report_pdf'))}</button>
                <button type="button" class="btn" data-on-click="Omnia.biomed.list.reloadInventory">${esc(t('biomed.refresh'))}</button>
            </span>
        </div>`;
    }

    function renderInventory() {
        if (!inv.slot) return;
        inv.slot.innerHTML = `
            <section class="workspace-panel biomed-section" aria-labelledby="biomed-section-title">
                <h2 id="biomed-section-title">🩺 ${esc(t('biomed.title'))}</h2>
                <p class="biomed-muted">${esc(t('biomed.subtitle'))}</p>
                <p class="medical-device-notice" role="note">${esc(t('biomed.not_medical_device'))}</p>
                ${toolbar()}
                <div id="biomed-inv-table" aria-live="polite">${inventoryTable()}</div>
            </section>`;
    }

    function refreshInventoryTable() {
        const table = inv.slot && inv.slot.querySelector('#biomed-inv-table');
        if (table) table.innerHTML = inventoryTable();
    }

    async function reloadInventory() {
        try {
            inv.items = await fetchItems({});
            inv.error = false;
        } catch (e) {
            console.debug('Biomedical inventory not loaded', e);
            inv.items = null;
            inv.error = true;
        }
        refreshInventoryTable();
        // the "Biomedical" choice of the hardware table reads the cards just loaded
        const type = typeof document !== 'undefined' ? document.getElementById('inv-type-filter') : null;
        if (type && type.value === 'biomed' && typeof window.filterInventoryTable === 'function') window.filterInventoryTable();
    }

    // Whether the inventory device with this ID has a biomedical card ("Biomedical" type filter)
    function isDevice(hardwareId) {
        return (inv.items || []).some(p => p.hardware_id !== null && String(p.hardware_id) === String(hardwareId));
    }

    function setFilter(name, value) {
        if (!['kind', 'status', 'q'].includes(name)) return;
        inv[name] = String(value || (name === 'q' ? '' : 'all')).slice(0, 200);
        refreshInventoryTable();
    }

    async function mountInventory(slot) {
        inv.slot = allowed() ? slot : null;
        inv.items = null;
        inv.error = false;
        if (!inv.slot) return;
        renderInventory();
        await reloadInventory();
    }

    // The PDF of every product in scope, or of one department (sectorId)
    async function downloadReport(sectorId) {
        const lang = String(window.currentLang || 'it').slice(0, 2).toLowerCase();
        const sector = Number(sectorId) > 0 ? '&sector_id=' + encodeURIComponent(Number(sectorId)) : '';
        try {
            const res = await Omnia.api.raw('/api/biomed/report/pdf?lang=' + encodeURIComponent(lang) + sector);
            if (!res.ok) throw new Error('HTTP ' + res.status);
            const url = URL.createObjectURL(await res.blob());
            const link = document.createElement('a');
            link.href = url;
            link.download = `biomed_inventory_${localDate(new Date())}.pdf`;
            document.body.appendChild(link);
            link.click();
            link.remove();
            setTimeout(() => URL.revokeObjectURL(url), 10000);
        } catch (e) {
            console.debug('Biomedical report not downloaded', e);
            toast(t('biomed.report_error'), 'error');
        }
    }

    // After a card is saved or deleted: every list on screen, the inventory and the calendar
    function changed() {
        for (let i = mounted.length - 1; i >= 0; i--) {
            const m = mounted[i];
            if (m.container.isConnected === false) mounted.splice(i, 1);
            else render(m.container, m.opts);
        }
        if (inv.slot && inv.slot.isConnected !== false) reloadInventory();
        if (Omnia.calendar && typeof Omnia.calendar.refreshData === 'function' && typeof document !== 'undefined' && document.getElementById('calendar-grid-container')) {
            Omnia.calendar.refreshData();
        }
    }

    Omnia.biomed.list = { render, mountInventory, reloadInventory, setFilter, isDevice, downloadReport, changed };

    // ---------- calendar source (read only) ----------

    const cal = { byDate: {} };

    function shift(date, days) {
        return localDate(new Date(date.getFullYear(), date.getMonth(), date.getDate() + days));
    }

    // The month shown plus the days of the neighbouring months the grid shows
    async function load(year, month) {
        cal.byDate = {};
        if (!allowed()) return;
        const from = shift(new Date(year, month - 1, 1), -7);
        const to = shift(new Date(year, month, 0), 14);
        try {
            const data = await Omnia.api.get(`/api/biomed/maintenance?from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}`, { orNull: true });
            (data && Array.isArray(data.items) ? data.items : []).forEach(m => {
                (cal.byDate[m.due_date] = cal.byDate[m.due_date] || []).push(m);
            });
        } catch (e) {
            console.debug('Biomedical maintenance not loaded for the calendar', e);
        }
    }

    const MAINT_KEYS = {
        preventive: 'biomed.maint.kind.preventive', corrective: 'biomed.maint.kind.corrective',
        safety_check: 'biomed.maint.kind.safety_check', calibration: 'biomed.maint.kind.calibration'
    };

    function badges(dateStr) {
        return (cal.byDate[dateStr] || []).map(m => {
            const state = m.done_at ? 'done' : dueState(m.due_date);
            const title = t('biomed.calendar.title', { kind: t(MAINT_KEYS[m.kind] || MAINT_KEYS.preventive), name: String(m.name || '') });
            return `<div class="cal-badge biomed-cal-badge ${state ? 'biomed-cal-' + state : ''}" title="${esc(title)}"
                 data-on-click="Omnia.biomed.card.open" data-stop="1" data-args="${esc(JSON.stringify([m.biomed_id]))}">
                <span>[${esc(t('biomed.calendar.badge'))}]</span> <span>${esc(m.name)}</span>
            </div>`;
        }).join('');
    }

    Omnia.biomed.calendar = { load, badges, MAINT_KEYS };
})(window);
