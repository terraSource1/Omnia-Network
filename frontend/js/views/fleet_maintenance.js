// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Automatic maintenance (session 20a-man): every registered device from every source (IT inventory,
// IoT, SNMP, SSH servers, Windows servers, PCs with the agent, biomedical, OT) with its automatic
// signals and next due item, honest indicators on top (no default scores: with no data the page
// says so) and the "Plans" tab for Administrators (views/maintenance_plans.js). A row opens the
// device panel (views/fleet_maintenance_modals.js). Paths and shapes: views/maintenance_api.js.
// Device names, addresses and areas come from scans: escaped.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const A = () => Omnia.maintenance.api;
    const STATE_FILTER_KEYS = {
        overdue: 'maintenance.filter.state_overdue', due_soon: 'maintenance.filter.state_due_soon',
        signals: 'maintenance.filter.state_signals', nothing_due: 'maintenance.filter.state_nothing_due'
    };
    const COLUMN_KEYS = ['maintenance.col.device', 'maintenance.col.kind', 'maintenance.col.category', 'maintenance.col.area',
        'maintenance.col.signals', 'maintenance.col.next_due', 'maintenance.col.last_seen'];
    const CSV_KEYS = ['maintenance.csv.device', 'maintenance.csv.address', 'maintenance.csv.kind', 'maintenance.csv.category',
        'maintenance.csv.area', 'maintenance.csv.signals', 'maintenance.csv.next_due', 'maintenance.csv.due_state'];
    const SEVERITY_ORDER = ['critical', 'warning', 'info'];

    const state = {
        content: null, tab: 'devices', status: 'loading', code: '',
        assets: [], total: null, signals: new Map(), due: new Map(), dueItems: [],
        indicators: { overdue: null, dueSoon: null, signals: null, checks: null },
        plansKnown: false, planCount: 0,
        filters: { kind: '', category: '', state: '', q: '' }
    };

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    function canRead() {
        return typeof window.canDo === 'function' && window.canDo('operational');
    }

    function isAdmin() {
        return typeof window.canDo === 'function' && window.canDo('admin');
    }

    function byKey(items) {
        const map = new Map();
        for (const item of items) {
            if (!map.has(item.key)) map.set(item.key, []);
            map.get(item.key).push(item);
        }
        return map;
    }

    /// The device's due items that are still open, the nearest first.
    function openDue(key) {
        return (state.due.get(key) || []).filter(d => A().DUE_KEYS[d.state]).sort((a, b) => a.dueDate.localeCompare(b.dueDate));
    }

    function worstSeverity(signals) {
        return SEVERITY_ORDER.find(s => signals.some(x => x.severity === s)) || 'info';
    }

    function matchesState(a) {
        const due = openDue(a.key);
        switch (state.filters.state) {
        case 'overdue': return due.some(d => d.state === 'overdue');
        case 'due_soon': return due.some(d => d.state === 'due_soon');
        case 'signals': return (state.signals.get(a.key) || []).length > 0;
        case 'nothing_due': return due.length === 0;
        default: return true;
        }
    }

    function visibleAssets() {
        return state.assets.filter(matchesState);
    }

    // ---- pieces -----------------------------------------------------------------------------------
    function indicator(labelKey, value, hintKey, tone) {
        const hint = value === null ? t('maintenance.kpi.unknown') : t(hintKey);
        return `<div class="workspace-panel mnt-kpi mnt-kpi-${esc(tone)}">
            <div class="mnt-kpi-label">${esc(t(labelKey))}</div>
            <div class="mnt-kpi-value">${esc(value === null ? '—' : value)}</div>
            <div class="mnt-kpi-hint">${esc(hint)}</div>
        </div>`;
    }

    function indicators() {
        const i = state.indicators;
        return `<div class="mnt-kpis" id="mnt-kpis">
            ${indicator('maintenance.kpi.overdue', i.overdue, 'maintenance.kpi.overdue_hint', 'bad')}
            ${indicator('maintenance.kpi.due_soon', i.dueSoon, 'maintenance.kpi.due_soon_hint', 'warn')}
            ${indicator('maintenance.kpi.signals', i.signals, 'maintenance.kpi.signals_hint', 'info')}
            ${indicator('maintenance.kpi.checks_month', i.checks, 'maintenance.kpi.checks_month_hint', 'ok')}
        </div>`;
    }

    /// What is missing, said plainly: no device yet, no plan yet.
    function notices() {
        const out = [];
        const filtered = state.filters.kind || state.filters.category || state.filters.q;
        if (state.status === 'ok' && !state.assets.length && !filtered) {
            out.push(`<p class="mnt-notice" id="mnt-no-devices">${esc(t('maintenance.empty.no_devices'))}</p>`);
        }
        if (state.plansKnown && state.planCount === 0) {
            out.push(`<p class="mnt-notice" id="mnt-no-plans">${esc(t('maintenance.empty.no_plans'))}
                <button type="button" class="panel-btn" data-requires="admin" data-on-click="Omnia.maintenance.page.showTab" data-args='["plans"]'>${esc(t('maintenance.plans.show_suggested'))}</button></p>`);
        } else if (!state.plansKnown && !state.dueItems.length && state.status === 'ok') {
            out.push(`<p class="mnt-notice" id="mnt-no-plans">${esc(t('maintenance.empty.no_due_items'))}</p>`);
        }
        return out.join('');
    }

    function options(table, selected, allKey) {
        const all = `<option value="">${esc(t(allKey))}</option>`;
        return all + Object.keys(table).map(code =>
            `<option value="${esc(code)}"${code === selected ? ' selected' : ''}>${esc(t(table[code]))}</option>`).join('');
    }

    function filters() {
        const f = state.filters;
        return `<form class="workspace-panel mnt-filters" data-on-submit="Omnia.maintenance.page.applyFilters" data-prevent="1">
            <input type="search" id="mnt-filter-q" class="panel-search-input" value="${esc(f.q)}" placeholder="${esc(t('maintenance.filter.search'))}" aria-label="${esc(t('maintenance.filter.search'))}" data-on-change="Omnia.maintenance.page.applyFilters">
            <select id="mnt-filter-kind" class="panel-select" aria-label="${esc(t('maintenance.col.kind'))}" data-on-change="Omnia.maintenance.page.applyFilters">${options(A().KIND_KEYS, f.kind, 'maintenance.filter.all_kinds')}</select>
            <select id="mnt-filter-category" class="panel-select" aria-label="${esc(t('maintenance.col.category'))}" data-on-change="Omnia.maintenance.page.applyFilters">${options(A().CATEGORY_KEYS, f.category, 'maintenance.filter.all_categories')}</select>
            <select id="mnt-filter-state" class="panel-select" aria-label="${esc(t('maintenance.filter.state'))}" data-on-change="Omnia.maintenance.page.applyFilters">${options(STATE_FILTER_KEYS, f.state, 'maintenance.filter.all_states')}</select>
        </form>`;
    }

    function signalCell(a) {
        const signals = state.signals.get(a.key) || [];
        if (!signals.length) return '<span class="mnt-muted">—</span>';
        const titles = signals.map(s => A().label(A().SIGNAL_KEYS, s.code)).join(', ');
        return `<span class="mnt-sev mnt-sev-${esc(worstSeverity(signals))}" title="${esc(titles)}">${esc(signals.length)}</span>`;
    }

    function dueCell(a) {
        const next = openDue(a.key)[0];
        if (!next) return '<span class="mnt-muted">—</span>';
        return `<span class="mnt-due mnt-due-${esc(next.state)}">${esc(A().label(A().DUE_KEYS, next.state))}</span>
            <br><small>${esc(A().when(next.dueDate, true))} · ${esc(A().label(A().PLAN_KIND_KEYS, next.planKind))}</small>`;
    }

    function seenCell(a) {
        const dot = a.online === true ? 'mnt-online' : (a.online === false ? 'mnt-offline' : 'mnt-unknown');
        return `<span class="mnt-dot ${dot}" aria-hidden="true"></span> ${esc(A().when(a.lastSeen))}`;
    }

    function row(a) {
        const pageButton = A().DEVICE_PAGES[a.kind]
            ? `<button type="button" class="panel-btn" data-on-click="Omnia.maintenance.page.openDevicePage" data-args="${esc(JSON.stringify([a.kind]))}" title="${esc(t('maintenance.open_device_page'))}" aria-label="${esc(t('maintenance.open_device_page'))}">↗</button>` : '';
        const sub = [a.address, [a.vendor, a.model].filter(Boolean).join(' ')].filter(Boolean).join(' · ');
        return `<tr data-key="${esc(a.key)}">
            <td><button type="button" class="mnt-link" data-on-click="Omnia.maintenance.panel.open" data-args="${esc(JSON.stringify([a.key]))}">${esc(a.name || a.address || a.key)}</button>
                ${sub ? `<br><small class="mnt-muted">${esc(sub)}</small>` : ''}</td>
            <td>${esc(A().label(A().KIND_KEYS, a.kind))}</td>
            <td>${esc(A().label(A().CATEGORY_KEYS, a.category))}</td>
            <td>${esc(a.area || '—')}</td>
            <td>${signalCell(a)}</td>
            <td>${dueCell(a)}</td>
            <td>${seenCell(a)}</td>
            <td class="mnt-right">${pageButton}</td>
        </tr>`;
    }

    function table() {
        if (state.status === 'forbidden') return `<p class="mnt-muted">🔒 ${esc(t('maintenance.no_access'))}</p>`;
        if (state.status === 'loading') return `<p>${esc(t('maintenance.loading'))}</p>`;
        if (state.status !== 'ok') return `<p class="mnt-bad" role="alert">${esc(A().refusalText(state.code))}</p>`;
        const shown = visibleAssets();
        if (!shown.length) return `<p class="mnt-muted" id="mnt-table-empty">${esc(t(state.assets.length ? 'maintenance.table.no_match' : 'maintenance.table.empty'))}</p>`;
        const more = state.total !== null && state.total > state.assets.length
            ? `<p class="mnt-muted">${esc(t('maintenance.table.more', { shown: state.assets.length, total: state.total }))}</p>` : '';
        return `${more}<div class="mnt-table-wrap"><table class="tech-table" id="mnt-assets-table"><thead><tr>
            ${COLUMN_KEYS.map(k => `<th scope="col">${esc(t(k))}</th>`).join('')}<th scope="col" class="mnt-right">${esc(t('maintenance.col.page'))}</th>
            </tr></thead><tbody>${shown.map(a => row(a)).join('')}</tbody></table></div>`;
    }

    function tabs() {
        return `<div class="mnt-tabs" role="tablist">
            <button type="button" class="mnt-tab${state.tab === 'devices' ? ' active' : ''}" role="tab" aria-selected="${state.tab === 'devices'}" data-on-click="Omnia.maintenance.page.showTab" data-args='["devices"]'>${esc(t('maintenance.tab.devices'))}</button>
            <button type="button" class="mnt-tab${state.tab === 'plans' ? ' active' : ''}" role="tab" aria-selected="${state.tab === 'plans'}" data-requires="admin" data-on-click="Omnia.maintenance.page.showTab" data-args='["plans"]'>${esc(t('maintenance.tab.plans'))}</button>
        </div>`;
    }

    function shell() {
        return `<div class="mnt-page">
            <div class="mnt-head">
                <div>
                    <h1>${esc(t('maintenance.title'))}</h1>
                    <p class="mnt-muted">${esc(t('maintenance.subtitle'))}</p>
                </div>
                <div class="mnt-actions">
                    <button type="button" class="panel-btn primary" data-requires="operational" data-on-click="Omnia.maintenance.panel.openCheckForm">${esc(t('maintenance.record_check'))}</button>
                    <button type="button" class="panel-btn" data-on-click="Omnia.maintenance.page.exportCsv">${esc(t('maintenance.export_csv'))}</button>
                    <button type="button" class="panel-btn" data-on-click="Omnia.maintenance.page.refresh" title="${esc(t('maintenance.refresh'))}" aria-label="${esc(t('maintenance.refresh'))}">${Omnia.icons.get('refresh', 14)}</button>
                </div>
            </div>
            ${tabs()}
            <div id="mnt-tab-body"></div>
        </div>`;
    }

    function render() {
        const body = state.content && state.content.querySelector('#mnt-tab-body');
        if (!body) return undefined;
        if (state.tab === 'plans' && Omnia.maintenance.plans) return Omnia.maintenance.plans.mount(body);
        body.innerHTML = `${indicators()}${notices()}${filters()}<div class="workspace-panel" id="mnt-table-slot">${table()}</div>`;
        return undefined;
    }

    function renderTable() {
        const slot = state.content && state.content.querySelector('#mnt-table-slot');
        if (slot) slot.innerHTML = table();
    }

    // ---- data -------------------------------------------------------------------------------------
    async function loadAssets() {
        const { kind, category, q } = state.filters;
        const res = await A().loadAssets({ kind, category, q });
        state.status = res.ok ? 'ok' : (res.status === 403 ? 'forbidden' : 'error');
        state.code = res.code;
        state.assets = res.items;
        state.total = res.total;
    }

    /// The server's count of open items in a state (all of them, not only the listed page).
    function dueCount(due, dueState) {
        const n = due.counts ? A().num(due.counts[dueState]) : null;
        return n !== null ? n : due.items.filter(d => d.state === dueState).length;
    }

    async function load() {
        if (!state.content) return;
        if (!canRead()) {
            state.status = 'forbidden';
            render();
            return;
        }
        state.status = 'loading';
        render();
        const monthStart = A().today().slice(0, 8) + '01';
        const [, signals, summary, due, checks, plans] = await Promise.all([
            loadAssets(), A().loadSignals(), A().loadSignalSummary(), A().loadDue(),
            A().loadChecks({ from: monthStart, limit: 1 }), isAdmin() ? A().loadPlans() : Promise.resolve(null)
        ]);
        state.signals = byKey(signals.ok ? signals.items : []);
        state.dueItems = due.ok ? due.items : [];
        state.due = byKey(state.dueItems);
        state.indicators = {
            overdue: due.ok ? dueCount(due, 'overdue') : null,
            dueSoon: due.ok ? dueCount(due, 'due_soon') : null,
            signals: summary.ok ? summary.total : (signals.ok ? signals.items.length : null),
            checks: checks.ok ? (checks.total !== null ? checks.total : checks.items.length) : null
        };
        state.plansKnown = !!(plans && plans.ok);
        state.planCount = state.plansKnown ? plans.items.length : 0;
        render();
    }

    async function applyFilters() {
        const val = id => { const el = state.content && state.content.querySelector('#' + id); return el ? String(el.value || '').trim() : ''; };
        const next = { kind: val('mnt-filter-kind'), category: val('mnt-filter-category'), state: val('mnt-filter-state'), q: val('mnt-filter-q') };
        const serverSide = next.kind !== state.filters.kind || next.category !== state.filters.category || next.q !== state.filters.q;
        state.filters = next;
        if (serverSide) await loadAssets();
        renderTable();
    }

    function showTab(tab) {
        if (!state.content) return undefined;
        state.tab = tab === 'plans' && isAdmin() ? 'plans' : 'devices';
        state.content.innerHTML = shell();
        return state.tab === 'devices' ? load() : render();
    }

    /// Reloads what the open tab shows (devices and indicators, or the plans).
    function refresh() {
        return showTab(state.tab);
    }

    function openDevicePage(kind) {
        const page = A().DEVICE_PAGES[kind];
        if (page && typeof window.loadView === 'function') window.loadView(page[0], t(page[1]));
    }

    function exportCsv() {
        const shown = visibleAssets();
        if (!shown.length) {
            if (typeof window.showToast === 'function') window.showToast(t('maintenance.export_empty'), 'info');
            return;
        }
        const lines = [CSV_KEYS.map(k => csvCell(t(k))).join(';')];
        for (const a of shown) {
            const next = openDue(a.key)[0];
            lines.push([a.name, a.address, A().label(A().KIND_KEYS, a.kind), A().label(A().CATEGORY_KEYS, a.category), a.area,
                (state.signals.get(a.key) || []).length, next ? next.dueDate : '', next ? A().label(A().DUE_KEYS, next.state) : ''].map(csvCell).join(';'));
        }
        const blob = new Blob(['﻿' + lines.join('\n') + '\n'], { type: 'text/csv;charset=utf-8;' });
        const link = document.createElement('a');
        link.href = URL.createObjectURL(blob);
        link.download = `maintenance_${A().today()}.csv`;
        document.body.appendChild(link);
        link.click();
        document.body.removeChild(link);
    }

    async function renderMaintenanceView(content) {
        content = content || (typeof getAppContentArea === 'function' ? getAppContentArea() : null);
        if (!content) return;
        state.content = content;
        state.filters = { kind: '', category: '', state: '', q: '' };
        state.tab = 'devices';
        content.innerHTML = shell();
        await load();
    }

    Omnia.maintenance = Omnia.maintenance || {};
    Omnia.maintenance.page = { state, load, refresh, applyFilters, showTab, openDevicePage, exportCsv, openDue, render: renderMaintenanceView };
    window.renderManutenzioneOperativaView = renderMaintenanceView;
    window.renderMaintenanceView = renderMaintenanceView;
})(window);
