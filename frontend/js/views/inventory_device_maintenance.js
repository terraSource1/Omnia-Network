// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Device detail of the hardware inventory (session 20x C): the device's window gets its tabs,
// "Details" (the edit form of views/fleet_inventory_modals.js, Management level),
// "Technical card" (views/asset_profile_card.js, session 20y E) and
// "Maintenance" (Operational level and the `manutenzione` area, as the maintenance page): the next
// due item, every open due item with "Record the check", the automatic signals, the history of
// checks and "Record a check". The check form is the maintenance one
// (views/fleet_maintenance_modals.js); once saved, this window opens again on its maintenance tab.
// A user who may not edit gets the same window read only: the device's facts, the technical card
// (read only) and the maintenance tab.
// Device names, addresses, notes and operators come from scans and users: escaped.
// Paths and shapes: views/maintenance_api.js.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const A = () => Omnia.maintenance.api;
    // the open device and what its maintenance tab shows
    const state = { mac: '', key: '', name: '', area: '', status: 'idle', code: '', due: [], signals: [], checks: [] };

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    function canMaintenance() {
        const area = !(Omnia.access && typeof Omnia.access.canOpenView === 'function') || Omnia.access.canOpenView('manutenzione');
        return area && typeof window.canDo === 'function' && window.canDo('operational') && !!(Omnia.maintenance && Omnia.maintenance.api);
    }

    function canEdit() {
        return typeof window.canDo === 'function' && window.canDo('management') && typeof window.openEditHardwareModal === 'function';
    }

    /// The maintenance key of an inventory device: `it:` and its MAC in upper case with colons.
    function keyOf(mac) {
        return 'it:' + String(mac || '').trim().toUpperCase().replace(/-/g, ':');
    }

    function deviceOf(mac) {
        return (window.__inventoryAssets || []).find(d => d.MAC_Address === mac) || null;
    }

    function remember(mac, dev) {
        Object.assign(state, { mac: String(mac || ''), key: keyOf(mac), name: dev ? String(dev.Nome || '') : String(mac || ''), area: dev ? String(dev.Reparto || '') : '' });
    }

    function hasCard() {
        return !!(Omnia.assetProfile && Omnia.assetProfile.card);
    }

    const TAB_KEYS = { details: 'inventory.device.tab.details', card: 'inventory.device.tab.card', maintenance: 'inventory.device.tab.maintenance' };
    // the panes of each tab: the edit form (or the facts of the read-only window), the card, the maintenance
    const PANES = { details: ['edit-hw-form', 'inv-dev-facts'], card: ['inv-dev-card'], maintenance: ['inv-dev-maint'] };

    /// The tabs of the device window for this user, in order.
    function tabsFor() {
        return ['details', hasCard() ? 'card' : '', canMaintenance() ? 'maintenance' : ''].filter(Boolean);
    }

    function tabBar(tabs) {
        return `<div class="mnt-tabs" role="tablist" id="inv-dev-tabs" aria-label="${esc(t('inventory.device.tabs_label'))}">${tabs.map(tab =>
            `<button type="button" class="mnt-tab${tab === 'details' ? ' active' : ''}" role="tab" id="inv-dev-tab-${esc(tab)}" aria-selected="${tab === 'details'}"
                data-on-click="Omnia.inventory.deviceTabs.show" data-args="${esc(JSON.stringify([tab]))}">${esc(t(TAB_KEYS[tab]))}</button>`).join('')}
        </div>`;
    }

    function panes(tabs) {
        return (tabs.includes('card') ? '<div id="inv-dev-card" class="inv-dev-card" role="tabpanel" aria-labelledby="inv-dev-tab-card" hidden></div>' : '')
            + (tabs.includes('maintenance') ? '<div id="inv-dev-maint" class="inv-dev-maint" role="tabpanel" aria-labelledby="inv-dev-tab-maintenance" hidden></div>' : '');
    }

    /// Adds the tabs to the edit window just drawn for `dev` (no tab bar when "Details" is the only one).
    function attach(dev) {
        const form = document.getElementById('edit-hw-form');
        if (!form || !dev) return;
        remember(dev.MAC_Address, dev);
        state.status = 'idle';
        const tabs = tabsFor();
        if (tabs.length < 2) return;
        form.insertAdjacentHTML('beforebegin', tabBar(tabs));
        form.insertAdjacentHTML('afterend', panes(tabs));
    }

    function selectTab(tab) {
        for (const name of Object.keys(PANES)) {
            const button = document.getElementById('inv-dev-tab-' + name);
            if (button) {
                button.classList.toggle('active', name === tab);
                button.setAttribute('aria-selected', String(name === tab));
            }
            for (const id of PANES[name]) {
                const pane = document.getElementById(id);
                if (pane) pane.hidden = name !== tab;
            }
        }
    }

    function show(tab) {
        const shown = PANES[tab] ? tab : 'details';
        selectTab(shown);
        if (shown === 'maintenance') return load();
        if (shown === 'card' && hasCard()) return Omnia.assetProfile.card.load(deviceOf(state.mac));
        return undefined;
    }

    // ---- the maintenance tab ------------------------------------------------------------------------
    function nextDue() {
        const next = state.due[0];
        if (!next) return `<p class="mnt-muted" id="inv-dev-next-due">${esc(t('maintenance.panel.no_due'))}</p>`;
        return `<p id="inv-dev-next-due"><strong>${esc(t('inventory.device.next_due'))}</strong>
            <span class="mnt-due mnt-due-${esc(next.state)}">${esc(A().label(A().DUE_KEYS, next.state))}</span>
            ${esc(A().label(A().PLAN_KIND_KEYS, next.planKind))} · ${esc(A().when(next.dueDate, true))}</p>`;
    }

    function dueList() {
        if (!state.due.length) return '';
        return `<h3>${esc(t('maintenance.panel.due'))}</h3><ul class="mnt-list" id="inv-dev-due">${state.due.map(d => `<li>
            <span class="mnt-due mnt-due-${esc(d.state)}">${esc(A().label(A().DUE_KEYS, d.state))}</span>
            ${esc(A().label(A().PLAN_KIND_KEYS, d.planKind))} · ${esc(A().when(d.dueDate, true))}
            <button type="button" class="panel-btn" data-on-click="Omnia.inventory.deviceTabs.recordDue" data-args="${esc(JSON.stringify([d.id]))}">${esc(t('maintenance.panel.record_for_due'))}</button></li>`).join('')}</ul>`;
    }

    function signalList() {
        if (!state.signals.length) return `<h3>${esc(t('maintenance.panel.signals'))}</h3><p class="mnt-muted">${esc(t('maintenance.panel.no_signals'))}</p>`;
        return `<h3>${esc(t('maintenance.panel.signals'))}</h3><ul class="mnt-list" id="inv-dev-signals">${state.signals.map(s => `<li>
            <span class="mnt-sev mnt-sev-${esc(A().SEVERITY_KEYS[s.severity] ? s.severity : 'info')}">${esc(A().label(A().SEVERITY_KEYS, s.severity))}</span>
            ${esc(A().label(A().SIGNAL_KEYS, s.code))}</li>`).join('')}</ul>`;
    }

    function history() {
        const head = `<h3>${esc(t('maintenance.panel.history'))}</h3>`;
        if (!state.checks.length) return `${head}<p class="mnt-muted" id="inv-dev-history-empty">${esc(t('maintenance.panel.no_checks'))}</p>`;
        return `${head}<div class="mnt-table-wrap"><table class="tech-table" id="inv-dev-history"><thead><tr>
            <th scope="col">${esc(t('maintenance.check.date'))}</th><th scope="col">${esc(t('maintenance.check.state'))}</th>
            <th scope="col">${esc(t('maintenance.check.score'))}</th><th scope="col">${esc(t('maintenance.check.operator'))}</th>
            <th scope="col">${esc(t('maintenance.check.notes'))}</th></tr></thead><tbody>${state.checks.map(c => `<tr>
                <td>${esc(A().when(c.checkedOn, true))}</td>
                <td><span class="mnt-state mnt-state-${esc(c.state)}">${esc(A().label(A().STATE_KEYS, c.state))}</span>${c.planKind ? `<br><small>${esc(A().label(A().PLAN_KIND_KEYS, c.planKind))}</small>` : ''}</td>
                <td>${c.score === null ? '—' : esc(t('maintenance.check.score_value', { score: c.score }))}</td>
                <td>${esc(c.operator || t('maintenance.check.operator_none'))}</td>
                <td>${esc(c.notes)}</td></tr>`).join('')}</tbody></table></div>`;
    }

    function paneHtml() {
        if (state.status === 'loading') return `<p>${esc(t('maintenance.loading'))}</p>`;
        if (state.status !== 'ok') return `<p class="mnt-bad" role="alert">${esc(A().refusalText(state.code))}</p>`;
        return `<div class="mnt-actions">
                <button type="button" class="panel-btn primary" data-on-click="Omnia.inventory.deviceTabs.addEntry">${esc(t('maintenance.record_check'))}</button>
                <button type="button" class="panel-btn" data-on-click="Omnia.inventory.deviceTabs.openInMaintenance">${esc(t('inventory.device.open_in_maintenance'))} ↗</button>
            </div>
            ${nextDue()}${dueList()}${signalList()}${history()}`;
    }

    function draw() {
        const pane = document.getElementById('inv-dev-maint');
        if (pane) pane.innerHTML = paneHtml();
    }

    async function load() {
        if (!state.key || !canMaintenance()) return;
        const asked = state.key;
        state.status = 'loading';
        draw();
        const [due, signals, checks] = await Promise.all([A().loadDue({ key: asked }), A().loadSignals(asked), A().loadChecks({ key: asked })]);
        if (state.key !== asked) return; // another device was opened meanwhile
        const failed = [due, signals, checks].find(r => !r.ok);
        state.status = failed ? 'error' : 'ok';
        state.code = failed ? failed.code : '';
        state.due = due.items.filter(d => d.key === asked && A().DUE_KEYS[d.state]).sort((a, b) => a.dueDate.localeCompare(b.dueDate));
        state.signals = signals.items.filter(s => s.key === asked);
        state.checks = checks.items;
        draw();
    }

    // ---- opening the window -------------------------------------------------------------------------
    function readOnlyWindow(dev) {
        const area = document.getElementById('modal-content-area');
        const overlay = document.getElementById('modal-overlay');
        if (!area || !overlay) return;
        const facts = [
            [t('fleet.inventory.table.col_type'), dev ? (typeof window.locDeviceType === 'function' ? window.locDeviceType(dev.Tipo_Dispositivo) : dev.Tipo_Dispositivo) : ''],
            [t('fleet.inventory.table.col_department'), state.area], [t('fleet.inventory.table.col_ip'), dev ? dev.IP_Address : ''],
            [t('fleet.inventory.table.col_mac'), state.mac]
        ].filter(([, v]) => v);
        const tabs = tabsFor();
        const many = tabs.length > 1;
        area.innerHTML = `<div class="mnt-panel" id="inv-dev-window">
            <div class="mnt-panel-head"><h2>${esc(state.name)}</h2>
                <button type="button" class="panel-btn" data-on-click="closeModal" aria-label="${esc(t('maintenance.close'))}">✕</button></div>
            ${many ? tabBar(tabs) : ''}
            <dl class="mnt-facts" id="inv-dev-facts"${many ? ' role="tabpanel" aria-labelledby="inv-dev-tab-details"' : ''}>${facts.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join('')}</dl>
            ${many ? panes(tabs) : ''}
        </div>`;
        overlay.style.display = 'flex';
    }

    /// The device's window: the edit window with its tabs for Management, read only otherwise;
    /// `tab` ('card' | 'maintenance') opens it on that tab.
    async function open(mac, tab) {
        const dev = deviceOf(mac);
        const wanted = tab === 'maintenance' || tab === 'card' ? tab : '';
        if (canEdit()) {
            await window.openEditHardwareModal(mac);
            if (state.mac === String(mac) && wanted) await show(wanted);
            return;
        }
        remember(mac, dev);
        readOnlyWindow(dev);
        if (wanted && tabsFor().includes(wanted)) await show(wanted);
        else await load();
    }

    function afterSave() {
        return open(state.mac, 'maintenance');
    }

    function addEntry() {
        Omnia.maintenance.panel.openCheckForm(state.key, { name: state.name, area: state.area, after: afterSave });
    }

    function recordDue(id) {
        const due = state.due.find(d => d.id === Number(id));
        if (due) Omnia.maintenance.panel.openCheckForm(state.key, { name: state.name, area: state.area, due, after: afterSave });
    }

    /// The maintenance tab of the inventory page, on this device's panel (edit and delete of checks).
    async function openInMaintenance() {
        const key = state.key;
        if (typeof window.closeModal === 'function') window.closeModal();
        if (typeof window.loadView !== 'function') return;
        await window.loadView('manutenzione', t('inventory.tab.maintenance'));
        if (Omnia.maintenance.panel && typeof Omnia.maintenance.panel.open === 'function') await Omnia.maintenance.panel.open(key);
    }

    Omnia.inventory = Omnia.inventory || {};
    Omnia.inventory.deviceTabs = { state, keyOf, tabsFor, attach, show, load, open, addEntry, recordDue, openInMaintenance };
})(window);
