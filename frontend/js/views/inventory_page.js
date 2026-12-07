// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Hardware inventory page (session 20x C): the one place for every saved device, with two tabs.
//  - "Devices": the inventory table, the biomedical and IoT sections (views/fleet_inventory.js)
//    and a line with the devices saved on other pages (SNMP, servers, PCs, OT), each with a
//    button to its page, where it is edited and deleted.
//  - "Maintenance": the maintenance overview that used to be its own menu entry
//    (views/fleet_maintenance.js). Each tab is its own view: `inventario-hardware` and
//    `manutenzione` (the old maintenance links, calendar badges, shortcuts and saved sessions
//    keep working and open this tab), so history, toolbar and reload follow the tab.
//  - Access as before: the maintenance tab only for the `manutenzione` area at Operational level
//    and above, the devices tab only for the `inventario-hardware` area. A user with one of the
//    two sees that tab alone, with no tab bar.
// Counts come from the server; kind labels are fixed locale texts; nothing scanned is inserted.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const VIEWS = { devices: 'inventario-hardware', maintenance: 'manutenzione' };
    // the kinds kept on their own page, with the page that edits and deletes them
    const OTHER_KINDS = ['snmp', 'ssh', 'winrm', 'agent', 'ot'];

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    function canView(view) {
        return !(Omnia.access && typeof Omnia.access.canOpenView === 'function') || Omnia.access.canOpenView(view);
    }

    function canMaintenance() {
        return canView(VIEWS.maintenance) && typeof window.canDo === 'function' && window.canDo('operational');
    }

    /// The tabs this user may open, in order.
    function tabsFor() {
        const tabs = [];
        if (canView(VIEWS.devices)) tabs.push('devices');
        if (canMaintenance()) tabs.push('maintenance');
        return tabs;
    }

    function tabBar(active, tabs) {
        if (tabs.length < 2) return '';
        const label = { devices: 'inventory.tab.devices', maintenance: 'inventory.tab.maintenance' };
        return `<div class="mnt-tabs inventory-tabs" role="tablist" aria-label="${esc(t('inventory.tabs_label'))}">
            ${tabs.map(tab => `<button type="button" class="mnt-tab${tab === active ? ' active' : ''}" role="tab" id="inventory-tab-${esc(tab)}"
                aria-selected="${tab === active}" data-on-click="Omnia.inventory.page.showTab" data-args="${esc(JSON.stringify([tab]))}">${esc(t(label[tab]))}</button>`).join('')}
        </div>`;
    }

    /// Opens a tab as its own view (the router draws this page again on that tab).
    function showTab(tab) {
        const view = VIEWS[tab];
        if (!view || typeof window.loadView !== 'function') return undefined;
        return window.loadView(view, t(tab === 'maintenance' ? 'inventory.tab.maintenance' : 'nav_area_inventario_hardware_title'));
    }

    // ---- devices saved on other pages ---------------------------------------------------------------
    async function countKind(kind) {
        try {
            const res = await Omnia.api.get(`/api/maintenance/assets?kind=${encodeURIComponent(kind)}&limit=1`, { withStatus: true });
            const total = res && res.ok && res.data ? Number(res.data.total) : NaN;
            return Number.isFinite(total) && total > 0 ? total : 0;
        } catch (e) {
            return 0;
        }
    }

    async function mountOtherDevices(slot) {
        // the merged device list is part of maintenance (same area and level)
        if (!slot || !canMaintenance() || !(Omnia.maintenance && Omnia.maintenance.api)) return;
        const counts = await Promise.all(OTHER_KINDS.map(countKind));
        const pages = Omnia.maintenance.api.DEVICE_PAGES;
        const shown = OTHER_KINDS.map((kind, i) => ({ kind, n: counts[i] })).filter(k => k.n > 0 && pages[k.kind]);
        if (!shown.length || !slot.isConnected) return;
        slot.innerHTML = `<div class="workspace-panel inventory-other" id="inventory-other-devices">
            <p><strong>${esc(t('inventory.other.title'))}</strong> ${esc(t('inventory.other.hint'))}</p>
            <div class="inventory-other-list">${shown.map(k => `<button type="button" class="panel-btn" data-on-click="Omnia.inventory.page.openKind"
                data-args="${esc(JSON.stringify([k.kind]))}">${esc(t(Omnia.maintenance.api.KIND_KEYS[k.kind]))}: <strong>${esc(k.n)}</strong> ↗</button>`).join('')}</div>
        </div>`;
    }

    function openKind(kind) {
        const page = Omnia.maintenance && Omnia.maintenance.api && Omnia.maintenance.api.DEVICE_PAGES[kind];
        if (page && typeof window.loadView === 'function') window.loadView(page[0], t(page[1]));
    }

    // ---- the page -----------------------------------------------------------------------------------
    /// Draws the page on `opts.tab` ('devices' by default) or on the first tab the user may open.
    async function render(content, opts) {
        content = content || (typeof getAppContentArea === 'function' ? getAppContentArea() : null);
        if (!content) return;
        const tabs = tabsFor();
        const wanted = opts && opts.tab === 'maintenance' ? 'maintenance' : 'devices';
        const tab = tabs.includes(wanted) ? wanted : (tabs[0] || 'devices');
        content.innerHTML = `${tabBar(tab, tabs)}<div class="inventory-tab-body" id="inventory-tab-body" role="tabpanel"
            aria-labelledby="inventory-tab-${esc(tab)}"><div id="inventory-tab-main"></div><div id="inventory-other-slot"></div></div>`;
        const main = content.querySelector('#inventory-tab-main');
        if (tab === 'maintenance') {
            if (typeof window.renderMaintenanceView === 'function') await window.renderMaintenanceView(main);
            return;
        }
        if (typeof Omnia.fleet.renderInventoryDevices === 'function') await Omnia.fleet.renderInventoryDevices(main);
        await mountOtherDevices(content.querySelector('#inventory-other-slot'));
    }

    Omnia.inventory = Omnia.inventory || {};
    Omnia.inventory.page = { render, showTab, openKind, tabsFor, VIEWS };
    window.renderInventarioHardwareView = render;
    window.renderHardwareInventoryView = render;
})(window);
