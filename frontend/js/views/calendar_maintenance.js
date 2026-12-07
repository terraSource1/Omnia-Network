// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Maintenance due items in the calendar (session 20a-man part B): a separate, read-only source of
// the calendar grid, like the biomedical maintenance (biomed_list.js).
//  - Omnia.maintenanceCalendar.range(year, month): the first and last day the grid draws (whole
//    weeks from Monday, as calendar_scheduler_grid.js)
//  - Omnia.maintenanceCalendar.load(year, month): GET /api/maintenance/due?from=&to=&state=all for
//    that range. Only for a user who may open the maintenance area and read the due items
//    (Operator and above, as the server); anyone else sends no request and sees nothing. The
//    server cuts the answer to the user's scope.
//  - Omnia.maintenanceCalendar.badges(dateStr): the day's items, with their state (overdue, due
//    soon, scheduled, done) and kind; the device name is scanned data: escaped. Not draggable.
//  - Omnia.maintenanceCalendar.open(key): opens the maintenance page, then the device's panel when
//    the page offers one (Omnia.maintenance.panel.open, fleet_maintenance_modals.js, part D)
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';
    const Omnia = window.Omnia;

    // literal key tables (the unused-key check reads keys as written)
    const STATE_KEYS = {
        overdue: 'calendar.maintenance.state.overdue', due_soon: 'calendar.maintenance.state.due_soon',
        scheduled: 'calendar.maintenance.state.scheduled', done: 'calendar.maintenance.state.done'
    };
    const KIND_KEYS = {
        preventive: 'calendar.maintenance.kind.preventive', inspection: 'calendar.maintenance.kind.inspection',
        cleaning: 'calendar.maintenance.kind.cleaning', calibration: 'calendar.maintenance.kind.calibration',
        safety: 'calendar.maintenance.kind.safety', replacement: 'calendar.maintenance.kind.replacement'
    };
    // The server's page limit (plans.rs DUE_LIMIT_MAX): a six-week grid stays well below it
    const LIMIT = 500;
    const cal = { byDate: {} };

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    function localDate(d) {
        return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
    }

    function allowed() {
        const area = !(Omnia.access && typeof Omnia.access.canOpenView === 'function') || Omnia.access.canOpenView('manutenzione');
        return area && typeof window.canDo === 'function' && window.canDo('operational');
    }

    function range(year, month) {
        const first = new Date(year, month - 1, 1);
        const lead = (first.getDay() + 6) % 7;
        const days = new Date(year, month, 0).getDate();
        const cells = Math.ceil((lead + days) / 7) * 7;
        return {
            from: localDate(new Date(year, month - 1, 1 - lead)),
            to: localDate(new Date(year, month - 1, cells - lead))
        };
    }

    async function load(year, month) {
        cal.byDate = {};
        if (!allowed()) return;
        const { from, to } = range(year, month);
        try {
            const url = `/api/maintenance/due?state=all&from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}&limit=${LIMIT}`;
            const data = await Omnia.api.get(url, { orNull: true });
            (data && Array.isArray(data.items) ? data.items : []).forEach(item => {
                if (typeof item.due_date !== 'string') return;
                (cal.byDate[item.due_date] = cal.byDate[item.due_date] || []).push(item);
            });
        } catch (e) {
            console.debug('Maintenance due items not loaded for the calendar', e);
        }
    }

    function badges(dateStr) {
        return (cal.byDate[dateStr] || []).map(item => {
            const state = STATE_KEYS[item.state] ? item.state : 'scheduled';
            const name = String(item.name || item.asset_key || '');
            const title = t('calendar.maintenance.title', {
                kind: t(KIND_KEYS[item.kind] || KIND_KEYS.preventive), name, state: t(STATE_KEYS[state])
            });
            return `<div class="cal-badge maint-cal-badge maint-cal-${esc(state)}" title="${esc(title)}"
                 data-on-click="Omnia.maintenanceCalendar.open" data-stop="1" data-args="${esc(JSON.stringify([String(item.asset_key || '')]))}">
                <span>[${esc(t('calendar.maintenance.badge'))}]</span> <span>${esc(name)}</span>
            </div>`;
        }).join('');
    }

    async function open(key) {
        if (typeof window.loadView !== 'function') return;
        await window.loadView('manutenzione', t('nav.menu.maintenance'));
        const panel = Omnia.maintenance && Omnia.maintenance.panel;
        if (key && panel && typeof panel.open === 'function') await panel.open(key);
    }

    Omnia.maintenanceCalendar = { range, load, badges, open, STATE_KEYS, KIND_KEYS };
})(window);
