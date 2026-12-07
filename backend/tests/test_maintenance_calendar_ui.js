// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Maintenance due items in the calendar (frontend/js/views/calendar_maintenance.js, session
// 20a-man part B), with mocked API answers: the request covers exactly the days the grid draws,
// the badges are read only (no drag, a click opens the maintenance page and then the device panel
// when the page has one), every server value is escaped, each state has its own look, and a user
// without the maintenance area or below Operator sends no request and sees nothing.
//
//   node backend/tests/test_maintenance_calendar_ui.js
const assert = require('assert');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');
const read = rel => fs.readFileSync(path.join(ROOT, rel), 'utf8');

new Function('window', read('frontend/js/core.js').match(/window\.escapeHTML = function[\s\S]*?\n\};/)[0])(global);

function loadLocale(lang) {
    const host = {};
    new Function('window', read(`frontend/js/locales/${lang}.js`))(host);
    return host.omniaLocales[lang];
}
const EN = loadLocale('en');
global.t = (key, params = {}) => {
    if (!(key in EN)) return key;
    return EN[key].replace(/\{(\w+)\}/g, (m, name) => (name in params ? String(params[name]) : m));
};

const EVIL = '<img src=x onerror=alert(1)>';
let level = 'operational';
const LEVELS = { read: 0, operational: 1, management: 2, admin: 3 };
const opened = [];
const windowMock = {
    canDo: needed => LEVELS[level] >= LEVELS[needed],
    loadView: async (view, title) => { opened.push(['view', view, title]); },
};
global.window = windowMock;

const ITEMS = [
    { id: 1, plan_id: 1, asset_key: 'it:AA:00:00:00:00:01', name: EVIL, kind: 'cleaning', due_date: '2026-11-10', state: 'overdue' },
    { id: 2, plan_id: 1, asset_key: 'it:AA:00:00:00:00:02', name: 'printer-b', kind: 'cleaning', due_date: '2026-11-20', state: 'due_soon' },
    { id: 3, plan_id: 2, asset_key: `snmp:"${EVIL}`, name: null, kind: 'inspection', due_date: '2026-12-06', state: 'scheduled' },
    { id: 4, plan_id: 2, asset_key: 'ssh:4', name: 'srv', kind: 'weird', due_date: '2026-10-26', state: 'done' },
];
const calls = [];
global.Omnia = {
    api: {
        get: async url => {
            calls.push(url);
            return url.startsWith('/api/maintenance/due?') ? { items: ITEMS, total: ITEMS.length } : null;
        },
    },
};
windowMock.Omnia = global.Omnia;

new Function('window', read('frontend/js/views/calendar_maintenance.js'))(windowMock);
const M = Omnia.maintenanceCalendar;

function assertSafe(html, where) {
    const stripped = html.replace(/&lt;img src=x onerror=alert\(1\)&gt;/g, '');
    assert(!/<img|onerror/.test(stripped), `${where}: unescaped server value`);
    assert(!/\sstyle\s*=/.test(html), `${where}: no inline style`);
    assert(!/\son[a-z]+\s*=/.test(stripped), `${where}: no inline handler`);
    assert(!/draggable/.test(html), `${where}: read only, not draggable`);
}

async function main() {
    console.log('--- TEST 1: the request covers exactly the days the grid draws ---');
    // November 2026 starts on a Sunday: the grid runs from Monday 26 October to Sunday 6 December
    assert.deepStrictEqual(M.range(2026, 11), { from: '2026-10-26', to: '2026-12-06' });
    // February 2027 starts on a Monday and has four whole weeks
    assert.deepStrictEqual(M.range(2027, 2), { from: '2027-02-01', to: '2027-02-28' });
    assert.deepStrictEqual(M.range(2026, 3), { from: '2026-02-23', to: '2026-04-05' });
    await M.load(2026, 11);
    assert.deepStrictEqual(calls, ['/api/maintenance/due?state=all&from=2026-10-26&to=2026-12-06&limit=500']);
    console.log('✔ Test 1 PASSED');

    console.log('--- TEST 2: badges escaped, read only, one look per state ---');
    const overdue = M.badges('2026-11-10');
    const soon = M.badges('2026-11-20');
    const scheduled = M.badges('2026-12-06');
    const done = M.badges('2026-10-26');
    assertSafe(overdue + soon + scheduled + done, 'calendar');
    assert(overdue.includes('maint-cal-overdue') && overdue.includes('&lt;img'), 'overdue, name escaped');
    assert(overdue.includes(`title="${escapeHTML(`Cleaning (Overdue): ${EVIL}`)}"`), 'title with kind, state and name');
    assert(soon.includes('maint-cal-due_soon') && soon.includes('printer-b'), 'due soon');
    assert(scheduled.includes('maint-cal-scheduled') && scheduled.includes('snmp:&quot;&lt;img'), 'without a name: the key, escaped');
    assert(done.includes('maint-cal-done') && done.includes('Preventive (Done)'), 'done; an unknown kind reads as preventive');
    assert(overdue.includes('data-on-click="Omnia.maintenanceCalendar.open"') && overdue.includes('data-stop="1"'), 'a click opens the page');
    assert(overdue.includes(`data-args="${escapeHTML(JSON.stringify(['it:AA:00:00:00:00:01']))}"`), 'with the device key');
    assert.strictEqual(M.badges('2026-11-11'), '', 'empty day');
    console.log('✔ Test 2 PASSED');

    console.log('--- TEST 3: the click opens the maintenance page, then the panel when there is one ---');
    await M.open('it:AA:00:00:00:00:01');
    assert.deepStrictEqual(opened, [['view', 'manutenzione', EN['nav.menu.maintenance']]]);
    Omnia.maintenance = { panel: { open: async key => opened.push(['panel', key]) } };
    await M.open('ssh:4');
    assert.deepStrictEqual(opened.slice(1), [['view', 'manutenzione', EN['nav.menu.maintenance']], ['panel', 'ssh:4']]);
    delete Omnia.maintenance;
    console.log('✔ Test 3 PASSED');

    console.log('--- TEST 4: no maintenance area or below Operator: no request, nothing shown ---');
    Omnia.access = { canOpenView: view => view !== 'manutenzione' };
    const before = calls.length;
    await M.load(2026, 11);
    assert.strictEqual(calls.length, before, 'no request without the area');
    assert.strictEqual(M.badges('2026-11-10'), '', 'nothing shown without the area');
    delete Omnia.access;
    level = 'read';
    await M.load(2026, 11);
    assert.strictEqual(calls.length, before, 'no request for a Viewer');
    assert.strictEqual(M.badges('2026-11-10'), '', 'nothing shown to a Viewer');
    level = 'operational';
    await M.load(2026, 11);
    assert.strictEqual(calls.length, before + 1, 'an Operator with the area asks');
    console.log('✔ Test 4 PASSED');

    console.log('--- TEST 5: the calendar uses it ---');
    const app = read('frontend/app.js');
    assert(app.indexOf("'js/views/calendar_maintenance.js'") > 0 && app.indexOf("'js/views/calendar_maintenance.js'") < app.indexOf("'js/views/calendar_scheduler_grid.js'"), 'loaded before the grid');
    assert(read('frontend/js/views/calendar_scheduler.js').includes('Omnia.maintenanceCalendar.load(y, m)'), 'loaded with the month');
    assert(read('frontend/js/views/calendar_scheduler_grid.js').includes('Omnia.maintenanceCalendar.badges(cellDateStr)'), 'drawn in each day');
    for (const lang of ['it', 'de', 'en', 'fr', 'es']) {
        const L = loadLocale(lang);
        for (const key of [...Object.values(M.STATE_KEYS), ...Object.values(M.KIND_KEYS), 'calendar.maintenance.badge', 'calendar.maintenance.title']) {
            assert(typeof L[key] === 'string' && L[key].trim() !== '', `${lang}: ${key}`);
        }
    }
    console.log('✔ Test 5 PASSED');

    console.log('ALL MAINTENANCE CALENDAR UI TESTS PASSED');
}

main().catch(e => {
    console.error(e);
    process.exit(1);
});
