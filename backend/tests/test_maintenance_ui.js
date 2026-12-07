// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Session 20a-man, part D: the automatic maintenance page (frontend/js/views/fleet_maintenance.js,
// fleet_maintenance_modals.js, maintenance_plans.js, maintenance_api.js) driven with the
// /api/maintenance/ routes of parts A, B and C mocked. Checks: with zero data the page says so
// and shows no default score or percentage; an indicator whose request failed shows "—", not 0;
// a hostile device name, address, area, signal and check are escaped everywhere; the kind,
// category and search filters ask the server, the state filter works on the list; the check form
// sends due_id and the plan's checklist; edit (PUT) and delete (DELETE, after a confirmation) of a
// check, with the level each button needs; an empty operator shows "Anonymous"; the Plans tab is
// for Administrators (a Worker never asks for plans), its form saves, a refusal shows the text of
// its code, a suggested plan is enabled by its id; every shared code has a text in five
// languages; no warehouse category or German state is left in the page.
//
//   node backend/tests/test_maintenance_ui.js
const assert = require('assert');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');
const read = rel => fs.readFileSync(path.join(ROOT, rel), 'utf8');
const PAGE_FILES = ['maintenance_api.js', 'fleet_maintenance.js', 'fleet_maintenance_modals.js', 'maintenance_plans.js']
    .map(f => 'frontend/js/views/' + f);

new Function('window', read('frontend/js/core.js').match(/window\.escapeHTML = function[\s\S]*?\n\};/)[0])(global);
new Function('window', read('frontend/js/core.js').match(/window\.csvCell = function[\s\S]*?\n\};/)[0])(global);

const LOCALES = {};
for (const lang of ['it', 'de', 'en', 'fr', 'es']) {
    const host = {};
    new Function('window', read(`frontend/js/locales/${lang}.js`))(host);
    LOCALES[lang] = host.omniaLocales[lang];
}
const EN = LOCALES.en;
global.t = (key, params = {}) => {
    if (!(key in EN)) throw new Error('missing key ' + key);
    return EN[key].replace(/\{(\w+)\}/g, (m, name) => (name in params ? String(params[name]) : m));
};
const E = (key, params) => escapeHTML(t(key, params));

const EVIL = '<img src=x onerror=alert(1)>';
let failures = 0;
function check(name, fn) {
    return Promise.resolve().then(fn).then(
        () => console.log(`ok   ${name}`),
        e => { failures++; console.log(`FAIL ${name}\n     ${e.stack || e.message}`); }
    );
}

// ---- a tiny DOM: an element's innerHTML holds its own markup; an element with an id in that
// markup becomes a child the first time it is asked for, and is dropped when the markup changes.
const unescape = v => v.replace(/&quot;/g, '"').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&#039;/g, "'").replace(/&amp;/g, '&');
class El {
    constructor(id, tag, attrs, body) {
        this.id = id;
        this.tag = tag || 'div';
        this.attrs = attrs || '';
        this._html = '';
        this.kids = new Map();
        this.style = {};
        this.classList = { add() {}, remove() {} };
        this.value = tag === 'textarea' ? unescape(body || '') : (this.getAttribute('value') || '');
        this.checked = /\schecked\b/.test(this.attrs);
        this.textContent = '';
    }
    getAttribute(name) {
        const m = new RegExp(`\\s${name}="([^"]*)"`).exec(this.attrs);
        return m ? unescape(m[1]) : null;
    }
    get innerHTML() { return this._html; }
    set innerHTML(v) { this._html = String(v); this.kids.clear(); }
    querySelector(selector) { const m = /^#([\w-]+)$/.exec(selector); return m ? find(this, m[1]) : null; }
}
function find(el, id) {
    if (el.kids.has(id)) return el.kids.get(id);
    const m = new RegExp(`<([a-z]+)([^>]*\\sid="${id}"[^>]*)>`).exec(el._html);
    if (m) {
        const rest = el._html.slice(m.index + m[0].length);
        const body = m[1] === 'textarea' ? rest.slice(0, rest.indexOf('</textarea>')) : '';
        const kid = new El(id, m[1], m[2], body);
        if (m[1] === 'select') {
            const options = rest.slice(0, rest.indexOf('</select>'));
            const chosen = /<option value="([^"]*)"[^>]*selected/.exec(options) || /<option value="([^"]*)"/.exec(options);
            kid.value = chosen ? unescape(chosen[1]) : '';
        }
        el.kids.set(id, kid);
        return kid;
    }
    for (const kid of el.kids.values()) {
        const found = find(kid, id);
        if (found) return found;
    }
    return null;
}

const content = new El('content');
const modalArea = new El('modal-content-area');
const overlay = new El('modal-overlay');
global.document = {
    getElementById: id => (id === 'modal-content-area' ? modalArea : id === 'modal-overlay' ? overlay : find(content, id) || find(modalArea, id)),
};

const toasts = [];
let confirmAnswer = true;
let role = 'admin';
const LEVELS = { read: 0, operational: 1, management: 2, admin: 3 };
const views = [];
global.window = {
    currentLang: 'en',
    canDo: level => LEVELS[role] >= LEVELS[level],
    showToast: (message, type) => toasts.push([message, type]),
    showConfirmDialog: async () => confirmAnswer,
    closeModal: () => { overlay.style.display = 'none'; },
    loadView: (view, title) => views.push([view, title]),
};
global.currentUser = { username: 'mario', role: 'Administrator' };
global.Omnia = { api: {} };
window.Omnia = global.Omnia;
new Function('window', read('frontend/js/icons.js'))(global); // the views draw their icon buttons with Omnia.icons

// ---- the mocked routes of parts A, B and C ----
const db = {};
function reset() {
    db.assets = [];
    db.total = 0;
    db.signals = [];
    db.summary = { total: 0 };
    db.due = [];
    db.counts = { overdue: 0, due_soon: 0, scheduled: 0 };
    db.checks = [];
    db.monthChecks = 0;
    db.plans = [];
    db.suggested = [];
    db.fail = {};
    db.gets = [];
    db.writes = [];
    db.refuse = null;
}
function answer(data, status = 200) {
    return { ok: status < 400, status, data };
}
Omnia.api.get = async (url) => {
    db.gets.push(url);
    const [p, q] = url.split('?');
    const params = new URLSearchParams(q || '');
    if (db.fail[p]) return answer({ detail: 'x', code: 'storage' }, 500);
    if (p === '/api/maintenance/assets') return answer({ items: db.assets, total: db.total });
    if (p === '/api/maintenance/signals') return answer({ items: db.signals });
    if (p === '/api/maintenance/signals/summary') return answer(db.summary);
    if (p === '/api/maintenance/due') return answer({ items: db.due, total: db.due.length, counts: db.counts });
    if (p === '/api/maintenance/checks') {
        if (params.get('from')) return answer({ items: [], total: db.monthChecks });
        return answer({ items: db.checks.filter(c => c.asset_key === params.get('key')), total: db.checks.length });
    }
    if (p === '/api/maintenance/plans') return role === 'admin' ? answer({ items: db.plans }) : answer({ detail: 'x' }, 403);
    if (p === '/api/maintenance/plans/suggested') return answer({ items: db.suggested });
    throw new Error('unexpected GET ' + url);
};
function write(method) {
    return async (url, body) => {
        db.writes.push([method, url, body]);
        if (db.refuse) {
            const err = new Error('refused');
            err.status = 400;
            err.code = db.refuse;
            throw err;
        }
        return { item: { id: 99 } };
    };
}
Omnia.api.post = write('POST');
Omnia.api.put = write('PUT');
Omnia.api.delete = write('DELETE');

new Function(read('frontend/js/views/maintenance_codes.js'))();
for (const file of PAGE_FILES) new Function('window', read(file))(window);

/// The whole page markup: the content with its children put back, then the modal.
function full(el) {
    let html = el._html;
    for (const [id, kid] of el.kids) {
        html = html.replace(new RegExp(`(<[a-z]+[^>]*\\sid="${id}"[^>]*>)`), all => all + full(kid));
    }
    return html;
}
const pageHtml = () => full(content);
const modalHtml = () => full(modalArea);
const render = () => window.renderMaintenanceView(content);
// the device table as last drawn (the filters redraw only its slot)
const tableHtml = () => { const slot = find(content, 'mnt-table-slot'); return slot && slot.innerHTML ? slot.innerHTML : pageHtml(); };
const rows = () => [...tableHtml().matchAll(/<tr data-key="([^"]*)"/g)].map(m => unescape(m[1]));

function seed() {
    reset();
    db.assets = [
        { key: 'it:AA:BB', kind: 'it', name: EVIL, address: '10.0.0.' + EVIL, category: 'printer', vendor: EVIL, model: 'M1', last_seen: '2026-11-10T10:00:00Z', online: true, area: EVIL, also: ['agent:3'] },
        { key: 'snmp:4', kind: 'snmp', name: 'core-switch', address: '10.0.0.1', category: 'network', vendor: '', model: '', last_seen: null, online: false, area: '', also: [] },
        { key: 'ssh:2', kind: 'ssh', name: 'web', address: '10.0.0.9', category: 'server', vendor: '', model: '', last_seen: null, online: null, area: '', also: [] },
    ];
    db.total = 3;
    db.signals = [{ key: 'it:AA:BB', code: 'printer_supply_low', severity: 'warning', since: '2026-11-09T08:00:00Z', params: { supply: EVIL, percent: 4 } }];
    db.summary = { total: 1 };
    db.due = [
        { id: 7, plan_id: 1, asset_key: 'it:AA:BB', kind: 'cleaning', due_date: '2026-11-01', state: 'overdue', checklist: ['Clean the head', 'Print a test ' + EVIL] },
        { id: 8, plan_id: 2, asset_key: 'ssh:2', kind: 'inspection', due_date: '2026-11-20', state: 'due_soon', checklist: [] },
    ];
    db.counts = { overdue: 1, due_soon: 1, scheduled: 0 };
    db.checks = [
        { id: 5, asset_key: 'it:AA:BB', state: 'check_recommended', score: 3, notes: EVIL, operator: EVIL, area: '', checked_on: '2026-11-02', plan_kind: 'cleaning', checklist: [{ item: EVIL, done: false }] },
        { id: 6, asset_key: 'it:AA:BB', state: 'ok', score: null, notes: '', operator: null, area: '', checked_on: '2026-10-02', checklist: [] },
    ];
    db.monthChecks = 2;
    db.plans = [{ id: 1, scope_kind: 'category', scope_value: 'printer', kind: 'cleaning', interval_days: 90, notice_days: 14, checklist: ['Clean the head'], active: true }];
    db.suggested = [
        { id: 'printer_cleaning', category: 'printer', scope_kind: 'category', scope_value: 'printer', kind: 'cleaning', interval_days: 90, checklist: ['Clean'] },
        { id: 'server_inspection', category: 'server', scope_kind: 'category', scope_value: 'server', kind: 'inspection', interval_days: 30, checklist: ['Backups'] },
    ];
}

(async () => {
    await check('zero data: the page says so and shows no default score', async () => {
        reset();
        role = 'admin';
        await render();
        const html = pageHtml();
        assert.ok(html.includes(E('maintenance.empty.no_devices')), 'no device yet');
        assert.ok(html.includes(E('maintenance.empty.no_plans')), 'no plan yet');
        assert.ok(/data-requires="admin" data-on-click="Omnia.maintenance.page.showTab" data-args='\["plans"\]'/.test(html), 'link to the suggested plans for Admins');
        const values = [...html.matchAll(/<div class="mnt-kpi-value">([^<]*)<\/div>/g)].map(m => m[1]);
        assert.deepStrictEqual(values, ['0', '0', '0', '0']);
        assert.ok(!/5\.0|100 ?%|⭐/.test(html), 'no default score or percentage');
    });

    await check('a Worker without due items is told an administrator can enable plans', async () => {
        reset();
        role = 'operational';
        await render();
        assert.ok(pageHtml().includes(E('maintenance.empty.no_due_items')));
        assert.ok(!db.gets.some(u => u.startsWith('/api/maintenance/plans')), 'a Worker never asks for plans');
        role = 'admin';
    });

    await check('an indicator whose request failed shows "—", not 0', async () => {
        seed();
        db.fail['/api/maintenance/signals/summary'] = true;
        db.fail['/api/maintenance/signals'] = true;
        db.fail['/api/maintenance/due'] = true;
        await render();
        const values = [...pageHtml().matchAll(/<div class="mnt-kpi-value">([^<]*)<\/div>/g)].map(m => m[1]);
        assert.deepStrictEqual(values, ['—', '—', '—', '2']);
        assert.ok(pageHtml().includes(E('maintenance.kpi.unknown')));
    });

    await check('the list: real indicators, codes shown as text, hostile values escaped', async () => {
        seed();
        await render();
        const html = pageHtml();
        const values = [...html.matchAll(/<div class="mnt-kpi-value">([^<]*)<\/div>/g)].map(m => m[1]);
        assert.deepStrictEqual(values, ['1', '1', '1', '2']);
        assert.deepStrictEqual(rows(), ['it:AA:BB', 'snmp:4', 'ssh:2']);
        assert.ok(!html.includes(EVIL), 'nothing hostile unescaped');
        assert.ok(html.includes(escapeHTML(EVIL)));
        for (const key of ['maintenance.category.printer', 'maintenance.category.network', 'maintenance.kind.snmp', 'maintenance.due.overdue', 'maintenance.due.due_soon']) {
            assert.ok(html.includes(E(key)), key);
        }
        assert.ok(html.includes(`title="${E('maintenance.signal.printer_supply_low')}"`), 'the signal by its code');
        assert.ok(!html.includes(E('maintenance.empty.no_devices')) && !html.includes('id="mnt-no-plans"'), 'no empty notices');
    });

    await check('the kind, category and search filters ask the server, the state filter works on the list', async () => {
        seed();
        await render();
        find(content, 'mnt-filter-kind').value = 'snmp';
        find(content, 'mnt-filter-q').value = ' core ';
        db.gets = [];
        await Omnia.maintenance.page.applyFilters();
        const asked = db.gets.find(u => u.startsWith('/api/maintenance/assets'));
        assert.ok(asked, 'the list is asked again');
        const params = new URLSearchParams(asked.split('?')[1]);
        assert.strictEqual(params.get('kind'), 'snmp');
        assert.strictEqual(params.get('q'), 'core');
        assert.ok(!params.has('category'));
        // the state filter: no new request, only the overdue device stays
        find(content, 'mnt-filter-kind').value = '';
        find(content, 'mnt-filter-q').value = '';
        await Omnia.maintenance.page.applyFilters();
        find(content, 'mnt-filter-state').value = 'overdue';
        db.gets = [];
        await Omnia.maintenance.page.applyFilters();
        assert.deepStrictEqual(db.gets, []);
        assert.deepStrictEqual(rows(), ['it:AA:BB']);
        find(content, 'mnt-filter-state').value = 'nothing_due';
        await Omnia.maintenance.page.applyFilters();
        assert.deepStrictEqual(rows(), ['snmp:4']);
        find(content, 'mnt-filter-state').value = 'signals';
        await Omnia.maintenance.page.applyFilters();
        assert.deepStrictEqual(rows(), ['it:AA:BB']);
    });

    await check('the device panel: signals, due items and history escaped; buttons by level', async () => {
        seed();
        await render();
        await Omnia.maintenance.panel.open('it:AA:BB');
        const html = modalHtml();
        assert.strictEqual(overlay.style.display, 'flex');
        assert.ok(!html.includes(EVIL), 'nothing hostile unescaped');
        assert.ok(html.includes(E('maintenance.signal.printer_supply_low')) && html.includes(E('maintenance.severity.warning')));
        assert.ok(html.includes(E('maintenance.state.check_recommended')) && html.includes(E('maintenance.check.score_value', { score: 3 })));
        assert.ok(html.includes(E('maintenance.check.operator_none')), 'an empty operator shows Anonymous');
        assert.ok(html.includes(E('maintenance.check.failed_items', { items: EVIL })));
        assert.strictEqual((html.match(/data-requires="operational" data-on-click="Omnia.maintenance.panel.editCheck"/g) || []).length, 2);
        assert.strictEqual((html.match(/data-requires="admin" data-on-click="Omnia.maintenance.panel.deleteCheck"/g) || []).length, 2);
        assert.ok(/data-requires="operational" data-on-click="Omnia.maintenance.panel.recordForDue" data-args="\[7\]"/.test(html));
        assert.ok(/data-requires="operational" data-on-click="Omnia.maintenance.panel.openCheckForm"/.test(html));
        // the device's own page
        Omnia.maintenance.panel.openDevicePage('it');
        assert.deepStrictEqual(views.pop(), ['inventario-hardware', t('nav_area_inventario_hardware_title')]);
    });

    await check('the check form for a due item sends due_id and the checklist', async () => {
        seed();
        await render();
        await Omnia.maintenance.panel.open('it:AA:BB');
        Omnia.maintenance.panel.recordForDue(7);
        const html = modalHtml();
        assert.ok(!html.includes(EVIL));
        assert.ok(html.includes(E('maintenance.check.for_due', { kind: t('maintenance.plan_kind.cleaning'), date: new Date(2026, 10, 1).toLocaleDateString('en') })));
        assert.strictEqual(find(modalArea, 'mnt-check-operator').value, 'mario', 'the operator is the logged-in user by default');
        find(modalArea, 'mnt-check-item-1').checked = false;
        find(modalArea, 'mnt-check-state').value = 'check_recommended';
        find(modalArea, 'mnt-check-score').value = '4';
        find(modalArea, 'mnt-check-notes').value = 'head cleaned';
        db.writes = [];
        await Omnia.maintenance.panel.submitCheck();
        const [method, url, body] = db.writes[0];
        assert.strictEqual(method, 'POST');
        assert.strictEqual(url, '/api/maintenance/checks');
        assert.strictEqual(body.due_id, 7);
        assert.strictEqual(body.plan_kind, 'cleaning');
        assert.strictEqual(body.asset_key, 'it:AA:BB');
        assert.strictEqual(body.state, 'check_recommended');
        assert.strictEqual(body.score, 4);
        assert.strictEqual(body.operator, 'mario');
        assert.strictEqual(body.notes, 'head cleaned');
        assert.deepStrictEqual(body.checklist, [{ item: 'Clean the head', done: true }, { item: 'Print a test ' + EVIL, done: false }]);
        assert.ok(/^\d{4}-\d{2}-\d{2}$/.test(body.checked_on));
        assert.deepStrictEqual(toasts.pop(), [t('maintenance.check.saved'), 'success']);
    });

    await check('a check without a device picks one; an empty operator is sent empty (anonymous)', async () => {
        seed();
        await render();
        Omnia.maintenance.panel.openCheckForm();
        const html = modalHtml();
        assert.ok(html.includes('id="mnt-check-key"') && !html.includes(EVIL));
        find(modalArea, 'mnt-check-key').value = 'snmp:4';
        find(modalArea, 'mnt-check-operator').value = '';
        db.writes = [];
        await Omnia.maintenance.panel.submitCheck();
        const body = db.writes[0][2];
        assert.strictEqual(body.asset_key, 'snmp:4');
        assert.strictEqual(body.operator, '');
        assert.ok(!('due_id' in body));
    });

    await check('editing a check sends PUT; a refusal shows the text of its code; delete asks first', async () => {
        seed();
        await render();
        await Omnia.maintenance.panel.open('it:AA:BB');
        Omnia.maintenance.panel.editCheck(5);
        assert.ok(modalHtml().includes(E('maintenance.check.edit_title')));
        assert.strictEqual(find(modalArea, 'mnt-check-state').value, 'check_recommended');
        db.refuse = 'bad_date';
        db.writes = [];
        await Omnia.maintenance.panel.submitCheck();
        assert.strictEqual(db.writes[0][0], 'PUT');
        assert.strictEqual(db.writes[0][1], '/api/maintenance/checks/5');
        assert.ok(!('due_id' in db.writes[0][2]));
        assert.strictEqual(find(modalArea, 'mnt-check-error').textContent, t('maintenance.error.bad_date'));
        db.refuse = null;
        confirmAnswer = false;
        db.writes = [];
        await Omnia.maintenance.panel.deleteCheck(5);
        assert.deepStrictEqual(db.writes, []);
        confirmAnswer = true;
        await Omnia.maintenance.panel.deleteCheck(5);
        assert.deepStrictEqual(db.writes[0].slice(0, 2), ['DELETE', '/api/maintenance/checks/5']);
    });

    await check('the Plans tab: Admins only, list, save with validation text, enable a suggestion', async () => {
        seed();
        role = 'operational';
        await render();
        await Omnia.maintenance.page.showTab('plans');
        assert.ok(!pageHtml().includes('id="mnt-plans"'), 'a Worker stays on the devices');
        role = 'admin';
        await render();
        await Omnia.maintenance.page.showTab('plans');
        let html = pageHtml();
        assert.ok(html.includes('id="mnt-plans-table"'));
        assert.ok(html.includes(E('maintenance.plans.scope_category', { category: t('maintenance.category.printer') })));
        assert.ok(html.includes(E('maintenance.plans.every_days', { days: 90 })));
        // the printer suggestion already has its plan; the server one can be enabled
        assert.ok(html.includes(E('maintenance.plans.suggested_enabled')));
        assert.ok(/data-requires="admin" data-on-click="Omnia.maintenance.plans.enableSuggested" data-args="\[&quot;server_inspection&quot;\]"/.test(html));
        db.writes = [];
        await Omnia.maintenance.plans.enableSuggested('server_inspection');
        assert.deepStrictEqual(db.writes[0].slice(0, 1), ['POST']);
        assert.ok(db.writes[0][1].startsWith('/api/maintenance/plans'));
        assert.deepStrictEqual(db.writes[0][2], { suggested: 'server_inspection' });
        // a new plan
        Omnia.maintenance.plans.edit(0);
        find(content, 'mnt-plan-interval').value = '0';
        find(content, 'mnt-plan-checklist').value = ' Check fans \n\n Clean ';
        db.refuse = 'bad_interval';
        db.writes = [];
        await Omnia.maintenance.plans.save();
        assert.deepStrictEqual(db.writes[0][2], { scope_kind: 'category', scope_value: 'computer', kind: 'preventive', interval_days: 0, notice_days: 14, checklist: ['Check fans', 'Clean'], active: true });
        assert.strictEqual(find(content, 'mnt-plan-error').textContent, t('maintenance.error.bad_interval'));
        db.refuse = null;
        // edit and delete
        Omnia.maintenance.plans.edit(1);
        assert.strictEqual(find(content, 'mnt-plan-scope-value').value, 'printer');
        db.writes = [];
        await Omnia.maintenance.plans.save();
        assert.strictEqual(db.writes[0][0], 'PUT');
        assert.strictEqual(db.writes[0][1], '/api/maintenance/plans/1');
        db.writes = [];
        await Omnia.maintenance.plans.remove(1);
        assert.deepStrictEqual(db.writes[0].slice(0, 2), ['DELETE', '/api/maintenance/plans/1']);
        html = pageHtml();
        assert.ok(/data-requires="admin" data-on-click="Omnia.maintenance.plans.edit"/.test(html) && /data-requires="admin" data-on-click="Omnia.maintenance.plans.remove"/.test(html));
    });

    await check('every shared code has a text in five languages', () => {
        const codes = Omnia.maintenanceCodes;
        const A = Omnia.maintenance.api;
        const tables = [[codes.categories, A.CATEGORY_KEYS], [codes.checkStates, A.STATE_KEYS], [codes.planKinds, A.PLAN_KIND_KEYS], [codes.dueStates, A.DUE_KEYS]];
        for (const [list, table] of tables) {
            assert.deepStrictEqual(Object.keys(table).sort(), [...list].sort());
            for (const code of list) {
                for (const [lang, dict] of Object.entries(LOCALES)) assert.ok(dict[table[code]], `${lang}: ${table[code]}`);
            }
        }
    });

    await check('no warehouse category, German state or default department left in the page', () => {
        const text = PAGE_FILES.map(read).join('\n');
        for (const residue of ['Voll einsatzbereit', 'Prüfung empfohlen', 'Terminale Rugged', 'PC Industriale', 'Stampante', 'Logistik', 'Staplerbereich', 'prüf', 'tausch', 'Punteggio_Stabilita']) {
            assert.ok(!text.includes(residue), residue);
        }
    });

    if (failures) {
        console.log(`\n${failures} check(s) failed`);
        process.exit(1);
    }
    console.log('\nAll maintenance page checks passed');
})();
