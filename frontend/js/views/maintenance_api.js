// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Automatic maintenance (session 20a-man): the one place that knows the /api/maintenance/ paths,
// the field names of their answers and the locale keys of every code. The pages
// (fleet_maintenance.js, fleet_maintenance_modals.js, maintenance_plans.js) read only the shapes
// returned here. Device names, addresses, vendors and notes come from scans and users: the pages
// escape every string kept here; numbers go through num().
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    // literal paths (the API path check reads them as written); ids are appended with '/' + id
    const ASSETS = '/api/maintenance/assets';
    const SIGNALS = '/api/maintenance/signals';
    const SIGNAL_SUMMARY = '/api/maintenance/signals/summary';
    const PLANS = '/api/maintenance/plans';
    const SUGGESTED = '/api/maintenance/plans/suggested';
    const DUE = '/api/maintenance/due';
    const CHECKS = '/api/maintenance/checks';
    // one request lists at most this many devices; the page says when there are more
    const ASSET_LIMIT = 500;
    const LIST_LIMIT = 500;
    const HISTORY_LIMIT = 100;

    // literal key tables: every code the server sends has its own text
    const CATEGORY_KEYS = {
        computer: 'maintenance.category.computer', server: 'maintenance.category.server', laptop: 'maintenance.category.laptop',
        printer: 'maintenance.category.printer', network: 'maintenance.category.network', mobile: 'maintenance.category.mobile',
        camera: 'maintenance.category.camera', iot: 'maintenance.category.iot', medical: 'maintenance.category.medical',
        ot: 'maintenance.category.ot', other: 'maintenance.category.other'
    };
    const STATE_KEYS = {
        ok: 'maintenance.state.ok', check_recommended: 'maintenance.state.check_recommended', out_of_service: 'maintenance.state.out_of_service'
    };
    const PLAN_KIND_KEYS = {
        preventive: 'maintenance.plan_kind.preventive', inspection: 'maintenance.plan_kind.inspection', cleaning: 'maintenance.plan_kind.cleaning',
        calibration: 'maintenance.plan_kind.calibration', safety: 'maintenance.plan_kind.safety', replacement: 'maintenance.plan_kind.replacement'
    };
    const DUE_KEYS = { overdue: 'maintenance.due.overdue', due_soon: 'maintenance.due.due_soon', scheduled: 'maintenance.due.scheduled' };
    const KIND_KEYS = {
        it: 'maintenance.kind.it', iot: 'maintenance.kind.iot', snmp: 'maintenance.kind.snmp', ssh: 'maintenance.kind.ssh',
        winrm: 'maintenance.kind.winrm', agent: 'maintenance.kind.agent', biomed: 'maintenance.kind.biomed', ot: 'maintenance.kind.ot'
    };
    const SIGNAL_KEYS = {
        often_offline: 'maintenance.signal.often_offline', disk_full: 'maintenance.signal.disk_full', disk_smart: 'maintenance.signal.disk_smart',
        security_updates_pending: 'maintenance.signal.security_updates_pending', open_vulnerabilities: 'maintenance.signal.open_vulnerabilities',
        agent_silent: 'maintenance.signal.agent_silent', printer_supply_low: 'maintenance.signal.printer_supply_low',
        printer_error: 'maintenance.signal.printer_error'
    };
    const SEVERITY_KEYS = { info: 'maintenance.severity.info', warning: 'maintenance.severity.warning', critical: 'maintenance.severity.critical' };
    // refusals of the maintenance routes (parts B and C): {detail, code}; codes with the same
    // meaning for the user share a text
    const REFUSAL_KEYS = {
        not_found: 'maintenance.error.not_found', due_not_found: 'maintenance.error.not_found',
        due_other_asset: 'maintenance.error.due_other_asset', storage: 'maintenance.error.storage',
        invalid_json: 'maintenance.error.bad_request', bad_json: 'maintenance.error.bad_request',
        unknown_field: 'maintenance.error.bad_request', immutable_field: 'maintenance.error.bad_request',
        bad_active: 'maintenance.error.bad_request', bad_due: 'maintenance.error.bad_request',
        bad_key: 'maintenance.error.bad_key', bad_asset_key: 'maintenance.error.bad_key', bad_scope_value: 'maintenance.error.bad_key',
        bad_scope_kind: 'maintenance.error.bad_scope', bad_category: 'maintenance.error.bad_category',
        bad_state: 'maintenance.error.bad_state', bad_kind: 'maintenance.error.bad_plan_kind', bad_plan_kind: 'maintenance.error.bad_plan_kind',
        bad_score: 'maintenance.error.bad_score', bad_checklist: 'maintenance.error.bad_checklist',
        bad_notes: 'maintenance.error.bad_text', bad_operator: 'maintenance.error.bad_text', bad_area: 'maintenance.error.bad_text',
        bad_date: 'maintenance.error.bad_date', bad_range: 'maintenance.error.bad_date',
        bad_interval: 'maintenance.error.bad_interval', bad_notice: 'maintenance.error.bad_notice'
    };
    // the page of each kind of device: [view, locale key of its title]
    const DEVICE_PAGES = {
        it: ['inventario-hardware', 'nav_area_inventario_hardware_title'], iot: ['dispositivi-smart', 'iot.title'],
        biomed: ['inventario-hardware', 'nav_area_inventario_hardware_title'], snmp: ['snmp', 'snmp.title'],
        ssh: ['endpoint', 'endpoint.title'], winrm: ['endpoint', 'endpoint.title'], agent: ['endpoint', 'endpoint.title'],
        ot: ['macchinari-ot', 'ot.title']
    };

    function num(value) {
        const n = Number(value);
        return value === null || value === undefined || value === '' || !Number.isFinite(n) ? null : n;
    }

    function text(value) {
        return value === null || value === undefined ? '' : String(value);
    }

    function list(value) {
        return Array.isArray(value) ? value : [];
    }

    function obj(value) {
        return value && typeof value === 'object' && !Array.isArray(value) ? value : {};
    }

    /// The first array found under one of the names (the list routes answer {items} or a named list).
    function rows(data, ...names) {
        const d = obj(data);
        for (const name of ['items', ...names]) if (Array.isArray(d[name])) return d[name];
        return Array.isArray(data) ? data : [];
    }

    function label(table, code) {
        return Object.prototype.hasOwnProperty.call(table, code) ? t(table[code]) : text(code);
    }

    /// RFC 3339 text, a plain date or seconds since 1970 → a local date, '—' when missing.
    function when(value, dateOnly) {
        if (value === null || value === undefined || value === '') return '—';
        const secs = num(value);
        // a plain YYYY-MM-DD is a local day (new Date() would read it as UTC midnight)
        const day = /^(\d{4})-(\d{2})-(\d{2})$/.exec(String(value));
        const date = day ? new Date(Number(day[1]), Number(day[2]) - 1, Number(day[3]))
            : (secs !== null ? new Date(secs * 1000) : new Date(String(value)));
        if (Number.isNaN(date.getTime()) || date.getTime() <= 0) return '—';
        const lang = window.currentLang || undefined;
        return dateOnly ? date.toLocaleDateString(lang) : date.toLocaleString(lang);
    }

    /// Today as YYYY-MM-DD in local time (the date fields and the "this month" count).
    function today() {
        const d = new Date();
        return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
    }

    function refusalText(code, fallbackKey) {
        return t(REFUSAL_KEYS[code] || fallbackKey || 'maintenance.error.load');
    }

    // ---- shapes -----------------------------------------------------------------------------------
    // GET /api/maintenance/assets → {items: [...], total}
    function asset(raw) {
        const a = obj(raw);
        return {
            key: text(a.key), kind: text(a.kind), name: text(a.name), address: text(a.address),
            category: CATEGORY_KEYS[a.category] ? a.category : 'other', vendor: text(a.vendor), model: text(a.model),
            lastSeen: a.last_seen || null, online: a.online === true ? true : (a.online === false ? false : null),
            area: text(a.area), also: list(a.also).map(text)
        };
    }

    // GET /api/maintenance/signals → {items: [{key, code, severity, since, params}]}
    function signal(raw) {
        const s = obj(raw);
        return { key: text(s.key), code: text(s.code), severity: text(s.severity), since: s.since || null, params: obj(s.params) };
    }

    // GET /api/maintenance/due → {items: [{id, plan_id, asset_key, kind, due_date, state, checklist, ...}], total,
    // counts: {overdue, due_soon, scheduled}}; state is one of DUE_KEYS or 'done'
    function due(raw) {
        const d = obj(raw);
        const checklist = Array.isArray(d.checklist) ? d.checklist : parseChecklist(d.checklist_json);
        return {
            id: num(d.id), planId: num(d.plan_id), key: text(d.asset_key), dueDate: text(d.due_date), state: text(d.state),
            planKind: text(d.plan_kind || d.kind), checklist: checklist.map(text).filter(Boolean)
        };
    }

    function parseChecklist(json) {
        if (Array.isArray(json)) return json;
        try { return list(JSON.parse(text(json) || '[]')); } catch (e) { return []; }
    }

    // GET /api/maintenance/plans → {items: [...]}; also the suggested ones (no id)
    function plan(raw) {
        const p = obj(raw);
        const checklist = Array.isArray(p.checklist) ? p.checklist : parseChecklist(p.checklist_json);
        return {
            id: typeof p.id === 'string' ? null : num(p.id), suggestionId: typeof p.id === 'string' ? p.id : text(p.suggestion_id),
            scopeKind: p.scope_kind === 'asset' ? 'asset' : 'category', scopeValue: text(p.scope_value || p.category), kind: text(p.kind), intervalDays: num(p.interval_days), noticeDays: num(p.notice_days),
            checklist: checklist.map(text).filter(Boolean), active: p.active === true || p.active === 1,
            enabled: p.enabled === true, counts: obj(p.counts)
        };
    }

    // GET /api/maintenance/checks → {items: [...], total}; checklist items are {item, done}
    function check(raw) {
        const c = obj(raw);
        const checklist = Array.isArray(c.checklist) ? c.checklist : parseChecklist(c.checklist_json);
        return {
            id: num(c.id), key: text(c.asset_key), dueId: num(c.due_id), planKind: text(c.plan_kind), state: text(c.state),
            score: num(c.score), notes: text(c.notes), operator: text(c.operator), area: text(c.area), checkedOn: text(c.checked_on),
            checklist: checklist.map(i => (typeof i === 'string' ? { item: i, done: true } : { item: text(obj(i).item), done: obj(i).done !== false }))
        };
    }

    /// The open signals in total: the summary's total, else the sum of its counts.
    function summaryTotal(raw) {
        const s = obj(raw);
        if (num(s.total) !== null) return num(s.total);
        let sum = 0;
        for (const entry of list(s.items || s.counts)) sum += num(obj(entry).count) || 0;
        for (const n of Object.values(obj(s.by_code))) sum += num(n) || 0;
        return sum;
    }

    // ---- requests ---------------------------------------------------------------------------------
    function query(params) {
        const q = new URLSearchParams();
        for (const [k, v] of Object.entries(params || {})) if (v !== undefined && v !== null && v !== '') q.set(k, String(v));
        const s = q.toString();
        return s ? '?' + s : '';
    }

    /// {ok, status, code, data}: an HTTP error resolves (the page shows its text), a network error too.
    async function get(path) {
        try {
            const res = await Omnia.api.get(path, { withStatus: true });
            const data = res.data || {};
            return { ok: res.ok, status: res.status, code: res.ok ? '' : text(data.code || data.detail), data };
        } catch (e) {
            return { ok: false, status: 0, code: 'network_error', data: {} };
        }
    }

    async function loadAssets(filters) {
        const res = await get(ASSETS + query({ limit: ASSET_LIMIT, offset: 0, ...filters }));
        return { ...res, items: rows(res.data, 'assets').map(asset), total: num(res.data.total) };
    }

    async function loadSignals(key) {
        const res = await get(SIGNALS + query({ key, limit: LIST_LIMIT }));
        return { ...res, items: rows(res.data, 'signals').map(signal) };
    }

    async function loadSignalSummary() {
        const res = await get(SIGNAL_SUMMARY);
        return { ...res, total: res.ok ? summaryTotal(res.data) : null };
    }

    async function loadDue(filters) {
        const res = await get(DUE + query({ state: 'open', limit: LIST_LIMIT, ...filters }));
        const counts = res.data && typeof res.data.counts === 'object' && res.data.counts ? res.data.counts : null;
        return { ...res, items: rows(res.data, 'due').map(due), counts };
    }

    async function loadPlans() {
        const res = await get(PLANS);
        return { ...res, items: rows(res.data, 'plans').map(plan) };
    }

    async function loadSuggested() {
        const res = await get(SUGGESTED + query({ lang: window.currentLang }));
        return { ...res, items: rows(res.data, 'plans', 'suggested').map(plan) };
    }

    async function loadChecks(filters) {
        const res = await get(CHECKS + query({ limit: HISTORY_LIMIT, ...filters }));
        return { ...res, items: rows(res.data, 'checks').map(check), total: num(res.data.total) };
    }

    /// Writes reject with Omnia.api.ApiError; the caller shows refusalText(err.code).
    const savePlan = (id, body) => (id ? Omnia.api.put(PLANS + '/' + id, body) : Omnia.api.post(PLANS, body));
    const deletePlan = id => Omnia.api.delete(PLANS + '/' + id);
    /// A suggested plan becomes an active plan, its checklist in the user's language.
    const enableSuggested = id => Omnia.api.post(PLANS + query({ lang: window.currentLang }), { suggested: id });
    const saveCheck = (id, body) => (id ? Omnia.api.put(CHECKS + '/' + id, body) : Omnia.api.post(CHECKS, body));
    const deleteCheck = id => Omnia.api.delete(CHECKS + '/' + id);

    Omnia.maintenance = Omnia.maintenance || {};
    Omnia.maintenance.api = {
        CATEGORY_KEYS, STATE_KEYS, PLAN_KIND_KEYS, DUE_KEYS, KIND_KEYS, SIGNAL_KEYS, SEVERITY_KEYS, DEVICE_PAGES, ASSET_LIMIT,
        num, text, label, when, today, refusalText,
        loadAssets, loadSignals, loadSignalSummary, loadDue, loadPlans, loadSuggested, loadChecks,
        savePlan, deletePlan, enableSuggested, saveCheck, deleteCheck
    };
})(window);
