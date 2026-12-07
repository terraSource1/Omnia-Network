// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Shared set-up of the places UI tests (session 4p): English locale, a mocked API that records every
// request, a window with roles, toasts and a confirm dialog, and a fake page whose elements keep what is
// written into them. Not a test itself (no test_ prefix).
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');
const read = rel => fs.readFileSync(path.join(ROOT, rel), 'utf8');
const LANGS = ['it', 'de', 'en', 'fr', 'es'];

const EVIL = '<img src=x onerror=alert(1)>';

function locale(lang) {
    const host = {};
    new Function('window', read(`frontend/js/locales/${lang}.js`))(host);
    return host.omniaLocales[lang];
}

const counts = (online, offline) => ({ online, offline, total: online + offline });
const TREE = () => ({
    counts: counts(60, 4), status: 'warning', unassigned: { total: 9 }, pending_departments: null, sedi_without_place: [], report: null,
    sites: [
        {
            id: 1, name: `HQ ${EVIL}`, legacy_location: 'Hannover', status: 'ok', counts: counts(3, 0),
            zones: [
                { id: 11, name: 'Reception', label: '', department: '', sort_order: 0, status: 'ok', counts: counts(1, 0) },
                { id: 12, name: `Lab ${EVIL}`, label: `Tower ${EVIL} · Floor 1`, department: `QA ${EVIL}`, sort_order: 1, status: 'ok', counts: counts(2, 0) },
                { id: 13, name: 'Server room', label: 'Tower · Floor 1', department: '', sort_order: 2, status: 'empty', counts: counts(0, 0) },
                { id: 14, name: 'Archive', label: '', department: 'Ops', sort_order: 3, status: 'empty', counts: counts(0, 0) },
            ],
        },
        {
            id: 2, name: 'Warehouse', legacy_location: '', status: 'warning', counts: counts(2, 2),
            zones: [{ id: 21, name: 'Picking', label: 'Hall A', department: 'Ops', sort_order: 0, status: 'warning', counts: counts(2, 2) }],
        },
        { id: 3, name: 'Branch', legacy_location: '', status: 'critical', counts: counts(0, 1), zones: [{ id: 31, name: 'Shop', label: '', department: '', sort_order: 0, status: 'critical', counts: counts(0, 1) }] },
    ],
});
const dev = (kind, id, name, state) => ({ kind, id, name, device_type: 'PC', ip: `10.0.0.${id}`, department: 'QA', state });
const DEVICES = () => ({
    site_id: 1,
    zones: {
        11: [dev('hardware', 1, 'PC-RECEPTION', 'online')],
        12: [dev('hardware', 2, `PRINTER ${EVIL}`, 'online'), dev('ot', 3, 'PLC-1', 'offline')],
    },
});
const UNPLACED = () => ({
    total: 3, limit: 200,
    devices: [
        { kind: 'hardware', id: 7, name: `PC-AMM ${EVIL}`, device_type: 'PC', ip: '10.0.0.7', department: 'Ops', suggested_zone_id: 14 },
        { kind: 'hardware', id: 8, name: 'TERM-9', device_type: 'Terminal', ip: '10.0.0.8', department: '' },
        { kind: 'ot', id: 9, name: 'PLC-9', device_type: 'PLC', ip: '10.0.0.9', department: 'Ops', suggested_zone_id: 99999 },
    ],
});

// opts: {admin, manage}. Returns the environment; load the modules with env.load(['places_view', ...]).
function setup(opts = {}) {
    const env = { admin: opts.admin !== false, manage: opts.manage !== false, calls: [], toasts: [], confirm: true, els: {}, handler: null, tree: TREE(), storage: {} };
    const EN = locale('en');
    global.escapeHTML = new Function('window', `${read('frontend/js/core.js').match(/window\.escapeHTML = function[\s\S]*?\n\};/)[0]}; return window.escapeHTML;`)({});
    global.t = (key, params = {}) => (key in EN ? EN[key].replace(/\{(\w+)\}/g, (m, name) => (name in params ? String(params[name]) : m)) : key);
    const win = {
        canDo: level => (level === 'admin' ? env.admin : env.manage),
        showToast: (message, type) => env.toasts.push([type, message]),
        showConfirmDialog: async () => env.confirm,
        sessionStorage: { getItem: k => (k in env.storage ? env.storage[k] : null), setItem: (k, v) => { env.storage[k] = v; } },
    };
    global.window = win;
    const el = id => env.els[id] || (env.els[id] = { id, innerHTML: '', textContent: '', value: '', focus() { env.focused = id; }, contains: () => false });
    env.el = el;
    env.field = (id, value) => { env.els[id] = { id, value, focus() { env.focused = id; } }; };
    env.root = { innerHTML: '', querySelector: sel => el(sel.slice(1)), querySelectorAll: () => [] };
    global.document = { getElementById: id => env.els[id] || null, activeElement: null, querySelector: () => env.checked || null };
    async function call(method, url, body, options) {
        env.calls.push([method, url, body === undefined ? undefined : JSON.parse(JSON.stringify(body))]);
        let res = env.handler ? env.handler(method, url, body) : undefined;
        if (res === undefined) {
            if (method === 'GET' && url === '/api/structure/tree') res = { data: env.tree };
            else if (method === 'GET' && /^\/api\/structure\/sites\/1\/devices$/.test(url)) res = { data: DEVICES() };
            else if (method === 'GET' && url.startsWith('/api/structure/unplaced')) res = { data: env.unplaced || UNPLACED() };
            else if (method === 'GET' && url === '/api/departments') res = { data: ['QA', 'Ops'] };
            else if (method === 'GET' && url === '/api/structure/legacy-locations') res = { data: { locations: [{ location: `Berlin ${EVIL}` }] } };
            else if (method === 'GET') res = { data: {} };
            else res = { data: { id: 99 } };
        }
        const full = Object.assign({ ok: true, status: 200 }, res);
        full.ok = full.status >= 200 && full.status < 300;
        return options && options.withStatus ? full : full.data;
    }
    global.Omnia = {
        api: {
            get: (url, options) => call('GET', url, undefined, options),
            post: (url, body, options) => call('POST', url, body, options),
            put: (url, body, options) => call('PUT', url, body, options),
            delete: (url, body, options) => call('DELETE', url, undefined, options),
        },
    };
    new Function('window', read('frontend/js/icons.js'))(global);
    env.load = names => names.forEach(n => new Function('window', read(`frontend/js/views/${n}.js`))(win));
    env.writes = () => env.calls.filter(c => c[0] !== 'GET');
    return env;
}

module.exports = { setup, read, locale, LANGS, EVIL, TREE, DEVICES, UNPLACED, dev, counts, ROOT };
