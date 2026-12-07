// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Session 20b-srv A: server history panel (frontend/js/views/server_history_view.js) driven with
// /api/servers/... mocked. Checks: every key in five languages; mount loads the stored metrics and
// then their points in one request, the uptime and the thresholds; charts get the points; server
// values are escaped and ids encoded in the URLs; a server never seen says so instead of showing
// numbers; mounting the same server again does nothing; the range and month switches reload; a
// Read user gets disabled inputs; saving sends the fixed fields to the server or the default and
// maps refusals to their texts; the CSV export asks the server for the file.
//
//   node backend/tests/test_server_history_ui.js
const assert = require('assert');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');
const read = rel => fs.readFileSync(path.join(ROOT, rel), 'utf8');
const SRC = read('frontend/js/views/server_history_view.js');

new Function('window', read('frontend/js/core.js').match(/window\.escapeHTML = function[\s\S]*?\n\};/)[0])(global);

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

// every key of the module (and the threat texts of the backend) exists in the five languages
{
    const keys = new Set(SRC.match(/'server_history\.[a-z0-9_.]+'/g).map(k => k.slice(1, -1)));
    for (const code of read('backend/src/server_history/alerts.rs').match(/Msg::new\("([a-z_.]+)"\)/g)) keys.add('server_msg.' + code.slice(10, -2));
    assert.ok(keys.size > 40 && keys.has('server_msg.server_history.threat.offline'));
    for (const [lang, table] of Object.entries(LOCALES)) {
        for (const key of keys) assert.ok(typeof table[key] === 'string' && table[key].length > 0, `${lang} ${key}`);
    }
}

const EVIL = '"><img src=x onerror=alert(1)>';
const NOW = 1_763_200_000;

// ---- browser stand-ins
let admin = true;
let history = null;
let uptime = null;
let thresholds = null;
let putReply = null;
const calls = [];
const toasts = [];
const draws = [];
const inputs = {};

function input(rule, field, value) {
    inputs[`${rule}.${field}`] = field === 'enabled' ? { checked: value } : { value: String(value) };
}

function makeContainer() {
    let html = '';
    return {
        dataset: {},
        isConnected: true,
        get innerHTML() { return html; },
        set innerHTML(v) { html = v; },
        querySelector(selector) {
            if (selector === '.server-history') return html.includes('class="server-history"') ? {} : null;
            let m = /^canvas\[data-chart="(\w+)"\]$/.exec(selector);
            if (m) return html.includes(`data-chart="${m[1]}"`) ? { chart: m[1] } : null;
            m = /^\[data-rule="(\w+)"\]\[data-field="(\w+)"\]$/.exec(selector);
            if (m) return inputs[`${m[1]}.${m[2]}`] || null;
            return null;
        }
    };
}

const win = {
    canDo: () => admin,
    showToast: (message, type) => toasts.push([message, type]),
    currentLang: 'en'
};
global.window = win;
global.document = { createElement: () => ({ click() { calls.push(['CLICK']); }, remove() {} }), body: { appendChild() {} } };
global.URL = { createObjectURL: () => 'blob:x', revokeObjectURL() {} };
global.setTimeout = fn => fn();
global.Omnia = {
    metricsChart: { draw: (canvas, series, opts) => draws.push([canvas.chart, series, opts]) },
    api: {
        get: async url => {
            calls.push(['GET', url]);
            if (url.includes('/history')) {
                const metric = /[?&]metric=([^&]*)/.exec(url);
                if (!metric) return { ...history, series: [] };
                return history;
            }
            if (url.includes('/uptime')) return uptime;
            return thresholds;
        },
        put: async (url, body) => {
            calls.push(['PUT', url, body]);
            if (putReply instanceof Error) throw putReply;
            return { success: true };
        },
        delete: async url => {
            calls.push(['DELETE', url]);
            return { success: true, removed: true };
        },
        raw: async url => {
            calls.push(['RAW', url]);
            return { ok: true, status: 200, blob: async () => 'csv' };
        }
    }
};
win.Omnia = global.Omnia;
new Function('window', SRC)(win);
const view = global.Omnia.serverHistory;
const settle = () => new Promise(resolve => setImmediate(resolve));

const DEFAULT = { cpu: { enabled: true, percent: 90, minutes: 5 }, mem: { enabled: true, percent: 92, minutes: 5 }, disk: { enabled: true, percent: 90, minutes: 0 }, offline: { enabled: true } };

function seen() {
    history = {
        success: true, range: '24h', from: NOW - 86400, to: NOW,
        metrics: ['cpu.percent', 'disk.percent', `disk.${EVIL}.percent`, 'load.1', 'load.5', 'mem.percent'],
        series: [{ metric: 'cpu.percent', points: [[NOW - 60, 12.5, 10, 15]] }, { metric: 'load.1', points: [[NOW - 60, 0.5, 0.5, 0.5]] }],
        status: { online: false, last_seen: NOW - 600, interval_secs: 60, first_seen: NOW - 9000 }
    };
    uptime = {
        success: true, month: '2025-11', availability: 99.5, online_secs: 9000, offline_secs: 540,
        days: [{ date: '2025-11-14', availability: 99.5, online_secs: 9000, offline_secs: 540 }, { date: '2025-11-15', availability: null, online_secs: 0, offline_secs: 0 }],
        months: [{ month: '2025-11', availability: 99.5 }, { month: EVIL, availability: null }],
        outages: [{ start: NOW - 1000, end: null, secs: 540 }]
    };
    thresholds = { success: true, custom: true, thresholds: DEFAULT, default: DEFAULT, firing: ['cpu', EVIL], max_minutes: 1440 };
}

(async () => {
    // ---- a server with history
    seen();
    const box = makeContainer();
    view.mount(box, 'node', 'web 1/' + EVIL);
    await settle();
    await settle();
    const enc = encodeURIComponent('web 1/' + EVIL);
    const gets = calls.filter(c => c[0] === 'GET').map(c => c[1]);
    assert.ok(gets.includes(`/api/servers/node/${enc}/history?range=24h`), gets.join('\n'));
    const full = gets.find(u => u.includes('&metric='));
    assert.ok(full && full.includes('cpu.percent') && full.includes('load.5') && full.includes(encodeURIComponent(`disk.${EVIL}.percent`)), full);
    assert.ok(!full.includes('net.rx_bps'), 'only stored metrics are asked for');
    assert.ok(gets.includes(`/api/servers/node/${enc}/uptime`) && gets.includes(`/api/servers/node/${enc}/thresholds`));
    const html = box.innerHTML;
    assert.ok(!html.includes('<img src=x'), 'server values are escaped');
    assert.ok(html.includes('&lt;img src=x'), 'the mount and the month are shown escaped');
    assert.ok(html.includes(t('server_history.offline')) && html.includes('99.50 %'), 'state and availability');
    assert.ok(!html.includes('2025-11-15'), 'a day without any period has no availability row');
    assert.ok(html.includes(t('server_history.still_offline')));
    assert.ok(html.includes(t('server_history.thresholds_custom')) && html.includes(t('server_history.use_default')));
    const cpu = draws.find(d => d[0] === 'cpu');
    assert.deepStrictEqual(cpu[1], [{ points: [[NOW - 60, 12.5, 10, 15]] }]);
    assert.deepStrictEqual(draws.find(d => d[0] === 'load')[1].length, 2, 'load.1 and load.5');
    assert.ok(!draws.some(d => d[0] === 'net'), 'no chart without stored data');

    // ---- the same server again: nothing reloaded
    const before = calls.length;
    view.mount(box, 'node', 'web 1/' + EVIL);
    await settle();
    assert.strictEqual(calls.length, before);

    // ---- range and month
    await view.setRange('7d');
    assert.ok(calls.some(c => c[0] === 'GET' && c[1].startsWith(`/api/servers/node/${enc}/history?range=7d&metric=`)));
    await view.setRange('2h');
    await view.setMonth('2025-10');
    assert.ok(calls.some(c => c[0] === 'GET' && c[1] === `/api/servers/node/${enc}/uptime?month=2025-10`));
    const n = calls.length;
    await view.setMonth('"><x');
    assert.strictEqual(calls.length, n, 'a bad month is not sent');

    // ---- save, refusals, default, CSV
    input('cpu', 'enabled', false); input('cpu', 'percent', 75); input('cpu', 'minutes', 10);
    input('mem', 'enabled', true); input('mem', 'percent', 92); input('mem', 'minutes', 5);
    input('disk', 'enabled', true); input('disk', 'percent', 88); input('disk', 'minutes', 0);
    input('offline', 'enabled', true);
    await view.saveThresholds('server');
    const put = calls.filter(c => c[0] === 'PUT').pop();
    assert.strictEqual(put[1], `/api/servers/node/${enc}/thresholds`);
    assert.deepStrictEqual(put[2], { cpu: { enabled: false, percent: 75, minutes: 10 }, mem: { enabled: true, percent: 92, minutes: 5 }, disk: { enabled: true, percent: 88, minutes: 0 }, offline: { enabled: true } });
    await view.saveThresholds('default');
    assert.strictEqual(calls.filter(c => c[0] === 'PUT').pop()[1], '/api/servers/thresholds');
    putReply = Object.assign(new Error('x'), { code: 'invalid_percent' });
    await view.saveThresholds('server');
    assert.deepStrictEqual(toasts.pop(), [t('server_history.error.invalid_percent'), 'error']);
    putReply = Object.assign(new Error('x'), { code: 'whatever' });
    await view.saveThresholds('server');
    assert.deepStrictEqual(toasts.pop(), [t('server_history.save_error'), 'error']);
    putReply = null;
    await view.useDefault();
    assert.ok(calls.some(c => c[0] === 'DELETE' && c[1] === `/api/servers/node/${enc}/thresholds`));
    await view.exportCsv();
    assert.ok(calls.some(c => c[0] === 'RAW' && c[1].endsWith('/uptime?month=2025-11&format=csv')));

    // ---- a Read user: inputs disabled; a server never seen: no numbers
    admin = false;
    history = { success: true, range: '24h', from: NOW - 86400, to: NOW, metrics: [], series: [], status: null };
    uptime = { success: true, month: '2025-11', availability: null, days: [{ date: '2025-11-01', availability: null, offline_secs: 0 }], months: [{ month: '2025-11', availability: null }], outages: [] };
    thresholds = { success: true, custom: false, thresholds: DEFAULT, default: DEFAULT, firing: [], max_minutes: 1440 };
    const other = makeContainer();
    view.mount(other, 'ssh', '3');
    await settle();
    await settle();
    const page = other.innerHTML;
    assert.ok(page.includes(t('server_history.never_seen')) && page.includes(t('server_history.no_data')) && page.includes(t('server_history.no_uptime')));
    assert.ok(!page.includes('100.00 %'), 'never an invented availability');
    assert.ok(page.includes(t('server_history.thresholds_default')) && !page.includes(t('server_history.use_default')));
    assert.ok((page.match(/ disabled>/g) || []).length >= 10, 'a Read user cannot edit the thresholds');

    console.log('OK: server history panel (keys, loading, escaping, charts, ranges, uptime, thresholds, CSV)');
})().catch(err => {
    console.error(err);
    process.exit(1);
});
