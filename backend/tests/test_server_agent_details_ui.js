// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Session 20b-srv C: server details of an Omnia agent (frontend/js/views/server_agent_details.js)
// driven with GET /api/endpoint/agents/:id/details mocked. Checks: every key exists in the five
// languages; load, throughput, partitions with their forecast, interfaces and services are shown;
// values the agent did not measure are "—"; the first status says the rates come later; every
// device value is escaped; an error and an empty agent have their own text; a slower older answer
// does not overwrite a newer one.
//
//   node backend/tests/test_server_agent_details_ui.js
const assert = require('assert');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');
const read = rel => fs.readFileSync(path.join(ROOT, rel), 'utf8');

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
const E = (key, params) => escapeHTML(t(key, params));

const SRC = read('frontend/js/views/server_agent_details.js');
{
    const keys = new Set(SRC.match(/'(server_agent|endpoint)\.[a-z_.]+'/g).map(k => k.slice(1, -1)));
    for (const [lang, table] of Object.entries(LOCALES)) {
        for (const key of keys) assert.ok(typeof table[key] === 'string' && table[key].length > 0, `${lang} ${key}`);
    }
}

const EVIL = '"><img src=x onerror=alert(1)>';
const DETAILS = {
    status: 'success', agent_id: 7, sample_ts: 1_763_200_000, extras_ts: 1_763_200_000,
    load: { one: 0.5, five: 0.25, fifteen: 1 },
    disk_io: { read_bps: 1500, write_bps: 2_500_000 },
    net: { rx_bps: 999, tx_bps: 12_000, interfaces: [{ name: 'eth0' + EVIL, rx_bps: 999, tx_bps: 12_000 }] },
    uptime_secs: 90_000,
    disks: [
        { mount: '/', fs: 'ext4', used_gb: 64, total_gb: 100, used_percent: 64 },
        { mount: '/var' + EVIL, fs: 'xfs' + EVIL, used_gb: 95, total_gb: 100, used_percent: 95 },
        { mount: '/boot', fs: 'vfat', used_gb: 0.1, total_gb: 0.5, used_percent: null }
    ],
    services: [{ name: 'nginx', state: 'failed' }, { name: 'ssh' + EVIL, state: 'running' }, { name: 'x', state: 'rm -rf' }],
    forecast: [
        { mount: '/', percent_now: 64, per_day: 2, days_to_full: 18, points: 29 },
        { mount: '/var' + EVIL, percent_now: 95, per_day: -1, days_to_full: null, points: 29 },
        { mount: '/boot', percent_now: null, per_day: null, days_to_full: null, points: 3 }
    ]
};

let reply = { ok: true, status: 200, data: DETAILS };
const calls = [];
let hold = null;
global.Omnia = {
    api: {
        get: async (url, opts) => {
            calls.push([url, opts]);
            if (hold) await hold;
            if (reply instanceof Error) throw reply;
            return typeof reply === 'function' ? reply(url) : reply;
        }
    }
};
new Function('window', SRC)(global);
const view = Omnia.serverAgent.details;
const slot = () => ({ innerHTML: '' });

(async () => {
    // ---- a full answer
    let s = slot();
    await view.open(s, 7);
    assert.deepStrictEqual(calls[0], ['/api/endpoint/agents/7/details', { withStatus: true }]);
    let html = s.innerHTML;
    assert.ok(html.includes(E('server_agent.title')));
    assert.ok(html.includes('0.50 / 0.25 / 1.00'), 'load average');
    assert.ok(html.includes('1.5 kB/s / 2.5 MB/s'), 'disk read / write');
    assert.ok(html.includes('999 B/s / 12.0 kB/s'), 'network in / out');
    assert.ok(html.includes(E('endpoint.uptime', { d: 1, h: 1 })));
    assert.ok(html.includes('<meter min="0" max="100" low="80" high="90" optimum="0" value="64.0"></meter>'));
    assert.ok(html.includes(E('server_agent.forecast.days', { n: 18 })), 'growing disk: a date');
    assert.ok(html.includes(E('server_agent.forecast.stable')), 'shrinking disk: no date');
    assert.ok(html.includes(E('server_agent.forecast.wait')), 'too little history');
    assert.ok(html.includes('<span class="endpoint-bad">95.0 %</span>'), 'a nearly full disk is red');
    assert.ok(!html.includes(E('server_agent.rates_pending')));
    assert.ok(html.includes(`nginx: <span class="endpoint-bad">${E('endpoint.service.failed')}</span>`));
    assert.ok(html.includes(`x: <span class="endpoint-muted">${E('endpoint.service.unknown')}</span>`), 'unknown state');
    assert.ok(!html.includes('<img') && html.includes(escapeHTML(EVIL)), 'device values are escaped');

    // ---- first status of an agent: no rates yet, no load (Windows)
    reply = { ok: true, status: 200, data: { ...DETAILS, load: null, disk_io: null, net: null, forecast: [] } };
    s = slot();
    await view.open(s, 8);
    html = s.innerHTML;
    assert.ok(html.includes(E('server_agent.rates_pending')));
    assert.ok(html.includes(`<dt>${E('server_agent.load')}</dt><dd>—</dd>`), 'not measured is a dash');
    assert.ok(!html.includes(E('server_agent.interfaces')), 'no interface table without rates');

    // ---- an agent that never sent a status, an error
    reply = { ok: true, status: 200, data: { status: 'success', sample_ts: null, extras_ts: null, disks: [], services: [], forecast: [] } };
    s = slot();
    await view.open(s, 9);
    assert.ok(s.innerHTML.includes(E('server_agent.empty')));
    reply = { ok: false, status: 500, data: null };
    s = slot();
    await view.open(s, 9);
    assert.ok(s.innerHTML.includes(E('server_agent.error')) && s.innerHTML.includes('role="alert"'));
    reply = new Error('offline');
    s = slot();
    await view.open(s, 9);
    assert.ok(s.innerHTML.includes(E('server_agent.error')));

    // ---- bad ids are ignored; a slower older answer does not overwrite a newer one
    const before = calls.length;
    await view.open(slot(), 'x');
    await view.open(slot(), -3);
    await view.open(null, 4);
    assert.strictEqual(calls.length, before);
    let release;
    hold = new Promise(r => { release = r; });
    reply = url => ({ ok: true, status: 200, data: { ...DETAILS, load: url.includes('/10/') ? { one: 9, five: 9, fifteen: 9 } : DETAILS.load } });
    const older = slot();
    const first = view.open(older, 10);
    hold = null;
    const newer = slot();
    await view.open(newer, 11);
    release();
    await first;
    assert.ok(newer.innerHTML.includes('0.50 / 0.25 / 1.00'));
    assert.ok(!older.innerHTML.includes('9.00'), 'the older answer is dropped');

    // ---- pure helpers
    assert.strictEqual(view.rate(null), '—');
    assert.strictEqual(view.rate(-1), '—');
    assert.strictEqual(view.rate(true), '—');
    assert.strictEqual(view.rate(5e12), '5.0 TB/s');
    assert.deepStrictEqual(view.forecastOf({ per_day: 0.5, days_to_full: 0 }), { text: t('server_agent.forecast.full'), cls: 'endpoint-bad' });
    assert.deepStrictEqual(view.forecastOf({ per_day: 0.05, days_to_full: null }), { text: t('server_agent.forecast.later'), cls: 'endpoint-ok' });
    assert.strictEqual(view.forecastOf({ per_day: 1, days_to_full: 45 }).cls, 'endpoint-warn');
    assert.strictEqual(view.forecastOf(undefined).text, t('server_agent.forecast.wait'));

    // ---- mounted in the agent detail panel with one slot and one call
    const detail = read('frontend/js/views/endpoint_agent_detail.js');
    assert.ok(detail.includes('<div id="server-agent-details-slot"></div>'));
    assert.ok(detail.includes("Omnia.serverAgent.details.open(state.slot.querySelector('#server-agent-details-slot'), agentId)"));
    assert.ok(read('frontend/app.js').includes("'js/views/server_agent_details.js'"));
    console.log('server agent details UI: ok');
})().catch(e => {
    console.error(e);
    process.exit(1);
});
