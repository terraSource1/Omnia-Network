// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Session 4d (page review, A): the "IT diagnostics" page keeps only what no other page shows and
// every number on it, and on the home view's network summary, is true.
// - the page has three tabs (monitor, ping, history); its inventory, scan and 3D map tabs, which
//   repeated the Hardware inventory, the LAN scanner and the Network infrastructure pages, are gone
//   with their modules; the device counts on top, repeated from the home view, are gone too;
// - the ping tab shows the measured latency and failed pings, and '—' instead of 0 % with no device;
// - a signal is shown only when it was measured (a device on an access point), never the -60 dBm
//   database default; the stability average shows '—' when it could not be loaded, never 92 %;
// - the menu and the router open the page to the Admin level: Administrator and IT Manager;
// - the home view's network summary counts each device once (the server's totals).
//
//   node backend/tests/test_it_diagnostics_ui.js
const assert = require('assert');
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const ROOT = path.join(__dirname, '..', '..');
const read = rel => fs.readFileSync(path.join(ROOT, rel), 'utf8');

const LOCALES = {};
for (const lang of ['it', 'de', 'en', 'fr', 'es']) {
    const host = {};
    new Function('window', read(`frontend/js/locales/${lang}.js`))(host);
    LOCALES[lang] = host.omniaLocales[lang];
}
const EN = LOCALES.en;

// ---- 1. the duplicate tabs and their modules are gone
const app = read('frontend/app.js');
for (const file of ['it_assets_scanner.js', 'network_3d_topology.js', 'topology_threat_radar.js']) {
    assert.ok(!fs.existsSync(path.join(ROOT, 'frontend/js/views', file)), `${file} is removed`);
    assert.ok(!app.includes(`js/views/${file}`), `app.js no longer loads ${file}`);
}
for (const key of ['it.assets.nav.monitor', 'it.assets.nav.ping', 'it.assets.nav.history', 'it.assets.history.kpi_avg_window',
    'it.assets.history.th_alarms', 'it.assets.history.th_disconnects', 'it_kpi_critical_signal', 'it_kpi_access_points']) {
    for (const [lang, table] of Object.entries(LOCALES)) assert.ok(typeof table[key] === 'string' && table[key], `${lang}: ${key}`);
}
for (const key of ['it.assets.nav.inventory', 'it.assets.nav.scan', 'it.assets.nav.structure', 'it_kpi_monitored', 'it_kpi_online',
    'it_kpi_offline', 'it.assets.history.kpi_optimal_coverage', 'radar_title']) {
    for (const [lang, table] of Object.entries(LOCALES)) assert.ok(!(key in table), `${lang}: ${key} is no longer used`);
}
console.log('ok   duplicate tabs, modules and their texts removed');

// ---- 2. the page driven with the overview mocked
const elements = {};
const element = id => (elements[id] = elements[id] || { id, innerHTML: '', innerText: '', style: {}, classList: { toggle() {} } });
const OVERVIEW = {
    status: 'success',
    stats: { total_assets: 2, online_assets: 1, offline_assets: 1, critical_signal_assets: 1, maintenance_assets: 0 },
    access_points: [{ MAC_AP: 'AP:01', Nome_Fisico: 'ap-1', devices: [
        { Nome: 'wifi-scanner', Tipo_Dispositivo: 'Terminale', Reparto: 'Magazzino', MAC_Address: 'AA:01', IP_Address: '10.0.0.1',
            Stato_Connessione: 'Connesso', Ultimo_MAC_AP: 'AP:01', Nome_AP: 'ap-1', Ultimo_RSSI: -83, Latenza_ms: 12.5, Fallimenti_Ping: 0 }
    ] }],
    unassigned_devices: [
        { Nome: 'wired-printer', Tipo_Dispositivo: 'Stampante', Reparto: 'Ufficio', MAC_Address: 'AA:02', IP_Address: '10.0.0.2',
            Stato_Connessione: 'Disconnesso', Ultimo_MAC_AP: null, Ultimo_RSSI: -60, Latenza_ms: 0, Fallimenti_Ping: 3 }
    ],
    recent_logs: []
};
let overview = OVERVIEW;
let reliabilityOk = true;
const sandbox = {
    console,
    setTimeout: () => 0,
    escapeHTML: value => String(value ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;'),
    t: (key, params = {}) => {
        if (!(key in EN)) throw new Error('missing key ' + key);
        return EN[key].replace(/\{(\w+)\}/g, (m, name) => (name in params ? String(params[name]) : m));
    },
    tOpt: () => '',
    WebSocket: function() { return { readyState: 0 }; },
    document: {
        getElementById: id => elements[id] || null,
        querySelectorAll: () => [],
        createElement: () => ({ style: {} }),
    },
    location: { protocol: 'http:', host: '127.0.0.1:8899' },
    addEventListener() {},
    Omnia: {
        status: { isOnline: d => ['connesso', 'online'].includes(String(d.Stato_Connessione || '').toLowerCase()) },
        pager: { render: () => '' },
        api: {
            get: async url => {
                if (url === '/api/it-assets/overview') return { ok: true, status: 200, data: overview };
                if (url === '/api/it-assets/reliability') {
                    if (!reliabilityOk) throw new Error('offline');
                    return { ok: true, status: 200, data: { devices: [], average_score: null, critical_count: 0, total_evaluated: 0 } };
                }
                if (url.startsWith('/api/it-assets/alarms')) return { ok: true, status: 200, data: { alarms: [], total: 0, unresolved_count: 0 } };
                throw new Error('unexpected ' + url);
            }
        }
    }
};
sandbox.window = sandbox;
sandbox.WebSocket.OPEN = 1;
vm.createContext(sandbox);
for (const file of ['it_assets', 'it_assets_monitor', 'it_assets_diagram']) {
    vm.runInContext(read(`frontend/js/views/${file}.js`), sandbox, { filename: file });
}

(async () => {
    const content = { innerHTML: '' };
    // the page's own elements, as the browser would create them from the markup
    for (const id of ['it-tab-content-area', 'kpi-critical-signal', 'kpi-ap-count', 'ws-status-badge', 'it-live-alerts-container']) element(id);
    await sandbox.renderITAssetsView(content, 'it-assets-monitor', '');
    const shell = content.innerHTML;
    const tabs = [...shell.matchAll(/data-tab="([^"]+)"/g)].map(m => m[1]);
    assert.deepStrictEqual(tabs, ['monitor', 'ping', 'history'], 'three tabs');
    for (const gone of ['kpi-total-assets', 'kpi-online-assets', 'kpi-offline-assets', 'it-tabs-nav', 'openNewAssetModal']) {
        assert.ok(!shell.includes(gone), `${gone} is gone from the page`);
    }
    assert.strictEqual(elements['kpi-critical-signal'].innerText, 1, 'critical signal from the server');
    assert.strictEqual(elements['kpi-ap-count'].innerText, 1);

    // monitor tab: the measured signal of the Wi-Fi device, none for the wired printer
    let html = elements['it-tab-content-area'].innerHTML;
    assert.ok(html.includes('(-83 dBm)'), 'the measured signal is shown');
    assert.ok(!html.includes('-60 dBm'), 'the database default is not a reading');
    assert.ok(html.includes('12.5 ms'), 'the measured latency');
    assert.strictEqual(sandbox.Omnia.it.measuredRssi({ Ultimo_MAC_AP: '', Ultimo_RSSI: -60 }), null);
    assert.strictEqual(sandbox.Omnia.it.measuredRssi({ Ultimo_MAC_AP: 'AP:01', Ultimo_RSSI: -70 }), -70);
    assert.strictEqual(sandbox.Omnia.it.measuredRssi({ Ultimo_MAC_AP: 'AP:01', Ultimo_RSSI: null }), null);

    // ping tab: failed pings and the reach rate from the overview
    sandbox.switchITTab('ping');
    html = elements['it-tab-content-area'].innerHTML;
    assert.ok(/u-c-danger">\s*3\s*<\/td>/.test(html), 'the failed pings of the printer');
    assert.ok(html.includes('>50%<'), 'one of two devices answers');
    overview = { ...OVERVIEW, stats: {}, access_points: [], unassigned_devices: [] };
    await sandbox.loadITAssetsData(false);
    html = elements['it-tab-content-area'].innerHTML;
    assert.ok(html.includes('>—<') && !html.includes('>0%<'), 'no device, no percentage');
    overview = OVERVIEW;

    // history tab: nothing loaded, nothing invented
    reliabilityOk = false;
    sandbox.switchITTab('history');
    await new Promise(resolve => setImmediate(resolve));
    html = elements['it-tab-content-area'].innerHTML;
    assert.ok(!html.includes('92%') && html.includes('>—<'), 'the stability average is a dash when it could not be loaded');
    console.log('ok   IT diagnostics: three tabs, measured values only, no invented percentages');

    // ---- 3. menu and router: the Admin level, as on the server (Administrator and IT Manager)
    const nav = read('frontend/js/navigation.js');
    const entry = nav.slice(nav.indexOf("key: 'it-assets-hub'"), nav.indexOf("key: 'cloud'"));
    assert.ok(/visible: typeof window\.canDo === 'function' && window\.canDo\('admin'\)/.test(entry), 'menu entry at the Admin level');
    const router = read('frontend/js/router.js');
    assert.ok(!/role !== 'Administrator'/.test(router), 'the router checks the level, not one role name');
    const roles = { Worker: 1, Manager: 2, 'IT Manager': 3, Administrator: 3 };
    for (const [role, level] of Object.entries(roles)) {
        const out = { innerHTML: '' };
        const view = { replaceChildren(child) { Object.assign(out, child); this.child = child; } };
        let rendered = null;
        const ctx = {
            currentUser: { role },
            sessionStorage: { setItem() {} },
            escapeHTML: sandbox.escapeHTML,
            t: key => key,
            Omnia: { access: {}, nav: {} },
            document: { querySelector: () => view, createElement: () => ({ innerHTML: '' }) },
            renderITAssetsView: async () => { rendered = role; },
        };
        ctx.window = ctx;
        ctx.canDo = need => need === 'admin' && level >= 3;
        vm.createContext(ctx);
        vm.runInContext(router, ctx);
        await ctx.loadView('it-assets-monitor', '');
        assert.strictEqual(rendered === role, level >= 3, `${role}: IT diagnostics ${level >= 3 ? 'opens' : 'is refused'}`);
    }
    console.log('ok   menu and router open IT diagnostics to Administrator and IT Manager only');

    // ---- 4. home view: the Structure Monitor is the places page and gets the main subnet
    const places = {
        content: { innerHTML: '', firstElementChild: {}, querySelector: () => null },
        t: (key, params = {}) => `${key}${JSON.stringify(params)}`,
        escapeHTML: sandbox.escapeHTML,
        getAppContentArea: () => null,
        Omnia: {
            api: {
                get: async url => {
                    if (url === '/api/it-assets/scan-config') return { ok: true, status: 200, data: { subnet_filter: '10.0.0.0/24' } };
                    return { ok: true, status: 200, data: {} };
                }
            }
        }
    };
    let rendered = null;
    places.Omnia.places = { render: async (content, options) => { rendered = options; } };
    places.window = places;
    vm.createContext(places);
    vm.runInContext(read('frontend/js/views/fleet_sectors.js'), places);
    await places.renderMonitorStrutturaView(places.content);
    assert.deepStrictEqual(JSON.parse(JSON.stringify(rendered)), { subnet: '10.0.0.0/24' }, 'the Structure Monitor is the places page and gets the main subnet');
    console.log('ok   home view: places page with the main subnet');
    console.log('IT diagnostics and home numbers: all tests passed');
})().catch(err => {
    console.error(err);
    process.exit(1);
});
