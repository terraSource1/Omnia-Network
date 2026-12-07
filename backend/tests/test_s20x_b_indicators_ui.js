// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Session 4d, agent B: every indicator of the Server pages and of the disconnection log says what
// is true. Server page: values the server did not send are dashes (cores, clock, kernel CPU, disk,
// network counters, memory gauges, CPU chart), a failed database count is not "-1 ms", the TLS
// card tells "something listens on 443, certificate not read" from "port 443 not configured", the
// status bar follows the node (offline when it stopped pushing), the security card shows "—" when
// the server could not count, each recent threat carries its status, and the alarm texts match the
// backend (45 s, no WAF). Disconnection log: online / offline / not checked counted like the rows,
// an unknown online time is "—", each drop shows when the device came back and how long it was
// offline (or "still offline"), the search reads the area too, the status filter uses the row's
// state, a live refresh keeps the filters, the log preview says when it shows only the end and
// never claims "status: active". Every server value is escaped.
//
//   node backend/tests/test_s20x_b_indicators_ui.js
const assert = require('assert');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');
const read = rel => fs.readFileSync(path.join(ROOT, rel), 'utf8');

new Function('window', read('frontend/js/core.js').match(/window\.escapeHTML = function[\s\S]*?\n\};/)[0])(global);
const LOCALES = {};
for (const lang of ['it', 'en', 'de', 'fr', 'es']) {
    const host = {};
    new Function('window', read(`frontend/js/locales/${lang}.js`))(host);
    LOCALES[lang] = host.omniaLocales[lang];
}
const EN = LOCALES.en;
global.t = (key, params = {}) => {
    if (!(key in EN)) throw new Error('missing key ' + key);
    return EN[key].replace(/\{(\w+)\}/g, (m, name) => (name in params ? String(params[name]) : m));
};
global.tOpt = key => EN[key];
const E = (key, params) => escapeHTML(t(key, params));
const EVIL = '<img src=x onerror=alert(1)>';

// ---- a minimal page
const elements = new Map();
const el = id => {
    if (!elements.has(id)) elements.set(id, { id, innerHTML: '', innerText: '', value: '', style: {}, querySelector: () => null });
    return elements.get(id);
};
global.window = global;
global.document = {
    getElementById: id => el(id),
    querySelector: () => null,
    querySelectorAll: () => [],
    addEventListener() {}
};
global.addEventListener = () => {};
global.setInterval = () => 1;
global.clearInterval = () => {};
console.warn = () => {};
console.error = () => {};
global.Omnia = { api: { get: async () => ({}), ApiError: class extends Error {} }, fleet: {} };
new Function('window', read('frontend/js/icons.js'))(global); // the views draw their icon buttons with Omnia.icons
new Function(read('frontend/js/status_helpers.js'))();
Omnia.storedValues = { text: v => String(v) };

for (const file of ['server_monitor_widgets', 'server_monitor_overview', 'server_monitor_details']) {
    new Function(read(`frontend/js/views/${file}.js`))();
}
const SM = Omnia.serverMonitor;

// =============================================================== alarm texts match the backend
for (const [lang, texts] of Object.entries(LOCALES)) {
    assert(!/WAF/.test(texts.server_alarm_sec_desc), `${lang}: no WAF that Omnia does not have`);
    assert(texts.server_alarm_offline_desc.includes('45') && !texts.server_alarm_offline_desc.includes('35'), `${lang}: the real 45 s threshold`);
    assert(!('fleet.monitor.log.status_active' in texts), `${lang}: no "status: active" claim`);
}
assert(/REMOTE_SERVER_OFFLINE_AFTER_SECS: f64 = 45\.0/.test(read('backend/src/presence.rs')), 'the texts follow presence.rs');

// =============================================================== the Server page: dashes, not zeros
{
    const bare = { status: 'success', active_server_id: 'n1', server_node: { id: 'n1' }, server_info: {}, stats: {}, hardware: {} };
    const overview = SM.renderSysGaugeOverview(bare);
    assert(!/>\s*0<\/text>/.test(overview) && overview.includes('—'), 'no memory gauge value invented');
    // the shown values (text between tags), not the chart's 0-100 % axis labels
    const shown = [...overview.replace(/<text [^>]*text-anchor="end"[^>]*>[^<]*<\/text>/g, '').matchAll(/>([^<>]*)</g)].map(m => m[1].trim()).filter(Boolean);
    assert(!shown.some(v => /^(0 ?%|0 MB|NaN)$|: 0(\.0)?%?$/.test(v)), 'no 0 % CPU or 0 MB free invented');
    assert(SM.formatMB(null) === '—' && SM.formatMB(undefined) === '—' && SM.formatMB(1536) === '1.50 GB');

    const hardware = SM.renderHardwareDetail(bare);
    assert(hardware.includes('— / —') && !hardware.includes('1 / 1'), 'core counts not sent: dashes, not 1 / 1');
    assert(!hardware.includes('0 MHz') && !/>\s*0%/.test(hardware), 'no 0 MHz clock or 0 % kernel CPU');
    assert(SM.renderHardwareDetail({ server_info: { cpu_physical_count: 4, cpu_count: 8, cpu_frequency_mhz: 2400 }, hardware: { cpu_kernel_pct: 3.5 } })
        .includes('2400 MHz'));

    const disk = SM.renderDiskDetail(bare);
    assert(!disk.includes('srv-meter-fill is-ok') && disk.includes('srv-meter-fill is-unknown'), 'no green empty disk bar for a disk not sent');
    assert(disk.includes(escapeHTML(t('server_disk_used_label').replace('{pct}', '—').replace('{used}', '—').replace('{total}', '—'))));

    const net = SM.renderNetworkDetail({ hardware: { network: { interfaces: [{ name: EVIL, ip: '10.0.0.1', mac: 'aa', isup: true, speed_mbps: 0 }] } } });
    assert(!net.includes('0 drop / 0 err') && !net.includes('0 Mbps') && !net.includes('NaN'), 'counters and speed not sent: dashes');
    assert(!net.includes(EVIL) && net.includes(escapeHTML(EVIL)), 'interface names are escaped');
    assert(SM.renderNetworkDetail({ hardware: { network: { packet_drop_in: 1, packet_drop_out: 0, packet_err_in: 0, packet_err_out: 2 } } }).includes('1 drop / 2 err'));

    // the local machine: a failed database count (-1) and the port 443 states
    const local = { server_info: {}, stats: {}, hardware: {}, services: { database: { query_latency_ms: -1 } }, ssl: { configured: false, status: 'unknown' } };
    const strip = SM.renderSysGaugeOverview(local);
    assert(!strip.includes('-1 ms'), 'a failed latency count is not shown as -1 ms');
    assert(strip.includes(E('server_sec_ssl_unread')) && !strip.includes('N/A'), 'a listener on 443 is not "N/A"');
    assert(SM.renderSysGaugeOverview(Object.assign({}, local, { ssl: { configured: false, status: 'not_active' } })).includes(E('server_sec_ssl_none')));
}

// =============================================================== status bar and security tab
{
    const offline = SM.renderStatusBar({ proactive_alarms: [{ type: 'SERVER_OFFLINE', severity: 'CRITICAL' }] });
    assert(offline.includes(E('server_status_offline')) && !offline.includes(`u-c-ok">${E('server_status_active')}`), 'an offline node is not "active"');
    assert(SM.renderStatusBar({ proactive_alarms: [] }).includes(E('server_status_online')));

    const unknown = SM.renderSecurityDetail({ security: { critical_threats_count: null, failed_logins_last_24h: null, recent_security_events: [] }, ssl: { status: 'unknown' } });
    assert(/srv-big-value u-c-muted">\s*—\s*<\/div>/.test(unknown), 'threats not counted: a grey dash, not a green 0');
    assert(unknown.includes(E('server_sec_ssl_unread')) && !unknown.includes(E('server_sec_ssl_none')), 'a listener on 443 is not "not configured"');

    const events = [
        { type: EVIL, source_ip: '192.0.2.1', details: EVIL, timestamp: '2026-11-18 09:00:00', severity: 'HIGH', status: 'active' },
        { type: 'PORT_SCAN', source_ip: '192.0.2.2', details: 'x', timestamp: '2026-11-17 09:00:00', severity: 'CRITICAL', status: 'resolved' }
    ];
    const tab = SM.renderSecurityDetail({ security: { critical_threats_count: 1, failed_logins_last_24h: 3, recent_security_events: events }, ssl: {} });
    assert(tab.includes(E('server_sec_col_status')) && tab.includes(E('iot.threat_status.active')) && tab.includes(E('iot.threat_status.resolved')), 'each threat says whether it is open');
    assert(tab.includes('server-sec-status is-closed') && tab.includes('srv-row-closed'), 'a resolved threat reads as history');
    assert(!tab.includes(EVIL) && tab.includes(escapeHTML(EVIL)), 'threat values are escaped');
    assert(tab.includes(E('server_sec_threats_hint')));
}

// =============================================================== the disconnection log
global.getAppContentArea = () => null;
for (const file of ['fleet_monitor', 'fleet_monitor_actions', 'fleet_monitor_ws']) {
    new Function(read(`frontend/js/views/${file}.js`))();
}
window.initFleetWebSocket = () => {}; // no socket in the test (the module defines the real one)

const vehicles = [
    { Nome: 'Forklift 1', MAC_Address: 'AA:00:00:00:00:01', IP_Address: '10.0.0.1', Reparto: 'Magazzino Nord', Stato_Connessione: 'Connesso', Conteggio_Disconnessioni: 2, Tempo_Online_Pre_Errore: 3600 },
    { Nome: EVIL, MAC_Address: 'AA:00:00:00:00:02', IP_Address: '10.0.0.2', Reparto: 'Ufficio', Stato_Connessione: 'Disconnesso', Conteggio_Disconnessioni: 1, Tempo_Online_Pre_Errore: null },
    { Nome: null, MAC_Address: 'AA:00:00:00:00:03', IP_Address: '', Reparto: '', Stato_Connessione: null, Conteggio_Disconnessioni: 0 },
    { Nome: 'Tablet', MAC_Address: 'AA:00:00:00:00:04', IP_Address: '10.0.0.4', Reparto: '', Stato_Connessione: 'Online', Conteggio_Disconnessioni: 0 }
];
const disconnections = [
    // newest first: the forklift came back after 2 min; the second device is still down
    { ID: 4, MAC_Address: 'AA:00:00:00:00:02', Nome_Mezzo: EVIL, Data_Disconnessione: '2026-11-18T10:00:00', Durata_Online_Secondi: null, Durata_Online_Formattata: null, Numero_Disconnessioni_Totali: 1, Causa_Rilevata: 'x', Data_Riconnessione: null, Durata_Offline_Secondi: null },
    { ID: 3, MAC_Address: 'AA:00:00:00:00:01', Nome_Mezzo: 'Forklift 1', Data_Disconnessione: '2026-11-18T09:00:00', Durata_Online_Secondi: 3600, Durata_Online_Formattata: '1h 0m 0s', Numero_Disconnessioni_Totali: 2, Causa_Rilevata: 'x', Data_Riconnessione: '2026-11-18T09:02:05', Durata_Offline_Secondi: 125 },
    // an older drop written before reconnections were recorded: its end is unknown
    { ID: 1, MAC_Address: 'AA:00:00:00:00:01', Nome_Mezzo: 'Forklift 1', Data_Disconnessione: '2026-11-01T09:00:00', Durata_Online_Secondi: 600, Durata_Online_Formattata: '10m 0s', Numero_Disconnessioni_Totali: 1, Causa_Rilevata: 'x' }
];

(async () => {
    Omnia.api.get = async url => (url === '/api/fleet/muletti/disconnections'
        ? { ok: true, data: { status: 'success', total_disconnections: 3, retention_days: 60, disconnections, vehicles } }
        : { ok: true, data: {} });
    let content = { innerHTML: '', querySelector: () => null };
    await window.renderFleetMonitorView(content);
    const page = content.innerHTML;

    // KPIs: two online (Connesso, Online), one offline, one not checked yet
    assert(page.includes('2 / 4'), 'online counted like the rows (Connesso and Online)');
    assert(/class="fleet-kpi-offline-value is-alert">1</.test(page), 'offline: the device the monitor marked down only');
    assert(page.includes(E('fleet.monitor.kpi.unchecked', { count: 1 })), 'the device without a state is "not checked yet"');
    assert(page.includes(E('fleet.monitor.kpi.drops_hint', { days: 60 })) && !page.includes('physical log'), 'the drops counter says its 60 days');

    // the history: reconnection, still offline, unknown end, unknown online time
    assert(page.includes(E('fleet.monitor.history.col_back')));
    assert(page.includes(E('fleet.monitor.history.offline_for', { duration: '2m 5s' })), 'the offline time of a drop that ended');
    assert(page.includes(E('fleet.monitor.history.still_offline')), 'the newest drop of a device still down');
    assert.strictEqual((page.match(new RegExp(escapeHTML(t('fleet.monitor.history.still_offline')), 'g')) || []).length, 1);
    assert(!page.includes('nulls') && !page.includes('undefineds'), 'an unknown online time is not "nulls"');
    assert(!page.includes(EVIL) && page.includes(escapeHTML(EVIL)), 'device names are escaped');

    // the rows: three states, the unknown online time before the drop is "—", a null name does not break the page
    const rows = Omnia.fleet.renderFleetTableRows(vehicles);
    const states = [...rows.matchAll(/data-state="(\w+)"/g)].map(m => m[1]);
    assert.deepStrictEqual(states, ['online', 'offline', 'unchecked', 'online']);
    assert(rows.includes(E('fleet.monitor.table.status_unchecked')) && rows.includes('tech-status-dot gray'));
    assert(/⏱️ —/.test(rows), 'dropped with an unknown online time: a dash, not "no drop"');
    assert(!/>\s*(Online|Offline)\s*</.test(rows), 'no untranslated Online/Offline badge');

    // the filters: the search reads the area, the status filter the row state
    const fakeRows = [...rows.matchAll(/<tr ([^>]*)>/g)].map(m => {
        const attrs = Object.fromEntries([...m[1].matchAll(/(data-[\w-]+)="([^"]*)"/g)].map(a => [a[1], a[2]]));
        return { getAttribute: k => attrs[k], style: {} };
    });
    document.querySelectorAll = sel => (sel.includes('fleet-vehicles-tbody') ? fakeRows : []);
    el('fleet-search-input').value = 'magazzino';
    el('fleet-status-filter').value = 'all';
    window.filterFleetTable();
    assert.deepStrictEqual(fakeRows.map(r => r.style.display), ['', 'none', 'none', 'none'], 'the area is searched, as the field says');
    el('fleet-search-input').value = '';
    el('fleet-status-filter').value = 'offline';
    window.filterFleetTable();
    assert.deepStrictEqual(fakeRows.map(r => r.style.display), ['none', '', 'none', 'none'], 'a device not checked yet is not "offline"');
    el('fleet-status-filter').value = 'online';
    window.filterFleetTable();
    assert.deepStrictEqual(fakeRows.map(r => r.style.display), ['', 'none', 'none', ''], 'online: Connesso and Online, not the unchecked one');

    // a live refresh keeps the filters and does not blank the page with a loader
    el('fleet-search-input').value = 'forklift';
    el('fleet-status-filter').value = 'online';
    let loaderShown = false;
    content = {
        _html: 'old', querySelector: sel => (sel === '#fleet-vehicles-tbody' ? {} : null),
        get innerHTML() { return this._html; },
        set innerHTML(v) { if (v.includes('class="loader"')) loaderShown = true; this._html = v; }
    };
    await window.renderFleetMonitorView(content);
    assert(!loaderShown, 'no loader flash on a refresh');
    assert.strictEqual(el('fleet-search-input').value, 'forklift');
    assert.strictEqual(el('fleet-status-filter').value, 'online');
    assert(/LOG_REDRAW_DELAY_MS/.test(read('frontend/js/views/fleet_monitor_ws.js')), 'one redraw after a burst of device events');

    // the log preview: the end of a long file is marked, no "status: active" claim
    const box = el('fleet-raw-log-container');
    const actions = read('frontend/js/views/fleet_monitor_actions.js');
    new Function(actions)();
    Omnia.api.get = async () => ({ ok: true, data: { content: '[2026] DEVICE DISCONNECTED: x\n', truncated: true } });
    await window.refreshRawLogView();
    assert(box.innerText.startsWith('# ' + t('fleet.monitor.log.truncated')), 'the preview says it is only the end');
    Omnia.api.get = async () => ({ ok: true, data: { content: '# header\n' } });
    await window.refreshRawLogView();
    assert(box.innerText.includes(t('fleet.monitor.log.no_disconnections')) && !/STAT|ACTIVE|ATTIVO/.test(box.innerText.replace('# header', '')));

    console.log('server and disconnection log indicators: ok');
})().catch(e => {
    console.log(e);
    process.exit(1);
});
