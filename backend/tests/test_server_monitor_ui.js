// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Session 20d: the Server area (frontend/js/views/server_monitor*.js) shows what a server really
// sends. Checks: values a server does not send (disk throughput, IOPS, SMART, database latency,
// services) are a dash or "not reported", never invented numbers or "healthy"; no made-up memory
// leak verdict; the actions that act on the Omnia machine (stop a process, clean the disk, test a
// backup) are not offered for a remote server's PIDs; the "Ports & software" tab mounts the server
// inventory once (not on every poll), opens the linked agent's detail and says how to link it;
// no invented "Site 2" name for a node; hostile values from a server are escaped.
//
//   node backend/tests/test_server_monitor_ui.js
const assert = require('assert');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');
const read = rel => fs.readFileSync(path.join(ROOT, rel), 'utf8');

new Function('window', read('frontend/js/core.js').match(/window\.escapeHTML = function[\s\S]*?\n\};/)[0])(global);
const host = {};
new Function('window', read('frontend/js/locales/en.js'))(host);
const EN = host.omniaLocales.en;
global.t = (key, params = {}) => {
    if (!(key in EN)) throw new Error('missing key ' + key);
    return EN[key].replace(/\{(\w+)\}/g, (m, name) => (name in params ? String(params[name]) : m));
};
global.tOpt = key => EN[key];
const E = key => escapeHTML(t(key));
const EVIL = '<img src=x onerror=alert(1)>';

// ---- a minimal page: elements by id, the wrapper's class list, no timers
const elements = new Map();
const el = id => {
    if (!elements.has(id)) elements.set(id, { id, innerHTML: '', style: {}, querySelector: sel => el(sel.replace(/^#/, '')) });
    return elements.get(id);
};
const wrapperClasses = new Set();
global.window = global;
global.document = {
    getElementById: id => el(id),
    querySelector: sel => (sel === '.server-monitor-wrapper' ? { classList: { toggle: (c, on) => (on ? wrapperClasses.add(c) : wrapperClasses.delete(c)), add() {}, remove() {} } } : null),
    querySelectorAll: () => []
};
global.setInterval = () => 1;
global.clearInterval = () => {};
console.warn = () => {};
console.error = () => {};

let metrics = {};
let nodes = [{ id: 'local', name: 'omnia', status: 'online' }];
global.Omnia = {
    api: {
        get: async url => (url.startsWith('/api/server/nodes') ? { status: 'success', nodes } : metrics),
        ApiError: class extends Error {}
    }
};
const mounted = [];
const opened = [];
Omnia.hostInventory = {
    list: {
        mount: slot => { mounted.push(slot); return Promise.resolve(); },
        open: (kind, id) => opened.push([kind, id])
    }
};

for (const file of ['server_monitor_widgets', 'server_monitor_overview', 'server_monitor_details', 'server_monitor', 'server_monitor_actions']) {
    new Function(read(`frontend/js/views/${file}.js`))();
}
const SM = Omnia.serverMonitor;

// what the Python server agent sends now (session 20d): no disk I/O, SMART, database, TLS, backup or security block
function remotePayload(extra = {}) {
    return Object.assign({
        status: 'success', active_server_id: 'test-01',
        server_node: { id: 'test-01', name: 'Test server', type: 'remote' },
        server_info: { hostname: EVIL, os: 'Linux 6.8.0 (ubuntu 24.04)', uptime_formatted: '1d 0h 0m 0s', cpu_temperature_c: null },
        stats: { cpu_usage: { current: 5, min: 1, max: 9, avg: 4 }, used_memory: { current: 900, min: 800, max: 1000, avg: 900 } },
        cpu_history: [{ cpu: 5 }, { cpu: 6 }],
        hardware: {
            cpu_overall_pct: 5, cpu_cores_pct: [5, 6], memory: { total_mb: 2000, used_mb: 900, free_mb: 1100, percent: 45 },
            disk: { total_gb: 100, used_gb: 40, free_gb: 60, percent: 40, transfer_mb_s: null, iops_rate: null, smart_status: null },
            network: { transfer_mb_s: 0.25, total_sent_mb: 1, total_recv_mb: 2, interfaces: [] }
        },
        processes: { top_consumers: [{ pid: 4242, name: EVIL, cpu_percent: 1, memory_percent: 2, threads: 1, handles: 3, user: '' }] },
        services: { list: [] },
        proactive_alarms: []
    }, extra);
}

// ---- values that were not sent are not invented
{
    const html = SM.renderSysGaugeOverview(remotePayload());
    assert(!/Healthy|Verified/.test(html), 'no invented SMART state');
    assert(html.includes(E('server_not_read')), 'SMART shows "not read"');
    assert(!html.includes('0 ms'), 'no invented database latency for a remote server');
    assert(!html.includes('N/D'), 'no untranslated N/D');
    const iops = SM.renderCounterCard('IOPS', undefined, 'IOPS');
    assert(iops.includes('—') && !/>\s*0 <span/.test(iops), 'a statistic that was not sent is a dash, not 0');
    assert(SM.renderCounterCard('CPU', { current: 5, min: 1, max: 9, avg: 4 }, '%').includes('5.0'));

    const disk = SM.renderDiskDetail(remotePayload());
    assert(!disk.includes('0 IOPS') && !disk.includes('0 MB/s') && !disk.includes('OK<'), 'disk I/O and SMART are not invented');
    assert(SM.renderNetworkDetail(remotePayload()).includes('0.25 MB/s'), 'the real network rate is shown');
    assert(SM.renderNetworkDetail(remotePayload()).includes(E('server_not_reported')), 'no interfaces: not reported');

    const memory = SM.renderMemoryDetail(remotePayload());
    assert(!/24 hours|Leak/i.test(memory), 'no memory leak verdict nothing computes');
    assert(!('server_mem_leak_ok' in EN) && !('server_node_remote' in EN), 'removed keys stay removed');
}

// ---- the actions act on the Omnia machine: never offered for a remote server's processes
{
    const remote = SM.renderServicesDetail(remotePayload());
    assert(!remote.includes('triggerKillProcess'), 'no "stop process" for a remote PID');
    assert(remote.includes(E('server_remote_actions_note')));
    assert(remote.includes(E('server_not_reported')), 'no services sent: not reported');
    assert(!remote.includes(EVIL) && remote.includes(escapeHTML(EVIL)), 'process names are escaped');

    const local = SM.renderServicesDetail(Object.assign(remotePayload(), { active_server_id: undefined }));
    assert(local.includes('triggerKillProcess') && !local.includes(E('server_remote_actions_note')), 'the local machine keeps its actions');

    assert(SM.renderSecurityDetail(remotePayload()).includes(E('server_sec_remote_none')), 'no invented security summary');
    assert(SM.renderBackupDetail(remotePayload()).includes(E('server_bk_remote_none')), 'no invented backup');
    assert(!SM.renderBackupDetail(remotePayload()).includes('triggerServerTestRestore'));
    assert(SM.renderAutomationDetail(remotePayload()).includes(E('server_remote_actions_note')));
    const html = read('frontend/js/views/server_monitor.js');
    assert(/id="server-btn-clean-disk" class="btn server-local-only"/.test(html) && /id="server-btn-test-backup" class="btn server-local-only"/.test(html));
    assert(/\.server-remote-node \.server-local-only\s*\{\s*display: none/.test(read('frontend/css/server_monitor.css')));
    assert(read('frontend/index.html').includes('css/server_monitor.css'));
}

// ---- the page: node names, the wrapper class, the "Ports & software" tab
(async () => {
    const container = { innerHTML: '' };
    nodes = [{ id: 'local', name: 'omnia', status: 'online' }, { id: 'server-sede2', name: 'srv-a', status: 'online' }];
    metrics = Object.assign(remotePayload(), { active_server_id: undefined, server_node: undefined });
    await window.renderServerMonitorView(container);
    assert(container.innerHTML.includes(`switchServerTab`) && container.innerHTML.includes('id="sysgauge-nav-inventory"') && container.innerHTML.includes(t('server_tab_inventory')), 'the tab is in the rail');
    assert(el('server-node-select').innerHTML.includes('srv-a'), 'a node shows the name it sent, never an invented site name');
    assert(!wrapperClasses.has('server-remote-node'));

    // the local machine: the list of every inventoried server, no link
    window.switchServerTab('inventory');
    await new Promise(r => setImmediate(r));
    assert.strictEqual(mounted.length, 1);
    assert(el('server-subview-workspace').innerHTML.includes(E('server_inv_local')));
    await window.fetchServerTelemetry(false); // a poll does not rebuild the mounted list
    assert.strictEqual(mounted.length, 1, 'not re-mounted on every poll');

    // a remote server linked to its agent: the detail opens; the actions are hidden
    metrics = remotePayload({ server_node: { id: 'test-01', name: 'Test server', inventory: { kind: 'agent', id: 7 } } });
    window.selectServerNode('test-01');
    await new Promise(r => setImmediate(r));
    await new Promise(r => setImmediate(r));
    assert.strictEqual(mounted.length, 2, 'another node mounts the list again');
    assert.deepStrictEqual(opened, [['agent', 7]]);
    assert(el('server-subview-workspace').innerHTML.includes(E('server_inv_linked')));
    assert(wrapperClasses.has('server-remote-node'), 'local-only actions hidden for a remote node');

    // a remote server without a link: how to link it, nothing opened
    metrics = remotePayload();
    await window.fetchServerTelemetry(false);
    window.switchServerTab('services');
    window.switchServerTab('inventory');
    await new Promise(r => setImmediate(r));
    assert(el('server-subview-workspace').innerHTML.includes(E('server_inv_not_linked')));
    assert.strictEqual(opened.length, 1);

    console.log('server monitor UI: ok');
})().catch(e => {
    console.log(e);
    process.exit(1);
});
