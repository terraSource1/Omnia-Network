// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Session 19l, part B: the network infrastructure view (frontend/js/views/fleet_infra_*.js,
// fleet_infrastructure.js, honest_quarantine.js) with the routes it reads mocked.
// Checks: the 3D model of a node comes from its `type`, never from its name or address; no
// prediction colour; above 150 nodes every node is a simple shape; geometries and materials are
// shared and disposed; the remembered layout is capped and survives a broken localStorage; the
// graph types come from the recorded device type; the "Threats and metrics" tab is drawn from real
// devices, alerts and CVEs with every server value escaped; "Check again" asks the server to probe
// the firewall again (`?refresh=1`); the NOC kiosk and the made-up actions are gone.
//
//   node backend/tests/test_infra_3d_ui.js
const assert = require('assert');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');
const read = rel => fs.readFileSync(path.join(ROOT, rel), 'utf8');
const run = (rel, ...names) => new Function(...names, read(rel));

new Function('window', read('frontend/js/core.js').match(/window\.escapeHTML = function[\s\S]*?\n\};/)[0])(global);

const EN = (() => {
    const host = {};
    new Function('window', read('frontend/js/locales/en.js'))(host);
    return host.omniaLocales.en;
})();
global.t = (key, params = {}) => {
    if (!(key in EN)) return key;
    return EN[key].replace(/\{(\w+)\}/g, (m, name) => (name in params ? String(params[name]) : m));
};

const EVIL = '<img src=x onerror=alert(1)>';

// ---- localStorage that can be made to fail ----
let storageBroken = false;
const store = new Map();
const localStorageMock = {
    getItem: k => { if (storageBroken) throw new Error('denied'); return store.has(k) ? store.get(k) : null; },
    setItem: (k, v) => { if (storageBroken) throw new Error('denied'); store.set(k, String(v)); },
    removeItem: k => { if (storageBroken) throw new Error('denied'); store.delete(k); },
};

// ---- a minimal THREE that counts what is created and disposed ----
const created = { geometries: 0, materials: 0, disposed: 0 };
class Vec { constructor() { this.x = 0; this.y = 0; this.z = 0; } set(x, y, z) { this.x = x; this.y = y; this.z = z; } }
class Obj3D {
    constructor() { this.children = []; this.position = new Vec(); this.rotation = new Vec(); this.scale = new Vec(); this.scale.set(1, 1, 1); this.userData = {}; }
    add(child) { this.children.push(child); }
}
class Geometry { constructor() { created.geometries++; } dispose() { created.disposed++; } }
class Material { constructor(opts) { created.materials++; this.opts = opts; } dispose() { created.disposed++; } }
const THREE = {
    Group: Obj3D,
    Mesh: class extends Obj3D { constructor(geometry, material) { super(); this.geometry = geometry; this.material = material; } },
    BoxGeometry: Geometry, CylinderGeometry: Geometry, SphereGeometry: Geometry, PlaneGeometry: Geometry, OctahedronGeometry: Geometry,
    MeshStandardMaterial: Material, MeshBasicMaterial: Material,
    Color: class { constructor(hex) { this.hex = hex; } },
};

// ---- the page globals ----
const elements = {};
global.document = {
    getElementById: id => elements[id] || null,
    querySelectorAll: () => [],
    querySelector: () => null,
};
const toasts = [];
const requests = [];
const routes = {};
global.Omnia = {
    fleet: {},
    api: {
        get: async (url) => {
            requests.push(url);
            const bare = url.split('?')[0];
            if (!(url in routes) && !(bare in routes)) throw new Error('no route ' + url);
            const answer = url in routes ? routes[url] : routes[bare];
            if (answer instanceof Error) throw answer;
            return typeof answer === 'function' ? answer() : answer;
        },
    },
};
global.window = {
    localStorage: localStorageMock,
    showToast: (message, type) => toasts.push([message, type]),
    canDo: () => true,
    t: global.t,
    Omnia: global.Omnia,
};

run('frontend/js/views/fleet_infra_nodes3d.js', 'window')(global.window);
const N = Omnia.fleet.infraNodes3d;

// ---------------------------------------------------------------- the model follows the type
assert.strictEqual(N.modelOf({ type: 'firewall' }), 'router');
assert.strictEqual(N.modelOf({ type: 'ap' }), 'router');
assert.strictEqual(N.modelOf({ type: 'server' }), 'server');
assert.strictEqual(N.modelOf({ type: 'switch' }), 'switch');
for (const type of ['endpoint', 'printer', 'mobile', 'iot', undefined]) assert.strictEqual(N.modelOf({ type }), 'desktop', type);
// a name or an address never changes the model
assert.strictEqual(N.modelOf({ type: 'endpoint', hostname: 'core-router', ip: '192.0.2.1' }), 'desktop');
assert.strictEqual(N.modelOf({ type: 'switch', hostname: 'laptop-server', ip: '192.0.2.254' }), 'switch');

// ---------------------------------------------------------------- status colours: no prediction
assert.deepStrictEqual(Object.keys(N.STATUS_COLORS).sort(), ['critical', 'normal', 'warning']);
assert.strictEqual(N.statusOf({ status: 'critical' }), 'critical');
assert.strictEqual(N.statusOf({ status: 'warning' }), 'warning');
assert.strictEqual(N.statusOf({ status: 'safe' }), 'normal');
assert.strictEqual(N.statusOf({ status: 'ai_prediction' }), 'normal');

// ---------------------------------------------------------------- style fallback above 150 nodes
assert.strictEqual(N.MAX_DETAILED_NODES, 150);
assert.strictEqual(N.effectiveStyle(N.STYLE_DEVICES, 150), N.STYLE_DEVICES);
assert.strictEqual(N.effectiveStyle(N.STYLE_SYMBOLS, 150), N.STYLE_SYMBOLS);
assert.strictEqual(N.effectiveStyle(N.STYLE_DEVICES, 151), N.STYLE_SHAPES);
assert.strictEqual(N.effectiveStyle('nonsense', 3), N.STYLE_DEVICES);

// ---------------------------------------------------------------- shared geometries and materials
for (const style of [N.STYLE_DEVICES, N.STYLE_SYMBOLS, N.STYLE_SHAPES]) {
    created.geometries = 0; created.materials = 0; created.disposed = 0;
    const factory = N.createFactory(THREE);
    const kinds = ['firewall', 'server', 'switch', 'endpoint'];
    kinds.forEach((type, i) => factory.create({ id: 'a' + i, type, status: 'safe' }, style));
    const afterOne = factory.sizes();
    for (let i = 0; i < 200; i++) factory.create({ id: 'n' + i, type: kinds[i % 4], status: 'safe' }, style);
    assert.deepStrictEqual(factory.sizes(), afterOne, `style ${style}: 200 more nodes of known kinds add no geometry or material`);
    assert.strictEqual(created.geometries, afterOne.geometries, `style ${style}: one geometry per shape`);
    assert.strictEqual(created.materials, afterOne.materials, `style ${style}: one material per colour`);
    factory.create({ id: 'c', type: 'endpoint', status: 'critical' }, style);
    assert.ok(factory.sizes().materials > afterOne.materials, 'a new status colour adds its materials once');
    const total = factory.sizes().geometries + factory.sizes().materials;
    factory.dispose();
    assert.strictEqual(created.disposed, total, `style ${style}: dispose frees every shared geometry and material`);
    assert.deepStrictEqual(factory.sizes(), { geometries: 0, materials: 0 });
}

// the label sits outside the scaled device: stretching a device never stretches the text
{
    const factory = N.createFactory(THREE);
    const label = new Obj3D();
    const outer = factory.create({ id: 'x', type: 'switch', scaleX: 2, scaleY: 3, scaleZ: 2 }, N.STYLE_DEVICES, label);
    assert.strictEqual(outer.userData.device.scale.y, 3);
    assert.strictEqual(outer.scale.y, 1, 'the outer group is not scaled');
    assert.strictEqual(outer.userData.label, label);
    assert.ok(label.position.y < -11, 'the label moves below a taller device');
    factory.create({ id: 'y', type: 'switch', scaleX: 99, scaleY: -5, scaleZ: NaN }, N.STYLE_DEVICES);
    factory.dispose();
}

// ---------------------------------------------------------------- remembered style and layout
N.styleStore.set(2);
assert.strictEqual(N.styleStore.get(), 2);
N.styleStore.set('9');
assert.strictEqual(N.styleStore.get(), N.STYLE_DEVICES, 'an unknown style falls back to real devices');

for (let i = 0; i < N.MAX_LAYOUT_ENTRIES + 10; i++) {
    N.layoutStore.save({ id: 'dev-' + i, fx: i + 0.123, fy: 1, fz: 2, scaleX: 1.5, scaleY: 2, scaleZ: 1.5 });
}
const saved = N.layoutStore.all();
assert.strictEqual(Object.keys(saved).length, N.MAX_LAYOUT_ENTRIES, 'the layout keeps at most 500 nodes');
assert.ok(!('dev-0' in saved) && 'dev-509' in saved, 'the oldest entries are dropped first');
assert.strictEqual(saved['dev-509'].x, 509.1, 'positions are rounded');
const nodes = [{ id: 'dev-509' }, { id: 'unknown' }];
N.layoutStore.apply(nodes);
assert.deepStrictEqual([nodes[0].fx, nodes[0].fy, nodes[0].fz, nodes[0].scaleY], [509.1, 1, 2, 2]);
assert.strictEqual(nodes[1].fx, undefined);
store.set('omnia_infra3d_layout', JSON.stringify({ evil: { x: 'a', y: 1, z: 2, sx: 1e9, sy: 1e9, sz: 1e9 } }));
const odd = [{ id: 'evil' }];
N.layoutStore.apply(odd);
assert.strictEqual(odd[0].fx, undefined, 'a non-numeric position is ignored');
assert.strictEqual(odd[0].scaleX, 4, 'a stored scale is clamped');
store.set('omnia_infra3d_layout', '{not json');
assert.deepStrictEqual(N.layoutStore.all(), {}, 'a broken stored layout reads as empty');
N.layoutStore.reset();
assert.ok(!store.has('omnia_infra3d_layout'));
storageBroken = true;
assert.doesNotThrow(() => { N.styleStore.set(3); N.layoutStore.save({ id: 'a', fx: 1, fy: 1, fz: 1 }); N.layoutStore.reset(); });
assert.strictEqual(N.styleStore.get(), N.STYLE_DEVICES, 'without storage the default style is used');
assert.deepStrictEqual(N.layoutStore.all(), {});
storageBroken = false;

// ---------------------------------------------------------------- graph built from Omnia's data
run('frontend/js/views/fleet_infra_data.js', 'window')(global.window);
const D = Omnia.fleet.infraData;
const devices = [
    { ID: 1, Nome: 'edge', Tipo_Dispositivo: 'Router', IP_Address: '192.0.2.1', MAC_Address: '02:00:00:00:00:01', Stato_Connessione: 'Connesso', Latenza_ms: 3 },
    { ID: 2, Nome: 'core', Tipo_Dispositivo: 'Switch', IP_Address: '192.0.2.2', Stato_Connessione: 'Connesso' },
    { ID: 3, Nome: 'files', Tipo_Dispositivo: 'NAS', IP_Address: '192.0.2.10', Stato_Connessione: 'Connesso', Porta_Servizio_Stato: 'Aktiv', Dettaglio_Servizio: '445/tcp' },
    { ID: 4, Nome: 'labels', Tipo_Dispositivo: 'Stampante', IP_Address: '192.0.2.20', Stato_Connessione: 'Disconnesso' },
    { ID: 5, Nome: EVIL, Tipo_Dispositivo: 'PC', IP_Address: '192.0.2.30', Stato_Connessione: 'Connesso' },
    // the name says router, the recorded type does not: the type wins
    { ID: 6, Nome: 'router-in-name', Tipo_Dispositivo: 'Tablet', IP_Address: '192.0.2.40', Stato_Connessione: 'Connesso' },
];
const scan = [
    { ip_address: '192.0.2.1', is_default_gateway: true, open_services: { web_management_port_80: true } },
    { ip_address: '192.0.2.50', hostname: 'unregistered', vendor: 'Vendor', status: 'Online', open_services: { raw_printer_port_9100: true } },
];
const threats = { threats: [
    { source_ip: '192.0.2.30', severity: 'CRITICAL' },
    { source_ip: '192.0.2.30', severity: 'WARNING' },
    { source_ip: '192.0.2.20', severity: 'WARNING' },
] };
const graph = D.buildRealGraphFromApi(devices, scan, threats);
const byIp = Object.fromEntries(graph.nodes.map(n => [n.ip, n]));
assert.deepStrictEqual(
    ['192.0.2.1', '192.0.2.2', '192.0.2.10', '192.0.2.20', '192.0.2.30', '192.0.2.40', '192.0.2.50'].map(ip => byIp[ip].type),
    ['firewall', 'switch', 'server', 'printer', 'endpoint', 'mobile', 'endpoint']);
assert.deepStrictEqual(byIp['192.0.2.1'].services, ['80/tcp']);
assert.deepStrictEqual(byIp['192.0.2.10'].services, ['445/tcp']);
assert.deepStrictEqual(byIp['192.0.2.50'].ports, [9100]);
assert.deepStrictEqual([byIp['192.0.2.30'].activeAlerts, byIp['192.0.2.30'].criticalAlerts, byIp['192.0.2.30'].status], [2, 1, 'critical']);
assert.strictEqual(byIp['192.0.2.20'].status, 'warning');
assert.strictEqual(byIp['192.0.2.2'].latencyMs, null, 'no latency is made up');
assert.strictEqual(graph.links.length, graph.nodes.length - 1, 'every node is linked to the gateway');
assert.ok(graph.links.every(l => l.source === byIp['192.0.2.1'].id));
assert.strictEqual(D.buildRealGraphFromApi(devices, [], null).nodes[0].activeAlerts, null, 'unknown alerts stay unknown');

// ---------------------------------------------------------------- "Threats and metrics" tab
run('frontend/js/views/fleet_infra_metrics.js', 'window')(global.window);
routes['/api/it-assets/devices'] = { devices };
routes['/api/it-assets/scan-history/latest'] = { scan: { devices: scan } };
routes['/api/security/threats?limit=200'] = threats;
routes['/api/vuln/assets'] = { lists_downloaded: true, assets: [
    { kind: 'agent', id: 'a1', name: '192.0.2.10', findings: 4, kev: 1, critical: 2 },
    { kind: 'ssh', id: 's1', name: EVIL, findings: 1, kev: 0, critical: 0 },
] };
const container = { innerHTML: '', isConnected: true };

(async () => {
    Omnia.fleet.infraMetrics.render(container);
    assert.ok(container.innerHTML.includes(escapeHTML(t('loading'))), 'the tab is drawn at once, never left empty');
    await new Promise(r => setTimeout(r, 20));
    const html = container.innerHTML;
    assert.ok(!html.includes(EVIL), 'no server value reaches the page unescaped');
    assert.ok(html.includes(escapeHTML(EVIL)), 'the device name is shown escaped');
    for (const ip of ['192.0.2.1', '192.0.2.10', '192.0.2.20', '192.0.2.30', '192.0.2.50']) assert.ok(html.includes(ip), ip);
    assert.ok(html.includes('80/tcp') && html.includes('445/tcp') && html.includes('9100/tcp'), 'open services seen are listed');
    assert.ok(html.includes(escapeHTML(t('infra.metrics.cve_counts', { findings: 4, critical: 2, kev: 1 }))), 'the CVEs of a matching asset are shown');
    assert.ok(html.includes(escapeHTML(t('infra.metrics.cve_not_checked'))), 'a device no scan checked says so');
    assert.ok(!/ai_prediction|IDS\/IPS|Mbps|Gbps/.test(html), 'no made-up traffic or prediction');
    // without the vulnerability route the CVE column says "not measured"
    routes['/api/vuln/assets'] = new Error('404');
    Omnia.fleet.infraMetrics.render(container);
    await new Promise(r => setTimeout(r, 20));
    assert.ok(container.innerHTML.includes(escapeHTML(t('infra.metrics.vulns_unavailable'))), 'a missing vulnerability list is said');
    assert.ok(!container.innerHTML.includes(escapeHTML(t('infra.metrics.cve_counts', { findings: 4, critical: 2, kev: 1 }))), 'no stale CVE counts');
    // below Admin the vulnerabilities are not asked for and the card says they are reserved
    const canDoBefore = global.window.canDo;
    global.window.canDo = level => level !== 'admin';
    requests.length = 0;
    Omnia.fleet.infraMetrics.render(container);
    await new Promise(r => setTimeout(r, 20));
    assert.ok(!requests.includes('/api/vuln/assets'), 'nothing asked below Admin');
    assert.ok(container.innerHTML.includes(escapeHTML(t('vuln.admin_only'))), 'the reserved vulnerabilities are said');
    global.window.canDo = canDoBefore;

    // ------------------------------------------------------------ "Check again" on the firewall banner
    run('frontend/js/honest_quarantine.js', 'window')(global.window);
    const E = global.window.OmniaEnforcement;
    let firewall = false;
    routes['/api/security/enforcement'] = () => ({ firewall_available: false, reason: 'no_permission' });
    routes['/api/security/enforcement?refresh=1'] = () => ({ firewall_available: firewall, reason: firewall ? '' : 'no_permission' });
    elements.banner = { innerHTML: '' };
    await E.renderBanner('banner');
    assert.ok(elements.banner.innerHTML.includes('data-on-click="OmniaEnforcement.recheck"'), 'the banner carries "Check again"');
    assert.ok(!/backend\/deploy|README/.test(elements.banner.innerHTML), 'the hint names no repository file');
    requests.length = 0;
    firewall = true;
    await E.recheck('banner');
    assert.deepStrictEqual(requests, ['/api/security/enforcement?refresh=1'], 'Check again asks the server to probe again');
    assert.strictEqual(elements.banner.innerHTML, '', 'the banner goes away once the permission is there');
    assert.strictEqual(toasts.pop()[1], 'success');
    requests.length = 0;
    await E.renderBanner('banner');
    assert.deepStrictEqual(requests, [], 'the fresh answer is cached');

    // ------------------------------------------------------------ sources: no home names, no NOC, no fakes
    const infraFiles = fs.readdirSync(path.join(ROOT, 'frontend/js/views'))
        .filter(f => /^fleet_infra.*\.js$/.test(f)).map(f => 'frontend/js/views/' + f);
    assert.ok(infraFiles.length >= 6);
    for (const rel of infraFiles) {
        const src = read(rel);
        // no device recognised by its name or by a fixed address ending
        assert.ok(!/(hostname|\.Nome)\b[^;\n]*((includes|startsWith|endsWith)\(\s*['"]|===\s*['"])/i.test(src)
            && !/\.test\([^)]*(hostname|\.Nome)/.test(src), `${rel}: no kind taken from a name`);
        assert.ok(!/(ip|IP_Address)\b[^;\n]*(endsWith\(|includes\()\s*['"]\.\d/.test(src) && !/['"]\.\d{1,3}['"]/.test(src), `${rel}: no fixed address ending`);
        assert.ok(!/ai_prediction|OMNIA_NODE_STYLE|Math\.random/.test(src), `${rel}: no prediction, no global style switch, nothing random`);
        assert.ok(!/PCAP|PoE|VLAN|What-If|timetravel|time machine|simulateFailure|heatmap/i.test(src), `${rel}: the made-up actions are gone`);
    }
    const app = read('frontend/app.js');
    assert.ok(!/noc_|dashboard\.js|fleet_infra_soar_ai/.test(app), 'app.js loads no NOC, old dashboard or SOAR module');
    for (const gone of ['noc_alerts.js', 'noc_kiosk_view.js', 'noc_kiosk_overlay.js', 'fleet_infra_soar_ai.js', 'dashboard.js']) {
        assert.ok(!fs.existsSync(path.join(ROOT, 'frontend/js/views', gone)), gone + ' is removed');
    }
    assert.ok(!/OMNIA_NOC|omnia-noc-kiosk/.test(read('frontend/style.css')), 'no NOC styles left');

    // ------------------------------------------------------------ the disconnection log and the home card
    const ws = read('frontend/js/views/fleet_monitor_ws.js');
    assert.ok(!/activeView === 'monitor-struttura'[^\n]*renderFleetMonitorView|activeView === 'dashboard'/.test(ws),
        'a disconnection no longer replaces the Structure Monitor');
    assert.ok(/'registro-disconnessioni'/.test(read('frontend/js/navigation.js')), 'the disconnection log has a menu entry');
    assert.ok(/view === 'registro-disconnessioni'[\s\S]{0,200}renderFleetMonitorView/.test(read('frontend/js/router.js')), 'the router opens the log');
    assert.ok(/mountDashboardCard\(content\.querySelector\('#home-digest-slot'\)\)/.test(read('frontend/js/views/places_view.js')),
        'the morning summary card is on the home view');

    console.log('test_infra_3d_ui: OK');
})().catch(err => { console.error(err); process.exit(1); });
