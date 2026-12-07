// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia IoT UI (frontend/js/views/iot_*.js, session 15): static render of the "Smart devices (IoT)"
// section with mocked API answers. Every value a device controls (names, UPnP/mDNS/HTTP/TLS strings,
// evidence) is escaped; devices are sorted with already exploited (KEV) vulnerabilities first; the
// Admin settings and the advice log are neither shown nor requested for other users; subnets are
// checked before sending; switching on "full details" for an outside channel asks first; there is no
// password field; every fixed id has an English text and the IoT server messages exist in 5 languages;
// the advice link `#vuln/<kind>/<id>` (js/deep_link.js) is validated and kept across the login.
//
//   node backend/tests/test_iot_ui.js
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
let admin = true;
let confirmAnswer = false;
let confirmCalls = 0;
const toasts = [];
const windowMock = {
    currentLang: 'en',
    canDo: level => (level === 'admin' ? admin : true),
    showConfirmDialog: async () => { confirmCalls += 1; return confirmAnswer; },
    showToast: (msg, type) => toasts.push([msg, type]),
    serverText: () => '',
};
global.window = windowMock;

const DEVICES = {
    devices: [
        { mac: 'aa:aa:aa:aa:aa:01', ip: '192.168.1.20', category: 'computer', vendor: 'Dell', model: EVIL, firmware: '', confidence: 30, is_iot: false,
            first_seen: 1, last_classified: 2, asset_id: null, exposure: [], vulns: { total: 0, kev: 0, critical: 0, high: 0, max_severity: null } },
        { mac: 'aa:aa:aa:aa:aa:02', ip: EVIL, category: 'smart_appliance', vendor: EVIL, model: EVIL, firmware: EVIL, confidence: 85, is_iot: true,
            first_seen: 1, last_classified: 2, asset_id: 4, exposure: ['upnp', EVIL], vulns: { total: 2, kev: 0, critical: 1, high: 1, max_severity: 'CRITICAL' } },
        { mac: 'aa:aa:aa:aa:aa:03', ip: '192.168.1.31', category: 'camera', vendor: 'Hikvision', model: 'DS-2CD', firmware: '5.4.0', confidence: 90, is_iot: true,
            first_seen: 1, last_classified: 2, asset_id: null, exposure: ['telnet', 'rtsp'], vulns: { total: 1, kev: 1, critical: 1, high: 0, max_severity: 'CRITICAL' } },
    ],
    probes_enabled: true,
    last_probe_at: null,
};
const DETAIL = {
    device: DEVICES.devices[1],
    evidence: [{ source: 'upnp', key: 'friendlyName', value: EVIL, observed_at: 3 }, { source: EVIL, key: EVIL, value: '</td><script>x</script>', observed_at: '2026-11-09' }],
    findings: [
        { cve_id: 'CVE-2026-0001', severity: 'HIGH', kev: false, level: 'probable', fixed_version: null, summary: EVIL },
        { cve_id: EVIL, severity: 'CRITICAL', kev: true, level: 'confirmed', fixed_version: EVIL, summary: 'x' },
    ],
    advice: [{ cve_id: EVIL, level: 'confirmed', first_sent_at: 5, last_result: EVIL }],
    threats: [{ id: 1, type: 'IOT_EXPOSED_SERVICE', severity: 'MEDIUM', created_at: EVIL, status: 'active' }],
};
const ANSWERS = {
    '/api/iot/devices': DEVICES,
    '/api/iot/devices/aa%3Aaa%3Aaa%3Aaa%3Aaa%3A02': DETAIL,
    '/api/iot/settings': { iot_probes: true, iot_subnets: ['192.168.50.0/24', EVIL] },
    '/api/iot/advice/settings': { iot_advice_mode: 'immediate', iot_advice_min_severity: 'HIGH', full_details: { telegram: false, webhook: true }, channels: ['email', 'telegram', 'webhook', EVIL] },
    '/api/iot/advice': {
        sent: [{ asset_kind: 'iot', asset_id: 4, asset_name: EVIL, cve_id: EVIL, level: 'probable', first_sent_at: 1, last_result: 'sent' }],
        pending: [{ asset_kind: 'agent', asset_id: 9, asset_name: EVIL, cve_id: 'CVE-2026-0002', severity: 'CRITICAL', kev: true, level: 'confirmed' }],
    },
};
const calls = [];
let probeStatus = 202;
global.Omnia = {
    api: {
        get: async url => { calls.push(['GET', url]); return ANSWERS[url] === undefined ? null : ANSWERS[url]; },
        post: async (url, body) => { calls.push(['POST', url, body]); return { ok: probeStatus < 300, status: probeStatus, data: {} }; },
        put: async (url, body) => { calls.push(['PUT', url, body]); return { ok: true, status: 200, data: body }; },
    },
};

// a slot whose sub-elements are fake slots created on first use (or the given fake inputs)
function makeSlot(elements = {}) {
    const children = {};
    return {
        innerHTML: '',
        children,
        querySelector: sel => elements[sel] || children[sel] || (sel.startsWith('#iot-') && sel.endsWith('slot') || ['#iot-head', '#iot-table'].includes(sel) ? (children[sel] = makeSlot()) : null),
        querySelectorAll: sel => elements[sel] || [],
    };
}

for (const file of ['labels', 'devices', 'device_detail', 'settings', 'advice_log']) {
    new Function('window', read(`frontend/js/views/iot_${file}.js`))(windowMock);
}
const I = Omnia.iot;
const tick = () => new Promise(resolve => setImmediate(resolve));

function assertSafe(html, where) {
    const stripped = html.replace(/&lt;img|&lt;script|&lt;\/td&gt;&lt;script/g, '');
    assert(!/<img|<script|onerror=alert\(1\)>/.test(stripped), `${where}: unescaped device data`);
    assert(!/type\s*=\s*["']password/.test(html), `${where}: no password field`);
}

function allHtml(slot) {
    return [slot.innerHTML, ...Object.values(slot.children || {}).map(allHtml)].join('\n');
}

async function main() {
    console.log('--- TEST 1: the section escapes every device value, KEV first ---');
    const root = makeSlot();
    await I.devices.mount(root);
    await tick();
    const table = root.children['#iot-table'].innerHTML;
    assertSafe(allHtml(root), 'section');
    assert(table.includes('&lt;img'), 'device values shown escaped');
    const camera = table.indexOf('aa:aa:aa:aa:aa:03');
    const fridge = table.indexOf('aa:aa:aa:aa:aa:02');
    assert(camera > 0 && fridge > camera, 'the device with an already exploited vulnerability comes first');
    assert(!table.includes('aa:aa:aa:aa:aa:01'), 'a computer with nothing open is hidden by default');
    assert(table.includes(EN['iot.category.camera']) && table.includes(EN['iot.exposure.telnet']), 'category and exposure labels');
    assert(table.includes('iot-badge-risky'), 'risky exposure highlighted');
    assert(table.includes(t('iot.vulns.kev', { n: 1 })), 'KEV count shown');
    assert(table.includes(t('iot.summary', { iot: 2, total: 3, exposed: 2, vulnerable: 2 })), 'summary counts');
    I.devices.toggleAll({ checked: true });
    assert(root.children['#iot-table'].innerHTML.includes('aa:aa:aa:aa:aa:01'), 'show all lists the computer');
    I.devices.toggleAll({ checked: false });
    console.log('✔ Test 1 PASSED');

    console.log('--- TEST 2: Admin settings and advice log are rendered for an Admin ---');
    const settings = root.children['#iot-settings-slot'].innerHTML;
    const advice = root.children['#iot-advice-slot'].innerHTML;
    assertSafe(settings, 'settings');
    assertSafe(advice, 'advice log');
    assert(settings.includes(escapeHTML(EN['iot.advice.privacy_warning'])), 'privacy warning shown');
    assert(settings.includes('data-channel="telegram"') && settings.includes('data-channel="webhook"'), 'full details per outside channel');
    assert(!settings.includes('data-channel="email"'), 'e-mail has no full details switch');
    assert(advice.includes('vuln-kev') && advice.includes(EN['vuln.kind.agent']), 'pending advice with KEV flag and asset kind');
    assert(root.children['#iot-head'].innerHTML.includes('Omnia.iot.devices.probeNow'), 'probe button for an Admin');
    console.log('✔ Test 2 PASSED');

    console.log('--- TEST 3: other users see no Admin control and request no Admin route ---');
    admin = false;
    calls.length = 0;
    const userRoot = makeSlot();
    await I.devices.mount(userRoot);
    await tick();
    assert.deepStrictEqual(calls.map(c => c[1]), ['/api/iot/devices'], 'only the device list is requested');
    assert(!userRoot.children['#iot-head'].innerHTML.includes('probeNow'), 'no probe button');
    assert.strictEqual((userRoot.children['#iot-settings-slot'] || { innerHTML: '' }).innerHTML, '');
    assert.strictEqual((userRoot.children['#iot-advice-slot'] || { innerHTML: '' }).innerHTML, '');
    await I.devices.probeNow();
    assert(!calls.some(c => c[0] === 'POST'), 'probe refused before sending');
    admin = true;
    console.log('✔ Test 3 PASSED');

    console.log('--- TEST 4: the device detail escapes the evidence and says how sure it is ---');
    const detail = makeSlot();
    await I.detail.mount(detail, 'aa:aa:aa:aa:aa:02');
    assertSafe(detail.innerHTML, 'detail');
    assert(detail.innerHTML.includes('&lt;/td&gt;&lt;script&gt;'), 'evidence value escaped');
    assert(detail.innerHTML.includes(EN['iot.level.confirmed']) && detail.innerHTML.includes(EN['iot.level.probable']), 'confirmed and probable');
    assert(detail.innerHTML.indexOf('vuln-row-kev') < detail.innerHTML.indexOf('CVE-2026-0001'), 'KEV finding first');
    assert(detail.innerHTML.includes(escapeHTML(t('iot.advice_id.update_to_fixed', { version: EVIL }))), 'fixed version step, escaped');
    for (const id of ['check_version', 'follow_kev_action', 'isolate_iot', 'change_default_password']) {
        assert(detail.innerHTML.includes(escapeHTML(EN[`iot.advice_id.${id}`])), `step ${id}`);
    }
    assert(detail.innerHTML.includes(escapeHTML(EN['iot.steps.note'])), 'Omnia does not act by itself');
    assert(detail.innerHTML.includes(EN['iot.threat_status.active']), 'threat status label');
    const broken = makeSlot();
    await I.detail.mount(broken, 'no:such');
    assert(broken.innerHTML.includes(EN['iot.detail.error']), 'missing device explained');
    console.log('✔ Test 4 PASSED');

    console.log('--- TEST 5: subnets are checked before sending ---');
    for (const ok of ['192.168.50.0/24', '10.0.0.0/8', 'fd00::/8']) assert(I.settings.validCidr(ok), ok);
    for (const bad of ['192.168.1.300/24', '192.168.1.0/33', '192.168.1.0', 'abc', EVIL]) assert(!I.settings.validCidr(bad), bad);
    const errorBox = { textContent: '', hidden: true };
    const fields = { '#iot-probes': { checked: true }, '#iot-subnets': { value: '192.168.50.0/24\n10.1.0.0/40' }, '#iot-settings-error': errorBox };
    const settingsSlot = makeSlot(fields);
    await I.settings.mount(settingsSlot, () => {});
    calls.length = 0;
    await I.settings.saveProbes();
    assert(!calls.some(c => c[0] === 'PUT'), 'invalid subnet refused before sending');
    assert.strictEqual(errorBox.textContent, t('iot.settings.subnet_invalid', { value: '10.1.0.0/40' }));
    fields['#iot-subnets'].value = ' 192.168.50.0/24 \n\n 192.168.60.0/24 ';
    await I.settings.saveProbes();
    assert.deepStrictEqual(calls.find(c => c[0] === 'PUT'), ['PUT', '/api/iot/settings', { iot_probes: true, iot_subnets: ['192.168.50.0/24', '192.168.60.0/24'] }]);
    console.log('✔ Test 5 PASSED');

    console.log('--- TEST 6: switching on full details asks first ---');
    const box = (channel, checked) => ({ checked, getAttribute: () => channel });
    const adviceFields = {
        '#iot-advice-mode': { value: 'daily' }, '#iot-advice-min': { value: 'CRITICAL' },
        '.iot-full-details': [box('telegram', true), box('webhook', true)],
    };
    const adviceSlot = makeSlot(adviceFields);
    await I.settings.mount(adviceSlot, () => {});
    confirmAnswer = false;
    calls.length = 0;
    const before = confirmCalls;
    await I.settings.saveAdvice();
    assert.strictEqual(confirmCalls, before + 1, 'asks when telegram is switched on');
    assert(!calls.some(c => c[0] === 'PUT'), 'nothing sent when cancelled');
    confirmAnswer = true;
    await I.settings.saveAdvice();
    assert.deepStrictEqual(calls.find(c => c[0] === 'PUT'), ['PUT', '/api/iot/advice/settings',
        { iot_advice_mode: 'daily', iot_advice_min_severity: 'CRITICAL', full_details: { telegram: true, webhook: true } }]);
    calls.length = 0;
    const asked = confirmCalls;
    adviceFields['.iot-full-details'] = [box('telegram', false), box('webhook', false)];
    await I.settings.saveAdvice();
    assert.strictEqual(confirmCalls, asked, 'switching off does not ask');
    assert.deepStrictEqual(calls.find(c => c[0] === 'PUT')[2].full_details, { telegram: false, webhook: false });
    console.log('✔ Test 6 PASSED');

    console.log('--- TEST 7: recognise now ---');
    toasts.length = 0;
    probeStatus = 202;
    await I.devices.probeNow();
    probeStatus = 409;
    await I.devices.probeNow();
    assert.deepStrictEqual(toasts.map(x => x[0]), [EN['iot.probe_started'], EN['iot.probe_running']]);
    console.log('✔ Test 7 PASSED');

    console.log('--- TEST 8: every fixed id has a text; server messages in 5 languages ---');
    for (const [table, map] of Object.entries(I.labels)) {
        if (Array.isArray(map)) continue;
        for (const value of Object.values(map)) {
            for (const key of [].concat(value).filter(k => /^[a-z_]+\./.test(k))) assert(key in EN, `${table}: ${key} has an English text`);
        }
    }
    const categories = read('backend/src/iot/mod.rs').match(/pub const CATEGORIES: \[&str; \d+\] = \[([\s\S]*?)\];/)[1].match(/"(\w+)"/g).map(s => s.slice(1, -1));
    assert.strictEqual(categories.length, 19);
    for (const c of categories) assert(c in I.labels.CATEGORY, `category ${c} has a label`);
    for (const type of ['IOT_EXPOSED_SERVICE', 'IOT_IN_OFFICE_NETWORK', 'IOT_BOTNET_BEHAVIOUR']) {
        assert(`threat_title_${type.toLowerCase()}` in EN, `${type} has a threat title`);
    }
    const SERVER = {
        'server_msg.iot.threat.exposed_service': ['device', 'ports'],
        'server_msg.iot.threat.in_office_network': ['device', 'subnet'],
        'server_msg.iot.threat.botnet_behaviour': ['device', 'detail'],
        'server_msg.iot.settings.invalid_subnet': ['value'],
    };
    for (const lang of ['en', 'it', 'de', 'fr', 'es']) {
        const texts = loadLocale(lang);
        for (const [key, params] of Object.entries(SERVER)) {
            assert(key in texts, `${lang}: ${key}`);
            const found = [...texts[key].matchAll(/\{(\w+)\}/g)].map(m => m[1]).sort();
            assert.deepStrictEqual(found, params.slice().sort(), `${lang}: ${key} placeholders`);
        }
    }
    console.log('✔ Test 8 PASSED');

    console.log('--- TEST 9: #vuln/<kind>/<id> deep link survives the login and is validated ---');
    const store = {};
    global.sessionStorage = { getItem: k => (k in store ? store[k] : null), setItem: (k, v) => { store[k] = String(v); }, removeItem: k => { delete store[k]; } };
    const opened = [];
    const linkWindow = {
        location: { hash: '#vuln/iot/42', pathname: '/', search: '' },
        history: { replaceState: () => { linkWindow.location.hash = ''; } },
        addEventListener: () => {},
    };
    new Function('window', read('frontend/js/deep_link.js'))(linkWindow);
    const D = Omnia.deepLink;
    assert.deepStrictEqual(D.parse('#vuln/agent/7'), { kind: 'agent', id: 7 });
    for (const bad of ['#vuln/other/1', '#vuln/iot/0', '#vuln/iot/-1', '#vuln/iot/1.5', '#vuln/iot/1/x', '#vuln/<b>/1', '#vuln/iot/9999999999999999', 'vuln/iot/1']) {
        assert.strictEqual(D.parse(bad), null, bad);
    }
    assert(store.omnia_deep_link, 'the link is kept before the login redirect');
    const link = D.take();
    assert.deepStrictEqual(link, { kind: 'iot', id: 42 });
    assert.strictEqual(D.take(), null, 'taken once');
    store.omnia_deep_link = JSON.stringify({ kind: 'iot', id: 42, at: Date.now() - 16 * 60 * 1000 });
    assert.strictEqual(D.take(), null, 'a stale link is dropped');
    store.omnia_deep_link = JSON.stringify({ kind: '<img>', id: 1, at: Date.now() });
    assert.strictEqual(D.take(), null, 'a tampered link is dropped');
    linkWindow.loadView = async view => { opened.push(['view', view]); linkWindow.currentActiveView = view; };
    const vulnOpen = Omnia.vuln && Omnia.vuln.open;
    Omnia.vuln = { open: (kind, id) => opened.push(['detail', kind, id]) };
    await D.open(link);
    assert.deepStrictEqual(opened, [['view', 'vulnerabilita'], ['detail', 'iot', 42]]);
    assert.strictEqual(linkWindow.location.hash, '', 'hash cleared once opened');
    if (vulnOpen) Omnia.vuln.open = vulnOpen;
    console.log('✔ Test 9 PASSED');

    console.log('All IoT UI tests passed');
}

main().catch(err => {
    console.error(err);
    process.exit(1);
});
