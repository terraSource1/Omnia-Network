// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// LAN Scanner exceptions from the scan results (session 20x Q4; frontend/js/views/fleet_scanner_results.js,
// fleet_scanner_exceptions.js, fleet_scanner.js):
// - a new-hardware row adds its exception in one step (one confirmation, no form): IP, MAC (not the
//   "pending" placeholder), name and a reason in the user's language;
// - an excluded row shows its reason and "Remove exception", which removes that device's entry by id;
// - the exception list shows the name and an "Edit" button that opens the same form and saves with PUT;
// - a row says which ports were checked when none is open; scanned names, vendors and reasons are
//   escaped; the buttons carry the Admin level; every new key exists in the five languages.
//
//   node backend/tests/test_scanner_exceptions_ui.js
const assert = require('assert');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');
const read = rel => fs.readFileSync(path.join(ROOT, rel), 'utf8');
const LANGS = ['it', 'de', 'en', 'fr', 'es'];

new Function('window', read('frontend/js/core.js').match(/window\.escapeHTML = function[\s\S]*?\n\};/)[0])(global);
const LOCALES = Object.fromEntries(LANGS.map(lang => {
    const host = {};
    new Function('window', read(`frontend/js/locales/${lang}.js`))(host);
    return [lang, host.omniaLocales[lang]];
}));
const EN = LOCALES.en;
global.t = (key, params = {}) => (key in EN ? EN[key].replace(/\{(\w+)\}/g, (m, n) => (n in params ? String(params[n]) : m)) : key);

const EVIL = '<img src=x onerror=alert(1)>';
const elements = {};
const element = id => (elements[id] = elements[id] || { id, innerHTML: '', value: '', style: {}, focus() {} });
global.document = { getElementById: id => element(id) };
const dialogs = [];
let confirmAnswer = true;
let renders = 0;
global.window = global;
global.showConfirmDialog = async opts => { dialogs.push(opts); return confirmAnswer; };
global.showToast = () => {};
global.alert = message => { throw new Error(`alert: ${message}`); };
global.renderScannerLANView = () => { renders += 1; };
global.locExceptionReason = reason => String(reason);

const calls = [];
global.Omnia = {
    fleet: {},
    api: {
        get: async url => { calls.push(['GET', url]); return { ok: true, status: 200, data: { devices: [] } }; },
        post: async (url, body) => { calls.push(['POST', url, body]); return { ok: true, status: 200, data: { status: 'success', id: 9 } }; },
        put: async (url, body) => { calls.push(['PUT', url, body]); return { ok: true, status: 200, data: { status: 'success', id: 5 } }; },
        delete: async url => { calls.push(['DELETE', url]); return { ok: true, status: 200, data: {} }; },
    },
};
new Function('window', read('frontend/js/icons.js'))(global); // the views draw their icon buttons with Omnia.icons
new Function('window', read('frontend/js/views/fleet_scanner_results.js'))(global);
new Function('window', read('frontend/js/views/fleet_scanner_exceptions.js'))(global);
const reset = () => { calls.length = 0; dialogs.length = 0; renders = 0; };

(async () => {
    // The results table: a new device, an excluded one, a registered one.
    const container = element('results');
    Omnia.fleet.renderDiscoveredDevicesTable([
        { ip: '192.0.2.5', mac: 'N/D (Pending ARP)', hostname: `cam ${EVIL}`, vendor: `Acme ${EVIL}`, suggested_type: 'PC', open_services: { raw_printer_port_9100: false, web_management_port_80: false } },
        { ip: '192.0.2.6', mac: 'AA:BB:CC:00:00:06', hostname: 'laptop', vendor: '', is_manual_exception: true, is_exception: true, exception_reason: `audit ${EVIL}`, open_services: { raw_printer_port_9100: true, web_management_port_80: false } },
        { ip: '192.0.2.7', mac: 'AA:BB:CC:00:00:07', hostname: 'pc', vendor: '', is_registered: true, registered_name: `Desk ${EVIL}` },
    ], container);
    const html = container.innerHTML;
    assert(!html.includes(EVIL) && !/<img/.test(html), 'scan values are escaped');
    assert(html.includes('data-requires="admin" data-on-click="Omnia.fleet.exceptions.addFromRow"'), 'one-step exception button, Admin only');
    assert(html.includes('data-requires="admin" data-on-click="Omnia.fleet.exceptions.removeForRow"'), 'remove button on the excluded row');
    assert(html.includes(EN['scanner.results.no_checked_port_open']), 'no open port is said');
    assert.strictEqual((html.match(new RegExp(EN['scanner.results.no_checked_port_open'].replace(/[()]/g, '\\$&'), 'g')) || []).length, 1, 'only the row without open ports');
    assert(html.includes('audit &lt;img'), 'the reason of the excluded row is shown escaped');
    assert(html.includes('Desk &lt;img'), 'the inventory name of a registered row');
    assert(!html.includes('data-on-click="promptAddException"'), 'the row no longer opens the long form');

    // One step: a confirmation, then the POST with the row's data; the pending MAC is left out.
    reset();
    await Omnia.fleet.exceptions.addFromRow('192.0.2.5', 'N/D (Pending ARP)', `cam ${EVIL}`);
    assert.strictEqual(dialogs.length, 1);
    assert(dialogs[0].message.includes(`cam ${EVIL}`), 'the dialog names the device (it escapes the message itself)');
    assert.deepStrictEqual(calls, [['POST', '/api/it-assets/exceptions', { IP_Address: '192.0.2.5', MAC_Address: null, Hostname: `cam ${EVIL}`, Motivo: EN['scanner.quick_exception.reason'] }]]);
    assert.strictEqual(renders, 1, 'the scanner redraws');
    reset();
    confirmAnswer = false;
    await Omnia.fleet.exceptions.addFromRow('192.0.2.5', 'AA:BB:CC:00:00:05', '');
    assert.deepStrictEqual(calls, [], 'cancelled: nothing sent');
    confirmAnswer = true;

    // Remove from the row: the entry of that device, by its id.
    Omnia.fleet.lastExceptions = [
        { ID: 4, MAC_Address: null, IP_Address: '192.0.2.99', Hostname: 'other', Motivo: 'x' },
        { ID: 5, MAC_Address: 'AA:BB:CC:00:00:06', IP_Address: '192.0.2.6', Hostname: `laptop ${EVIL}`, Motivo: `audit ${EVIL}` },
    ];
    reset();
    await Omnia.fleet.exceptions.removeForRow('192.0.2.6', 'aa:bb:cc:00:00:06');
    assert.deepStrictEqual(calls, [['DELETE', '/api/it-assets/exceptions/5']]);
    reset();
    await Omnia.fleet.exceptions.removeForRow('192.0.2.99', 'AA:BB:CC:00:00:99');
    assert.deepStrictEqual(calls, [['DELETE', '/api/it-assets/exceptions/4']], 'found by IP when the MAC is not on the list');

    // Edit: the same form, filled and escaped, saved with PUT.
    reset();
    Omnia.fleet.exceptions.edit(5);
    const form = element('modal-content-area').innerHTML;
    assert(form.includes(EN['scanner.exception_edit.title']), 'edit title');
    assert(!form.includes(EVIL) && !/<img/.test(form), 'the form escapes the entry');
    element('exc-ip').value = '192.0.2.60';
    element('exc-mac').value = 'AA:BB:CC:00:00:60';
    element('exc-host').value = 'laptop';
    element('exc-motivo').value = 'Backup';
    await global.submitAddException({ preventDefault() {} });
    assert.deepStrictEqual(calls.filter(c => c[0] !== 'GET'), [['PUT', '/api/it-assets/exceptions/5', { IP_Address: '192.0.2.60', MAC_Address: 'AA:BB:CC:00:00:60', Hostname: 'laptop', Motivo: 'Backup' }]]);
    // the next form adds again
    reset();
    global.promptAddException('192.0.2.8', '', '');
    await global.submitAddException({ preventDefault() {} });
    assert.strictEqual(calls.filter(c => c[0] !== 'GET')[0][0], 'POST');

    // The exception list in fleet_scanner.js: name column and Edit button, Admin only.
    const view = read('frontend/js/views/fleet_scanner.js');
    assert(view.includes("escapeHTML(ex.Hostname || '-')"), 'the name of an exception is shown escaped');
    assert(view.includes('data-requires="admin" data-on-click="Omnia.fleet.exceptions.edit"'), 'Edit button, Admin only');
    assert(view.includes('Omnia.fleet.lastExceptions = exceptions'), 'the rows find their exception');

    // Every key of this change in the five languages, same placeholders.
    const keys = ['scanner.exception_edit.title', 'scanner.quick_exception.title', 'scanner.quick_exception.confirm', 'scanner.quick_exception.button',
        'scanner.quick_exception.reason', 'scanner.quick_exception.added', 'scanner.exception_list.name', 'scanner.exception_list.edit',
        'scanner.results.no_checked_port_open', 'scanner.results.remove_exception'];
    for (const key of keys) {
        const ph = lang => (LOCALES[lang][key].match(/\{\w+\}/g) || []).sort().join();
        for (const lang of LANGS) {
            assert(typeof LOCALES[lang][key] === 'string' && LOCALES[lang][key].trim(), `${lang}: ${key}`);
            assert.strictEqual(ph(lang), ph('en'), `${lang}: placeholders of ${key}`);
        }
    }
    console.log('scanner exceptions UI: ok');
})().catch(e => {
    console.error(e);
    process.exit(1);
});
