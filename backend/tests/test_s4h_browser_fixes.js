// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Session 4h (browser checks, agent V1; fixes by agent F1). Checks:
// - the disconnection log's "Scan local network" shows a refused or busy scan as such, never as
//   "scan completed" with undefined counts (V1-2), and only the admin level sees the button;
// - the server update check never reads "up to date" when nothing was checked (V1-3);
// - a Local user below the admin level needs a site in the user form, and the server's refusal
//   is translated (V1-4);
// - the server's English reason of an exception without one is shown translated (V1-8).
// The scanner table and the stored sorted area (V1-1) are checked in test_hardware_triage_ui.js.
//
//   node backend/tests/test_s4h_browser_fixes.js
const assert = require('assert');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');
const read = rel => fs.readFileSync(path.join(ROOT, rel), 'utf8');

const host = {};
new Function('window', read('frontend/js/locales/en.js'))(host);
const EN = host.omniaLocales.en;
global.t = (key, params = {}) => {
    assert.ok(key in EN, 'missing key ' + key);
    return EN[key].replace(/\{(\w+)\}/g, (m, name) => (name in params ? String(params[name]) : m));
};
global.escapeHTML = s => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
global.window = global;
global.Omnia = { fleet: {}, settings: {}, status: { isOnline: () => false } };

(async () => {
    // 1. V1-2: the scan answer is checked before "completed" is shown
    const box = { innerHTML: '' };
    global.document = { getElementById: id => (id === 'fleet-live-alerts-container' ? box : null) };
    global.setTimeout = () => 0;
    let answer;
    Omnia.api = { post: async () => answer };
    new Function(read('frontend/js/views/fleet_monitor_actions.js'))();
    const done = t('fleet.monitor.scan.done');

    answer = { ok: false, status: 403, data: { detail: 'Permessi insufficienti per questa operazione.' } };
    await window.triggerFleetLanScan();
    assert.ok(!box.innerHTML.includes(done) && !box.innerHTML.includes('undefined'), 'a refused scan is no success');
    assert.ok(box.innerHTML.includes(t('permission_denied_action')));

    answer = { ok: true, status: 200, data: { status: 'already_in_progress', devices: [], total_found: 0 } };
    await window.triggerFleetLanScan();
    assert.ok(!box.innerHTML.includes(done) && box.innerHTML.includes(t('fleet.monitor.scan.already_running')));

    answer = { ok: true, status: 200, data: { status: 'success', new_count: 0, total_discovered: 4, subnet: '10.0.0.0/24', devices: [] } };
    await window.triggerFleetLanScan();
    assert.ok(box.innerHTML.includes(done) && box.innerHTML.includes('10.0.0.0/24'));
    assert.ok(/data-requires="admin" data-on-click="triggerFleetLanScan"/.test(read('frontend/js/views/fleet_monitor.js')),
        'the scan button follows the admin level of POST /api/it-assets/scan-network');

    // 2. V1-3: the update check in words
    new Function(read('frontend/js/views/server_monitor_actions.js'))();
    const text = Omnia.serverUpdatesText;
    assert.strictEqual(text({ status: 'not_checked', package_manager: 'unavailable' }), t('server.monitor.updates_not_checked'));
    assert.strictEqual(text({ status: 'not_supported' }), t('server.monitor.updates_not_supported'));
    assert.strictEqual(text({ status: 'success', package_manager: 'apt', pending_updates_count: 3 }), t('server.monitor.updates_pending', { count: 3 }));
    assert.ok(!/aggiornato|up to date/i.test(text({ status: 'not_checked' })));

    // 3. V1-4: the form asks for a site, the server's refusal is translated
    new Function(read('frontend/js/views/settings_user_limit.js'))();
    assert.strictEqual(Omnia.settings.userSaveErrorText({ detail: 'site_required' }), t('auth_hardening.site_required'));
    const form = read('frontend/js/views/settings_modals.js');
    assert.ok(form.includes("scope === 'Local' && !adminRole") && form.includes("warn(t('auth_hardening.site_required'))"));

    // 4. V1-8: the server's fixed English reason, and the German presets of older versions
    const scanner = read('frontend/js/views/fleet_scanner.js');
    const loc = new Function(scanner.match(/const STORED_EXCEPTION_REASONS[\s\S]*?\n};\n\nfunction locExceptionReason[\s\S]*?\n}\n/)[0] + 'return locExceptionReason;')();
    assert.strictEqual(loc('Device manually excluded from monitoring'), t('scanner.view.device_excluded_from_monitoring'));
    assert.strictEqual(loc('Backup-Server & Replikations-Agent'), t('scanner.exceptions.reason_backup_server'));
    assert.strictEqual(loc('my own reason'), 'my own reason');
    // V1-7: no German reason pre-filled or stored by the exception form
    assert.ok(!read('frontend/js/views/fleet_scanner_exceptions.js').includes('Software-Root Berechtigung'));

    console.log('OK: session 4h browser fixes (scan result, update check, Local site, exception reasons)');
})().catch(e => { console.error(e); process.exit(1); });
