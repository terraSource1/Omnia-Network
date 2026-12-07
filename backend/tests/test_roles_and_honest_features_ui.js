// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Session 19l, part C: fake functions and roles in the browser.
// Checks: the user form offers the Viewer role and lists only the departments the server returns
// (plus the user's own); write buttons carry the level the server needs and style.css hides them
// below it, with <html data-omnia-level> set from the role; Omnia Scan is in the menu for Admins
// only; Log is in the settings area, SNMP and Traffic in the network area; the nightly backup panel
// renders its state with every server value escaped and saves what the form holds; the removed
// cards, switch, tab and fields stay removed. The maintenance page (anonymous checks included) has
// its own test since session 20a-man: test_maintenance_ui.js.
//
//   node backend/tests/test_roles_and_honest_features_ui.js
const assert = require('assert');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');
const read = rel => fs.readFileSync(path.join(ROOT, rel), 'utf8');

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
global.tOpt = (key, params) => (key in EN ? global.t(key, params) : '');

const EVIL = '<img src=x onerror=alert(1)>';
const LEVELS = { read: 0, operational: 1, management: 2, admin: 3 };
const ROLE_LEVEL = { Viewer: 0, Worker: 1, Manager: 2, 'IT Manager': 3, Administrator: 3 };
let failures = 0;
function check(name, fn) {
    return Promise.resolve().then(fn).then(
        () => console.log(`ok   ${name}`),
        e => { failures++; console.log(`FAIL ${name}\n     ${e.message}`); }
    );
}

// ---- a tiny DOM: elements by id, created on demand ----
const elements = {};
const element = id => (elements[id] = elements[id] || { id, innerHTML: '', value: '', checked: false, style: {}, addEventListener() {} });
global.document = {
    documentElement: { dataset: {} },
    getElementById: id => element(id),
    addEventListener() {},
    querySelectorAll: () => [],
    querySelector: () => null,
};
global.window = global;
global.localStorage = { getItem: () => null, setItem: () => {} };

// ---- role levels: <html data-omnia-level> and the CSS that hides write buttons ----
function roleBlock() {
    return read('frontend/js/core_session.js').match(/\/\/ Role levels[\s\S]*?\n\}\)\(\);/)[0];
}

function levelFor(role) {
    document.documentElement.dataset = {};
    new Function('currentUser', 'window', 'document', roleBlock())(role ? { role } : null, global, document);
    return document.documentElement.dataset.omniaLevel;
}

// [level, requires] pairs the CSS hides
function hiddenPairs() {
    const css = read('frontend/style.css');
    const pairs = new Set();
    for (const m of css.matchAll(/html\[data-omnia-level="(\d)"\] \[data-requires="(\w+)"\]/g)) pairs.add(`${m[1]}:${m[2]}`);
    return pairs;
}

// Every button whose handler needs more than Read, with the level the server needs (route_levels.txt)
const GATED = {
    openCreateHardwareModal: 'management', openEditHardwareModal: 'management', deleteHardware: 'management',
    runLANScanNow: 'admin', closeModalAndRunLANScan: 'admin',
    promptAddManualException: 'admin', removeException: 'admin',
    // LAN Scanner rows and exception list (session 20x): one-step exception, remove, change
    'Omnia.fleet.exceptions.addFromRow': 'admin', 'Omnia.fleet.exceptions.removeForRow': 'admin', 'Omnia.fleet.exceptions.edit': 'admin',
    clearAllScanHistory: 'admin', deleteScanHistoryEntry: 'admin',
    registerFromInspector: 'management', 'Omnia.hardwareTriage.open': 'management',
    'Omnia.maintenance.panel.openCheckForm': 'operational', 'Omnia.maintenance.panel.recordForDue': 'operational',
    'Omnia.maintenance.panel.editCheck': 'operational', 'Omnia.maintenance.panel.deleteCheck': 'admin',
    'Omnia.maintenance.plans.edit': 'admin', 'Omnia.maintenance.plans.remove': 'admin', 'Omnia.maintenance.plans.enableSuggested': 'admin',
    openScheduleModal: 'management', deleteScanResultPrompt: 'management',
    openBatchRangeModal: 'management', openCreateSectorModal: 'management', openVerticalCsvModal: 'management',
};

function viewFiles() {
    const dir = path.join(ROOT, 'frontend/js/views');
    return fs.readdirSync(dir).filter(f => f.endsWith('.js')).map(f => [f, fs.readFileSync(path.join(dir, f), 'utf8')]);
}

(async () => {
    await check('the role sets <html data-omnia-level>', () => {
        for (const [role, level] of Object.entries(ROLE_LEVEL)) assert.strictEqual(levelFor(role), String(level), role);
        assert.strictEqual(levelFor('Somebody'), '0');
        assert.strictEqual(levelFor(null), '0');
    });

    await check('style.css hides a write button exactly below its level', () => {
        const pairs = hiddenPairs();
        for (let level = 0; level <= 3; level++) {
            for (const [requires, needed] of Object.entries(LEVELS)) {
                if (requires === 'read') continue;
                assert.strictEqual(pairs.has(`${level}:${requires}`), level < needed, `level ${level}, ${requires}`);
            }
        }
        assert.match(read('frontend/style.css'), /html\[data-omnia-level="2"\] \[data-requires="admin"\] \{\s*display: none !important;/);
    });

    await check('every write button carries the level the server needs', () => {
        const seen = {};
        for (const [file, text] of viewFiles()) {
            for (const m of text.matchAll(/(data-requires="(\w+)" )?data-on-click="([\w.]+)"/g)) {
                const handler = m[3];
                if (!(handler in GATED)) continue;
                seen[handler] = (seen[handler] || 0) + 1;
                assert.strictEqual(m[2], GATED[handler], `${file}: ${handler}`);
            }
            // calendar menu actions: run now is Admin, the rest Manager
            for (const m of text.matchAll(/(data-requires="(\w+)" )?data-on-click="(closeCalendarModalThen|closeContextMenuThen)" data-args="\$\{escapeHTML\(JSON\.stringify\(\['(\w+)'/g)) {
                assert.strictEqual(m[2], m[4] === 'triggerRunNow' ? 'admin' : 'management', `${file}: ${m[4]}`);
            }
        }
        for (const handler of Object.keys(GATED)) assert.ok(seen[handler], `no button found for ${handler}`);
        // the scan schedule (session 4i) has no save button: its choices save at once and sit in a fieldset
        // that is disabled below Admin (the level of POST /api/it-assets/scan-config)
        const schedule = read('frontend/js/views/fleet_scanner_modals.js');
        assert.match(schedule, /const off = isScanAdmin \? '' : 'disabled';/);
        assert.match(schedule, /<fieldset class="scan-schedule-mode" \$\{off\}>[\s\S]*?data-on-change="saveScanConfig"[\s\S]*?<\/fieldset>/);
    });

    await check('Omnia Scan is in the menu for Admin roles only', () => {
        const nav = read('frontend/js/navigation.js');
        const item = nav.match(/key: 'directory-scan',[\s\S]*?visible: ([^\n]+)/);
        assert.ok(item, 'menu item found');
        assert.strictEqual(item[1].trim(), "typeof window.canDo === 'function' && window.canDo('admin')");
    });

    await check('Log is in the settings area; SNMP, Traffic and unauthorized devices in the network area', () => {
        const block = read('frontend/js/core_session.js').match(/const AREA_VIEWS = \{([\s\S]*?)\n    \};/)[1];
        const areas = new Function(`return {${block}};`)();
        const areaOf = view => Object.keys(areas).find(a => areas[a].includes(view));
        for (const view of ['registro-log', 'logs']) assert.strictEqual(areaOf(view), 'settings', view);
        for (const view of ['snmp', 'traffico', 'flows', 'dispositivi-non-autorizzati']) assert.strictEqual(areaOf(view), 'infrastruttura-rete', view);
    });

    await check('the user form offers Viewer and only the departments the server returns', async () => {
        global.API_URL = '';
        global.Omnia = {
            // GET /api/departments answers the names
            api: { get: async url => ({ ok: true, data: url.endsWith('/api/departments') ? ['Magazzino', EVIL] : [] }) },
            passwordPolicy: { attach() {} },
        };
        // role and scope labels (Omnia.settings.roleName / scopeLabel) come from settings_sections.js
        new Function(read('frontend/js/views/settings_sections.js'))();
        new Function(read('frontend/js/views/settings_modals.js'))();
        await window.openUserModal();
        let html = elements['modal-content-area'].innerHTML;
        assert.match(html, /<option value="Viewer"\s*>Read only<\/option>/);
        for (const role of ['Administrator', 'IT Manager', 'Manager', 'Worker']) assert.ok(html.includes(`<option value="${role}"`), role);
        const depts = [...html.matchAll(/<option value="([^"]*)"[^>]*>\s*📁/g)].map(m => m[1]);
        assert.deepStrictEqual(depts, ['Magazzino', escapeHTML(EVIL)]);
        assert.ok(!html.includes(EVIL), 'department names are escaped');
        for (const fixed of ['Logistica / Spedizioni', 'Produzione / Linee di Taglio', 'Uffici / Direzione', 'Werkstatt / Manutenzione']) {
            assert.ok(!html.includes(fixed), fixed);
        }
        // editing: the user's own department stays selectable, and a Viewer stays a Viewer
        global.Omnia.api.get = async () => ({ ok: true, data: [] });
        await window.openUserModal({ username: 'vera', role: 'Viewer', scope: 'Local', assigned_location: 'Zentrale', assigned_department: 'Spedizioni' });
        html = elements['modal-content-area'].innerHTML;
        assert.match(html, /<option value="Viewer" selected>/);
        assert.match(html, /<option value="Spedizioni" selected>/);
    });

    await check('the calendar lists the departments the server returns', () => {
        const modal = read('frontend/js/views/calendar_scheduler_schedule_modal.js');
        assert.ok(modal.includes("Omnia.api.get('/api/departments'"));
        assert.ok(!/<option value="(Logistica|Produzione|Uffici)/.test(modal));
    });

    await check('the nightly backup panel shows its state escaped and saves the form', async () => {
        const puts = [];
        const toasts = [];
        let status = {
            enabled: true, loop_running: true, hour: 2, minute: 30, keep: 7, max_keep: 30, next_run_at: 1794450600,
            last: { status: 'failed', at: 1794364200, error: EVIL }, copies: [{ filename: EVIL, size_kb: 10 }],
        };
        global.Omnia = { api: { get: async () => status, put: async (url, body) => { puts.push([url, body]); return { ...status, ...body }; } } };
        let admin = true;
        window.canDo = () => admin;
        window.showToast = (m, type) => toasts.push([m, type]);
        new Function(read('frontend/js/views/auto_backup_panel.js'))();
        await window.OmniaAutoBackup.load();
        let html = elements['auto-backup-panel'].innerHTML;
        assert.ok(html.includes(escapeHTML(EVIL)) && !html.includes(EVIL), 'the error is escaped');
        assert.ok(html.includes('value="02:30"'));
        assert.ok(html.includes('id="autobackup-enabled" checked'));
        assert.ok(html.includes(escapeHTML(t('autobackup.help', { keep: 7 }))));
        // the loop switched off (tests, OMNIA_AUTO_BACKUP=off) says so instead of a next run
        status = { ...status, loop_running: false, last: null };
        await window.OmniaAutoBackup.load();
        html = elements['auto-backup-panel'].innerHTML;
        assert.ok(html.includes(escapeHTML(t('autobackup.loop_off'))) && html.includes(escapeHTML(t('autobackup.never_run'))));
        // save sends what the form holds; a bad time is refused before sending
        element('autobackup-enabled').checked = false;
        element('autobackup-time').value = '03:15';
        element('autobackup-keep').value = '5';
        await window.OmniaAutoBackup.save();
        assert.deepStrictEqual(puts, [['/api/system/backup/auto/settings', { enabled: false, hour: 3, minute: 15, keep: 5 }]]);
        element('autobackup-time').value = '25:00';
        await window.OmniaAutoBackup.save();
        assert.strictEqual(puts.length, 1);
        assert.deepStrictEqual(toasts.at(-1), [t('autobackup.invalid'), 'error']);
        assert.strictEqual(window.OmniaAutoBackup.parseTime('7:05').join(','), '7,5');
        // a refusal shows the text of its code
        global.Omnia.api.put = async () => { throw Object.assign(new Error('refused'), { status: 400, code: 'bad_keep' }); };
        element('autobackup-time').value = '03:15';
        await window.OmniaAutoBackup.save();
        assert.deepStrictEqual(toasts.at(-1), [t('autobackup.error.bad_keep'), 'error']);
        assert.notStrictEqual(t('autobackup.error.bad_keep'), 'autobackup.error.bad_keep');
        // not an Admin: nothing is shown
        admin = false;
        await window.OmniaAutoBackup.load();
        assert.strictEqual(elements['auto-backup-panel'].innerHTML, '');
    });

    await check('removed: Redis and rule-engine cards, Standard/Expert switch, vendor tab, setup API key, certificate promise', () => {
        const sections = read('frontend/js/views/settings_sections.js');
        assert.ok(!/redis/i.test(sections) && !/sovereign/i.test(sections));
        const settings = read('frontend/js/views/settings.js');
        assert.ok(!/toggleSettingsViewMode|omnia_settings_view_mode|mode-expert/.test(settings));
        assert.ok(!/expert-only-card|toggle-mode-btn/.test(read('frontend/style.css')));
        const recovery = read('frontend/js/setup_recovery_modal.js');
        assert.ok(!/vendor|challenge|unlock/i.test(recovery));
        const setup = read('frontend/js/setup_and_recovery.js');
        assert.ok(!/api_key|apiKey|TYPESAFE/.test(setup));
        assert.ok(!/server_auto_p4/.test(read('frontend/js/views/server_monitor_details.js')));
        for (const key of ['settings.view.expert_mode', 'setup.recovery.tab_vendor', 'setup.wizard.api_key_label', 'server_auto_p4_title']) {
            assert.ok(!(key in EN), key);
        }
    });

    if (failures) {
        console.log(`\n${failures} check(s) failed`);
        process.exit(1);
    }
    console.log('\nAll role and feature checks passed');
})();
