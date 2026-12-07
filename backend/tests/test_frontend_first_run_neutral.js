#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Session 20c-clean, part C: a first start shows nothing of the developer or of the old warehouse.
// Checks the frontend: no person's name as a default or credit (the credit reads TerraSource), no
// home-network address as an example (RFC 5737 only), no "Super Admin", no warehouse/forklift words in
// the placeholders and examples that remain, no invented numbers in the server monitor status bar and
// the agent hub, the recovery modal names Docker only when the server says it runs in a container and
// shows the rescue refusals in the page language (never the server's own words).
//
//   node backend/tests/test_frontend_first_run_neutral.js
const assert = require('assert');
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const ROOT = path.join(__dirname, '..', '..');
const read = rel => fs.readFileSync(path.join(ROOT, rel), 'utf8');
const LANGS = ['it', 'de', 'en', 'fr', 'es'];
const LOCALES = {};
for (const lang of LANGS) LOCALES[lang] = JSON.parse(read(`frontend/js/locales/${lang}.json`));

// every frontend source file except the vendored ones and the licence headers
function frontendFiles(dir = 'frontend') {
    const out = [];
    for (const name of fs.readdirSync(path.join(ROOT, dir))) {
        const rel = `${dir}/${name}`;
        if (name === 'vendor') continue;
        if (fs.statSync(path.join(ROOT, rel)).isDirectory()) out.push(...frontendFiles(rel));
        else if (/\.(js|html|css|json)$/.test(name)) out.push(rel);
    }
    return out;
}
const withoutLegalLines = text => text.split('\n').filter(line => !/Copyright \(C\)|SPDX-License-Identifier/.test(line)).join('\n');

// 1. no person's name anywhere in the frontend (the licence header lines stay)
for (const file of frontendFiles()) {
    const text = withoutLegalLines(read(file));
    assert.ok(!/Salvatore|Lombardo/.test(text), `${file}: a person's name`);
    assert.ok(!/192\.168\.0\.(1|251)\b/.test(text), `${file}: a home address`);
}
console.log('ok   no name and no home address in the frontend');

// 2. the credit reads TerraSource in five languages, no "Super Admin"
for (const lang of LANGS) {
    const l = LOCALES[lang];
    assert.ok(l['quick_tools.menu.developed_by'].includes('TerraSource'), `${lang}: developed by`);
    assert.ok(l['quick_tools.info.message'].includes('TerraSource'), `${lang}: info message`);
    for (const [key, value] of Object.entries(l)) {
        assert.ok(!/super.?admin/i.test(value), `${lang}: ${key} says Super Admin`);
        // examples are RFC 5737 addresses, never a private home network
        assert.ok(!/\b192\.168\.\d|\b10\.\d+\.\d+\.\d+/.test(value), `${lang}: ${key} has a private address as example`);
    }
}
console.log('ok   TerraSource credit, no Super Admin, RFC 5737 examples');

// 3. placeholders, examples and defaults speak of sites and devices, not of a warehouse
const NEUTRAL_KEYS = ['settings.warehouse.e_g_central_warehouse', 'settings.warehouse.e_g_hub', 'settings.warehouse.warehouse_center_name',
    'settings.view.sites_warehouses', 'settings.sections.add_warehouse', 'fleet.sectors.create.name_placeholder',
    'fleet.sectors.create.description_placeholder', 'fleet.monitor.title', 'fleet.monitor.table.col_device', 'fleet.monitor.table.empty',
    'fleet.monitor.table.search_placeholder', 'fleet.inventory.edit.printer_name_placeholder', 'it.assets.printer.name_placeholder',
    'command_palette.input.placeholder', 'lane_ap_location', 'setup.recovery.reset_done', 'fleet.monitor.table.col_area',
    'fleet.inventory.table.col_department', 'fleet.inventory.filter.printers', 'fleet.monitor.kpi.total', 'fleet.monitor.breadcrumb',
    'fleet.monitor.history.default_ap', 'fleet.inventory.edit.department_label', 'it_kpi_access_points_sub', 'it_header_desc',
    'settings.view.edit_site_admin_password', 'backup.export.scope_logs_desc'];
const AISLE = /corsi[ae]|\bgang\b|aisle|pasillo|allée|mezz[oi]|flurförder/i;
for (const lang of LANGS) {
    for (const key of NEUTRAL_KEYS) assert.ok(!AISLE.test(LOCALES[lang][key]), `${lang}: ${key} = ${LOCALES[lang][key]}`);
}
// the Italian server monitor is Italian
for (const key of ['server_cpu_usage_2min', 'server_gauge_mem_usage', 'server_gauge_mem_free', 'server_status_extended']) {
    assert.notStrictEqual(LOCALES.it[key], LOCALES.en[key], `it: ${key} is English`);
}
const WAREHOUSE = /warehouse|forklift|magazzin|muletto|carrell|lager|stapler|logisti|entrep[oô]t|chariot|almac[eé]n|carretilla|zebra|hannover|zentral/i;
for (const lang of LANGS) {
    for (const key of NEUTRAL_KEYS) assert.ok(!WAREHOUSE.test(LOCALES[lang][key]), `${lang}: ${key} = ${LOCALES[lang][key]}`);
}
for (const file of ['frontend/js/views/settings.js', 'frontend/js/views/fleet_monitor_actions.js', 'frontend/js/views/fleet_inventory_modals.js',
    'frontend/js/views/vertical_device_batch.js', 'frontend/js/quick_tools.js', 'frontend/js/core.js', 'frontend/js/login_page.js',
    'frontend/js/navigation_profile.js', 'frontend/index.html']) {
    const text = read(file);
    assert.ok(!/\|\|\s*'(Zentrale|Terminale Rugged|Carrello Elevatore|Logistica)'|'MULETTO|Zebra ZT411|>Zentrale</.test(text), `${file}: a warehouse default`);
}
assert.ok(!/00:1A:2B:/.test(read('frontend/js/views/it_assets_edit.js')), 'no invented access points');
assert.ok(!/data-i18n="status_(active|ready)"/.test(read('frontend/index.html')), 'home cards claim no state they do not know');
// the connectivity percentage moved from the IT page header to its ping tab (session 4d)
assert.ok(read('frontend/js/views/it_assets_monitor.js').includes(": '—';"), 'no devices, no connectivity percentage');
assert.ok(!read('frontend/js/views/settings_system.js').includes("t('settings_ui_language')"), 'no raw key as label');
assert.ok(read('frontend/js/login_page.js').includes("(document.getElementById('error-msg') || {}).textContent = '';"), 'the frozen German error text is emptied');
console.log('ok   no warehouse defaults, placeholders or invented access points');

// 4. no invented numbers: the status bar counts what the server sent, the agent hub shows a dash
const sandbox = { window: {}, Omnia: {}, t: key => key, escapeHTML: value => String(value) };
sandbox.window = sandbox;
vm.createContext(sandbox);
vm.runInContext(read('frontend/js/views/server_monitor_widgets.js'), sandbox);
const bar = sandbox.Omnia.serverMonitor.renderStatusBar({ stats: { a: { current: 3 }, b: { current: null } }, server_info: {} });
assert.ok(/server_status_counters <strong[^>]*>2<\/strong>/.test(bar), 'two counters sent');
assert.ok(/server_status_active: <strong[^>]*>1<\/strong>/.test(bar), 'one with a value');
assert.ok(!/>12</.test(bar) && !/Localhost|>Linux</.test(bar), 'no invented counters or host');
const empty = sandbox.Omnia.serverMonitor.renderStatusBar({});
assert.ok(/server_status_counters <strong[^>]*>0<\/strong>/.test(empty), 'no data, zero counters');
const hub = read('frontend/js/components/agent_hub.js');
assert.ok(!hub.includes('|| 18') && !hub.includes('>99.98%<'), 'agent hub: no invented figures');
assert.ok(hub.includes("slaShare != null ? window.escapeHTML(slaShare) + '%' : '—'"), 'agent hub: the measured share or a dash');
for (const key of ['agent_hub.card.sla_role', 'agent_hub.card.sla_status', 'agent_hub.card.sla_last_action']) {
    assert.ok(read('frontend/js/components/agent_hub_cards.js').includes(`'${key}'`), `${key} wired`);
    for (const lang of LANGS) assert.ok(String(LOCALES[lang][key] || '').trim(), `${lang}: ${key}`);
}
// the cards: texts in the page language, "—" for what the server does not measure
const cards = { window: {}, Omnia: {}, t: (key, params = {}) => `${key}${JSON.stringify(params)}` };
cards.window = cards;
vm.createContext(cards);
vm.runInContext(read('frontend/js/components/agent_hub_cards.js'), cards);
const idle = cards.Omnia.agentHub.cardTexts({ id: 'network_hunter', name: 'Network Hunter', status_text: 'x', last_action: null, health_score: null });
assert.deepStrictEqual({ ...idle }, { name: 'agent_hub.agent.hunter.name{}', role: 'agent_hub.agent.hunter.role{}',
    status: 'agent_hub.card.no_data{}', lastAction: '—', health: null });
const backupCard = cards.Omnia.agentHub.cardTexts({ id: 'backup_keeper', backup_count: null, rotated_count: 2, retention_days: 7, health_score: null });
assert.strictEqual(backupCard.status, 'agent_hub.card.backup_status{"count":"—","days":7}');
assert.ok(hub.includes("card.health === null ? '—'"), 'no integrity figure: a dash');
for (const lang of LANGS) {
    for (const key of ['agent_hub.card.no_data', 'agent_hub.card.backup_status', 'agent_hub.card.sentinel_last_action', 'agent_hub.agent.hunter.name']) {
        assert.ok(String(LOCALES[lang][key] || '').trim(), `${lang}: ${key}`);
    }
}
// unregistered devices: the type from its translation key, "unknown vendor" in the page language, no German defaults
for (const file of ['frontend/js/views/fleet_scanner.js', 'frontend/js/navigation_notifications.js']) {
    const text = read(file);
    assert.ok(text.includes('tOpt(d.suggested_type_key)') && text.includes("t('scanner.vendor_unknown')"), `${file}: translated type and vendor`);
    assert.ok(!/Unbekannter Hersteller|'Netzwerkgerät'/.test(text), `${file}: no German default`);
}
assert.ok(!read('frontend/js/views/calendar_scheduler_schedule_modal.js').includes('created_by'), 'the server sets who scheduled a task');
assert.ok(read('frontend/js/views/fleet_scanner_results.js').includes("data.code === 'network_not_detected'"), 'a scan without a network says so');
for (const lang of LANGS) {
    assert.ok(!WAREHOUSE.test(LOCALES[lang]['hardware_type.terminale_rugged']), `${lang}: rugged terminal without forklift`);
    assert.ok(String(LOCALES[lang]['scanner.results.network_not_detected'] || '').trim(), `${lang}: network not detected`);
}
const userForm = read('frontend/js/views/settings_modals.js');
assert.ok(!userForm.includes('value="Zentrale"') && userForm.includes('<input type="text" id="usr-loc"'), 'no site yet: the user types one');
console.log('ok   no invented numbers');

// 5. the recovery modal: Docker only when detected, refusals by status in the page language
const modal = read('frontend/js/setup_recovery_modal.js');
assert.ok(modal.includes('.in_docker === true') && modal.includes('t.dockerNotDetected'), 'Docker detection');
assert.ok(!/d\.detail|d\.error|d\.message/.test(modal), 'the server words are not shown');
const setup = read('frontend/js/setup_and_recovery.js');
assert.ok(!/data\.detail \|\| data\.error/.test(setup), 'setup: the server words are not shown');
for (const key of ['setup.recovery.docker_detected', 'setup.recovery.docker_not_detected', 'setup.recovery.key_invalid',
    'setup.recovery.no_admin', 'setup.recovery.not_configured', 'setup.error.too_many', 'setup.error.sealed', 'setup.error.setup_code']) {
    assert.ok(setup.includes(`'${key}'`), `${key} wired`);
    for (const lang of LANGS) assert.ok(String(LOCALES[lang][key] || '').trim(), `${lang}: ${key}`);
}
console.log('ok   recovery modal: Docker detected or not, refusals translated');
console.log('\nfirst-run neutral UI: all tests passed');
