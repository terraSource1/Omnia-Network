#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Every key of the UI dictionaries must be used somewhere: a key nobody asks for is dead text that still
// has to be translated five times. Reads frontend/js/locales/en.json (the parity test keeps the other
// languages on the same keys) and fails for each key that is not used.
//
// A key counts as used when it appears as a whole quoted string ('key', "key" or `key`) in the code that
// can ask for it: frontend JS/HTML (t('…'), data-i18n="…", key tables), the Rust backend (keys sent in
// answers) and the Python tools. Keys built at runtime (t('action_log.status.' + status)) never appear
// whole, so their prefix is listed in DYNAMIC_PREFIXES below together with the file that builds it and a
// piece of the building code; the test also fails when that code is gone, so a stale entry cannot hide
// dead keys. Keep the list short: prefer a literal key table over a new dynamic prefix.
//
//   node backend/tests/test_i18n_unused_keys.js

const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');
const LOCALE = path.join(ROOT, 'frontend', 'js', 'locales', 'en.json');

// [where the code lives, extensions, folders to skip]
const SOURCES = [
    ['frontend', ['.js', '.html'], ['vendor', 'locales']],
    ['backend/src', ['.rs'], []],
    ['backend/tools', ['.py', '.js'], ['node_modules']],
];

// prefix: keys starting with it are built at runtime; file + marker: the code that builds them
const DYNAMIC_PREFIXES = [
    { prefix: 'scale.subnets.error.', file: 'frontend/js/views/scan_subnets.js', marker: "'scale.subnets.error.' + err.code" },
    { prefix: 'nis2.field.', file: 'frontend/js/views/nis2_draft.js', marker: "t('nis2.field.' + f.id)" },
    { prefix: 'nis2.choice.', file: 'frontend/js/views/nis2_draft.js', marker: "t('nis2.choice.' + c)" },
    { prefix: 'nis2.contents.', file: 'frontend/js/views/nis2_draft.js', marker: "t('nis2.contents.' + id)" },
    { prefix: 'nis2.stage.', file: 'frontend/js/views/nis2_view.js', marker: "t('nis2.stage.' + id)" },
    { prefix: 'nis2.severity.', file: 'frontend/js/views/nis2_view.js', marker: "t('nis2.severity.' + i.severity)" },
    { prefix: 'nis2.status.', file: 'frontend/js/views/nis2_view.js', marker: "t('nis2.status.' + (closed ? 'closed' : 'open'))" },
    { prefix: 'nis2.state.', file: 'frontend/js/views/nis2_view.js', marker: "t('nis2.state.' + s.state)" },
    { prefix: 'nis2.event.', file: 'frontend/js/views/nis2_view.js', marker: "t('nis2.event.' + e.action)" },
    { prefix: 'nis2.error.', file: 'frontend/js/views/nis2_view.js', marker: "'nis2.error.' + code" },
    { prefix: 'nis2.wizard.step', file: 'frontend/js/views/nis2_wizard.js', marker: "t('nis2.wizard.step' + state.step)" },
    { prefix: 'restoretest.status.', file: 'frontend/js/views/restore_test_panel.js', marker: "t('restoretest.status.' + status)" },
    { prefix: 'restoretest.reason.', file: 'frontend/js/views/restore_test_panel.js', marker: "t('restoretest.reason.' + row.reason)" },
    { prefix: 'restoretest.run_by.', file: 'frontend/js/views/restore_test_panel.js', marker: "t('restoretest.run_by.' + r.run_by)" },
    { prefix: 'two_factor.', file: 'frontend/js/login_two_factor.js', marker: '`two_factor.${key}`' },
    { prefix: 'automation.activity.', file: 'frontend/js/views/settings_automations.js', marker: '`automation.activity.${id}.' },
    { prefix: 'automation.level.', file: 'frontend/js/views/settings_automations.js', marker: '`automation.level.${level}`' },
    { prefix: 'automation.level_help.', file: 'frontend/js/views/settings_automations.js', marker: '`automation.level_help.${level}`' },
    { prefix: 'automation.group.', file: 'frontend/js/views/settings_automations.js', marker: '`automation.group.${group}`' },
    { prefix: 'threat_title_', file: 'frontend/js/navigation_threats.js', marker: '`threat_title_${' },
    { prefix: 'attack_technique_', file: 'frontend/js/navigation_threats.js', marker: '`attack_technique_${' },
    { prefix: 'fileinspect.', file: 'crates/file_inspect/src/kind.rs', marker: 'format!("fileinspect.{}"' },
    { prefix: 'shield.catalogue.', file: 'backend/src/shield/catalogue.rs', marker: 'pub const TEXT_PREFIX: &str = "shield.catalogue";' },
    // device types of the hardware sorting catalogue (session 19h): sent as label_key by GET /api/hardware/types
    { prefix: 'hardware_type.', file: 'backend/src/hardware_triage/catalogue.rs', marker: 'format!("hardware_type.{}"' },
    { prefix: 'attack_tactic_', file: 'frontend/js/navigation_threats.js', marker: '`attack_tactic_${' },
    { prefix: 'action_log.action.', file: 'frontend/js/views/action_log.js', marker: "'action_log.action.' +" },
    { prefix: 'action_log.status.', file: 'frontend/js/views/action_log.js', marker: "'action_log.status.' +" },
    { prefix: 'action_log.level.', file: 'frontend/js/views/action_log.js', marker: "'action_log.level.' +" },
    { prefix: 'action_log.dialog.', file: 'frontend/js/views/action_log.js', marker: "'action_log.dialog.' +" },
    { prefix: 'action_log.button.', file: 'frontend/js/views/action_log.js', marker: "'action_log.button.' +" },
    { prefix: 'action_log.toast.', file: 'frontend/js/views/action_log.js', marker: "'action_log.toast.' +" },
    { prefix: 'action_log.reason.', file: 'frontend/js/views/action_log_details.js', marker: "'action_log.reason.' +" },
    { prefix: 'action_log.failure.', file: 'frontend/js/views/action_log_details.js', marker: "'action_log.failure.' +" },
    { prefix: 'action_log.risk.', file: 'frontend/js/views/action_log_details.js', marker: "'action_log.risk.' +" },
    { prefix: 'action_log.check.', file: 'frontend/js/views/action_log_details.js', marker: "'action_log.check.' +" },
    { prefix: 'mcp.tool.', file: 'frontend/js/views/mcp_labels.js', marker: "tOpt('mcp.tool.' + name + '.name')" },
    { prefix: 'calendar.month.', file: 'frontend/js/views/calendar_scheduler_helpers.js', marker: '`calendar.month.${m}`' },
    { prefix: 'calendar.weekday.', file: 'frontend/js/views/calendar_scheduler_grid.js', marker: '`calendar.weekday.${d}`' },
    // Configurazione (session 4i): the map of the page builds the names of groups, sections, entries and links
    { prefix: 'config.group.', file: 'frontend/js/views/settings_catalog.js', marker: "t('config.group.' + id + '.name')" },
    { prefix: 'config.sec.', file: 'frontend/js/views/settings_catalog.js', marker: "t('config.sec.' + s.id + '.name')" },
    { prefix: 'config.item.', file: 'frontend/js/views/settings_catalog.js', marker: "t('config.item.' + id + '.name')" },
    { prefix: 'config.mod.', file: 'frontend/js/views/settings_catalog.js', marker: "t('config.mod.' + l.id + '.name')" },
    { prefix: 'calendar.report.type_', file: 'frontend/js/views/calendar_scheduler_report.js', marker: '`calendar.report.type_${' },
    { prefix: 'settings.session_timeout.', file: 'frontend/js/views/settings_session_timeout.js', marker: '`settings.session_timeout.${' },
    { prefix: 'login_i18n.area.', file: 'frontend/js/views/settings_modals.js', marker: "'login_i18n.area.' +" },
    { prefix: 'quick_tools.printer.preset.', file: 'frontend/js/quick_tools.js', marker: '`quick_tools.printer.preset.${p.id}`' },
    { prefix: 'alert_channels_ext.', file: 'frontend/js/views/settings_alert_channels.js', marker: "'alert_channels_ext.' +" },
    { prefix: 'threatnews.alerts.mode_', file: 'frontend/js/views/threat_news_alerts_settings.js', marker: "'threatnews.alerts.mode_' +" },
    { prefix: 'threatnews.alerts.channel_', file: 'frontend/js/views/threat_news_alerts_settings.js', marker: "'threatnews.alerts.channel_' +" },
    { prefix: 'alerts_status.email_', file: 'frontend/js/components/alert_channels.js', marker: '`alerts_status.email_${state}_' },
    { prefix: 'digests.settings.', file: 'frontend/js/views/digests.js', marker: "'digests.settings.' +" },
    { prefix: 'digests.kind.', file: 'frontend/js/views/digests.js', marker: "'digests.kind.' +" },
    { prefix: 'digests.source.', file: 'frontend/js/views/dashboard_digest.js', marker: "digests.source." },
    { prefix: 'defence_watch.metric.', file: 'frontend/js/views/settings_defence_watch.js', marker: "'defence_watch.metric.' +" },
    { prefix: 'defence_watch.state.', file: 'frontend/js/views/settings_defence_watch.js', marker: "'defence_watch.state.' +" },
    { prefix: 'defence_watch.state_help.', file: 'frontend/js/views/settings_defence_watch.js', marker: "'defence_watch.state_help.' +" },
    { prefix: 'auth_hardening.', file: 'frontend/js/views/settings_user_limit.js', marker: "'auth_hardening.' + id" },
    { prefix: 'fleet.sectors.icon.', file: 'frontend/js/views/fleet_sectors_manage.js', marker: "t('fleet.sectors.icon.' + name)" },
    // server texts sent as codes (backend/src/server_msg.rs); backend/tests/server_msg_locales.rs checks each code
    { prefix: 'server_msg.', file: 'frontend/js/i18n.js', marker: "'server_msg.' + msg.code" },
    // createHourSetting({ ns: '…' }) reads NS + '.help', NS + '.saved', …
    { prefix: 'nightly_scan.', file: 'frontend/js/views/settings_nightly_scan.js', marker: "ns: 'nightly_scan'" },
    { prefix: 'autopilot_s6.network_check.', file: 'frontend/js/views/settings_nightly_scan.js', marker: "ns: 'autopilot_s6.network_check'" },
    // the tour steps are listed as { key: 'tour.stepN' } and read as `${step.key}.title|body|badge`
    { prefix: 'tour.step', file: 'frontend/js/components/interactive_tour.js', marker: '`${step.key}.' },
    // technical card (session 20y E): GET /api/asset-types sends field keys, kinds and groups, no labels
    { prefix: 'asset_profile.field.', file: 'frontend/js/views/asset_profile_fields.js', marker: "tOpt('asset_profile.field.' + key)" },
    { prefix: 'asset_profile.kind.', file: 'frontend/js/views/asset_profile_fields.js', marker: "tOpt('asset_profile.kind.' + kind)" },
    { prefix: 'asset_profile.group.', file: 'frontend/js/views/asset_profile_fields.js', marker: "tOpt('asset_profile.group.' + group)" },
    { prefix: 'asset_profile.option.', file: 'frontend/js/views/asset_profile_fields.js', marker: "tOpt('asset_profile.option.' + value)" },
];

function filesUnder(dir, exts, skip, out = []) {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) {
            if (!skip.includes(entry.name)) filesUnder(full, exts, skip, out);
        } else if (exts.includes(path.extname(entry.name))) {
            out.push(full);
        }
    }
    return out;
}

function quotedStrings() {
    const found = new Set();
    for (const [dir, exts, skip] of SOURCES) {
        for (const file of filesUnder(path.join(ROOT, dir), exts, skip)) {
            const source = fs.readFileSync(file, 'utf8');
            // overlapping matches: `${t('a.b')}` must yield a.b even inside a template literal
            for (const match of source.matchAll(/(?<=['"`])[A-Za-z0-9_.-]+(?=['"`])/g)) found.add(match[0]);
        }
    }
    return found;
}

const keys = Object.keys(JSON.parse(fs.readFileSync(LOCALE, 'utf8')));
const quoted = quotedStrings();
const problems = [];

for (const entry of DYNAMIC_PREFIXES) {
    const file = path.join(ROOT, entry.file);
    const source = fs.existsSync(file) ? fs.readFileSync(file, 'utf8') : '';
    if (!source.includes(entry.marker)) {
        problems.push(`allow-list: ${entry.file} no longer builds "${entry.prefix}…" (marker ${entry.marker} not found)`);
    }
    if (!keys.some(key => key.startsWith(entry.prefix))) {
        problems.push(`allow-list: no key starts with "${entry.prefix}" any more, drop the entry`);
    }
}

const unused = keys.filter(key => !quoted.has(key) && !DYNAMIC_PREFIXES.some(entry => key.startsWith(entry.prefix)));
for (const key of unused) problems.push(`en.json: key "${key}" is not used by any source file`);

if (problems.length) {
    problems.forEach(problem => console.error(problem));
    console.error(`FAIL: ${unused.length} unused key(s), ${problems.length - unused.length} allow-list problem(s). Remove the keys from all 5 locale files and run node backend/tools/i18n_locales_to_json.js`);
    process.exit(1);
}
console.log(`OK: all ${keys.length} keys are used (${DYNAMIC_PREFIXES.length} dynamic prefixes allowed)`);
