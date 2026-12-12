// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// German values stored by older versions (frontend/js/stored_values.js, session 19l part D, review
// point 23): sector types, maintenance states and the cause of a network drop are translated when
// they are shown, never rewritten in the database; new sectors store a neutral type code. Also
// checks the wording rules of point 22/24: no locale text shows an OMNIA_* setting name or says
// Omnia runs NVIDIA NeMo Guardrails.
//
//   node backend/tests/test_stored_values_ui.js
const assert = require('assert');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');
const read = rel => fs.readFileSync(path.join(ROOT, rel), 'utf8');
const LANGS = ['it', 'de', 'en', 'fr', 'es'];

function loadLocale(lang) {
    const host = {};
    new Function('window', read(`frontend/js/locales/${lang}.js`))(host);
    return host.omniaLocales[lang];
}
const LOCALES = Object.fromEntries(LANGS.map(lang => [lang, loadLocale(lang)]));

let lang = 'en';
const host = {
    t: (key, params = {}) => {
        const text = LOCALES[lang][key];
        if (typeof text !== 'string') return key;
        return text.replace(/\{(\w+)\}/g, (m, name) => (name in params ? String(params[name]) : m));
    },
};
global.Omnia = {};
new Function('window', read('frontend/js/stored_values.js'))(host);
const S = Omnia.storedValues;

// --- stored values -------------------------------------------------------------------------------

const MAINTENANCE = {
    'Voll einsatzbereit': { en: 'Fully operational', it: 'Pienamente operativo' },
    'Prüfung empfohlen': { en: 'Check recommended', it: 'Controllo consigliato' },
    'Hardware-Austausch / Reparatur erforderlich': { en: 'Hardware replacement / repair needed', it: 'Sostituzione / riparazione hardware necessaria' },
};
for (const [stored, want] of Object.entries(MAINTENANCE)) {
    for (const l of ['en', 'it']) {
        lang = l;
        assert.strictEqual(S.text(stored), want[l], `${l}: ${stored}`);
    }
    lang = 'de';
    assert.strictEqual(S.text(stored), stored, 'German users read the same words');
}

// The causes network_monitor/transitions.rs writes (examples from its own unit tests).
lang = 'en';
const CAUSES = [
    ['🚨 Causa Caduta Rete: Conflitto IP con Gateway (10.0.0.7)', '🚨 Cause of the drop: IP conflict with the gateway (10.0.0.7)'],
    ["⚠️ Conflitto IP: MAC aa:bb:cc:dd:ee:ff contende l'indirizzo 10.0.0.9", '⚠️ IP conflict: MAC aa:bb:cc:dd:ee:ff claims the address 10.0.0.9'],
    ['⚡ Instabile LAN-Verbindung: 4 Wechsel in 5 Min (Kabel / Switch prüfen)', '⚡ Unstable LAN connection: 4 changes in 5 minutes (check cable / switch)'],
    ["🚨 Kaskadierender Ausfall: Access Point 'AP-3' überlastet / gestört", "🚨 Cascading failure: access point 'AP-3' overloaded / faulty"],
    ['📱 Mobilgerät: Standby / Normaler Ruhemodus (Energiesparen)', LOCALES.en['stored_value.cause.mobile_standby']],
    ['🔌 ICMP Ping Timeout (Netzwerkverbindung unterbrochen)', LOCALES.en['stored_value.cause.ping_timeout']],
];
for (const [stored, want] of CAUSES) assert.strictEqual(S.text(stored), want, stored);

// An unknown vendor or device stored in German (threats, port scans) reads in the user's language.
for (const [stored, key, params] of [['Unbekannt', 'stored_value.unknown'], ['Unbekanntes Gerät', 'stored_value.unknown_device'],
    ['Unbekannter Hersteller', 'stored_value.unknown_vendor'], ['Unbekanntes Gerät (192.0.2.7)', 'stored_value.unknown_device_ip', { ip: '192.0.2.7' }]]) {
    assert.strictEqual(S.text(stored), LOCALES.en[key].replace('{ip}', (params || {}).ip || ''), stored);
}
assert.strictEqual(S.text('Unbekannt-ish'), 'Unbekannt-ish', 'only whole stored values are translated');

// The server's English twin (backend/src/stored_text.rs) uses the same English words as en.js.
const twin = read('backend/src/stored_text.rs');
for (const key of ['stored_value.unknown', 'stored_value.unknown_device', 'stored_value.unknown_vendor', 'stored_value.cause.mobile_standby', 'stored_value.cause.ping_timeout']) {
    assert(twin.includes(`"${LOCALES.en[key]}"`), `stored_text.rs differs from en.js for ${key}`);
}

// Every fixed text of diagnosed_cause() in transitions.rs is recognised (a changed Rust text fails here).
const rust = read('backend/src/network_monitor/transitions.rs');
const body = rust.slice(rust.indexOf('fn diagnosed_cause'), rust.indexOf('pub(super) async fn offline'));
const literals = [...body.matchAll(/"((?:[^"\\]|\\.)*)"/g)].map(m => m[1]).filter(s => /[A-Za-z]{4}/.test(s) && !/^[A-Z_]+$/.test(s) && s !== 'sconosciuto');
assert(literals.length >= 6, `cause texts found: ${literals.length}`);
const sample = s => s.replace(/\{recent_flaps\}/g, '3').replace(/\{\}/g, 'X').replace(/\\'/g, "'");
for (const lit of literals) {
    if (lit.includes('{}') && !lit.startsWith('🚨') && !lit.startsWith('⚠️')) continue;
    assert(S.has(sample(lit)), `cause not translated: ${lit}`);
}

// Sector types: old German text and neutral code give the same label; the form stores the code.
lang = 'it';
for (const code of S.SECTOR_CODES) {
    assert.strictEqual(S.sectorCode(code), code);
    assert.strictEqual(S.text(code), LOCALES.it[`fleet.sectors.category_default.${code}`]);
}
assert.strictEqual(S.sectorCode('Staplergang'), 'forklift_aisle');
assert.strictEqual(S.text('Staplergang'), LOCALES.it['fleet.sectors.category_default.forklift_aisle'], 'a legacy stored Tipo value (the old server default, before session 20c)');
const manage = read('frontend/js/views/fleet_sectors_manage.js');
const defaults = [...manage.matchAll(/\{ id: '([a-z_]+)', legacy: '([^']+)', label: t\('fleet\.sectors\.category_default\.([a-z_]+)'\)/g)];
assert.strictEqual(defaults.length, S.SECTOR_CODES.length, 'every default sector type stores a neutral code');
for (const [, code, legacy, key] of defaults) {
    assert.strictEqual(code, key);
    assert.strictEqual(S.sectorCode(legacy), code, `legacy text of ${code}`);
}

// Unknown values pass through unchanged (they are escaped by the caller).
assert.strictEqual(S.text('Operativo'), 'Operativo');
assert.strictEqual(S.text('<b>x</b>'), '<b>x</b>');
assert.strictEqual(S.text(null), '');
assert.strictEqual(S.has('Operativo'), false);

// The display sites use the mapping.
assert(read('frontend/js/views/fleet_monitor.js').includes('Omnia.storedValues.text(d.Causa_Rilevata'), 'drop cause column');
assert(/function locStatus\(st\) \{\s*if \(!st\) return '';\s*if \(Omnia\.storedValues/.test(read('frontend/js/views/fleet_areas_labels.js')), 'maintenance states');
assert(/function locSectorName\(name\) \{\s*if \(!name\) return '';\s*if \(Omnia\.storedValues/.test(read('frontend/js/views/fleet_areas_common.js')), 'sector types');
const app = read('frontend/app.js');
assert(app.indexOf("'js/stored_values.js'") > 0 && app.indexOf("'js/stored_values.js'") < app.indexOf("'js/views/fleet_areas_common.js'"), 'loaded before its users');

// Every key exists with the same placeholders in the five languages.
const keys = [...read('frontend/js/stored_values.js').matchAll(/'((?:stored_value|fleet\.sectors\.category_default)\.[a-z_.]+)'/g)].map(m => m[1]);
for (const key of keys) {
    const ph = l => (LOCALES[l][key].match(/\{\w+\}/g) || []).sort().join();
    for (const l of LANGS) {
        assert(typeof LOCALES[l][key] === 'string' && LOCALES[l][key].trim(), `${l}: ${key}`);
        assert.strictEqual(ph(l), ph('en'), `${l}: placeholders of ${key}`);
    }
}

// --- wording (points 22 and 24) --------------------------------------------------------------------

for (const l of LANGS) {
    for (const [key, value] of Object.entries(LOCALES[l])) {
        if (typeof value !== 'string') continue;
        assert(!/OMNIA_[A-Z]/.test(value), `${l}: ${key} shows a setting name: ${value}`);
        assert(!/NeMo|NVIDIA/i.test(value), `${l}: ${key} names NVIDIA NeMo`);
    }
}
for (const file of ['backend/src/security_tools_routes.rs', 'backend/src/ai_diagnostics.rs', 'backend/src/ai_copilot.rs']) {
    assert(!/NeMo Guardrails/.test(read(file)), `${file} still says NVIDIA NeMo Guardrails`);
}

console.log(`stored values and wording: ok (${keys.length} keys, ${literals.length} cause texts)`);
