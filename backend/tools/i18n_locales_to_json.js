#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
/**
 * Converts frontend/js/locales/<lang>.js into frontend/js/locales/<lang>.json, the files the browser
 * loads (only the active language plus English as fallback, see frontend/js/i18n.js).
 *
 * The .js files stay the source while texts are still being moved into them: rerun this script after
 * every change to them. Keys are written sorted, values unchanged, 2-space indent.
 *
 *   node backend/tools/i18n_locales_to_json.js           # write the .json files
 *   node backend/tools/i18n_locales_to_json.js --check   # fail if a .json file is missing or stale
 */

const fs = require('fs');
const path = require('path');
const vm = require('vm');

const LOCALES_DIR = path.join(__dirname, '..', '..', 'frontend', 'js', 'locales');
const LANGUAGES = ['it', 'en', 'de', 'fr', 'es'];

// Repeated keys in an object literal silently keep the last value, so they are rejected
function findDuplicateKeys(source) {
    const seen = new Set();
    const duplicates = new Set();
    for (const match of source.matchAll(/^\s*"((?:[^"\\]|\\.)*)"\s*:/gm)) {
        const key = JSON.parse(`"${match[1]}"`);
        if (seen.has(key)) duplicates.add(key);
        seen.add(key);
    }
    return [...duplicates];
}

function loadLocale(lang) {
    const file = path.join(LOCALES_DIR, `${lang}.js`);
    const source = fs.readFileSync(file, 'utf8');
    const duplicates = findDuplicateKeys(source);
    if (duplicates.length) {
        throw new Error(`${lang}.js: repeated keys: ${duplicates.join(', ')}`);
    }
    const sandbox = { window: { omniaLocales: {} } };
    vm.runInNewContext(source, sandbox, { filename: file });
    const dict = sandbox.window.omniaLocales[lang];
    if (!dict || typeof dict !== 'object') {
        throw new Error(`${lang}.js does not set window.omniaLocales['${lang}']`);
    }
    for (const [key, value] of Object.entries(dict)) {
        if (typeof value !== 'string') throw new Error(`${lang}.js: value of "${key}" is not a string`);
    }
    return dict;
}

// Built by hand so the order is the sorted order even for keys that look like array indexes
function toJson(dict) {
    const lines = Object.keys(dict).sort().map(key => `  ${JSON.stringify(key)}: ${JSON.stringify(dict[key])}`);
    return lines.length ? `{\n${lines.join(',\n')}\n}\n` : '{}\n';
}

function main() {
    const check = process.argv.includes('--check');
    let stale = 0;
    for (const lang of LANGUAGES) {
        const json = toJson(loadLocale(lang));
        const target = path.join(LOCALES_DIR, `${lang}.json`);
        const current = fs.existsSync(target) ? fs.readFileSync(target, 'utf8') : null;
        if (current === json) continue;
        if (check) {
            console.error(`${lang}.json is ${current === null ? 'missing' : 'out of date'}`);
            stale++;
        } else {
            fs.writeFileSync(target, json);
            console.log(`wrote ${path.relative(process.cwd(), target)}`);
        }
    }
    if (stale) {
        console.error('Run: node backend/tools/i18n_locales_to_json.js');
        process.exit(1);
    }
}

try {
    main();
} catch (err) {
    console.error(err.message);
    process.exit(1);
}
