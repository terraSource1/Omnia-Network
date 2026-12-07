#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Every UI language must have exactly the keys of English, the reference language.
// Reads the frontend/js/locales/<lang>.json files the browser loads and lists every missing or extra key.

const fs = require('fs');
const path = require('path');

const LOCALES_DIR = path.join(__dirname, '..', '..', 'frontend', 'js', 'locales');
const REFERENCE = 'en';
const OTHERS = ['it', 'de', 'fr', 'es'];

function keysOf(lang) {
    return new Set(Object.keys(JSON.parse(fs.readFileSync(path.join(LOCALES_DIR, `${lang}.json`), 'utf8'))));
}

const reference = keysOf(REFERENCE);
let problems = 0;
for (const lang of OTHERS) {
    const keys = keysOf(lang);
    const missing = [...reference].filter(key => !keys.has(key));
    const extra = [...keys].filter(key => !reference.has(key));
    for (const key of missing) console.error(`${lang}.json: missing key "${key}"`);
    for (const key of extra) console.error(`${lang}.json: key "${key}" is not in ${REFERENCE}.json`);
    problems += missing.length + extra.length;
}

if (problems) {
    console.error(`FAIL: ${problems} key(s) differ from ${REFERENCE}.json`);
    process.exit(1);
}
console.log(`OK: ${reference.size} keys in all ${OTHERS.length + 1} languages`);
