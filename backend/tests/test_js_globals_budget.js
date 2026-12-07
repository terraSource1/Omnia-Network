// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Ratchet on browser globals: counts the distinct `window.X = ...` names each frontend module
// assigns and fails when a module assigns more than its committed baseline
// (backend/tests/js_globals_budget.json). A new global should be a local, or live under
// `Omnia.<area>` (see frontend/js/api_client.js); names used by data-on-* handlers, app.js or
// dynamic `window[name]` lookups stay on window. After removing globals, lower the baseline:
//   node backend/tests/test_js_globals_budget.js --update
// (--update only lowers entries and adds new files; raising one is a deliberate manual edit).
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');
const FRONTEND = path.join(ROOT, 'frontend');
const BASELINE = path.join(__dirname, 'js_globals_budget.json');
const SKIP_DIRS = new Set(['vendor', 'locales']);
const ASSIGNMENT = /\bwindow\.([A-Za-z_$][\w$]*)\s*=(?!=)/g;

function walk(dir) {
    return fs.readdirSync(dir, { withFileTypes: true }).flatMap(entry => {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) return SKIP_DIRS.has(entry.name) ? [] : walk(full);
        return entry.name.endsWith('.js') ? [full] : [];
    });
}

function countGlobals(file) {
    const text = fs.readFileSync(file, 'utf8');
    return new Set([...text.matchAll(ASSIGNMENT)].map(m => m[1])).size;
}

const files = [path.join(FRONTEND, 'app.js'), ...walk(path.join(FRONTEND, 'js'))];
const counts = {};
for (const file of files) {
    const rel = path.relative(ROOT, file).split(path.sep).join('/');
    counts[rel] = countGlobals(file);
}
const baseline = fs.existsSync(BASELINE) ? JSON.parse(fs.readFileSync(BASELINE, 'utf8')) : {};

if (process.argv.includes('--update')) {
    const next = {};
    for (const rel of Object.keys(counts).sort()) {
        const old = baseline[rel];
        next[rel] = old === undefined ? counts[rel] : Math.min(old, counts[rel]);
    }
    fs.writeFileSync(BASELINE, JSON.stringify(next, null, 2) + '\n');
    console.log(`Baseline written: ${Object.keys(next).length} files.`);
    process.exit(0);
}

const over = [];
const lower = [];
for (const [rel, count] of Object.entries(counts)) {
    const allowed = baseline[rel] === undefined ? 0 : baseline[rel];
    if (count > allowed) over.push(`  ${rel}: ${count} window globals, baseline ${allowed}`);
    else if (count < allowed) lower.push(rel);
}
if (over.length) {
    console.error('Modules assign more window globals than their baseline (backend/tests/js_globals_budget.json):');
    over.forEach(line => console.error(line));
    console.error('Make them locals or move them under Omnia.<area>; a new module starts at 0.');
    process.exit(1);
}
const total = Object.values(counts).reduce((a, b) => a + b, 0);
console.log(`OK: ${total} window globals in ${files.length} modules, none above its baseline.`);
if (lower.length) console.log(`${lower.length} modules are below their baseline: run with --update to lock the gain.`);
