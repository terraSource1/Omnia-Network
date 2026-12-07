// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Every data-on-<event>="name" in the frontend must name a function that exists on window when the
// event fires (core_actions.js resolves it on window, dotted names walk from window). This pins the
// markup <-> globals contract while globals are moved into file scope or under Omnia.<area>.
// Static check: a plain name must be assigned as window.NAME = ... or declared at the top level
// of a script that is not wrapped in a function; a dotted name needs its first part defined that
// way (or, for Omnia.<area>.x, an assignment to that exact path).
// It also pins the window names that other modules (router, navigation, AI chat...) call in the
// fleet / IT / settings views, so a refactor cannot hide them by mistake.
const fs = require('fs');
const path = require('path');

const FRONTEND = path.join(__dirname, '..', '..', 'frontend');
const SKIP_DIRS = new Set(['vendor', 'locales']);

// Window names of the fleet / IT / settings views used outside those views (by name in strings,
// by other modules or by the router). Keep in sync when one is renamed on purpose.
const REQUIRED_WINDOW = [
    'renderFleetMonitorView', 'renderMonitorStrutturaView', 'renderScannerLANView',
    'renderInfrastrutturaReteView', 'renderInventarioHardwareView', 'renderHardwareInventoryView',
    'renderITAssetsView', 'renderManutenzioneOperativaView', 'renderSettingsView',
    'openOfflineInventory', '__inventoryAssets',
    'disconnectionAlerts', 'initFleetWebSocket', 'currentLang', 'changeLanguage', 'activeSede',
    'loadBackupsList', 'loadITAssetsData', 'showSystemNotification', 'getAppContentArea',
    'locSectorName', 'locDept'
];

function walk(dir) {
    return fs.readdirSync(dir, { withFileTypes: true }).flatMap(entry => {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) return SKIP_DIRS.has(entry.name) ? [] : walk(full);
        return /\.(js|html)$/.test(entry.name) ? [full] : [];
    });
}

const files = walk(FRONTEND).map(file => ({
    file: path.relative(FRONTEND, file),
    text: fs.readFileSync(file, 'utf8')
}));

// A script whose first statement opens a function keeps its top-level declarations private
const firstCode = text => (text.split('\n').find(l => !/^\s*(\/\/.*|\/?\*.*|\*\/)?\s*$/.test(l)) || '');
const isWrapped = text => /^\s*[(!;]\s*(async\s+)?function\b|^\s*\(\s*\(\)\s*=>/.test(firstCode(text));

const defined = new Set();
const definedPaths = new Set();
for (const { file, text } of files) {
    if (!file.endsWith('.js')) continue;
    for (const m of text.matchAll(/window\.([\w$]+)\s*=(?!=)/g)) defined.add(m[1]);
    for (const m of text.matchAll(/\b((?:window\.)?Omnia(?:\.[\w$]+)+)\s*=(?!=)/g)) {
        definedPaths.add(m[1].replace(/^window\./, ''));
    }
    if (!isWrapped(text)) {
        for (const m of text.matchAll(/^(?:async\s+)?function\s*([\w$]+)|^var\s+([\w$]+)/gm)) {
            defined.add(m[1] || m[2]);
        }
    }
}

const resolves = name => {
    if (name.startsWith('Omnia.') && name.split('.').length > 2) {
        const parts = name.split('.');
        for (let i = parts.length; i >= 2; i--) {
            if (definedPaths.has(parts.slice(0, i).join('.'))) return true;
        }
        return false;
    }
    return defined.has(name.split('.')[0]);
};

// Handlers already missing before session 6, outside the fleet / IT / settings views (reported,
// not fixed here). Remove an entry when it is wired or the button is removed.
const KNOWN_MISSING = new Set(['js/navigation_notifications.js:openCableTestModal']);

const missing = [];
for (const { file, text } of files) {
    // Comment lines only document the syntax (core_actions.js)
    const code = text.split('\n').filter(l => !/^\s*\/\//.test(l)).join('\n');
    for (const m of code.matchAll(/data-on-[a-z]+=\\?["']([\w$.]+)\\?["']/g)) {
        if (KNOWN_MISSING.has(`${file}:${m[1]}`)) continue;
        if (!resolves(m[1])) missing.push(`${file}: data-on-* "${m[1]}" is not defined on window`);
    }
}
for (const name of REQUIRED_WINDOW) {
    if (!defined.has(name)) missing.push(`required window name "${name}" is no longer defined`);
}

const unique = [...new Set(missing)];
unique.forEach(line => console.error(line));
if (unique.length) {
    console.error(`FAIL: ${unique.length} handler/global names do not resolve`);
    process.exit(1);
}
console.log('OK: every data-on-* handler and required view global resolves on window');
