// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// CSP: no 'unsafe-inline' for styles (session 4n), so pages may not use inline <style> blocks, inject
// <style> elements or carry style attributes; styles go in frontend/css/, computed values in
// data-dyn-style (js/core_dyn_style.js) or element.style (CSSOM).
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const ROOT = path.join(__dirname, '..', '..');
const FRONTEND = path.join(ROOT, 'frontend');
const SKIP_DIRS = new Set(['vendor']);
const BASELINE = 0;
// <style> inside Blob downloads (Excel/Word files), never rendered under the page CSP
const DOWNLOAD_STYLES = {
    'js/views/calendar_scheduler_export_data.js': 1,
    'js/views/calendar_scheduler_export_doc.js': 1
};
const VENDOR_3D = path.join(FRONTEND, 'js', 'vendor', '3d-force-graph.min.js');

function walk(dir) {
    return fs.readdirSync(dir, { withFileTypes: true }).flatMap(entry => {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) return SKIP_DIRS.has(entry.name) ? [] : walk(full);
        return /\.(js|html)$/.test(entry.name) ? [full] : [];
    });
}

const count = (text, re) => (text.match(re) || []).length;
const errors = [];
let styleAttrs = 0;

for (const file of walk(FRONTEND)) {
    const rel = path.relative(FRONTEND, file).split(path.sep).join('/');
    const text = fs.readFileSync(file, 'utf8');
    styleAttrs += count(text, /(?<![\w-])style\s*=\s*\\?["']/g);
    const blocks = count(text, /<style\b/gi);
    if (blocks > (DOWNLOAD_STYLES[rel] || 0)) errors.push(`${rel}: inline <style> block (move it to frontend/css/)`);
    if (/createElement\(\s*['"`]style['"`]\s*\)/.test(text)) errors.push(`${rel}: injects a <style> element (link a CSS file instead)`);
    if (/fonts\.(googleapis|gstatic)\.com/.test(text)) errors.push(`${rel}: Google Fonts (fonts are self-hosted in frontend/assets/fonts/)`);
}

// The CSP allows the vendor 3D graph's injected <style> blocks by hash: they must match the file
// ('' too: it appends each <style> empty, then fills it)
const csp = fs.readFileSync(path.join(ROOT, 'backend', 'src', 'firewall.rs'), 'utf8');
const vendor = fs.readFileSync(VENDOR_3D, 'utf8');
const injected = [...vendor.matchAll(/createTextNode\(e\)\)\}\}\(("(?:[^"\\]|\\.)*")/g)].map(m => JSON.parse(m[1]));
if (injected.length !== 3) errors.push(`3d-force-graph.min.js: expected 3 injected <style> blocks, found ${injected.length}`);
for (const css of ['', ...injected]) {
    const hash = 'sha256-' + crypto.createHash('sha256').update(css, 'utf8').digest('base64');
    if (!csp.includes(`'${hash}'`)) errors.push(`firewall.rs CSP: missing '${hash}' for 3d-force-graph.min.js`);
}

console.log(`style="" attributes: ${styleAttrs} (baseline ${BASELINE})`);
if (styleAttrs > BASELINE) errors.push(`${styleAttrs - BASELINE} style attributes: use a CSS class (or data-dyn-style for computed values)`);
if (errors.length) {
    errors.forEach(e => console.error('FAIL: ' + e));
    process.exit(1);
}
