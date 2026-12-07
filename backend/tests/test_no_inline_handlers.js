// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// CSP goal: script-src without 'unsafe-inline'. Inline on*= handlers, javascript: URLs and inline
// <script> blocks all need it; js/core_actions.js (data-on-<event>) replaces them.
// Report mode prints what is left per file. With --strict (the final CSP PR) any leftover fails.
const fs = require('fs');
const path = require('path');

const FRONTEND = path.join(__dirname, '..', '..', 'frontend');
const SKIP_DIRS = new Set(['vendor']);
const strict = process.argv.includes('--strict');

// on<event>= followed by a quote (also an escaped one inside JS strings), not data-on-<event>=
const HANDLER = /(?<![\w-])on[a-z]+\s*=\s*(?:\\?["'`])/g;
const JS_URL = /href\s*=\s*\\?["']\s*javascript:/gi;
const INLINE_SCRIPT = /<script\b(?![^>]*\bsrc\s*=)[^>]*>/gi;

function walk(dir) {
    return fs.readdirSync(dir, { withFileTypes: true }).flatMap(entry => {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) return SKIP_DIRS.has(entry.name) ? [] : walk(full);
        return /\.(js|html)$/.test(entry.name) ? [full] : [];
    });
}

const count = (text, re) => (text.match(re) || []).length;

const rows = walk(FRONTEND).map(file => {
    const text = fs.readFileSync(file, 'utf8');
    return {
        file: path.relative(FRONTEND, file),
        handlers: count(text, HANDLER),
        jsUrls: count(text, JS_URL),
        scripts: file.endsWith('.html') ? count(text, INLINE_SCRIPT) : 0
    };
}).filter(r => r.handlers + r.jsUrls + r.scripts > 0)
  .sort((a, b) => (b.handlers + b.jsUrls + b.scripts) - (a.handlers + a.jsUrls + a.scripts));

const total = rows.reduce((sum, r) => sum + r.handlers + r.jsUrls + r.scripts, 0);
rows.forEach(r => console.log(`${String(r.handlers).padStart(4)} handlers ${String(r.jsUrls).padStart(3)} javascript: ${String(r.scripts).padStart(2)} scripts  ${r.file}`));
console.log(`Total inline script uses left: ${total} in ${rows.length} files`);

if (strict && total > 0) {
    console.error("FAIL: the CSP has no 'unsafe-inline' for scripts, these would be blocked");
    process.exit(1);
}
