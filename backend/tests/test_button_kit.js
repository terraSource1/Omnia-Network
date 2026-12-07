// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Button kit (session 4i): buttons look the same everywhere because colours and sizes live only in
// the kit of style.css. So the frontend JS never puts a hand-written style="" on a <button>, and never
// opens the browser's own alert() / confirm() / prompt() windows: it uses window.showAlertDialog and
// window.showConfirmDialog of js/core_dialogs.js. The kit's tokens and classes must stay in style.css.
const assert = require('assert');
const fs = require('fs');
const path = require('path');

const FRONTEND = path.join(__dirname, '..', '..', 'frontend');
const SKIP_DIRS = new Set(['vendor', 'locales']);

// Files of the 4i/4j agents C (Configuration), J1 (first start) and J2 (sign-in and invite), cleaned
// when their branches are merged: remove a file from this list once it passes.
const PENDING = new Set([]);

function walk(dir) {
    return fs.readdirSync(dir, { withFileTypes: true }).flatMap(entry => {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) return SKIP_DIRS.has(entry.name) ? [] : walk(full);
        return /\.js$/.test(entry.name) ? [full] : [];
    });
}

// Index just past a quoted value starting at text[i], following ${...} inside template strings
function skipQuoted(text, i) {
    const quote = text[i];
    let j = i + 1;
    let depth = 0;
    while (j < text.length) {
        const c = text[j];
        if (c === '$' && text[j + 1] === '{') { depth++; j += 2; continue; }
        if (depth > 0) {
            if (c === '{') depth++;
            else if (c === '}') depth--;
            else if (c === '"' || c === "'" || c === '`') { j = skipQuoted(text, j); continue; }
            j++;
            continue;
        }
        if (c === '\\') { j += 2; continue; }
        if (c === quote) return j + 1;
        j++;
    }
    return text.length;
}

// Every <button ...> opening tag, ${...} expressions included
function buttonTags(text) {
    const tags = [];
    let from = 0;
    for (;;) {
        const start = text.indexOf('<button', from);
        if (start < 0) return tags;
        let j = start + 7;
        let depth = 0;
        while (j < text.length) {
            const c = text[j];
            if (c === '$' && text[j + 1] === '{') { depth++; j += 2; continue; }
            if (depth > 0) {
                if (c === '{') depth++;
                else if (c === '}') depth--;
                else if (c === '"' || c === "'" || c === '`') { j = skipQuoted(text, j); continue; }
                j++;
                continue;
            }
            if (c === '"' || c === "'") { j = skipQuoted(text, j); continue; }
            if (c === '>') break;
            j++;
        }
        tags.push({ tag: text.slice(start, j + 1), line: text.slice(0, start).split('\n').length });
        from = j + 1;
    }
}

const NATIVE_DIALOG = /(^|[^.\w$])((?:window\.)?(alert|confirm|prompt))\s*\(/g;

function nativeDialogs(text) {
    const found = [];
    text.split('\n').forEach((line, index) => {
        const code = line.trim();
        if (code.startsWith('//') || code.startsWith('*') || code.startsWith('/*')) return;
        for (const m of line.matchAll(NATIVE_DIALOG)) {
            const before = line.slice(0, m.index + m[1].length);
            if (/function\s*$/.test(before)) continue; // a local function that happens to be called confirm()
            found.push(`${index + 1}: ${m[2]}()`);
        }
    });
    return found;
}

// One .btn-primary per area or window: at most one primary <button> in the text of each template
// string (the ${...} parts left out, so the two branches of a ternary or a row of a .map() count
// on their own). Files whose template holds several panes shown one at a time are listed here.
const PRIMARY_PER_PANE = new Set([
    'js/components/crawler_modal.js' // one run button per tab pane
]);
// Primaries set from a script (className / classList / setAttribute) escape the template check:
// only these files may do it, each for a single button that is alone in its area.
const PRIMARY_BY_SCRIPT = new Set([
    'js/build_watch.js', // the reload button of the "new version" bar
    'js/boot_guard.js', // the same bar while the app starts
    'js/views/calendar_scheduler_results.js' // "compare 2 scans" turns primary once two are ticked
]);
const SCRIPT_PRIMARY = /(\.className\s*\+?=|\.classList\.(?:add|toggle|replace)\s*\(|setAttribute\s*\(\s*['"]class['"])[^;\n]*\b(btn-primary|crawler-btn-primary)\b|(\.className\s*\+?=|setAttribute\s*\(\s*['"]class['"])[^;\n]*\b(?:btn|panel-btn)\s+primary\b/g;
const PRIMARY_BUTTON = /<button\b[^>]*\bclass\s*=\s*["'][^"']*(\bbtn-primary\b|\b(?:btn|panel-btn)\s+primary\b|\bcrawler-btn-primary\b)/g;

// end of the ${...} expression whose body starts at text[j]
function skipExpression(text, j) {
    let depth = 1;
    while (j < text.length && depth > 0) {
        const c = text[j];
        if (c === '`') { j = skipTemplate(text, j).end; continue; }
        if (c === '"' || c === "'") { j = skipQuoted(text, j); continue; }
        if (c === '{') depth++;
        else if (c === '}') depth--;
        j++;
    }
    return j;
}

// the template string starting at text[i]: its end and its own text (expressions blanked)
function skipTemplate(text, i) {
    let j = i + 1;
    let own = '';
    while (j < text.length) {
        const c = text[j];
        if (c === '\\') { own += text.slice(j, j + 2); j += 2; continue; }
        if (c === '`') return { end: j + 1, own };
        if (c === '$' && text[j + 1] === '{') { j = skipExpression(text, j + 2); own += '${}'; continue; }
        own += c;
        j++;
    }
    return { end: text.length, own };
}

// every template string of a file (nested ones too), with the line it starts on
function templateStrings(text) {
    const found = [];
    const visit = (from, to) => {
        let i = from;
        while (i < to) {
            const c = text[i];
            if (c === '/' && text[i + 1] === '/') { const nl = text.indexOf('\n', i); i = nl < 0 ? to : nl; continue; }
            if (c === '/' && text[i + 1] === '*') { const close = text.indexOf('*/', i + 2); i = close < 0 ? to : close + 2; continue; }
            if (c === '"' || c === "'") { i = skipQuoted(text, i); continue; }
            if (c === '`') {
                const { end, own } = skipTemplate(text, i);
                found.push({ own, line: text.slice(0, i).split('\n').length });
                visit(i + 1, end - 1); // nested templates inside ${...}
                i = end;
                continue;
            }
            i++;
        }
    };
    visit(0, text.length);
    return found;
}

const errors = [];
for (const file of walk(FRONTEND)) {
    const rel = path.relative(FRONTEND, file).split(path.sep).join('/');
    if (PENDING.has(rel)) continue;
    const text = fs.readFileSync(file, 'utf8');
    for (const { tag, line } of buttonTags(text)) {
        if (/\sstyle\s*=/.test(tag)) errors.push(`${rel}:${line}: style="" on a <button> (use the kit classes of style.css)`);
    }
    if (!PRIMARY_PER_PANE.has(rel)) {
        for (const { own, line } of templateStrings(text)) {
            const primaries = (own.match(PRIMARY_BUTTON) || []).length;
            if (primaries > 1) errors.push(`${rel}:${line}: ${primaries} primary buttons in one template (one .btn-primary per area: the others are .btn)`);
        }
    }
    if (!PRIMARY_BY_SCRIPT.has(rel)) {
        for (const m of text.matchAll(SCRIPT_PRIMARY)) {
            const line = text.slice(0, m.index).split('\n').length;
            errors.push(`${rel}:${line}: primary class set from a script (one .btn-primary per area: use .btn, or list the file in PRIMARY_BY_SCRIPT)`);
        }
    }
    for (const hit of nativeDialogs(text)) {
        errors.push(`${rel}:${hit} (use window.showConfirmDialog / window.showAlertDialog)`);
    }
}

// the allowlist only shrinks: a listed file that is already clean must leave the list
for (const rel of PENDING) {
    const file = path.join(FRONTEND, rel);
    if (!fs.existsSync(file)) continue;
    const text = fs.readFileSync(file, 'utf8');
    const dirty = buttonTags(text).some(({ tag }) => /\sstyle\s*=/.test(tag)) || nativeDialogs(text).length > 0;
    if (!dirty) errors.push(`${rel}: already clean, remove it from PENDING in test_button_kit.js`);
}

// the kit itself: tokens and classes in one place
const css = fs.readFileSync(path.join(FRONTEND, 'style.css'), 'utf8');
for (const token of ['--accent:', '--accent-hover:', '--accent-soft:', '--accent-text:', '--radius-ctl:', '--btn-h:', '--btn-h-sm:']) {
    if (!css.includes(token)) errors.push(`style.css: kit token ${token} missing`);
}
for (const cls of ['.btn', '.btn-primary', '.btn-danger', '.btn-ghost', '.btn-sm', '.btn-icon', '.btn-block']) {
    if (!new RegExp(`(^|[\\s,])${cls.replace('.', '\\.')}\\s*[,{]`, 'm').test(css)) errors.push(`style.css: kit class ${cls} missing`);
}
if (!/:root\[data-theme="dark"\]\s*{[^}]*--accent:/.test(css)) errors.push('style.css: dark theme tokens missing');
// one dark block, screen only; boot_theme.js resolves "system" into data-theme (session 4n)
if (!/@media screen\s*{\s*:root\[data-theme="dark"\]\s*{[^}]*--bg-color:[^}]*--btn-text:/.test(css) || /prefers-color-scheme/.test(css)) {
    errors.push('style.css: the dark tokens must be one :root[data-theme="dark"] block inside @media screen');
}
if (!/\.btn,\s*\.panel-btn,\s*\.crawler-btn\s*{[^}]*white-space:\s*nowrap/.test(css)) errors.push('style.css: kit buttons must not wrap (white-space: nowrap)');

// the dialogs never fall back on the browser
const dialogs = fs.readFileSync(path.join(FRONTEND, 'js', 'core_dialogs.js'), 'utf8');
assert.ok(!/Sei sicuro di voler/.test(dialogs), 'core_dialogs.js must not rewrite Italian messages');

if (errors.length) {
    errors.forEach(e => console.error('FAIL: ' + e));
    process.exit(1);
}
console.log('OK: button kit in style.css, no style="" on buttons, no browser alert/confirm/prompt (pending: ' + PENDING.size + ' files of C/J1/J2)');
