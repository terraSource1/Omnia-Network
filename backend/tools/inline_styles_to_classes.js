// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Session 4n: static style="" attributes -> generated utility classes (the CSP drops 'unsafe-inline').
//
//   node backend/tools/inline_styles_to_classes.js --css frontend/css/us_static_c.css FILE.js...
//
// Each static style="a: b; c: d" (no ${...}) becomes one us-* class per declaration, added to the
// tag's existing class="" (or a new class="" in place of the style). The rules are appended to the
// --css file once each, as `.us-x.us-x { a: b; }`: the doubled class outranks the page's own class
// rules as the inline style did, while a value set later from JS (element.style.x) still wins.
// Styles with ${...}, and tags whose end or class attribute cannot be found safely, are left as they
// are and listed: convert those by hand. Elements hidden with display: none are listed too (check how
// the JS shows them again: element.style.display = '' would leave them hidden by the class).
'use strict';
const fs = require('fs');
const crypto = require('crypto');

const PROP_SHORT = {
    'display': 'd', 'padding': 'p', 'padding-top': 'pt', 'padding-bottom': 'pb', 'padding-left': 'pl', 'padding-right': 'pr',
    'margin': 'm', 'margin-top': 'mt', 'margin-bottom': 'mb', 'margin-left': 'ml', 'margin-right': 'mr',
    'font-size': 'fs', 'font-weight': 'fw', 'font-family': 'ff', 'color': 'c', 'background': 'bg', 'background-color': 'bgc',
    'border': 'b', 'border-top': 'bt', 'border-bottom': 'bb', 'border-left': 'bl', 'border-right': 'br', 'border-radius': 'r',
    'border-color': 'bc', 'gap': 'gap', 'align-items': 'ai', 'justify-content': 'jc', 'flex-direction': 'fd', 'flex-wrap': 'fwr',
    'flex': 'f', 'width': 'w', 'height': 'h', 'min-width': 'minw', 'max-width': 'maxw', 'min-height': 'minh', 'max-height': 'maxh',
    'text-align': 'ta', 'text-transform': 'tt', 'line-height': 'lh', 'letter-spacing': 'ls', 'white-space': 'ws',
    'overflow': 'o', 'overflow-x': 'ox', 'overflow-y': 'oy', 'cursor': 'cur', 'position': 'pos', 'grid-template-columns': 'gtc',
    'box-shadow': 'sh', 'opacity': 'op', 'vertical-align': 'va', 'text-decoration': 'td', 'word-break': 'wb', 'z-index': 'z',
};

function slug(value) {
    return value.toLowerCase()
        .replace(/var\(--([a-z0-9-]+)(?:,[^)]*\))?\)/g, '$1')
        .replace(/!important/g, 'imp')
        .replace(/(\d)\.(\d)/g, '$1_$2').replace(/(^|[^\d])\.(\d)/g, '$10_$2')
        .replace(/%/g, 'pc').replace(/#/g, 'x').replace(/[^a-z0-9_]+/g, '-')
        .replace(/^-+|-+$/g, '').replace(/-+/g, '-');
}

const declsOf = text => text.split(';').map(d => d.trim()).filter(Boolean).map(d => {
    const at = d.indexOf(':');
    return at < 0 ? null : { prop: d.slice(0, at).trim().toLowerCase(), value: d.slice(at + 1).trim().replace(/\s+/g, ' ') };
});

// --- class registry (shared with the --css file) ---------------------------------------------------
function loadRegistry(cssFile) {
    const byName = new Map();
    const text = fs.existsSync(cssFile) ? fs.readFileSync(cssFile, 'utf8') : '';
    for (const m of text.matchAll(/^\.(us-[a-z0-9_-]+)\.\1 \{ (.*) \}$/gm)) byName.set(m[1], m[2]);
    return { byName, added: [] };
}
function classFor(reg, prop, value) {
    const body = `${prop}: ${value};`;
    let name = `us-${PROP_SHORT[prop] || slug(prop)}-${slug(value)}`.slice(0, 60);
    if (reg.byName.has(name) && reg.byName.get(name) !== body) name = name.slice(0, 52) + '-' + crypto.createHash('sha1').update(body).digest('hex').slice(0, 6);
    if (!reg.byName.has(name)) { reg.byName.set(name, body); reg.added.push(`.${name}.${name} { ${body} }`); }
    return name;
}

// --- tag boundaries -----------------------------------------------------------------------------
// from the style attribute forward to the '>' closing the tag, skipping ${...} and quoted values
function tagEnd(src, from) {
    let i = from, depth = 0, quote = null;
    while (i < src.length && i - from < 3000) {
        const ch = src[i];
        if (depth > 0) {
            if (ch === '{') depth++;
            else if (ch === '}') depth--;
        } else if (ch === '$' && src[i + 1] === '{') { depth = 1; i++; }
        else if (quote) { if (ch === quote) quote = null; }
        else if (ch === '"') quote = ch;
        else if (ch === '>') return i;
        else if (ch === '<' || ch === '`') return -1;
        i++;
    }
    return -1;
}
function tagStart(src, from) {
    for (let i = from; i >= 0 && from - i < 2000; i--) {
        if (src[i] === '<' && /[a-zA-Z]/.test(src[i + 1] || '')) return i;
        if (src[i] === '>' || src[i] === '`') return -1;
    }
    return -1;
}

// index of the '"' closing an attribute value that starts at `from`, skipping ${...}
function valueEnd(src, from) {
    let depth = 0;
    for (let i = from; i < src.length && i - from < 2000; i++) {
        const ch = src[i];
        if (depth > 0) { if (ch === '{') depth++; else if (ch === '}') depth--; }
        else if (ch === '$' && src[i + 1] === '{') { depth = 1; i++; }
        else if (ch === '"') return i;
    }
    return -1;
}

function convertFile(file, reg, report) {
    const src = fs.readFileSync(file, 'utf8');
    const STYLE = /\sstyle="([^"]*)"/g;
    let m;
    const edits = [];
    while ((m = STYLE.exec(src))) {
        const body = m[1];
        const line = src.slice(0, m.index).split('\n').length;
        if (body.includes('${') || body.includes('\\')) { report.left.push(`${file}:${line} dynamic`); continue; }
        const decls = declsOf(body);
        if (decls.some(d => !d)) { report.left.push(`${file}:${line} unparsable`); continue; }
        const start = tagStart(src, m.index), end = tagEnd(src, m.index + m[0].length);
        if (start < 0 || end < 0) { report.left.push(`${file}:${line} tag bounds`); continue; }
        const tag = src.slice(start, end);
        const classAttrs = [...tag.matchAll(/\sclass="/g)];
        if (classAttrs.length > 1 || /\sclass='/.test(tag) || /\sclass=\$\{/.test(tag)) { report.left.push(`${file}:${line} class attr`); continue; }
        const names = decls.map(d => classFor(reg, d.prop, d.value));
        if (decls.some(d => d.prop === 'display' && /^none/.test(d.value))) {
            const id = (tag.match(/\sid="([^"]*)"/) || [])[1] || '?';
            report.hidden.push(`${file}:${line} id=${id}`);
        }
        if (classAttrs.length === 1) {
            // appended at the end of the value, so checks on the class list's start keep matching
            const at = valueEnd(src, start + classAttrs[0].index + classAttrs[0][0].length);
            if (at < 0) { report.left.push(`${file}:${line} class attr`); continue; }
            edits.push({ at: m.index, end: m.index + m[0].length, text: '' });
            edits.push({ at, end: at, text: ' ' + names.join(' ') });
        } else {
            edits.push({ at: m.index, end: m.index + m[0].length, text: ` class="${names.join(' ')}"` });
        }
        report.converted++;
    }
    edits.sort((a, b) => a.at - b.at);
    let out = '', last = 0;
    for (const e of edits) { out += src.slice(last, e.at) + e.text; last = e.end; }
    out += src.slice(last);
    if (out !== src) fs.writeFileSync(file, out);
}

function main(argv) {
    const cssAt = argv.indexOf('--css');
    if (cssAt < 0 || !argv[cssAt + 1]) { console.error('usage: inline_styles_to_classes.js --css OUT.css FILE...'); process.exit(2); }
    const cssFile = argv[cssAt + 1];
    const files = argv.filter((a, i) => i !== cssAt && i !== cssAt + 1);
    const reg = loadRegistry(cssFile);
    const report = { converted: 0, left: [], hidden: [] };
    files.forEach(f => convertFile(f, reg, report));
    if (reg.added.length) {
        const head = fs.existsSync(cssFile) && fs.statSync(cssFile).size > 0 ? '' : '/* SPDX-License-Identifier: AGPL-3.0-only */\n/* Copyright (C) 2026 Salvatore Lombardo (TerraSource) */\n/* Generated by backend/tools/inline_styles_to_classes.js (session 4n): one class per former inline declaration. */\n';
        fs.appendFileSync(cssFile, head + reg.added.join('\n') + '\n');
    }
    console.log(`converted: ${report.converted}; new classes: ${reg.added.length}; left for hand work: ${report.left.length}`);
    report.left.forEach(l => console.log('  LEFT ' + l));
    report.hidden.forEach(l => console.log('  HIDDEN (check how JS shows it) ' + l));
}

main(process.argv.slice(2));
