// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// XSS guard: every ${...} inside an HTML template literal in frontend/js (vendor/ and locales/
// skipped) must be escaped. A template is HTML when its static text holds a tag (`<td`, `</b>`);
// templates nested in its ${...} are HTML too, except one assigned to a variable or not returned by
// a callback (that one is checked where the variable reaches HTML). An interpolation passes when it is:
//   - escapeHTML(...) / esc(...) / encodeURIComponent(...), or a local arrow that only wraps escapeHTML;
//   - t(...) / tOpt(...), whose {params} must pass too (t() inserts them as they are);
//   - a number: literal, .length, Number()/parseInt()/Math.*, .toFixed(), arithmetic, a comparison,
//     `x + w / 2` (an arithmetic operand makes a sum a coordinate), Date output;
//   - a string literal, a nested template, list.map(x => `...`).join(...), list.map(escapeHTML).join(),
//     an IIFE returning a template, or a ternary / || / ?? / && whose results pass;
//   - a local variable (or `obj.prop` of a local object literal) whose every assignment in the file passes.
// Anything else must be listed in test_html_escaping_allowlist.json under its file, as the exact text
// the check prints, in a group with the reason it is safe (escaped HTML from a helper, a constant...).
// Limits, it is a heuristic and not a parser: HTML built with '<b>' + x concatenation or assigned
// from a plain variable (el.innerHTML = msg) is not checked; locals are matched by name across the
// whole file (a parameter default `size = 16` counts as an assignment); function parameters and
// loop variables are not traced, so they need an allowlist entry. Review those cases by hand.
// --list prints every flagged interpolation, ignoring the allowlist.
const fs = require('fs');
const path = require('path');

const JS_ROOT = path.join(__dirname, '..', '..', 'frontend', 'js');
const SKIP_DIRS = new Set(['vendor', 'locales']);
const ALLOWLIST_FILE = path.join(__dirname, 'test_html_escaping_allowlist.json');
const listAll = process.argv.includes('--list');

function walk(dir) {
    return fs.readdirSync(dir, { withFileTypes: true }).flatMap(entry => {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) return SKIP_DIRS.has(entry.name) ? [] : walk(full);
        return entry.name.endsWith('.js') ? [full] : [];
    });
}

// --- tokenizer: finds template literals and their ${...} expressions -------------------------------

const REGEX_AFTER_WORD = new Set(['return', 'typeof', 'case', 'in', 'of', 'delete', 'void', 'throw', 'new', 'else', 'do', 'yield', 'await']);

function scanSource(src) {
    const templates = [];
    let i = 0;

    function skipString(quote) {
        i++;
        while (i < src.length && src[i] !== quote && src[i] !== '\n') {
            if (src[i] === '\\') i++;
            i++;
        }
        i++;
    }

    function skipRegex() {
        i++;
        let inClass = false;
        while (i < src.length && src[i] !== '\n') {
            const c = src[i];
            if (c === '\\') { i += 2; continue; }
            if (inClass) { if (c === ']') inClass = false; } else if (c === '[') inClass = true;
            else if (c === '/') { i++; break; }
            i++;
        }
        while (/[a-z]/i.test(src[i] || '')) i++;
    }

    function regexAllowed(start) {
        let j = start - 1;
        while (j >= 0 && /\s/.test(src[j])) j--;
        if (j < 0) return true;
        const c = src[j];
        if ('(,=:[!&|?{};+-*%<>~^'.includes(c)) return true;
        if (!/[\w$]/.test(c)) return false;
        let k = j;
        while (k >= 0 && /[\w$]/.test(src[k])) k--;
        return REGEX_AFTER_WORD.has(src.slice(k + 1, j + 1));
    }

    // Reads code up to an unmatched `}` (the end of a ${...}) or the end of the file.
    // Returns the templates met at this level.
    function code(stopAtBrace) {
        const found = [];
        let depth = 0;
        while (i < src.length) {
            const c = src[i];
            const next = src[i + 1];
            if (c === '/' && next === '/') { while (i < src.length && src[i] !== '\n') i++; continue; }
            if (c === '/' && next === '*') { const end = src.indexOf('*/', i + 2); i = end < 0 ? src.length : end + 2; continue; }
            if (c === '"' || c === "'") { skipString(c); continue; }
            if (c === '`') { found.push(template(stopAtBrace && depth > 0)); continue; }
            if (c === '/' && regexAllowed(i)) { skipRegex(); continue; }
            if (c === '{') depth++;
            if (c === '}') {
                if (depth === 0 && stopAtBrace) return found;
                depth--;
            }
            i++;
        }
        return found;
    }

    // inBlock: the template sits in a function body inside a ${...} (a .map(x => { ... }) callback)
    function template(inBlock) {
        let j = i - 1;
        while (j >= 0 && /\s/.test(src[j])) j--;
        const statementStart = Math.max(src.lastIndexOf(';', i), src.lastIndexOf('{', i), src.lastIndexOf('}', i)) + 1;
        // `const x = \`...\`` is a string kept for later: it is checked where x reaches HTML.
        // In a callback body only what the callback returns reaches the HTML.
        const assigned = (src[j] === '=' && src[j - 1] !== '=' && src[j - 1] !== '!')
            || (inBlock && !/^\s*return\b/.test(src.slice(statementStart, i)));
        const tpl = { quasis: [], exprs: [], assigned };
        i++;
        let text = '';
        while (i < src.length && src[i] !== '`') {
            if (src[i] === '\\') { text += src.slice(i, i + 2); i += 2; continue; }
            if (src[i] === '$' && src[i + 1] === '{') {
                tpl.quasis.push(text);
                text = '';
                i += 2;
                const start = i;
                const nested = code(true);
                tpl.exprs.push({ text: src.slice(start, i), start, nested });
                i++;
                continue;
            }
            text += src[i];
            i++;
        }
        tpl.quasis.push(text);
        i++;
        templates.push(tpl);
        return tpl;
    }

    return code(false);
}

// --- expression classifier --------------------------------------------------------------------------

const SAFE_CALLS = /^(?:window\.)?(?:escapeHTML|esc|encodeURIComponent|Number|parseInt|parseFloat|Math\.\w+)\s*\(/;
// an icon of icons.js by a fixed name and size: fixed SVG markup, nothing of the caller's data in it
const ICON_CALL = /^Omnia\.icons\.get\('[a-z-]+', \d+\)$/;
const T_CALLS = /^(?:window\.)?(?:t|tOpt)\s*\(/;

// Index of the quote closing the string or template that starts at `k` (templates may nest).
function skipQuoted(text, k) {
    const q = text[k];
    for (k++; k < text.length; k++) {
        if (text[k] === '\\') { k++; continue; }
        if (text[k] === q) return k;
        if (q === '`' && text[k] === '$' && text[k + 1] === '{') {
            let depth = 0;
            for (k++; k < text.length; k++) {
                if ('"\'`'.includes(text[k])) k = skipQuoted(text, k);
                else if (text[k] === '{') depth++;
                else if (text[k] === '}' && --depth === 0) break;
            }
        }
    }
    return text.length;
}

// Calls visit(k) for every character at bracket depth 0 outside strings (an unmatched closing
// bracket included); stops when it returns true.
function walkTop(text, visit) {
    let depth = 0;
    for (let k = 0; k < text.length; k++) {
        const c = text[k];
        if ('"\'`'.includes(c)) { k = skipQuoted(text, k); continue; }
        if ('([{'.includes(c)) depth++;
        else if (')]}'.includes(c) && depth > 0) depth--;
        else if (depth === 0 && visit(k)) return;
    }
}

// Splits `text` on any of `ops` found at top level.
function splitTop(text, ops) {
    const parts = [];
    let last = 0;
    let skipTo = -1;
    walkTop(text, k => {
        if (k < skipTo) return false;
        const op = ops.find(o => text.startsWith(o, k));
        if (op) {
            parts.push(text.slice(last, k));
            last = skipTo = k + op.length;
        }
        return false;
    });
    parts.push(text.slice(last));
    return parts.map(p => p.trim());
}

// Index of the bracket closing the one at `open`, or -1.
function closingBracket(text, open) {
    let depth = 0;
    for (let k = open; k < text.length; k++) {
        const c = text[k];
        if ('"\'`'.includes(c)) { k = skipQuoted(text, k); continue; }
        if ('([{'.includes(c)) depth++;
        else if (')]}'.includes(c) && --depth === 0) return k;
    }
    return -1;
}

function stripParens(e) {
    while (e.startsWith('(') && closingBracket(e, 0) === e.length - 1) e = e.slice(1, -1).trim();
    return e;
}

function isWholeCall(e, re) {
    const m = e.match(re);
    return !!m && closingBracket(e, m[0].length - 1) === e.length - 1;
}

// Splits `c ? a : b` at top level into [a, b] (b may hold further ternaries), or null.
function ternaryBranches(e) {
    let qm = -1;
    let colon = -1;
    let nested = 0;
    walkTop(e, k => {
        const c = e[k];
        if (c === '?' && (e[k + 1] === '.' || e[k + 1] === '?' || e[k - 1] === '?')) return false;
        if (c === '?') { if (qm < 0) qm = k; else nested++; }
        if (c === ':' && qm >= 0) {
            if (nested === 0) { colon = k; return true; }
            nested--;
        }
        return false;
    });
    return colon > 0 ? [e.slice(qm + 1, colon), e.slice(colon + 1)] : null;
}

// The right-hand side of a statement starting at `from`: up to a top-level `;`, `,` or a line end
// that does not continue the expression.
function statementAt(src, from) {
    let end = src.length;
    const text = src.slice(from);
    walkTop(text, k => {
        const c = text[k];
        if (c === ';' || c === ',' || c === ')' || c === ']' || c === '}') { end = from + k; return true; }
        if (c !== '\n') return false;
        const before = text.slice(0, k).trimEnd();
        const after = text.slice(k + 1).trimStart();
        if (/[+\-*/%?:=&|,(]$/.test(before) || /^([?:+\-*/%.]|\|\||&&|\?\?)/.test(after)) return false;
        end = from + k;
        return true;
    });
    return src.slice(from, end);
}

// Every value assigned to the local `name` in the file, or null when there is none to look at.
function assignedValues(name, ctx) {
    if (!/^[A-Za-z_$][\w$]*$/.test(name)) return null;
    const values = [];
    const decl = new RegExp(`(?<![\\w$.])${name.replace(/\$/g, '\\$')}\\s*(?:\\+=|=(?![=>]))`, 'g');
    let m;
    while ((m = decl.exec(ctx.src))) values.push(statementAt(ctx.src, m.index + m[0].length));
    return values.length ? values : null;
}

// The part of the expression that is not provably escaped (the text to fix or to allowlist), or null.
function unsafePart(raw, allowed, ctx, seen = new Set()) {
    const e = stripParens(raw.trim());
    if (!e || allowed.has(squash(e))) return null;
    const check = x => unsafePart(x, allowed, ctx, seen);
    const first = list => list.map(check).find(Boolean) || null;
    // ternary: only the two result branches reach the HTML
    const branches = ternaryBranches(e);
    if (branches) return first(branches);
    const ors = splitTop(e, ['||', '??']);
    if (ors.length > 1) return first(ors);
    const ands = splitTop(e, ['&&']);
    if (ands.length > 1) return check(ands[ands.length - 1]);
    if ('"\'`'.includes(e[0]) && skipQuoted(e, 0) === e.length - 1) return null;
    if (/^-?\d+(\.\d+)?$/.test(e) || /^(true|false|null|undefined)$/.test(e)) return null;
    if (isWholeCall(e, SAFE_CALLS)) return null;
    if (ICON_CALL.test(e)) return null;
    if (isWholeCall(e, T_CALLS)) {
        const args = splitTop(e.slice(e.indexOf('(') + 1, -1), [',']);
        if (args.length < 2) return null;
        if (!args[1].startsWith('{')) return e;
        // t() fills {placeholders} as they are: every param must pass too
        return first(splitTop(args[1].slice(1, -1), [',']).filter(Boolean).map(prop => {
            const kv = splitTop(prop, [':']);
            return kv.length > 1 ? kv.slice(1).join(':') : prop;
        }));
    }
    // a top-level + joins parts; - * / % and comparisons always give a number or a boolean
    const sums = splitTop(e, ['+']);
    if (sums.length > 1 && sums.every(Boolean)) {
        // x + w / 2, y + 22: an arithmetic or numeric operand makes it a coordinate, not text
        if (sums.some(p => /^\d+(\.\d+)?$/.test(p) || splitTop(p, ['-', '*', '/', '%']).filter(Boolean).length > 1)) return null;
        return first(sums);
    }
    if (splitTop(e, ['-', '*', '/', '%', '<', '>', '===', '!==']).filter(Boolean).length > 1) return null;
    if (/^!/.test(e) || /^typeof\s/.test(e)) return null;
    if (/\.(length|size)$/.test(e)) return null;
    if (/^new Date\(/.test(e) || /\.(toISOString|toLocaleString|toLocaleDateString|toLocaleTimeString|getTime|getFullYear|getMonth|getDate|getHours|getMinutes)\(\)$/.test(e)) return null;
    if (/\.toFixed\(\s*\d*\s*\)$/.test(e)) return null;
    // x.toUpperCase() / .toLowerCase() / .trim() are as safe as x
    const tail = e.match(/^([\s\S]+)\.(toUpperCase|toLowerCase|trim)\(\)$/);
    if (tail) return check(tail[1]);
    // list.map(x => `...`).join('') : the inner template is checked on its own; list.map(escapeHTML).join()
    if (/\.join\(\s*(['"`])[^'"`]*\1\s*\)$/.test(e)) {
        if (/=>\s*(\(\s*`|`|\{[\s\S]*return\s*`)/.test(e)) return null;
        if (/\.map\(\s*(?:window\.)?(?:escapeHTML|esc)\s*\)\.join\(/.test(e)) return null;
    }
    // (() => { ...; return `...`; })(): the returned template is checked on its own
    if (/^\(\s*\(\)\s*=>\s*\{[\s\S]*return\s*`[\s\S]*\}\s*\)\(\)$/.test(e)) return null;
    // a call to a local arrow that only wraps escapeHTML: const tx = (k, p) => escapeHTML(t(k, p))
    const callee = e.match(/^([A-Za-z_$][\w$]*)\(/);
    if (callee && isWholeCall(e, new RegExp(`^${callee[1].replace(/\$/g, '\\$')}\\(`))) {
        const fns = assignedValues(callee[1], ctx);
        if (fns && fns.every(f => /^(\([^)]*\)|[\w$]+)\s*=>\s*(?:window\.)?(?:escapeHTML|esc)\(/.test(f.trim()))) return null;
    }
    // a local whose every assignment in the file is safe
    if (seen.has(e)) return null;
    seen.add(e);
    const member = e.match(/^([A-Za-z_$][\w$]*)\.([A-Za-z_$][\w$]*)$/);
    const values = member ? objectLiteralProps(member[1], member[2], ctx) : assignedValues(e, ctx);
    const ok = !!values && values.every(v => !check(v) && templatesSafe(v, allowed, ctx, seen));
    return ok ? null : e;
}

// `obj.prop` where `obj` is an object literal (or a map of object literals, `MAP[key].prop`
// excluded) assigned in the file: the values of every `prop:` in those literals, or null.
function objectLiteralProps(obj, prop, ctx) {
    const values = [];
    const decl = new RegExp(`(?<![\\w$.])${obj.replace(/\$/g, '\\$')}\\s*=\\s*\\{`, 'g');
    let m;
    while ((m = decl.exec(ctx.src))) {
        const open = m.index + m[0].length - 1;
        const close = closingBracket(ctx.src, open);
        if (close < 0) return null;
        for (const entry of splitTop(ctx.src.slice(open + 1, close), [','])) {
            const kv = splitTop(entry, [':']);
            if (kv.length > 1 && kv[0].replace(/['"]/g, '') === prop) values.push(kv.slice(1).join(':'));
        }
    }
    return values.length ? values : null;
}

// A value copied from a local may be a template with no tag of its own: check its ${...} as HTML too.
function templatesSafe(value, allowed, ctx, seen) {
    const all = [];
    const collect = tpl => { all.push(tpl); tpl.exprs.forEach(x => x.nested.forEach(collect)); };
    scanSource(value).forEach(collect);
    return all.every(tpl => tpl.exprs.every(x => !unsafePart(x.text, allowed, ctx, seen)));
}

// Expressions are compared with whitespace runs folded to one space (they may span lines).
function squash(text) {
    return text.replace(/\s+/g, ' ').trim();
}

// --- main ---------------------------------------------------------------------------------------------

// [{ file, reason, exprs: [...] }]: each expression is the exact text the check prints
const allowlist = listAll ? [] : JSON.parse(fs.readFileSync(ALLOWLIST_FILE, 'utf8'));
const allowedByFile = new Map();
for (const entry of allowlist) {
    if (!entry.reason || !entry.reason.trim() || !Array.isArray(entry.exprs)) {
        console.error(`FAIL: allowlist entry for ${entry.file} needs a reason and an exprs list`);
        process.exit(1);
    }
    if (!allowedByFile.has(entry.file)) allowedByFile.set(entry.file, new Set());
    entry.exprs.forEach(x => allowedByFile.get(entry.file).add(squash(x)));
}

const failures = [];
const sources = new Map();
for (const file of walk(JS_ROOT)) {
    const rel = path.relative(JS_ROOT, file).split(path.sep).join('/');
    const src = fs.readFileSync(file, 'utf8');
    sources.set(rel, squash(src));
    const allowed = allowedByFile.get(rel) || new Set();
    const lineAt = pos => src.slice(0, pos).split('\n').length;

    const check = (tpl, inHtml) => {
        const isHtml = (inHtml && !tpl.assigned) || /<\/?[a-zA-Z][\w-]*(?:[\s>/]|$)/m.test(tpl.quasis.join(''));
        for (const expr of tpl.exprs) {
            const bad = isHtml && unsafePart(expr.text, allowed, { src });
            if (bad) failures.push({ file: rel, line: lineAt(expr.start), expr: bad });
            expr.nested.forEach(child => check(child, isHtml));
        }
    };
    scanSource(src).forEach(tpl => check(tpl, false));
}

// an entry whose expression is gone from its file must be removed
const stale = allowlist.flatMap(e => e.exprs.filter(x => !(sources.get(e.file) || '').includes(squash(x))).map(x => `${e.file}  ${x}`));

failures.forEach(f => console.log(`${f.file}:${f.line}  ${squash(f.expr)}`));
stale.forEach(x => console.log(`stale allowlist entry (expression not in the file): ${x}`));
console.log(`Unescaped interpolations in HTML templates: ${failures.length}, stale allowlist entries: ${stale.length}`);
if (!listAll && (failures.length || stale.length)) {
    console.error('FAIL: wrap the value in escapeHTML(...), or list it in test_html_escaping_allowlist.json with a reason');
    process.exit(1);
}
