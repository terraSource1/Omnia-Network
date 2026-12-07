// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Session 4n: fixed colours -> theme tokens.
//
// Omnia's pages use the Tailwind palette as literal hex values. Every palette colour gets three
// tokens, one per role, all equal to the literal in the light theme (so light pages do not change):
//   --bg-<hue>-<shade>  background colours
//   --fg-<hue>-<shade>  text, icons (color, fill, stroke, caret-color, text-shadow, accent-color)
//   --ln-<hue>-<shade>  lines (border*, outline*, box-shadow, column-rule, text-decoration-color)
// The dark theme gives each role its own value: dark backgrounds, light text, dim lines, while solid
// colour fills (shade 400 and up as a background) keep their colour so white text on them stays legible.
//
//   node backend/tools/theme_tokenize.js --palette          print the palette CSS (frontend/css/theme_palette.css)
//   node backend/tools/theme_tokenize.js --apply FILE...    rewrite literal colours in .css files, in style=""
//                                                           attributes and in `.style.prop = '#hex'` of .js/.html files
'use strict';
const fs = require('fs');

const PALETTE = {
    slate: ['#f8fafc', '#f1f5f9', '#e2e8f0', '#cbd5e1', '#94a3b8', '#64748b', '#475569', '#334155', '#1e293b', '#0f172a', '#020617'],
    gray: ['#f9fafb', '#f3f4f6', '#e5e7eb', '#d1d5db', '#9ca3af', '#6b7280', '#4b5563', '#374151', '#1f2937', '#111827', '#030712'],
    red: ['#fef2f2', '#fee2e2', '#fecaca', '#fca5a5', '#f87171', '#ef4444', '#dc2626', '#b91c1c', '#991b1b', '#7f1d1d', '#450a0a'],
    orange: ['#fff7ed', '#ffedd5', '#fed7aa', '#fdba74', '#fb923c', '#f97316', '#ea580c', '#c2410c', '#9a3412', '#7c2d12', '#431407'],
    amber: ['#fffbeb', '#fef3c7', '#fde68a', '#fcd34d', '#fbbf24', '#f59e0b', '#d97706', '#b45309', '#92400e', '#78350f', '#451a03'],
    yellow: ['#fefce8', '#fef9c3', '#fef08a', '#fde047', '#facc15', '#eab308', '#ca8a04', '#a16207', '#854d0e', '#713f12', '#422006'],
    green: ['#f0fdf4', '#dcfce7', '#bbf7d0', '#86efac', '#4ade80', '#22c55e', '#16a34a', '#15803d', '#166534', '#14532d', '#052e16'],
    emerald: ['#ecfdf5', '#d1fae5', '#a7f3d0', '#6ee7b7', '#34d399', '#10b981', '#059669', '#047857', '#065f46', '#064e3b', '#022c22'],
    cyan: ['#ecfeff', '#cffafe', '#a5f3fc', '#67e8f9', '#22d3ee', '#06b6d4', '#0891b2', '#0e7490', '#155e75', '#164e63', '#083344'],
    sky: ['#f0f9ff', '#e0f2fe', '#bae6fd', '#7dd3fc', '#38bdf8', '#0ea5e9', '#0284c7', '#0369a1', '#075985', '#0c4a6e', '#082f49'],
    blue: ['#eff6ff', '#dbeafe', '#bfdbfe', '#93c5fd', '#60a5fa', '#3b82f6', '#2563eb', '#1d4ed8', '#1e40af', '#1e3a8a', '#172554'],
    indigo: ['#eef2ff', '#e0e7ff', '#c7d2fe', '#a5b4fc', '#818cf8', '#6366f1', '#4f46e5', '#4338ca', '#3730a3', '#312e81', '#1e1b4b'],
    violet: ['#f5f3ff', '#ede9fe', '#ddd6fe', '#c4b5fd', '#a78bfa', '#8b5cf6', '#7c3aed', '#6d28d9', '#5b21b6', '#4c1d95', '#2e1065'],
    purple: ['#faf5ff', '#f3e8ff', '#e9d5ff', '#d8b4fe', '#c084fc', '#a855f7', '#9333ea', '#7e22ce', '#6b21a8', '#581c87', '#3b0764'],
    fuchsia: ['#fdf4ff', '#fae8ff', '#f5d0fe', '#f0abfc', '#e879f9', '#d946ef', '#c026d3', '#a21caf', '#86198f', '#701a75', '#4a044e'],
    pink: ['#fdf2f8', '#fce7f3', '#fbcfe8', '#f9a8d4', '#f472b6', '#ec4899', '#db2777', '#be185d', '#9d174d', '#831843', '#500724'],
    rose: ['#fff1f2', '#ffe4e6', '#fecdd3', '#fda4af', '#fb7185', '#f43f5e', '#e11d48', '#be123c', '#9f1239', '#881337', '#4c0519'],
};
const SHADES = [50, 100, 200, 300, 400, 500, 600, 700, 800, 900, 950];
const NEUTRAL = new Set(['slate', 'gray']);
const DARK_SURFACE = '#172131';

// Dark values of the neutral scale per role (index = shade position; white handled apart)
const DARK_NEUTRAL = {
    bg: ['#1c2738', '#0f1724', '#253246', '#33425a', '#4b5b73', '#64748b', '#475569', '#334155', '#1e293b', '#0f172a', '#020617'],
    fg: ['#f8fafc', '#f1f5f9', '#e2e8f0', '#cbd5e1', '#8b9ab0', '#9aa8bc', '#b2bfd0', '#cbd5e1', '#e2e8f0', '#f1f5f9', '#f8fafc'],
    ln: ['#1c2738', '#223047', '#2a3649', '#3b4a60', '#55657d', '#6b7b92', '#8796ab', '#a3b0c2', '#c3cdd9', '#dde4ec', '#eef2f6'],
};
const DARK_WHITE = { bg: DARK_SURFACE, fg: '#ffffff', ln: DARK_SURFACE };

const hex = h => {
    let s = h.slice(1).toLowerCase();
    if (s.length === 3) s = [...s].map(c => c + c).join('');
    return s;
};
const rgb = h => { const s = hex(h); return [0, 2, 4].map(i => parseInt(s.slice(i, i + 2), 16)); };
const toHex = c => '#' + c.map(v => Math.round(v).toString(16).padStart(2, '0')).join('');
const mix = (top, base, t) => toHex(rgb(top).map((v, i) => v * t + rgb(base)[i] * (1 - t)));

function darkValue(hue, i, role) {
    if (NEUTRAL.has(hue)) return DARK_NEUTRAL[role][i];
    const scale = PALETTE[hue];
    const solid = scale[5];
    if (role === 'bg') return i <= 3 ? mix(solid, DARK_SURFACE, [0.1, 0.16, 0.24, 0.34][i]) : scale[i];
    if (role === 'ln') return i <= 3 ? mix(solid, DARK_SURFACE, [0.14, 0.22, 0.32, 0.45][i]) : fgDark(scale, i);
    return fgDark(scale, i);
}
// text: light tints stay (they sit on solid fills), darker shades turn into lighter ones
function fgDark(scale, i) {
    const map = { 5: 4, 6: 5, 7: 3, 8: 2, 9: 1, 10: 0 };
    return scale[i in map ? map[i] : i];
}

function paletteCss() {
    const roles = ['bg', 'fg', 'ln'];
    const light = [], dark = [];
    light.push(`    --bg-white: #ffffff; --fg-white: #ffffff; --ln-white: #ffffff;`);
    dark.push(`        ${roles.map(r => `--${r}-white: ${DARK_WHITE[r]};`).join(' ')}`);
    for (const [hue, scale] of Object.entries(PALETTE)) {
        scale.forEach((value, i) => {
            const name = `${hue}-${SHADES[i]}`;
            light.push(`    ${roles.map(r => `--${r}-${name}: ${value};`).join(' ')}`);
            dark.push(`        ${roles.map(r => `--${r}-${name}: ${darkValue(hue, i, r)};`).join(' ')}`);
        });
    }
    return [
        '/* SPDX-License-Identifier: AGPL-3.0-only */',
        '/* Copyright (C) 2026 Salvatore Lombardo (TerraSource) */',
        '/* Generated by backend/tools/theme_tokenize.js --palette: do not edit by hand. */',
        '/* Palette tokens per role (bg/fg/ln); light = the Tailwind literal, dark = see the script. */',
        ':root {', ...light, '}', '',
        '/* Paper is always light: the dark values apply on screen only */',
        '@media screen {', '    :root[data-theme="dark"] {', ...dark, '    }', '}', '',
    ].join('\n');
}

const LOOKUP = new Map();
LOOKUP.set('ffffff', 'white');
for (const [hue, scale] of Object.entries(PALETTE)) scale.forEach((v, i) => { if (!LOOKUP.has(hex(v))) LOOKUP.set(hex(v), `${hue}-${SHADES[i]}`); });

function roleOf(prop) {
    const p = prop.trim().toLowerCase();
    if (p.startsWith('--')) return null; // custom properties: their use decides, leave them
    if (p === 'background' || p.startsWith('background-')) return 'bg';
    if (/^(border|outline|box-shadow|column-rule|text-decoration)/.test(p)) return 'ln';
    if (/^(color|fill|stroke|caret-color|text-shadow|accent-color|-webkit-text-fill-color)$/.test(p)) return 'fg';
    return null;
}

const COLOR = /#(?:[0-9a-fA-F]{6}|[0-9a-fA-F]{3})\b|\bwhite\b/g;
function tokenizeValue(prop, value, stats) {
    const role = roleOf(prop);
    if (!role || /\burl\(/.test(value)) return value;
    return value.replace(COLOR, m => {
        const key = m.toLowerCase() === 'white' ? 'ffffff' : hex(m);
        const name = LOOKUP.get(key);
        if (!name) { stats.unmapped.add(m.toLowerCase()); return m; }
        stats.changed++;
        return `var(--${role}-${name})`;
    });
}

// `prop: value` pairs inside a declaration list (a CSS block body or a style="" attribute)
const DECL = /(^|[;{\s"'])([-a-zA-Z]+)(\s*:\s*)([^;{}"'`]+)/g;
const tokenizeDecls = (text, stats) => text.replace(DECL, (all, pre, prop, colon, value) => pre + prop + colon + tokenizeValue(prop, value, stats));

function applyCss(src, stats) {
    // only inside rule bodies: selectors (".x:hover") must stay untouched
    return src.replace(/\{([^{}]*)\}/g, (all, body) => '{' + tokenizeDecls(body, stats) + '}');
}

function applyMarkup(src, stats) {
    let out = src.replace(/(\bstyle\s*=\s*\\?")([^"]*)(\\?")/g, (all, open, body, close) => open + tokenizeDecls(body, stats) + close);
    out = out.replace(/(\.style\.)([a-zA-Z]+)(\s*=\s*)(['"])(#[0-9a-fA-F]{3,6}|white)\4/g, (all, dot, prop, eq, q, color) => {
        const css = prop.replace(/[A-Z]/g, c => '-' + c.toLowerCase());
        return dot + prop + eq + q + tokenizeValue(css, color, stats) + q;
    });
    return out;
}

function main(argv) {
    if (argv[0] === '--palette') { process.stdout.write(paletteCss()); return; }
    if (argv[0] !== '--apply') { console.error('usage: theme_tokenize.js --palette | --apply FILE...'); process.exit(2); }
    const total = { changed: 0, unmapped: new Set() };
    for (const file of argv.slice(1)) {
        const stats = { changed: 0, unmapped: new Set() };
        const src = fs.readFileSync(file, 'utf8');
        const out = file.endsWith('.css') ? applyCss(src, stats) : applyMarkup(src, stats);
        if (out !== src) fs.writeFileSync(file, out);
        total.changed += stats.changed;
        stats.unmapped.forEach(c => total.unmapped.add(c));
    }
    console.log(`colours replaced: ${total.changed}; not in the palette (left as they are): ${[...total.unmapped].sort().join(' ') || 'none'}`);
}

main(process.argv.slice(2));
