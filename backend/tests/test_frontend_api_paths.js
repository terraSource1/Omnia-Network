// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Every `/api/...` path the frontend calls must be served by the Rust binary: a path no route
// claims is a dead button (404). Routes are read from the `.route("...")` calls in backend/src
// (app.rs and the routers it merges). Template parts (`${...}`) and paths built by
// concatenation (a literal ending in `/`) match any route segment(s) at that position.
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');
const FRONTEND_JS = path.join(ROOT, 'frontend', 'js');
const BACKEND_SRC = path.join(ROOT, 'backend', 'src');
const SKIP_DIRS = new Set(['vendor', 'locales']);

// Literals that are not request paths, or are built from parts the patterns below cannot see.
// Keep this list short and say why each entry is here (path without query -> reason).
const ALLOWLIST = new Map([
    ['/api/security/stack', 'built by lane L2 of 0.3.0 (security stack detection); the panel hides itself on a 404'],
    ['/api/egress/consent', 'built by lane L1 of 0.3.0 (egress consent); the panel hides itself on a 404'],
]);

function walk(dir, ext) {
    return fs.readdirSync(dir, { withFileTypes: true }).flatMap(entry => {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) return SKIP_DIRS.has(entry.name) ? [] : walk(full, ext);
        return entry.name.endsWith(ext) ? [full] : [];
    });
}

function backendRoutes() {
    const routes = new Set();
    for (const file of walk(BACKEND_SRC, '.rs')) {
        const text = fs.readFileSync(file, 'utf8');
        for (const m of text.matchAll(/\.route\(\s*"(\/api\/[^"]+)"/g)) routes.add(m[1]);
    }
    return [...routes];
}

// A route segment `:name` matches any segment, `*name` the rest of the path; a literal
// segment holding `${...}` matches any route segment.
function segmentsMatch(lit, route) {
    for (let i = 0; i < route.length; i++) {
        if (route[i].startsWith('*')) return lit.length > i;
        if (i >= lit.length) return false;
        if (route[i].startsWith(':') || lit[i].includes('${')) continue;
        if (route[i] !== lit[i]) return false;
    }
    return lit.length === route.length;
}

function isServed(literal, routes) {
    const raw = literal.split('?')[0].split('#')[0];
    // `'/api/x/' + id`, or a template cut inside `${`: some route must continue below it
    const prefix = raw.endsWith('/') || /\$\{[^}]*$/.test(raw);
    const lit = raw.replace(/\$\{[^}]*$/, '').replace(/\/+$/, '').split('/');
    return routes.some(route => {
        const segs = route.split('/');
        if (segmentsMatch(lit, segs)) return true;
        return prefix && segs.length > lit.length && segmentsMatch(lit, segs.slice(0, lit.length));
    });
}

function frontendLiterals() {
    const found = [];
    for (const file of walk(FRONTEND_JS, '.js')) {
        const rel = path.relative(ROOT, file).split(path.sep).join('/');
        const text = fs.readFileSync(file, 'utf8');
        for (const m of text.matchAll(/(['"`])(\/api\/[^'"`\s]*)\1?/g)) found.push({ rel, literal: m[2] });
    }
    return found;
}

const routes = backendRoutes();
if (routes.length < 50) {
    console.error(`Only ${routes.length} routes found in backend/src: the route parser is broken.`);
    process.exit(1);
}
const dead = frontendLiterals().filter(({ literal }) => !ALLOWLIST.has(literal.split('?')[0]) && !isServed(literal, routes));
if (dead.length) {
    console.error('Frontend calls API paths no backend route serves (dead buttons):');
    for (const { rel, literal } of dead) console.error(`  ${rel}: ${literal}`);
    process.exit(1);
}
console.log(`OK: every frontend /api/ path matches one of ${routes.length} backend routes.`);
