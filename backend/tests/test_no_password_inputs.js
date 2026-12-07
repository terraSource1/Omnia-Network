// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Security rule: no browser may save an Omnia password, so the frontend never uses type="password".
// Secret fields are type="text" class="omnia-secret" autocomplete="off" (masked by CSS in style.css).
// login.html keeps its original field and toggle (its script moved to js/login_page.js for the CSP);
// js/login_password_shield.js replaces both at runtime.
const assert = require('assert');
const fs = require('fs');
const path = require('path');

const FRONTEND = path.join(__dirname, '..', '..', 'frontend');
const FROZEN = new Set([path.join(FRONTEND, 'login.html'), path.join(FRONTEND, 'js', 'login_page.js')]);

function walk(dir) {
    return fs.readdirSync(dir, { withFileTypes: true }).flatMap(entry => {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) return walk(full);
        return /\.(js|html)$/.test(entry.name) ? [full] : [];
    });
}

const offenders = walk(FRONTEND)
    .filter(file => !FROZEN.has(file))
    .filter(file => /type\s*=\s*["']password["']|\.type\s*=\s*["']password["']/.test(fs.readFileSync(file, 'utf8')))
    .map(file => path.relative(FRONTEND, file));

assert.deepStrictEqual(offenders, [], `type="password" found (browsers would offer to save it): ${offenders.join(', ')}`);
assert.ok(/\.omnia-secret\s*{[^}]*-webkit-text-security:\s*disc/.test(fs.readFileSync(path.join(FRONTEND, 'style.css'), 'utf8')),
    'style.css must mask .omnia-secret fields');
assert.ok(fs.readFileSync(path.join(FRONTEND, 'js', 'setup_and_recovery.js'), 'utf8').includes('js/login_password_shield.js'),
    'login page must load the password shield');
console.log('OK: no type="password" fields outside the login page (replaced at runtime by the shield)');
