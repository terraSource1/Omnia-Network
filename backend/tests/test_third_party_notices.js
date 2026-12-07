// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// THIRD_PARTY_NOTICES.md must list every third-party crate of both lock files (and nothing else),
// every vendored JS file and every font file. Regenerate the crate list with
// `python3 backend/tools/third_party_notices.py`.
const assert = require('assert');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');
const LOCKS = ['backend/Cargo.lock', 'agent/omnia-agent/Cargo.lock'];
const BEGIN = '<!-- BEGIN RUST CRATES';
const END = '<!-- END RUST CRATES -->';

/** "name version" of every crates.io package in a Cargo.lock. */
function lockedCrates(lockPath) {
    const crates = [];
    for (const block of fs.readFileSync(path.join(ROOT, lockPath), 'utf8').split('[[package]]').slice(1)) {
        const field = key => (block.match(new RegExp(`^${key} = "([^"]*)"`, 'm')) || [])[1];
        if ((field('source') || '').startsWith('registry+')) crates.push(`${field('name')} ${field('version')}`);
    }
    return crates;
}

const notices = fs.readFileSync(path.join(ROOT, 'THIRD_PARTY_NOTICES.md'), 'utf8');
const start = notices.indexOf(BEGIN);
const end = notices.indexOf(END);
assert.ok(start >= 0 && end > start, 'THIRD_PARTY_NOTICES.md: crate list markers missing');

const listed = notices.slice(start, end).split('\n')
    .filter(line => line.startsWith('| ') && !line.startsWith('| Crate |'))
    .map(line => line.split('|').map(cell => cell.trim()))
    .map(cells => `${cells[1]} ${cells[2]}`);
const locked = new Set(LOCKS.flatMap(lockedCrates));
const listedSet = new Set(listed);

const missing = [...locked].filter(c => !listedSet.has(c)).sort();
const extra = [...listedSet].filter(c => !locked.has(c)).sort();
const fix = 'run: python3 backend/tools/third_party_notices.py';
assert.deepStrictEqual(missing, [], `crates in Cargo.lock but not in THIRD_PARTY_NOTICES.md (${fix}): ${missing.join(', ')}`);
assert.deepStrictEqual(extra, [], `crates in THIRD_PARTY_NOTICES.md but no longer in Cargo.lock (${fix}): ${extra.join(', ')}`);
assert.strictEqual(listed.length, listedSet.size, 'THIRD_PARTY_NOTICES.md: a crate is listed twice');

// a file is named in full or by a pattern such as `frontend/assets/fonts/inter-*.woff2`
const patterns = [...notices.matchAll(/`([^`*\s]+)\*(\.[a-z0-9]+)`/g)].map(m => [m[1], m[2]]);
for (const dir of ['frontend/js/vendor', 'frontend/assets/fonts']) {
    for (const file of fs.readdirSync(path.join(ROOT, dir))) {
        if (!/\.(js|woff2?|ttf|otf)$/.test(file)) continue;
        const full = `${dir}/${file}`;
        const named = notices.includes(file) || patterns.some(([head, tail]) => full.startsWith(head) && full.endsWith(tail));
        assert.ok(named, `${full} is not listed in THIRD_PARTY_NOTICES.md`);
    }
}

assert.ok(fs.readFileSync(path.join(ROOT, 'NOTICE'), 'utf8').includes('THIRD_PARTY_NOTICES.md'), 'NOTICE must point to THIRD_PARTY_NOTICES.md');
// every agent package ships the licence, NOTICE and the third-party notices next to the program
const LEGAL = ['LICENSE', 'NOTICE', 'THIRD_PARTY_NOTICES.md'];
const AGENT = 'agent/omnia-agent';
const cargoToml = fs.readFileSync(path.join(ROOT, AGENT, 'Cargo.toml'), 'utf8');
const debAssets = (cargoToml.split('[package.metadata.deb]')[1] || '').split('[package.')[0];
const rpmAssets = (cargoToml.split('[package.metadata.generate-rpm]')[1] || '').split('[package.')[0];
const wxs = fs.readFileSync(path.join(ROOT, AGENT, 'packaging/windows/agent.wxs'), 'utf8');
const msiBuild = fs.readFileSync(path.join(ROOT, AGENT, 'packaging/windows/build_msi.ps1'), 'utf8');
const pkgBuild = fs.readFileSync(path.join(ROOT, AGENT, 'packaging/macos/build_pkg.sh'), 'utf8');
for (const file of LEGAL) {
    assert.ok(debAssets.includes(`"../../${file}"`), `the agent .deb must ship ${file}`);
    assert.ok(rpmAssets.includes(`"../../${file}"`), `the agent .rpm must ship ${file}`);
    assert.ok(wxs.includes(`$(var.RepoRoot)\\${file}`), `the agent .msi must ship ${file}`);
    assert.ok(pkgBuild.includes(`$CRATE/../../${file}`), `the agent .pkg must ship ${file}`);
}
assert.ok(/-dRepoRoot=/.test(msiBuild), 'build_msi.ps1 must pass RepoRoot to candle');
assert.ok(/<ComponentRef Id="AgentLegal"/.test(wxs), 'the agent .msi must install the AgentLegal component');

console.log(`OK: THIRD_PARTY_NOTICES.md lists the ${locked.size} crates of ${LOCKS.join(' and ')}, the vendored JS and the fonts; the agent packages ship the licence files`);
