// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// A fresh install must not show the developer, his home network or the old warehouse.
// Fails when a tracked source/text file contains:
//   - the developer's name, outside the SPDX copyright line and the legal documents (tests included);
//   - the old ntfy topic or a path inside the developer's home folder (anywhere, tests included);
//   - an address in 192.168.0.0/24 or in the developer's VPN range 10.77.x (anywhere, tests included:
//     examples use 192.168.50.x, other 10.x ranges or the RFC 5737 ranges);
// The guard tests themselves (GUARD_FILES) name what they forbid and are not checked.
//   - an old warehouse word (Staplergang, Logistik, Zentrallager, Zentrale, Hannover) used as a
//     default value: an SQL DEFAULT, a fallback (`|| 'x'`, `?? 'x'`, `.or(...)`, `unwrap_or`), a
//     constant, an object field, an INSERT value or the text of an HTML element.
// Translations in frontend/js/locales/ are German words, not defaults: they are not checked here.
// PENDING lists what session 20c parts A–C are removing now; delete each entry once its fix is merged
// (an entry that no longer matches anything fails the test). KEEP lists the legitimate exceptions.
const assert = require('assert');
const { execFileSync } = require('child_process');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');
const SCANNED_DIRS = ['frontend', 'backend/src', 'backend/tools', 'backend/deploy', 'backend/rules', 'backend/tests', 'docs', 'agent', 'crates'];
const GUARD_FILES = new Set(['backend/tests/test_no_personal_data.js', 'backend/tests/test_frontend_first_run_neutral.js']);
const TEXT_FILE = /\.(rs|js|mjs|html|css|py|sh|bat|ps1|md|txt|json|toml|yml|yaml|service|conf|cfg|ini|sql|svg|xml|plist|nsi|wxs|desktop)$|(^|\/)[^.\/]+$/;
const LEGAL_FILES = /^docs\/legal\/|^docs\/TERMS_OF_USE\.md$/;
const SPDX_LINE = /Copyright \(C\) 2026 Salvatore Lombardo \(TerraSource\)/;
const LOCALE_FILE = /^frontend\/js\/locales\//;
const TEST_FILE = /(^|\/)tests?\/|(^|\/)tests\.rs$|_tests?\.(rs|py|js)$|(^|\/)test_[^/]*\.(py|js)$|\.test\.js$|(^|\/)conftest\.py$/;

const NAME = /salvatore|lombardo/i;
const ALWAYS_FORBIDDEN = /omnia_salvatore|\/home\/salvatore/i;
const HOME_SUBNET = /(^|[^\d.])192\.168\.0\.([1-9]\d{0,2}(?![\d])|0\/24)/;
const TUNNEL_NET = /(^|[^\d.])10\.77\.\d/; // the developer's own VPN range
const WORD = "(?:Staplergang|Logistik|Logistica|Zentrallager|Zentrale|Hannover|Magazzino)\\b[^'\"`<]*";
const WAREHOUSE_DEFAULT = new RegExp([
    `DEFAULT\\s+'${WORD}'`,                                  // SQL column default
    `VALUES\\s*\\(.*'${WORD}'`,                             // SQL insert of a fixed value
    `(\\|\\||\\?\\?)\\s*['"\`]${WORD}['"\`]`,                // JS fallback
    `\\bor\\(\\s*"\\\\?"?${WORD}\\\\?"?"\\s*\\)`,           // .or("\"x\"") column default
    `\\b(or|text_or|unwrap_or)\\([^)]*,\\s*"${WORD}"`,      // or("field", "x"), text_or(v, "k", "x")
    `unwrap_or(_else)?\\([^)]*"${WORD}"`,                    // Option fallback
    `const\\s+\\w+\\s*:\\s*&(?:'static\\s+)?str\\s*=\\s*"${WORD}"`, // Rust constant
    `(^|[\\s{,])[A-Za-z_]\\w*\\s*:\\s*['"\`]${WORD}['"\`]`,   // object field with a fixed value
    `\\?[^:?]*:\\s*['"\`]${WORD}['"\`]`,                     // ternary fallback
    `>[^<]*\\b(?:Staplergang|Zentrallager|Zentrale|Hannover)\\b[^<]*<\\/`, // text of an HTML element
].join('|'));

// Fixes still waiting to be merged, as ['owner', file, line text]; empty once session 20c parts A–C landed.
const PENDING = [];

// Legitimate: old stored values read back so existing rows still get a translated label, or are recognised as no data.
const KEEP = [
    ['keep', 'backend/src/maintenance/checks_legacy.rs', 'const DEFAULT_DEPARTMENT: &str = "Logistik / Staplerbereich & Gänge";'],
    ['keep', 'frontend/js/views/fleet_sectors_manage.js', "legacy: 'Staplergang'"],
    ['keep', 'frontend/js/views/fleet_sectors_manage.js', "legacy: 'Logistik & Versand'"],
];

function trackedFiles() {
    const out = execFileSync('git', ['-C', ROOT, 'ls-files', '-z', '--', ...SCANNED_DIRS], { encoding: 'utf8', maxBuffer: 64 << 20 });
    return out.split('\0').filter(file => file && TEXT_FILE.test(file) && !GUARD_FILES.has(file));
}

// Line numbers (1-based) that belong to Rust test code: `#[cfg(test)] mod x { ... }` up to the end of
// the file (test modules close the file), or the single item that follows another `#[cfg(test)]`.
function rustTestLines(lines) {
    const test = new Set();
    for (let i = 0; i < lines.length; i++) {
        if (!/^\s*#\[cfg\(test\)\]/.test(lines[i])) continue;
        let j = i + 1;
        while (j < lines.length && /^\s*#\[/.test(lines[j])) j++;
        if (/^\s*(pub(\([^)]*\))?\s+)?mod\s+\w+\s*\{/.test(lines[j] || '')) {
            for (let k = i; k < lines.length; k++) test.add(k + 1);
            break;
        }
        let depth = 0;
        let opened = false;
        for (let k = i; k < lines.length; k++) {
            test.add(k + 1);
            for (const ch of lines[k]) {
                if (ch === '{') { depth++; opened = true; } else if (ch === '}') depth--;
            }
            if ((opened && depth <= 0) || (!opened && k > i && /;\s*$/.test(lines[k]))) break;
        }
    }
    return test;
}

function findings(file, text) {
    const lines = text.split('\n');
    const testFile = TEST_FILE.test(file);
    const testLines = file.endsWith('.rs') ? rustTestLines(lines) : new Set();
    const found = [];
    lines.forEach((line, index) => {
        const lineNo = index + 1;
        const inTest = testFile || testLines.has(lineNo);
        const hit = what => found.push({ file, lineNo, line: line.trim(), what });
        if (ALWAYS_FORBIDDEN.test(line)) hit('home folder or private ntfy topic');
        if (NAME.test(line) && !SPDX_LINE.test(line) && !LEGAL_FILES.test(file)) hit("developer's name");
        if (HOME_SUBNET.test(line) || TUNNEL_NET.test(line)) hit('home network address');
        if (inTest) return;
        if (!LOCALE_FILE.test(file) && WAREHOUSE_DEFAULT.test(line)) hit('warehouse default value');
    });
    return found;
}

const allowed = [...PENDING, ...KEEP].map(([owner, file, needle]) => ({ owner, file, needle, used: false }));
const offenders = [];
for (const file of trackedFiles()) {
    const full = path.join(ROOT, file);
    if (!fs.existsSync(full)) continue;
    for (const f of findings(file, fs.readFileSync(full, 'utf8'))) {
        const entry = allowed.find(a => a.file === f.file && f.line.includes(a.needle));
        if (entry) entry.used = true;
        else offenders.push(`${f.file}:${f.lineNo} (${f.what}): ${f.line.slice(0, 160)}`);
    }
}

assert.deepStrictEqual(offenders, [], `personal or warehouse data in tracked files:\n  ${offenders.join('\n  ')}`);
const stale = allowed.filter(a => !a.used).map(a => `[${a.owner}] ${a.file}: ${a.needle}`);
assert.deepStrictEqual(stale, [], `allowlist entries that no longer match anything (remove them):\n  ${stale.join('\n  ')}`);

// The checks themselves: each pattern catches what it is meant to catch and leaves the rest alone.
const probe = (file, line) => findings(file, line).map(f => f.what);
assert.deepStrictEqual(probe('backend/src/x.rs', "    Tipo TEXT DEFAULT 'Staplergang',"), ['warehouse default value']);
assert.deepStrictEqual(probe('frontend/js/x.js', "const s = user.site || 'Zentrale';"), ['warehouse default value']);
assert.deepStrictEqual(probe('frontend/js/x.js', "if (value === 'Zentrale') return t('x');"), []);
assert.deepStrictEqual(probe('frontend/js/locales/de.js', '"location_headquarters": "Zentrale",'), []);
assert.deepStrictEqual(probe('backend/src/x.rs', 'const IP: &str = "192.168.0.1";'), ['home network address']);
assert.deepStrictEqual(probe('backend/src/x.rs', 'let ip = "192.168.0.10";'), ['home network address']);
assert.deepStrictEqual(probe('backend/src/x.rs', '#[cfg(test)]\nmod tests {\n    const IP: &str = "192.168.0.1";\n}'), ['home network address']);
assert.deepStrictEqual(probe('backend/tests/x.py', 'NET = "192.168.0.0/24"'), ['home network address']);
assert.deepStrictEqual(probe('backend/src/x.rs', 'let private = ["192.168.0.0/16", "192.168.50.7", "10.0.0.1"];'), []);
assert.deepStrictEqual(probe('backend/src/x.rs', '#[cfg(test)]\nmod tests {\n    const IP: &str = "192.168.0.77";\n}'), ['home network address']);
assert.deepStrictEqual(probe('backend/tests/x.rs', 'let peer = "10.77.0.12:40000";'), ['home network address']);
assert.deepStrictEqual(probe('backend/tests/x.rs', 'let peer = "10.55.0.12:40000"; // 110.77.1.1'), []);
assert.deepStrictEqual(probe('backend/tests/_credentials.py', 'TEST_ADMIN_USERNAME = "Salvatore Lombardo"'), ["developer's name"]);
assert.deepStrictEqual(probe('backend/src/x.rs', '#[cfg(test)]\nmod tests {\n    const BY: &str = "Salvatore";\n}'), ["developer's name"]);
assert.deepStrictEqual(probe('backend/tests/legal.rs', '    assert_eq!(c, "Copyright (C) 2026 Salvatore Lombardo (TerraSource)");'), []);
assert.deepStrictEqual(probe('backend/tools/x.py', '"ntfy_topic": "omnia_salvatore_alert",'), ['home folder or private ntfy topic', "developer's name"]);
assert.deepStrictEqual(probe('backend/tools/x.py', '# Copyright (C) 2026 Salvatore Lombardo (TerraSource)'), []);
assert.deepStrictEqual(probe('docs/legal/CLA.md', '**Us**: Salvatore Lombardo (TerraSource)'), []);

console.log(`OK: no personal or warehouse data in tracked files (${PENDING.length} pending fixes of parts A–C, ${KEEP.length} kept)`);
