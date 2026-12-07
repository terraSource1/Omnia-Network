#!/usr/bin/env node
// Adds the SPDX licence header to every first-party source file (session 20a): .rs, .js, .py, .sh,
// .css and .html tracked by Git, in the comment syntax of the file:
//
//   // SPDX-License-Identifier: AGPL-3.0-only
//   // Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//
// A shebang (and a Python coding line) stays first; an HTML page keeps <!DOCTYPE html> first, so
// login.html's frozen structure is unchanged. Idempotent: a file that has the header is left alone.
// EXEMPT lists what is not ours or must stay byte-for-byte (vendor code, test fixtures).
// backend/tests/test_spdx_headers.js uses the same rules to fail on a file without the header.
//
//   node backend/tools/add_spdx_headers.js           # add the missing headers
//   node backend/tools/add_spdx_headers.js --check   # list files without the header, exit 1 if any

const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');

const ROOT = path.join(__dirname, '..', '..');
const LICENSE_ID = 'AGPL-3.0-only';
const SPDX_LINE = `SPDX-License-Identifier: ${LICENSE_ID}`;
const COPYRIGHT_LINE = 'Copyright (C) 2026 Salvatore Lombardo (TerraSource)';
// how far into a file the header may sit (after a shebang, a coding line or a doctype)
const HEADER_WINDOW_LINES = 5;

const EXTENSIONS = ['.rs', '.js', '.py', '.sh', '.css', '.html'];

// [path prefix, reason]
const EXEMPT = [
    ['frontend/js/vendor/', 'third-party libraries (three.js, 3d-force-graph, three-spritetext) under their own MIT licence'],
    ['backend/tests/fixtures/', 'test fixtures: recorded third-party answers compared byte for byte'],
    ['node_modules/', 'installed dependencies, not ours'],
];

const COMMENT = {
    '.rs': line => `// ${line}`,
    '.js': line => `// ${line}`,
    '.py': line => `# ${line}`,
    '.sh': line => `# ${line}`,
    '.css': line => `/* ${line} */`,
    '.html': line => `<!-- ${line} -->`,
};

function exemptReason(rel) {
    const found = EXEMPT.find(([prefix]) => rel.startsWith(prefix));
    return found ? found[1] : null;
}

// Every tracked first-party source file, as repository-relative paths with forward slashes.
function firstPartyFiles(root = ROOT) {
    const out = execFileSync('git', ['ls-files', '-z'], { cwd: root, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
    return out.split('\0')
        .filter(Boolean)
        .filter(rel => EXTENSIONS.includes(path.extname(rel)))
        .filter(rel => !exemptReason(rel))
        .filter(rel => fs.existsSync(path.join(root, rel)))
        .sort();
}

function hasHeader(text) {
    const head = text.split('\n').slice(0, HEADER_WINDOW_LINES + 2).join('\n');
    return head.includes(SPDX_LINE) && head.includes(COPYRIGHT_LINE);
}

// Lines that must stay above the header.
function leadingLines(lines, ext) {
    let n = 0;
    if (lines[0] && lines[0].startsWith('#!')) n = 1;
    if (ext === '.py' && lines[n] !== undefined && /^#.*coding[:=]/.test(lines[n])) n += 1;
    if (ext === '.html' && lines[n] !== undefined && /^\s*<!doctype/i.test(lines[n])) n += 1;
    return n;
}

function withHeader(text, ext) {
    if (hasHeader(text)) return text;
    const bom = text.startsWith('﻿') ? '﻿' : '';
    const lines = text.slice(bom.length).split('\n');
    const keep = leadingLines(lines, ext);
    const header = [COMMENT[ext](SPDX_LINE), COMMENT[ext](COPYRIGHT_LINE)];
    return bom + [...lines.slice(0, keep), ...header, ...lines.slice(keep)].join('\n');
}

function missing(root = ROOT) {
    return firstPartyFiles(root).filter(rel => !hasHeader(fs.readFileSync(path.join(root, rel), 'utf8')));
}

function main() {
    const check = process.argv.includes('--check');
    const without = missing();
    if (check) {
        without.forEach(rel => console.log(rel));
        console.log(`${without.length} first-party files without the SPDX header`);
        process.exit(without.length ? 1 : 0);
    }
    for (const rel of without) {
        const file = path.join(ROOT, rel);
        const text = fs.readFileSync(file, 'utf8');
        fs.writeFileSync(file, withHeader(text, path.extname(rel)));
    }
    console.log(`SPDX header added to ${without.length} files`);
}

module.exports = { EXEMPT, EXTENSIONS, SPDX_LINE, COPYRIGHT_LINE, firstPartyFiles, hasHeader, withHeader, missing, exemptReason };

if (require.main === module) main();
