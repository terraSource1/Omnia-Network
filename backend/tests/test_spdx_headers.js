#!/usr/bin/env node
// Every first-party source file (.rs, .js, .py, .sh, .css, .html tracked by Git) starts with the
// SPDX header of Omnia's licence (session 20a):
//
//   // SPDX-License-Identifier: AGPL-3.0-only
//   // Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//
// in the comment syntax of the file, below a shebang or <!DOCTYPE html>. Exempt (not ours, or
// compared byte for byte): see EXEMPT in backend/tools/add_spdx_headers.js, printed below.
// A file without the header fails; `node backend/tools/add_spdx_headers.js` adds it.
// Also checks that LICENSE at the root is the AGPL-3.0 text.
//
//   node backend/tests/test_spdx_headers.js

const assert = require('assert');
const fs = require('fs');
const path = require('path');
const spdx = require('../tools/add_spdx_headers.js');

const ROOT = path.join(__dirname, '..', '..');

// the header goes below what must stay first, and only once
function rules() {
    const js = spdx.withHeader('#!/usr/bin/env node\nconsole.log(1);\n', '.js');
    assert(js.startsWith('#!/usr/bin/env node\n// SPDX-License-Identifier: AGPL-3.0-only\n// Copyright (C) 2026 Salvatore Lombardo (TerraSource)\nconsole.log(1);'), js);
    assert.strictEqual(spdx.withHeader(js, '.js'), js, 'idempotent');
    const html = spdx.withHeader('<!DOCTYPE html>\n<html lang="it">\n', '.html');
    assert(html.startsWith('<!DOCTYPE html>\n<!-- SPDX-License-Identifier: AGPL-3.0-only -->\n'), html);
    const css = spdx.withHeader('.a { color: red; }\n', '.css');
    assert(css.startsWith('/* SPDX-License-Identifier: AGPL-3.0-only */\n/* Copyright (C) 2026 Salvatore Lombardo (TerraSource) */\n'), css);
    const py = spdx.withHeader('#!/usr/bin/env python3\n# -*- coding: utf-8 -*-\nprint(1)\n', '.py');
    assert(py.startsWith('#!/usr/bin/env python3\n# -*- coding: utf-8 -*-\n# SPDX-License-Identifier: AGPL-3.0-only\n'), py);
    const rs = spdx.withHeader('//! Module docs.\nuse x;\n', '.rs');
    assert(rs.startsWith('// SPDX-License-Identifier: AGPL-3.0-only\n// Copyright (C) 2026 Salvatore Lombardo (TerraSource)\n//! Module docs.'), rs);
    assert(spdx.exemptReason('frontend/js/vendor/three.min.js'));
    assert(!spdx.exemptReason('frontend/js/core.js'));
}

function licenseFile() {
    const text = fs.readFileSync(path.join(ROOT, 'LICENSE'), 'utf8');
    assert(text.includes('GNU AFFERO GENERAL PUBLIC LICENSE') && text.includes('Version 3, 19 November 2007'), 'LICENSE is the AGPL-3.0 text');
}

rules();
licenseFile();
const files = spdx.firstPartyFiles();
const without = spdx.missing();
console.log('Exempt from the SPDX header:');
for (const [prefix, reason] of spdx.EXEMPT) console.log(`  ${prefix}  (${reason})`);
if (without.length) {
    without.forEach(rel => console.error(`missing SPDX header: ${rel}`));
    console.error(`FAIL: ${without.length} of ${files.length} first-party files have no SPDX header; run node backend/tools/add_spdx_headers.js`);
    process.exit(1);
}
console.log(`OK: ${files.length} first-party source files carry the SPDX header`);
