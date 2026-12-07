#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
/**
 * Omnia Web Enterprise - JavaScript Architectural Governance & 500-Line Limit Verifier
 * 
 * Legge Architetturale:
 * "Tutti i moduli JavaScript dell'applicazione devono avere una dimensione massima di 500 righe di codice.
 *  Superata la soglia, il codice deve essere scomposto in un modulo coeso e specializzato."
 */

const fs = require('fs');
const path = require('path');
const { execSync } = require('child_process');

const MAX_LINES = 500;
const JS_ROOT = path.join(__dirname, '..', '..', 'frontend', 'js');

// Formatting ANSI colors
const RESET = '\x1b[0m';
const BOLD = '\x1b[1m';
const GREEN = '\x1b[32m';
const RED = '\x1b[31m';
const YELLOW = '\x1b[33m';
const CYAN = '\x1b[36m';

function getAllJsFiles(dir, fileList = []) {
    const files = fs.readdirSync(dir);
    for (const file of files) {
        const fullPath = path.join(dir, file);
        const stat = fs.statSync(fullPath);
        if (stat.isDirectory()) {
            getAllJsFiles(fullPath, fileList);
        } else if (file.endsWith('.js')) {
            fileList.push(fullPath);
        }
    }
    return fileList;
}

function runVerification() {
    console.log(`\n${BOLD}${CYAN}================================================================${RESET}`);
    console.log(`${BOLD}${CYAN} 🛡️  OMNIA JEV ARCHITECTURAL RULE: MAX 500 LINES PER JS MODULE ${RESET}`);
    console.log(`${BOLD}${CYAN}================================================================${RESET}\n`);

    const allFiles = getAllJsFiles(JS_ROOT);
    let violations = 0;
    let syntaxErrors = 0;
    let totalFilesChecked = 0;

    const results = [];

    for (const filePath of allFiles) {
        const relPath = path.relative(path.join(__dirname, '..', '..'), filePath);
        
        // Check syntax
        try {
            execSync(`node -c "${filePath}"`, { stdio: 'pipe' });
        } catch (e) {
            syntaxErrors++;
            console.error(`${RED}❌ Syntax Error in ${relPath}:${RESET} ${e.message}`);
            continue;
        }

        // Data dictionary files in locales/ are translation bundles; logic files are strictly audited
        const isLocaleDictionary = relPath.includes('frontend/js/locales/');
        const content = fs.readFileSync(filePath, 'utf-8');
        const lineCount = content.split('\n').length;
        
        if (!isLocaleDictionary) {
            totalFilesChecked++;
            const isCompliant = lineCount <= MAX_LINES;
            if (!isCompliant) {
                violations++;
            }
            results.push({
                file: relPath,
                lines: lineCount,
                compliant: isCompliant
            });
        }
    }

    // Sort by line count descending
    results.sort((a, b) => b.lines - a.lines);

    console.log(`${BOLD}Verified Application JavaScript Modules (Target: <= ${MAX_LINES} lines):${RESET}`);
    for (const r of results) {
        const status = r.compliant ? `${GREEN}✔ PASS${RESET}` : `${RED}✖ FAIL (>500 lines)${RESET}`;
        const formattedLines = String(r.lines).padStart(4, ' ');
        console.log(`  [${status}] ${BOLD}${formattedLines}${RESET} lines - ${r.file}`);
    }

    console.log(`\n----------------------------------------------------------------`);
    console.log(`Total Modules Audited: ${totalFilesChecked}`);
    console.log(`Line Limit Violations: ${violations === 0 ? GREEN + '0 (100% Compliant)' : RED + violations + ' VIOLATIONS FOUND'}${RESET}`);
    console.log(`Syntax Errors:         ${syntaxErrors === 0 ? GREEN + '0 (All valid)' : RED + syntaxErrors + ' ERRORS FOUND'}${RESET}`);
    console.log(`----------------------------------------------------------------\n`);

    if (violations > 0 || syntaxErrors > 0) {
        console.error(`${RED}${BOLD}🚨 ARCHITECTURAL GATE REJECTED: One or more JavaScript files violate the 500-line law or contain syntax errors!${RESET}\n`);
        process.exit(1);
    } else {
        console.log(`${GREEN}${BOLD}✅ ALL JAVASCRIPT MODULES OBEY THE 500-LINE LAW AND PASS STRICT SYNTAX VERIFICATION!${RESET}\n`);
        process.exit(0);
    }
}

runVerification();
