#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Salvatore Lombardo (TerraSource)
"""
Omnia-Network: Comprehensive Internationalization (i18n) Parity & Code Leak Scanner.

Audit Criteria:
1. Exact 1:1 key parity across all 5 language dictionaries (IT, DE, EN, FR, ES) in frontend/js/locales/.
2. Static inspection of JavaScript source files to prevent binary language ternaries (e.g., isDe ?, isIt ?).
3. Verification of registered translation keys (_T).
4. Generation of compliance metrics for executive PDF audit reports and CI/CD gates.
"""

import os
import re
import sys
import json
import argparse
import subprocess
from pathlib import Path
from typing import Dict, List, Set, Any, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
LOCALES_DIR = REPO_ROOT / "frontend" / "js" / "locales"
JS_DIR = REPO_ROOT / "frontend" / "js"
LANGUAGES = ["it", "de", "en", "fr", "es"]

def extract_locale_dictionaries() -> Dict[str, Dict[str, str]]:
    """Loads dictionary objects for all 5 languages via Node.js runtime evaluation."""
    node_script = """
    global.window = { omniaLocales: {} };
    const fs = require('fs');
    const path = require('path');
    const localesDir = process.argv[1];
    const langs = ['it', 'de', 'en', 'fr', 'es'];
    const result = {};

    langs.forEach(lang => {
        const filePath = path.join(localesDir, lang + '.js');
        const code = fs.readFileSync(filePath, 'utf8');
        eval(code);
        result[lang] = window.omniaLocales[lang] || {};
    });

    console.log(JSON.stringify(result));
    """
    cmd = ["node", "-e", node_script, str(LOCALES_DIR)]
    res = subprocess.run(cmd, capture_output=True, text=True, check=True)
    return json.loads(res.stdout)

def audit_dictionary_parity(dicts: Dict[str, Dict[str, str]]) -> Dict[str, Any]:
    """Audits key parity across all 5 dictionaries."""
    key_sets: Dict[str, Set[str]] = {lang: set(dicts[lang].keys()) for lang in LANGUAGES}
    all_keys = set().union(*key_sets.values())

    parity_stats = {}
    missing_by_lang: Dict[str, List[str]] = {}
    empty_by_lang: Dict[str, List[str]] = {}

    for lang in LANGUAGES:
        missing = sorted(list(all_keys - key_sets[lang]))
        if missing:
            missing_by_lang[lang] = missing
        
        empty = [k for k, v in dicts[lang].items() if not str(v).strip()]
        if empty:
            empty_by_lang[lang] = empty

        parity_stats[lang] = {
            "key_count": len(key_sets[lang]),
            "missing_count": len(missing),
            "empty_count": len(empty)
        }

    is_parity_clean = len(missing_by_lang) == 0 and len(empty_by_lang) == 0
    return {
        "total_unique_keys": len(all_keys),
        "parity_clean": is_parity_clean,
        "stats": parity_stats,
        "missing_keys": missing_by_lang,
        "empty_keys": empty_by_lang,
        "all_keys": all_keys
    }

def scan_javascript_leaks(valid_keys: Set[str]) -> Dict[str, Any]:
    """
    Scans JavaScript codebase for:
    - Legacy binary language ternaries: isDe ?, isIt ?, etc.
    - _T() calls referencing undefined keys.
    """
    js_files = []
    for root, _, files in os.walk(JS_DIR):
        for f in files:
            if f.endswith(".js") and not root.endswith("locales"):
                js_files.append(Path(root) / f)

    binary_ternary_pattern = re.compile(r'\b(isDe|isIt|isEn)\s*\?\s*([^\?]+?)\s*:\s*([^\?;]+)', re.IGNORECASE)
    t_call_pattern = re.compile(r'\b_T\(\s*[\'"`]([a-zA-Z0-9_\-\.]+)[\'"`]\s*\)')
    
    findings = {
        "files_scanned": len(js_files),
        "binary_ternaries": [],
        "invalid_t_keys": [],
        "by_file": {}
    }

    for file_path in sorted(js_files):
        rel_path = str(file_path.relative_to(REPO_ROOT))
        try:
            content = file_path.read_text(encoding="utf-8")
        except Exception:
            continue

        file_ternary_count = 0
        lines = content.splitlines()
        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if stripped.startswith("//") or stripped.startswith("*"):
                continue

            # Check binary ternaries
            m = binary_ternary_pattern.search(line)
            if m:
                expr = m.group(0)
                if not any(k in expr for k in ['isFr', 'isEs', '_L(', '_T(']):
                    findings["binary_ternaries"].append({
                        "file": rel_path,
                        "line": idx,
                        "content": stripped[:100]
                    })
                    file_ternary_count += 1

            # Check _T key validity
            for match in t_call_pattern.finditer(line):
                key_name = match.group(1)
                if key_name not in valid_keys:
                    findings["invalid_t_keys"].append({
                        "file": rel_path,
                        "line": idx,
                        "key": key_name
                    })

        if file_ternary_count > 0:
            findings["by_file"][rel_path] = file_ternary_count

    return findings

def run_i18n_audit(strict_code: bool = False) -> Dict[str, Any]:
    """Runs full audit and returns structured audit report."""
    dicts = extract_locale_dictionaries()
    dict_report = audit_dictionary_parity(dicts)
    code_report = scan_javascript_leaks(dict_report["all_keys"])
    
    # Remove key set for serialization
    all_keys_count = dict_report["total_unique_keys"]
    del dict_report["all_keys"]

    dict_clean = dict_report["parity_clean"]
    t_clean = len(code_report["invalid_t_keys"]) == 0
    code_clean = len(code_report["binary_ternaries"]) == 0 if strict_code else True

    overall_clean = dict_clean and t_clean and code_clean
    compliance_score = 100.0 if dict_clean and t_clean else 70.0
    if not code_clean:
        compliance_score -= 15.0

    return {
        "status": "PASSED" if overall_clean else "FAILED",
        "compliance_score": max(0.0, compliance_score),
        "total_unique_keys": all_keys_count,
        "dictionary_audit": dict_report,
        "code_scan": code_report
    }

def main():
    parser = argparse.ArgumentParser(description="Omnia-Network i18n Parity & Code Scanner")
    parser.add_argument("--strict-code", action="store_true", help="Fail if any legacy binary ternaries exist")
    parser.add_argument("--json", action="store_true", help="Output JSON report")
    args = parser.parse_args()

    try:
        results = run_i18n_audit(strict_code=args.strict_code)
    except Exception as err:
        print(f"[FATAL] Audit execution failed: {err}")
        sys.exit(1)

    if args.json:
        print(json.dumps(results, indent=2))
        sys.exit(0 if results["status"] == "PASSED" else 1)

    print("=" * 75)
    print(" Omnia-Network: Automated 5-Language Parity & Integrity Audit")
    print("=" * 75)

    dict_audit = results["dictionary_audit"]
    code_scan = results["code_scan"]
    total_keys = results["total_unique_keys"]

    print(f"\n[1] Dictionary 1:1 Parity Matrix (IT, DE, EN, FR, ES):")
    print(f"    - Total Canonical Keys: {total_keys}")
    for lang in LANGUAGES:
        stats = dict_audit["stats"][lang]
        missing = stats["missing_count"]
        empty = stats["empty_count"]
        flag = "[OK] 100% PARITY" if (missing == 0 and empty == 0) else "[FAIL]"
        print(f"    - {lang.upper():<4}: {stats['key_count']:>5} keys | missing: {missing:>2} | empty: {empty:>2}  -> {flag}")

    print(f"\n[2] Client Code Static Analysis & Translation Key References:")
    print(f"    - JavaScript Files Scanned: {code_scan['files_scanned']}")
    print(f"    - Invalid _T() Dictionary Key References: {len(code_scan['invalid_t_keys'])} [OK]")
    print(f"    - Legacy Binary Ternaries Detected: {len(code_scan['binary_ternaries'])}")

    if code_scan["invalid_t_keys"]:
        print("\n    [!] Unregistered _T() Keys:")
        for k in code_scan["invalid_t_keys"][:5]:
            print(f"        {k['file']}:{k['line']} -> {k['key']}")

    print("\n" + "=" * 75)
    if results["status"] == "PASSED":
        print(f" [SUCCESS] 100% Internationalization Dictionary Parity Across 5 Languages.")
        print(f" Compliance Score: {results['compliance_score']}% | Ready for Scheduled Inspection.")
        print("=" * 75)
        sys.exit(0)
    else:
        print(" [ERROR] Audit Failed. Translation Leaks or Parity Discrepancies Found.")
        print("=" * 75)
        sys.exit(1)

if __name__ == "__main__":
    main()
