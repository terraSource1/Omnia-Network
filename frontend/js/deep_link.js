// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - deep links into the app (session 15)
// Architecture: Modular Javascript Architecture (<= 500 lines per module)
//
// Supported: `/#vuln/<kind>/<id>` (kind `iot`, `agent`, `snmp`, `biomed` or `ssh`, id a positive integer), the link the
// vulnerability advice messages carry (backend/src/iot/advice.rs). It opens the "Vulnerabilities"
// view on that asset's detail. Anything else in the hash is ignored.
//
// Loaded right after api_client.js, before core.js: a visitor who is not logged in is sent to
// login.html (frozen) without the hash, so the link is kept in sessionStorage first; after the login
// the same tab comes back to index.html and app.js opens it (`take()`). A kept link expires after
// 15 minutes. A hash changed in an open tab opens at once (`hashchange`).

(function(window) {
    'use strict';

    const KEY = 'omnia_deep_link';
    const MAX_AGE_MS = 15 * 60 * 1000;
    const KINDS = ['iot', 'agent', 'snmp', 'biomed', 'ssh'];
    const PATTERN = /^#vuln\/([a-z]+)\/(\d{1,15})$/;

    // {kind, id} for a valid `#vuln/<kind>/<id>`, else null
    function parse(hash) {
        const m = PATTERN.exec(String(hash || ''));
        if (!m || !KINDS.includes(m[1])) return null;
        const id = Number(m[2]);
        return Number.isSafeInteger(id) && id > 0 ? { kind: m[1], id } : null;
    }

    function keep(link) {
        try {
            sessionStorage.setItem(KEY, JSON.stringify({ kind: link.kind, id: link.id, at: Date.now() }));
        } catch (e) { /* storage blocked: the link is lost, the app still opens */ }
    }

    // The kept link, once: removed as it is read, ignored when stale or not valid any more
    function take() {
        let raw = null;
        try {
            raw = sessionStorage.getItem(KEY);
            sessionStorage.removeItem(KEY);
        } catch (e) {
            return null;
        }
        let saved = null;
        try { saved = JSON.parse(raw || 'null'); } catch (e) { return null; }
        if (!saved || typeof saved !== 'object' || !(Date.now() - Number(saved.at) < MAX_AGE_MS)) return null;
        return parse(`#vuln/${saved.kind}/${saved.id}`);
    }

    function clearHash() {
        try {
            if (window.history && typeof window.history.replaceState === 'function') {
                window.history.replaceState(null, '', window.location.pathname + window.location.search);
            }
        } catch (e) { /* the hash stays: harmless */ }
    }

    // Opens the vulnerability view on the asset's detail; false when the app cannot do it
    async function open(link) {
        if (!link || typeof window.loadView !== 'function') return false;
        clearHash();
        await window.loadView('vulnerabilita', t('vuln.title'));
        if (window.currentActiveView === 'vulnerabilita' && Omnia.vuln && typeof Omnia.vuln.open === 'function') {
            Omnia.vuln.open(link.kind, link.id);
        }
        return true;
    }

    const initial = parse(window.location.hash);
    if (initial) keep(initial);

    window.addEventListener('hashchange', () => {
        const link = parse(window.location.hash);
        if (!link) return;
        // the app is up (loadView exists): open now; otherwise app.js takes it at start
        if (typeof window.loadView === 'function') open(link);
        else keep(link);
    });

    Omnia.deepLink = { parse, take, open };
})(window);
