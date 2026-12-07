// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Lawful use of scans (session 20a). Until an Admin confirms "Use Omnia only on
// networks and devices you are authorised to scan" once for the installation, the server answers every
// scan route (LAN scanner, Omnia Scan, SNMP, SSH inventory...) with 409 `scan_terms_not_accepted`.
// The API client (api_client.js) then calls Omnia.scanTerms.confirm(): this dialog, and on "I confirm"
// POST /api/system/scan-terms/accept; the client sends the scan again only when it resolves true.
// Several refused requests at once share one dialog.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const ACCEPT = '/api/system/scan-terms/accept';
    const REFUSAL = 'scan_terms_not_accepted';
    const TOAST_MS = 6000;
    let pending = null;

    function toast(text, kind) {
        if (typeof window.showToast === 'function') window.showToast(text, kind, TOAST_MS);
    }

    async function ask() {
        if (typeof window.showConfirmDialog !== 'function') return false;
        const confirmed = await window.showConfirmDialog({
            variant: 'warning',
            icon: '⚖️',
            title: t('scan_terms.title'),
            message: t('scan_terms.sentence'),
            detailsHtml: escapeHTML(t('scan_terms.details')),
            confirmText: t('scan_terms.confirm'),
            cancelText: t('scan_terms.cancel')
        });
        if (!confirmed) {
            toast(t('scan_terms.refused'), 'warning');
            return false;
        }
        const res = await Omnia.api.post(ACCEPT, {}, { withStatus: true }).catch(() => null);
        if (res && res.ok && res.data && res.data.accepted === true) {
            toast(t('scan_terms.accepted'), 'success');
            return true;
        }
        toast(t('scan_terms.accept_failed'), 'error');
        return false;
    }

    // true once the terms are accepted (the caller may then send the scan again)
    function confirm() {
        if (!pending) pending = ask().finally(() => { pending = null; });
        return pending;
    }

    Omnia.scanTerms = { confirm, REFUSAL };
})(window);
