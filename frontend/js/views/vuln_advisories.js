// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia vulnerabilities: the CISA ICS / ICS medical advisories that name a finding's CVE
// (session 19e C). A finding of GET /api/vuln/assets/:kind/:id, /api/biomed/assets/:id/vulns
// or /api/ot/assets/:id/vulns may carry `advisories: [{id, title, published, products:
// [{vendor, product, versions}], products_more}]`; Omnia.vuln.advisories.html(finding) shows
// each as "CISA advisory ICSA-…", linked to its page on cisa.gov only for a well-formed id, with
// the title and the products and versions CISA lists in the tooltip.
// Every value comes from a downloaded file: escaped.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const ADVISORY_ID = /^ICS(M?)A-\d{2}-\d{3}-\d{2}[A-Z]?$/;
    const PAGES = {
        ICSA: 'https://www.cisa.gov/news-events/ics-advisories/',
        ICSMA: 'https://www.cisa.gov/news-events/ics-medical-advisories/'
    };
    const MAX_SHOWN = 5;

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    // "Vendor Product (versions)" per product, then "+n" when CISA lists more
    function tooltip(a) {
        const products = (Array.isArray(a.products) ? a.products : []).map(p => {
            const name = [p && p.vendor, p && p.product].filter(Boolean).join(' ');
            return p && p.versions ? `${name} (${p.versions})` : name;
        });
        const more = Number(a.products_more) > 0 ? [t('vuln.cisa_advisory_more', { n: Number(a.products_more) })] : [];
        return [a.title, a.published].filter(Boolean).join(' · ') + (products.length ? '\n' + products.concat(more).join('\n') : '');
    }

    function one(a) {
        const id = String((a && a.id) || '');
        const label = t('vuln.cisa_advisory', { id });
        const match = ADVISORY_ID.exec(id);
        if (!match) return `<span class="vuln-advisory">${esc(label)}</span>`;
        const href = (match[1] ? PAGES.ICSMA : PAGES.ICSA) + id.toLowerCase();
        return `<a class="vuln-advisory" href="${esc(href)}" target="_blank" rel="noopener noreferrer" title="${esc(tooltip(a))}">${esc(label)}</a>`;
    }

    // The advisories of one finding as HTML ('' when none)
    function html(finding) {
        const list = finding && Array.isArray(finding.advisories) ? finding.advisories.slice(0, MAX_SHOWN) : [];
        if (!list.length) return '';
        return `<br><span class="vuln-advisories">${list.map(one).join(' ')}</span>`;
    }

    Omnia.vuln = Omnia.vuln || {};
    Omnia.vuln.advisories = { html };
})(window);
