// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia OT inventory: the "Vulnerabilities" panel of one machine (session 19e C).
// Architecture: Modular Javascript Architecture (<= 500 lines per module)
//
// Omnia.ot.vulns.render(container, id) loads GET /api/ot/assets/:id/vulns and shows:
// - the findings, already exploited (KEV) first, with <omnia-severity-badge>, the product
//   matched, the version and the fixed version when known, and the CISA ICS advisories naming
//   the CVE (Omnia.vuln.advisories);
// - a finding without a firmware version as "probable — check the version";
// - the fields missing for a precise match (brand, model, firmware);
// - a link to the CVE page on nvd.nist.gov, only for a well-formed CVE id.
// The match runs on the Omnia server only: nothing is ever sent to the machine.
// Brand, model and firmware may come from the device itself: everything is escaped.

(function(window) {
    'use strict';

    const NVD_DETAIL = 'https://nvd.nist.gov/vuln/detail/';
    const CVE_ID = /^CVE-\d{4}-\d{4,7}$/;
    const COLUMNS = ['vuln.col.cve', 'vuln.col.severity', 'vuln.col.product', 'vuln.col.version', 'vuln.col.fixed'];
    const MISSING_KEYS = { vendor: 'ot_vulns.missing.vendor', model: 'ot_vulns.missing.model', version: 'ot_vulns.missing.version' };
    // the latest request per container: an older answer never overwrites a newer one
    const pending = new WeakMap();

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    function level(severity) {
        const badge = Omnia.components && Omnia.components.severityBadge;
        return badge ? badge.levelOf(severity) : 'info';
    }

    function advisories(f) {
        return Omnia.vuln && Omnia.vuln.advisories ? Omnia.vuln.advisories.html(f) : '';
    }

    function cveCell(f) {
        const id = String(f.cve_id || '');
        const link = CVE_ID.test(id)
            ? `<a href="${esc(NVD_DETAIL + id)}" target="_blank" rel="noopener noreferrer" title="${esc(t('ot_vulns.nvd_link'))}">${esc(id)}</a>`
            : `<code>${esc(id)}</code>`;
        return link + advisories(f);
    }

    function score(f) {
        const n = Number(f.cvss);
        return f.cvss !== null && f.cvss !== undefined && Number.isFinite(n) ? ` <span class="vuln-muted">${esc(n.toFixed(1))}</span>` : '';
    }

    function row(f) {
        const kev = f.kev ? ' kev' : '';
        const version = f.probable ? `<span class="biomed-vuln-probable">${esc(t('ot_vulns.probable'))}</span>` : `<code>${esc(f.version)}</code>`;
        const fixed = f.fixed ? `<code>${esc(f.fixed)}</code>` : `<span class="vuln-muted">${esc(t('vuln.fixed_unknown'))}</span>`;
        return `<tr class="${f.kev ? 'vuln-row-kev' : ''}">
            <td>${cveCell(f)}</td>
            <td><omnia-severity-badge level="${esc(level(f.severity))}"${kev}></omnia-severity-badge>${score(f)}</td>
            <td>${esc(f.product)}</td>
            <td>${version}</td>
            <td>${fixed}</td>
        </tr>`;
    }

    function missingNotice(missing) {
        const known = missing.filter(m => MISSING_KEYS[m]);
        if (!known.length) return '';
        const fields = known.map(m => t(MISSING_KEYS[m])).join(', ');
        return `<p class="biomed-vuln-missing" role="note">${esc(t('ot_vulns.missing_fields', { fields }))}</p>`;
    }

    function emptyText(data) {
        if (!data.lists_downloaded) return 'ot_vulns.no_lists';
        return data.identified ? 'ot_vulns.none_found' : 'ot_vulns.not_identified';
    }

    function body(data) {
        const items = Array.isArray(data.items) ? data.items : [];
        const missing = Array.isArray(data.missing) ? data.missing : [];
        const head = COLUMNS.map(k => `<th scope="col">${esc(t(k))}</th>`).join('');
        const table = items.length
            ? `<div class="vuln-table-wrap"><table class="vuln-table ot-vuln-table"><thead><tr>${head}</tr></thead>
                <tbody>${items.map(row).join('')}</tbody></table></div>`
            : `<p class="vuln-muted">${esc(t(emptyText(data)))}</p>`;
        return `${missingNotice(missing)}
            ${items.some(f => f.probable) ? `<p class="biomed-vuln-advice" role="note">${esc(t('ot_vulns.check_version'))}</p>` : ''}
            ${table}
            <p class="vuln-muted">${esc(t('ot_vulns.local_only'))}</p>`;
    }

    function section(inner) {
        return `<section class="ot-vulns"><h4>${esc(t('ot_vulns.title'))}</h4>${inner}</section>`;
    }

    async function render(container, id) {
        if (!container) return;
        const assetId = Number(id);
        const token = {};
        pending.set(container, token);
        if (!Number.isSafeInteger(assetId) || assetId <= 0) {
            container.innerHTML = '';
            return;
        }
        container.innerHTML = section(`<p>${esc(t('loading'))}</p>`);
        let data = null;
        try {
            data = await Omnia.api.get(`/api/ot/assets/${assetId}/vulns`);
        } catch (e) {
            console.debug('OT vulnerabilities not loaded', e);
        }
        if (pending.get(container) !== token || !container.isConnected) return;
        if (!data || typeof data !== 'object') {
            container.innerHTML = section(`<p class="vuln-banner vuln-banner-warn" role="alert">${esc(t('vuln.load_error'))}</p>`);
            return;
        }
        container.innerHTML = section(body(data));
    }

    Omnia.ot = Omnia.ot || {};
    Omnia.ot.vulns = { render };
})(window);
