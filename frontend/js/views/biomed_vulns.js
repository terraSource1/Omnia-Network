// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia biomedical card: the "Vulnerabilities" section of one product (session 19b C).
// Architecture: Modular Javascript Architecture (<= 500 lines per module)
//
// Omnia.biomed.vulns.render(container, id) loads GET /api/biomed/assets/:id/vulns and shows:
// - the findings, already exploited (KEV) first, with <omnia-severity-badge>, the part (the device
//   or its communication module), the version matched and the fixed version when known;
// - a finding without a version as "probable — check the version";
// - the fields that are missing for a precise match (vendor, model, version...);
// - a link to the CVE page on nvd.nist.gov, only for a well-formed CVE id (escaped), and the CISA
//   ICS / ICSMA advisories naming the CVE (session 19e, vuln_advisories.js).
// The card (biomed_card.js, part B) mounts it. Product names, versions and ids come from users,
// devices and feeds: everything is escaped.

(function(window) {
    'use strict';

    const NVD_DETAIL = 'https://nvd.nist.gov/vuln/detail/';
    const CVE_ID = /^CVE-\d{4}-\d{4,7}$/;
    const COLUMNS = ['vuln.col.cve', 'vuln.col.severity', 'biomed_vulns.col.part', 'vuln.col.product', 'vuln.col.version', 'vuln.col.fixed'];
    const MISSING_KEYS = {
        vendor: 'biomed_vulns.missing.vendor',
        model: 'biomed_vulns.missing.model',
        version: 'biomed_vulns.missing.version',
        comm_vendor: 'biomed_vulns.missing.comm_vendor',
        comm_model: 'biomed_vulns.missing.comm_model',
        comm_version: 'biomed_vulns.missing.comm_version'
    };
    const PART_KEYS = { device: 'biomed_vulns.part.device', comm: 'biomed_vulns.part.comm' };
    // the latest request per container: an older answer never overwrites a newer one
    const pending = new WeakMap();

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    function level(severity) {
        const badge = Omnia.components && Omnia.components.severityBadge;
        return badge ? badge.levelOf(severity) : 'info';
    }

    function cveCell(f) {
        const id = String(f.cve_id || '');
        const advisories = Omnia.vuln && Omnia.vuln.advisories ? Omnia.vuln.advisories.html(f) : '';
        if (!CVE_ID.test(id)) return `<code>${esc(id)}</code>${advisories}`;
        return `<a href="${esc(NVD_DETAIL + id)}" target="_blank" rel="noopener noreferrer" title="${esc(t('biomed_vulns.nvd_link'))}">${esc(id)}</a>${advisories}`;
    }

    function score(f) {
        const n = Number(f.cvss);
        return f.cvss !== null && f.cvss !== undefined && Number.isFinite(n) ? ` <span class="vuln-muted">${esc(n.toFixed(1))}</span>` : '';
    }

    function versionCell(f) {
        if (f.probable) return `<span class="biomed-vuln-probable">${esc(t('biomed_vulns.probable'))}</span>`;
        return `<code>${esc(f.version)}</code>`;
    }

    function row(f) {
        const kev = f.kev ? ' kev' : '';
        return `<tr class="${f.kev ? 'vuln-row-kev' : ''}">
            <td>${cveCell(f)}</td>
            <td><omnia-severity-badge level="${esc(level(f.severity))}"${kev}></omnia-severity-badge>${score(f)}</td>
            <td>${esc(t(PART_KEYS[f.part] || PART_KEYS.device))}</td>
            <td>${esc(f.product)}</td>
            <td>${versionCell(f)}</td>
            <td>${f.fixed ? `<code>${esc(f.fixed)}</code>` : `<span class="vuln-muted">${esc(t('vuln.fixed_unknown'))}</span>`}</td>
        </tr>`;
    }

    function missingNotice(missing) {
        const known = missing.filter(m => MISSING_KEYS[m]);
        if (!known.length) return '';
        const fields = known.map(m => t(MISSING_KEYS[m])).join(', ');
        return `<p class="biomed-vuln-missing" role="note">${esc(t('biomed_vulns.missing_fields', { fields }))}</p>`;
    }

    function emptyText(data) {
        if (!data.lists_downloaded) return 'biomed_vulns.no_lists';
        return data.identified ? 'biomed_vulns.none_found' : 'biomed_vulns.not_identified';
    }

    function body(data) {
        const items = Array.isArray(data.items) ? data.items : [];
        const missing = Array.isArray(data.missing) ? data.missing : [];
        const probable = items.some(f => f.probable);
        const head = COLUMNS.map(k => `<th scope="col">${esc(t(k))}</th>`).join('');
        const table = items.length
            ? `<div class="vuln-table-wrap"><table class="vuln-table biomed-vuln-table"><thead><tr>${head}</tr></thead>
                <tbody>${items.map(row).join('')}</tbody></table></div>`
            : `<p class="vuln-muted">${esc(t(emptyText(data)))}</p>`;
        return `${missingNotice(missing)}
            ${probable ? `<p class="biomed-vuln-advice" role="note">${esc(t('biomed_vulns.check_version'))}</p>` : ''}
            ${table}
            <p class="vuln-muted">${esc(t('biomed_vulns.local_only'))}</p>`;
    }

    async function render(container, id) {
        if (!container) return;
        const productId = Number(id);
        const token = {};
        pending.set(container, token);
        container.innerHTML = `<section class="biomed-vulns"><h4>${esc(t('biomed_vulns.title'))}</h4><p>${esc(t('loading'))}</p></section>`;
        if (!Number.isSafeInteger(productId) || productId <= 0) {
            container.innerHTML = `<section class="biomed-vulns"><h4>${esc(t('biomed_vulns.title'))}</h4><p class="vuln-muted">${esc(t('biomed_vulns.save_first'))}</p></section>`;
            return;
        }
        let data = null;
        try {
            data = await Omnia.api.get(`/api/biomed/assets/${productId}/vulns`);
        } catch (e) {
            console.debug('Biomedical vulnerabilities not loaded', e);
        }
        if (pending.get(container) !== token) return;
        if (!data || typeof data !== 'object') {
            container.innerHTML = `<section class="biomed-vulns"><h4>${esc(t('biomed_vulns.title'))}</h4><p class="vuln-banner vuln-banner-warn" role="alert">${esc(t('vuln.load_error'))}</p></section>`;
            return;
        }
        container.innerHTML = `<section class="biomed-vulns"><h4>${esc(t('biomed_vulns.title'))}</h4>${body(data)}</section>`;
    }

    Omnia.biomed = Omnia.biomed || {};
    Omnia.biomed.vulns = { render };
})(window);
