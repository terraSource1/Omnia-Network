// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Sicurezza Endpoint: detail of one PC or SNMP device in the "Vulnerabilities" view.
// GET /api/vuln/assets/:kind/:id: findings (already exploited first, then severity), and the
// items Omnia could not identify with the reason, so a missing result is never read as "safe".
// Items marked `hardware: true` (a PC's processor, BIOS and board, session 15) are listed apart:
// their findings are usually "probable", the exact firmware or microcode is rarely readable.
// A finding named by a CISA ICS advisory shows it (session 19e, vuln_advisories.js). A CVE matched
// on the upstream version of a Debian/Ubuntu package carries "possible false positive" (session 19f).
// Product, version, summary and item names come from PCs, devices and feeds: escaped.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const COLUMNS = ['vuln.col.cve', 'vuln.col.severity', 'vuln.col.product', 'vuln.col.version', 'vuln.col.fixed', 'vuln.col.summary'];
    const SEVERITY_KEYS = {
        CRITICAL: 'vuln.severity.critical', HIGH: 'vuln.severity.high', MEDIUM: 'vuln.severity.medium',
        LOW: 'vuln.severity.low', UNKNOWN: 'vuln.severity.unknown'
    };
    const REASON_KEYS = {
        no_version: 'vuln.reason.no_version', unknown_product: 'vuln.reason.unknown_product', no_source: 'vuln.reason.no_source',
        distro_kernel: 'vuln.reason.distro_kernel', unknown_device: 'vuln.reason.unknown_device',
        vendor_mismatch: 'vuln.reason.vendor_mismatch', no_sys_descr: 'vuln.reason.no_sys_descr'
    };

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    function severityBadge(f) {
        const sev = SEVERITY_KEYS[f.severity] ? f.severity : 'UNKNOWN';
        const score = Number.isFinite(Number(f.cvss)) && f.cvss !== null ? ` ${Number(f.cvss).toFixed(1)}` : '';
        return `<span class="vuln-sev vuln-sev-${esc(sev.toLowerCase())}">${esc(t(SEVERITY_KEYS[sev]))}${esc(score)}</span>`;
    }

    function findingRow(f) {
        const kev = f.kev ? ` <span class="vuln-kev" title="${esc(t('vuln.kev_help'))}">${esc(t('vuln.kev'))}</span>` : '';
        const aliases = f.aliases ? `<br><span class="vuln-muted">${esc(f.aliases)}</span>` : '';
        const advisories = Omnia.vuln.advisories ? Omnia.vuln.advisories.html(f) : '';
        const maybe = f.distro_may_have_patched ? `<br><span class="hinv-maybe-patched" title="${esc(t('host_inventory.maybe_patched_help'))}">${esc(t('host_inventory.maybe_patched'))}</span>` : '';
        return `<tr class="${f.kev ? 'vuln-row-kev' : ''}">
            <td><code>${esc(f.cve_id)}</code>${kev}${maybe}${aliases}${advisories}</td>
            <td>${severityBadge(f)}</td>
            <td>${esc(f.product)}</td>
            <td><code>${esc(f.version)}</code></td>
            <td>${f.fixed ? `<code>${esc(f.fixed)}</code>` : `<span class="vuln-muted">${esc(t('vuln.fixed_unknown'))}</span>`}</td>
            <td class="vuln-summary">${esc(f.summary || '')}</td>
        </tr>`;
    }

    function renderFindings(findings, emptyKey) {
        if (!findings.length) return `<p class="vuln-muted">${esc(t(emptyKey))}</p>`;
        const head = COLUMNS.map(k => `<th scope="col">${esc(t(k))}</th>`).join('');
        return `<div class="vuln-table-wrap"><table class="vuln-table"><thead><tr>${head}</tr></thead>
            <tbody>${findings.map(findingRow).join('')}</tbody></table></div>`;
    }

    // A PC's hardware items (processor, BIOS, board): findings and unidentified items apart
    function renderHardware(findings, unknown) {
        if (!findings.length && !unknown.length) return '';
        return `<h4>🔧 ${esc(t('vuln.hardware_title'))}</h4>
            <p class="vuln-muted">${esc(t('vuln.hardware_help'))}</p>
            ${renderFindings(findings, 'vuln.hardware_no_findings')}
            ${renderUnknown(unknown)}`;
    }

    function renderUnknown(items) {
        if (!items.length) return '';
        const rows = items.map(u => `<li><strong>${esc(u.item || '—')}</strong>${u.version ? ` <code>${esc(u.version)}</code>` : ''}
            — <span class="vuln-unknown">${esc(t(REASON_KEYS[u.reason] || 'vuln.reason.unknown_product'))}</span></li>`).join('');
        return `<details class="vuln-unidentified" open>
            <summary>${esc(t('vuln.not_identified_title', { n: items.length }))}</summary>
            <p class="vuln-muted">${esc(t('vuln.not_identified_help'))}</p>
            <ul>${rows}</ul>
        </details>`;
    }

    async function mount(slot, kind, id) {
        slot.innerHTML = `<section class="settings-card vuln-detail"><p>${esc(t('loading'))}</p></section>`;
        let data = null;
        try {
            data = await Omnia.api.get(`/api/vuln/assets/${encodeURIComponent(kind)}/${Number(id)}`);
        } catch (e) {
            console.debug('Vulnerability detail not loaded', e);
        }
        if (!data) {
            slot.innerHTML = `<section class="settings-card vuln-detail"><p class="vuln-banner vuln-banner-warn" role="alert">${esc(t('vuln.load_error'))}</p></section>`;
            return;
        }
        const findings = Array.isArray(data.findings) ? data.findings : [];
        const unknown = Array.isArray(data.not_identified) ? data.not_identified : [];
        const isHardware = item => !!(item && item.hardware);
        const software = findings.filter(f => !isHardware(f));
        const softwareUnknown = unknown.filter(u => !isHardware(u));
        slot.innerHTML = `<section class="settings-card vuln-detail">
            <h3>${esc(t('vuln.detail_title'))}</h3>
            ${software.some(f => f.distro_may_have_patched) ? `<p class="vuln-muted">${esc(t('host_inventory.maybe_patched_help'))}</p>` : ''}
            ${renderFindings(software, 'vuln.no_findings')}
            ${renderUnknown(softwareUnknown)}
            ${renderHardware(findings.filter(isHardware), unknown.filter(isHardware))}
        </section>`;
    }

    Omnia.vuln = Omnia.vuln || {};
    Omnia.vuln.detail = { mount };
})(window);
