// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Conformità: view "Compliance evidence" (route "conformita").
// GET /api/compliance/evidence: the evidence Omnia holds (Admin 2FA, last backup, last restore
// test, inventory, open vulnerabilities, operations log, incident response plan) and, for NIS2,
// GDPR, ISO 27001 and the ACN inspection pack, each measure as "evidence found", "evidence
// missing" or "not verified" (the last two in red). Omnia never says "compliant".
// PDFs: GET /api/compliance/report/:framework/pdf?lang=. The plan editor is views/compliance_plan.js,
// the supplier register (Admin only) views/suppliers_view.js.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const FRAMEWORK_KEYS = { nis2: 'compliance.framework.nis2', gdpr: 'compliance.framework.gdpr', iso27001: 'compliance.framework.iso27001', acn: 'compliance.framework.acn' };
    const STATE_KEYS = { found: 'compliance.state.found', missing: 'compliance.state.missing', not_verified: 'compliance.state.not_verified' };
    const MEASURE_KEYS = {
        incident_handling: 'compliance.measure.incident_handling', continuity_backup: 'compliance.measure.continuity_backup',
        vulnerability_handling: 'compliance.measure.vulnerability_handling', asset_management: 'compliance.measure.asset_management',
        mfa: 'compliance.measure.mfa', confidentiality_integrity: 'compliance.measure.confidentiality_integrity',
        restore_availability: 'compliance.measure.restore_availability', regular_testing: 'compliance.measure.regular_testing',
        breach_notification: 'compliance.measure.breach_notification', logging: 'compliance.measure.logging',
        supply_chain: 'compliance.measure.supply_chain'
    };
    const EVIDENCE_KEYS = {
        admin_2fa: 'compliance.evidence.admin_2fa', backup: 'compliance.evidence.backup', restore_test: 'compliance.evidence.restore_test',
        inventory: 'compliance.evidence.inventory', vulnerabilities: 'compliance.evidence.vulnerabilities',
        operations_log: 'compliance.evidence.operations_log', incident_plan: 'compliance.evidence.incident_plan',
        suppliers: 'compliance.evidence.suppliers'
    };

    const state = { root: null, data: null, error: false, framework: 'nis2' };

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    function day(secs) {
        const n = Number(secs);
        if (!Number.isFinite(n) || n <= 0) return t('compliance.never');
        return new Date(n * 1000).toLocaleDateString(window.currentLang || undefined);
    }

    function n(v) {
        return Math.trunc(Number(v) || 0);
    }

    // one line from the facts (numbers and dates only)
    function detail(e) {
        const f = e.facts || {};
        if (e.state === 'not_verified') return t('compliance.detail.not_run');
        switch (e.id) {
            case 'admin_2fa':
                return t('compliance.detail.admin_2fa', { with: n(f.with_2fa), admins: n(f.admins), policy: t(f.policy_required ? 'compliance.yes' : 'compliance.no') });
            case 'backup':
                return f.last_at ? t('compliance.detail.backup', { date: day(f.last_at), age: n(f.age_days), max: n(f.max_age_days) }) : t('compliance.detail.backup_none');
            case 'restore_test':
                return f.last_at
                    ? t('compliance.detail.restore_test', { date: day(f.last_at), result: t(f.ok ? 'compliance.passed' : 'compliance.failed'), max: n(f.max_age_days) })
                    : t('compliance.detail.restore_test_none');
            case 'inventory':
                return t('compliance.detail.inventory', { devices: n(f.devices), snmp: n(f.snmp_devices), agents: n(f.endpoint_agents) });
            case 'vulnerabilities':
                return f.enabled
                    ? t('compliance.detail.vulnerabilities', { date: day(f.lists_updated_at), assets: n(f.assets_checked), open: n(f.open_findings), kev: n(f.kev), critical: n(f.critical), unknown: n(f.not_identified) })
                    : t('compliance.detail.vulnerabilities_off');
            case 'operations_log':
                return t('compliance.detail.operations_log', { entries: n(f.entries), days: n(f.window_days), date: day(f.audit_log_at) });
            case 'suppliers':
                return n(f.suppliers) > 0
                    ? t('compliance.detail.suppliers', { n: n(f.suppliers), high: n(f.high_risk), overdue: n(f.review_overdue), unassessed: n(f.not_assessed), clauses: n(f.missing_clauses) })
                    : t('compliance.detail.suppliers_none');
            default:
                return n(f.chars) > 0 ? t('compliance.detail.incident_plan', { chars: n(f.chars), date: day(f.updated_at) }) : t('compliance.detail.incident_plan_none');
        }
    }

    function stateBadge(s) {
        const key = STATE_KEYS[s] ? s : 'not_verified';
        return `<span class="compliance-state compliance-state-${esc(key)}">${esc(t(STATE_KEYS[key]))}</span>`;
    }

    function evidenceOf(id) {
        const list = (state.data && Array.isArray(state.data.evidence)) ? state.data.evidence : [];
        return list.find(e => e.id === id) || { id, state: 'not_verified', facts: {} };
    }

    function clauseRows(c) {
        const ids = Array.isArray(c.evidence) ? c.evidence : [];
        return ids.map((id, i) => {
            const e = evidenceOf(id);
            const first = i === 0;
            const cls = e.state === 'found' ? '' : 'compliance-missing';
            return `<tr class="${first ? 'compliance-clause-start' : ''}">
                <td class="vuln-muted">${first ? esc(c.reference) : ''}</td>
                <td>${first ? `<strong class="${c.state === 'found' ? 'compliance-ok' : 'compliance-missing'}">${esc(t(MEASURE_KEYS[c.measure] || 'compliance.measure.logging'))}</strong>` : ''}</td>
                <td>${esc(t(EVIDENCE_KEYS[id] || 'compliance.evidence.incident_plan'))}</td>
                <td class="${cls}">${esc(detail(e))}</td>
                <td>${stateBadge(e.state)}</td>
            </tr>`;
        }).join('');
    }

    function renderTabs() {
        return `<div class="compliance-tabs" role="tablist">${Object.keys(FRAMEWORK_KEYS).map(id => `
            <button type="button" role="tab" aria-selected="${state.framework === id}" class="btn"
                data-on-click="Omnia.compliance.select" data-args="${esc(JSON.stringify([id]))}">${esc(t(FRAMEWORK_KEYS[id]))}</button>`).join('')}</div>`;
    }

    function renderFramework() {
        if (state.error) return `<p class="vuln-banner vuln-banner-warn" role="alert">${esc(t('compliance.load_error'))}</p>`;
        if (!state.data) return `<p>${esc(t('loading'))}</p>`;
        const f = (state.data.frameworks || []).find(x => x.id === state.framework);
        if (!f) return '';
        const clauses = Array.isArray(f.clauses) ? f.clauses : [];
        const found = clauses.filter(c => c.state === 'found').length;
        const head = ['compliance.col.reference', 'compliance.col.measure', 'compliance.col.evidence', 'compliance.col.detail', 'compliance.col.state']
            .map(k => `<th scope="col">${esc(t(k))}</th>`).join('');
        const lang = encodeURIComponent(window.currentLang || 'it');
        const pdf = `/api/compliance/report/${encodeURIComponent(f.id)}/pdf?lang=${lang}`;
        return `<p class="compliance-summary">${esc(t('compliance.summary', { found, total: clauses.length }))}</p>
            <a class="btn" href="${esc(pdf)}" download="omnia_${esc(f.id)}.pdf">${esc(t('compliance.download_pdf'))}</a>
            <div class="vuln-table-wrap"><table class="vuln-table compliance-table"><thead><tr>${head}</tr></thead>
            <tbody>${clauses.map(clauseRows).join('')}</tbody></table></div>`;
    }

    function render() {
        if (!state.root) return;
        state.root.innerHTML = `
            <div class="vuln-view compliance-view">
                <div class="vuln-header">
                    <h2>📋 ${esc(t('compliance.title'))}</h2>
                    <p class="vuln-muted">${esc(t('compliance.subtitle'))}</p>
                </div>
                <p class="vuln-banner vuln-banner-info" role="note">${esc(t('compliance.notice'))}</p>
                ${renderTabs()}
                ${renderFramework()}
                <div id="compliance-plan-slot"></div>
                <div id="compliance-suppliers-slot"></div>
            </div>`;
        const slot = state.root.querySelector('#compliance-plan-slot');
        if (slot && Omnia.compliance.plan) Omnia.compliance.plan.mount(slot, reload);
        const suppliers = state.root.querySelector('#compliance-suppliers-slot');
        if (suppliers && Omnia.suppliers && Omnia.suppliers.mount) Omnia.suppliers.mount(suppliers, reload);
    }

    async function reload() {
        state.data = await Omnia.api.get('/api/compliance/evidence').catch(() => null);
        state.error = !state.data;
        render();
    }

    function select(id) {
        if (!FRAMEWORK_KEYS[id]) return;
        state.framework = id;
        render();
    }

    async function renderComplianceView(container) {
        state.root = container;
        state.data = null;
        state.error = false;
        render();
        await reload();
    }

    Omnia.compliance = Omnia.compliance || {};
    Omnia.compliance.select = select;
    Omnia.compliance.reload = reload;
    window.renderComplianceView = renderComplianceView;
})(window);
