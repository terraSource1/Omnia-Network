// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia IoT (session 15): detail of one recognised device, under the "Smart devices (IoT)" table.
// GET /api/iot/devices/:mac -> {device, evidence, findings, advice, threats}:
// - what the device says about itself (source, key, value): written by the device, so escaped and
//   shown as plain text only;
// - vulnerabilities with "confirmed" (the version matches) or "probably — check the version";
// - the suggested steps (fixed rules, Omnia.iot.ui.adviceFor), the advice already sent and the alerts;
// - for a device recognised as medical and already in the inventory: "Add biomedical card", which
//   opens the card of session 19b (Omnia.biomed.card.openNew) prefilled. Nothing is created here.
// - for an industrial device (session 19e): a label only, never isolated or restarted; inside an
//   industrial network it is proposed for the OT inventory, and an Admin adds it
//   (POST /api/iot/devices/:mac/ot-inventory).
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const EVIDENCE_COLUMNS = ['iot.evidence.source', 'iot.evidence.key', 'iot.evidence.value', 'iot.evidence.observed'];
    const FINDING_COLUMNS = ['vuln.col.cve', 'vuln.col.severity', 'iot.col.level', 'vuln.col.fixed', 'vuln.col.summary'];
    const ADVICE_COLUMNS = ['vuln.col.cve', 'iot.col.level', 'iot.col.sent_at', 'iot.col.result'];
    const THREAT_COLUMNS = ['iot.col.threat', 'vuln.col.severity', 'iot.col.created_at', 'iot.col.status'];
    // Network_Threats.status values (backend/src/threats.rs)
    const THREAT_STATUS = {
        active: 'iot.threat_status.active', isolated: 'iot.threat_status.isolated',
        resolved: 'iot.threat_status.resolved', dismissed: 'iot.threat_status.dismissed'
    };

    const ui = () => Omnia.iot.ui;
    const L = () => Omnia.iot.labels;
    const esc = value => ui().esc(value);
    const list = value => (Array.isArray(value) ? value : []);
    const text = value => (typeof value === 'string' ? value : '');

    // the device shown now: "Add biomedical card" reads it, so no device text goes into the markup
    let current = null;

    function table(columns, rows) {
        const head = columns.map(k => `<th scope="col">${esc(t(k))}</th>`).join('');
        return `<div class="vuln-table-wrap"><table class="vuln-table"><thead><tr>${head}</tr></thead><tbody>${rows}</tbody></table></div>`;
    }

    function facts(d) {
        const asset = Number(d.asset_id) > 0 ? t('iot.field.asset_registered', { id: Number(d.asset_id) }) : t('iot.field.asset_none');
        const plain = [
            ['iot.field.ip', d.ip], ['iot.field.mac', d.mac], ['iot.field.vendor', d.vendor], ['iot.field.model', d.model],
            ['iot.field.firmware', d.firmware], ['iot.field.first_seen', ui().when(d.first_seen)],
            ['iot.field.last_classified', ui().when(d.last_classified)], ['iot.field.asset', asset]
        ].map(([key, value]) => `<div><dt>${esc(t(key))}</dt><dd>${esc(value === null || value === undefined || value === '' ? t('iot.unknown_value') : value)}</dd></div>`).join('');
        return `<dl class="iot-facts">
            <div><dt>${esc(t('iot.field.category'))}</dt><dd>${ui().categoryCell(d.category, d.medical_kind || d.kind)}</dd></div>
            <div><dt>${esc(t('iot.field.confidence'))}</dt><dd>${ui().confidenceBadge(d.confidence)}</dd></div>
            <div><dt>${esc(t('iot.col.exposure'))}</dt><dd>${ui().exposureBadges(d.exposure)}</dd></div>
            ${plain}
        </dl>`;
    }

    // The biomedical card of session 19b, when that part is in this build
    function biomedCard() {
        const card = Omnia.biomed && Omnia.biomed.card;
        return card && typeof card.openNew === 'function' ? card : null;
    }

    // A device recognised as medical: its biomedical card is proposed, never created by Omnia.
    // The card belongs to a registered device, so an unregistered one gets the hint instead.
    function medicalSection(d) {
        if (d.category !== 'medical' || !biomedCard()) return '';
        const action = Number(d.asset_id) > 0
            ? `<button type="button" class="btn btn-primary" data-on-click="Omnia.iot.detail.addBiomedCard">${esc(t('iot.medical.add_card'))}</button>`
            : `<p class="vuln-muted">${esc(t('iot.medical.register_first'))}</p>`;
        return `<div class="iot-medical">
            <h4>🩺 ${esc(t('iot.medical.title'))}</h4>
            <p class="vuln-muted">${esc(t('iot.medical.note'))}</p>
            <p class="vuln-muted">${esc(t('iot.medical.firmware_note'))}</p>
            ${action}
        </div>`;
    }

    function addBiomedCard() {
        const d = current;
        const card = biomedCard();
        if (!d || !card || d.category !== 'medical' || !(Number(d.asset_id) > 0)) return;
        const name = [text(d.vendor), text(d.model)].filter(Boolean).join(' ');
        card.openNew({ hardware_id: Number(d.asset_id), name, vendor: text(d.vendor), model: text(d.model), firmware: text(d.firmware) });
    }

    // An industrial device: what Omnia does and does not do with it, and the OT inventory proposal.
    function industrialSection(d) {
        if (d.category !== 'industrial') return '';
        let action = '';
        if (d.ot_inventory === 'listed') action = `<p class="vuln-muted">${esc(t('iot.industrial.listed'))}</p>`;
        else if (d.ot_inventory === 'proposed') {
            action = ui().isAdmin()
                ? `<button type="button" class="btn btn-primary" data-on-click="Omnia.iot.detail.addToOtInventory">${esc(t('iot.industrial.add_ot'))}</button>`
                : `<p class="vuln-muted">${esc(t('iot.industrial.proposed'))}</p>`;
        }
        return `<div class="iot-medical">
            <h4>🏭 ${esc(t('iot.industrial.title'))}</h4>
            <p class="vuln-muted">${esc(t('iot.industrial.note'))}</p>
            ${action}
        </div>`;
    }

    async function addToOtInventory() {
        const d = current;
        if (!d || d.category !== 'industrial' || d.ot_inventory !== 'proposed') return;
        const { ok } = await Omnia.api.post(`/api/iot/devices/${encodeURIComponent(String(d.mac))}/ot-inventory`, {}, { withStatus: true }).catch(() => ({ ok: false }));
        ui().toast(t(ok ? 'iot.industrial.added' : 'iot.industrial.add_failed'), ok ? 'success' : 'error');
        const slot = document.querySelector('.iot-detail');
        if (ok && slot && slot.parentElement) mount(slot.parentElement, d.mac);
    }

    function evidenceSection(evidence) {
        const rows = evidence.map(e => `<tr>
            <td>${esc(ui().label(L().SOURCE, e.source))}</td>
            <td><code>${esc(e.key)}</code></td>
            <td class="iot-evidence-value">${esc(e.value)}</td>
            <td class="vuln-muted">${esc(ui().when(e.observed_at))}</td>
        </tr>`).join('');
        return `<h4>${esc(t('iot.detail.evidence', { n: evidence.length }))}</h4>
            <p class="vuln-muted">${esc(t('iot.evidence.help'))}</p>
            ${evidence.length ? table(EVIDENCE_COLUMNS, rows) : `<p class="vuln-muted">${esc(t('iot.evidence.empty'))}</p>`}`;
    }

    function findingsSection(findings) {
        const sorted = findings.slice().sort((a, b) => (b.kev ? 1 : 0) - (a.kev ? 1 : 0));
        const rows = sorted.map(f => `<tr class="${f.kev ? 'vuln-row-kev' : ''}">
            <td><code>${esc(f.cve_id)}</code>${f.kev ? ` <span class="vuln-kev" title="${esc(t('vuln.kev_help'))}">${esc(t('vuln.kev'))}</span>` : ''}</td>
            <td>${ui().severityBadge(f.severity)}</td>
            <td>${ui().levelBadge(f.level)}</td>
            <td>${f.fixed_version ? `<code>${esc(f.fixed_version)}</code>` : `<span class="vuln-muted">${esc(t('vuln.fixed_unknown'))}</span>`}</td>
            <td class="vuln-summary">${esc(f.summary || '')}</td>
        </tr>`).join('');
        return `<h4>${esc(t('iot.detail.findings', { n: findings.length }))}</h4>
            ${findings.length ? table(FINDING_COLUMNS, rows) : `<p class="vuln-muted">${esc(t('iot.findings.empty'))}</p>`}`;
    }

    function stepsSection(device, findings) {
        const steps = ui().adviceFor(device, findings).map(item => `<li>${esc(ui().adviceText(item))}</li>`).join('');
        return `<h4>${esc(t('iot.detail.steps'))}</h4>
            <ul class="iot-steps">${steps}</ul>
            <p class="vuln-muted">${esc(t('iot.steps.note'))}</p>`;
    }

    function adviceSection(advice) {
        const rows = advice.map(a => `<tr>
            <td><code>${esc(a.cve_id)}</code></td>
            <td>${ui().levelBadge(a.level)}</td>
            <td class="vuln-muted">${esc(ui().when(a.first_sent_at))}</td>
            <td>${esc(ui().label(L().RESULT, a.last_result))}</td>
        </tr>`).join('');
        return `<h4>${esc(t('iot.detail.advice', { n: advice.length }))}</h4>
            ${advice.length ? table(ADVICE_COLUMNS, rows) : `<p class="vuln-muted">${esc(t('iot.advice.empty'))}</p>`}`;
    }

    function threatTitle(type) {
        return Omnia.nav && typeof Omnia.nav.threatTitle === 'function' ? Omnia.nav.threatTitle(type) : String(type || '');
    }

    function threatsSection(threats) {
        const rows = threats.map(th => `<tr>
            <td>${esc(threatTitle(th.type))}</td>
            <td>${ui().severityBadge(th.severity)}</td>
            <td class="vuln-muted">${esc(ui().when(th.created_at))}</td>
            <td>${esc(ui().label(THREAT_STATUS, th.status))}</td>
        </tr>`).join('');
        return `<h4>${esc(t('iot.detail.threats', { n: threats.length }))}</h4>
            ${threats.length ? table(THREAT_COLUMNS, rows) : `<p class="vuln-muted">${esc(t('iot.threats.empty'))}</p>`}`;
    }

    function frame(inner) {
        return `<section class="settings-card iot-detail">
            <div class="iot-detail-head">
                ${inner.title}
                <button type="button" class="btn" data-on-click="Omnia.iot.devices.close">${esc(t('iot.detail.close'))}</button>
            </div>
            ${inner.body}
        </section>`;
    }

    async function mount(slot, mac) {
        current = null;
        slot.innerHTML = frame({ title: `<h3>${esc(t('iot.detail.loading'))}</h3>`, body: `<p>${esc(t('loading'))}</p>` });
        let data = null;
        try {
            data = await Omnia.api.get(`/api/iot/devices/${encodeURIComponent(String(mac))}`);
        } catch (e) {
            console.debug('Smart device detail not loaded', e);
        }
        if (!data || !data.device) {
            slot.innerHTML = frame({ title: `<h3>${esc(t('iot.detail.loading'))}</h3>`, body: `<p class="vuln-banner vuln-banner-warn" role="alert">${esc(t('iot.detail.error'))}</p>` });
            return;
        }
        const d = data.device;
        current = d;
        const findings = list(data.findings);
        const name = [d.vendor, d.model].filter(v => typeof v === 'string' && v).join(' ') || d.ip || d.mac || '';
        slot.innerHTML = frame({
            title: `<h3>${esc(t('iot.detail.title', { name: String(name) }))}</h3>`,
            body: `${facts(d)}
                ${medicalSection(d)}
                ${industrialSection(d)}
                ${findingsSection(findings)}
                ${stepsSection(d, findings)}
                ${adviceSection(list(data.advice))}
                ${threatsSection(list(data.threats))}
                ${evidenceSection(list(data.evidence))}`
        });
    }

    Omnia.iot = Omnia.iot || {};
    Omnia.iot.detail = { mount, addBiomedCard, addToOtInventory };
})(window);
