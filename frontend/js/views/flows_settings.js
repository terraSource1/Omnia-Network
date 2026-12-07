// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Monitoraggio Avanzato: flow collector settings (Admin), shown inside the traffic view.
// Two switches (NetFlow/IPFIX on 2055/udp, sFlow on 6343/udp) and the exporters allowed to send
// (one IP address per line). PUT /api/flows/settings opens or closes the listeners at once.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function() {
    Omnia.flows = Omnia.flows || {};
    const esc = (value) => escapeHTML(value);
    let saving = false;

    function isAdmin() {
        return typeof window.canDo === 'function' && window.canDo('admin');
    }

    function portOf(addr) {
        const text = String(addr || '');
        const at = text.lastIndexOf(':');
        return at >= 0 ? text.slice(at + 1) : text;
    }

    function settingsPanel(status) {
        const s = (status && status.settings) || {};
        const ports = (status && status.ports) || {};
        const exporters = Array.isArray(s.exporters) ? s.exporters.join('\n') : '';
        const max = Number(((status && status.caps) || {}).max_exporters) || 64;
        const envNote = status && status.env_allows === false
            ? `<p class="flows-note flows-warning">${esc(t('flows.settings.env_off'))}</p>`
            : '';
        if (!isAdmin()) {
            return `<p class="flows-note">${esc(t('flows.settings.admin_only'))}</p>`;
        }
        return `
            <details class="glass-panel flows-section flows-settings" ${s.netflow_enabled || s.sflow_enabled ? '' : 'open'}>
                <summary>${esc(t('flows.settings.title'))}</summary>
                <p class="flows-note">${esc(t('flows.settings.intro'))}</p>
                ${envNote}
                <label class="flows-switch">
                    <input type="checkbox" id="flows-netflow-enabled" ${s.netflow_enabled ? 'checked' : ''}>
                    <span>${esc(t('flows.settings.netflow', { port: portOf(ports.netflow) }))}</span>
                </label>
                <label class="flows-switch">
                    <input type="checkbox" id="flows-sflow-enabled" ${s.sflow_enabled ? 'checked' : ''}>
                    <span>${esc(t('flows.settings.sflow', { port: portOf(ports.sflow) }))}</span>
                </label>
                <label class="flows-exporters">
                    <span>${esc(t('flows.settings.exporters', { max: max }))}</span>
                    <textarea id="flows-exporters" rows="4" spellcheck="false" autocomplete="off" placeholder="192.0.2.1">${esc(exporters)}</textarea>
                </label>
                <p class="flows-note">${esc(t('flows.settings.exporters_hint'))}</p>
                <button type="button" class="btn primary" ${saving ? 'disabled' : ''} data-on-click="Omnia.flows.saveSettings">${esc(t('flows.settings.save'))}</button>
            </details>`;
    }

    function readForm() {
        const netflow = document.getElementById('flows-netflow-enabled');
        const sflow = document.getElementById('flows-sflow-enabled');
        const list = document.getElementById('flows-exporters');
        const exporters = String(list ? list.value : '')
            .split(/[\s,;]+/)
            .map(item => item.trim())
            .filter(Boolean);
        return { netflow_enabled: !!(netflow && netflow.checked), sflow_enabled: !!(sflow && sflow.checked), exporters };
    }

    async function saveSettings() {
        if (saving || !isAdmin()) return;
        const body = readForm();
        if ((body.netflow_enabled || body.sflow_enabled) && !body.exporters.length) {
            showToast(t('flows.settings.no_exporters'), 'warning', 5000);
        }
        saving = true;
        try {
            const status = await Omnia.api.put('/api/flows/settings', body);
            showToast(t('flows.settings.saved'), 'success');
            if (typeof Omnia.flows.applyStatus === 'function') Omnia.flows.applyStatus(status);
        } catch (e) {
            const code = e && e.code ? String(e.code) : '';
            const known = {
                invalid_body: 'flows.error.invalid_body',
                invalid_switch: 'flows.error.invalid_switch',
                invalid_exporter: 'flows.error.invalid_exporter',
                too_many_exporters: 'flows.error.too_many_exporters'
            };
            if (e && e.status !== 403) {
                showToast(t(Object.prototype.hasOwnProperty.call(known, code) ? known[code] : 'flows.error.save'), 'error', 5000);
            }
        }
        saving = false;
    }

    Object.assign(Omnia.flows, { settingsPanel, saveSettings });
})();
