// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia IoT (session 15): the advice log under the "Smart devices (IoT)" section (Admin only).
// GET /api/iot/advice -> {sent: [{asset_kind, asset_id, asset_name, cve_id, level, first_sent_at,
// last_result}], pending: [{asset_kind, asset_id, asset_name, cve_id, severity, kev, level}]}:
// one row per device (smart device, PC or network device) and vulnerability. Asset names come
// from devices and PCs: escaped.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const SENT_COLUMNS = ['iot.col.asset', 'vuln.col.kind', 'vuln.col.cve', 'iot.col.level', 'iot.col.sent_at', 'iot.col.result'];
    const PENDING_COLUMNS = ['iot.col.asset', 'vuln.col.kind', 'vuln.col.cve', 'vuln.col.severity', 'iot.col.level'];
    // the log shows the most recent rows only; the server keeps every one
    const MAX_ROWS = 200;

    const state = { slot: null, data: null, error: false };

    const ui = () => Omnia.iot.ui;
    const L = () => Omnia.iot.labels;
    const esc = value => ui().esc(value);
    const list = value => (Array.isArray(value) ? value.slice(0, MAX_ROWS) : []);

    function assetCells(a) {
        return `<td>${esc(a.asset_name || '—')}</td><td>${esc(ui().label(L().KIND, a.asset_kind))}</td>`;
    }

    function sentRow(a) {
        return `<tr>${assetCells(a)}
            <td><code>${esc(a.cve_id)}</code></td>
            <td>${ui().levelBadge(a.level)}</td>
            <td class="vuln-muted">${esc(ui().when(a.first_sent_at))}</td>
            <td>${esc(ui().label(L().RESULT, a.last_result))}</td>
        </tr>`;
    }

    function pendingRow(a) {
        return `<tr class="${a.kev ? 'vuln-row-kev' : ''}">${assetCells(a)}
            <td><code>${esc(a.cve_id)}</code>${a.kev ? ` <span class="vuln-kev" title="${esc(t('vuln.kev_help'))}">${esc(t('vuln.kev'))}</span>` : ''}</td>
            <td>${ui().severityBadge(a.severity)}</td>
            <td>${ui().levelBadge(a.level)}</td>
        </tr>`;
    }

    function tableHtml(columns, rows, emptyKey) {
        if (!rows.length) return `<p class="vuln-muted">${esc(t(emptyKey))}</p>`;
        const head = columns.map(k => `<th scope="col">${esc(t(k))}</th>`).join('');
        return `<div class="vuln-table-wrap"><table class="vuln-table"><thead><tr>${head}</tr></thead><tbody>${rows.join('')}</tbody></table></div>`;
    }

    function render() {
        if (!state.slot) return;
        if (!ui().isAdmin()) {
            state.slot.innerHTML = '';
            return;
        }
        let body = `<p class="vuln-muted">${esc(t('loading'))}</p>`;
        if (state.error) body = `<p class="vuln-banner vuln-banner-warn" role="alert">${esc(t('iot.advice.load_error'))}</p>`;
        else if (state.data) {
            const pending = list(state.data.pending);
            const sent = list(state.data.sent);
            body = `<h4>${esc(t('iot.advice.pending_title', { n: pending.length }))}</h4>
                ${tableHtml(PENDING_COLUMNS, pending.map(pendingRow), 'iot.advice.pending_empty')}
                <h4>${esc(t('iot.advice.sent_title', { n: sent.length }))}</h4>
                ${tableHtml(SENT_COLUMNS, sent.map(sentRow), 'iot.advice.sent_empty')}`;
        }
        state.slot.innerHTML = `<details class="iot-advice-log">
            <summary>${esc(t('iot.advice.log_title'))}</summary>
            ${body}
        </details>`;
    }

    async function mount(slot) {
        state.slot = slot;
        state.data = null;
        state.error = false;
        render();
        if (!ui().isAdmin()) return;
        try {
            state.data = await Omnia.api.get('/api/iot/advice', { orNull: true });
            state.error = !state.data;
        } catch (e) {
            console.debug('Advice log not loaded', e);
            state.error = true;
        }
        render();
    }

    Omnia.iot = Omnia.iot || {};
    Omnia.iot.adviceLog = { mount };
})(window);
