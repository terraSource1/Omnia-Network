// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia IoT (session 15): the "Smart devices (IoT)" page, its own menu entry since session 4g
// (router.js 'dispositivi-smart' -> renderView); Inventario hardware only links to it.
// GET /api/iot/devices: every device the fixed rules recognised, with category, vendor/model/firmware,
// confidence, exposed services and vulnerability counts; sorted with already exploited (KEV) first.
// POST /api/iot/probe (Admin: recognise now). A row opens its detail (iot_device_detail.js); the
// Admin settings and the advice log mount below (iot_settings.js, iot_advice_log.js) and are never
// requested for other users. Device names and every probe string are attacker data: escaped.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const COLUMNS = ['iot.col.device', 'iot.col.category', 'iot.col.product', 'iot.col.confidence', 'iot.col.exposure', 'iot.col.vulns'];

    const state = { slot: null, data: null, error: false, showAll: false, selected: null, probing: false };

    const ui = () => Omnia.iot.ui;
    const esc = value => ui().esc(value);

    function devices() {
        const list = state.data && Array.isArray(state.data.devices) ? state.data.devices : [];
        return list.slice().sort(ui().riskOrder);
    }

    // By default: smart, medical, industrial and warehouse devices, and any device with an open
    // service or a known vulnerability
    const ALWAYS_SHOWN = ['medical', 'industrial', 'logistics'];
    function worthShowing(d) {
        const exposure = Array.isArray(d.exposure) ? d.exposure : [];
        return !!d.is_iot || ALWAYS_SHOWN.includes(d.category) || exposure.length > 0 || (Number(d.vulns && d.vulns.total) || 0) > 0;
    }

    function productCell(d) {
        const unknown = `<span class="vuln-muted">${esc(t('iot.unknown_value'))}</span>`;
        const name = [d.vendor, d.model].filter(v => typeof v === 'string' && v).join(' ');
        const firmware = d.firmware ? `<div class="vuln-muted">${esc(t('iot.firmware_short', { version: String(d.firmware) }))}</div>` : '';
        return `${name ? esc(name) : unknown}${firmware}`;
    }

    function row(d) {
        const mac = String(d.mac || '');
        const selected = state.selected === mac ? 'vuln-row-selected' : '';
        const kev = Number(d.vulns && d.vulns.kev) > 0 ? 'vuln-row-kev' : '';
        return `<tr class="${selected} ${kev}">
            <td><button type="button" class="vuln-link" data-on-click="Omnia.iot.devices.open" data-args="${esc(JSON.stringify([mac]))}">${esc(d.ip || mac || '—')}</button>
                <div class="vuln-muted"><code>${esc(mac)}</code></div></td>
            <td>${ui().categoryCell(d.category, d.medical_kind || d.kind)}</td>
            <td>${productCell(d)}</td>
            <td>${ui().confidenceBadge(d.confidence)}</td>
            <td>${ui().exposureBadges(d.exposure)}</td>
            <td>${ui().vulnSummary(d.vulns)}</td>
        </tr>`;
    }

    function summary(all) {
        const iot = all.filter(d => d.is_iot).length;
        const exposed = all.filter(d => (Array.isArray(d.exposure) ? d.exposure : []).some(id => Omnia.iot.labels.RISKY.includes(id))).length;
        const vulnerable = all.filter(d => (Number(d.vulns && d.vulns.total) || 0) > 0).length;
        return `<p class="vuln-muted">${esc(t('iot.summary', { iot, total: all.length, exposed, vulnerable }))}</p>`;
    }

    function tableHtml() {
        if (state.error) return `<p class="vuln-banner vuln-banner-warn" role="alert">${esc(t('iot.load_error'))}</p>`;
        if (!state.data) return `<p class="vuln-muted">${esc(t('loading'))}</p>`;
        const all = devices();
        if (!all.length) return `<p class="vuln-muted">${esc(t('iot.empty'))}</p>`;
        const shown = state.showAll ? all : all.filter(worthShowing);
        const head = COLUMNS.map(k => `<th scope="col">${esc(t(k))}</th>`).join('');
        const body = shown.length
            ? shown.map(row).join('')
            : `<tr><td colspan="${COLUMNS.length}" class="vuln-muted">${esc(t('iot.empty_filtered'))}</td></tr>`;
        return `${summary(all)}
            <div class="vuln-table-wrap"><table class="vuln-table iot-table"><thead><tr>${head}</tr></thead>
            <tbody>${body}</tbody></table></div>`;
    }

    function banner() {
        const d = state.data;
        if (!d || d.probes_enabled !== false) return '';
        return `<p class="vuln-banner vuln-banner-warn" role="status">${esc(t('iot.probes_off'))}</p>`;
    }

    function limits() {
        const items = ['iot.limit.no_cve', 'iot.limit.probable', 'iot.limit.no_update', 'iot.limit.no_passwords']
            .map(k => `<li>${esc(t(k))}</li>`).join('');
        return `<details class="iot-limits"><summary>${esc(t('iot.limits_title'))}</summary><ul>${items}</ul></details>`;
    }

    function toolbar() {
        const last = state.data ? state.data.last_probe_at : null;
        const probe = ui().isAdmin()
            ? `<button type="button" class="btn btn-primary" ${state.probing ? 'disabled' : ''} data-on-click="Omnia.iot.devices.probeNow">${esc(t('iot.probe_now'))}</button>`
            : '';
        return `<div class="iot-toolbar">
            <span class="vuln-muted">${esc(t('iot.last_probe', { when: ui().when(last) }))}</span>
            <label class="iot-check"><input type="checkbox" id="iot-show-all" ${state.showAll ? 'checked' : ''} data-on-change="Omnia.iot.devices.toggleAll" data-args="${esc(JSON.stringify(['$el']))}"> ${esc(t('iot.filter.show_all'))}</label>
            <span class="iot-toolbar-actions">
                ${probe}
                <button type="button" class="btn" data-on-click="Omnia.iot.devices.reload">${esc(t('iot.refresh'))}</button>
            </span>
        </div>`;
    }

    function headHtml() {
        return `${banner()}${toolbar()}`;
    }

    // Banner, toolbar and table only: the settings form below keeps what the Admin is typing
    function refresh() {
        const head = state.slot && state.slot.querySelector('#iot-head');
        if (head) head.innerHTML = headHtml();
        refreshTable();
    }

    // what belongs here, and where the production machines are (the OT page)
    function scopeHint() {
        const args = esc(JSON.stringify(['macchinari-ot', t('ot.title')]));
        return `<p class="iot-scope-hint">${esc(t('iot.scope_hint'))}
            <button type="button" class="vuln-link" data-on-click="loadView" data-args="${args}">${esc(t('iot.scope_link'))}</button></p>`;
    }

    function render() {
        if (!state.slot) return;
        state.slot.innerHTML = `
            <section class="workspace-panel iot-section" aria-labelledby="iot-section-title">
                <h2 id="iot-section-title">📡 ${esc(t('iot.title'))}</h2>
                ${scopeHint()}
                <p class="vuln-muted">${esc(t('iot.subtitle'))}</p>
                ${limits()}
                <div id="iot-head">${headHtml()}</div>
                <p class="vuln-muted">${esc(t('iot.filter.help'))}</p>
                <div id="iot-table" aria-live="polite">${tableHtml()}</div>
                <div id="iot-detail-slot" aria-live="polite"></div>
                <div id="iot-settings-slot"></div>
                <div id="iot-advice-slot"></div>
            </section>`;
        mountChildren();
    }

    function mountChildren() {
        const detail = state.slot.querySelector('#iot-detail-slot');
        if (detail && state.selected && Omnia.iot.detail) Omnia.iot.detail.mount(detail, state.selected);
        if (!ui().isAdmin()) return;
        const settings = state.slot.querySelector('#iot-settings-slot');
        if (settings && Omnia.iot.settings) Omnia.iot.settings.mount(settings, reload);
        const advice = state.slot.querySelector('#iot-advice-slot');
        if (advice && Omnia.iot.adviceLog) Omnia.iot.adviceLog.mount(advice);
    }

    function refreshTable() {
        const table = state.slot && state.slot.querySelector('#iot-table');
        if (table) table.innerHTML = tableHtml();
    }

    async function reload() {
        try {
            state.data = await Omnia.api.get('/api/iot/devices');
            state.error = !state.data;
        } catch (e) {
            console.debug('Smart devices not loaded', e);
            state.data = null;
            state.error = true;
        }
        refresh();
    }

    function toggleAll(box) {
        state.showAll = !!(box && box.checked);
        refreshTable();
    }

    function open(mac) {
        state.selected = String(mac || '');
        refreshTable();
        const detail = state.slot && state.slot.querySelector('#iot-detail-slot');
        if (!detail || !Omnia.iot.detail) return;
        Omnia.iot.detail.mount(detail, state.selected);
        if (typeof detail.scrollIntoView === 'function') detail.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }

    function close() {
        state.selected = null;
        refreshTable();
        const detail = state.slot && state.slot.querySelector('#iot-detail-slot');
        if (detail) detail.innerHTML = '';
    }

    async function probeNow() {
        if (!ui().isAdmin() || state.probing) return;
        state.probing = true;
        refresh();
        try {
            const res = await Omnia.api.post('/api/iot/probe', {}, { withStatus: true });
            if (res.ok) ui().toast(t('iot.probe_started'), 'info');
            else if (res.status === 409) ui().toast(t('iot.probe_running'), 'warning');
            else if (res.status !== 403) ui().toast(t('iot.probe_error'), 'error');
        } catch (e) {
            console.debug('Recognition not started', e);
            ui().toast(t('iot.probe_error'), 'error');
        }
        state.probing = false;
        refresh();
    }

    async function mount(slot) {
        state.slot = slot;
        state.data = null;
        state.error = false;
        state.selected = null;
        render();
        await reload();
    }

    /// The menu page: the section fills the view
    async function renderView(content) {
        if (!content) return;
        content.innerHTML = '<div class="iot-page"></div>';
        await mount(content.firstElementChild || content);
    }

    Omnia.iot = Omnia.iot || {};
    Omnia.iot.devices = { mount, renderView, reload, open, close, toggleAll, probeNow };
})(window);
