// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Monitoraggio Avanzato: traffic view ("Traffico di rete")
// Who talks to whom from the NetFlow/IPFIX/sFlow the switches, routers and firewalls send
// (GET /api/flows/status, /summary, /history, /threat-hits). Omnia only receives: it never
// changes the devices. Every value comes from the network: always escaped.
// The Admin settings panel lives in flows_settings.js (Omnia.flows.settingsPanel).
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function() {
    Omnia.flows = Omnia.flows || {};
    const MINUTE_CHOICES = [5, 15, 30, 60];
    const HISTORY_CHOICES = [24, 72, 168];
    const PROTOCOLS = { 1: 'ICMP', 6: 'TCP', 17: 'UDP', 58: 'ICMPv6', 132: 'SCTP' };

    const state = {
        root: null,
        status: null,
        overview: null,
        history: null,
        hits: [],
        minutes: 15,
        hours: 24,
        error: false,
        loading: false,
        seq: 0
    };

    const esc = (value) => escapeHTML(value);

    function formatBytes(value) {
        const n = Number(value) || 0;
        const units = ['B', 'KB', 'MB', 'GB', 'TB'];
        let v = n;
        let i = 0;
        while (v >= 1024 && i < units.length - 1) {
            v /= 1024;
            i++;
        }
        return (i === 0 ? String(Math.round(v)) : v.toFixed(1)) + ' ' + units[i];
    }

    function formatCount(value) {
        const n = Number(value) || 0;
        try {
            return n.toLocaleString(window.currentLang || 'it');
        } catch (e) {
            return String(n);
        }
    }

    function formatTime(unixSeconds) {
        const n = Number(unixSeconds);
        if (!Number.isFinite(n) || n <= 0) return '';
        const date = new Date(n * 1000);
        try {
            return date.toLocaleString(window.currentLang || 'it');
        } catch (e) {
            return date.toLocaleString();
        }
    }

    function protoName(proto) {
        return PROTOCOLS[Number(proto)] || String(Number(proto) || 0);
    }

    function otName(proto, port) {
        const p = Number(port);
        const tcp = Number(proto) === 6;
        if (tcp && p === 502) return 'Modbus/TCP';
        if (tcp && p === 102) return 'Siemens S7';
        if (tcp && p === 4840) return 'OPC UA';
        if (p === 44818 || (Number(proto) === 17 && p === 2222)) return 'EtherNet/IP';
        return '';
    }

    // --- rendering -----------------------------------------------------------------------------

    function renderListenerState(kind) {
        const status = state.status || {};
        const listener = ((status.listeners || {})[kind]) || {};
        const enabled = !!((status.settings || {})[kind + '_enabled']);
        const stats = ((status.stats || {})[kind]) || {};
        let label;
        let cls;
        if (!status.env_allows) {
            label = t('flows.state.env_off');
            cls = 'off';
        } else if (listener.listening) {
            label = t('flows.state.listening', { addr: listener.addr || '' });
            cls = 'on';
        } else if (enabled && listener.error) {
            label = t('flows.state.bind_error', { error: listener.error });
            cls = 'error';
        } else {
            label = t('flows.state.disabled');
            cls = 'off';
        }
        return `
            <div class="flows-listener">
                <div class="flows-listener-head">
                    <strong>${esc(kind === 'sflow' ? t('flows.listener.sflow') : t('flows.listener.netflow'))}</strong>
                    <span class="flows-badge flows-badge-${esc(cls)}">${esc(label)}</span>
                </div>
                <div class="flows-listener-stats">
                    <span>${esc(t('flows.stats.datagrams', { n: formatCount(stats.datagrams) }))}</span>
                    <span>${esc(t('flows.stats.flows', { n: formatCount(stats.flows) }))}</span>
                    <span>${esc(t('flows.stats.unlisted', { n: formatCount(stats.unlisted) }))}</span>
                    <span>${esc(t('flows.stats.decode_errors', { n: formatCount(stats.decode_errors) }))}</span>
                </div>
            </div>`;
    }

    function renderTotals() {
        const o = state.overview || {};
        const total = o.total || {};
        const overflow = o.overflow || {};
        const overflowNote = Number(overflow.flows) > 0
            ? `<p class="flows-note">${esc(t('flows.overflow', { n: formatCount(overflow.flows) }))}</p>`
            : '';
        return `
            <div class="flows-totals">
                <div class="flows-total"><span>${esc(t('flows.total.bytes'))}</span><strong>${esc(formatBytes(total.bytes))}</strong></div>
                <div class="flows-total"><span>${esc(t('flows.total.packets'))}</span><strong>${esc(formatCount(total.packets))}</strong></div>
                <div class="flows-total"><span>${esc(t('flows.total.flows'))}</span><strong>${esc(formatCount(total.flows))}</strong></div>
            </div>
            ${overflowNote}`;
    }

    function table(headers, rows, emptyKey) {
        if (!rows.length) return `<p class="flows-empty">${esc(t(emptyKey))}</p>`;
        return `
            <div class="flows-table-wrap">
                <table class="flows-table">
                    <thead><tr>${headers.map(h => `<th>${esc(h)}</th>`).join('')}</tr></thead>
                    <tbody>${rows.join('')}</tbody>
                </table>
            </div>`;
    }

    function renderTalkers() {
        const list = Array.isArray((state.overview || {}).talkers) ? state.overview.talkers : [];
        const rows = list.map(item => `
            <tr>
                <td class="flows-ip">${esc(item.ip)}</td>
                <td>${esc(formatBytes(item.sent))}</td>
                <td>${esc(formatBytes(item.received))}</td>
                <td>${esc(formatCount(item.flows))}</td>
            </tr>`);
        return table([t('flows.column.address'), t('flows.column.sent'), t('flows.column.received'), t('flows.column.flows')], rows, 'flows.empty.talkers');
    }

    function renderPairs() {
        const list = Array.isArray((state.overview || {}).pairs) ? state.overview.pairs : [];
        const rows = list.map(item => `
            <tr>
                <td class="flows-ip">${esc(item.src)}</td>
                <td class="flows-ip">${esc(item.dst)}</td>
                <td>${esc(formatBytes(item.bytes))}</td>
                <td>${esc(formatCount(item.packets))}</td>
                <td>${esc(formatCount(item.flows))}</td>
            </tr>`);
        return table([t('flows.column.source'), t('flows.column.destination'), t('flows.column.bytes'), t('flows.column.packets'), t('flows.column.flows')], rows, 'flows.empty.pairs');
    }

    function renderPorts() {
        const list = Array.isArray((state.overview || {}).ports) ? state.overview.ports : [];
        const rows = list.map(item => {
            const ot = otName(item.proto, item.port);
            const otBadge = ot ? `<span class="flows-badge flows-badge-ot">${esc(ot)}</span>` : '';
            return `
            <tr>
                <td>${esc(protoName(item.proto))} ${esc(Number(item.port) || 0)} ${otBadge}</td>
                <td>${esc(formatBytes(item.bytes))}</td>
                <td>${esc(formatCount(item.packets))}</td>
                <td>${esc(formatCount(item.flows))}</td>
            </tr>`;
        });
        return table([t('flows.column.port'), t('flows.column.bytes'), t('flows.column.packets'), t('flows.column.flows')], rows, 'flows.empty.ports');
    }

    function renderHits() {
        const rows = state.hits.map(hit => `
            <tr>
                <td>${esc(formatTime(hit.ts))}</td>
                <td class="flows-ip">${esc(hit.local)}</td>
                <td class="flows-ip flows-danger">${esc(hit.remote)}</td>
                <td>${esc(hit.feed)} · ${esc(hit.threat)}</td>
                <td>${esc(formatBytes(hit.bytes))}</td>
            </tr>`);
        return `
            <p class="flows-note">${esc(t('flows.hits.note'))}</p>
            ${table([t('flows.column.time'), t('flows.column.local'), t('flows.column.remote'), t('flows.column.feed'), t('flows.column.bytes')], rows, 'flows.empty.hits')}`;
    }

    function renderHistory() {
        const pairs = Array.isArray((state.history || {}).pairs) ? state.history.pairs : [];
        const rows = pairs.map(item => `
            <tr>
                <td>${esc(formatTime(item.hour_ts))}</td>
                <td class="flows-ip">${esc(item.src)}</td>
                <td class="flows-ip">${esc(item.dst)}</td>
                <td>${esc(formatBytes(item.bytes))}</td>
                <td>${esc(formatCount(item.flows))}</td>
            </tr>`);
        const options = HISTORY_CHOICES.map(h =>
            `<option value="${esc(h)}" ${state.hours === h ? 'selected' : ''}>${esc(t('flows.history.hours', { n: h }))}</option>`
        ).join('');
        return `
            <div class="flows-section-tools">
                <select aria-label="${esc(t('flows.history.range'))}" data-on-change="Omnia.flows.setHours" data-args='["$value"]'>${options}</select>
            </div>
            ${table([t('flows.column.hour'), t('flows.column.source'), t('flows.column.destination'), t('flows.column.bytes'), t('flows.column.flows')], rows, 'flows.empty.history')}`;
    }

    function section(titleKey, body) {
        return `
            <section class="glass-panel flows-section">
                <h3>${esc(t(titleKey))}</h3>
                ${body}
            </section>`;
    }

    function renderBody() {
        if (state.error) {
            return `<div class="flows-state" role="alert">
                <p>${esc(t('flows.error.load'))}</p>
                <button type="button" class="btn" data-on-click="Omnia.flows.reload">${esc(t('flows.retry'))}</button>
            </div>`;
        }
        if (!state.status) return `<div class="flows-state">${esc(t('loading'))}</div>`;
        const minuteOptions = MINUTE_CHOICES.map(m =>
            `<option value="${esc(m)}" ${state.minutes === m ? 'selected' : ''}>${esc(t('flows.minutes', { n: m }))}</option>`
        ).join('');
        const settings = typeof Omnia.flows.settingsPanel === 'function' ? Omnia.flows.settingsPanel(state.status) : '';
        return `
            <div class="flows-listeners">${renderListenerState('netflow')}${renderListenerState('sflow')}</div>
            ${settings}
            <div class="flows-toolbar">
                <label>${esc(t('flows.range'))}
                    <select data-on-change="Omnia.flows.setMinutes" data-args='["$value"]'>${minuteOptions}</select>
                </label>
                <button type="button" class="btn" ${state.loading ? 'disabled' : ''} data-on-click="Omnia.flows.reload">${esc(t('flows.refresh'))}</button>
            </div>
            ${renderTotals()}
            ${section('flows.section.hits', renderHits())}
            <div class="flows-grid">
                ${section('flows.section.talkers', renderTalkers())}
                ${section('flows.section.ports', renderPorts())}
            </div>
            ${section('flows.section.pairs', renderPairs())}
            ${section('flows.section.history', renderHistory())}`;
    }

    function render() {
        const root = state.root;
        if (!root || !root.isConnected) return;
        root.innerHTML = `
            <div class="flows-view">
                <div class="flows-header">
                    <h2>${esc(t('flows.title'))}</h2>
                    <p class="flows-subtitle">${esc(t('flows.subtitle'))}</p>
                </div>
                ${renderBody()}
            </div>`;
    }

    // --- data ----------------------------------------------------------------------------------

    async function reload() {
        const seq = ++state.seq;
        state.loading = true;
        state.error = false;
        render();
        try {
            const [status, overview, history, hits] = await Promise.all([
                Omnia.api.get('/api/flows/status'),
                Omnia.api.get('/api/flows/summary?minutes=' + encodeURIComponent(state.minutes)),
                Omnia.api.get('/api/flows/history?hours=' + encodeURIComponent(state.hours)),
                Omnia.api.get('/api/flows/threat-hits')
            ]);
            if (seq !== state.seq) return;
            state.status = status || {};
            state.overview = overview || {};
            state.history = history || {};
            state.hits = Array.isArray((hits || {}).hits) ? hits.hits : [];
        } catch (e) {
            if (seq !== state.seq) return;
            console.error('Flows: loading failed', e);
            state.error = true;
        }
        state.loading = false;
        render();
    }

    function setMinutes(value) {
        const n = Number(value);
        if (!MINUTE_CHOICES.includes(n)) return;
        state.minutes = n;
        reload();
    }

    function setHours(value) {
        const n = Number(value);
        if (!HISTORY_CHOICES.includes(n)) return;
        state.hours = n;
        reload();
    }

    // flows_settings.js hands back the status the server answered after a save
    function applyStatus(status) {
        if (status && typeof status === 'object') state.status = status;
        render();
    }

    async function renderFlowsView(container) {
        state.root = container;
        state.status = null;
        state.error = false;
        render();
        await reload();
    }

    Object.assign(Omnia.flows, { reload, setMinutes, setHours, applyStatus, formatBytes });
    window.renderFlowsView = renderFlowsView;
})();
