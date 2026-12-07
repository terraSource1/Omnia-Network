// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Server history (session 20b-srv A): charts 24 h / 7 d / 1 y, the online state, the uptime of a
// month (per day, per month, outages, CSV) and the alert thresholds of one server.
//
//   Omnia.serverHistory.mount(container, source, id)
//     source: 'node' | 'agent' | 'ssh'; mounting the same server twice in the same container does
//     nothing (the server page re-renders its workspace on every poll).
//
// API: GET /api/servers/:source/:id/history?metric=a,b&range=, GET .../uptime?month=[&format=csv],
// GET/PUT/DELETE .../thresholds, PUT /api/servers/thresholds (the default for every server).
// Every number shown comes from the server: a chart without data says so, a day without any reading
// has no availability. Server values are escaped; writes are Admin only (the server checks too).
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function() {
    const RANGES = ['24h', '7d', '1y'];
    const RANGE_KEYS = { '24h': 'server_history.range.24h', '7d': 'server_history.range.7d', '1y': 'server_history.range.1y' };
    const MAX_MOUNTS = 4;
    const CHARTS = [
        { key: 'cpu', title: 'server_history.chart.cpu', metrics: ['cpu.percent'] },
        { key: 'mem', title: 'server_history.chart.mem', metrics: ['mem.percent'] },
        { key: 'disk', title: 'server_history.chart.disk', metrics: ['disk.percent'], mounts: true },
        { key: 'load', title: 'server_history.chart.load', metrics: ['load.1', 'load.5', 'load.15'] },
        { key: 'net', title: 'server_history.chart.net', metrics: ['net.rx_bps', 'net.tx_bps'] },
        { key: 'diskio', title: 'server_history.chart.diskio', metrics: ['disk.read_bps', 'disk.write_bps'] }
    ];
    const METRIC_KEYS = {
        'disk.percent': 'server_history.metric.disk_percent', 'load.1': 'server_history.metric.load_1', 'load.5': 'server_history.metric.load_5',
        'load.15': 'server_history.metric.load_15', 'net.rx_bps': 'server_history.metric.net_rx_bps', 'net.tx_bps': 'server_history.metric.net_tx_bps',
        'disk.read_bps': 'server_history.metric.disk_read_bps', 'disk.write_bps': 'server_history.metric.disk_write_bps'
    };
    const RULES = ['cpu', 'mem', 'disk'];
    const RULE_KEYS = { cpu: 'server_history.rule.cpu', mem: 'server_history.rule.mem', disk: 'server_history.rule.disk', offline: 'server_history.rule.offline' };
    const ruleLabel = (k) => (Object.prototype.hasOwnProperty.call(RULE_KEYS, k) ? t(RULE_KEYS[k]) : String(k));
    const ERROR_KEYS = {
        invalid_percent: 'server_history.error.invalid_percent', invalid_minutes: 'server_history.error.invalid_minutes',
        invalid_rule: 'server_history.error.invalid_rule', too_many: 'server_history.error.too_many'
    };
    const esc = (value) => escapeHTML(value);

    let state = null;

    function fresh(container, source, id) {
        return { el: container, source, id, range: '24h', month: '', history: null, uptime: null, thresholds: null, error: false, saving: false };
    }

    const base = () => '/api/servers/' + encodeURIComponent(state.source) + '/' + encodeURIComponent(state.id);
    // still on screen: another tab of the server page may have replaced the panel meanwhile
    const alive = (s) => s === state && !!s.el && s.el.isConnected !== false && !!s.el.querySelector('.server-history');

    // --- formatting ----------------------------------------------------------------------------

    function dateTime(ts) {
        if (!Number.isFinite(ts)) return '-';
        try {
            return new Date(ts * 1000).toLocaleString(window.currentLang || undefined);
        } catch (e) {
            return new Date(ts * 1000).toISOString().replace('T', ' ').slice(0, 19);
        }
    }

    function duration(secs) {
        const s = Math.max(0, Math.round(Number(secs) || 0));
        if (s >= 86400) return t('server_history.duration_days', { days: Math.floor(s / 86400), hours: Math.floor((s % 86400) / 3600) });
        if (s >= 3600) return t('server_history.duration_hours', { hours: Math.floor(s / 3600), minutes: Math.floor((s % 3600) / 60) });
        if (s >= 60) return t('server_history.duration_minutes', { minutes: Math.floor(s / 60) });
        return t('server_history.duration_seconds', { seconds: s });
    }

    function percent(value) {
        return Number.isFinite(value) ? Number(value).toFixed(value >= 99.9 && value < 100 ? 3 : 2) + ' %' : '-';
    }

    function metricLabel(metric) {
        const mount = /^disk\.(.+)\.percent$/.exec(metric);
        if (mount && metric !== 'disk.percent') return t('server_history.metric.mount', { mount: mount[1] });
        return Object.prototype.hasOwnProperty.call(METRIC_KEYS, metric) ? t(METRIC_KEYS[metric]) : metric;
    }

    // --- rendering -----------------------------------------------------------------------------

    function renderStatus() {
        const s = state.history && state.history.status;
        if (!s) return `<p class="server-history-muted">${t('server_history.never_seen')}</p>`;
        const cls = s.online ? 'server-history-badge-ok' : 'server-history-badge-bad';
        const interval = Number.isFinite(s.interval_secs) ? t('server_history.interval', { duration: duration(s.interval_secs) }) : '';
        return `<p class="server-history-status"><span class="server-history-badge ${cls}">${t(s.online ? 'server_history.online' : 'server_history.offline')}</span>
            ${t('server_history.last_seen', { time: esc(dateTime(s.last_seen)) })} ${esc(interval)}</p>`;
    }

    function chartGroups() {
        const available = (state.history && state.history.metrics) || [];
        return CHARTS.map(c => {
            let metrics = c.metrics.filter(m => available.includes(m));
            if (c.mounts) {
                const mounts = available.filter(m => /^disk\..+\.percent$/.test(m) && m !== 'disk.percent').slice(0, MAX_MOUNTS);
                if (mounts.length) metrics = mounts;
            }
            return { key: c.key, title: c.title, metrics };
        }).filter(c => c.metrics.length);
    }

    function legend(group) {
        if (group.metrics.length < 2) return '';
        return `<div class="server-history-legend">${group.metrics.map((m, i) => `<span class="server-history-swatch server-history-swatch-${Number(i)}"></span>${esc(metricLabel(m))}`).join(' ')}</div>`;
    }

    function renderCharts() {
        if (state.error) return `<p class="server-history-error">${t('server_history.load_error')}</p>`;
        if (!state.history) return `<p class="server-history-muted">${t('server_history.loading')}</p>`;
        const groups = chartGroups();
        if (!groups.length) return `<p class="server-history-muted">${t('server_history.no_data')}</p>`;
        return `<div class="server-history-charts">${groups.map(g => `
            <div class="server-history-chart">
                <h4>${t(g.title)}</h4>${legend(g)}
                <canvas class="server-history-canvas" data-chart="${esc(g.key)}"></canvas>
            </div>`).join('')}</div>`;
    }

    function renderUptime() {
        const u = state.uptime;
        if (!u) return `<p class="server-history-muted">${t('server_history.loading')}</p>`;
        const months = (u.months || []).map(m => `<option value="${esc(m.month)}" ${m.month === u.month ? 'selected' : ''}>${esc(m.month)}</option>`).join('');
        const monthRows = (u.months || []).map(m => `<tr><td>${esc(m.month)}</td><td>${esc(percent(m.availability))}</td><td>${esc(duration(m.offline_secs))}</td></tr>`).join('');
        const days = (u.days || []).filter(d => Number.isFinite(d.availability));
        const dayRows = days.map(d => `<tr class="${d.offline_secs > 0 ? 'server-history-row-bad' : ''}"><td>${esc(d.date)}</td><td>${esc(percent(d.availability))}</td><td>${esc(duration(d.offline_secs))}</td></tr>`).join('');
        const outages = (u.outages || []).map(o => `<li>${esc(dateTime(o.start))} - ${o.end ? esc(dateTime(o.end)) : t('server_history.still_offline')} (${esc(duration(o.secs))})</li>`).join('');
        return `
            <div class="server-history-toolbar">
                <label>${t('server_history.month')}<select data-on-change="Omnia.serverHistory.setMonth" data-args='["$value"]'>${months}</select></label>
                <span class="server-history-big">${esc(percent(u.availability))}</span>
                <button type="button" class="btn" data-on-click="Omnia.serverHistory.exportCsv">${t('server_history.export_csv')}</button>
            </div>
            <p class="server-history-muted">${t('server_history.uptime_note')}</p>
            ${days.length ? `<table class="server-history-table"><thead><tr><th>${t('server_history.col.day')}</th><th>${t('server_history.col.availability')}</th><th>${t('server_history.col.downtime')}</th></tr></thead><tbody>${dayRows}</tbody></table>`
        : `<p class="server-history-muted">${t('server_history.no_uptime')}</p>`}
            ${outages ? `<h4>${t('server_history.outages')}</h4><ul class="server-history-outages">${outages}</ul>` : ''}
            <h4>${t('server_history.by_month')}</h4>
            <table class="server-history-table"><thead><tr><th>${t('server_history.month')}</th><th>${t('server_history.col.availability')}</th><th>${t('server_history.col.downtime')}</th></tr></thead><tbody>${monthRows}</tbody></table>`;
    }

    function ruleRow(key, rule, admin) {
        const off = admin ? '' : 'disabled';
        return `<tr>
            <td><label class="server-history-check"><input type="checkbox" data-rule="${esc(key)}" data-field="enabled" ${rule.enabled ? 'checked' : ''} ${off}>${esc(ruleLabel(key))}</label></td>
            <td><input type="number" min="1" max="100" step="any" data-rule="${esc(key)}" data-field="percent" value="${esc(rule.percent)}" ${off}> %</td>
            <td><input type="number" min="0" max="${Number(state.thresholds.max_minutes) || 1440}" step="1" data-rule="${esc(key)}" data-field="minutes" value="${esc(rule.minutes)}" ${off}></td>
        </tr>`;
    }

    function renderThresholds() {
        const th = state.thresholds;
        if (!th) return `<p class="server-history-muted">${t('server_history.loading')}</p>`;
        const admin = typeof window.canDo === 'function' && window.canDo('admin');
        const cfg = th.thresholds;
        const firing = (th.firing || []).map(k => esc(ruleLabel(k))).join(', ');
        return `
            <p class="server-history-muted">${t(th.custom ? 'server_history.thresholds_custom' : 'server_history.thresholds_default')}</p>
            ${firing ? `<p class="server-history-error">${t('server_history.firing', { alerts: firing })}</p>` : ''}
            <table class="server-history-table server-history-rules">
                <thead><tr><th>${t('server_history.col.rule')}</th><th>${t('server_history.col.threshold')}</th><th>${t('server_history.col.minutes')}</th></tr></thead>
                <tbody>${RULES.map(k => ruleRow(k, cfg[k], admin)).join('')}</tbody>
            </table>
            <label class="server-history-check"><input type="checkbox" data-rule="offline" data-field="enabled" ${cfg.offline.enabled ? 'checked' : ''} ${admin ? '' : 'disabled'}>${t(RULE_KEYS.offline)}</label>
            <div class="server-history-actions" data-requires="admin">
                <button type="button" class="btn" data-on-click="Omnia.serverHistory.saveThresholds" data-args='["server"]' ${state.saving ? 'disabled' : ''}>${t('server_history.save_server')}</button>
                <button type="button" class="btn" data-on-click="Omnia.serverHistory.saveThresholds" data-args='["default"]' ${state.saving ? 'disabled' : ''}>${t('server_history.save_default')}</button>
                ${th.custom ? `<button type="button" class="btn" data-on-click="Omnia.serverHistory.useDefault">${t('server_history.use_default')}</button>` : ''}
            </div>`;
    }

    function render(first) {
        if (!first && !alive(state)) return;
        state.el.innerHTML = `
            <div class="server-history">
                <div class="server-history-head">
                    <h3>${t('server_history.title')}</h3>
                    <div class="server-history-ranges">${RANGES.map(r => `<button type="button" class="btn ${r === state.range ? 'server-history-active' : ''}" data-on-click="Omnia.serverHistory.setRange" data-args='["${esc(r)}"]'>${t(RANGE_KEYS[r])}</button>`).join('')}</div>
                </div>
                ${renderStatus()}
                ${renderCharts()}
                <section class="server-history-section"><h3>${t('server_history.uptime_title')}</h3>${renderUptime()}</section>
                <section class="server-history-section"><h3>${t('server_history.thresholds_title')}</h3>${renderThresholds()}</section>
            </div>`;
        drawCharts();
    }

    function drawCharts() {
        const h = state.history;
        if (!h || !window.Omnia.metricsChart) return;
        const byMetric = {};
        (h.series || []).forEach(s => { byMetric[s.metric] = s.points || []; });
        chartGroups().forEach(g => {
            const canvas = state.el.querySelector(`canvas[data-chart="${g.key}"]`);
            if (!canvas) return;
            const series = g.metrics.map(m => ({ points: byMetric[m] || [] }));
            Omnia.metricsChart.draw(canvas, series, { from: h.from, to: h.to, emptyText: t('server_history.no_data_range') });
        });
    }

    // --- loading -------------------------------------------------------------------------------

    async function loadHistory(s) {
        // the available metrics first, then their points in one request
        const first = await Omnia.api.get(base() + '/history?range=' + encodeURIComponent(s.range));
        const wanted = new Set();
        const available = first.metrics || [];
        CHARTS.forEach(c => c.metrics.forEach(m => { if (available.includes(m)) wanted.add(m); }));
        available.filter(m => /^disk\..+\.percent$/.test(m)).slice(0, MAX_MOUNTS + 1).forEach(m => wanted.add(m));
        const list = [...wanted].slice(0, 16);
        const full = list.length ? await Omnia.api.get(base() + '/history?range=' + encodeURIComponent(s.range) + '&metric=' + list.map(encodeURIComponent).join(',')) : first;
        if (alive(s)) s.history = full;
    }

    async function loadUptime(s) {
        const query = s.month ? '?month=' + encodeURIComponent(s.month) : '';
        const answer = await Omnia.api.get(base() + '/uptime' + query);
        if (alive(s)) s.uptime = answer;
    }

    async function loadThresholds(s) {
        const answer = await Omnia.api.get(base() + '/thresholds');
        if (alive(s)) s.thresholds = answer;
    }

    async function loadAll() {
        const s = state;
        const results = await Promise.allSettled([loadHistory(s), loadUptime(s), loadThresholds(s)]);
        if (!alive(s)) return;
        s.error = results[0].status === 'rejected';
        render();
    }

    // --- actions -------------------------------------------------------------------------------

    function mount(container, source, id) {
        if (!container || !source || id === undefined || id === null) return;
        const key = source + ':' + id;
        if (container.dataset.serverHistory === key && container.querySelector('.server-history') && state && state.el === container) return;
        container.dataset.serverHistory = key;
        state = fresh(container, source, String(id));
        render(true);
        loadAll();
    }

    async function setRange(range) {
        if (!state || !RANGES.includes(range) || range === state.range) return;
        const s = state;
        s.range = range;
        s.history = null;
        render();
        try {
            await loadHistory(s);
            s.error = false;
        } catch (e) {
            s.error = true;
        }
        if (alive(s)) render();
    }

    async function setMonth(month) {
        if (!state || !/^\d{4}-\d{2}$/.test(String(month))) return;
        const s = state;
        s.month = String(month);
        try {
            await loadUptime(s);
        } catch (e) {
            window.showToast && window.showToast(t('server_history.load_error'), 'error');
        }
        if (alive(s)) render();
    }

    async function exportCsv() {
        if (!state || !state.uptime) return;
        const month = state.uptime.month;
        try {
            const response = await Omnia.api.raw(base() + '/uptime?month=' + encodeURIComponent(month) + '&format=csv');
            if (!response.ok) throw new Error('http_' + response.status);
            const url = URL.createObjectURL(await response.blob());
            const link = document.createElement('a');
            link.href = url;
            link.download = 'uptime-' + state.source + '-' + String(state.id).replace(/[^A-Za-z0-9_-]/g, '_') + '-' + month + '.csv';
            document.body.appendChild(link);
            link.click();
            link.remove();
            setTimeout(() => URL.revokeObjectURL(url), 1000);
        } catch (e) {
            window.showToast && window.showToast(t('server_history.export_error'), 'error');
        }
    }

    function readForm() {
        const value = (rule, field) => state.el.querySelector(`[data-rule="${rule}"][data-field="${field}"]`);
        const out = {};
        RULES.forEach(k => {
            out[k] = { enabled: !!value(k, 'enabled').checked, percent: Number(value(k, 'percent').value), minutes: Number(value(k, 'minutes').value) };
        });
        out.offline = { enabled: !!value('offline', 'enabled').checked };
        return out;
    }

    function errorText(err) {
        const code = err && (err.code || (err.body && err.body.code));
        return Object.prototype.hasOwnProperty.call(ERROR_KEYS, code) ? t(ERROR_KEYS[code]) : t('server_history.save_error');
    }

    async function saveThresholds(scope) {
        if (!state || !state.thresholds || state.saving) return;
        const s = state;
        const body = readForm();
        s.saving = true;
        try {
            await Omnia.api.put(scope === 'default' ? '/api/servers/thresholds' : base() + '/thresholds', body);
            window.showToast && window.showToast(t(scope === 'default' ? 'server_history.saved_default' : 'server_history.saved_server'), 'success');
            await loadThresholds(s);
        } catch (e) {
            window.showToast && window.showToast(errorText(e), 'error');
        }
        s.saving = false;
        if (alive(s)) render();
    }

    async function useDefault() {
        if (!state) return;
        const s = state;
        try {
            await Omnia.api.delete(base() + '/thresholds');
            window.showToast && window.showToast(t('server_history.saved_default_used'), 'success');
            await loadThresholds(s);
        } catch (e) {
            window.showToast && window.showToast(errorText(e), 'error');
        }
        if (alive(s)) render();
    }

    Omnia.serverHistory = { mount, setRange, setMonth, exportCsv, saveThresholds, useDefault };
})();
