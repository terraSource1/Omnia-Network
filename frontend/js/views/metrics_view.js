// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Monitoring: view "Metrics" (route "metriche"): free charts, triggers, service checks.
// Charts tab: pick any stored target + metric + range (GET /api/metrics/targets, /list, /series)
// and overlay up to MAX_SERIES lines, drawn by views/metrics_chart.js. The other tabs are
// views/metrics_triggers.js (Omnia.metricsTriggers) and views/metrics_checks.js (Omnia.metricsChecks).
// Targets and metric names come from the server and are always escaped.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function() {
    const TAB_KEYS = { charts: 'metrics.tab.charts', triggers: 'metrics.tab.triggers', checks: 'metrics.tab.checks' };
    const TABS = Object.keys(TAB_KEYS);
    const RANGES = [
        { id: '1h', secs: 3600, key: 'metrics.range.1h' },
        { id: '6h', secs: 6 * 3600, key: 'metrics.range.6h' },
        { id: '24h', secs: 86400, key: 'metrics.range.24h' },
        { id: '7d', secs: 7 * 86400, key: 'metrics.range.7d' },
        { id: '30d', secs: 30 * 86400, key: 'metrics.range.30d' },
        { id: '365d', secs: 365 * 86400, key: 'metrics.range.365d' }
    ];
    const MAX_SERIES = 8;
    const POINTS = 300;

    const esc = (value) => escapeHTML(value);

    const state = {
        root: null,
        tab: 'charts',
        targets: [],
        targetsState: 'loading', // loading | ok | error
        target: '',
        metrics: [],
        metric: '',
        range: '6h',
        series: [], // { target, metric, points, error }
        seq: 0
    };

    function rangeSecs() {
        const found = RANGES.find(r => r.id === state.range);
        return found ? found.secs : 6 * 3600;
    }

    // --- rendering -----------------------------------------------------------------------------

    function renderTabs() {
        return `<div class="metrics-tabs" role="tablist">${TABS.map(tab => `
            <button type="button" role="tab" class="btn metrics-tab" aria-selected="${state.tab === tab}"
                data-on-click="Omnia.metricsView.showTab" data-args='["${tab}"]'>${t(TAB_KEYS[tab])}</button>`).join('')}
        </div>`;
    }

    function options(items, selected, placeholder) {
        const first = `<option value="">${esc(placeholder)}</option>`;
        return first + items.map(v => `<option value="${esc(v)}" ${v === selected ? 'selected' : ''}>${esc(v)}</option>`).join('');
    }

    function renderPicker() {
        if (state.targetsState === 'loading') return `<p class="metrics-muted">${t('metrics.loading')}</p>`;
        if (state.targetsState === 'error') {
            return `<p class="metrics-error">${t('metrics.error.load')} <button type="button" class="btn" data-on-click="Omnia.metricsView.reload">${t('metrics.retry')}</button></p>`;
        }
        if (state.targets.length === 0) return `<p class="metrics-muted">${t('metrics.empty_targets')}</p>`;
        const targets = state.targets.map(x => x.target);
        const ranges = RANGES.map(r => `<option value="${r.id}" ${r.id === state.range ? 'selected' : ''}>${t(r.key)}</option>`).join('');
        const canAdd = state.target && state.metric && state.series.length < MAX_SERIES;
        return `
            <div class="metrics-picker">
                <label>${t('metrics.target')}
                    <select data-on-change="Omnia.metricsView.pickTarget" data-args='["$value"]'>${options(targets, state.target, t('metrics.choose_target'))}</select>
                </label>
                <label>${t('metrics.metric')}
                    <select data-on-change="Omnia.metricsView.pickMetric" data-args='["$value"]' ${state.target ? '' : 'disabled'}>${options(state.metrics, state.metric, t('metrics.choose_metric'))}</select>
                </label>
                <button type="button" class="btn primary" ${canAdd ? '' : 'disabled'} data-on-click="Omnia.metricsView.addSeries">${t('metrics.add_series')}</button>
                <label>${t('metrics.range_label')}
                    <select data-on-change="Omnia.metricsView.setRange" data-args='["$value"]'>${ranges}</select>
                </label>
                <button type="button" class="btn" data-on-click="Omnia.metricsView.refresh">${t('metrics.refresh')}</button>
            </div>`;
    }

    function renderLegend() {
        if (state.series.length === 0) return `<p class="metrics-muted">${t('metrics.no_series')}</p>`;
        return `<ul class="metrics-legend">${state.series.map((s, i) => {
            const last = s.points.length ? Omnia.metricsChart.formatValue(s.points[s.points.length - 1][1]) : '-';
            return `<li>
                <span class="metrics-swatch metrics-swatch-${i}" aria-hidden="true"></span>
                <span class="metrics-legend-name">${esc(s.target)} · ${esc(s.metric)}</span>
                <span class="metrics-legend-last">${s.error ? esc(t('metrics.error.series')) : t('metrics.last_value', { value: esc(last) })}</span>
                <button type="button" class="btn metrics-remove" aria-label="${esc(t('metrics.remove_series'))}" data-on-click="Omnia.metricsView.removeSeries" data-args='[${i}]'>✕</button>
            </li>`;
        }).join('')}</ul>`;
    }

    function renderCharts() {
        return `
            ${renderPicker()}
            <div class="metrics-chart-box"><canvas class="metrics-canvas" role="img" aria-label="${esc(t('metrics.chart_label'))}"></canvas></div>
            ${renderLegend()}`;
    }

    function drawChart() {
        if (!state.root || state.tab !== 'charts') return;
        const canvas = state.root.querySelector('.metrics-canvas');
        if (!canvas) return;
        const now = Date.now() / 1000;
        Omnia.metricsChart.draw(canvas, state.series, { from: now - rangeSecs(), to: now, emptyText: t('metrics.no_data') });
    }

    function render() {
        if (!state.root || !state.root.isConnected) return;
        const admin = typeof window.canDo === 'function' && window.canDo('admin');
        state.root.innerHTML = `
            <section class="glass-panel metrics-view">
                <header class="metrics-header">
                    <h2>${t('metrics.title')}</h2>
                    <p class="metrics-muted">${t('metrics.subtitle')}</p>
                </header>
                ${renderTabs()}
                <div class="metrics-tab-body">${state.tab === 'charts' ? renderCharts() : ''}</div>
            </section>`;
        const body = state.root.querySelector('.metrics-tab-body');
        if (state.tab === 'triggers' && Omnia.metricsTriggers) Omnia.metricsTriggers.render(body, { admin, targets: state.targets });
        else if (state.tab === 'checks' && Omnia.metricsChecks) Omnia.metricsChecks.render(body, { admin });
        else drawChart();
    }

    // --- data ----------------------------------------------------------------------------------

    async function loadTargets() {
        state.targetsState = 'loading';
        render();
        try {
            const data = await Omnia.api.get('/api/metrics/targets');
            state.targets = Array.isArray(data && data.targets) ? data.targets.filter(x => x && typeof x.target === 'string') : [];
            state.targetsState = 'ok';
        } catch (e) {
            console.debug('Metrics: loading targets failed', e);
            state.targetsState = 'error';
        }
        render();
    }

    async function metricsOf(target) {
        try {
            const data = await Omnia.api.get('/api/metrics/list?target=' + encodeURIComponent(target));
            return Array.isArray(data && data.metrics) ? data.metrics.filter(m => typeof m === 'string') : [];
        } catch (e) {
            console.debug('Metrics: loading the metric list failed', e);
            return [];
        }
    }

    async function fetchSeries(target, metric) {
        const to = Math.floor(Date.now() / 1000);
        const from = to - rangeSecs();
        const query = '?target=' + encodeURIComponent(target) + '&metric=' + encodeURIComponent(metric) + '&from=' + from + '&to=' + to + '&points=' + POINTS;
        try {
            const data = await Omnia.api.get('/api/metrics/series' + query);
            const points = Array.isArray(data && data.points) ? data.points.filter(p => Array.isArray(p) && p.length >= 2).map(p => p.map(Number)) : [];
            return { target, metric, points, error: false };
        } catch (e) {
            console.debug('Metrics: loading a series failed', e);
            return { target, metric, points: [], error: true };
        }
    }

    // --- actions -------------------------------------------------------------------------------

    function showTab(tab) {
        if (!TABS.includes(tab)) return;
        state.tab = tab;
        render();
    }

    async function pickTarget(target) {
        const known = state.targets.some(x => x.target === target);
        state.target = known ? target : '';
        state.metric = '';
        state.metrics = [];
        render();
        if (!state.target) return;
        const seq = ++state.seq;
        const metrics = await metricsOf(state.target);
        if (seq !== state.seq) return;
        state.metrics = metrics;
        render();
    }

    function pickMetric(metric) {
        state.metric = state.metrics.includes(metric) ? metric : '';
        render();
    }

    async function addSeries() {
        if (!state.target || !state.metric || state.series.length >= MAX_SERIES) return;
        if (state.series.some(s => s.target === state.target && s.metric === state.metric)) return;
        const added = await fetchSeries(state.target, state.metric);
        state.series = [...state.series, added].slice(0, MAX_SERIES);
        render();
    }

    function removeSeries(index) {
        const i = Number(index);
        if (!Number.isInteger(i)) return;
        state.series = state.series.filter((_, n) => n !== i);
        render();
    }

    async function refresh() {
        const seq = ++state.seq;
        const next = await Promise.all(state.series.map(s => fetchSeries(s.target, s.metric)));
        if (seq !== state.seq) return;
        state.series = next;
        render();
    }

    function setRange(range) {
        if (!RANGES.some(r => r.id === range)) return;
        state.range = range;
        refresh();
    }

    // A chart opened from elsewhere (a service check, a trigger): its series on the charts tab
    async function openSeries(target, metric) {
        if (typeof target !== 'string' || typeof metric !== 'string') return;
        state.tab = 'charts';
        state.target = target;
        state.metrics = await metricsOf(target);
        state.metric = state.metrics.includes(metric) ? metric : '';
        if (state.metric && !state.series.some(s => s.target === target && s.metric === metric)) {
            state.series = [...state.series, await fetchSeries(target, metric)].slice(0, MAX_SERIES);
        }
        render();
    }

    async function renderMetricsView(container) {
        state.root = container;
        state.tab = 'charts';
        state.series = [];
        state.target = '';
        state.metric = '';
        state.metrics = [];
        await loadTargets();
    }

    Omnia.metricsView = { showTab, pickTarget, pickMetric, addSeries, removeSeries, refresh, setRange, openSeries, reload: loadTargets, render, renderView: renderMetricsView };
})();
