// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Monitoring: "Service checks" tab of the Metrics view (views/metrics_view.js).
// Lists the checks (GET /api/service-checks) with their last result, and lets an Admin add, edit,
// run now and delete them (POST /api/service-checks, PUT/DELETE /api/service-checks/:id,
// POST /api/service-checks/:id/run). Kinds: HTTP, HTTPS, TCP port, TLS certificate expiry.
// Results are metrics of the target `check:<id>`: "chart" opens them on the charts tab and a
// trigger on them raises the alerts. Names and hosts are escaped.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function() {
    const KIND_KEYS = { http: 'checks.kind.http', https: 'checks.kind.https', tcp: 'checks.kind.tcp', tls: 'checks.kind.tls' };
    const KINDS = Object.keys(KIND_KEYS);
    const HTTP_KINDS = ['http', 'https'];
    const DEFAULT_PORT = { http: 80, https: 443, tcp: '', tls: 443 };
    const FIELDS = ['name', 'kind', 'host', 'port', 'path', 'keyword', 'expect_status', 'interval_minutes'];
    const ERROR_KEYS = {
        dns_failed: 'checks.error.dns_failed', target_not_allowed: 'checks.error.target_not_allowed', timeout: 'checks.error.timeout',
        connect_failed: 'checks.error.connect_failed', unexpected_status: 'checks.error.unexpected_status',
        keyword_missing: 'checks.error.keyword_missing', tls_failed: 'checks.error.tls_failed',
        certificate_unreadable: 'checks.error.certificate_unreadable', certificate_expired: 'checks.error.certificate_expired'
    };
    const SAVE_ERROR_KEYS = {
        invalid_name: 'metrics.error.invalid_name', invalid_kind: 'metrics.error.invalid_kind', invalid_host: 'metrics.error.invalid_host',
        invalid_port: 'metrics.error.invalid_port', invalid_path: 'metrics.error.invalid_path', invalid_keyword: 'metrics.error.invalid_keyword',
        invalid_status: 'metrics.error.invalid_status', invalid_interval: 'metrics.error.invalid_interval', too_many: 'metrics.error.too_many'
    };
    const has = (map, key) => Object.prototype.hasOwnProperty.call(map, key);

    const esc = (value) => escapeHTML(value);

    const state = {
        el: null,
        admin: false,
        list: [],
        loadState: 'loading',
        form: null,
        saving: false,
        running: new Set()
    };

    function emptyForm() {
        return { id: null, name: '', kind: 'https', host: '', port: 443, path: '/', keyword: '', expect_status: 0, interval_minutes: 5, enabled: true };
    }

    function chartMetric(check) {
        // a metric the check has written: availability when it never got a latency or an expiry
        const last = check.last || {};
        if (check.kind === 'tls' && Number.isFinite(last.days_left)) return 'tls.days_left';
        if (check.kind !== 'tcp' && check.kind !== 'tls' && Number.isFinite(last.latency_ms)) return 'check.latency_ms';
        return 'check.up';
    }

    function lastText(check) {
        const last = check.last;
        if (!last) return `<span class="metrics-muted">${t('checks.never')}</span>`;
        const parts = [];
        if (Number.isFinite(last.latency_ms)) parts.push(t('checks.latency', { ms: esc(Omnia.metricsChart.formatValue(last.latency_ms)) }));
        if (Number.isFinite(last.status)) parts.push(t('checks.http_status', { status: Number(last.status) }));
        if (Number.isFinite(last.days_left)) parts.push(t('checks.days_left', { days: esc(Math.floor(last.days_left)) }));
        if (last.error) parts.push(esc(t(has(ERROR_KEYS, last.error) ? ERROR_KEYS[last.error] : 'checks.error.unknown')));
        return parts.join(' · ');
    }

    function where(check) {
        const host = String(check.host || '').includes(':') ? '[' + check.host + ']' : check.host;
        const path = HTTP_KINDS.includes(check.kind) ? check.path : '';
        return esc(String(check.kind).toUpperCase() + ' ' + host + ':' + check.port + path);
    }

    // --- rendering -----------------------------------------------------------------------------

    function renderRow(c) {
        const id = Number(c.id);
        const up = c.last && c.last.up;
        const badge = c.last
            ? `<span class="metrics-badge ${up ? 'metrics-badge-ok' : 'metrics-badge-bad'}">${t(up ? 'checks.up' : 'checks.down')}</span>`
            : '';
        const chartArgs = esc(JSON.stringify(['check:' + id, chartMetric(c)]));
        const admin = state.admin ? `
            <button type="button" class="btn" ${state.running.has(id) ? 'disabled' : ''} data-on-click="Omnia.metricsChecks.runNow" data-args='[${id}]'>${t('checks.run_now')}</button>
            <button type="button" class="btn" data-on-click="Omnia.metricsChecks.edit" data-args='[${id}]'>${t('metrics.edit')}</button>
            <button type="button" class="btn danger" data-on-click="Omnia.metricsChecks.remove" data-args='[${id}]'>${t('metrics.delete')}</button>` : '';
        return `<tr class="${c.enabled ? '' : 'metrics-row-off'}">
            <td>${esc(c.name)}</td>
            <td>${where(c)}</td>
            <td>${t('checks.every', { minutes: Number(c.interval_minutes) })}</td>
            <td>${badge} ${lastText(c)}</td>
            <td class="metrics-actions">
                <button type="button" class="btn" data-on-click="Omnia.metricsView.openSeries" data-args="${chartArgs}">${t('checks.chart')}</button>${admin}
            </td>
        </tr>`;
    }

    function renderList() {
        if (state.loadState === 'loading') return `<p class="metrics-muted">${t('metrics.loading')}</p>`;
        if (state.loadState === 'error') return `<p class="metrics-error">${t('metrics.error.load')} <button type="button" class="btn" data-on-click="Omnia.metricsChecks.reload">${t('metrics.retry')}</button></p>`;
        if (state.list.length === 0) return `<p class="metrics-muted">${t('checks.empty')}</p>`;
        return `<table class="metrics-table">
            <thead><tr><th>${t('checks.col.name')}</th><th>${t('checks.col.target')}</th><th>${t('checks.col.interval')}</th><th>${t('checks.col.last')}</th><th></th></tr></thead>
            <tbody>${state.list.map(renderRow).join('')}</tbody>
        </table>`;
    }

    function input(field, type, value, label, extra) {
        return `<label>${label}<input type="${type}" value="${esc(value)}" ${extra || ''} data-on-input="Omnia.metricsChecks.setField" data-args='["${field}","$value"]'></label>`;
    }

    function renderForm() {
        const f = state.form;
        if (!f) return state.admin ? `<button type="button" class="btn primary" data-on-click="Omnia.metricsChecks.add">${t('checks.add')}</button>` : '';
        const http = HTTP_KINDS.includes(f.kind);
        const kinds = KINDS.map(k => `<option value="${k}" ${k === f.kind ? 'selected' : ''}>${t(KIND_KEYS[k])}</option>`).join('');
        return `<form class="metrics-form" data-on-submit="Omnia.metricsChecks.save" data-args='["$event"]'>
            <h3>${f.id ? t('checks.edit_title') : t('checks.add_title')}</h3>
            ${input('name', 'text', f.name, t('checks.col.name'), 'maxlength="80"')}
            <label>${t('checks.kind_label')}<select data-on-change="Omnia.metricsChecks.setField" data-args='["kind","$value"]'>${kinds}</select></label>
            ${input('host', 'text', f.host, t('checks.host'), 'maxlength="253" spellcheck="false"')}
            ${input('port', 'number', f.port, t('checks.port'), 'min="1" max="65535"')}
            ${http ? input('path', 'text', f.path, t('checks.path'), 'maxlength="512" spellcheck="false"') : ''}
            ${http ? input('keyword', 'text', f.keyword, t('checks.keyword'), 'maxlength="128"') : ''}
            ${http ? input('expect_status', 'number', f.expect_status, t('checks.expect_status'), 'min="0" max="599"') : ''}
            ${input('interval_minutes', 'number', f.interval_minutes, t('checks.interval'), 'min="1" max="1440"')}
            <p class="metrics-muted">${t('checks.ssrf_note')}</p>
            <div class="metrics-form-actions">
                <button type="submit" class="btn primary" ${state.saving ? 'disabled' : ''}>${t('metrics.save')}</button>
                <button type="button" class="btn" data-on-click="Omnia.metricsChecks.cancel">${t('metrics.cancel')}</button>
            </div>
        </form>`;
    }

    function render() {
        if (!state.el || !state.el.isConnected) return;
        state.el.innerHTML = `<p class="metrics-muted">${t('checks.intro')}</p>${renderList()}<div class="metrics-form-box">${renderForm()}</div>${Omnia.serviceDiscovery ? Omnia.serviceDiscovery.listHtml() : ''}`;
    }

    // --- data ----------------------------------------------------------------------------------

    async function load() {
        state.loadState = 'loading';
        render();
        try {
            const data = await Omnia.api.get('/api/service-checks');
            state.list = Array.isArray(data && data.checks) ? data.checks : [];
            state.loadState = 'ok';
        } catch (e) {
            console.debug('Service checks: loading failed', e);
            state.loadState = 'error';
        }
        render();
    }

    function payload(f) {
        const body = {
            name: String(f.name).trim(), kind: f.kind, host: String(f.host).trim(), port: Math.trunc(Number(f.port)) || null,
            interval_minutes: Math.trunc(Number(f.interval_minutes)) || 5, enabled: f.enabled !== false
        };
        if (HTTP_KINDS.includes(f.kind)) {
            body.path = String(f.path || '/').trim() || '/';
            body.keyword = String(f.keyword || '');
            body.expect_status = Math.trunc(Number(f.expect_status)) || 0;
        }
        return body;
    }

    async function send(method, path, body) {
        const { ok, status, data } = await Omnia.api[method](path, body, { withStatus: true });
        if (!ok && status !== 403) {
            const code = data && data.code;
            showToast(t(has(SAVE_ERROR_KEYS, code) ? SAVE_ERROR_KEYS[code] : 'metrics.error.save'), 'error', 5000);
        }
        return { ok, data };
    }

    // --- actions -------------------------------------------------------------------------------

    function add() {
        if (!state.admin) return;
        state.form = emptyForm();
        render();
    }

    function edit(id) {
        const c = state.list.find(x => Number(x.id) === Number(id));
        if (!state.admin || !c) return;
        state.form = { ...emptyForm(), ...c };
        render();
    }

    function cancel() {
        state.form = null;
        render();
    }

    function setField(field, value) {
        if (!state.form || !FIELDS.includes(field)) return;
        if (field === 'kind') {
            if (!KINDS.includes(value)) return;
            state.form = { ...state.form, kind: value, port: DEFAULT_PORT[value] };
            render();
            return;
        }
        state.form = { ...state.form, [field]: value };
    }

    async function save(event) {
        if (event && typeof event.preventDefault === 'function') event.preventDefault();
        if (!state.admin || !state.form || state.saving) return;
        state.saving = true;
        render();
        try {
            const f = state.form;
            const { ok } = f.id ? await send('put', '/api/service-checks/' + Number(f.id), payload(f)) : await send('post', '/api/service-checks', payload(f));
            if (ok) {
                showToast(t('metrics.saved'), 'success');
                state.form = null;
            }
        } catch (e) {
            console.error('Service checks: saving failed', e);
            showToast(t('metrics.error.save'), 'error', 5000);
        }
        state.saving = false;
        await load();
    }

    async function runNow(id) {
        const n = Number(id);
        if (!state.admin || state.running.has(n)) return;
        state.running.add(n);
        render();
        try {
            const { ok, data } = await send('post', '/api/service-checks/' + n + '/run');
            if (ok && data && data.result) showToast(t(data.result.up ? 'checks.toast.up' : 'checks.toast.down'), data.result.up ? 'success' : 'warning');
        } catch (e) {
            console.error('Service checks: run failed', e);
        }
        state.running.delete(n);
        await load();
    }

    async function remove(id) {
        const c = state.list.find(x => Number(x.id) === Number(id));
        if (!state.admin || !c) return;
        const confirmed = await window.showConfirmDialog({
            title: t('checks.delete_title'),
            message: t('checks.delete_message', { name: c.name }),
            confirmText: t('metrics.delete'),
            variant: 'danger',
            icon: '🗑️'
        });
        if (!confirmed) return;
        try {
            await send('delete', '/api/service-checks/' + Number(c.id));
        } catch (e) {
            console.error('Service checks: deleting failed', e);
        }
        await load();
    }

    function renderInto(el, opts) {
        const changed = state.el !== el;
        state.el = el;
        state.admin = !!(opts && opts.admin);
        if (changed) {
            state.form = null;
            load();
        } else {
            render();
        }
    }

    Omnia.metricsChecks = { render: renderInto, reload: load, add, edit, cancel, setField, save, runNow, remove };
})();
