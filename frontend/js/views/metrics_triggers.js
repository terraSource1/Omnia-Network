// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Monitoring: "Triggers" tab of the Metrics view (views/metrics_view.js).
// Lists the triggers (GET /api/triggers) and lets an Admin add, edit, switch off and delete them
// (POST /api/triggers, PUT/DELETE /api/triggers/:id). A trigger is built only from fixed fields:
// a stored target and metric picked from lists, an operator, a number, a duration, a severity and
// the alert channels. Names, targets and metrics are escaped.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function() {
    const FALLBACK_OPTIONS = {
        operators: ['>', '>=', '<', '<=', '==', 'changed', 'absent'],
        severities: ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'],
        channels: ['email', 'webhook', 'telegram'],
        max_for_minutes: 1440
    };
    const NO_THRESHOLD = ['changed', 'absent'];
    const OPERATOR_KEYS = { changed: 'triggers.operator.changed', absent: 'triggers.operator.absent' };
    const SEVERITY_KEYS = { LOW: 'triggers.severity.low', MEDIUM: 'triggers.severity.medium', HIGH: 'triggers.severity.high', CRITICAL: 'triggers.severity.critical' };
    const CHANNEL_KEYS = { email: 'triggers.channel.email', webhook: 'triggers.channel.webhook', telegram: 'triggers.channel.telegram' };
    const ERROR_KEYS = {
        invalid_name: 'metrics.error.invalid_name', invalid_metric: 'metrics.error.invalid_metric', unknown_metric: 'metrics.error.unknown_metric',
        invalid_operator: 'metrics.error.invalid_operator', invalid_threshold: 'metrics.error.invalid_threshold',
        invalid_duration: 'metrics.error.invalid_duration', invalid_severity: 'metrics.error.invalid_severity',
        invalid_channels: 'metrics.error.invalid_channels', too_many: 'metrics.error.too_many'
    };
    const label = (keys, id) => (Object.prototype.hasOwnProperty.call(keys, id) ? t(keys[id]) : String(id));
    const FIELDS = ['name', 'target', 'metric', 'operator', 'threshold', 'for_minutes', 'severity'];

    const esc = (value) => escapeHTML(value);

    const state = {
        el: null,
        admin: false,
        targets: [],
        list: [],
        options: FALLBACK_OPTIONS,
        loadState: 'loading', // loading | ok | error
        form: null,           // the trigger being edited, or null
        metrics: [],
        saving: false
    };

    function emptyForm() {
        return { id: null, name: '', target: '', metric: '', operator: '>', threshold: '', for_minutes: 5, severity: 'MEDIUM', channels: [], enabled: true };
    }

    function operatorLabel(op) {
        return Object.prototype.hasOwnProperty.call(OPERATOR_KEYS, op) ? t(OPERATOR_KEYS[op]) : op;
    }

    function condition(tr) {
        if (tr.operator === 'absent') return t('triggers.condition_absent', { minutes: Math.max(1, Number(tr.for_minutes) || 0) });
        if (tr.operator === 'changed') return t('triggers.operator.changed');
        const base = esc(tr.operator) + ' ' + esc(Omnia.metricsChart.formatValue(Number(tr.threshold)));
        return Number(tr.for_minutes) > 0 ? base + ' · ' + t('triggers.for_minutes_short', { minutes: Number(tr.for_minutes) }) : base;
    }

    // --- rendering -----------------------------------------------------------------------------

    function renderRow(tr) {
        const firing = tr.status === 'firing';
        const actions = state.admin ? `
            <button type="button" class="btn" data-on-click="Omnia.metricsTriggers.edit" data-args='[${Number(tr.id)}]'>${t('metrics.edit')}</button>
            <button type="button" class="btn" data-on-click="Omnia.metricsTriggers.toggle" data-args='[${Number(tr.id)}]'>${tr.enabled ? t('metrics.disable') : t('metrics.enable')}</button>
            <button type="button" class="btn danger" data-on-click="Omnia.metricsTriggers.remove" data-args='[${Number(tr.id)}]'>${t('metrics.delete')}</button>` : '';
        const channels = (Array.isArray(tr.channels) ? tr.channels : []).map(c => esc(label(CHANNEL_KEYS, c))).join(', ') || '-';
        return `<tr class="${tr.enabled ? '' : 'metrics-row-off'}">
            <td>${esc(tr.name)}</td>
            <td>${esc(tr.target)} · ${esc(tr.metric)}</td>
            <td>${condition(tr)}</td>
            <td>${esc(label(SEVERITY_KEYS, String(tr.severity)))}</td>
            <td>${channels}</td>
            <td><span class="metrics-badge ${firing ? 'metrics-badge-bad' : 'metrics-badge-ok'}">${t(firing ? 'triggers.status.firing' : 'triggers.status.ok')}</span></td>
            <td class="metrics-actions">${actions}</td>
        </tr>`;
    }

    function renderList() {
        if (state.loadState === 'loading') return `<p class="metrics-muted">${t('metrics.loading')}</p>`;
        if (state.loadState === 'error') return `<p class="metrics-error">${t('metrics.error.load')} <button type="button" class="btn" data-on-click="Omnia.metricsTriggers.reload">${t('metrics.retry')}</button></p>`;
        if (state.list.length === 0) return `<p class="metrics-muted">${t('triggers.empty')}</p>`;
        return `<table class="metrics-table">
            <thead><tr><th>${t('triggers.col.name')}</th><th>${t('triggers.col.metric')}</th><th>${t('triggers.col.condition')}</th>
                <th>${t('triggers.col.severity')}</th><th>${t('triggers.col.channels')}</th><th>${t('triggers.col.status')}</th><th></th></tr></thead>
            <tbody>${state.list.map(renderRow).join('')}</tbody>
        </table>`;
    }

    function select(field, items, selected, label, placeholder) {
        const first = placeholder ? `<option value="">${esc(placeholder)}</option>` : '';
        const opts = items.map(item => `<option value="${esc(item.value)}" ${item.value === selected ? 'selected' : ''}>${esc(item.label)}</option>`).join('');
        return `<label>${label}<select data-on-change="Omnia.metricsTriggers.setField" data-args='["${field}","$value"]'>${first}${opts}</select></label>`;
    }

    function renderForm() {
        const f = state.form;
        if (!f) return state.admin ? `<button type="button" class="btn primary" data-on-click="Omnia.metricsTriggers.add">${t('triggers.add')}</button>` : '';
        const o = state.options;
        const targets = state.targets.map(x => ({ value: x.target, label: x.target }));
        const metrics = state.metrics.map(m => ({ value: m, label: m }));
        const channels = o.channels.map(c => `<label class="metrics-check">
            <input type="checkbox" ${f.channels.includes(c) ? 'checked' : ''} data-on-change="Omnia.metricsTriggers.setChannel" data-args='["${esc(c)}","$checked"]'> ${esc(label(CHANNEL_KEYS, c))}</label>`).join('');
        const thresholdOff = NO_THRESHOLD.includes(f.operator);
        return `<form class="metrics-form" data-on-submit="Omnia.metricsTriggers.save" data-args='["$event"]'>
            <h3>${f.id ? t('triggers.edit_title') : t('triggers.add_title')}</h3>
            <label>${t('triggers.col.name')}<input type="text" maxlength="80" value="${esc(f.name)}" data-on-input="Omnia.metricsTriggers.setField" data-args='["name","$value"]'></label>
            ${select('target', targets, f.target, t('metrics.target'), t('metrics.choose_target'))}
            ${select('metric', metrics, f.metric, t('metrics.metric'), t('metrics.choose_metric'))}
            ${select('operator', o.operators.map(op => ({ value: op, label: operatorLabel(op) })), f.operator, t('triggers.operator_label'))}
            <label>${t('triggers.threshold')}<input type="number" step="any" value="${esc(f.threshold)}" ${thresholdOff ? 'disabled' : ''} data-on-input="Omnia.metricsTriggers.setField" data-args='["threshold","$value"]'></label>
            <label>${t(f.operator === 'absent' ? 'triggers.absent_minutes' : 'triggers.for_minutes')}<input type="number" min="0" max="${Number(o.max_for_minutes)}" value="${esc(f.for_minutes)}" data-on-input="Omnia.metricsTriggers.setField" data-args='["for_minutes","$value"]'></label>
            ${select('severity', o.severities.map(s => ({ value: s, label: label(SEVERITY_KEYS, s) })), f.severity, t('triggers.col.severity'))}
            <fieldset class="metrics-channels"><legend>${t('triggers.col.channels')}</legend>${channels}</fieldset>
            <p class="metrics-muted">${t('triggers.cooldown_note')}</p>
            <div class="metrics-form-actions">
                <button type="submit" class="btn primary" ${state.saving ? 'disabled' : ''}>${t('metrics.save')}</button>
                <button type="button" class="btn" data-on-click="Omnia.metricsTriggers.cancel">${t('metrics.cancel')}</button>
            </div>
        </form>`;
    }

    function render() {
        if (!state.el || !state.el.isConnected) return;
        state.el.innerHTML = `<p class="metrics-muted">${t('triggers.intro')}</p>${renderList()}<div class="metrics-form-box">${renderForm()}</div>`;
    }

    // --- data ----------------------------------------------------------------------------------

    async function load() {
        state.loadState = 'loading';
        render();
        try {
            const data = await Omnia.api.get('/api/triggers');
            state.list = Array.isArray(data && data.triggers) ? data.triggers : [];
            if (data && data.options && Array.isArray(data.options.operators)) state.options = { ...FALLBACK_OPTIONS, ...data.options };
            state.loadState = 'ok';
        } catch (e) {
            console.debug('Triggers: loading failed', e);
            state.loadState = 'error';
        }
        render();
    }

    async function loadMetrics(target) {
        state.metrics = [];
        if (!target) return;
        try {
            const data = await Omnia.api.get('/api/metrics/list?target=' + encodeURIComponent(target));
            state.metrics = Array.isArray(data && data.metrics) ? data.metrics.filter(m => typeof m === 'string') : [];
        } catch (e) {
            console.debug('Triggers: loading the metric list failed', e);
        }
    }

    function payload(f) {
        const body = {
            name: String(f.name).trim(), target: f.target, metric: f.metric, operator: f.operator,
            for_minutes: Math.trunc(Number(f.for_minutes) || 0), severity: f.severity, channels: f.channels, enabled: !!f.enabled
        };
        if (!NO_THRESHOLD.includes(f.operator)) body.threshold = Number(f.threshold);
        return body;
    }

    function errorText(code) {
        return t(Object.prototype.hasOwnProperty.call(ERROR_KEYS, code) ? ERROR_KEYS[code] : 'metrics.error.save');
    }

    // --- actions -------------------------------------------------------------------------------

    function add() {
        if (!state.admin) return;
        state.form = emptyForm();
        state.metrics = [];
        render();
    }

    async function edit(id) {
        const tr = state.list.find(x => Number(x.id) === Number(id));
        if (!state.admin || !tr) return;
        state.form = { ...emptyForm(), ...tr, channels: Array.isArray(tr.channels) ? [...tr.channels] : [] };
        await loadMetrics(tr.target);
        render();
    }

    function cancel() {
        state.form = null;
        render();
    }

    async function setField(field, value) {
        if (!state.form || !FIELDS.includes(field)) return;
        state.form = { ...state.form, [field]: value };
        if (field === 'target') {
            state.form.metric = '';
            await loadMetrics(value);
            render();
        } else if (field === 'operator' || field === 'metric' || field === 'severity') {
            render();
        }
    }

    function setChannel(channel, checked) {
        if (!state.form || !state.options.channels.includes(channel)) return;
        const rest = state.form.channels.filter(c => c !== channel);
        state.form = { ...state.form, channels: checked ? [...rest, channel] : rest };
    }

    async function send(method, path, body) {
        const { ok, status, data } = await Omnia.api[method](path, body, { withStatus: true });
        if (!ok && status !== 403) showToast(errorText(data && data.code), 'error', 5000);
        return ok;
    }

    async function save(event) {
        if (event && typeof event.preventDefault === 'function') event.preventDefault();
        if (!state.admin || !state.form || state.saving) return;
        state.saving = true;
        render();
        try {
            const f = state.form;
            const ok = f.id ? await send('put', '/api/triggers/' + Number(f.id), payload(f)) : await send('post', '/api/triggers', payload(f));
            if (ok) {
                showToast(t('metrics.saved'), 'success');
                state.form = null;
            }
        } catch (e) {
            console.error('Triggers: saving failed', e);
            showToast(t('metrics.error.save'), 'error', 5000);
        }
        state.saving = false;
        await load();
    }

    async function toggle(id) {
        const tr = state.list.find(x => Number(x.id) === Number(id));
        if (!state.admin || !tr) return;
        try {
            await send('put', '/api/triggers/' + Number(tr.id), payload({ ...tr, enabled: !tr.enabled }));
        } catch (e) {
            console.error('Triggers: switching failed', e);
        }
        await load();
    }

    async function remove(id) {
        const tr = state.list.find(x => Number(x.id) === Number(id));
        if (!state.admin || !tr) return;
        const confirmed = await window.showConfirmDialog({
            title: t('triggers.delete_title'),
            message: t('triggers.delete_message', { name: tr.name }),
            confirmText: t('metrics.delete'),
            variant: 'danger',
            icon: '🗑️'
        });
        if (!confirmed) return;
        try {
            await send('delete', '/api/triggers/' + Number(tr.id));
        } catch (e) {
            console.error('Triggers: deleting failed', e);
        }
        await load();
    }

    function renderInto(el, opts) {
        const changed = state.el !== el;
        state.el = el;
        state.admin = !!(opts && opts.admin);
        state.targets = opts && Array.isArray(opts.targets) ? opts.targets : [];
        if (changed) {
            state.form = null;
            load();
        } else {
            render();
        }
    }

    Omnia.metricsTriggers = { render: renderInto, reload: load, add, edit, cancel, setField, setChannel, save, toggle, remove };
})();
