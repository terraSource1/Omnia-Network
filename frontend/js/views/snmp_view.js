// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Monitoraggio Avanzato: view "SNMP" (route "snmp", network area)
// Read-only SNMP monitoring: the registered devices with their last reading (GET /api/snmp/devices),
// read-now (POST /api/snmp/devices/:id/poll), and the tabs for traps, switch MAC tables and the
// settings (snmp_panels.js). The device form is in snmp_device_form.js. Omnia never writes to a
// device. Everything a device sends (sysDescr, names, port names) is attacker data: always escaped.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function() {
    Omnia.snmp = Omnia.snmp || {};

    const TABS = ['devices', 'traps', 'mac', 'settings'];
    // Every translated key appears whole (test_i18n_unused_keys.js): fixed codes -> keys
    const TAB_KEYS = { devices: 'snmp.tab.devices', traps: 'snmp.tab.traps', mac: 'snmp.tab.mac', settings: 'snmp.tab.settings' };
    const STATUS_KEYS = {
        ok: 'snmp.status.ok', never: 'snmp.status.never', timeout: 'snmp.status.timeout', auth_error: 'snmp.status.auth_error',
        decode_error: 'snmp.status.decode_error', agent_error: 'snmp.status.agent_error', network_error: 'snmp.status.network_error',
        credentials_error: 'snmp.status.credentials_error', bad_address: 'snmp.status.bad_address', busy: 'snmp.status.busy'
    };
    const ERROR_KEYS = {
        bad_json: 'snmp.error.bad_json', bad_bool: 'snmp.error.bad_bool', bad_name: 'snmp.error.bad_name', bad_ip: 'snmp.error.bad_ip',
        bad_port: 'snmp.error.bad_port', bad_version: 'snmp.error.bad_version', bad_template: 'snmp.error.bad_template',
        bad_community: 'snmp.error.bad_community', bad_user: 'snmp.error.bad_user', bad_auth_proto: 'snmp.error.bad_auth_proto',
        bad_priv_proto: 'snmp.error.bad_priv_proto', bad_auth_password: 'snmp.error.bad_auth_password',
        bad_priv_password: 'snmp.error.bad_priv_password', bad_interval: 'snmp.error.bad_interval', bad_allow_list: 'snmp.error.bad_allow_list',
        duplicate: 'snmp.error.duplicate', too_many_devices: 'snmp.error.too_many_devices', not_found: 'snmp.error.not_found',
        too_soon: 'snmp.error.too_soon', storage: 'snmp.error.storage'
    };
    const TEMPLATE_KEYS = {
        generic: 'snmp.template.generic', switch: 'snmp.template.switch', router: 'snmp.template.router', printer: 'snmp.template.printer',
        ups: 'snmp.template.ups', 'apc-ups': 'snmp.template.apc_ups'
    };
    const STATUS_CLASS = { ok: 'snmp-status-ok', never: 'snmp-status-never' };
    const SHOWN_METRICS = 12;

    const esc = (value) => escapeHTML(value == null ? '' : String(value));

    const state = {
        root: null,
        tab: 'devices',
        devices: [],
        maxDevices: 0,
        templates: [],
        refusedTemplates: [],
        loading: true,
        error: false,
        polling: new Set(),
        expanded: new Set()
    };
    Omnia.snmp.state = state;

    function isAdmin() {
        return typeof window.canDo === 'function' && window.canDo('admin');
    }
    Omnia.snmp.isAdmin = isAdmin;

    function toast(message, type) {
        if (typeof window.showToast === 'function') window.showToast(message, type || 'info', 5000);
    }
    Omnia.snmp.toast = toast;

    // A refusal from /api/snmp/* carries a fixed code; unknown codes fall back to a generic text
    function errorText(err) {
        const code = err && err.body && err.body.code;
        return t(ERROR_KEYS[code] || 'snmp.error.generic');
    }
    Omnia.snmp.errorText = errorText;

    function statusLabel(status) {
        return t(STATUS_KEYS[status] || 'snmp.status.unknown');
    }
    Omnia.snmp.statusLabel = statusLabel;

    function formatTime(seconds) {
        if (!seconds) return t('snmp.never');
        try {
            return new Date(seconds * 1000).toLocaleString(window.currentLang || undefined);
        } catch (e) {
            return new Date(seconds * 1000).toLocaleString();
        }
    }
    Omnia.snmp.formatTime = formatTime;

    function templateLabel(id) {
        if (!id) return t('snmp.template.auto');
        return TEMPLATE_KEYS[id] ? t(TEMPLATE_KEYS[id]) : id;
    }
    Omnia.snmp.templateLabel = templateLabel;

    // --- data -----------------------------------------------------------------------------------

    async function loadDevices() {
        state.loading = true;
        state.error = false;
        try {
            const [devices, templates] = await Promise.all([
                Omnia.api.get('/api/snmp/devices'),
                Omnia.api.get('/api/snmp/templates')
            ]);
            state.devices = Array.isArray(devices && devices.devices) ? devices.devices : [];
            state.maxDevices = Number(devices && devices.max_devices) || 0;
            state.templates = Array.isArray(templates && templates.templates) ? templates.templates : [];
            state.refusedTemplates = Array.isArray(templates && templates.refused) ? templates.refused : [];
        } catch (e) {
            state.error = true;
        }
        state.loading = false;
        render();
    }
    Omnia.snmp.loadDevices = loadDevices;

    // --- rendering ------------------------------------------------------------------------------

    function tabsHtml() {
        return TABS.map(tab => `
            <button type="button" class="snmp-tab ${state.tab === tab ? 'active' : ''}" role="tab"
                aria-selected="${state.tab === tab ? 'true' : 'false'}"
                data-on-click="Omnia.snmp.openTab" data-args='${esc(JSON.stringify([tab]))}'>${esc(t(TAB_KEYS[tab]))}</button>`).join('');
    }

    function metricsHtml(device) {
        const values = (device.last_values && device.last_values.metrics) || {};
        const labels = (device.last_values && device.last_values.labels) || {};
        const keys = Object.keys(values).sort();
        if (keys.length === 0) return `<p class="snmp-muted">${esc(t('snmp.no_values'))}</p>`;
        const expanded = state.expanded.has(device.id);
        const shown = expanded ? keys : keys.slice(0, SHOWN_METRICS);
        const rows = shown.map(key => {
            const match = /^if\.(\d+)\./.exec(key);
            const label = match && labels[match[1]] ? labels[match[1]] : '';
            return `<tr><td class="snmp-mono">${esc(key)}</td><td>${esc(label)}</td><td class="snmp-num">${esc(Number(values[key]).toLocaleString(window.currentLang || undefined))}</td></tr>`;
        }).join('');
        const more = keys.length > SHOWN_METRICS
            ? `<button type="button" class="btn snmp-link" data-on-click="Omnia.snmp.toggleMetrics" data-args='${esc(JSON.stringify([device.id]))}'>${esc(expanded ? t('snmp.show_less') : t('snmp.show_all', { count: keys.length }))}</button>`
            : '';
        return `
            <table class="snmp-table snmp-metrics">
                <thead><tr><th>${esc(t('snmp.col.metric'))}</th><th>${esc(t('snmp.col.label'))}</th><th>${esc(t('snmp.col.value'))}</th></tr></thead>
                <tbody>${rows}</tbody>
            </table>${more}`;
    }

    function deviceHtml(device) {
        const id = Number(device.id);
        const statusClass = STATUS_CLASS[device.last_status] || 'snmp-status-error';
        const polling = state.polling.has(id);
        const admin = isAdmin();
        const actions = admin ? `
            <button type="button" class="btn" ${polling ? 'disabled' : ''} data-on-click="Omnia.snmp.pollNow" data-args='${esc(JSON.stringify([id]))}'>${esc(polling ? t('snmp.polling') : t('snmp.poll_now'))}</button>
            <button type="button" class="btn" data-on-click="Omnia.snmp.openForm" data-args='${esc(JSON.stringify([id]))}'>${esc(t('snmp.edit'))}</button>
            <button type="button" class="btn danger" data-on-click="Omnia.snmp.removeDevice" data-args='${esc(JSON.stringify([id]))}'>${esc(t('snmp.delete'))}</button>` : '';
        return `
            <article class="glass-panel snmp-device">
                <header class="snmp-device-head">
                    <div>
                        <h3>${esc(device.name)} <span class="snmp-mono snmp-muted">${esc(device.ip)}:${esc(device.port)}</span></h3>
                        <p class="snmp-muted">${esc(device.version)} · ${esc(templateLabel(device.template_id || device.template_override))}${device.enabled ? '' : ' · ' + esc(t('snmp.disabled'))}</p>
                    </div>
                    <span class="snmp-status ${esc(statusClass)}">${esc(statusLabel(device.last_status))}</span>
                </header>
                <dl class="snmp-facts">
                    <dt>${esc(t('snmp.sys_name'))}</dt><dd>${esc(device.sys_name || '—')}</dd>
                    <dt>${esc(t('snmp.sys_descr'))}</dt><dd>${esc(device.sys_descr || '—')}</dd>
                    <dt>${esc(t('snmp.last_poll'))}</dt><dd>${esc(formatTime(device.last_poll_at))}</dd>
                </dl>
                ${metricsHtml(device)}
                <div class="snmp-actions">${actions}</div>
            </article>`;
    }

    function devicesHtml() {
        if (state.loading) return `<p class="snmp-muted">${esc(t('snmp.loading'))}</p>`;
        if (state.error) return `<p class="snmp-error" role="alert">${esc(t('snmp.load_error'))}</p>`;
        const add = isAdmin()
            ? `<button type="button" class="btn primary" data-on-click="Omnia.snmp.openForm" data-args='${esc(JSON.stringify([null]))}'>${esc(t('snmp.add_device'))}</button>`
            : '';
        const refused = state.refusedTemplates.length
            ? `<p class="snmp-error" role="alert">${esc(t('snmp.templates_refused', { files: state.refusedTemplates.map(r => r.file).join(', ') }))}</p>`
            : '';
        const list = state.devices.length
            ? state.devices.map(deviceHtml).join('')
            : `<p class="snmp-muted">${esc(t('snmp.no_devices'))}</p>`;
        return `
            <div class="snmp-toolbar">
                <span class="snmp-muted">${esc(t('snmp.device_count', { count: state.devices.length, max: state.maxDevices }))}</span>
                ${add}
            </div>
            ${refused}
            <div id="snmp-form-slot"></div>
            <div class="snmp-devices">${list}</div>`;
    }

    function bodyHtml() {
        if (state.tab === 'devices') return devicesHtml();
        return `<div id="snmp-panel-slot"><p class="snmp-muted">${esc(t('snmp.loading'))}</p></div>`;
    }

    function render() {
        if (!state.root || !state.root.isConnected) return;
        state.root.innerHTML = `
            <section class="snmp-view">
                <header class="snmp-head">
                    <h2>${esc(t('snmp.title'))}</h2>
                    <p class="snmp-muted">${esc(t('snmp.subtitle'))}</p>
                </header>
                <nav class="snmp-tabs" role="tablist">${tabsHtml()}</nav>
                <div class="snmp-body">${bodyHtml()}</div>
            </section>`;
        if (state.tab !== 'devices' && typeof Omnia.snmp.renderPanel === 'function') {
            Omnia.snmp.renderPanel(state.tab, state.root.querySelector('#snmp-panel-slot'));
        }
    }
    Omnia.snmp.render = render;

    // --- actions --------------------------------------------------------------------------------

    Omnia.snmp.openTab = function(tab) {
        if (!TABS.includes(tab)) return;
        state.tab = tab;
        render();
    };

    Omnia.snmp.toggleMetrics = function(id) {
        if (state.expanded.has(id)) state.expanded.delete(id); else state.expanded.add(id);
        render();
    };

    Omnia.snmp.pollNow = async function(id) {
        if (state.polling.has(id)) return;
        state.polling.add(id);
        render();
        try {
            const answer = await Omnia.api.post(`/api/snmp/devices/${Number(id)}/poll`);
            const index = state.devices.findIndex(d => d.id === id);
            if (answer && answer.device && index >= 0) state.devices[index] = answer.device;
            toast(t('snmp.poll_result', { status: statusLabel(answer && answer.status) }), answer && answer.status === 'ok' ? 'success' : 'warning');
        } catch (err) {
            toast(errorText(err), 'error');
        }
        state.polling.delete(id);
        render();
    };

    Omnia.snmp.removeDevice = async function(id) {
        const device = state.devices.find(d => d.id === id);
        if (!device) return;
        const confirmed = await window.showConfirmDialog({
            title: t('snmp.delete_title'),
            message: t('snmp.confirm_delete', { name: String(device.name) }),
            confirmText: t('snmp.delete'),
            variant: 'danger',
            icon: '🗑️'
        });
        if (!confirmed) return;
        try {
            await Omnia.api.delete(`/api/snmp/devices/${Number(id)}`);
            toast(t('snmp.deleted'), 'success');
            await loadDevices();
        } catch (err) {
            toast(errorText(err), 'error');
        }
    };

    window.renderSnmpView = async function(content) {
        state.root = content;
        state.tab = 'devices';
        render();
        await loadDevices();
    };
})();
