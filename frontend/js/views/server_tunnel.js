// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Sicurezza Endpoint: "Server on the internet" (session 20a-net, part A; Admin). A rented
// Linux server joins Omnia through a WireGuard tunnel: the server (GET/POST/DELETE
// /api/endpoint/server-tunnel) creates both key pairs and answers once with the two configs and
// the commands the user pastes on each machine; Omnia itself changes no network or firewall. The
// private keys live only in this module's state until "Done" or until the page is left, and are
// never shown again. Then the next step: the one-command agent install or the SSH inventory
// through the tunnel addresses. Every server value is escaped.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const BASE = '/api/endpoint/server-tunnel';
    const IPV4_RE = /^(\d{1,3}\.){3}\d{1,3}$/;
    // literal key table (the unused-key check reads keys as written)
    const ERRORS = {
        invalid_name: 'server_tunnel.error.invalid_name',
        invalid_endpoint: 'server_tunnel.error.invalid_endpoint',
        invalid_port: 'server_tunnel.error.invalid_port',
        invalid_subnet: 'server_tunnel.error.invalid_subnet',
        subnet_not_private: 'server_tunnel.error.subnet_not_private',
        subnet_in_use: 'server_tunnel.error.subnet_in_use',
        too_many_tunnels: 'server_tunnel.error.too_many_tunnels'
    };

    const state = { slot: null, tunnels: [], defaults: { subnet: '10.66.0.0/24', port: 51820 }, created: null, busy: false, error: '', loadFailed: false, forbidden: false };

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    function isAdmin() {
        return typeof window.canDo === 'function' && window.canDo('admin');
    }

    function toast(message, type) {
        if (typeof window.showToast === 'function') window.showToast(message, type, 4500);
    }

    /** Omnia's address through the tunnel, as this browser reaches Omnia (same scheme and port). */
    function tunnelUrl(omniaIp) {
        const ip = String(omniaIp || '');
        const loc = window.location || {};
        if (!IPV4_RE.test(ip) || !/^https?:$/.test(String(loc.protocol || ''))) return '';
        const port = /^\d{1,5}$/.test(String(loc.port || '')) ? ':' + loc.port : '';
        return `${loc.protocol}//${ip}${port}`;
    }

    function commandBox(id, value, labelKey, rows) {
        return `<div class="winrm-prepare-command">
                <textarea id="${esc(id)}" rows="${Number(rows) || 8}" readonly autocomplete="off" spellcheck="false" aria-label="${esc(t(labelKey))}">${esc(value)}</textarea>
                <button type="button" class="btn" data-on-click="Omnia.endpoint.connect.copy" data-args="${esc(JSON.stringify([id]))}">${esc(t('endpoint.connect.copy'))}</button>
            </div>`;
    }

    function renderForm() {
        const d = state.defaults;
        return `<form class="endpoint-form" data-on-submit="Omnia.endpoint.tunnel.create" data-prevent="1" autocomplete="off">
                <div class="endpoint-grid">
                    <label><span>${esc(t('server_tunnel.form.name'))}</span><input type="text" id="server-tunnel-name" maxlength="64" required autocomplete="off" spellcheck="false"></label>
                    <label><span>${esc(t('server_tunnel.form.endpoint'))}</span><input type="text" id="server-tunnel-endpoint" maxlength="253" required autocomplete="off" spellcheck="false" placeholder="web.example.org"></label>
                    <label><span>${esc(t('server_tunnel.form.port'))}</span><input type="number" id="server-tunnel-port" min="1" max="65535" value="${Number(d.port) || 51820}"></label>
                    <label><span>${esc(t('server_tunnel.form.subnet'))}</span><input type="text" id="server-tunnel-subnet" maxlength="18" autocomplete="off" spellcheck="false" value="${esc(d.subnet)}"></label>
                </div>
                <p class="endpoint-muted">${esc(t('server_tunnel.form.subnet_help'))}</p>
                <p class="endpoint-bad" id="server-tunnel-error" role="alert">${esc(state.error)}</p>
                <div class="endpoint-actions">
                    <button type="submit" class="btn" ${state.busy ? 'disabled' : ''}>${esc(t('server_tunnel.form.create'))}</button>
                </div>
            </form>`;
    }

    function renderNext(tunnel) {
        const url = tunnelUrl(tunnel.omnia_ip);
        const agent = url ? `<li>${esc(t('server_tunnel.next.agent', { url }))} <a class="btn" href="${esc(url + '/')}" target="_blank" rel="noopener noreferrer">${esc(url)}</a></li>` : '';
        return `<h5>${esc(t('server_tunnel.next.title'))}</h5>
            <ul class="winrm-prepare-steps">
                ${agent}
                <li>${esc(t('server_tunnel.next.ssh', { server: tunnel.server_ip, omnia: tunnel.omnia_ip }))}</li>
            </ul>`;
    }

    function renderCreated() {
        const c = state.created;
        const tunnel = c.tunnel || {};
        const iface = tunnel.omnia_interface || '';
        return `<div class="endpoint-form" aria-live="polite">
                <p class="endpoint-warning" role="note"><strong>${esc(t('server_tunnel.keys_once'))}</strong></p>
                <ol class="winrm-prepare-steps">
                    <li>${esc(t('server_tunnel.step_server'))}
                        ${commandBox('server-tunnel-server-cmd', c.server_commands, 'server_tunnel.step_server', 14)}
                        <p class="endpoint-muted">${esc(t('server_tunnel.step_server_note', { port: tunnel.port }))}</p></li>
                    <li>${esc(t('server_tunnel.step_omnia'))}
                        ${commandBox('server-tunnel-omnia-cmd', c.omnia_commands, 'server_tunnel.step_omnia', 14)}
                        <p class="endpoint-muted">${esc(t('server_tunnel.step_omnia_note', { iface }))}</p></li>
                    <li>${esc(t('server_tunnel.step_check'))}</li>
                </ol>
                <details class="endpoint-connect-manual"><summary>${esc(t('server_tunnel.configs'))}</summary>
                    <p class="endpoint-muted">${esc(t('server_tunnel.config_server'))}</p>
                    ${commandBox('server-tunnel-server-conf', c.server_config, 'server_tunnel.config_server', 9)}
                    <p class="endpoint-muted">${esc(t('server_tunnel.config_omnia', { iface }))}</p>
                    ${commandBox('server-tunnel-omnia-conf', c.omnia_config, 'server_tunnel.config_omnia', 10)}
                </details>
                ${renderNext(tunnel)}
                <div class="endpoint-actions">
                    <button type="button" class="btn" data-on-click="Omnia.endpoint.tunnel.done">${esc(t('server_tunnel.done'))}</button>
                </div>
            </div>`;
    }

    function renderTunnel(tunnel) {
        return `<li class="endpoint-form">
                <strong>${esc(tunnel.name)}</strong>
                <dl class="endpoint-facts">
                    <dt>${esc(t('server_tunnel.list.endpoint'))}</dt><dd><code class="endpoint-code">${esc(tunnel.endpoint)}:${Number(tunnel.port)}</code></dd>
                    <dt>${esc(t('server_tunnel.list.addresses'))}</dt><dd>${esc(t('server_tunnel.list.addresses_value', { omnia: tunnel.omnia_ip, server: tunnel.server_ip, subnet: tunnel.subnet }))}</dd>
                    <dt>${esc(t('server_tunnel.list.omnia_key'))}</dt><dd><code class="endpoint-code">${esc(tunnel.omnia_public_key)}</code></dd>
                    <dt>${esc(t('server_tunnel.list.server_key'))}</dt><dd><code class="endpoint-code">${esc(tunnel.server_public_key)}</code></dd>
                    <dt>${esc(t('server_tunnel.list.created'))}</dt><dd>${esc(tunnel.created_at)} · ${esc(tunnel.created_by)}</dd>
                </dl>
                <details><summary>${esc(t('server_tunnel.next.title'))}</summary>${renderNext(tunnel)}</details>
                <div class="endpoint-actions">
                    <button type="button" class="btn btn-danger" data-on-click="Omnia.endpoint.tunnel.remove" data-args="${esc(JSON.stringify([Number(tunnel.id)]))}">${esc(t('server_tunnel.remove'))}</button>
                </div>
            </li>`;
    }

    function renderList() {
        if (state.forbidden) return `<p class="endpoint-muted">🔒 ${esc(t('endpoint.admin_only_view'))}</p>`;
        if (state.loadFailed) return `<p class="endpoint-bad" role="alert">${esc(t('server_tunnel.load_error'))}</p>`;
        const items = state.tunnels.map(renderTunnel).join('');
        return `<h4>${esc(t('server_tunnel.list.title'))}</h4>
            ${items ? `<ul class="endpoint-list">${items}</ul>` : `<p class="endpoint-muted">${esc(t('server_tunnel.list.empty'))}</p>`}`;
    }

    function html() {
        return `<section class="glass-panel endpoint-section" aria-labelledby="server-tunnel-title">
                <h3 id="server-tunnel-title">🌐 ${esc(t('server_tunnel.title'))}</h3>
                <p class="endpoint-muted">${esc(t('server_tunnel.intro'))}</p>
                <p class="endpoint-muted">${esc(t('server_tunnel.you_run'))}</p>
                ${state.created ? renderCreated() : renderForm()}
                ${renderList()}
            </section>`;
    }

    function redraw() {
        if (!state.slot) return;
        state.slot.innerHTML = isAdmin() ? html() : '';
    }

    async function load() {
        const res = await Omnia.api.get(BASE, { withStatus: true }).catch(() => null);
        state.loadFailed = !(res && res.ok && res.data);
        state.forbidden = !!res && res.status === 403;
        if (!state.loadFailed) {
            state.tunnels = Array.isArray(res.data.tunnels) ? res.data.tunnels : [];
            if (res.data.defaults) state.defaults = res.data.defaults;
        }
        redraw();
        // the tab counter of the Endpoint page (session 4m)
        if (Omnia.endpoint && Omnia.endpoint.page && typeof Omnia.endpoint.page.changed === 'function') Omnia.endpoint.page.changed();
    }

    /** Mounts the panel; private keys of an earlier visit are never shown again. */
    function mount(slot) {
        state.slot = slot || null;
        state.created = null;
        state.error = '';
        if (!state.slot) return;
        if (!isAdmin()) {
            state.slot.innerHTML = '';
            return;
        }
        redraw();
        return load();
    }

    function value(id) {
        const el = document.getElementById(id);
        return el ? String(el.value || '').trim() : '';
    }

    async function create() {
        if (!isAdmin() || state.busy) return;
        const body = { name: value('server-tunnel-name'), endpoint: value('server-tunnel-endpoint'), subnet: value('server-tunnel-subnet') };
        const port = Number(value('server-tunnel-port'));
        if (port) body.port = port;
        state.busy = true;
        state.error = '';
        try {
            const answer = await Omnia.api.post(BASE, body);
            if (!answer || !answer.tunnel || !answer.server_commands || !answer.omnia_commands) throw new Error('unexpected answer');
            state.created = answer;
            toast(t('server_tunnel.created'), 'success');
        } catch (e) {
            console.debug('Server tunnel: not created', e);
            const key = e && ERRORS[e.detail];
            // the example subnet is filled in here so the texts carry no private address
            state.error = key ? t(key, { example: e.detail === 'subnet_in_use' ? '10.66.1.0/24' : '10.66.0.0/24' }) : t('server_tunnel.error.generic');
        }
        state.busy = false;
        await load();
    }

    /** Forgets the private keys (state and page). */
    function done() {
        state.created = null;
        redraw();
    }

    async function remove(id) {
        if (!isAdmin()) return;
        if (!(await window.showConfirmDialog({ message: t('server_tunnel.remove_confirm'), variant: 'danger' }))) return;
        try {
            await Omnia.api.delete(`${BASE}/${Number(id)}`);
            toast(t('server_tunnel.removed'), 'success');
        } catch (e) {
            console.debug('Server tunnel: not removed', e);
            toast(t('server_tunnel.error.generic'), 'error');
        }
        await load();
    }

    Omnia.endpoint = Omnia.endpoint || {};
    Omnia.endpoint.tunnel = { mount, load, create, done, remove, tunnelUrl, state };
})(window);
