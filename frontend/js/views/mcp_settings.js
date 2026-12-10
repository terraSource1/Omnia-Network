// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Settings → External AI agents (MCP, session 19c, part D), Administrators only: the on/off switch,
// the warning while Omnia is not on HTTPS, the agents' tokens with their status, last use and calls
// in 24 hours, and Revoke. "New agent" and Edit open the dialog of mcp_token_form.js, the call log
// the one of mcp_calls.js. Routes (backend/src/mcp/routes.rs, Admin only):
//   GET /api/mcp/settings   {enabled, endpoint, https, listener_loopback, protocol_versions, limits: {tokens_max, rate_default, rate_min, rate_max, ...}}
//   PUT /api/mcp/settings   {enabled}
//   GET /api/mcp/tools      {tools: [{name, group, min_level, action, description}]}
//   GET /api/mcp/tokens     {tokens: [{id, name, role, tools, allowed_ips, rate_per_minute, expires_at, ...}]}
//   POST /api/mcp/tokens/:id/revoke
// No secret ever reaches this module: the list never carries one.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const L = () => Omnia.mcp.labels;
    const state = { root: null, settings: null, tools: [], tokens: [], loading: false, loadError: false, busy: false };

    const esc = (value) => L().esc(value);

    function limits() {
        return (state.settings && state.settings.limits) || {};
    }

    function liveTokens() {
        return state.tokens.filter(token => L().tokenStatus(token) === 'active');
    }

    // Where the agents connect: this Omnia's own address plus the endpoint
    function endpointUrl() {
        const origin = window.location && window.location.origin ? window.location.origin : '';
        return origin + ((state.settings && state.settings.endpoint) || '/mcp');
    }

    // ---- rendering --------------------------------------------------------------------------------

    function switchHtml() {
        const on = !!(state.settings && state.settings.enabled);
        return `
            <div class="mcp-switch-row">
                <label class="mcp-switch">
                    <input type="checkbox" role="switch" ${on ? 'checked' : ''} ${state.busy ? 'disabled' : ''}
                           data-on-change="Omnia.mcp.settings.setEnabled" data-args='["$checked"]'>
                    <strong>${esc(t('mcp.switch_label'))}</strong>
                </label>
                <span class="mcp-switch-state ${on ? 'mcp-on' : 'mcp-off'}">${esc(t(on ? 'mcp.switch_on' : 'mcp.switch_off'))}</span>
            </div>`;
    }

    function httpsWarningHtml() {
        if (!state.settings || state.settings.https) return '';
        return `
            <div class="mcp-warning" role="note">
                <strong>⚠️ ${esc(t('mcp.https_warning_title'))}</strong>
                <p>${esc(t('mcp.https_warning'))}</p>
            </div>`;
    }

    // The listener answers on the network, not only on this computer: a token is then reachable from outside
    function listenerWarningHtml() {
        if (!state.settings || state.settings.listener_loopback !== false) return '';
        return `
            <div class="mcp-warning mcp-listener-warning" role="note">
                <strong>⚠️ ${esc(t('mcp.listener_warning_title'))}</strong>
                <p>${esc(t('mcp.listener_warning'))}</p>
            </div>`;
    }

    // Private use: what this page is, in two lines (it is not hidden there any more)
    function privateNoteHtml() {
        if (!(Omnia.setupHome && Omnia.setupHome.isPrivate && Omnia.setupHome.isPrivate())) return '';
        return `<p class="mcp-hint mcp-private-note">${esc(t('mcp.private_note'))}</p>`;
    }

    function lastUseText(token) {
        if (!token.last_used_at) return t('mcp.never_used');
        const time = L().formatTime(token.last_used_at);
        return token.last_ip ? t('mcp.last_use_from', { time, ip: token.last_ip }) : time;
    }

    function rowHtml(token) {
        const status = L().tokenStatus(token);
        const id = Number(token.id);
        return `
            <tr class="mcp-token-row mcp-token-${esc(status)}">
                <td class="mcp-token-name">${esc(token.name)}${token.legacy_open ? ` <span class="mcp-badge mcp-badge-legacy" title="${esc(t('mcp.legacy_open_hint'))}">${esc(t('mcp.legacy_open'))}</span>` : ''}</td>
                <td>${esc(L().roleName(token.role))}</td>
                <td><span class="mcp-badge mcp-badge-${esc(status)}">${esc(L().statusText(status))}</span></td>
                <td>${esc(lastUseText(token))}</td>
                <td class="mcp-num">${esc(Number(token.calls_24h) || 0)}</td>
                <td>${esc(token.expires_at ? L().formatTime(token.expires_at) : t('mcp.no_expiry'))}</td>
                <td class="mcp-token-actions">
                    ${status === 'revoked' ? '' : `<button type="button" class="panel-btn" data-on-click="Omnia.mcp.form.openEdit" data-args="${esc(JSON.stringify([id]))}">${esc(t('mcp.edit'))}</button>`}
                    <button type="button" class="panel-btn" data-on-click="Omnia.mcp.calls.open" data-args="${esc(JSON.stringify([id]))}">${esc(t('mcp.show_calls'))}</button>
                    ${status === 'revoked' ? '' : `<button type="button" class="panel-btn mcp-btn-danger" ${state.busy ? 'disabled' : ''} data-on-click="Omnia.mcp.settings.revoke" data-args="${esc(JSON.stringify([id]))}">${esc(t('mcp.revoke'))}</button>`}
                </td>
            </tr>`;
    }

    function tokensHtml() {
        const max = Number(limits().tokens_max) || 32;
        const full = liveTokens().length >= max;
        const table = state.tokens.length ? `
            <div class="mcp-table-wrap">
                <table class="mcp-table">
                    <thead><tr>
                        <th>${esc(t('mcp.col.name'))}</th>
                        <th>${esc(t('mcp.col.role'))}</th>
                        <th>${esc(t('mcp.col.status'))}</th>
                        <th>${esc(t('mcp.col.last_use'))}</th>
                        <th>${esc(t('mcp.col.calls_24h'))}</th>
                        <th>${esc(t('mcp.col.expires'))}</th>
                        <th></th>
                    </tr></thead>
                    <tbody>${state.tokens.map(rowHtml).join('')}</tbody>
                </table>
            </div>` : `<p class="mcp-hint">${esc(t('mcp.tokens_empty'))}</p>`;
        return `
            <div class="mcp-tokens">
                <div class="mcp-tokens-head">
                    <h4>${esc(t('mcp.tokens_title'))}</h4>
                    <span class="mcp-hint">${esc(t('mcp.tokens_count', { count: liveTokens().length, max }))}</span>
                    <button type="button" class="panel-btn primary" ${full || !state.tools.length ? 'disabled' : ''}
                            data-on-click="Omnia.mcp.form.openNew">＋ ${esc(t('mcp.new_agent'))}</button>
                </div>
                ${full ? `<p class="mcp-hint">${esc(t('mcp.too_many_hint', { max }))}</p>` : ''}
                ${table}
            </div>`;
    }

    function html() {
        if (state.loadError) {
            return `
                <div class="settings-card mcp-card">
                    <p class="mcp-error" role="alert">${esc(t('mcp.load_error'))}</p>
                    <button type="button" class="panel-btn" data-on-click="Omnia.mcp.settings.reload">${esc(t('mcp.retry'))}</button>
                </div>`;
        }
        if (!state.settings) return `<div class="settings-card mcp-card"><p class="mcp-hint">${esc(t('loading'))}</p></div>`;
        return `
            <div class="settings-card mcp-card">
                <div class="settings-card-header">
                    <div>
                        <h3><span>🤖</span> ${esc(t('mcp.title'))}</h3>
                        <p>${esc(t('mcp.intro'))}</p>
                    </div>
                </div>
                <ul class="mcp-rules">
                    <li>📖 ${esc(t('mcp.can_read'))}</li>
                    <li>✋ ${esc(t('mcp.can_request'))}</li>
                    <li>🔒 ${esc(t('mcp.cannot'))}</li>
                </ul>
                ${privateNoteHtml()}
                ${switchHtml()}
                ${httpsWarningHtml()}
                ${listenerWarningHtml()}
                <p class="mcp-endpoint">${esc(t('mcp.endpoint'))} <code>${esc(endpointUrl())}</code></p>
                ${tokensHtml()}
            </div>`;
    }

    function render() {
        if (state.root) state.root.innerHTML = html();
    }

    // ---- loading ----------------------------------------------------------------------------------

    async function loadTokens() {
        const data = await Omnia.api.get('/api/mcp/tokens', { orNull: true });
        if (!data) throw new Error('tokens');
        state.tokens = Array.isArray(data.tokens) ? data.tokens : [];
    }

    async function reload() {
        state.loading = true;
        state.loadError = false;
        try {
            const [settings, tools] = await Promise.all([
                Omnia.api.get('/api/mcp/settings', { orNull: true }),
                Omnia.api.get('/api/mcp/tools', { orNull: true }),
                loadTokens()
            ]);
            if (!settings || !tools) throw new Error('settings');
            state.settings = settings;
            state.tools = Array.isArray(tools.tools) ? tools.tools : [];
        } catch (e) {
            state.loadError = true;
        }
        state.loading = false;
        render();
    }

    async function refreshTokens() {
        try {
            await loadTokens();
        } catch (e) {
            L().toast(t('mcp.load_error'), 'error');
        }
        render();
    }

    // ---- actions ----------------------------------------------------------------------------------

    async function setEnabled(on) {
        if (state.busy || !state.settings) return;
        state.busy = true;
        render();
        const { ok, data } = await Omnia.api.put('/api/mcp/settings', { enabled: !!on }, { withStatus: true });
        if (ok) {
            state.settings = { ...state.settings, ...(data && typeof data === 'object' ? data : {}), enabled: data && typeof data.enabled === 'boolean' ? data.enabled : !!on };
            L().toast(t(state.settings.enabled ? 'mcp.switch_saved_on' : 'mcp.switch_saved_off'));
        } else {
            L().toast(t('mcp.switch_error'), 'error');
        }
        state.busy = false;
        render();
    }

    async function revoke(id) {
        const token = state.tokens.find(row => Number(row.id) === Number(id));
        if (!token || state.busy) return;
        const yes = await window.showConfirmDialog({
            title: t('mcp.revoke_title', { name: token.name }),
            message: t('mcp.revoke_message'),
            confirmText: t('mcp.revoke'),
            variant: 'danger',
            icon: '⛔'
        });
        if (!yes) return;
        state.busy = true;
        render();
        const { ok, data } = await Omnia.api.post('/api/mcp/tokens/' + Number(id) + '/revoke', undefined, { withStatus: true });
        state.busy = false;
        if (ok) L().toast(t('mcp.revoked_toast', { name: token.name }));
        else L().toast(L().errorText(data && data.code, limits()), 'error');
        await refreshTokens();
    }

    // ---- the Settings pane ------------------------------------------------------------------------

    function renderTab(ctx) {
        if (!L().isAdmin()) return '';
        const active = ctx && ctx.activeTab === 'mcp';
        return `<div id="settings-tab-mcp" class="settings-tab-pane ${active ? 'active' : ''}">
                <div id="mcp-root" class="mcp-root"></div>
            </div>`;
    }

    async function mount(root) {
        if (!root || !L().isAdmin()) return;
        Object.assign(state, { root, settings: null, tools: [], tokens: [], loadError: false, busy: false });
        render();
        await reload();
    }

    Omnia.settings = Omnia.settings || {};
    Omnia.settings.renderSettingsMcpTab = renderTab;
    Omnia.mcp = Omnia.mcp || {};
    Omnia.mcp.settings = { mount, reload, refreshTokens, setEnabled, revoke, html, endpointUrl, limits, listenerWarningHtml, state };
})(window);
