// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// External AI agents (MCP, session 19c, part D): the dialog "New agent" / Edit and the token shown
// once after creation, with ready connection snippets. It uses the shared dialog
// (#modal-overlay / #modal-content-area).
//   POST /api/mcp/tokens       {name, role, tools, allowed_ips, rate_per_minute, expires_at} → {status, token_info, token}
//   PUT  /api/mcp/tokens/:id   the same fields; the secret is never sent again
// The token lives only in the dialog's markup while it is open: it is never kept in a module
// variable, in local storage or in the URL, and the markup is wiped however the dialog closes.
// The field is type="text" (no browser may offer to save it).
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const API = '/api/mcp/tokens';
    const DEFAULT_ROLE = 'Viewer';
    const NAME_MAX = 64;
    // a new token lives 90 days unless the date is changed or cleared (the server's own default)
    const DEFAULT_EXPIRY_DAYS = 90;
    // what the server stores for an explicit "any address" choice
    const ANY_ADDRESS = ['0.0.0.0/0', '::/0'];
    const L = () => Omnia.mcp.labels;
    const S = () => Omnia.mcp.settings;
    const esc = (value) => L().esc(value);

    // the open form: {mode, id, name, role, tools: Set, unticked: Set, allowedIps, anyAddress, legacyOpen, rate, expires, error, busy}
    let form = null;
    let wipeWatch = null;

    function tools() {
        return S().state.tools || [];
    }

    function limits() {
        return S().limits();
    }

    function dialog() {
        return { overlay: document.getElementById('modal-overlay'), content: document.getElementById('modal-content-area') };
    }

    // A tool the role cannot use is never ticked. Reading tools stay ticked unless the Admin
    // unticked them; action requests are ticked only by hand.
    function fitToRole() {
        const next = new Set();
        tools().forEach(tool => {
            if (!L().roleAllows(form.role, tool)) return;
            if (form.tools.has(tool.name) || (form.mode === 'new' && !tool.action && !form.unticked.has(tool.name))) next.add(tool.name);
        });
        form.tools = next;
    }

    // "2026-12-31" from an ISO time, for the date field
    function dateValue(iso) {
        if (!iso) return '';
        const date = new Date(iso);
        if (isNaN(date.getTime())) return '';
        const pad = n => String(n).padStart(2, '0');
        return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`;
    }

    // The end of the chosen local day as an RFC 3339 time, or null
    function expiryValue(day) {
        if (!/^\d{4}-\d{2}-\d{2}$/.test(day || '')) return null;
        const date = new Date(day + 'T23:59:59');
        return isNaN(date.getTime()) ? null : date.toISOString();
    }

    function splitAddresses(text) {
        return String(text || '').split(/[\s,;]+/).map(s => s.trim()).filter(Boolean);
    }

    function payload() {
        const body = {
            name: form.name.trim(),
            role: form.role,
            tools: tools().map(tool => tool.name).filter(name => form.tools.has(name)),
            rate_per_minute: Number(form.rate),
            expires_at: expiryValue(form.expires)
        };
        const addresses = splitAddresses(form.allowedIps);
        if (form.anyAddress) {
            // an explicit "any address": no list
            body.allowed_ips = [];
            body.any_address = true;
        } else if (addresses.length || form.mode === 'new' || !form.legacyOpen) {
            body.allowed_ips = addresses;
        }
        // else: a token made before addresses were required keeps its empty list until the Admin lists some
        return body;
    }

    // today + 90 days, for the date field of a new token
    function defaultExpiry() {
        return dateValue(new Date(Date.now() + DEFAULT_EXPIRY_DAYS * 86400000).toISOString());
    }

    // Client-side checks before the server's own (which decide)
    function localError(body) {
        if (!body.name || body.name.length > NAME_MAX) return 'invalid_name';
        if (!body.tools.length) return 'no_tools';
        const l = limits();
        const rate = body.rate_per_minute;
        if (!Number.isInteger(rate) || rate < (Number(l.rate_min) || 10) || rate > (Number(l.rate_max) || 600)) return 'invalid_rate';
        if (body.expires_at && new Date(body.expires_at).getTime() <= Date.now()) return 'invalid_expiry';
        if (Array.isArray(body.allowed_ips) && !body.allowed_ips.length && !body.any_address) return 'addresses_required';
        return '';
    }

    // ---- rendering --------------------------------------------------------------------------------

    function toolHtml(tool) {
        const allowed = L().roleAllows(form.role, tool);
        const reason = L().needsText(form.role, tool);
        return `
            <li class="mcp-tool ${allowed ? '' : 'mcp-tool-disabled'}">
                <label>
                    <input type="checkbox" ${form.tools.has(tool.name) ? 'checked' : ''} ${allowed ? '' : 'disabled'}
                           data-on-change="Omnia.mcp.form.toggleTool" data-args="${esc(JSON.stringify([tool.name, '$checked']))}">
                    <span class="mcp-tool-name">${esc(L().toolName(tool))}</span>
                </label>
                <span class="mcp-tool-desc">${esc(L().toolDescription(tool))}</span>
                ${reason ? `<span class="mcp-tool-reason">🔒 ${esc(reason)}</span>` : ''}
            </li>`;
    }

    function groupHtml(action) {
        const list = tools().filter(tool => !!tool.action === action);
        if (!list.length) return '';
        return `
            <fieldset class="mcp-tool-group ${action ? 'mcp-tool-group-action' : ''}">
                <legend>${esc(t(action ? 'mcp.form.group.action' : 'mcp.form.group.read'))}</legend>
                <p class="mcp-hint">${esc(t(action ? 'mcp.form.group.action_help' : 'mcp.form.group.read_help'))}</p>
                <ul class="mcp-tool-list">${list.map(toolHtml).join('')}</ul>
            </fieldset>`;
    }

    function formHtml() {
        const l = limits();
        const isNew = form.mode === 'new';
        return `
            <div class="mcp-dialog">
                <h3>🤖 ${esc(isNew ? t('mcp.form.new_title') : t('mcp.form.edit_title', { name: form.originalName }))}</h3>
                <label class="mcp-field">
                    <span>${esc(t('mcp.form.name'))}</span>
                    <input type="text" class="panel-search-input" maxlength="${NAME_MAX}" autocomplete="off" spellcheck="false"
                           value="${esc(form.name)}" data-on-input="Omnia.mcp.form.setField" data-args='["name","$value"]'>
                    <small>${esc(t('mcp.form.name_help'))}</small>
                </label>
                <label class="mcp-field">
                    <span>${esc(t('mcp.form.role'))}</span>
                    <select class="panel-search-input" data-on-change="Omnia.mcp.form.setRole" data-args='["$value"]'>
                        ${L().ROLES.map(role => `<option value="${esc(role)}" ${form.role === role ? 'selected' : ''}>${esc(L().roleName(role))}</option>`).join('')}
                    </select>
                    <small>${esc(t('mcp.form.role_help'))}</small>
                </label>
                <div class="mcp-field">
                    <span>${esc(t('mcp.form.tools'))}</span>
                    ${groupHtml(false)}
                    ${groupHtml(true)}
                </div>
                <div class="mcp-field">
                    <label for="mcp-allowed-ips"><span>${esc(t('mcp.form.allowed_ips'))}</span></label>
                    ${S().listenerWarningHtml()}
                    <textarea id="mcp-allowed-ips" class="panel-search-input mcp-ips" rows="3" autocomplete="off" spellcheck="false" placeholder="192.0.2.50"
                              ${form.anyAddress ? 'disabled' : ''}
                              data-on-input="Omnia.mcp.form.setField" data-args='["allowedIps","$value"]'>${esc(form.allowedIps)}</textarea>
                    <small>${esc(t('mcp.form.allowed_ips_help'))}</small>
                    <label class="mcp-any-address">
                        <input type="checkbox" ${form.anyAddress ? 'checked' : ''}
                               data-on-change="Omnia.mcp.form.setAnyAddress" data-args='["$checked"]'>
                        <span>${esc(t('mcp.form.any_address'))}</span>
                    </label>
                    <small>${esc(t('mcp.form.any_address_help'))}</small>
                    ${form.legacyOpen ? `<small class="mcp-legacy-note">${esc(t('mcp.legacy_open_hint'))}</small>` : ''}
                </div>
                <div class="mcp-field-row">
                    <label class="mcp-field">
                        <span>${esc(t('mcp.form.rate'))}</span>
                        <input type="number" class="panel-search-input" min="${Number(l.rate_min) || 10}" max="${Number(l.rate_max) || 600}"
                               value="${esc(form.rate)}" data-on-input="Omnia.mcp.form.setField" data-args='["rate","$value"]'>
                        <small>${esc(t('mcp.form.rate_help', { min: Number(l.rate_min) || 10, max: Number(l.rate_max) || 600 }))}</small>
                    </label>
                    <label class="mcp-field">
                        <span>${esc(t('mcp.form.expires'))}</span>
                        <input type="date" class="panel-search-input" value="${esc(form.expires)}"
                               data-on-input="Omnia.mcp.form.setField" data-args='["expires","$value"]'>
                        <small>${esc(t('mcp.form.expires_help'))}</small>
                    </label>
                </div>
                ${form.error ? `<p class="mcp-error" role="alert">${esc(form.error)}</p>` : ''}
                <div class="mcp-dialog-actions">
                    <button type="button" class="panel-btn" data-on-click="Omnia.mcp.form.close">${esc(t('mcp.form.cancel'))}</button>
                    <button type="button" class="panel-btn primary" ${form.busy ? 'disabled' : ''} data-on-click="Omnia.mcp.form.submit">${esc(t(isNew ? 'mcp.form.create' : 'mcp.form.save'))}</button>
                </div>
            </div>`;
    }

    // The token, once, with ready snippets; `token` is a parameter only
    function tokenHtml(token, name) {
        const url = S().endpointUrl();
        const json = JSON.stringify({ mcpServers: { omnia: { type: 'http', url, headers: { Authorization: 'Bearer ' + token } } } }, null, 2);
        const command = `claude mcp add --transport http omnia ${url} --header "Authorization: Bearer ${token}"`;
        const enabled = !!(S().state.settings && S().state.settings.enabled);
        return `
            <div class="mcp-dialog mcp-token-once">
                <h3>🔑 ${esc(t('mcp.token.title', { name }))}</h3>
                <p class="mcp-warning">${esc(t('mcp.token.once'))}</p>
                <label class="mcp-field">
                    <span>${esc(t('mcp.token.label'))}</span>
                    <span class="mcp-copy-row">
                        <input type="text" id="mcp-token-value" class="panel-search-input mcp-token-value" readonly autocomplete="off" spellcheck="false" value="${esc(token)}">
                        <button type="button" class="panel-btn" data-on-click="Omnia.mcp.form.copy" data-args='["mcp-token-value"]'>${esc(t('mcp.token.copy'))}</button>
                    </span>
                </label>
                <h4>${esc(t('mcp.token.snippets'))}</h4>
                <p class="mcp-hint">${esc(t('mcp.token.snippet_claude'))}</p>
                <span class="mcp-copy-row">
                    <textarea id="mcp-snippet-claude" class="mcp-snippet" rows="2" readonly spellcheck="false">${esc(command)}</textarea>
                    <button type="button" class="panel-btn" data-on-click="Omnia.mcp.form.copy" data-args='["mcp-snippet-claude"]'>${esc(t('mcp.token.copy'))}</button>
                </span>
                <p class="mcp-hint">${esc(t('mcp.token.snippet_json'))}</p>
                <span class="mcp-copy-row">
                    <textarea id="mcp-snippet-json" class="mcp-snippet" rows="10" readonly spellcheck="false">${esc(json)}</textarea>
                    <button type="button" class="panel-btn" data-on-click="Omnia.mcp.form.copy" data-args='["mcp-snippet-json"]'>${esc(t('mcp.token.copy'))}</button>
                </span>
                ${enabled ? '' : `<p class="mcp-hint">${esc(t('mcp.token.snippet_off'))}</p>`}
                <div class="mcp-dialog-actions">
                    <button type="button" class="panel-btn primary" data-on-click="Omnia.mcp.form.close">${esc(t('mcp.token.done'))}</button>
                </div>
            </div>`;
    }

    function render() {
        const { content } = dialog();
        if (content && form) content.innerHTML = formHtml();
    }

    function show(markup) {
        const { overlay, content } = dialog();
        if (!overlay || !content) return false;
        content.innerHTML = markup;
        overlay.style.display = 'flex';
        return true;
    }

    // ---- opening and fields -----------------------------------------------------------------------

    function openNew() {
        form = {
            mode: 'new', id: null, name: '', originalName: '', role: DEFAULT_ROLE, tools: new Set(), unticked: new Set(),
            allowedIps: '', anyAddress: false, legacyOpen: false, rate: String(Number(limits().rate_default) || 60), expires: defaultExpiry(), error: '', busy: false
        };
        fitToRole();
        show(formHtml());
    }

    // the explicit "any address" choice as the server stores it
    function isAnyAddress(token) {
        const list = Array.isArray(token.allowed_ips) ? token.allowed_ips : [];
        return ANY_ADDRESS.every(entry => list.includes(entry)) && list.length === ANY_ADDRESS.length;
    }

    function openEdit(id) {
        const token = S().state.tokens.find(row => Number(row.id) === Number(id));
        if (!token) return;
        form = {
            mode: 'edit', id: Number(token.id), name: String(token.name || ''), originalName: String(token.name || ''),
            role: L().ROLES.includes(token.role) ? token.role : DEFAULT_ROLE,
            tools: new Set(Array.isArray(token.tools) ? token.tools : []), unticked: new Set(),
            allowedIps: isAnyAddress(token) ? '' : (Array.isArray(token.allowed_ips) ? token.allowed_ips : []).join('\n'),
            anyAddress: isAnyAddress(token), legacyOpen: !!token.legacy_open,
            rate: String(Number(token.rate_per_minute) || Number(limits().rate_default) || 60),
            expires: dateValue(token.expires_at), error: '', busy: false
        };
        fitToRole();
        show(formHtml());
    }

    // typed text is kept without a redraw, so the field keeps the focus
    function setField(field, value) {
        if (!form || !['name', 'allowedIps', 'rate', 'expires'].includes(field)) return;
        form[field] = String(value === null || value === undefined ? '' : value);
    }

    function setAnyAddress(checked) {
        if (!form) return;
        form.anyAddress = !!checked;
        render();
    }

    function setRole(role) {
        if (!form || !L().ROLES.includes(role)) return;
        form.role = role;
        fitToRole();
        render();
    }

    function toggleTool(name, checked) {
        if (!form) return;
        const tool = tools().find(item => item.name === name);
        if (!tool || !L().roleAllows(form.role, tool)) return;
        if (checked) {
            form.tools.add(name);
            form.unticked.delete(name);
        } else {
            form.tools.delete(name);
            form.unticked.add(name);
        }
        render();
    }

    // ---- saving -----------------------------------------------------------------------------------

    async function submit() {
        if (!form || form.busy) return;
        const body = payload();
        const problem = localError(body);
        if (problem) {
            form.error = L().errorText(problem, limits());
            render();
            return;
        }
        form.busy = true;
        form.error = '';
        render();
        const isNew = form.mode === 'new';
        const res = isNew
            ? await Omnia.api.post(API, body, { withStatus: true })
            : await Omnia.api.put(API + '/' + form.id, body, { withStatus: true });
        const data = res.data || {};
        if (!res.ok || (isNew && typeof data.token !== 'string')) {
            form.busy = false;
            form.error = L().errorText(data.code, limits());
            render();
            return;
        }
        const name = (data.token_info && data.token_info.name) || body.name;
        form = null;
        if (isNew) {
            show(tokenHtml(data.token, name));
            watchWipe();
        } else {
            closeDialog();
            L().toast(t('mcp.form.saved', { name }));
        }
        await S().refreshTokens();
    }

    // ---- closing ----------------------------------------------------------------------------------

    function wipe() {
        const { content } = dialog();
        if (content && content.querySelector && content.querySelector('.mcp-token-once')) content.innerHTML = '';
        if (wipeWatch) wipeWatch.disconnect();
        wipeWatch = null;
    }

    // Escape and a click outside hide the dialog without our buttons: the token goes with it
    function watchWipe() {
        const { overlay } = dialog();
        if (!overlay || typeof MutationObserver !== 'function') return;
        if (wipeWatch) wipeWatch.disconnect();
        wipeWatch = new MutationObserver(() => {
            if (overlay.style.display === 'none') wipe();
        });
        wipeWatch.observe(overlay, { attributes: true, attributeFilter: ['style'] });
    }

    function closeDialog() {
        const { overlay, content } = dialog();
        if (content) content.innerHTML = '';
        if (overlay) overlay.style.display = 'none';
    }

    function close() {
        form = null;
        closeDialog();
        wipe();
    }

    async function copy(elementId) {
        const el = document.getElementById(String(elementId));
        if (!el) return;
        try {
            await navigator.clipboard.writeText(el.value);
            L().toast(t('mcp.token.copied'));
        } catch (e) {
            if (typeof el.select === 'function') el.select();
            L().toast(t('mcp.token.copy_failed'), 'warning');
        }
    }

    Omnia.mcp = Omnia.mcp || {};
    Omnia.mcp.form = {
        openNew, openEdit, setField, setRole, setAnyAddress, toggleTool, submit, close, copy,
        payload, formHtml, tokenHtml, expiryValue, current: () => form
    };
})(window);
