// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Sicurezza Endpoint: agent groups. The "Groups" panel under the agents list (drawn by
// views/endpoint_agents.js, which passes the groups it loaded with GET /api/endpoint/groups) and the
// group choice of one agent in its details (views/endpoint_agent_detail.js). Admin only: create,
// rename and delete a group (a confirmation first), edit its file-integrity paths (one per line, as in
// Logs > File integrity), and set an agent's group (PUT /api/endpoint/agents/:id/group). The server
// checks every value again; its refusal codes are shown as texts. Names and paths are escaped.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const BASE = '/api/endpoint/';
    // literal key tables (the unused-key check reads keys as written)
    const ERROR_KEYS = {
        bad_name: 'endpoint.groups.error.bad_name', group_name_taken: 'endpoint.groups.error.name_taken',
        too_many_groups: 'endpoint.groups.error.too_many', group_not_found: 'endpoint.groups.error.not_found',
        agent_not_found: 'endpoint.groups.error.agent_not_found', agent_revoked: 'endpoint.groups.error.agent_revoked',
        bad_group: 'endpoint.groups.error.bad_group', nothing_to_change: 'endpoint.groups.error.nothing',
        bad_paths: 'logs.error.bad_paths', bad_path: 'logs.error.bad_path', too_many_paths: 'logs.error.too_many_paths',
        invalid_body: 'logs.error.invalid_body'
    };

    const state = { slot: null, data: null, editing: null, busy: false };

    function isAdmin() {
        return typeof window.canDo === 'function' && window.canDo('admin');
    }

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    function toast(message, type) {
        if (typeof window.showToast === 'function') window.showToast(message, type, 4500);
    }

    function limit(key, fallback) {
        return Number(state.data && state.data[key]) || fallback;
    }

    function groupsOf() {
        return state.data && Array.isArray(state.data.groups) ? state.data.groups : [];
    }

    /// The agent with this id from the agents list of the page (its group is there), or null.
    function agentOf(id) {
        const agents = Omnia.endpoint.agents && Omnia.endpoint.agents.state && Omnia.endpoint.agents.state.data;
        return agents && Array.isArray(agents.agents) ? agents.agents.find(a => Number(a.id) === Number(id)) || null : null;
    }

    function renderNameEditor(g) {
        const busy = state.busy ? 'disabled' : '';
        return `<div class="endpoint-actions">
            <label>${esc(t('endpoint.groups.name_label'))}
                <input type="text" id="endpoint-group-name-${Number(g.id)}" value="${esc(g.name)}" maxlength="${esc(limit('max_name_chars', 60))}" autocomplete="off" spellcheck="false" ${busy}>
            </label>
            <button type="button" class="btn" ${busy} data-on-click="Omnia.endpoint.groups.saveName" data-args="${esc(JSON.stringify([g.id]))}">${esc(t('endpoint.groups.save'))}</button>
            <button type="button" class="btn" data-on-click="Omnia.endpoint.groups.cancel" data-args="${esc(JSON.stringify([]))}">${esc(t('endpoint.groups.cancel'))}</button>
        </div>`;
    }

    function renderPathsEditor(g) {
        const busy = state.busy ? 'disabled' : '';
        return `<tr><td colspan="4" class="endpoint-group-editor">
            <label>${esc(t('endpoint.groups.paths_label'))}
                <textarea id="endpoint-group-paths-${Number(g.id)}" rows="6" maxlength="20000" spellcheck="false" ${busy}>${esc((g.fim_paths || []).join('\n'))}</textarea>
            </label>
            <p class="endpoint-muted">${esc(t('endpoint.groups.paths_help', { max: limit('max_paths', 64) }))}</p>
            <div class="endpoint-actions">
                <button type="button" class="btn" ${busy} data-on-click="Omnia.endpoint.groups.savePaths" data-args="${esc(JSON.stringify([g.id]))}">${esc(t('endpoint.groups.save'))}</button>
                <button type="button" class="btn" data-on-click="Omnia.endpoint.groups.cancel" data-args="${esc(JSON.stringify([]))}">${esc(t('endpoint.groups.cancel'))}</button>
            </div></td></tr>`;
    }

    function renderActions(g) {
        const busy = state.busy ? 'disabled' : '';
        return `<div class="endpoint-actions">
            <button type="button" class="btn" ${busy} data-on-click="Omnia.endpoint.groups.editName" data-args="${esc(JSON.stringify([g.id]))}">${esc(t('endpoint.groups.rename'))}</button>
            <button type="button" class="btn" ${busy} data-on-click="Omnia.endpoint.groups.editPaths" data-args="${esc(JSON.stringify([g.id]))}">${esc(t('endpoint.groups.edit_paths'))}</button>
            <button type="button" class="btn btn-danger" ${busy} data-on-click="Omnia.endpoint.groups.remove" data-args="${esc(JSON.stringify([g.id]))}">${esc(t('endpoint.groups.delete'))}</button>
        </div>`;
    }

    function renderGroup(g) {
        const mode = state.editing && Number(state.editing.id) === Number(g.id) ? state.editing.mode : null;
        const paths = Array.isArray(g.fim_paths) ? g.fim_paths.length : 0;
        let cell = renderActions(g);
        if (mode === 'name') cell = renderNameEditor(g);
        const row = `<tr><td>${esc(g.name)}</td><td>${esc(Number(g.members) || 0)}</td><td>${esc(paths)}</td><td>${cell}</td></tr>`;
        return mode === 'paths' ? row + renderPathsEditor(g) : row;
    }

    function renderCreate() {
        const busy = state.busy ? 'disabled' : '';
        return `<div class="endpoint-actions endpoint-group-create">
            <label>${esc(t('endpoint.groups.new_label'))}
                <input type="text" id="endpoint-group-new" maxlength="${esc(limit('max_name_chars', 60))}" autocomplete="off" spellcheck="false" ${busy}>
            </label>
            <button type="button" class="btn btn-primary" ${busy} data-on-click="Omnia.endpoint.groups.create">${esc(t('endpoint.groups.create'))}</button>
            <span class="endpoint-muted">${esc(t('endpoint.groups.count', { n: groupsOf().length, max: limit('max_groups', 100) }))}</span>
        </div>`;
    }

    function renderTable(groups) {
        if (!groups.length) return `<p class="endpoint-muted">${esc(t('endpoint.groups.empty'))}</p>`;
        const head = ['endpoint.groups.col.name', 'endpoint.groups.col.agents', 'endpoint.groups.col.paths', 'endpoint.groups.col.actions']
            .map(k => `<th scope="col">${esc(t(k))}</th>`).join('');
        return `<div class="table-scroll"><table class="data-table"><thead><tr>${head}</tr></thead><tbody>${groups.map(renderGroup).join('')}</tbody></table></div>`;
    }

    function render() {
        if (!state.slot) return;
        if (!isAdmin()) {
            state.slot.innerHTML = '';
            return;
        }
        state.slot.innerHTML = `<section class="endpoint-groups" aria-live="polite">
            <h4>${esc(t('endpoint.groups.title'))}</h4>
            <p class="endpoint-muted">${esc(t('endpoint.groups.help'))}</p>
            ${state.data ? `${renderCreate()}${renderTable(groupsOf())}` : `<p class="endpoint-bad" role="alert">${esc(t('endpoint.groups.load_error'))}</p>`}
        </section>`;
    }

    /// Called by views/endpoint_agents.js after each load, with the groups it loaded (null on error).
    function attach(slot, data) {
        state.slot = slot || null;
        state.data = data && typeof data === 'object' ? data : null;
        render();
    }

    /// Forgets an open edit (the page was shown again).
    function reset() {
        state.editing = null;
    }

    function failure(res, fallbackKey) {
        if (res && res.status === 403) return;
        const code = res && res.data && (res.data.code || res.data.detail);
        toast(ERROR_KEYS[code] ? t(ERROR_KEYS[code]) : t(fallbackKey), 'error');
    }

    /// Runs one change; on success the page reloads (agents, groups and filter follow).
    async function send(task, okKey, failKey) {
        if (!isAdmin() || state.busy) return false;
        state.busy = true;
        render();
        const res = await task().catch(() => null);
        state.busy = false;
        if (res && res.ok) {
            state.editing = null;
            toast(t(okKey), 'success');
            if (Omnia.endpoint.agents) await Omnia.endpoint.agents.load();
            return true;
        }
        failure(res, failKey);
        render();
        return false;
    }

    function inputValue(id) {
        const box = state.slot && state.slot.querySelector(id);
        return box ? box.value : '';
    }

    function create() {
        const name = inputValue('#endpoint-group-new');
        return send(() => Omnia.api.post(BASE + 'groups', { name }, { withStatus: true }), 'endpoint.groups.created', 'endpoint.groups.save_error');
    }

    function editName(id) {
        state.editing = { id: Number(id), mode: 'name' };
        render();
    }

    function editPaths(id) {
        state.editing = { id: Number(id), mode: 'paths' };
        render();
    }

    function cancel() {
        state.editing = null;
        render();
    }

    function saveName(id) {
        const name = inputValue(`#endpoint-group-name-${Number(id)}`);
        return send(() => Omnia.api.put(`${BASE}groups/${Number(id)}`, { name }, { withStatus: true }), 'endpoint.groups.saved', 'endpoint.groups.save_error');
    }

    function savePaths(id) {
        const paths = inputValue(`#endpoint-group-paths-${Number(id)}`).split('\n').map(s => s.trim()).filter(Boolean);
        return send(() => Omnia.api.put(`${BASE}groups/${Number(id)}`, { fim_paths: paths }, { withStatus: true }), 'endpoint.groups.saved', 'endpoint.groups.save_error');
    }

    async function remove(id) {
        if (!isAdmin() || state.busy) return;
        const ok = await window.showConfirmDialog({ message: t('endpoint.groups.delete_confirm'), variant: 'danger' });
        if (!ok) return;
        return send(() => Omnia.api.delete(`${BASE}groups/${Number(id)}`, {}, { withStatus: true }), 'endpoint.groups.deleted', 'endpoint.groups.save_error');
    }

    /// The group choice of one agent, for its details panel (Admin only; none for a revoked agent).
    function agentPicker(agentId) {
        const agent = agentOf(agentId);
        if (!isAdmin() || !state.data || !agent || agent.revoked) return '';
        const current = agent.group_id === null || agent.group_id === undefined ? null : Number(agent.group_id);
        const busy = state.busy ? 'disabled' : '';
        const options = [`<option value=""${current === null ? ' selected' : ''}>${esc(t('endpoint.groups.none'))}</option>`]
            .concat(groupsOf().map(g => `<option value="${Number(g.id)}"${Number(g.id) === current ? ' selected' : ''}>${esc(g.name)}</option>`))
            .join('');
        return `<div class="endpoint-actions endpoint-group-pick"><label>${esc(t('endpoint.groups.agent_label'))}
            <select id="endpoint-agent-group-select" ${busy} data-on-change="Omnia.endpoint.groups.setAgentGroup" data-args="${esc(JSON.stringify(['$value', Number(agentId)]))}">${options}</select>
        </label></div>`;
    }

    /// `value` is the select's choice: "" for no group, else the group id.
    function setAgentGroup(value, agentId) {
        const raw = String(value === null || value === undefined ? '' : value);
        const groupId = raw === '' ? null : Number(raw);
        return send(() => Omnia.api.put(`${BASE}agents/${Number(agentId)}/group`, { group_id: groupId }, { withStatus: true }), 'endpoint.groups.agent_saved', 'endpoint.groups.save_error');
    }

    Omnia.endpoint = Omnia.endpoint || {};
    Omnia.endpoint.groups = { attach, reset, agentPicker, create, editName, editPaths, cancel, saveName, savePaths, remove, setAgentGroup, state };
})(window);
