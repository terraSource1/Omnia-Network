// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Agent Shield: inventory tab. Every AI agent of the company: `managed` (run in Omnia's sandbox) or
// `external` (recorded only), with its rule-based risk and the reasons behind it.
// GET /api/agent-shield/agents (through the view), POST agents, PUT agents/:id, DELETE agents/:id
// (only when the agent is not running, with confirmation). The add/edit form keeps its own slot,
// so the 5 s poll never wipes what the Admin is typing.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const COLUMNS = ['agent_shield.col.name', 'agent_shield.col.kind', 'agent_shield.col.owner', 'agent_shield.col.risk',
        'agent_shield.col.status', 'agent_shield.col.version', 'agent_shield.col.review_due', 'agent_shield.col.actions'];
    const LIMITS = { mem: [64, 2048, 512], nproc: [4, 256, 64], runtime: [0, 10080, 0] };
    const MAX_ARGS = 32;
    const MAX_ARG_LEN = 512;

    const state = { slot: null, editingId: null, saving: false };

    const ui = () => Omnia.agentShield.ui;
    const L = () => Omnia.agentShield.labels;
    const esc = value => ui().esc(value);
    const view = () => Omnia.agentShield.view;

    function versionCell(agent) {
        if (agent.kind !== 'managed') return `<span class="as-muted">—</span>`;
        const v = agent.current_version;
        if (!v) return `<span class="as-muted">${esc(t('agent_shield.no_version'))}</span>`;
        return `v${Number(v.version_no)} ${ui().integrityBadge(agent)}`;
    }

    function row(agent) {
        const id = Number(agent.id);
        const running = agent.status === 'running' || agent.status === 'starting';
        const del = running ? '' : `<button type="button" class="btn as-btn-small as-btn-danger" data-on-click="Omnia.agentShield.inventory.remove" data-args="${esc(JSON.stringify([id]))}">${esc(t('agent_shield.action.delete'))}</button>`;
        return `<tr>
            <td><strong>${esc(agent.name)}</strong>${agent.vendor ? `<div class="as-muted">${esc(agent.vendor)}</div>` : ''}</td>
            <td>${esc(ui().label(L().KIND, agent.kind))}</td>
            <td>${agent.owner ? esc(agent.owner) : `<span class="as-muted">${esc(t('agent_shield.no_owner'))}</span>`}</td>
            <td>${ui().riskBadge(agent)}${ui().reasonsList(agent)}</td>
            <td>${agent.kind === 'managed' ? ui().statusBadge(agent) : `<span class="as-muted">—</span>`}</td>
            <td>${versionCell(agent)}</td>
            <td>${esc(agent.review_due || '—')}</td>
            <td class="as-actions">
                <button type="button" class="btn as-btn-small" data-on-click="Omnia.agentShield.view.openAgent" data-args="${esc(JSON.stringify([id]))}">${esc(t('agent_shield.action.open'))}</button>
                <button type="button" class="btn as-btn-small" data-on-click="Omnia.agentShield.inventory.edit" data-args="${esc(JSON.stringify([id]))}">${esc(t('agent_shield.action.edit'))}</button>
                ${del}
            </td>
        </tr>`;
    }

    function tableHtml() {
        const list = view().agents();
        if (!view().isLoaded()) return `<p class="as-muted">${esc(t('loading'))}</p>`;
        if (!list.length) return `<p class="as-muted">${esc(t('agent_shield.inventory.empty'))}</p>`;
        const head = COLUMNS.map(k => `<th scope="col">${esc(t(k))}</th>`).join('');
        return `<div class="as-table-wrap"><table class="as-table"><thead><tr>${head}</tr></thead><tbody>${list.map(row).join('')}</tbody></table></div>`;
    }

    function render() {
        if (!state.slot) return;
        state.slot.innerHTML = `
            <div class="as-panel-head">
                <p class="as-muted">${esc(t('agent_shield.inventory.help'))}</p>
                <button type="button" class="btn btn-primary" data-on-click="Omnia.agentShield.inventory.add">${esc(t('agent_shield.inventory.add'))}</button>
            </div>
            <div id="as-inv-form"></div>
            <div id="as-inv-table" aria-live="polite">${tableHtml()}</div>`;
    }

    function mount(slot) {
        state.slot = slot;
        state.editingId = null;
        render();
    }

    function refresh() {
        const table = state.slot && state.slot.querySelector('#as-inv-table');
        if (table) table.innerHTML = tableHtml();
    }

    function field(name) {
        return state.slot ? state.slot.querySelector(`#as-inv-${name}`) : null;
    }

    function checkboxes(name, table, selectedIds) {
        return Object.keys(table).map(id => `<label class="as-check"><input type="checkbox" name="as-inv-${esc(name)}" value="${esc(id)}" ${selectedIds.includes(id) ? 'checked' : ''}> ${esc(t(table[id]))}</label>`).join('');
    }

    function textInput(name, labelKey, value, extra) {
        return `<label><span>${esc(t(labelKey))}</span><input type="text" id="as-inv-${esc(name)}" value="${esc(value || '')}" ${extra || ''}></label>`;
    }

    function numberInput(name, labelKey, value, range) {
        return `<label><span>${esc(t(labelKey))}</span><input type="number" id="as-inv-${esc(name)}" min="${Number(range[0])}" max="${Number(range[1])}" step="1" value="${esc(value)}"></label>`;
    }

    function entryText(agent) {
        let list = agent && agent.entry_command;
        if (typeof list === 'string') {
            try { list = JSON.parse(list); } catch (e) { list = []; }
        }
        return Array.isArray(list) ? list.map(String).join('\n') : '';
    }

    function limitValue(agent, key, range) {
        const n = agent ? Number(agent[key]) : NaN;
        return Number.isFinite(n) ? n : range[2];
    }

    function formHtml(agent) {
        const a = agent || {};
        const editing = !!agent;
        const kind = a.kind === 'external' ? 'external' : 'managed';
        const kindOptions = Object.keys(L().KIND).map(k => `<option value="${esc(k)}" ${k === kind ? 'selected' : ''}>${esc(t(L().KIND[k]))}</option>`).join('');
        return `<form class="glass-panel as-panel as-form" data-on-submit="Omnia.agentShield.inventory.save" data-prevent="1" autocomplete="off" aria-labelledby="as-inv-form-title">
            <h3 id="as-inv-form-title">${esc(editing ? t('agent_shield.form.edit_title', { name: String(a.name || '') }) : t('agent_shield.form.add_title'))}</h3>
            <div class="as-grid">
                ${textInput('name', 'agent_shield.form.name', a.name, 'required maxlength="100"')}
                <label><span>${esc(t('agent_shield.form.kind'))}</span><select id="as-inv-kind" ${editing ? 'disabled' : ''} data-on-change="Omnia.agentShield.inventory.kindChanged" data-args="${esc(JSON.stringify(['$el']))}">${kindOptions}</select></label>
                ${textInput('owner', 'agent_shield.form.owner', a.owner, 'maxlength="100"')}
                ${textInput('vendor', 'agent_shield.form.vendor', a.vendor, 'maxlength="100"')}
                ${textInput('runs_where', 'agent_shield.form.runs_where', a.runs_where, 'maxlength="200"')}
                <label><span>${esc(t('agent_shield.form.review_due'))}</span><input type="date" id="as-inv-review_due" value="${esc(a.review_due || '')}"></label>
            </div>
            <label><span>${esc(t('agent_shield.form.description'))}</span><textarea id="as-inv-description" rows="2" maxlength="2000">${esc(a.description || '')}</textarea></label>
            <fieldset><legend>${esc(t('agent_shield.form.data_access'))}</legend>${checkboxes('data_access', L().DATA_ACCESS, ui().ids(a.data_access))}</fieldset>
            <fieldset><legend>${esc(t('agent_shield.form.permissions'))}</legend>${checkboxes('permissions', L().PERMISSIONS, ui().ids(a.permissions))}</fieldset>
            <fieldset id="as-inv-managed" ${kind === 'managed' ? '' : 'hidden'}>
                <legend>${esc(t('agent_shield.form.run_settings'))}</legend>
                <label><span>${esc(t('agent_shield.form.entry_command'))}</span><textarea id="as-inv-entry" rows="3" spellcheck="false" class="as-mono" placeholder="python3&#10;main.py">${esc(entryText(a))}</textarea></label>
                <p class="as-muted">${esc(t('agent_shield.form.entry_help'))}</p>
                <div class="as-grid">
                    ${numberInput('mem', 'agent_shield.form.mem_limit', limitValue(a, 'mem_limit_mb', LIMITS.mem), LIMITS.mem)}
                    ${numberInput('nproc', 'agent_shield.form.nproc_limit', limitValue(a, 'nproc_limit', LIMITS.nproc), LIMITS.nproc)}
                    ${numberInput('runtime', 'agent_shield.form.max_runtime', limitValue(a, 'max_runtime_min', LIMITS.runtime), LIMITS.runtime)}
                </div>
            </fieldset>
            <p id="as-inv-error" class="as-error" role="alert"></p>
            <div class="as-form-buttons">
                <button type="submit" id="as-inv-save" class="btn btn-primary">${esc(t('agent_shield.action.save'))}</button>
                <button type="button" class="btn" data-on-click="Omnia.agentShield.inventory.closeForm">${esc(t('agent_shield.action.cancel'))}</button>
            </div>
        </form>`;
    }

    function openForm(agent) {
        const slot = state.slot && state.slot.querySelector('#as-inv-form');
        if (!slot) return;
        state.editingId = agent ? Number(agent.id) : null;
        slot.innerHTML = formHtml(agent);
        const name = field('name');
        if (name) name.focus();
    }

    function add() {
        openForm(null);
    }

    function edit(id) {
        const agent = view().agentById(id);
        if (!agent) return;
        if (!state.slot || !state.slot.querySelector('#as-inv-form')) view().showTab('inventory');
        openForm(agent);
    }

    function closeForm() {
        const slot = state.slot && state.slot.querySelector('#as-inv-form');
        if (slot) slot.innerHTML = '';
        state.editingId = null;
    }

    function kindChanged(el) {
        const box = field('managed');
        if (box && el) box.hidden = el.value !== 'managed';
    }

    function checked(name) {
        if (!state.slot) return [];
        return [...state.slot.querySelectorAll(`input[name="as-inv-${name}"]:checked`)].map(el => el.value);
    }

    function intIn(name, range) {
        const el = field(name);
        const n = Number(el ? el.value : NaN);
        if (!Number.isInteger(n) || n < range[0] || n > range[1]) return null;
        return n;
    }

    // one argument per line, never a shell line: the server runs the list as it is
    function entryCommand() {
        const el = field('entry');
        const list = String(el ? el.value : '').split('\n').map(s => s.trim()).filter(Boolean);
        if (list.length > MAX_ARGS || list.some(s => s.length > MAX_ARG_LEN)) return null;
        return list;
    }

    function body() {
        const kind = state.editingId !== null ? (view().agentById(state.editingId) || {}).kind : field('kind').value;
        const out = {
            name: field('name').value.trim(),
            kind,
            owner: field('owner').value.trim(),
            vendor: field('vendor').value.trim(),
            runs_where: field('runs_where').value.trim(),
            review_due: field('review_due').value || null,
            description: field('description').value.trim(),
            data_access: checked('data_access'),
            permissions: checked('permissions')
        };
        if (kind !== 'managed') return { body: out };
        const entry = entryCommand();
        const mem = intIn('mem', LIMITS.mem);
        const nproc = intIn('nproc', LIMITS.nproc);
        const runtime = intIn('runtime', LIMITS.runtime);
        if (entry === null) return { error: 'agent_shield.error.invalid_entry_command' };
        if (mem === null || nproc === null || runtime === null) return { error: 'agent_shield.error.invalid_limits' };
        const run = { entry_command: entry, mem_limit_mb: mem, nproc_limit: nproc, max_runtime_min: runtime };
        // an edit leaves out what the list answer did not carry and the Admin left empty or at its default,
        // so a partial PUT never overwrites a stored value with a placeholder
        const editing = state.editingId !== null ? view().agentById(state.editingId) : null;
        const defaults = { entry_command: null, mem_limit_mb: LIMITS.mem[2], nproc_limit: LIMITS.nproc[2], max_runtime_min: LIMITS.runtime[2] };
        const kept = Object.keys(run).filter(key => {
            if (!editing || editing[key] !== undefined) return true;
            return key === 'entry_command' ? entry.length > 0 : run[key] !== defaults[key];
        });
        return { body: Object.assign(out, ...kept.map(key => ({ [key]: run[key] }))) };
    }

    function showError(text) {
        const el = field('error');
        if (el) el.textContent = text;
    }

    async function save() {
        if (state.saving || !field('name')) return;
        const built = body();
        if (built.error) return showError(t(built.error));
        if (!built.body.name) return showError(t('agent_shield.error.invalid_name'));
        state.saving = true;
        const button = field('save');
        if (button) button.disabled = true;
        try {
            const base = `/api/agent-shield/agents`;
            if (state.editingId !== null) await Omnia.api.put(`${base}/${Number(state.editingId)}`, built.body);
            else await Omnia.api.post(base, built.body);
            ui().toast(t('agent_shield.saved'), 'success');
            closeForm();
            await view().reload();
        } catch (e) {
            console.debug('Agent Shield agent not saved', e);
            showError(ui().errorText(e, 'agent_shield.error.save_failed'));
            if (button) button.disabled = false;
        }
        state.saving = false;
    }

    async function remove(id) {
        const agent = view().agentById(id);
        if (!agent) return;
        const ok = await ui().confirmDanger('agent_shield.delete.confirm_title', t('agent_shield.delete.confirm_text', { name: String(agent.name || '') }), 'agent_shield.action.delete');
        if (!ok) return;
        try {
            await Omnia.api.delete(`/api/agent-shield/agents/${Number(id)}`);
            ui().toast(t('agent_shield.deleted'), 'success');
        } catch (e) {
            console.debug('Agent Shield agent not deleted', e);
            ui().toast(ui().errorText(e), 'error');
        }
        await view().reload();
    }

    Omnia.agentShield = Omnia.agentShield || {};
    Omnia.agentShield.inventory = { mount, refresh, add, edit, closeForm, kindChanged, save, remove };
})(window);
