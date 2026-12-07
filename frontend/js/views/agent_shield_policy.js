// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Agent Shield: the policy of one managed agent, shown in the detail tab.
// - Egress allow-list: GET|POST agents/:id/egress, DELETE agents/:id/egress/:eid ({host, port, internal});
//   the agent reaches the network only through Omnia's proxy and only these hosts.
// - Upstream secrets: GET|POST agents/:id/upstreams, DELETE agents/:id/upstreams/:uid. The secret is
//   write-only: GET answers `has_secret: true`, never the value; the field is an `omnia-secret` text
//   input (never a password-type field: no browser may save it) and is cleared after sending.
// - Tool rules of the guard: GET|POST agents/:id/tool-rules, DELETE agents/:id/tool-rules/:rid
//   ({tool_pattern, level}); with no matching rule the level is `confirm`.
// These lists only change by an Admin: they are loaded on mount and after a change, not polled.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    // list id → [answer key, title key, help key]
    const LISTS = {
        egress: ['egress', 'agent_shield.egress.title', 'agent_shield.egress.help'],
        upstreams: ['upstreams', 'agent_shield.upstream.title', 'agent_shield.upstream.help'],
        rules: ['rules', 'agent_shield.rules.title', 'agent_shield.rules.help']
    };

    const state = { slot: null, agentId: null, data: { egress: [], upstreams: [], rules: [] }, errors: {}, saving: false };

    const ui = () => Omnia.agentShield.ui;
    const L = () => Omnia.agentShield.labels;
    const esc = value => ui().esc(value);

    function listPath(list) {
        const id = Number(state.agentId);
        if (list === 'egress') return `/api/agent-shield/agents/${id}/egress`;
        if (list === 'upstreams') return `/api/agent-shield/agents/${id}/upstreams`;
        return `/api/agent-shield/agents/${id}/tool-rules`;
    }

    function removeButton(list, id) {
        return `<button type="button" class="btn as-btn-small as-btn-danger" data-on-click="Omnia.agentShield.policy.remove" data-args="${esc(JSON.stringify([list, Number(id)]))}">${esc(t('agent_shield.action.remove'))}</button>`;
    }

    function egressRow(e) {
        const internal = Number(e.internal) === 1 || e.internal === true;
        return `<tr>
            <td><code>${esc(e.host)}</code></td>
            <td>${Number(e.port)}</td>
            <td>${internal ? `<span class="as-badge as-risk-medium">${esc(t('agent_shield.egress.internal'))}</span>` : ''}</td>
            <td>${removeButton('egress', e.id)}</td>
        </tr>`;
    }

    function upstreamRow(u) {
        const proxyPath = `$OMNIA_SHIELD_URL/u/${u.name || ''}/…`;
        return `<tr>
            <td><strong>${esc(u.name)}</strong><div class="as-muted as-mono">${esc(proxyPath)}</div></td>
            <td><code>${esc(u.base_url)}</code></td>
            <td><code>${esc(u.header_name)}</code></td>
            <td>${u.has_secret ? esc(t('agent_shield.upstream.secret_set')) : `<span class="as-muted">${esc(t('agent_shield.upstream.secret_missing'))}</span>`}</td>
            <td>${removeButton('upstreams', u.id)}</td>
        </tr>`;
    }

    function ruleRow(r) {
        const level = L().LEVEL[r.level] ? String(r.level) : '';
        const badge = ui().badge(ui().label(L().LEVEL, r.level), `as-level-${level || 'unknown'}`, level ? t(L().LEVEL_HELP[level]) : '');
        return `<tr>
            <td><code>${esc(r.tool_pattern)}</code></td>
            <td>${badge}</td>
            <td>${removeButton('rules', r.id)}</td>
        </tr>`;
    }

    const ROWS = { egress: egressRow, upstreams: upstreamRow, rules: ruleRow };
    const HEADS = {
        egress: ['agent_shield.col.host', 'agent_shield.col.port', 'agent_shield.col.internal', 'agent_shield.col.actions'],
        upstreams: ['agent_shield.col.name', 'agent_shield.col.base_url', 'agent_shield.col.header', 'agent_shield.col.secret', 'agent_shield.col.actions'],
        rules: ['agent_shield.col.tool_pattern', 'agent_shield.col.level', 'agent_shield.col.actions']
    };

    function tableHtml(list) {
        if (state.errors[list]) return `<p class="as-muted">${esc(t('agent_shield.policy.load_error'))}</p>`;
        const items = state.data[list];
        if (!items.length) return `<p class="as-muted">${esc(t('agent_shield.policy.empty'))}</p>`;
        const head = HEADS[list].map(k => `<th scope="col">${esc(t(k))}</th>`).join('');
        return `<div class="as-table-wrap"><table class="as-table"><thead><tr>${head}</tr></thead><tbody>${items.map(ROWS[list]).join('')}</tbody></table></div>`;
    }

    function egressForm() {
        return `<form class="as-inline-form" data-on-submit="Omnia.agentShield.policy.addEgress" data-prevent="1" autocomplete="off">
            <label><span>${esc(t('agent_shield.col.host'))}</span><input type="text" id="as-p-egress-host" maxlength="253" spellcheck="false" placeholder="api.example.com" required></label>
            <label><span>${esc(t('agent_shield.col.port'))}</span><input type="number" id="as-p-egress-port" min="1" max="65535" value="443" required></label>
            <label class="as-check"><input type="checkbox" id="as-p-egress-internal"> ${esc(t('agent_shield.egress.internal'))}</label>
            <button type="submit" class="btn as-btn-small">${esc(t('agent_shield.action.add'))}</button>
            <p class="as-muted">${esc(t('agent_shield.egress.internal_help'))}</p>
        </form>`;
    }

    function upstreamForm() {
        return `<form class="as-inline-form" data-on-submit="Omnia.agentShield.policy.addUpstream" data-prevent="1" autocomplete="off">
            <label><span>${esc(t('agent_shield.col.name'))}</span><input type="text" id="as-p-up-name" maxlength="64" spellcheck="false" placeholder="openai" required></label>
            <label><span>${esc(t('agent_shield.col.base_url'))}</span><input type="url" id="as-p-up-url" maxlength="512" spellcheck="false" placeholder="https://api.example.com" required></label>
            <label><span>${esc(t('agent_shield.col.header'))}</span><input type="text" id="as-p-up-header" maxlength="64" spellcheck="false" value="Authorization" required></label>
            <label><span>${esc(t('agent_shield.col.secret'))}</span><input type="text" id="as-p-up-secret" class="omnia-secret" autocomplete="off" spellcheck="false" maxlength="4096" required></label>
            <button type="submit" class="btn as-btn-small">${esc(t('agent_shield.action.add'))}</button>
            <p class="as-muted">${esc(t('agent_shield.upstream.secret_help'))}</p>
        </form>`;
    }

    function ruleForm() {
        const options = Object.keys(L().LEVEL).map(k => `<option value="${esc(k)}" ${k === 'confirm' ? 'selected' : ''}>${esc(t(L().LEVEL[k]))}</option>`).join('');
        const help = Object.keys(L().LEVEL_HELP).map(k => `<li><strong>${esc(t(L().LEVEL[k]))}</strong>: ${esc(t(L().LEVEL_HELP[k]))}</li>`).join('');
        return `<form class="as-inline-form" data-on-submit="Omnia.agentShield.policy.addRule" data-prevent="1" autocomplete="off">
            <label><span>${esc(t('agent_shield.col.tool_pattern'))}</span><input type="text" id="as-p-rule-pattern" maxlength="129" spellcheck="false" placeholder="email.send" required></label>
            <label><span>${esc(t('agent_shield.col.level'))}</span><select id="as-p-rule-level">${options}</select></label>
            <button type="submit" class="btn as-btn-small">${esc(t('agent_shield.action.add'))}</button>
        </form>
        <ul class="as-muted as-level-help">${help}</ul>`;
    }

    const FORMS = { egress: egressForm, upstreams: upstreamForm, rules: ruleForm };

    function render() {
        if (!state.slot) return;
        state.slot.innerHTML = Object.keys(LISTS).map(list => `
            <div class="glass-panel as-panel">
                <h3>${esc(t(LISTS[list][1]))}</h3>
                <p class="as-muted">${esc(t(LISTS[list][2]))}</p>
                <div id="as-p-${esc(list)}-table">${tableHtml(list)}</div>
                ${FORMS[list]()}
            </div>`).join('');
    }

    function renderTable(list) {
        const el = state.slot && state.slot.querySelector(`#as-p-${list}-table`);
        if (el) el.innerHTML = tableHtml(list);
    }

    async function load(list) {
        try {
            state.data[list] = ui().listOf(await Omnia.api.get(listPath(list)), LISTS[list][0]);
            state.errors[list] = false;
        } catch (e) {
            console.debug(`Agent Shield ${list} not loaded`, e);
            state.errors[list] = true;
        }
        renderTable(list);
    }

    async function mount(slot, agentId) {
        if (!slot) return;
        state.slot = slot;
        if (state.agentId !== Number(agentId)) {
            state.agentId = Number(agentId);
            state.data = { egress: [], upstreams: [], rules: [] };
        }
        render();
        await Promise.all(Object.keys(LISTS).map(load));
    }

    function value(id) {
        const el = state.slot && state.slot.querySelector(`#${id}`);
        return el ? el.value.trim() : '';
    }

    async function send(list, body, clearIds) {
        if (state.saving) return;
        state.saving = true;
        try {
            await Omnia.api.post(listPath(list), body);
            ui().toast(t('agent_shield.saved'), 'success');
            for (const id of clearIds) {
                const el = state.slot && state.slot.querySelector(`#${id}`);
                if (el) el.value = '';
            }
        } catch (e) {
            console.debug(`Agent Shield ${list} not added`, e);
            ui().toast(ui().errorText(e, 'agent_shield.error.save_failed'), 'error');
        }
        state.saving = false;
        await load(list);
        await Omnia.agentShield.view.reload();
    }

    async function addEgress() {
        const host = value('as-p-egress-host').toLowerCase();
        const port = Number(value('as-p-egress-port'));
        const box = state.slot && state.slot.querySelector('#as-p-egress-internal');
        if (!host || !Number.isInteger(port) || port < 1 || port > 65535) {
            ui().toast(t(host ? 'agent_shield.error.invalid_port' : 'agent_shield.error.invalid_host'), 'error');
            return;
        }
        await send('egress', { host, port, internal: !!(box && box.checked) }, ['as-p-egress-host']);
    }

    async function addUpstream() {
        const secretEl = state.slot && state.slot.querySelector('#as-p-up-secret');
        const body = {
            name: value('as-p-up-name'),
            base_url: value('as-p-up-url'),
            header_name: value('as-p-up-header'),
            secret: secretEl ? secretEl.value : ''
        };
        if (!/^https:\/\//i.test(body.base_url)) {
            ui().toast(t('agent_shield.error.invalid_url'), 'error');
            return;
        }
        if (!body.secret) {
            ui().toast(t('agent_shield.error.secret_missing'), 'error');
            return;
        }
        // the secret never stays in the page: cleared whether the server took it or not
        if (secretEl) secretEl.value = '';
        await send('upstreams', body, ['as-p-up-name', 'as-p-up-url']);
    }

    async function addRule() {
        const pattern = value('as-p-rule-pattern');
        const level = value('as-p-rule-level');
        if (!/^[A-Za-z0-9._:/-]{1,128}\*?$|^\*$/.test(pattern)) {
            ui().toast(t('agent_shield.error.invalid_pattern'), 'error');
            return;
        }
        await send('rules', { tool_pattern: pattern, level }, ['as-p-rule-pattern']);
    }

    async function remove(list, id) {
        if (!LISTS[list]) return;
        const ok = await ui().confirmDanger('agent_shield.policy.remove_title', t('agent_shield.policy.remove_text'), 'agent_shield.action.remove');
        if (!ok) return;
        try {
            await Omnia.api.delete(`${listPath(list)}/${Number(id)}`);
            ui().toast(t('agent_shield.removed'), 'success');
        } catch (e) {
            console.debug(`Agent Shield ${list} entry not removed`, e);
            ui().toast(ui().errorText(e), 'error');
        }
        await load(list);
        await Omnia.agentShield.view.reload();
    }

    Omnia.agentShield = Omnia.agentShield || {};
    Omnia.agentShield.policy = { mount, addEgress, addUpstream, addRule, remove };
})(window);
