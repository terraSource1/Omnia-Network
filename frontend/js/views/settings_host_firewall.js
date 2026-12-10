// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Settings → Autodifesa (0.3.0, ADR 0001 sections 3 and 4): the host firewall card. The firewall
// belongs to the host: the admin picks the mode (off, propose, own chain), sees the security tools
// already on this host, the addresses Omnia refuses now and the commands it proposes, ready to copy.
// Routes (Admin only):
//   GET /api/security/firewall   {mode, block_hours, chain, blocks: [...], proposals: [{ip, tool, command, ...}]}
//   PUT /api/security/firewall   {mode, block_hours}; answers the same object as the GET
//   GET /api/security/stack      {tools: [{id, name, kind, active, evidence: [...]}]}
// Addresses, reasons, commands and evidence come from the server (and from whoever attacked): all escaped.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const L = () => Omnia.selfDefense.labels;
    const esc = (value) => L().esc(value);
    const FIREWALL = '/api/security/firewall';
    const STACK = '/api/security/stack';
    const MODES = ['off', 'propose', 'own_chain'];
    const MODE_KEYS = {
        off: { label: 'host_firewall.mode.off', help: 'host_firewall.mode.off_help' },
        propose: { label: 'host_firewall.mode.propose', help: 'host_firewall.mode.propose_help' },
        own_chain: { label: 'host_firewall.mode.own_chain', help: 'host_firewall.mode.own_chain_help' }
    };
    const SOURCE_KEYS = {
        canary: 'host_firewall.source.canary',
        login: 'host_firewall.source.login',
        quarantine: 'host_firewall.source.quarantine',
        boot: 'host_firewall.source.boot'
    };
    const MIN_HOURS = 1;
    const MAX_HOURS = 8760;
    // null: loading; {failed}, {missing} or {data}
    const state = { firewall: null, stack: null, hours: null, busy: false };

    function args(list) {
        return esc(JSON.stringify(list));
    }

    function redraw() {
        if (Omnia.selfDefense.view) Omnia.selfDefense.view.render();
    }

    const has = (map, key) => Object.prototype.hasOwnProperty.call(map, key);

    function rowsOf(list) {
        return Array.isArray(list) ? list : [];
    }

    // ---- rendering --------------------------------------------------------------------------------

    function modeHtml(current) {
        return MODES.map(mode => `
            <label class="sd-field sd-field-switch hf-mode">
                <input type="radio" name="hf-mode" value="${esc(mode)}" ${mode === current ? 'checked' : ''} ${state.busy ? 'disabled' : ''}
                       data-on-change="Omnia.selfDefense.firewall.setMode" data-args="${args([mode])}">
                <strong>${esc(t(MODE_KEYS[mode].label))}</strong>
                <p class="sd-help">${esc(t(MODE_KEYS[mode].help))}</p>
            </label>`).join('');
    }

    function hoursHtml(data) {
        const value = state.hours === null ? data.block_hours : state.hours;
        return `
            <div class="sd-field sd-field-number">
                <label for="hf-hours">${esc(t('host_firewall.block_hours'))}</label>
                <input id="hf-hours" type="number" inputmode="numeric" min="${MIN_HOURS}" max="${MAX_HOURS}" step="1"
                       value="${esc(value)}" ${state.busy ? 'disabled' : ''}
                       data-on-change="Omnia.selfDefense.firewall.setHours" data-args="${args(['$value'])}">
                <p class="sd-help">${esc(t('host_firewall.block_hours_help'))}</p>
            </div>
            <div class="sd-actions">
                <button type="button" class="btn btn-primary" ${state.busy ? 'disabled' : ''}
                        data-on-click="Omnia.selfDefense.firewall.saveHours">${esc(t('self_defense.save'))}</button>
            </div>`;
    }

    function stackHtml() {
        if (!state.stack) return `<p class="sd-hint">${esc(t('self_defense.loading'))}</p>`;
        if (state.stack.failed) return `<p class="sd-error" role="alert">${esc(t('self_defense.load_error'))}</p>`;
        const tools = rowsOf(state.stack.data.tools);
        if (!tools.length) return `<p class="sd-hint">${esc(t('host_firewall.stack.none'))}</p>`;
        const items = tools.map(tool => `
            <li>
                <strong>${esc(tool.name)}</strong> <span class="sd-hint">${esc(tool.kind)}</span>
                <span class="sd-state ${tool.active ? 'sd-on' : 'sd-off'}">${esc(t(tool.active ? 'host_firewall.stack.active' : 'host_firewall.stack.installed'))}</span>
                <details><summary>${esc(t('host_firewall.stack.evidence'))}</summary>
                    <ul class="sd-paths">${rowsOf(tool.evidence).map(line => `<li><code>${esc(line)}</code></li>`).join('')}</ul>
                </details>
            </li>`).join('');
        return `<ul class="hf-stack">${items}</ul>`;
    }

    // backend blocks::OPEN_ENDED: a quarantine without an end (lifted only by an admin)
    const OPEN_ENDED = 253402300799;

    function blocksHtml(blocks) {
        if (!blocks.length) return `<p class="sd-hint">${esc(t('host_firewall.blocks.none'))}</p>`;
        const rows = blocks.map(b => `
            <tr>
                <td><code>${esc(b.ip)}</code></td>
                <td>${esc(has(SOURCE_KEYS, b.source) ? t(SOURCE_KEYS[b.source]) : b.source)}</td>
                <td>${esc(b.reason)}</td>
                <td>${esc(Number(b.expires_at) >= OPEN_ENDED ? t('host_firewall.blocks.open_ended') : L().formatTime(b.expires_at))}</td>
                <td>${esc(t(b.in_chain ? 'host_firewall.blocks.in_chain' : 'host_firewall.blocks.app_only'))}</td>
            </tr>`).join('');
        return `
            <div class="sd-table-wrap"><table class="sd-table">
                <thead><tr>
                    <th>${esc(t('host_firewall.col.address'))}</th><th>${esc(t('host_firewall.col.source'))}</th>
                    <th>${esc(t('host_firewall.col.reason'))}</th><th>${esc(t('host_firewall.col.until'))}</th>
                    <th>${esc(t('host_firewall.col.where'))}</th>
                </tr></thead>
                <tbody>${rows}</tbody>
            </table></div>`;
    }

    function proposalsHtml(proposals) {
        if (!proposals.length) return `<p class="sd-hint">${esc(t('host_firewall.proposals.none'))}</p>`;
        const items = proposals.map((p, index) => `
            <li class="hf-proposal">
                <p><code>${esc(p.ip)}</code> · ${esc(p.tool)} · ${esc(p.reason)}</p>
                <pre class="hf-command"><code>${esc(p.command)}</code></pre>
                <button type="button" class="btn" data-on-click="Omnia.selfDefense.firewall.copy" data-args="${args([index])}">${esc(t('host_firewall.proposals.copy'))}</button>
            </li>`).join('');
        return `<p class="sd-help">${esc(t('host_firewall.proposals.help'))}</p><ul class="hf-proposals">${items}</ul>`;
    }

    function bodyHtml() {
        const entry = state.firewall;
        if (!entry) return `<p class="sd-hint">${esc(t('self_defense.loading'))}</p>`;
        if (entry.missing) return `<p class="sd-hint sd-missing">${esc(t('self_defense.not_available'))}</p>`;
        if (entry.failed) {
            return `<p class="sd-error" role="alert">${esc(t('self_defense.load_error'))}</p>
                <button type="button" class="btn" data-on-click="Omnia.selfDefense.firewall.load">${esc(t('self_defense.retry'))}</button>`;
        }
        const data = entry.data;
        const warning = data.mode === 'own_chain'
            ? `<p class="sd-hint" role="note">⚠️ ${esc(t('host_firewall.own_chain_warning', { chain: data.chain }))}</p>` : '';
        return `
            <div class="sd-fields" role="radiogroup" aria-label="${esc(t('host_firewall.mode.title'))}">${modeHtml(data.mode)}</div>
            ${warning}
            ${hoursHtml(data)}
            <h4>${esc(t('host_firewall.stack.title'))}</h4>
            ${stackHtml()}
            <h4>${esc(t('host_firewall.proposals.title'))}</h4>
            ${proposalsHtml(rowsOf(data.proposals))}
            <h4>${esc(t('host_firewall.blocks.title'))}</h4>
            ${blocksHtml(rowsOf(data.blocks))}`;
    }

    function html() {
        return `
            <div class="settings-card sd-card" id="sd-card-host-firewall">
                <div class="settings-card-header">
                    <div>
                        <h3><span>🧱</span> ${esc(t('host_firewall.title'))}</h3>
                        <p>${esc(t('host_firewall.intro'))}</p>
                    </div>
                </div>
                ${bodyHtml()}
            </div>`;
    }

    // ---- loading and saving -------------------------------------------------------------------------

    async function load() {
        const [firewall, stack] = await Promise.all([
            Omnia.api.get(FIREWALL, { withStatus: true }).catch(() => ({ ok: false, status: 0 })),
            Omnia.api.get(STACK, { withStatus: true }).catch(() => ({ ok: false, status: 0 }))
        ]);
        state.firewall = firewall.ok ? { data: firewall.data || {} } : (firewall.status === 404 ? { missing: true } : { failed: true });
        state.stack = stack.ok ? { data: stack.data || {} } : { failed: true };
        state.hours = null;
        redraw();
    }

    async function put(body) {
        if (state.busy) return false;
        state.busy = true;
        redraw();
        let saved = false;
        try {
            const { ok, data } = await Omnia.api.put(FIREWALL, body, { withStatus: true });
            if (ok && data && typeof data === 'object') {
                state.firewall = { data };
                state.hours = null;
                L().toast(t('self_defense.saved', { section: t('host_firewall.title') }));
                saved = true;
            } else {
                L().toast(L().errorText(L().codeOf(data)), 'error');
            }
        } catch (e) {
            L().toast(t('self_defense.error.generic'), 'error');
        }
        state.busy = false;
        redraw();
        return saved;
    }

    function current() {
        return (state.firewall && state.firewall.data) || {};
    }

    async function setMode(mode) {
        if (!MODES.includes(mode) || mode === current().mode) return false;
        if (mode === 'own_chain' && typeof window.showConfirmDialog === 'function') {
            const confirmed = await window.showConfirmDialog({
                variant: 'warning',
                title: t('host_firewall.mode.own_chain'),
                message: t('host_firewall.own_chain_confirm', { chain: current().chain || 'OMNIA-INPUT' }),
                confirmText: t('host_firewall.own_chain_enable'),
                cancelText: t('host_firewall.cancel')
            });
            if (!confirmed) {
                redraw();
                return false;
            }
        }
        return put({ mode, block_hours: current().block_hours });
    }

    function setHours(value) {
        const text = String(value === null || value === undefined ? '' : value).trim();
        state.hours = /^\d+$/.test(text) ? Number(text) : text;
    }

    async function saveHours() {
        const hours = state.hours === null ? current().block_hours : state.hours;
        if (!Number.isInteger(hours) || hours < MIN_HOURS || hours > MAX_HOURS) {
            L().toast(t('self_defense.invalid_value', { field: t('host_firewall.block_hours'), min: MIN_HOURS, max: MAX_HOURS }), 'error');
            return false;
        }
        return put({ mode: current().mode, block_hours: hours });
    }

    async function copy(index) {
        const proposal = rowsOf(current().proposals)[Number(index)];
        const clip = window.navigator && window.navigator.clipboard;
        if (!proposal || !clip) return false;
        try {
            await clip.writeText(String(proposal.command || ''));
            L().toast(t('host_firewall.proposals.copied'));
            return true;
        } catch (e) {
            L().toast(t('self_defense.error.generic'), 'error');
            return false;
        }
    }

    Omnia.selfDefense = Omnia.selfDefense || {};
    Omnia.selfDefense.firewall = { html, load, setMode, setHours, saveHours, copy, state };
})(window);
