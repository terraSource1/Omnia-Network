// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Sicurezza Endpoint: central configuration of the Omnia agents (session 20b-conn B).
// - Global profile (mounted in Configurazione › Moduli by views/settings.js since session 4m; the
//   section there gives its name, the Endpoint page links to it):
//   GET/PUT /api/endpoint/agents/config, modules on/off and intervals within the server's bounds.
// - One agent (mounted in views/endpoint_agent_detail.js): GET/PUT /api/endpoint/agents/:id/config
//   (override: each module inherit/on/off, each interval blank = inherit), POST .../:id/renew-token,
//   POST .../:id/uninstall ({"cancel": bool}) and the exact manual uninstall commands per OS with a
//   copy button (Omnia.endpoint.connect.copy).
// Admin only (the server enforces it too). Host names come from the PCs: every value is escaped.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const BASE = '/api/endpoint/agents/';
    // literal key tables (the unused-key check reads keys as written)
    const MODULE_KEYS = {
        inventory: 'agent_config.module.inventory', posture: 'agent_config.module.posture', network: 'agent_config.module.network',
        fim: 'agent_config.module.fim', logs: 'agent_config.module.logs', server_checks: 'agent_config.module.server_checks',
        yara_scan: 'agent_config.module.yara_scan'
    };
    const INTERVAL_KEYS = {
        heartbeat_seconds: 'agent_config.interval.heartbeat_seconds', scan_interval_minutes: 'agent_config.interval.scan_interval_minutes',
        fim_interval_minutes: 'agent_config.interval.fim_interval_minutes', software_interval_hours: 'agent_config.interval.software_interval_hours'
    };
    const ERROR_KEYS = { agent_revoked: 'agent_config.error.revoked', agent_not_found: 'agent_config.error.not_found' };
    // the exact removal commands, matching backend/src/agent_install/install.sh.tmpl and install.ps1.tmpl
    const UNINSTALL_COMMANDS = {
        linux: [
            'sudo systemctl disable --now omnia-agent',
            'sudo rm -f /usr/local/bin/omnia-agent /usr/local/bin/omnia-agent.sig /etc/systemd/system/omnia-agent.service',
            'sudo rm -rf /usr/local/lib/omnia-agent',
            'sudo systemctl daemon-reload',
            'sudo rm -rf /etc/omnia-agent /var/lib/omnia-agent',
            '# installed from the .deb/.rpm package instead: sudo apt purge omnia-agent (or: sudo dnf remove omnia-agent)'
        ].join('\n'),
        // OpenRC (Alpine and other systems without systemd): /etc/init.d/omnia-agent, run as root
        linux_openrc: [
            'rc-service omnia-agent stop',
            'rc-update del omnia-agent default',
            'rm -f /usr/local/bin/omnia-agent /usr/local/bin/omnia-agent.sig /etc/init.d/omnia-agent',
            'rm -rf /usr/local/lib/omnia-agent',
            'rm -rf /etc/omnia-agent /var/lib/omnia-agent'
        ].join('\n'),
        windows: [
            "& 'C:\\Program Files\\Omnia Agent\\omnia-agent.exe' uninstall",
            "reg.exe delete 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\EventLog\\Application\\OmniaAgent' /f",
            "Remove-Item -Recurse -Force 'C:\\Program Files\\Omnia Agent', 'C:\\ProgramData\\Omnia Agent'"
        ].join('\n'),
        macos: [
            'sudo launchctl bootout system/org.omnia-network.agent',
            'sudo rm -f /Library/LaunchDaemons/org.omnia-network.agent.plist /usr/local/bin/omnia-agent',
            "sudo rm -rf '/Library/Application Support/Omnia Agent'"
        ].join('\n')
    };
    const SHELL_KEYS = {
        linux: 'agent_config.uninstall.shell_linux', linux_openrc: 'agent_config.uninstall.shell_linux_openrc',
        windows: 'agent_config.uninstall.shell_windows', macos: 'agent_config.uninstall.shell_macos'
    };

    const state = { globalSlot: null, global: null, agentSlot: null, agentId: null, agent: null, busy: false };

    function isAdmin() {
        return typeof window.canDo === 'function' && window.canDo('admin');
    }

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    function args(list) {
        return esc(JSON.stringify(list));
    }

    function toast(message, type) {
        if (typeof window.showToast === 'function') window.showToast(message, type, 4500);
    }

    function when(secs) {
        const n = Number(secs);
        return Number.isFinite(n) && n > 0 ? new Date(n * 1000).toLocaleString() : '—';
    }

    function errorText(e, fallbackKey) {
        const code = e && typeof e.detail === 'string' ? e.detail : '';
        return t(ERROR_KEYS[code] || fallbackKey);
    }

    function bounds() {
        const b = state.global && state.global.bounds;
        return {
            modules: Array.isArray(b && b.modules) ? b.modules.filter(m => MODULE_KEYS[m]) : Object.keys(MODULE_KEYS),
            intervals: Array.isArray(b && b.intervals) ? b.intervals.filter(i => i && INTERVAL_KEYS[i.name]) : []
        };
    }

    // ---------- global profile ----------

    function renderGlobal() {
        const slot = state.globalSlot;
        if (!slot) return;
        if (!isAdmin() || !state.global) {
            slot.innerHTML = '';
            return;
        }
        const effective = state.global.effective || {};
        const mods = effective.modules || {};
        const ints = effective.intervals || {};
        const b = bounds();
        const modules = b.modules.map(m => `<label class="agent-config-check">
                <input type="checkbox" id="agent-config-global-${esc(m)}" ${mods[m] === false ? '' : 'checked'}>
                <span>${esc(t(MODULE_KEYS[m]))}</span></label>`).join('');
        const intervals = b.intervals.map(i => `<label class="agent-config-field">
                <span>${esc(t(INTERVAL_KEYS[i.name]))} (${esc(i.min)}–${esc(i.max)})</span>
                <input type="number" id="agent-config-global-${esc(i.name)}" min="${esc(i.min)}" max="${esc(i.max)}" step="1" value="${esc(ints[i.name] !== undefined ? ints[i.name] : i.default)}">
            </label>`).join('');
        const busy = state.busy ? 'disabled' : '';
        slot.innerHTML = `
            <div class="agent-config agent-config-global">
                <p class="endpoint-muted">${esc(t('agent_config.global.intro'))}</p>
                <fieldset class="agent-config-grid"><legend>${esc(t('agent_config.modules'))}</legend>${modules}</fieldset>
                <p class="endpoint-muted">${esc(t('agent_config.server_checks_hint'))}</p>
                <fieldset class="agent-config-grid"><legend>${esc(t('agent_config.intervals'))}</legend>${intervals}</fieldset>
                <div class="endpoint-actions">
                    <button type="button" class="btn" ${busy} data-on-click="Omnia.agentConfig.saveGlobal">${esc(t('agent_config.save'))}</button>
                </div>
            </div>`;
    }

    async function loadGlobal() {
        try {
            state.global = await Omnia.api.get(BASE + 'config');
        } catch (e) {
            state.global = null;
            console.debug('Agent configuration not loaded', e);
        }
        renderGlobal();
    }

    async function mountGlobal(slot) {
        state.globalSlot = slot || null;
        if (!slot || !isAdmin()) return renderGlobal();
        await loadGlobal();
    }

    /// The form's values: modules from checkboxes (global) or selects (agent, "" = inherit).
    function readForm(slot, prefix, partial) {
        const out = { modules: {}, intervals: {} };
        const b = bounds();
        b.modules.forEach(m => {
            const el = slot.querySelector(`#${prefix}-${m}`);
            if (!el) return;
            if (!partial) out.modules[m] = !!el.checked;
            else if (el.value === 'on' || el.value === 'off') out.modules[m] = el.value === 'on';
        });
        let invalid = null;
        b.intervals.forEach(i => {
            const el = slot.querySelector(`#${prefix}-${i.name}`);
            const raw = el ? String(el.value).trim() : '';
            if (raw === '' && partial) return;
            const n = Number(raw);
            if (!Number.isInteger(n) || n < i.min || n > i.max) invalid = i;
            else out.intervals[i.name] = n;
        });
        return { settings: out, invalid };
    }

    async function run(work, errorKey) {
        if (state.busy) return;
        state.busy = true;
        try {
            await work();
        } catch (e) {
            console.debug('Agent configuration: action failed', e);
            if (!e || e.status !== 403) toast(errorText(e, errorKey), 'error');
        }
        state.busy = false;
    }

    async function saveGlobal() {
        if (!state.globalSlot) return;
        const { settings, invalid } = readForm(state.globalSlot, 'agent-config-global', false);
        if (invalid) return toast(t('agent_config.error.interval', { min: invalid.min, max: invalid.max }), 'warning');
        await run(async () => {
            state.global = await Omnia.api.put(BASE + 'config', settings);
            toast(t('agent_config.saved'), 'success');
        }, 'agent_config.error.save');
        renderGlobal();
    }

    // ---------- one agent ----------

    function moduleSelect(m, override, effective) {
        const own = override[m];
        const value = own === true ? 'on' : own === false ? 'off' : '';
        const option = (v, key) => `<option value="${v}" ${value === v ? 'selected' : ''}>${esc(t(key))}</option>`;
        return `<label class="agent-config-field">
                <span>${esc(t(MODULE_KEYS[m]))} <span class="endpoint-muted">(${esc(t(effective[m] === false ? 'agent_config.state_off' : 'agent_config.state_on'))})</span></span>
                <select id="agent-config-agent-${esc(m)}">
                    ${option('', 'agent_config.inherit')}${option('on', 'agent_config.on')}${option('off', 'agent_config.off')}
                </select></label>`;
    }

    function renderOverride(a) {
        const override = a.override || {};
        const ownMods = override.modules || {};
        const ownInts = override.intervals || {};
        const eff = a.effective || {};
        const b = bounds();
        const modules = b.modules.map(m => moduleSelect(m, ownMods, eff.modules || {})).join('');
        const intervals = b.intervals.map(i => `<label class="agent-config-field">
                <span>${esc(t(INTERVAL_KEYS[i.name]))} (${esc(i.min)}–${esc(i.max)})</span>
                <input type="number" id="agent-config-agent-${esc(i.name)}" min="${esc(i.min)}" max="${esc(i.max)}" step="1"
                    value="${esc(ownInts[i.name] !== undefined ? ownInts[i.name] : '')}" placeholder="${esc((eff.intervals || {})[i.name])}">
            </label>`).join('');
        const delivered = Number(a.delivered_serial) >= Number(a.serial) && Number(a.serial) > 0;
        return `<h4>${esc(t('agent_config.agent.override_title'))}</h4>
            <p class="endpoint-muted">${esc(t('agent_config.agent.override_intro'))}</p>
            <fieldset class="agent-config-grid"><legend>${esc(t('agent_config.modules'))}</legend>${modules}</fieldset>
            <fieldset class="agent-config-grid"><legend>${esc(t('agent_config.intervals'))}</legend>${intervals}</fieldset>
            <p class="endpoint-muted">${esc(delivered ? t('agent_config.agent.delivered', { when: when(a.delivered_at) }) : t('agent_config.agent.not_delivered'))}</p>`;
    }

    function renderRenewal(a) {
        const r = a.renewal || {};
        let status = t('agent_config.token.none');
        if (r.pending) status = t('agent_config.token.pending', { when: when(r.requested_at) });
        else if (r.renewed_at) status = t('agent_config.token.renewed', { when: when(r.renewed_at) });
        return `<h4>${esc(t('agent_config.token.title'))}</h4>
            <p class="endpoint-muted">${esc(t('agent_config.token.intro'))}</p>
            <p class="endpoint-muted">${esc(t('agent_config.token.leaked'))}</p>
            <p>${esc(status)}</p>`;
    }

    function commandBlock(id, kind) {
        return `<p>${esc(t(SHELL_KEYS[kind]))}</p>
            <div class="winrm-prepare-command">
                <textarea id="${esc(id)}" rows="5" readonly autocomplete="off" spellcheck="false" aria-label="${esc(t('agent_config.uninstall.commands_label'))}">${esc(UNINSTALL_COMMANDS[kind])}</textarea>
                <button type="button" class="btn" data-on-click="Omnia.endpoint.connect.copy" data-args="${args([id])}">${esc(t('endpoint.connect.copy'))}</button>
            </div>`;
    }

    function renderUninstall(a) {
        const u = a.uninstall || {};
        const os = ['linux', 'windows', 'macos'].includes(a.os) ? a.os : 'linux';
        let status = '';
        if (u.confirmed_at) status = t('agent_config.uninstall.confirmed', { when: when(u.confirmed_at) });
        else if (u.requested_at) status = t('agent_config.uninstall.requested', { when: when(u.requested_at) });
        return `<h4>${esc(t('agent_config.uninstall.title'))}</h4>
            <p class="endpoint-muted">${esc(t('agent_config.uninstall.manual_intro'))}</p>
            ${commandBlock('agent-config-uninstall-commands', os)}
            ${os === 'linux' ? commandBlock('agent-config-uninstall-commands-openrc', 'linux_openrc') : ''}
            <p class="endpoint-muted">${esc(t('agent_config.uninstall.remote_intro'))}</p>
            ${status ? `<p class="endpoint-warn" role="status">${esc(status)}</p>` : ''}`;
    }

    function renderAgent() {
        const slot = state.agentSlot;
        if (!slot) return;
        const a = state.agent;
        if (!isAdmin() || !a) {
            slot.innerHTML = '';
            return;
        }
        const busy = state.busy ? 'disabled' : '';
        const active = !a.revoked;
        const u = a.uninstall || {};
        const uninstallButton = u.requested_at && !u.confirmed_at
            ? `<button type="button" class="btn" ${busy} data-on-click="Omnia.agentConfig.cancelUninstall">${esc(t('agent_config.uninstall.cancel'))}</button>`
            : `<button type="button" class="btn btn-danger" ${busy} data-on-click="Omnia.agentConfig.uninstall">${esc(t('agent_config.uninstall.button'))}</button>`;
        slot.innerHTML = `
            <section class="agent-config" aria-labelledby="agent-config-agent-title">
                <h4 id="agent-config-agent-title">${esc(t('agent_config.agent.title', { host: a.hostname || '' }))}</h4>
                ${active ? renderOverride(a) : `<p class="endpoint-muted">${esc(t('agent_config.agent.revoked'))}</p>`}
                ${active ? `<div class="endpoint-actions">
                    <button type="button" class="btn btn-primary" ${busy} data-on-click="Omnia.agentConfig.saveAgent">${esc(t('agent_config.save'))}</button>
                    <button type="button" class="btn" ${busy} data-on-click="Omnia.agentConfig.inheritAll">${esc(t('agent_config.agent.inherit_all'))}</button>
                </div>` : ''}
                ${active ? renderRenewal(a) : ''}
                ${active ? `<div class="endpoint-actions"><button type="button" class="btn" ${busy} data-on-click="Omnia.agentConfig.renewToken">${esc(t('agent_config.token.button'))}</button></div>` : ''}
                ${renderUninstall(a)}
                ${active ? `<div class="endpoint-actions">${uninstallButton}</div>` : ''}
            </section>`;
    }

    async function loadAgent() {
        const id = state.agentId;
        try {
            const [agent, global] = await Promise.all([Omnia.api.get(`${BASE}${id}/config`), state.global ? state.global : Omnia.api.get(BASE + 'config')]);
            if (state.agentId !== id) return; // another agent was opened meanwhile
            state.agent = agent;
            state.global = global;
        } catch (e) {
            state.agent = null;
            console.debug('Agent configuration not loaded', e);
        }
        renderAgent();
    }

    async function openAgent(slot, id) {
        const agentId = Number(id);
        state.agentSlot = slot || null;
        state.agentId = Number.isInteger(agentId) && agentId > 0 ? agentId : null;
        state.agent = null;
        if (!slot || !state.agentId || !isAdmin()) return renderAgent();
        await loadAgent();
    }

    async function saveAgent() {
        if (!state.agentSlot || !state.agentId) return;
        const { settings, invalid } = readForm(state.agentSlot, 'agent-config-agent', true);
        if (invalid) return toast(t('agent_config.error.interval', { min: invalid.min, max: invalid.max }), 'warning');
        await run(async () => {
            state.agent = await Omnia.api.put(`${BASE}${state.agentId}/config`, settings);
            toast(t('agent_config.saved'), 'success');
        }, 'agent_config.error.save');
        renderAgent();
    }

    async function inheritAll() {
        if (!state.agentId) return;
        await run(async () => {
            state.agent = await Omnia.api.put(`${BASE}${state.agentId}/config`, {});
            toast(t('agent_config.saved'), 'success');
        }, 'agent_config.error.save');
        renderAgent();
    }

    async function renewToken() {
        if (!state.agentId) return;
        if (!(await window.showConfirmDialog({ message: t('agent_config.token.confirm') }))) return;
        await run(async () => {
            await Omnia.api.post(`${BASE}${state.agentId}/renew-token`, {});
            toast(t('agent_config.token.done'), 'success');
        }, 'agent_config.error.action');
        await loadAgent();
    }

    async function uninstall() {
        if (!state.agentId) return;
        if (!(await window.showConfirmDialog({ title: t('agent_config.uninstall.confirm_title'), message: t('agent_config.uninstall.confirm'), variant: 'danger', confirmText: t('agent_config.uninstall.button') }))) return;
        await run(async () => {
            await Omnia.api.post(`${BASE}${state.agentId}/uninstall`, { cancel: false });
            toast(t('agent_config.uninstall.done'), 'success');
        }, 'agent_config.error.action');
        await loadAgent();
    }

    async function cancelUninstall() {
        if (!state.agentId) return;
        await run(async () => {
            await Omnia.api.post(`${BASE}${state.agentId}/uninstall`, { cancel: true });
            toast(t('agent_config.uninstall.cancelled'), 'success');
        }, 'agent_config.error.action');
        await loadAgent();
    }

    Omnia.agentConfig = {
        mountGlobal, saveGlobal, openAgent, saveAgent, inheritAll, renewToken, uninstall, cancelUninstall,
        UNINSTALL_COMMANDS, state
    };
})(window);
