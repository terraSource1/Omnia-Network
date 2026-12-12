// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Sicurezza Endpoint: detail panel of one Omnia agent (opened from views/endpoint_agents.js).
// GET /api/endpoint/agents/:id/inventory, .../:id/status?hours=24 (samples), .../:id/posture.
// "Packages, ports and connections" opens the server inventory of this agent below
// (views/host_inventory_detail.js, kind "agent", session 19f).
// Everything here was sent by the device (attacker data): every value is escaped, numbers go
// through Number(), only the fixed posture ids and states are mapped to texts.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const BASE = '/api/endpoint/agents/';
    const HOURS = 24;
    // literal key tables (the unused-key check reads keys as written)
    const STATE_KEYS = {
        ok: 'endpoint.posture.state.ok', warning: 'endpoint.posture.state.warning',
        critical: 'endpoint.posture.state.critical', unknown: 'endpoint.posture.state.unknown'
    };
    const STATE_CLASS = { ok: 'endpoint-ok', warning: 'endpoint-warn', critical: 'endpoint-bad', unknown: 'endpoint-muted' };
    const POSTURE_KEYS = {
        av_present: ['endpoint.posture.av_present.title', 'endpoint.posture.av_present.help'],
        av_enabled: ['endpoint.posture.av_enabled.title', 'endpoint.posture.av_enabled.help'],
        av_realtime: ['endpoint.posture.av_realtime.title', 'endpoint.posture.av_realtime.help'],
        av_signature_age_days: ['endpoint.posture.av_signature_age_days.title', 'endpoint.posture.av_signature_age_days.help'],
        firewall_enabled: ['endpoint.posture.firewall_enabled.title', 'endpoint.posture.firewall_enabled.help'],
        disk_encryption: ['endpoint.posture.disk_encryption.title', 'endpoint.posture.disk_encryption.help'],
        updates_pending: ['endpoint.posture.updates_pending.title', 'endpoint.posture.updates_pending.help'],
        auto_updates: ['endpoint.posture.auto_updates.title', 'endpoint.posture.auto_updates.help'],
        failed_logins_24h: ['endpoint.posture.failed_logins_24h.title', 'endpoint.posture.failed_logins_24h.help'],
        screen_lock: ['endpoint.posture.screen_lock.title', 'endpoint.posture.screen_lock.help']
    };
    // known posture values with their own text and advice (contract 5 of session 13c)
    const DISK_VALUE_KEYS = {
        bitlocker_not_installed: ['endpoint.posture.disk_encryption.bitlocker_not_installed', 'endpoint.posture.disk_encryption.bitlocker_not_installed_advice'],
        device_encryption_on: ['endpoint.posture.disk_encryption.device_on', null],
        device_encryption_off: ['endpoint.posture.disk_encryption.device_off', 'endpoint.posture.disk_encryption.device_off_advice'],
        home_edition: ['endpoint.posture.disk_encryption.home_edition', 'endpoint.posture.disk_encryption.home_edition_advice']
    };
    // a third-party antivirus reports only "up to date or not", never the age in days
    const SIGNATURE_VALUE_KEYS = {
        up_to_date: 'endpoint.posture.av_signature_age_days.up_to_date',
        out_of_date: 'endpoint.posture.av_signature_age_days.out_of_date'
    };
    const AV_MULTIPLE = 'multiple: ';
    const SERVICE_KEYS = {
        running: 'endpoint.service.running', stopped: 'endpoint.service.stopped',
        failed: 'endpoint.service.failed', unknown: 'endpoint.service.unknown'
    };
    const CHART_W = 480;
    const CHART_H = 80;

    const state = { slot: null, id: null, host: '', duplicates: [], status: 'idle', inventory: null, samples: [], checks: [] };

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    function num(value) {
        const n = Number(value);
        return value === null || value === undefined || value === '' || !Number.isFinite(n) ? null : n;
    }

    function when(secs) {
        const n = num(secs);
        if (n === null || n <= 0) return '—';
        return new Date(n * 1000).toLocaleString();
    }

    function list(value) {
        return Array.isArray(value) ? value : [];
    }

    function field(label, value) {
        const shown = value === null || value === undefined || value === '' ? '—' : value;
        return `<div><dt>${esc(t(label))}</dt><dd>${esc(shown)}</dd></div>`;
    }

    function gb(value) {
        const n = num(value);
        return n === null ? '—' : `${n.toFixed(1)} GB`;
    }

    function uptime(secs) {
        const n = num(secs);
        if (n === null || n < 0) return '—';
        return t('endpoint.uptime', { d: Math.floor(n / 86400), h: Math.floor((n % 86400) / 3600) });
    }

    // ---- inventory -------------------------------------------------------------------------------
    function renderInventory() {
        const inv = state.inventory;
        if (!inv || typeof inv !== 'object') return `<p class="endpoint-muted">${esc(t('endpoint.detail.inventory_empty'))}</p>`;
        const os = inv.os || {};
        const hw = inv.hardware || {};
        const agent = inv.agent || {};
        const ram = num(hw.ram_mb);
        const osName = [os.name, os.version].filter(v => typeof v === 'string' && v).join(' ');
        const disks = list(hw.disks).map(d => `${d.mount || '?'} ${d.fs || ''} ${gb(d.total_gb)}`.replace(/\s+/g, ' ')).join(' · ');
        const agentText = [agent.version, agent.target].filter(v => typeof v === 'string' && v).join(' · ');
        const bios = [hw.bios_vendor, hw.bios_version, hw.bios_date].filter(v => typeof v === 'string' && v).join(' · ');
        const board = [hw.board_vendor, hw.board_model].filter(v => typeof v === 'string' && v).join(' ');
        return `<dl class="endpoint-facts">
            ${field('endpoint.inv.os', osName)}
            ${field('endpoint.inv.arch', os.arch)}
            ${field('endpoint.inv.kernel', os.kernel)}
            ${field('endpoint.inv.manufacturer', hw.manufacturer)}
            ${field('endpoint.inv.model', hw.model)}
            ${field('endpoint.inv.serial', hw.serial)}
            ${field('endpoint.inv.cpu', hw.cpu_model)}
            ${field('endpoint.inv.cores', num(hw.cpu_cores))}
            ${field('endpoint.inv.bios', bios)}
            ${field('endpoint.inv.board', board)}
            ${field('endpoint.inv.ram', ram === null ? '' : `${(ram / 1024).toFixed(1)} GB`)}
            ${field('endpoint.inv.disks', disks)}
            ${field('endpoint.inv.macs', list(hw.macs).join(', '))}
            ${field('endpoint.inv.agent', agentText)}
            ${field('endpoint.inv.collected', when(inv.collected_at))}
        </dl>`;
    }

    // ---- status history --------------------------------------------------------------------------
    function sampleTime(s) {
        return num(s.ts !== undefined ? s.ts : s.collected_at);
    }

    function sampleCpu(s) {
        return num(s.cpu !== undefined ? s.cpu : s.cpu_percent);
    }

    function sampleRam(s) {
        const used = num(s.ram_used_mb);
        const total = num(s.ram_total_mb);
        return used === null || !total ? null : (used / total) * 100;
    }

    /// SVG polyline points of one series (percent 0-100) over the time window; numbers only.
    function linePoints(samples, pick, from, to) {
        const span = Math.max(1, to - from);
        return samples.map(s => {
            const ts = sampleTime(s);
            const value = pick(s);
            if (ts === null || value === null) return null;
            const x = Math.min(CHART_W, Math.max(0, ((ts - from) / span) * CHART_W));
            const y = CHART_H - (Math.min(100, Math.max(0, value)) / 100) * CHART_H;
            return `${x.toFixed(1)},${y.toFixed(1)}`;
        }).filter(Boolean).join(' ');
    }

    function renderChart(samples) {
        const to = Date.now() / 1000;
        const from = to - HOURS * 3600;
        const cpu = linePoints(samples, sampleCpu, from, to);
        const ram = linePoints(samples, sampleRam, from, to);
        return `<figure class="endpoint-chart">
            <svg viewBox="0 0 ${CHART_W} ${CHART_H}" preserveAspectRatio="none" role="img" aria-label="${esc(t('endpoint.status.chart'))}">
                <polyline class="endpoint-chart-cpu" points="${esc(cpu)}"></polyline>
                <polyline class="endpoint-chart-ram" points="${esc(ram)}"></polyline>
            </svg>
            <figcaption class="endpoint-muted"><span class="endpoint-key-cpu">■</span> ${esc(t('endpoint.status.cpu'))}
                <span class="endpoint-key-ram">■</span> ${esc(t('endpoint.status.ram'))} · ${esc(t('endpoint.status.chart'))}</figcaption>
        </figure>`;
    }

    function renderServices(services) {
        const items = list(services).map(s => {
            const key = SERVICE_KEYS[s && s.state] || SERVICE_KEYS.unknown;
            const cls = s && s.state === 'running' ? '' : 'endpoint-bad';
            return `<li>${esc(s && s.name)}: <span class="${cls}">${esc(t(key))}</span></li>`;
        }).join('');
        return items ? `<ul class="endpoint-list">${items}</ul>` : '—';
    }

    function renderStatus() {
        const samples = state.samples.slice().sort((a, b) => (sampleTime(a) || 0) - (sampleTime(b) || 0));
        if (!samples.length) return `<p class="endpoint-muted">${esc(t('endpoint.detail.status_empty'))}</p>`;
        const last = samples[samples.length - 1];
        const cpu = sampleCpu(last);
        const used = num(last.ram_used_mb);
        const total = num(last.ram_total_mb);
        const ramText = used === null || total === null ? '—' : `${(used / 1024).toFixed(1)} / ${(total / 1024).toFixed(1)} GB`;
        const disks = list(last.disks).map(d => `${d.mount || '?'} ${gb(d.used_gb)} / ${gb(d.total_gb)}`).join(' · ');
        return `${renderChart(samples)}
            <p class="endpoint-muted">${esc(t('endpoint.status.last', { when: when(sampleTime(last)), n: samples.length }))}</p>
            <dl class="endpoint-facts">
                ${field('endpoint.status.cpu', cpu === null ? '' : `${cpu.toFixed(1)} %`)}
                ${field('endpoint.status.ram', ramText)}
                ${field('endpoint.inv.disks', disks)}
                ${field('endpoint.status.uptime', uptime(last.uptime_secs !== undefined ? last.uptime_secs : last.uptime))}
            </dl>
            <p><strong>${esc(t('endpoint.status.services'))}</strong></p>
            ${renderServices(last.services)}`;
    }

    // ---- posture ---------------------------------------------------------------------------------
    function postureValue(value) {
        if (value === true) return t('endpoint.value.yes');
        if (value === false) return t('endpoint.value.no');
        if (value === null || value === undefined || value === '') return '—';
        return typeof value === 'number' ? String(value) : String(value).slice(0, 200);
    }

    /// Text of a posture value plus an optional advice line, for the values with a meaning of their own.
    function postureText(id, value) {
        if (id === 'av_present' && typeof value === 'string' && value.startsWith(AV_MULTIPLE)) {
            return { text: postureValue(value.slice(AV_MULTIPLE.length)), advice: t('endpoint.posture.av_present.multiple') };
        }
        if (id === 'disk_encryption' && typeof value === 'string' && DISK_VALUE_KEYS[value]) {
            const keys = DISK_VALUE_KEYS[value];
            return { text: t(keys[0]), advice: keys[1] ? t(keys[1]) : null };
        }
        if (id === 'av_signature_age_days' && typeof value === 'string' && Object.prototype.hasOwnProperty.call(SIGNATURE_VALUE_KEYS, value)) {
            return { text: t(SIGNATURE_VALUE_KEYS[value]), advice: null };
        }
        if (id === 'screen_lock' && value === false) return { text: t('endpoint.posture.screen_lock.none'), advice: null };
        if (id === 'screen_lock' && typeof value === 'number' && Number.isFinite(value) && value >= 0) {
            return { text: t('endpoint.posture.screen_lock.after', { n: Math.max(1, Math.round(value / 60)) }), advice: null };
        }
        return { text: postureValue(value), advice: null };
    }

    function renderPosture() {
        const checks = state.checks.filter(c => c && POSTURE_KEYS[c.id || c.check_id]);
        if (!checks.length) return `<p class="endpoint-muted">${esc(t('endpoint.detail.posture_empty'))}</p>`;
        const rows = checks.map(c => {
            const id = c.id || c.check_id;
            const keys = POSTURE_KEYS[id];
            const st = STATE_KEYS[c.state] ? c.state : 'unknown';
            const shown = postureText(id, c.value);
            const advice = shown.advice ? `<br><small class="endpoint-advice">${esc(shown.advice)}</small>` : '';
            return `<tr><td><strong>${esc(t(keys[0]))}</strong><br><small class="endpoint-muted">${esc(t(keys[1]))}</small></td>
                <td class="${STATE_CLASS[st]}">${esc(t(STATE_KEYS[st]))}</td><td>${esc(shown.text)}${advice}</td>
                <td>${esc(when(c.updated_at))}</td></tr>`;
        }).join('');
        return `<p class="endpoint-muted">${esc(t('endpoint.detail.posture_note'))}</p>
            <div class="table-scroll"><table class="data-table"><thead><tr>
                <th scope="col">${esc(t('endpoint.posture.col.check'))}</th><th scope="col">${esc(t('endpoint.posture.col.state'))}</th>
                <th scope="col">${esc(t('endpoint.posture.col.value'))}</th><th scope="col">${esc(t('endpoint.posture.col.when'))}</th>
            </tr></thead><tbody>${rows}</tbody></table></div>`;
    }

    /// A line above the inventory when the agent reports missing updates (posture `updates_pending`).
    function renderMissingUpdates() {
        const n = Omnia.serverUpdates ? Omnia.serverUpdates.countOf({ checks: state.checks }) : 0;
        return n > 0 ? `<p class="endpoint-warning" role="status">⚠ ${esc(t('endpoint.posture.updates_missing', { n }))}
            <br><small>${esc(t('endpoint.posture.updates_pending.help'))}</small></p>` : '';
    }

    function render() {
        if (!state.slot) return;
        if (state.status === 'idle') {
            state.slot.innerHTML = '';
            return;
        }
        let body;
        if (state.status === 'loading') body = `<p>${esc(t('loading'))}</p>`;
        else if (state.status === 'error') body = `<p class="endpoint-bad" role="alert">${esc(t('endpoint.detail.error'))}</p>`;
        else {
            const duplicates = state.duplicates.length
                ? `<p class="endpoint-warning" role="alert">⚠ ${esc(t('endpoint.detail.duplicate', { ids: state.duplicates.join(', #') }))}</p>` : '';
            body = `${duplicates}${Omnia.endpoint.groups ? Omnia.endpoint.groups.agentPicker(state.id) : ''}${renderMissingUpdates()}<h4>${esc(t('endpoint.detail.inventory'))}</h4>${renderInventory()}
                <h4>${esc(t('endpoint.detail.status'))}</h4>${renderStatus()}
                <div id="endpoint-agent-response-slot"></div>
                <div id="server-agent-details-slot"></div>
                <h4>${esc(t('endpoint.detail.posture'))}</h4>${renderPosture()}
                <div class="endpoint-actions"><button type="button" class="btn" data-on-click="Omnia.endpoint.agentDetail.openInventory">${esc(t('endpoint.detail.server_inventory'))}</button></div>
                <div id="endpoint-agent-inventory-slot"></div>
                <div id="endpoint-agent-config-detail-slot"></div>`;
        }
        state.slot.innerHTML = `
            <section class="glass-panel endpoint-section" aria-live="polite">
                <div class="endpoint-section-head">
                    <h3>${esc(t('endpoint.detail.title', { host: state.host }))}</h3>
                    <button type="button" class="btn" data-on-click="Omnia.endpoint.agentDetail.close">${esc(t('endpoint.detail.close'))}</button>
                </div>
                ${body}
            </section>`;
    }

    function data(answer) {
        return answer && answer.ok && answer.data && typeof answer.data === 'object' ? answer.data : null;
    }

    /// `duplicates`: ids of the other active agents with the same hostname and OS (from the list).
    async function open(slot, id, host, duplicates) {
        const agentId = Number(id);
        if (!slot || !Number.isInteger(agentId) || agentId <= 0) return;
        const dupIds = (Array.isArray(duplicates) ? duplicates : []).map(Number).filter(n => Number.isInteger(n) && n > 0);
        Object.assign(state, { slot, id: agentId, host: String(host || ''), duplicates: dupIds, status: 'loading', inventory: null, samples: [], checks: [] });
        render();
        const base = `${BASE}${agentId}/`;
        const [inv, status, posture] = await Promise.all([
            Omnia.api.get(base + 'inventory', { withStatus: true }).catch(() => null),
            Omnia.api.get(`${base}status?hours=${HOURS}`, { withStatus: true }).catch(() => null),
            Omnia.api.get(base + 'posture', { withStatus: true }).catch(() => null)
        ]);
        if (state.id !== agentId) return; // another agent was opened meanwhile
        const invData = data(inv);
        const statusData = data(status);
        const postureData = data(posture);
        if (!invData && !statusData && !postureData) {
            state.status = 'error';
        } else {
            state.status = 'ok';
            // the inventory route may wrap the stored message or return it as it is
            state.inventory = invData ? (invData.inventory !== undefined ? invData.inventory : invData.data !== undefined ? invData.data : invData) : null;
            if (state.inventory && !state.inventory.os && !state.inventory.hardware) state.inventory = null;
            state.samples = statusData ? list(statusData.samples) : [];
            state.checks = postureData ? list(postureData.checks) : [];
        }
        render();
        // active response (0.3.4): the firewall blocks of this agent, Admin only
        if (state.status === 'ok' && Omnia.endpoint.response) Omnia.endpoint.response.openAgent(state.slot.querySelector('#endpoint-agent-response-slot'), agentId);
        if (state.status === 'ok' && Omnia.serverAgent) Omnia.serverAgent.details.open(state.slot.querySelector('#server-agent-details-slot'), agentId);
        // configuration, token renewal and uninstall of this agent (session 20b-conn B), Admin only
        if (state.status === 'ok' && Omnia.agentConfig) Omnia.agentConfig.openAgent(state.slot.querySelector('#endpoint-agent-config-detail-slot'), agentId);
        if (state.slot.scrollIntoView) state.slot.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }

    function close() {
        state.status = 'idle';
        state.id = null;
        render();
    }

    /// The server inventory of this agent (packages, ports, connections, updates, CVEs), inside the panel.
    function openInventory() {
        const slot = state.slot && state.slot.querySelector('#endpoint-agent-inventory-slot');
        const detail = Omnia.hostInventory && Omnia.hostInventory.detail;
        return slot && detail && state.id ? detail.open(slot, 'agent', state.id, state.host) : undefined;
    }

    Omnia.endpoint = Omnia.endpoint || {};
    Omnia.endpoint.agentDetail = { open, close, openInventory };
})(window);
