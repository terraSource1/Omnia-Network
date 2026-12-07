// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Session 20b-srv C: server details of one Omnia agent, inside its detail panel
// (views/endpoint_agent_detail.js): load average, disk and network throughput, every partition with
// its used share and the disk-full forecast, the network interfaces and the server services.
// GET /api/endpoint/agents/:id/details. Everything here was sent by the device (attacker data):
// every value is escaped, numbers go through Number(), only fixed states are mapped to texts.
// A value the agent did not measure is shown as "—", never guessed.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const BASE = '/api/endpoint/agents/';
    const SERVICE_KEYS = {
        running: 'endpoint.service.running', stopped: 'endpoint.service.stopped',
        failed: 'endpoint.service.failed', unknown: 'endpoint.service.unknown'
    };
    const UNITS = ['B/s', 'kB/s', 'MB/s', 'GB/s', 'TB/s'];
    // a disk this full (or filling within this many days) is shown as a warning / a problem
    const WARN_PERCENT = 80;
    const BAD_PERCENT = 90;
    const BAD_DAYS = 14;
    const WARN_DAYS = 60;

    let current = 0;

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    function num(value) {
        const n = Number(value);
        return value === null || value === undefined || value === '' || typeof value === 'boolean' || !Number.isFinite(n) ? null : n;
    }

    function list(value) {
        return Array.isArray(value) ? value : [];
    }

    function rate(value) {
        let n = num(value);
        if (n === null || n < 0) return '—';
        let unit = 0;
        while (n >= 1000 && unit < UNITS.length - 1) {
            n /= 1000;
            unit += 1;
        }
        return `${n.toFixed(unit === 0 ? 0 : 1)} ${UNITS[unit]}`;
    }

    function gb(value) {
        const n = num(value);
        return n === null ? '—' : `${n.toFixed(1)} GB`;
    }

    function field(label, value) {
        return `<div><dt>${esc(t(label))}</dt><dd>${esc(value === null || value === undefined || value === '' ? '—' : value)}</dd></div>`;
    }

    function loadText(load) {
        if (!load || typeof load !== 'object') return '';
        const values = [load.one, load.five, load.fifteen].map(num);
        return values.some(v => v === null) ? '' : values.map(v => v.toFixed(2)).join(' / ');
    }

    function pairText(a, b) {
        return a === '—' && b === '—' ? '' : `${a} / ${b}`;
    }

    function uptime(secs) {
        const n = num(secs);
        if (n === null) return '';
        return t('endpoint.uptime', { d: Math.floor(n / 86400), h: Math.floor((n % 86400) / 3600) });
    }

    // ---- forecast ----------------------------------------------------------------------------------
    /// { text, cls } of a partition's forecast row (or of none when the server has no history yet).
    function forecastOf(row) {
        if (!row) return { text: t('server_agent.forecast.wait'), cls: 'endpoint-muted' };
        const days = num(row.days_to_full);
        const perDay = num(row.per_day);
        if (perDay === null) return { text: t('server_agent.forecast.wait'), cls: 'endpoint-muted' };
        if (days !== null && days <= 0) return { text: t('server_agent.forecast.full'), cls: 'endpoint-bad' };
        if (days !== null) {
            const cls = days <= BAD_DAYS ? 'endpoint-bad' : days <= WARN_DAYS ? 'endpoint-warn' : '';
            return { text: t('server_agent.forecast.days', { n: Math.max(1, Math.round(days)) }), cls };
        }
        if (perDay > 0) return { text: t('server_agent.forecast.later'), cls: 'endpoint-ok' };
        return { text: t('server_agent.forecast.stable'), cls: 'endpoint-ok' };
    }

    function percentClass(p) {
        return p >= BAD_PERCENT ? 'endpoint-bad' : p >= WARN_PERCENT ? 'endpoint-warn' : '';
    }

    function renderPartitions(disks, forecast) {
        const byMount = {};
        list(forecast).forEach(f => {
            if (f && typeof f.mount === 'string') byMount[f.mount] = f;
        });
        const rows = list(disks).filter(d => d && typeof d === 'object').map(d => {
            const p = num(d.used_percent);
            const used = p === null ? '—'
                : `<meter min="0" max="100" low="${WARN_PERCENT}" high="${BAD_PERCENT}" optimum="0" value="${p.toFixed(1)}"></meter>
                    <span class="${percentClass(p)}">${esc(p.toFixed(1))} %</span>`;
            const fc = forecastOf(byMount[typeof d.mount === 'string' ? d.mount : '']);
            return `<tr><td>${esc(d.mount || '?')}</td><td>${esc(d.fs || '—')}</td>
                <td>${esc(gb(d.used_gb))} / ${esc(gb(d.total_gb))}</td><td class="server-agent-used">${used}</td>
                <td class="${fc.cls}">${esc(fc.text)}</td></tr>`;
        }).join('');
        if (!rows) return `<p class="endpoint-muted">${esc(t('server_agent.partitions_empty'))}</p>`;
        return `<div class="table-scroll"><table class="data-table"><thead><tr>
                <th scope="col">${esc(t('server_agent.col.mount'))}</th><th scope="col">${esc(t('server_agent.col.fs'))}</th>
                <th scope="col">${esc(t('server_agent.col.size'))}</th><th scope="col">${esc(t('server_agent.col.used'))}</th>
                <th scope="col">${esc(t('server_agent.col.forecast'))}</th>
            </tr></thead><tbody>${rows}</tbody></table></div>
            <p class="endpoint-muted">${esc(t('server_agent.forecast_note'))}</p>`;
    }

    function renderInterfaces(net) {
        const items = net && typeof net === 'object' ? list(net.interfaces) : [];
        const rows = items.filter(i => i && typeof i === 'object').map(i =>
            `<tr><td>${esc(i.name)}</td><td>${esc(rate(i.rx_bps))}</td><td>${esc(rate(i.tx_bps))}</td></tr>`).join('');
        if (!rows) return '';
        return `<h5>${esc(t('server_agent.interfaces'))}</h5>
            <div class="table-scroll"><table class="data-table"><thead><tr>
                <th scope="col">${esc(t('server_agent.col.interface'))}</th><th scope="col">${esc(t('server_agent.col.rx'))}</th>
                <th scope="col">${esc(t('server_agent.col.tx'))}</th>
            </tr></thead><tbody>${rows}</tbody></table></div>`;
    }

    function renderServices(services) {
        const items = list(services).filter(s => s && typeof s === 'object').map(s => {
            const known = Object.prototype.hasOwnProperty.call(SERVICE_KEYS, s.state);
            const st = known ? s.state : 'unknown';
            const cls = st === 'running' ? 'endpoint-ok' : st === 'failed' ? 'endpoint-bad' : 'endpoint-muted';
            return `<li>${esc(s.name)}: <span class="${cls}">${esc(t(SERVICE_KEYS[st]))}</span></li>`;
        }).join('');
        if (!items) return '';
        return `<h5>${esc(t('server_agent.services'))}</h5><ul class="endpoint-list server-agent-services">${items}</ul>`;
    }

    function render(d) {
        const io = d.disk_io && typeof d.disk_io === 'object' ? d.disk_io : {};
        const net = d.net && typeof d.net === 'object' ? d.net : {};
        const hasRates = !!(d.disk_io || d.net);
        const ts = num(d.extras_ts !== null && d.extras_ts !== undefined ? d.extras_ts : d.sample_ts);
        const when = ts === null ? '' : `<p class="endpoint-muted">${esc(t('server_agent.updated', { when: new Date(ts * 1000).toLocaleString() }))}</p>`;
        const pending = hasRates ? '' : `<p class="endpoint-muted">${esc(t('server_agent.rates_pending'))}</p>`;
        return `<h4>${esc(t('server_agent.title'))}</h4>${when}
            <dl class="endpoint-facts">
                ${field('server_agent.load', loadText(d.load))}
                ${field('server_agent.disk_io', pairText(rate(io.read_bps), rate(io.write_bps)))}
                ${field('server_agent.net', pairText(rate(net.rx_bps), rate(net.tx_bps)))}
                ${field('endpoint.status.uptime', uptime(d.uptime_secs))}
            </dl>${pending}
            <h5>${esc(t('server_agent.partitions'))}</h5>${renderPartitions(d.disks, d.forecast)}
            ${renderInterfaces(d.net)}
            ${renderServices(d.services)}`;
    }

    /// Loads and shows the details of agent `id` in `slot` (a newer call wins over a slower older one).
    async function open(slot, id) {
        const agentId = Number(id);
        if (!slot || !Number.isInteger(agentId) || agentId <= 0) return;
        current = agentId;
        slot.innerHTML = `<p>${esc(t('loading'))}</p>`;
        const answer = await Omnia.api.get(`${BASE}${agentId}/details`, { withStatus: true }).catch(() => null);
        if (current !== agentId) return;
        const data = answer && answer.ok && answer.data && typeof answer.data === 'object' ? answer.data : null;
        if (!data) {
            slot.innerHTML = `<h4>${esc(t('server_agent.title'))}</h4><p class="endpoint-bad" role="alert">${esc(t('server_agent.error'))}</p>`;
            return;
        }
        const empty = data.sample_ts === null && data.extras_ts === null;
        slot.innerHTML = empty
            ? `<h4>${esc(t('server_agent.title'))}</h4><p class="endpoint-muted">${esc(t('server_agent.empty'))}</p>`
            : render(data);
    }

    Omnia.serverAgent = Omnia.serverAgent || {};
    Omnia.serverAgent.details = { open, forecastOf, rate };
})(window);
