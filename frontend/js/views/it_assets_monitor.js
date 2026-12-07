// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - IT Assets Network Monitor & Instant Ping Diagnostics
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

// File scope: only the explicit window.* assignments below are global.
(function() {
let itMonitorFilter = 'all';
let itMonitorSearch = '';

// =========================================================================
// 1. MONITOR DI RETE (Visualizzazione PC, Terminali e Stampanti con Pallini 🟢/🔴)
// =========================================================================
function renderNetworkMonitorView(container, data) {
    const allDevices = (data.access_points || []).flatMap(ap => ap.devices).concat(data.unassigned_devices || []);
    const totalCount = allDevices.length;
    const onlineCount = allDevices.filter(d => Omnia.status.isOnline(d)).length;
    const offlineCount = allDevices.filter(d => !Omnia.status.isOnline(d)).length;

    itMonitorFilter = itMonitorFilter || 'all';
    itMonitorSearch = itMonitorSearch || '';

    let filtered = allDevices.filter(d => {
        if (itMonitorFilter === 'online' && !Omnia.status.isOnline(d)) return false;
        if (itMonitorFilter === 'offline' && Omnia.status.isOnline(d)) return false;
        if (itMonitorFilter === 'pc' && !d.Tipo_Dispositivo.toLowerCase().includes('pc') && !d.Tipo_Dispositivo.toLowerCase().includes('notebook')) return false;
        if (itMonitorFilter === 'terminal' && !d.Tipo_Dispositivo.toLowerCase().includes('terminale') && !d.Tipo_Dispositivo.toLowerCase().includes('rugged')) return false;
        if (itMonitorFilter === 'printer' && !d.Tipo_Dispositivo.toLowerCase().includes('stampante')) return false;
        if (itMonitorSearch) {
            const s = itMonitorSearch.toLowerCase();
            return (d.Nome || '').toLowerCase().includes(s) ||
                   (d.IP_Address || '').toLowerCase().includes(s) ||
                   (d.MAC_Address || '').toLowerCase().includes(s) ||
                   (d.Reparto || '').toLowerCase().includes(s);
        }
        return true;
    });

    let html = `
        <div class="us-d-flex us-fd-column us-gap-16px">
            <!-- Header bar monitor -->
            <div class="glass-panel us-p-16px-20px us-r-14px us-bg-bg-white us-b-1px-solid-ln-slate-200 us-d-flex us-jc-space-between us-ai-center us-fwr-wrap us-gap-14px">
                <div>
                    <h2 class="us-m-0 us-fs-1_3rem us-c-fg-slate-900 us-d-flex us-ai-center us-gap-8px">
                        <span>🟢</span> ${t('it.assets.monitor.title')}
                    </h2>
                    <p class="us-m-3px-0-0-0 us-c-fg-slate-500 us-fs-0_86rem">
                        ${t('it.assets.monitor.subtitle', { online: `<strong class="us-c-fg-green-700">${t('it.assets.monitor.subtitle_online')}</strong>`, offline: `<strong class="us-c-fg-red-600">${t('it.assets.monitor.subtitle_offline')}</strong>` })}
                    </p>
                </div>
                <div class="us-d-flex us-gap-10px us-ai-center us-fwr-wrap">
                    <div class="us-pos-relative">
                        <input type="text" id="it-mon-search-input" value="${escapeHTML(itMonitorSearch)}" placeholder="${t('it.assets.monitor.search_placeholder')}" class="us-p-8px-12px-8px-32px us-b-1_5px-solid-ln-slate-300 us-r-8px us-fs-0_86rem us-w-240px" data-on-input="setMonitorSearch" data-args='["$value"]'>
                        <span class="us-pos-absolute us-left-10px us-top-50pc us-transform-translatey-50pc us-fs-0_9rem us-c-fg-slate-400">🔍</span>
                    </div>
                    <button class="btn" data-on-click="loadITAssetsData" data-args='[false]'>
                        ${t('it.assets.monitor.refresh')}
                    </button>
                    <button class="btn" data-on-click="switchITTab" data-args='["ping"]'>
                        Test Ping
                    </button>
                </div>
            </div>

            <!-- Filter Pills -->
            <div class="us-d-flex us-gap-8px us-fwr-wrap us-ai-center">
                <button class="btn btn-sm" data-on-click="setMonitorFilter" data-args='["all"]' aria-pressed="${itMonitorFilter === 'all' ? 'true' : 'false'}">
                    ${t('it.assets.monitor.filter_all', { count: totalCount })}
                </button>
                <button class="btn btn-sm" data-on-click="setMonitorFilter" data-args='["online"]' aria-pressed="${itMonitorFilter === 'online' ? 'true' : 'false'}">
                    ${t('it.assets.monitor.filter_online', { count: onlineCount })}
                </button>
                <button class="btn btn-sm" data-on-click="setMonitorFilter" data-args='["offline"]' aria-pressed="${itMonitorFilter === 'offline' ? 'true' : 'false'}">
                    ${t('it.assets.monitor.filter_offline', { count: offlineCount })}
                </button>
                <button class="btn btn-sm" data-on-click="setMonitorFilter" data-args='["pc"]' aria-pressed="${itMonitorFilter === 'pc' ? 'true' : 'false'}">
                    PC & Desk
                </button>
                <button class="btn btn-sm" data-on-click="setMonitorFilter" data-args='["terminal"]' aria-pressed="${itMonitorFilter === 'terminal' ? 'true' : 'false'}">
                    ${t('it.assets.monitor.filter_terminals')}
                </button>
                <button class="btn btn-sm" data-on-click="setMonitorFilter" data-args='["printer"]' aria-pressed="${itMonitorFilter === 'printer' ? 'true' : 'false'}">
                    ${t('it.assets.monitor.filter_printers')}
                </button>
            </div>

            <!-- Device Cards Grid -->
            <div class="us-d-grid us-gtc-repeat-auto-fill-minmax-320px-1fr us-gap-16px">
    `;

    if (filtered.length === 0) {
        html += `
            <div class="us-grid-column-1-1 us-p-50px us-ta-center us-c-fg-slate-400 us-bg-bg-white us-r-12px us-b-1px-dashed-ln-slate-300">
                <div class="us-fs-2rem us-mb-8px">📭</div>
                ${t(totalCount === 0 ? 'fleet.inventory.table.no_devices' : 'it.assets.monitor.no_match')}
            </div>
        `;
    } else {
        filtered.forEach(dev => {
            const isOnline = Omnia.status.isOnline(dev);
            // Signal and latency only when Omnia measured them: the signal comes from the Wi-Fi
            // telemetry, which also records the access point; a device on no access point keeps
            // the database default (-60 dBm), which is not a reading
            const rssi = Omnia.it.measuredRssi(dev);
            const latency = Number(dev.Latenza_ms) > 0 ? `${Number(dev.Latenza_ms)} ms` : '—';
            
            let devIcon = '🖥️';
            const tLow = (dev.Tipo_Dispositivo || '').toLowerCase();
            const nLow = (dev.Nome || '').toLowerCase();
            if (tLow.includes('stampante') || nLow.includes('zebra') || nLow.includes('stampante')) devIcon = '🖨️';
            else if (tLow.includes('muletto') || nLow.includes('muletto')) devIcon = '🚜';
            else if (tLow.includes('notebook') || nLow.includes('notebook') || nLow.includes('laptop')) devIcon = '💻';
            else if (tLow.includes('terminale') || tLow.includes('rugged')) devIcon = '📟';

            html += `
                <div class="glass-panel ita-device-card${isOnline ? '' : ' is-offline'}" data-on-mouseenter="itMonitorCardHoverIn" data-on-mouseleave="itMonitorCardHoverOut">
                    <div>
                        <!-- Top status line with pulsating dot -->
                        <div class="us-d-flex us-jc-space-between us-ai-flex-start us-mb-10px">
                            <div class="us-d-flex us-ai-center us-gap-8px">
                                <span class="us-fs-1_5rem">${devIcon}</span>
                                <div>
                                    <div class="us-fw-800 us-fs-1rem us-c-fg-slate-900 us-lh-1_2">
                                        ${escapeHTML(dev.Nome)}
                                    </div>
                                    <div class="us-fs-0_76rem us-c-fg-slate-500">
                                        ${escapeHTML(dev.Tipo_Dispositivo)}
                                    </div>
                                </div>
                            </div>
                            <div>
                                ${isOnline ? `
                                    <span class="us-bg-bg-green-100 us-c-fg-green-700 us-b-1_5px-solid-ln-green-300 us-p-4px-10px us-r-999px us-fw-800 us-fs-0_74rem us-d-inline-flex us-ai-center us-gap-6px" title="${t('it.assets.monitor.online_tooltip')}">
                                        <span class="status-dot-online"></span> ${t('it.assets.monitor.badge_online')}
                                    </span>
                                ` : `
                                    <span class="us-bg-bg-red-100 us-c-fg-red-600 us-b-1_5px-solid-ln-red-300 us-p-4px-10px us-r-999px us-fw-800 us-fs-0_74rem us-d-inline-flex us-ai-center us-gap-6px" title="${t('it.assets.monitor.offline_tooltip')}">
                                        <span class="status-dot-offline"></span> ${t('it.assets.monitor.badge_offline')}
                                    </span>
                                `}
                            </div>
                        </div>

                        <!-- Info details -->
                        <div class="us-bg-bg-slate-50 us-b-1px-solid-ln-slate-200 us-r-8px us-p-10px-12px us-fs-0_82rem us-d-flex us-fd-column us-gap-6px">
                            <div class="us-d-flex us-jc-space-between">
                                <span class="us-c-fg-slate-500">${t('it.assets.monitor.department')}</span>
                                <span class="us-fw-700 us-c-fg-slate-800">${escapeHTML(dev.Reparto)}</span>
                            </div>
                            <div class="us-d-flex us-jc-space-between">
                                <span class="us-c-fg-slate-500">IP Address:</span>
                                <span class="us-ff-font-mono us-fw-700 us-c-fg-sky-600">${escapeHTML(dev.IP_Address)}</span>
                            </div>
                            <div class="us-d-flex us-jc-space-between">
                                <span class="us-c-fg-slate-500">MAC:</span>
                                <span class="us-ff-font-mono us-c-fg-slate-600">${escapeHTML(dev.MAC_Address)}</span>
                            </div>
                            <div class="us-d-flex us-jc-space-between">
                                <span class="us-c-fg-slate-500">Access Point:</span>
                                <span class="us-fw-600 us-c-fg-slate-700">📍 ${escapeHTML(dev.Nome_AP || dev.Ultimo_MAC_AP || '—')}</span>
                            </div>
                        </div>
                    </div>

                    <!-- Footer line with latency and edit action -->
                    <div class="us-d-flex us-jc-space-between us-ai-center us-bt-1px-solid-ln-slate-100 us-pt-10px">
                        <div class="ita-device-state ${isOnline ? 'u-c-success' : 'u-c-danger'}">
                            <span>${isOnline ? `⚡ ${escapeHTML(latency)}` : '⚠️ Timeout Ping'}</span>
                            ${rssi !== null ? `<span class="us-fs-0_72rem us-c-fg-slate-400 us-fw-normal">(${escapeHTML(rssi)} dBm)</span>` : ''}
                        </div>
                        <button class="btn btn-sm" data-on-click="editAssetModal" data-args="${escapeHTML(JSON.stringify([String(dev.MAC_Address ?? '')]))}">
                            ${t('it.assets.monitor.card')}
                        </button>
                    </div>
                </div>
            `;
        });
    }

    html += `
            </div>
        </div>
    `;

    container.innerHTML = html;
}

// Device card hover lift (data-on-mouseenter/leave, `this` is the card)
window.itMonitorCardHoverIn = function() {
    this.style.transform = 'translateY(-2px)';
};
window.itMonitorCardHoverOut = function() {
    this.style.transform = 'none';
};

window.setMonitorFilter = function(filter) {
    itMonitorFilter = filter;
    const area = document.getElementById('it-tab-content-area');
    if (area && window.itAssetsDataCache) {
        renderNetworkMonitorView(area, window.itAssetsDataCache);
    }
};

window.setMonitorSearch = function(text) {
    itMonitorSearch = text;
    const area = document.getElementById('it-tab-content-area');
    if (area && window.itAssetsDataCache) {
        renderNetworkMonitorView(area, window.itAssetsDataCache);
    }
};

// =========================================================================
// 2. DIAGNOSTICA RAPIDA PING
// =========================================================================
function renderInstantPingDiagnosticsView(container, data) {
    const allDevices = (data.access_points || []).flatMap(ap => ap.devices).concat(data.unassigned_devices || []);
    const totalCount = allDevices.length;
    const onlineCount = allDevices.filter(d => Omnia.status.isOnline(d)).length;
    const offlineCount = allDevices.filter(d => !Omnia.status.isOnline(d)).length;
    // no devices, no percentage: a dash instead of an invented 0%
    const reachPct = totalCount ? `${Math.round((onlineCount / totalCount) * 100)}%` : '—';

    let html = `
        <div class="us-d-flex us-fd-column us-gap-16px">
            <!-- Header Diagnostica Ping -->
            <div class="glass-panel us-p-20px us-r-14px us-bg-bg-white us-b-1px-solid-ln-slate-200 us-d-flex us-jc-space-between us-ai-center us-fwr-wrap us-gap-14px">
                <div>
                    <h2 class="us-m-0 us-fs-1_3rem us-c-fg-slate-900 us-d-flex us-ai-center us-gap-8px">
                        <span>⚡</span> ${t('it.assets.ping.title')}
                    </h2>
                    <p class="us-m-4px-0-0-0 us-c-fg-slate-500 us-fs-0_88rem">
                        ${t('it.assets.ping.subtitle')}
                    </p>
                </div>
                <button class="btn btn-primary" id="btn-run-full-ping" data-on-click="runFullPingDiagnostics">
                    ${t('it.assets.ping.run_all')}
                </button>
            </div>

            <!-- Ping KPI Summary -->
            <div class="stats-grid">
                <div class="stat-card">
                    <h3>${t('it.assets.ping.kpi_checked')}</h3>
                    <div class="value">${totalCount}</div>
                    <span class="us-fs-0_8rem us-c-fg-slate-500">${t('it.assets.ping.kpi_checked_hint')}</span>
                </div>
                <div class="stat-card">
                    <h3>${t('it.assets.ping.kpi_online')}</h3>
                    <div class="value status-ok us-c-fg-green-600">${onlineCount}</div>
                    <span class="us-fs-0_8rem us-c-fg-green-600">${t('it.assets.ping.kpi_online_hint')}</span>
                </div>
                <div class="stat-card">
                    <h3>${t('it.assets.ping.kpi_offline')}</h3>
                    <div class="value us-c-fg-red-600">${offlineCount}</div>
                    <span class="us-fs-0_8rem us-c-fg-red-600">${t('it.assets.ping.kpi_offline_hint')}</span>
                </div>
                <div class="stat-card">
                    <h3>${t('it.assets.ping.kpi_rate')}</h3>
                    <div class="value us-c-fg-sky-600">${reachPct}</div>
                    <span class="us-fs-0_8rem us-c-fg-sky-600">${t('it.assets.ping.kpi_rate_hint')}</span>
                </div>
            </div>

            <!-- Ping Results Table -->
            <div class="glass-panel us-p-20px us-r-14px us-bg-bg-white us-b-1px-solid-ln-slate-200">
                <div class="us-d-flex us-jc-space-between us-ai-center us-mb-14px">
                    <div class="us-fw-700 us-c-fg-slate-800 us-fs-1_05rem">${t('it.assets.ping.results_title')}</div>
                </div>
                <div class="us-ox-auto">
                    <table class="report-table us-w-100pc us-border-collapse-collapse us-fs-0_85rem">
                        <thead>
                            <tr class="us-bg-bg-slate-50 us-bb-2px-solid-ln-slate-200 us-ta-left">
                                <th class="us-p-10px">${t('it.assets.ping.col_status')}</th>
                                <th class="us-p-10px">${t('it.assets.ping.col_device')}</th>
                                <th class="us-p-10px">${t('it.assets.ping.col_department')}</th>
                                <th class="us-p-10px">IP Address</th>
                                <th class="us-p-10px">${t('it.assets.ping.col_latency')}</th>
                                <th class="us-p-10px">${t('it.assets.ping.col_failures')}</th>
                                <th class="us-p-10px us-ta-right">${t('it.assets.ping.col_action')}</th>
                            </tr>
                        </thead>
                        <tbody>
                            ${allDevices.map(dev => {
                                const isOnline = Omnia.status.isOnline(dev);
                                // the latency the network monitor measured; none is made up
                                const latencyMs = isOnline ? (Number(dev.Latenza_ms) > 0 ? `${Number(dev.Latenza_ms)} ms` : '—') : 'Timeout';
                                return `
                                    <tr class="us-bb-1px-solid-ln-slate-100">
                                        <td class="us-p-10px">
                                            ${isOnline ? `
                                                <span class="us-c-fg-green-700 us-fw-700 us-d-inline-flex us-ai-center us-gap-6px">
                                                    <span class="status-dot-online"></span> ${t('it.assets.ping.reachable')}
                                                </span>
                                            ` : `
                                                <span class="us-c-fg-red-600 us-fw-700 us-d-inline-flex us-ai-center us-gap-6px">
                                                    <span class="status-dot-offline"></span> ${t('it.assets.ping.unreachable')}
                                                </span>
                                            `}
                                        </td>
                                        <td class="us-p-10px us-fw-700 us-c-fg-slate-800">${escapeHTML(dev.Nome)}</td>
                                        <td class="us-p-10px us-c-fg-slate-600">${escapeHTML(dev.Reparto)}</td>
                                        <td class="us-p-10px us-ff-font-mono us-fw-600 us-c-fg-sky-600">${escapeHTML(dev.IP_Address)}</td>
                                        <td class="us-p-10px">
                                            <span class="ita-ip-pill${isOnline ? ' is-up' : ''}">
                                                ${escapeHTML(latencyMs)}
                                            </span>
                                        </td>
                                        <td class="u-p-10 u-fw-600 ${dev.Fallimenti_Ping > 0 ? 'u-c-danger' : 'u-c-muted'}">
                                            ${escapeHTML(dev.Fallimenti_Ping || 0)}
                                        </td>
                                        <td class="us-p-10px us-ta-right">
                                            <button class="btn btn-sm" data-on-click="editAssetModal" data-args="${escapeHTML(JSON.stringify([String(dev.MAC_Address ?? '')]))}">
                                                ${t('it.assets.ping.details')}
                                            </button>
                                        </td>
                                    </tr>
                                `;
                            }).join('')}
                        </tbody>
                    </table>
                </div>
            </div>
        </div>
    `;

    container.innerHTML = html;
}

window.runFullPingDiagnostics = async function() {
    const btn = document.getElementById('btn-run-full-ping');
    if (btn) {
        btn.disabled = true;
        btn.textContent = t('it.assets.ping.running');
    }
    try {
        const res = await Omnia.api.post('/api/it-assets/ping-now', undefined, { withStatus: true });
        const data = res.data;
        showSystemNotification({
            title: t('it.assets.ping.done_title'),
            desc: t('it.assets.ping.done_desc', { count: data.results?.scanned || 0 }),
            scanned: data.results?.scanned || 0,
            online: data.results?.online || 0,
            offline: data.results?.offline || 0
        });
        await loadITAssetsData(false);
    } catch (e) {
        showSystemNotification({ isError: true, title: t('it.assets.ping_error_title'), errorMessage: e.message });
    } finally {
        if (btn) {
            btn.disabled = false;
            btn.textContent = t('it.assets.ping.run_all');
        }
    }
};

// The signal Omnia measured (dBm), or null: only a device seen on an access point has one
Omnia.it.measuredRssi = function(dev) {
    const onAccessPoint = !!String((dev && dev.Ultimo_MAC_AP) || '').trim();
    const rssi = dev ? Number(dev.Ultimo_RSSI) : NaN;
    return onAccessPoint && dev.Ultimo_RSSI !== null && dev.Ultimo_RSSI !== '' && Number.isFinite(rssi) && rssi !== 0 ? rssi : null;
};

Omnia.it.renderNetworkMonitorView = renderNetworkMonitorView;
Omnia.it.renderInstantPingDiagnosticsView = renderInstantPingDiagnosticsView;
})();
