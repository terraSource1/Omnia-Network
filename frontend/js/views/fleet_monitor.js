// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Fleet & Forklift Monitoring Cockpit
// Gestione Mezzi Industriali, Rilevamento Cadute di Connessione con Tempo Online Pre-Errore,
// Conteggio Disconnessioni, File Log Fisico e Auto-Discovery Hardware di Rete.

// File scope: only the explicit window.* assignments below are global.
(function() {
let currentFleetVehicles = [];
let currentDisconnections = [];

Omnia.fleet.locVendor = Omnia.fleet.locVendor || function(vendor) {
    if (!vendor) return t('fleet.monitor.lan_device');
    if (Omnia.storedValues && Omnia.storedValues.has(vendor)) return Omnia.storedValues.text(vendor);
    const lang = (window.currentLang || (typeof localStorage !== 'undefined' && localStorage.getItem('omnia_lang')) || 'en').toLowerCase();
    if (lang.startsWith('de')) {
        return vendor
            .replace(/Dispositivo di Rete Ethernet\/WiFi/g, 'Netzwerkgerät (Ethernet/WLAN)')
            .replace(/Dispositivo di Rete/g, 'Netzwerkgerät')
            .replace(/Dispositivo LAN/g, 'LAN-Gerät')
            .replace(/Network Gateway \/ Router/g, 'Netzwerk-Gateway / Router')
            .replace(/Network Device \/ Mobile/g, 'Netzwerkgerät (Ethernet/WLAN)')
            .replace(/Apple Device \/ Terminal/g, 'Apple Device (Terminal)')
            .replace(/Intel Ethernet \/ PC/g, 'Intel Ethernet / PC');
    }
    if (lang.startsWith('fr')) {
        return vendor
            .replace(/Dispositivo di Rete Ethernet\/WiFi/g, 'Équipement réseau (Ethernet/Wi-Fi)')
            .replace(/Netzwerkgerät \(Ethernet\/WLAN\)/g, 'Équipement réseau (Ethernet/Wi-Fi)')
            .replace(/Dispositivo di Rete/g, 'Équipement réseau')
            .replace(/Netzwerkgerät/g, 'Équipement réseau')
            .replace(/Dispositivo LAN/g, 'Équipement LAN')
            .replace(/LAN-Gerät/g, 'Équipement LAN')
            .replace(/Network Gateway \/ Router/g, 'Passerelle / Routeur Réseau')
            .replace(/Network Device \/ Mobile/g, 'Équipement Réseau / Mobile')
            .replace(/Apple Device \/ Terminal/g, 'Périphérique Apple (Terminal)')
            .replace(/Intel Ethernet \/ PC/g, 'Intel Ethernet / PC');
    }
    if (lang.startsWith('es')) {
        return vendor
            .replace(/Dispositivo di Rete Ethernet\/WiFi/g, 'Dispositivo de red (Ethernet/Wi-Fi)')
            .replace(/Netzwerkgerät \(Ethernet\/WLAN\)/g, 'Dispositivo de red (Ethernet/Wi-Fi)')
            .replace(/Dispositivo di Rete/g, 'Dispositivo de red')
            .replace(/Netzwerkgerät/g, 'Dispositivo de red')
            .replace(/Dispositivo LAN/g, 'Dispositivo LAN')
            .replace(/LAN-Gerät/g, 'Dispositivo LAN')
            .replace(/Network Gateway \/ Router/g, 'Puerta de enlace / Router')
            .replace(/Network Device \/ Mobile/g, 'Dispositivo de red / Móvil')
            .replace(/Apple Device \/ Terminal/g, 'Dispositivo Apple (Terminal)')
            .replace(/Intel Ethernet \/ PC/g, 'Intel Ethernet / PC');
    }
    if (lang.startsWith('en')) {
        return vendor
            .replace(/Dispositivo di Rete Ethernet\/WiFi/g, 'Network Device (Ethernet/Wi-Fi)')
            .replace(/Netzwerkgerät \(Ethernet\/WLAN\)/g, 'Network Device (Ethernet/Wi-Fi)')
            .replace(/Dispositivo di Rete/g, 'Network Device')
            .replace(/Netzwerkgerät/g, 'Network Device')
            .replace(/Dispositivo LAN/g, 'LAN Device')
            .replace(/LAN-Gerät/g, 'LAN Device');
    }
    return vendor;
};

// Called by the router (by name) and by fleet_monitor_ws.js
window.renderFleetMonitorView = renderFleetMonitorView;

// Retry/refresh buttons (data-on-click): the content area is looked up when clicked
window.reloadFleetMonitorView = function() {
    const area = getAppContentArea();
    if (area) renderFleetMonitorView(area.firstElementChild || area);
};

async function renderFleetMonitorView(content) {
    // a live refresh keeps what the user typed or chose in the filters, and the page stays in place
    const kept = {
        query: document.getElementById('fleet-search-input')?.value || '',
        status: document.getElementById('fleet-status-filter')?.value || 'all'
    };
    if (!content.querySelector('#fleet-vehicles-tbody')) {
        content.innerHTML = `
        <div class="us-d-flex us-jc-center us-ai-center us-p-60px">
            <div class="loader"></div>
            <span class="us-ml-14px us-fw-600 us-c-fg-slate-600">${t('fleet.monitor.loading')}</span>
        </div>
    `;
    }

    try {
        const res = await Omnia.api.get('/api/fleet/muletti/disconnections', { withStatus: true });
        const data = res.ok ? res.data : { disconnections: [], vehicles: [], total_disconnections: 0 };
        
        currentFleetVehicles = data.vehicles || [];
        currentDisconnections = data.disconnections || [];

        renderFleetMonitorUI(content, data);
        const search = document.getElementById('fleet-search-input');
        const status = document.getElementById('fleet-status-filter');
        if (search) search.value = kept.query;
        if (status) status.value = kept.status;
        if ((kept.query || kept.status !== 'all') && typeof window.filterFleetTable === 'function') window.filterFleetTable();
    } catch (err) {
        console.error("Disconnection log could not be loaded:", err);
        content.innerHTML = `
            <div class="workspace-panel us-p-20px us-bl-4px-solid-ln-red-600">
                <h3 class="us-c-fg-red-600 us-mt-0">${escapeHTML(t('fleet.monitor.load_error_title'))}</h3>
                <p>${escapeHTML(t('fleet.monitor.load_error_text'))}</p>
                <button class="panel-btn" data-on-click="reloadFleetMonitorView">${escapeHTML(t('retry'))}</button>
            </div>
        `;
    }
}

// "Back online / time offline" of one drop: when it answered again and how long it was down; the
// newest drop of a device that is still down is "still offline"; an older row without an end
// (written before reconnections were recorded) is "—"
function reconnectionCell(d, newest, vehicleByMac) {
    const fleet = Omnia.fleet;
    if (d.Data_Riconnessione) {
        const secs = Number(d.Durata_Offline_Secondi);
        const duration = d.Durata_Offline_Secondi != null && secs > 0 ? fleet.formatSecondsToUptime(secs) : '—';
        return `<div class="fleet-back-time">${escapeHTML(fleet.formatTimestamp(d.Data_Riconnessione))}</div>
                <div class="fleet-back-offline">${escapeHTML(t('fleet.monitor.history.offline_for', { duration }))}</div>`;
    }
    const device = vehicleByMac.get(String(d.MAC_Address || '').toUpperCase());
    if (newest && device && fleet.connectionState(device) === 'offline') {
        return `<strong class="fleet-still-offline">${escapeHTML(t('fleet.monitor.history.still_offline'))}</strong>`;
    }
    return '—';
}

function renderHistoryRows(disconnections, vehicles, days) {
    if (disconnections.length === 0) {
        return `<tr><td colspan="6" class="us-ta-center us-p-25px us-c-fg-slate-400">${escapeHTML(t('fleet.monitor.history.empty', { days }))}</td></tr>`;
    }
    const vehicleByMac = new Map(vehicles.map(v => [String(v.MAC_Address || '').toUpperCase(), v]));
    const seen = new Set();
    return disconnections.map(d => {
        // the list is newest first: the first row of a device is its newest drop
        const mac = String(d.MAC_Address || '').toUpperCase();
        const newest = !seen.has(mac);
        seen.add(mac);
        // the online time before the drop: "—" when Omnia never saw the device online before it
        const onlineSecs = Number(d.Durata_Online_Secondi);
        const uptime = d.Durata_Online_Formattata || (d.Durata_Online_Secondi != null && onlineSecs > 0 ? Omnia.fleet.formatSecondsToUptime(onlineSecs) : '—');
        return `
            <tr>
                <td class="us-fs-0_78rem us-ff-font-mono us-ws-nowrap">
                    ${escapeHTML(Omnia.fleet.formatTimestamp(d.Data_Disconnessione || d.created_at))}
                </td>
                <td>
                    <strong class="us-c-fg-slate-900">${escapeHTML(d.Nome_Mezzo || d.MAC_Address)}</strong>
                    <div class="us-fs-0_7rem us-c-fg-slate-500">${escapeHTML(d.IP_Address || '')}</div>
                </td>
                <td class="us-fw-700 us-c-fg-sky-600">⏱️ ${escapeHTML(uptime)}</td>
                <td>${reconnectionCell(d, newest, vehicleByMac)}</td>
                <td class="us-ta-center">
                    <span class="tech-badge warning us-fw-700">${t('fleet.monitor.history.drop_ordinal', { n: escapeHTML(d.Numero_Disconnessioni_Totali) })}</span>
                </td>
                <td class="us-fs-0_76rem us-c-fg-slate-600">
                    <div><strong>${escapeHTML(d.Nome_AP || d.MAC_AP || t('fleet.monitor.history.default_ap'))}</strong></div>
                    <div class="us-c-fg-red-600">${escapeHTML(Omnia.storedValues.text(d.Causa_Rilevata || 'Timeout Ping'))}</div>
                </td>
            </tr>`;
    }).join('');
}

function renderFleetMonitorUI(content, data) {
    const vehicles = currentFleetVehicles || [];
    const disconnections = currentDisconnections || [];

    // the same three states as the rows: answers, marked down by the monitor, not checked yet
    const totalVehicles = vehicles.length;
    const states = vehicles.map(v => Omnia.fleet.connectionState(v));
    const onlineCount = states.filter(s => s === 'online').length;
    const offlineCount = states.filter(s => s === 'offline').length;
    const uncheckedCount = totalVehicles - onlineCount - offlineCount;
    // the drops the history keeps (its last `retention_days` days)
    const totalDrops = Number(data.total_disconnections) || 0;
    const days = Number(data.retention_days) || 60;

    content.innerHTML = `
        <div class="us-d-flex us-fd-column us-gap-14px us-w-100pc">
            <!-- Header Toolbar -->
            <div class="us-d-flex us-jc-space-between us-ai-flex-end us-fwr-wrap us-gap-12px us-bb-1px-solid-ln-slate-300 us-pb-12px">
                <div>
                    <div class="us-fs-0_76rem us-c-fg-slate-500 us-fw-600 us-tt-uppercase us-ls-0_5px us-mb-3px">
                        ${t('fleet.monitor.breadcrumb')}
                    </div>
                    <h1 class="us-m-0 us-fs-1_35rem us-c-fg-slate-900 us-fw-700 us-d-flex us-ai-center us-gap-8px">
                        <span>🚜</span> ${t('fleet.monitor.title')}
                    </h1>
                    <p class="us-m-2px-0-0-0 us-c-fg-slate-500 us-fs-0_84rem">
                        ${t('fleet.monitor.subtitle')}
                    </p>
                </div>
                <div class="us-d-flex us-gap-6px us-fwr-wrap">
                    <button class="panel-btn primary" data-requires="admin" data-on-click="triggerFleetLanScan">
                        ${t('fleet.monitor.scan_button')}
                    </button>
                    <button class="panel-btn" data-on-click="downloadDisconnectionsLog">
                        ${t('fleet.monitor.download_log_button')}
                    </button>
                    <button class="panel-btn" data-on-click="reloadFleetMonitorView" title="${t('fleet.monitor.refresh_tooltip')}">
                        ${Omnia.icons.get('refresh', 14)}
                    </button>
                </div>
            </div>

            <!-- Global Live Alert Area for Disconnections & New Hardware -->
            <div id="fleet-live-alerts-container"></div>

            <!-- 4 KPI Fleet Indicators -->
            <div class="us-d-grid us-gtc-repeat-4-1fr us-gap-10px">
                <div class="workspace-panel us-p-12px us-bl-3px-solid-ln-sky-600">
                    <div class="us-fs-0_72rem us-c-fg-slate-500 us-fw-700 us-tt-uppercase">${t('fleet.monitor.kpi.total')}</div>
                    <div class="us-fs-1_45rem us-fw-800 us-c-fg-slate-900 us-mt-4px">${totalVehicles}</div>
                    <div class="us-fs-0_75rem us-c-fg-slate-500 us-mt-2px">${t('fleet.monitor.kpi.total_hint')}</div>
                </div>
                <div class="workspace-panel us-p-12px us-bl-3px-solid-ln-green-600">
                    <div class="us-fs-0_72rem us-c-fg-slate-500 us-fw-700 us-tt-uppercase">${t('fleet.monitor.kpi.online')}</div>
                    <div class="us-fs-1_45rem us-fw-800 us-c-fg-green-600 us-mt-4px">${onlineCount} / ${totalVehicles}</div>
                    <div class="us-fs-0_75rem us-c-fg-green-600 us-mt-2px">🟢 ${t('fleet.monitor.kpi.online_hint')}</div>
                    ${uncheckedCount > 0 ? `<div class="fleet-kpi-note">${escapeHTML(t('fleet.monitor.kpi.unchecked', { count: uncheckedCount }))}</div>` : ''}
                </div>
                <div class="workspace-panel us-p-12px us-bl-3px-solid-ln-red-600">
                    <div class="us-fs-0_72rem us-c-fg-slate-500 us-fw-700 us-tt-uppercase">${t('fleet.monitor.kpi.offline')}</div>
                    <div class="fleet-kpi-offline-value ${offlineCount > 0 ? 'is-alert' : ''}">${offlineCount}</div>
                    <div class="fleet-kpi-offline-note ${offlineCount > 0 ? 'is-alert' : ''}">${offlineCount > 0 ? t('fleet.monitor.kpi.offline_action') : t('fleet.monitor.kpi.offline_none')}</div>
                </div>
                <div class="workspace-panel us-p-12px us-bl-3px-solid-ln-amber-500">
                    <div class="us-fs-0_72rem us-c-fg-slate-500 us-fw-700 us-tt-uppercase">${t('fleet.monitor.kpi.drops')}</div>
                    <div class="us-fs-1_45rem us-fw-800 us-c-fg-amber-700 us-mt-4px">${t('fleet.monitor.drops_count', { count: escapeHTML(totalDrops) })}</div>
                    <div class="us-fs-0_75rem us-c-fg-amber-700 us-mt-2px">${escapeHTML(t('fleet.monitor.kpi.drops_hint', { days }))}</div>
                </div>
            </div>

            <!-- Tabella Mezzi & Muletti Live -->
            <div class="workspace-panel">
                <div class="workspace-panel-header">
                    <h2 class="workspace-panel-title">
                        <span>🚜</span> ${t('fleet.monitor.table.title')}
                    </h2>
                    <div class="workspace-panel-tools">
                        <input type="text" id="fleet-search-input" class="panel-search-input" placeholder="${t('fleet.monitor.table.search_placeholder')}" data-on-input="filterFleetTable">
                        <select id="fleet-status-filter" class="panel-select" data-on-change="filterFleetTable">
                            <option value="all">${t('fleet.monitor.table.filter_all')}</option>
                            <option value="online">🟢 ${t('fleet.monitor.table.filter_online')}</option>
                            <option value="offline">🔴 ${t('fleet.monitor.table.filter_offline')}</option>
                        </select>
                    </div>
                </div>

                <div class="us-ox-auto">
                    <table class="tech-table" id="fleet-vehicles-table">
                        <thead>
                            <tr>
                                <th class="us-w-90px">${t('fleet.monitor.table.col_status')}</th>
                                <th>${t('fleet.monitor.table.col_device')}</th>
                                <th>${t('fleet.monitor.table.col_area')}</th>
                                <th>${t('fleet.monitor.table.col_ip_mac')}</th>
                                <th class="us-bg-bg-slate-100 us-c-fg-slate-900 us-fw-800">⏱️ ${t('fleet.monitor.table.col_uptime')}</th>
                                <th class="us-bg-bg-amber-100 us-c-fg-amber-800 us-fw-800 us-ta-center us-w-140px">⚠️ ${t('fleet.monitor.table.col_drops')}</th>
                                <th>${t('fleet.monitor.table.col_last_drop')}</th>
                                <th class="us-ta-right us-w-160px">${t('fleet.monitor.table.col_actions')}</th>
                            </tr>
                        </thead>
                        <tbody id="fleet-vehicles-tbody">
                            ${Omnia.fleet.renderFleetTableRows(vehicles)}
                        </tbody>
                    </table>
                </div>
            </div>

            <!-- Sezione Registro Disconnessioni & File Log Fisico -->
            <div class="workspace-grid-2col">
                <!-- Sinistra: Tabella Cronologica Ultime Disconnessioni -->
                <div class="workspace-panel">
                    <div class="workspace-panel-header">
                        <h2 class="workspace-panel-title">
                            <span>📋</span> ${t('fleet.monitor.history.title')}
                        </h2>
                        <div class="workspace-panel-tools">
                            <span class="us-fs-0_75rem us-c-fg-slate-500">${t('fleet.monitor.history.last_events', { count: disconnections.length })}</span>
                        </div>
                    </div>

                    <div class="us-ox-auto us-maxh-290px">
                        <table class="tech-table">
                            <thead>
                                <tr>
                                    <th>${t('fleet.monitor.history.col_date')}</th>
                                    <th>${t('fleet.monitor.history.col_vehicle')}</th>
                                    <th>${t('fleet.monitor.history.col_uptime')}</th>
                                    <th>${t('fleet.monitor.history.col_back')}</th>
                                    <th class="us-ta-center">${t('fleet.monitor.history.col_drop_number')}</th>
                                    <th>${t('fleet.monitor.history.col_cause')}</th>
                                </tr>
                            </thead>
                            <tbody>
                                ${renderHistoryRows(disconnections, vehicles, days)}
                            </tbody>
                        </table>
                    </div>
                </div>

                <!-- Destra: Visualizzatore del File Log Fisico su Disco -->
                <div class="workspace-panel">
                    <div class="workspace-panel-header">
                        <h2 class="workspace-panel-title">
                            <span>📄</span> ${t('fleet.monitor.log.file_label')} <code class="us-fs-0_8rem us-bg-bg-slate-200 us-p-2px-6px us-r-3px">logs/verbindungsabbrueche.log</code>
                        </h2>
                        <div class="workspace-panel-tools">
                            <button class="panel-btn" data-on-click="refreshRawLogView">
                                ${t('fleet.monitor.log.reload')}
                            </button>
                            <button class="btn btn-sm" data-on-click="downloadDisconnectionsLog">
                                ${t('fleet.monitor.log.download')}
                            </button>
                        </div>
                    </div>

                    <div class="us-bg-bg-slate-900 us-c-fg-slate-50 us-ff-font-mono us-fs-0_74rem us-p-12px us-r-4px us-maxh-290px us-oy-auto us-ws-pre-wrap us-lh-1_45" id="fleet-raw-log-container">
                        ${t('fleet.monitor.log.loading')}
                    </div>
                </div>
            </div>
        </div>
    `;

    // Carica subito l'anteprima del file log
    window.refreshRawLogView();
    // Inizializza o aggancia listener WebSocket se non ancora attivo
    window.initFleetWebSocket();
}
})();
