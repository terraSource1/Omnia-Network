// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Hardware Inventory View & Asset Management
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

// File scope: only the explicit window.* assignments below are global.
(function() {
let inventoryAutoRefreshTimer = null;
function locServiceDetail(detail) {
    if (!detail) return t('fleet.inventory.service.ready');
    const s = String(detail);
    if (s.includes('Terminal-Dienst') || s.includes('3389')) {
        return t('fleet.inventory.service.terminal_ready');
    }
    if (s.includes('Druckdienst') || s.includes('9100')) {
        return t('fleet.inventory.service.print_ready');
    }
    if (s.includes('Web-Management') || s.includes('Port 80')) {
        return t('fleet.inventory.service.web_ready');
    }
    return detail;
}

// Export buttons (data-on-click): navigate to the export URL
window.openInventoryExportUrl = function(url) {
    window.location.href = url;
};

// Row ping button (data-on-click): only when the ping module is loaded
window.inventoryQuickPing = function(target, btn) {
    if (typeof executeQuickPing === 'function') executeQuickPing(target, btn);
};

async function renderInventarioHardwareView(content) {
    content = content || getAppContentArea();
    if (!content) return;
    content.innerHTML = `<div class="us-d-flex us-jc-center us-ai-center us-p-60px"><div class="loader"></div><span class="us-ml-12px">${t('fleet.inventory.loading')}</span></div>`;

    try {
        // the devices and, in one request, the lifecycle dates of their technical cards (row marker)
        const [res] = await Promise.all([Omnia.api.get('/api/it-assets/devices', { withStatus: true }), Omnia.assetProfile && Omnia.assetProfile.fields.loadLifecycle()]);
        const data = res.ok ? res.data : { devices: [] };
        window.__inventoryAssets = data.devices || [];
        const onlineCount = window.__inventoryAssets.filter(d => Omnia.status.isOnline(d)).length;
        const offlineCount = window.__inventoryAssets.length - onlineCount;

        content.innerHTML = `
            <div class="us-d-flex us-fd-column us-gap-14px us-w-100pc">
                <div class="us-d-flex us-jc-space-between us-ai-flex-end us-fwr-wrap us-gap-12px us-bb-1px-solid-ln-slate-300 us-pb-12px">
                    <div>
                        <div class="us-fs-0_74rem us-c-fg-slate-500 us-fw-700 us-tt-uppercase">
                            ${t('fleet.inventory.breadcrumb')}
                        </div>
                        <h1 class="us-m-0 us-fs-1_35rem us-c-fg-slate-900 us-fw-700 us-d-flex us-ai-center us-gap-8px">
                            ${t('fleet.inventory.title')}
                        </h1>
                        <p class="us-m-2px-0-0-0 us-c-fg-slate-500 us-fs-0_84rem">
                            ${t('fleet.inventory.subtitle')}
                        </p>
                    </div>
                    <div class="us-d-flex us-gap-6px us-ai-center us-fwr-wrap">
                        <button id="inv-btn-online" class="btn btn-sm" data-on-click="toggleInventoryQuickFilter" data-args='["Connesso"]' title="${t('fleet.inventory.online_only_tooltip')}">
                            <span class="tech-status-dot green us-m-0 us-w-8px us-h-8px us-d-inline-block"></span>
                            <span>${t('fleet.inventory.online')}</span>
                            <span id="inv-count-online" class="tech-badge success us-fs-0_72rem us-p-1px-6px us-r-999px">${onlineCount}</span>
                        </button>
                        <button id="inv-btn-offline" class="btn btn-sm" data-on-click="toggleInventoryQuickFilter" data-args='["Disconnesso"]' title="${t('fleet.inventory.offline_only_tooltip')}">
                            <span class="tech-status-dot red us-m-0 us-w-8px us-h-8px us-d-inline-block"></span>
                            <span>${t('fleet.inventory.offline')}</span>
                            <span id="inv-count-offline" class="tech-badge danger us-fs-0_72rem us-p-1px-6px us-r-999px">${offlineCount}</span>
                        </button>
                        <button class="panel-btn primary" data-requires="management" data-on-click="openCreateHardwareModal">
                            ${t('fleet.inventory.new_device')}
                        </button>
                        <button class="btn btn-sm" data-on-click="openInventoryExportUrl" data-args='["/api/it-assets/export-csv"]' title="${t('fleet.inventory.export_csv_tooltip')}">
                            ${t('fleet.inventory.export_csv')}
                        </button>
                        <button class="btn btn-sm" data-on-click="openInventoryExportUrl" data-args='["/api/fleet/inventory/export/pdf"]' title="${t('fleet.inventory.export_pdf_tooltip')}">
                            ${t('fleet.inventory.export_pdf')}
                        </button>
                        <button class="panel-btn" data-on-click="renderInventarioHardwareView" title="${t('fleet.inventory.refresh')}">
                            ${Omnia.icons.get('refresh', 14)}
                        </button>
                    </div>
                </div>

                <!-- PCs with the Omnia agent are listed under Endpoint, not here -->
                <div class="workspace-panel endpoint-inventory-hint">
                    <p>💻 ${escapeHTML(t('fleet.inventory.endpoint_hint'))}</p>
                    <button type="button" class="panel-btn" data-on-click="Omnia.endpoint.agents.openList">${escapeHTML(t('fleet.inventory.endpoint_open'))}</button>
                </div>

                <!-- Barra Ricerca Rapida per Nome, IP o MAC -->
                <div class="workspace-panel us-p-10px-14px">
                    <div class="us-d-flex us-gap-10px us-ai-center us-fwr-wrap">
                        <div class="us-f-1 us-minw-250px us-pos-relative">
                            <span class="us-pos-absolute us-left-10px us-top-7px us-c-fg-slate-400">🔍</span>
                            <input type="text" id="inv-search-input" class="panel-search-input us-w-100pc us-pl-32px" placeholder="${t('fleet.inventory.search_placeholder')}" data-on-input="filterInventoryTable">
                        </div>
                        <select id="inv-type-filter" class="panel-select" data-on-change="filterInventoryTable">
                            <option value="all">${t('fleet.inventory.filter.all_types')}</option>
                            <option value="Terminale Rugged">${t('fleet.inventory.filter.rugged')}</option>
                            <option value="Terminale Fisso">${t('fleet.inventory.filter.fixed_terminals')}</option>
                            <option value="Smartphone">${t('fleet.inventory.filter.mobile')}</option>
                            <option value="PC Industriale">${t('fleet.inventory.filter.industrial_pcs')}</option>
                            <option value="Stampante">${t('fleet.inventory.filter.printers')}</option>
                            <option value="biomed">${t('biomed.filter.inventory_option')}</option>
                        </select>
                        <select id="inv-status-filter" class="panel-select" data-on-change="filterInventoryTable">
                            <option value="all">${t('fleet.inventory.filter.all_statuses')}</option>
                            <option value="Connesso">${t('fleet.inventory.filter.connected_only')}</option>
                            <option value="Disconnesso">${t('fleet.inventory.filter.disconnected_only')}</option>
                        </select>
                    </div>
                </div>

                <!-- Tabella Inventario Hardware -->
                <div class="workspace-panel">
                    <div class="us-ox-auto">
                        <table class="tech-table">
                            <thead>
                                <tr>
                                    <th class="us-w-80px">${t('fleet.inventory.table.col_status')}</th>
                                    <th>${t('fleet.inventory.table.col_name')}</th>
                                    <th>${t('fleet.inventory.table.col_type')}</th>
                                    <th>${t('fleet.inventory.table.col_department')}</th>
                                    <th>${t('fleet.inventory.table.col_ip')}</th>
                                    <th>${t('fleet.inventory.table.col_mac')}</th>
                                    <th>${t('fleet.inventory.table.col_router')}</th>
                                    <th class="us-ta-right us-w-180px">${t('fleet.inventory.table.col_actions')}</th>
                                </tr>
                            </thead>
                            <tbody id="inventory-tbody">
                                ${renderInventoryRows(window.__inventoryAssets)}
                            </tbody>
                        </table>
                    </div>
                </div>

                <!-- Biomedical products, with and without a network connection (session 19b): views/biomed_list.js -->
                <div id="biomed-section-slot"></div>
                <!-- Smart devices (IoT) have their own page since session 4g (views/iot_devices.js) -->
                <p class="iot-scope-hint" id="inventory-iot-link">📡 ${escapeHTML(t('fleet.inventory.iot_moved'))}
                    <button type="button" class="vuln-link" data-on-click="loadView" data-args="${escapeHTML(JSON.stringify(['dispositivi-smart', t('iot.title')]))}">${escapeHTML(t('iot.title'))} →</button></p>
            </div>
        `;
        const biomedSlot = content.querySelector('#biomed-section-slot');
        if (biomedSlot && Omnia.biomed && Omnia.biomed.list) Omnia.biomed.list.mountInventory(biomedSlot);
        if (typeof window.initFleetWebSocket === 'function') {
            window.initFleetWebSocket();
        }
        if (!inventoryAutoRefreshTimer) {
            inventoryAutoRefreshTimer = setInterval(() => {
                if (!document.getElementById('inventory-tbody')) {
                    clearInterval(inventoryAutoRefreshTimer);
                    inventoryAutoRefreshTimer = null;
                    return;
                }
                if (typeof Omnia.fleet.silentReloadInventoryData === 'function') {
                    Omnia.fleet.silentReloadInventoryData();
                }
            }, 6000);
        }
    } catch (e) {
        content.innerHTML = `<div class="workspace-panel us-p-20px us-c-fg-red-600">${t('fleet.inventory.load_error', { error: escapeHTML(e.message) })}</div>`;
    }
}

function renderInventoryRows(devices) {
    if (!devices || devices.length === 0) {
        // an empty inventory is not a search without results
        const none = !(window.__inventoryAssets || []).length;
        return `<tr><td colspan="8" class="us-ta-center us-p-25px us-c-fg-slate-400">${t(none ? 'fleet.inventory.table.no_devices' : 'fleet.inventory.table.empty')}</td></tr>`;
    }

    return devices.map(d => {
        const isOnline = Omnia.status.isOnline(d);
        const locType = locDeviceType(d.Tipo_Dispositivo);
        const locDepartment = locDept(d.Reparto);
        const rttText = (isOnline && d.Latenza_ms) ? `⚡ ${escapeHTML(d.Latenza_ms)} ms` : (isOnline ? '⚡ <1 ms' : '-');
        const rttState = (d.Latenza_ms && d.Latenza_ms > 150) ? 'is-slow' : 'is-fast';

        const cleanId = (d.MAC_Address || '').toLowerCase().replace(/[^a-zA-Z0-9]/g, '');

        return `
            <tr id="inv-row-${escapeHTML(cleanId)}" data-name="${escapeHTML((d.Nome || '').toLowerCase())}" data-ip="${escapeHTML(d.IP_Address || '')}" data-mac="${escapeHTML((d.MAC_Address || '').toLowerCase())}" data-type="${escapeHTML(d.Tipo_Dispositivo || '')}" data-status="${escapeHTML(d.Stato_Connessione || '')}">
                <td>
                    <span class="tech-status-dot ${isOnline ? 'green' : 'red'}"></span>
                    <strong class="fleet-conn-state ${isOnline ? 'is-online' : 'is-offline'}">${isOnline ? t('fleet.inventory.online') : t('fleet.inventory.offline')}</strong>
                    ${isOnline ? `<div class="fleet-conn-rtt ${rttState}">${rttText}</div>` : ''}
                </td>
                <td>
                    <button type="button" class="inv-device-link" data-on-click="Omnia.inventory.deviceTabs.open" data-args="${escapeHTML(JSON.stringify([d.MAC_Address]))}" title="${escapeHTML(t('inventory.device.open'))}">${escapeHTML(d.Nome)}</button>
                    ${Omnia.assetProfile ? Omnia.assetProfile.fields.rowMarker(d.ID) : ''}
                    ${d.Conflitto_IP_Rilevato === 1 ? `<div class="us-mt-2px"><span class="tech-badge danger us-fs-0_68rem us-fw-800">⚠️ ${t('fleet.inventory.table.ip_conflict')}</span></div>` : ''}
                </td>
                <td>
                    <span class="tech-badge us-bg-bg-slate-100 us-c-fg-slate-700">${escapeHTML(locType)}</span>
                    ${d.Stampante_IP ? `
                        <div class="us-mt-3px">
                            <span class="tech-badge us-bg-bg-emerald-50 us-c-fg-emerald-700 us-b-1px-solid-ln-emerald-200 us-fs-0_68rem us-fw-700 us-d-inline-flex us-ai-center us-gap-4px" title="${t('fleet.inventory.table.printer_tooltip', { name: escapeHTML(d.Stampante_Associata || 'Drucker'), ip: escapeHTML(d.Stampante_IP) })}">
                                🖨️ ${escapeHTML(d.Stampante_Associata || t('fleet.inventory.table.printer_fallback'))} <span class="us-ff-font-mono us-fs-0_64rem us-op-0_85">[${escapeHTML(d.Stampante_IP)}]</span>
                            </span>
                        </div>
                    ` : ''}
                    ${d.Porta_Servizio_Stato === 'Aktiv' ? `<div class="us-mt-3px"><span class="tech-badge success us-fs-0_68rem" title="${escapeHTML(locServiceDetail(d.Dettaglio_Servizio))}">✓ ${escapeHTML(locServiceDetail(d.Dettaglio_Servizio))}</span></div>` : ''}
                </td>
                <td>
                    <span class="us-fs-0_8rem us-c-fg-slate-600">📍 ${escapeHTML(locDepartment)}</span>
                </td>
                <td>
                    <code class="us-fs-0_8rem us-c-fg-sky-600 us-fw-700">${escapeHTML(d.IP_Address || '-')}</code>
                </td>
                <td>
                    <code class="us-fs-0_74rem">${escapeHTML(d.MAC_Address)}</code>
                </td>
                <td>
                    <span class="us-fs-0_75rem us-c-fg-slate-500">${escapeHTML(d.Ultimo_MAC_AP || t('fleet.inventory.table.default_ap'))}</span>
                </td>
                <td class="us-ta-right us-ws-nowrap">
                    <button class="btn btn-sm" data-on-click="inventoryQuickPing" data-args="${escapeHTML(JSON.stringify([d.IP_Address || d.MAC_Address, '$el']))}" title="${t('fleet.inventory.table.ping_tooltip')}">
                        Ping
                    </button>
                    <button class="btn btn-sm" data-requires="management" data-on-click="openEditHardwareModal" data-args="${escapeHTML(JSON.stringify([d.MAC_Address]))}">
                        ${t('fleet.inventory.table.edit')}
                    </button>
                    <button class="btn btn-danger btn-sm" data-requires="management" data-on-click="deleteHardware" data-args="${escapeHTML(JSON.stringify([d.MAC_Address, d.Nome]))}">
                        ${t('fleet.inventory.table.delete')}
                    </button>
                </td>
            </tr>
        `;
    }).join('');
};

function updateInventoryStatusCounts() {
    const assets = window.__inventoryAssets || [];
    const onlineCount = assets.filter(d => Omnia.status.isOnline(d)).length;
    const offlineCount = assets.length - onlineCount;

    const countOnEl = document.getElementById('inv-count-online');
    if (countOnEl) countOnEl.textContent = onlineCount;

    const countOffEl = document.getElementById('inv-count-offline');
    if (countOffEl) countOffEl.textContent = offlineCount;
};

function syncInventoryQuickFilterUI() {
    const statusVal = document.getElementById('inv-status-filter')?.value || 'all';
    const btnOn = document.getElementById('inv-btn-online');
    const btnOff = document.getElementById('inv-btn-offline');

    if (btnOn) btnOn.setAttribute('aria-pressed', (statusVal === 'Connesso' || statusVal === 'online') ? 'true' : 'false');
    if (btnOff) btnOff.setAttribute('aria-pressed', (statusVal === 'Disconnesso' || statusVal === 'offline') ? 'true' : 'false');
};

window.toggleInventoryQuickFilter = function(targetStatus) {
    const statusSelect = document.getElementById('inv-status-filter');
    if (!statusSelect) return;

    if (statusSelect.value === targetStatus) {
        statusSelect.value = 'all';
    } else {
        statusSelect.value = targetStatus;
    }
    syncInventoryQuickFilterUI();
    window.filterInventoryTable();
};

// Opens the inventory filtered to offline devices (AI "view_offline" action)
window.openOfflineInventory = async function() {
    await loadView('inventario-hardware', t('nav_area_inventario_hardware_title'));
    const statusSelect = document.getElementById('inv-status-filter');
    if (statusSelect && statusSelect.value !== 'Disconnesso') window.toggleInventoryQuickFilter('Disconnesso');
};

window.filterInventoryTable = function() {
    const searchVal = (document.getElementById('inv-search-input')?.value || '').toLowerCase().trim();
    const typeVal = document.getElementById('inv-type-filter')?.value || 'all';
    const statusVal = document.getElementById('inv-status-filter')?.value || 'all';

    syncInventoryQuickFilterUI();

    const filtered = (window.__inventoryAssets || []).filter(d => {
        const matchName = (d.Nome || '').toLowerCase().includes(searchVal);
        const matchIP = (d.IP_Address || '').includes(searchVal);
        const matchMAC = (d.MAC_Address || '').toLowerCase().includes(searchVal);
        const matchSearch = !searchVal || matchName || matchIP || matchMAC;

        // "biomed": the devices that have a biomedical card (views/biomed_list.js)
        const matchType = typeVal === 'all' || (typeVal === 'biomed' ? !!(Omnia.biomed && Omnia.biomed.list.isDevice(d.ID)) : (d.Tipo_Dispositivo || '').includes(typeVal));
        
        let matchStatus = true;
        const isOnline = Omnia.status.isOnline(d);
        if (statusVal === 'Connesso' || statusVal === 'online') {
            matchStatus = isOnline;
        } else if (statusVal === 'Disconnesso' || statusVal === 'offline') {
            matchStatus = !isOnline;
        }

        return matchSearch && matchType && matchStatus;
    });

    const tbody = document.getElementById('inventory-tbody');
    if (tbody) {
        tbody.innerHTML = renderInventoryRows(filtered);
    }
    updateInventoryStatusCounts();
};

Omnia.fleet.silentReloadInventoryData = async function() {
    const tbody = document.getElementById('inventory-tbody');
    if (!tbody) return;
    try {
        const res = await Omnia.api.get('/api/it-assets/devices', { withStatus: true });
        if (!res.ok) return;
        const data = res.data;
        const newDevices = data.devices || [];

        const prevJson = JSON.stringify((window.__inventoryAssets || []).map(d => ({ mac: d.MAC_Address, ip: d.IP_Address, st: d.Stato_Connessione, rtt: d.Latenza_ms })));
        const newJson = JSON.stringify(newDevices.map(d => ({ mac: d.MAC_Address, ip: d.IP_Address, st: d.Stato_Connessione, rtt: d.Latenza_ms })));

        window.__inventoryAssets = newDevices;
        updateInventoryStatusCounts();

        if (prevJson !== newJson) {
            window.filterInventoryTable();
        }
    } catch (e) {
        console.debug("Silent inventory reload skipped:", e);
    }
};

Omnia.fleet.updateInventoryDeviceRealtime = function(eventData) {
    if (!eventData) return;
    const targetMac = String(eventData.mac || eventData.MAC_Address || eventData.mac_address || '').toLowerCase().trim();
    const cleanTargetMac = targetMac.replace(/[^a-z0-9]/g, '');
    const targetIp = String(eventData.ip || eventData.IP_Address || eventData.ip_address || '').trim();
    if (!cleanTargetMac && !targetIp) return;

    const newStatus = eventData.status !== undefined ? eventData.status : 
                     (eventData.stato !== undefined ? eventData.stato : 
                     (eventData.stato_connessione !== undefined ? eventData.stato_connessione : 
                     (eventData.Stato_Connessione !== undefined ? eventData.Stato_Connessione : null)));

    const newRtt = eventData.latenza_ms !== undefined ? eventData.latenza_ms : 
                  (eventData.rtt !== undefined ? eventData.rtt : null);

    if (!window.__inventoryAssets) {
        window.__inventoryAssets = [];
    }

    let matchedItem = null;
    for (let i = 0; i < window.__inventoryAssets.length; i++) {
        const item = window.__inventoryAssets[i];
        const itemCleanMac = String(item.MAC_Address || '').toLowerCase().replace(/[^a-z0-9]/g, '');
        const itemIp = String(item.IP_Address || '').trim();

        if ((cleanTargetMac && itemCleanMac === cleanTargetMac) || (targetIp && itemIp === targetIp)) {
            if (newStatus !== null) {
                item.Stato_Connessione = newStatus;
            }
            if (newRtt !== null) {
                item.Latenza_ms = newRtt;
            }
            matchedItem = item;
            break;
        }
    }

    // If item was not found in memory, reload full inventory quietly so newly connected hardware appears
    if (!matchedItem) {
        if (typeof Omnia.fleet.silentReloadInventoryData === 'function') {
            Omnia.fleet.silentReloadInventoryData();
        }
        return;
    }

    const tbody = document.getElementById('inventory-tbody');
    if (tbody) {
        const isOnline = Omnia.status.isOnline(matchedItem);
        const activeFilter = document.getElementById('inv-status-filter')?.value;

        // If a status filter is active and the device transitioned out of that filter, re-filter table
        if ((activeFilter === 'Connesso' && !isOnline) || (activeFilter === 'Disconnesso' && isOnline)) {
            window.filterInventoryTable();
            updateInventoryStatusCounts();
            return;
        }

        const itemCleanMac = String(matchedItem.MAC_Address || cleanTargetMac).toLowerCase().replace(/[^a-z0-9]/g, '');
        const row = document.getElementById(`inv-row-${itemCleanMac}`);
        if (row) {
            const statusCell = row.cells[0];
            if (statusCell) {
                const rttText = (isOnline && matchedItem.Latenza_ms) ? `⚡ ${escapeHTML(matchedItem.Latenza_ms)} ms` : (isOnline ? '⚡ <1 ms' : '-');
                const rttState = (matchedItem.Latenza_ms && matchedItem.Latenza_ms > 150) ? 'is-slow' : 'is-fast';
                statusCell.innerHTML = `
                    <span class="tech-status-dot ${isOnline ? 'green' : 'red'}"></span>
                    <strong class="fleet-conn-state ${isOnline ? 'is-online' : 'is-offline'}">${isOnline ? t('fleet.inventory.online') : t('fleet.inventory.offline')}</strong>
                    ${isOnline ? `<div class="fleet-conn-rtt ${rttState}">${rttText}</div>` : ''}
                `;
                row.setAttribute('data-status', matchedItem.Stato_Connessione || '');
                row.style.transition = 'background-color 0.4s ease';
                row.style.backgroundColor = isOnline ? 'var(--bg-green-50)' : 'var(--bg-red-50)';
                setTimeout(() => { if (row) row.style.backgroundColor = ''; }, 1200);
            }
        } else {
            window.filterInventoryTable();
        }
        updateInventoryStatusCounts();
    }
};

// Note: Hardware modal operations (edit, quick-move, create, delete)
// are encapsulated in js/views/fleet_inventory_modals.js

// the "Devices" tab of the inventory page (views/inventory_page.js owns the view)
Omnia.fleet.renderInventoryDevices = renderInventarioHardwareView;

// =========================================================================


// =========================================================================
// QUICK-PING GLOBALE RAPIDO A 1 CLIC PER TABELLE
// =========================================================================

async function executeQuickPing(target, btnElement) {
    if (!target) return;
    const originalText = btnElement ? btnElement.innerHTML : '';
    if (btnElement) {
        btnElement.innerHTML = '⏳';
        btnElement.disabled = true;
    }
    try {
        const res = await Omnia.api.get(`/api/it-assets/ping-single/${encodeURIComponent(target)}`, { withStatus: true });
        const d = res.data;
        if (d.online) {
            if (btnElement) {
                btnElement.innerHTML = `🟢 ${escapeHTML(d.rtt_ms)}ms`;
                btnElement.style.color = 'var(--fg-green-700)';
                btnElement.style.borderColor = 'var(--ln-emerald-500)';
            }
            if (typeof showToast === 'function') {
                showToast(`🟢 ${d.device_name || d.target || d.ip}: Online (${d.rtt_ms} ms)`, 'success');
            }
        } else {
            if (btnElement) {
                btnElement.innerHTML = `🔴 Timeout`;
                btnElement.style.color = 'var(--fg-red-600)';
                btnElement.style.borderColor = 'var(--ln-red-500)';
            }
            if (typeof showToast === 'function') {
                showToast(`🔴 ${d.device_name || d.target || d.ip}: Offline (Ping Timeout)`, 'danger');
            }
        }
    } catch (e) {
        if (btnElement) btnElement.innerHTML = '❌ Err';
    } finally {
        setTimeout(() => {
            if (btnElement) {
                btnElement.innerHTML = originalText;
                btnElement.disabled = false;
                btnElement.style.color = '';
                btnElement.style.borderColor = '';
            }
        }, 3500);
    }
};
})();
