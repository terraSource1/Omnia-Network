// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Fleet Monitor WebSocket & New Hardware Banner Actions
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

// File scope: only the explicit window.* assignments below are global.
(function() {
let fleetWS = null;
// true after the socket closed: the next open is a reconnection (build_watch.js asks for the build)
let fleetWSWasClosed = false;
// the disconnection log redraws once a burst of device changes is over
const LOG_REDRAW_DELAY_MS = 1500;
let logRedrawTimer = null;

// After a device of the banner was sorted in the "New hardware" window: its card goes, and the
// banner with the last card.
window.addEventListener('omnia:hardware-assigned', event => {
    const banner = document.getElementById('fleet-new-hw-alert-box');
    const mac = String((event.detail && event.detail.mac) || '').toUpperCase();
    if (!banner || !mac) return;
    banner.querySelectorAll('[data-hw-mac]').forEach(card => {
        if (String(card.getAttribute('data-hw-mac')).toUpperCase().replace(/-/g, ':') === mac) card.remove();
    });
    if (!banner.querySelector('[data-hw-mac]')) banner.remove();
});

window.addNetworkExceptionPrompt = function(mac, ip, name) {
    const modalArea = document.getElementById('modal-content-area');
    if (!modalArea) return;

    modalArea.innerHTML = `
        <div class="us-bb-1px-solid-ln-slate-300 us-pb-10px us-mb-14px">
            <h2 class="us-m-0 us-fs-1_25rem us-fw-700 us-c-fg-red-700 us-d-flex us-ai-center us-gap-8px">
                <span>🛡️</span> ${t('fleet.monitor.exclude.title')}
            </h2>
            <p class="us-m-4px-0-0-0 us-c-fg-slate-500 us-fs-0_84rem">
                ${t('fleet.monitor.exclude.subtitle')}
            </p>
        </div>

        <div class="us-bg-bg-slate-50 us-b-1px-solid-ln-slate-200 us-r-6px us-p-12px us-mb-14px">
            <div class="us-fs-0_86rem us-fw-700 us-c-fg-slate-900 us-mb-4px">
                ${escapeHTML(name || t('fleet.monitor.exclude.unknown_device'))}
            </div>
            <div class="us-fs-0_8rem us-c-fg-slate-600 us-d-flex us-gap-14px us-fwr-wrap">
                <span>IP: <strong class="us-c-fg-sky-600">${escapeHTML(ip)}</strong></span>
                <span>MAC: <code class="us-ff-font-mono">${escapeHTML(mac)}</code></span>
            </div>
        </div>

        <form data-on-submit="confirmAddNetworkException" data-args="${escapeHTML(JSON.stringify(['$event', String((mac) ?? ''), String((ip) ?? '')]))}">
            <div class="us-mb-14px">
                <label class="us-d-block us-fw-700 us-mb-6px us-fs-0_82rem">
                    ${t('fleet.monitor.exclude.reason_label')}
                </label>
                <select id="exc-reason-select" class="panel-select us-w-100pc us-mb-8px" data-on-change="handleExceptionReasonChange" data-args='["$value"]'>
                    <option value="Gastgerät / Privates Smartphone">${t('fleet.monitor.exclude.reason_guest')}</option>
                    <option value="Temporäres Testgerät / Prüfplatz">${t('fleet.monitor.exclude.reason_test')}</option>
                    <option value="Fremdes Gerät / Gehört nicht zur Flotte">${t('fleet.monitor.exclude.reason_foreign')}</option>
                    <option value="Dienstleister / Externer Laptop">${t('fleet.monitor.exclude.reason_contractor')}</option>
                    <option value="custom">${t('fleet.monitor.exclude.reason_custom')}</option>
                </select>
                <input type="text" id="exc-reason-custom" class="panel-search-input us-w-100pc us-d-none" placeholder="${t('fleet.monitor.exclude.reason_custom_placeholder')}">
            </div>

            <div class="us-d-flex us-jc-flex-end us-gap-8px us-bt-1px-solid-ln-slate-200 us-pt-10px">
                <button type="button" class="panel-btn" data-on-click="hideModalOverlay">${t('fleet.monitor.cancel')}</button>
                <button type="submit" class="btn btn-danger btn-sm">
                    ${t('fleet.monitor.exclude.confirm')}
                </button>
            </div>
        </form>
    `;
    document.getElementById('modal-overlay').style.display = 'flex';
};

window.handleExceptionReasonChange = function(val) {
    const customInput = document.getElementById('exc-reason-custom');
    if (!customInput) return;
    if (val === 'custom') {
        customInput.style.display = 'block';
        customInput.focus();
    } else {
        customInput.style.display = 'none';
    }
};

window.confirmAddNetworkException = async function(e, mac, ip) {
    e.preventDefault();
    const selVal = document.getElementById('exc-reason-select')?.value || '';
    const customVal = document.getElementById('exc-reason-custom')?.value.trim();
    const motivo = (selVal === 'custom' && customVal) ? customVal : (selVal || t('fleet.monitor.exclude.default_reason'));

    try {
        const res = await Omnia.api.post('/api/it-assets/exceptions', { MAC_Address: mac, IP_Address: ip, Motivo: motivo }, { withStatus: true });
        const data = res.data;
        if (data.status === 'success') {
            document.getElementById('modal-overlay').style.display = 'none';
            if (typeof Omnia.fleet.showGlobalReconnectedToast === 'function') {
                Omnia.fleet.showGlobalReconnectedToast({
                    nome: `${ip} (${mac})`,
                    ip: motivo
                });
            }
            window.triggerFleetLanScan();
        }
    } catch (err) {
        window.showAlertDialog({ message: t('fleet.monitor.exclude.error', { error: err.message }), variant: 'error' });
    }
};

window.filterFleetTable = function() {
    const query = (document.getElementById('fleet-search-input')?.value || '').toLowerCase();
    const status = document.getElementById('fleet-status-filter')?.value || 'all';

    // each row carries its state (online / offline / unchecked) and what the search reads:
    // name, IP, MAC and area, as the search field says
    const rows = document.querySelectorAll('#fleet-vehicles-tbody tr[data-mac]');
    rows.forEach(r => {
        const attr = key => (r.getAttribute(key) || '').toLowerCase();
        const matchStatus = status === 'all' || attr('data-state') === status;
        const matchQuery = !query || ['data-mac', 'data-ip', 'data-name', 'data-area'].some(key => attr(key).includes(query));

        r.style.display = (matchStatus && matchQuery) ? '' : 'none';
    });
};

function formatSecondsToUptime(seconds) {
    if (!seconds || seconds <= 0) return '0s';
    const hrs = Math.floor(seconds / 3600);
    const mins = Math.floor((seconds % 3600) / 60);
    const secs = seconds % 60;
    if (hrs > 0) return `${hrs}h ${mins}m ${secs}s`;
    if (mins > 0) return `${mins}m ${secs}s`;
    return `${secs}s`;
}

function formatTimestamp(isoStr) {
    if (!isoStr) return '-';
    try {
        const d = new Date(isoStr);
        return d.toLocaleDateString() + ' ' + d.toLocaleTimeString();
    } catch (e) {
        return isoStr;
    }
}

// Global WebSocket initialization for real-time telemetry notifications
Omnia.fleet.formatSecondsToUptime = formatSecondsToUptime;
Omnia.fleet.formatTimestamp = formatTimestamp;

window.initFleetWebSocket = function() {
    if (fleetWS && (fleetWS.readyState === WebSocket.OPEN || fleetWS.readyState === WebSocket.CONNECTING)) {
        return;
    }
    if (fleetWS) {
        try { fleetWS.close(); } catch(e) {}
        fleetWS = null;
    }

    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const host = window.location.host;
    const wsUrl = `${protocol}//${host}/ws/it-assets`;

    try {
        const ws = new WebSocket(wsUrl);
        fleetWS = ws;
        ws.onopen = () => {
            console.log("WebSocket Fleet Telemetry connected.");
            // back after a lost connection (often a server restart): ask whether Omnia was updated
            if (fleetWSWasClosed && Omnia.buildWatch) Omnia.buildWatch.check();
            fleetWSWasClosed = false;
            if (typeof Omnia.fleet.silentReloadInventoryData === 'function' && document.getElementById('inventory-tbody')) {
                Omnia.fleet.silentReloadInventoryData();
            }
        };
        ws.onmessage = (event) => {
            try {
                const msg = JSON.parse(event.data);
                const activeView = window.currentActiveView || '';

                const refreshActiveView = () => {
                    if (document.getElementById('inventory-tbody') || activeView.includes('inventar') || activeView.includes('hardware')) {
                        // In-place refresh without disturbing user input
                        if (typeof window.filterInventoryTable === 'function') {
                            window.filterInventoryTable();
                        } else if (typeof Omnia.fleet.silentReloadInventoryData === 'function') {
                            Omnia.fleet.silentReloadInventoryData();
                        } else if (typeof renderInventarioHardwareView === 'function') {
                            renderInventarioHardwareView(document.getElementById('content-area'));
                        }
                    } else if (document.getElementById('fleet-vehicles-tbody') && (activeView === 'registro-disconnessioni' || activeView === 'disconnection-log')) {
                        // Only the disconnection log redraws itself, inside its own view slot; other
                        // views (the Structure Monitor first) are left as they are. Several devices
                        // change at once in one ping cycle: one redraw after the burst, not one each
                        clearTimeout(logRedrawTimer);
                        logRedrawTimer = setTimeout(() => {
                            const tbody = document.getElementById('fleet-vehicles-tbody');
                            const area = getAppContentArea();
                            const slot = tbody && area && area.firstElementChild && area.firstElementChild.contains(tbody) ? area.firstElementChild : null;
                            if (slot && typeof renderFleetMonitorView === 'function') renderFleetMonitorView(slot);
                        }, LOG_REDRAW_DELAY_MS);
                    } else if (activeView.includes('it-assets')) {
                        if (typeof loadITAssetsData === 'function') loadITAssetsData(false);
                    }
                };

                if ((msg.event === 'muletto_disconnect' || msg.event === 'device_disconnected') && msg.data) {
                    if (typeof Omnia.fleet.updateInventoryDeviceRealtime === 'function') {
                        Omnia.fleet.updateInventoryDeviceRealtime({ mac: msg.data.mac, ip: msg.data.ip, status: 'Disconnesso' });
                    }
                    if (typeof Omnia.fleet.showDisconnectAlert === 'function') {
                        Omnia.fleet.showDisconnectAlert(msg.data);
                    }
                    refreshActiveView();
                } else if (msg.event === 'device_reconnected' && msg.data) {
                    if (typeof Omnia.fleet.updateInventoryDeviceRealtime === 'function') {
                        Omnia.fleet.updateInventoryDeviceRealtime({ mac: msg.data.mac, ip: msg.data.ip, status: 'Connesso', rtt: msg.data.rtt || 1 });
                    }
                    // Silently refresh views in inventory and departments without intrusive popup notifications
                    refreshActiveView();
                } else if (msg.event === 'asset_status_change' && msg.data) {
                    if (typeof Omnia.fleet.updateInventoryDeviceRealtime === 'function') {
                        Omnia.fleet.updateInventoryDeviceRealtime(msg.data);
                    }
                    refreshActiveView();
                } else if (msg.event === 'new_hardware_detected' && msg.data) {
                    let dismissedMacs = [];
                    try { dismissedMacs = JSON.parse(localStorage.getItem('omnia_dismissed_unreg_macs') || '[]'); } catch(e) {}
                    const realNewDevices = (msg.data.devices || []).filter(d => {
                        const mac = (d.mac || d.mac_address || '').toUpperCase();
                        const ip = (d.ip || d.ip_address || '').trim();
                        if (window.isThreatDismissed && window.isThreatDismissed(null, ip, mac)) return false;
                        return !dismissedMacs.includes(mac);
                    });
                    if (realNewDevices.length > 0) {
                        const activeView = window.currentActiveView || '';
                        if (activeView.includes('scanner') || activeView.includes('fleet') || activeView.includes('inventar')) {
                            Omnia.fleet.showNewHardwareAlert(realNewDevices);
                        }
                    }
                    if (typeof window.updateNetworkNotifications === 'function') {
                        window.updateNetworkNotifications();
                    }
                    if (typeof Omnia.fleet.silentReloadInventoryData === 'function') {
                        Omnia.fleet.silentReloadInventoryData();
                    }
                } else if (msg.event === 'scheduled_scan_completed' || msg.type === 'scheduled_scan_completed') {
                    if (typeof Omnia.fleet.loadLatestScanState === 'function') {
                        Omnia.fleet.loadLatestScanState();
                    }
                    if (document.getElementById('scan-history-modal-body') && typeof window.openScanHistoryModal === 'function') {
                        window.openScanHistoryModal();
                    }
                } else if (msg.event === 'custom_scan_completed' || msg.type === 'custom_scan_completed') {
                    if (typeof Omnia.fleet.loadLatestScanState === 'function') {
                        Omnia.fleet.loadLatestScanState();
                    }
                    if (document.getElementById('scan-history-modal-body') && typeof window.openScanHistoryModal === 'function') {
                        window.openScanHistoryModal();
                    }
                } else if (msg.event === 'security_threat_alert' || msg.type === 'security_threat_alert' || msg.threat) {
                    const threat = msg.data || msg.threat || msg;
                    if (typeof Omnia.fleet.showSecurityThreatNotification === 'function') {
                        Omnia.fleet.showSecurityThreatNotification(threat);
                    }
                    if (typeof window.updateNetworkNotifications === 'function') {
                        window.updateNetworkNotifications();
                    }
                } else if (msg.event === 'threat_isolated' || msg.type === 'threat_isolated' || msg.event === 'device_unblocked' || msg.type === 'device_unblocked') {
                    if (typeof window.updateNetworkNotifications === 'function') {
                        window.updateNetworkNotifications();
                    }
                }
            } catch (err) {}
        };
        ws.onclose = () => {
            fleetWS = null;
            fleetWSWasClosed = true;
            setTimeout(window.initFleetWebSocket, 5000);
        };
    } catch (e) {
        console.warn("WebSocket initialization failed:", e);
    }
};
})();
