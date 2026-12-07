// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - IT Assets Core View & WebSocket Orchestrator
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

// File scope: only the explicit window.* assignments below are global.
(function() {
// Shared state and helpers of the IT asset views live under Omnia.it (first it module loaded; window.Omnia comes from api_client.js)
Omnia.it = Omnia.it || {};

let itAssetsCurrentTab;
let itAssetsWS = null;

// IT diagnostics keeps only what no other page shows (session 4d): the live connection monitor,
// the ping test and the reliability ranking with the alarm log. The inventory, the LAN scan and
// the 3D network map live on their own pages (Hardware inventory, LAN scanner, Network
// infrastructure), and the home view already counts the devices online.
const IT_TABS = [
    { id: 'monitor', icon: '🟢', label: 'it.assets.nav.monitor' },
    { id: 'ping', icon: '⚡', label: 'it.assets.nav.ping' },
    { id: 'history', icon: '📊', label: 'it.assets.nav.history' }
];

function tabForView(subView) {
    if (subView === 'it-assets-ping') return 'ping';
    if (subView === 'it-assets-history') return 'history';
    if (subView === 'it-assets-alarms') return 'alarms';
    return 'monitor';
}

function tabPill(tab) {
    const active = itAssetsCurrentTab === tab.id || (tab.id === 'history' && itAssetsCurrentTab === 'alarms');
    return `<button type="button" data-tab="${escapeHTML(tab.id)}" class="hub-subnav-pill ${active ? 'active' : ''}" data-on-click="switchITTab" data-args="${escapeHTML(JSON.stringify([tab.id]))}">
                <span>${escapeHTML(tab.icon)}</span> ${t(tab.label)}
            </button>`;
}

async function renderITAssetsView(content, subView, titleText) {
    itAssetsCurrentTab = tabForView(subView);

    content.innerHTML = `
        <!-- Breadcrumb subnav switcher -->
        <div class="hub-subnav-bar">
            ${IT_TABS.map(tabPill).join('')}
        </div>

        <div class="it-assets-container">
            <!-- Header Superiore -->
            <div class="it-header-card glass-panel us-p-20px-24px us-r-16px us-mb-20px us-d-flex us-jc-space-between us-ai-center us-fwr-wrap us-gap-16px">
                <div>
                    <div class="us-d-flex us-ai-center us-gap-10px">
                        <span class="us-fs-2rem">📡</span>
                        <div>
                            <h1 class="us-m-0 us-fs-1_6rem us-c-fg-slate-800 us-d-flex us-ai-center us-gap-10px">
                                ${t('it_header_title')}
                                <span id="ws-status-badge" class="us-fs-0_72rem us-p-3px-9px us-r-999px us-bg-bg-slate-200 us-c-fg-slate-500 us-fw-700 us-va-middle">
                                    ${t('it.assets.ws.connecting')}
                                </span>
                            </h1>
                            <p class="us-m-4px-0-0-0 us-c-fg-slate-500 us-fs-0_9rem">
                                ${t('it_header_desc')}
                            </p>
                        </div>
                    </div>
                </div>
                <div class="us-d-flex us-gap-10px us-ai-center us-fwr-wrap">
                    <button class="btn" data-on-click="switchITTab" data-args='["ping"]'>
                        ${t('it_btn_ping')}
                    </button>
                </div>
            </div>

            <!-- Banner Alert Real-Time (Popolato via WebSockets) -->
            <div id="it-live-alerts-container" class="us-d-flex us-fd-column us-gap-10px us-mb-20px"></div>

            <!-- Diagnostic KPIs: the device counts are on the home view and in the tabs below -->
            <div class="stats-grid us-mb-24px" id="it-stats-kpi-container">
                <div class="stat-card">
                    <h3>${t('it_kpi_critical_signal')}</h3>
                    <div class="value us-c-fg-amber-600" id="kpi-critical-signal">--</div>
                    <span class="us-fs-0_8rem us-c-fg-amber-600">${t('it_kpi_critical_sub')}</span>
                </div>
                <div class="stat-card">
                    <h3>${t('it_kpi_access_points')}</h3>
                    <div class="value us-c-fg-sky-600" id="kpi-ap-count">--</div>
                    <span class="us-fs-0_8rem us-c-fg-sky-600">${t('it_kpi_access_points_sub')}</span>
                </div>
            </div>

            <!-- Dynamic View Container -->
            <div id="it-tab-content-area" class="us-minh-400px">
                <div class="us-ta-center us-p-40px us-c-fg-slate-500">
                    ${t('it_loading_data')}
                </div>
            </div>
        </div>
    `;

    // Start persistent WebSocket connection
    initITAssetsWebSocket();

    // Load data from backend
    await loadITAssetsData();
}

// WebSocket initialization with auto-reconnect
function initITAssetsWebSocket() {
    if (itAssetsWS && itAssetsWS.readyState === WebSocket.OPEN) {
        updateWSBadge(true);
        return;
    }

    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const host = window.location.host;
    const wsUrl = `${protocol}//${host}/ws/it-assets`;

    try {
        itAssetsWS = new WebSocket(wsUrl);

        itAssetsWS.onopen = () => {
            updateWSBadge(true);
        };

        itAssetsWS.onmessage = (event) => {
            try {
                const message = JSON.parse(event.data);
                handleWSMessage(message);
            } catch (err) {
                console.warn("Non-JSON WebSocket message received:", event.data);
            }
        };

        itAssetsWS.onclose = () => {
            updateWSBadge(false);
            setTimeout(() => {
                if (window.currentActiveView && window.currentActiveView.startsWith('it-assets')) {
                    initITAssetsWebSocket();
                }
            }, 3000);
        };

        itAssetsWS.onerror = (e) => {
            console.warn("IT Assets WebSocket error:", e);
            updateWSBadge(false);
        };
    } catch (e) {
        console.error("Unable to instantiate WebSocket:", e);
        updateWSBadge(false);
    }
}

function updateWSBadge(connected) {
    const badge = document.getElementById('ws-status-badge');
    if (!badge) return;
    if (connected) {
        badge.style.background = 'var(--bg-green-100)';
        badge.style.color = 'var(--fg-green-700)';
        badge.innerText = t('it.assets.ws.live');
    } else {
        badge.style.background = 'var(--bg-red-100)';
        badge.style.color = 'var(--fg-red-600)';
        badge.innerText = t('it.assets.ws.disconnected');
    }
}

function handleWSMessage(msg) {
    if (msg.event === 'alert' && msg.data) {
        renderPushAlertBanner(msg.data);
        // Refresh view to reflect updated state
        loadITAssetsData(false);
    } else if (msg.event === 'security_threat_alert' || msg.type === 'security_threat_alert' || msg.threat) {
        const threat = msg.data || msg.threat || msg;
        if (typeof Omnia.fleet.showSecurityThreatNotification === 'function') {
            Omnia.fleet.showSecurityThreatNotification(threat);
        }
        if (typeof window.updateNetworkNotifications === 'function') {
            window.updateNetworkNotifications();
        }
        loadITAssetsData(false);
    } else if (msg.event === 'pinger_cycle_complete' || msg.event === 'telemetry_update' || msg.event === 'restore_all') {
        if (msg.event === 'restore_all') {
            const container = document.getElementById('it-live-alerts-container');
            if (container) container.innerHTML = '';
        }
        loadITAssetsData(false);
    }
}

function renderPushAlertBanner(alert) {
    const container = document.getElementById('it-live-alerts-container');
    if (!container) return;

    const isNetwork = alert.type === 'NETWORK_ALERT';
    const tone = isNetwork ? 'is-network' : 'is-device';
    const icon = isNetwork ? '🚨' : '⚠️';

    const bannerId = `alert-${Date.now()}-${Math.random().toString(36).substr(2, 5)}`;

    const bannerHtml = `
        <div id="${bannerId}" class="it-alert-toast ita-alert-banner ${tone}">
            <div class="us-d-flex us-gap-12px us-ai-flex-start">
                <span class="us-fs-1_7rem us-lh-1">${icon}</span>
                <div>
                    <div class="ita-alert-title">
                        ${escapeHTML(alert.title || (isNetwork ? 'NETWORK ALERT' : 'DEVICE ALERT'))}
                    </div>
                    <div class="us-c-fg-slate-700 us-fs-0_88rem us-mb-6px">
                        ${escapeHTML(alert.message)}
                    </div>
                    <div class="ita-alert-action">
                        🛠️ Action required: ${escapeHTML(alert.action_required || 'Immediate technical inspection')}
                    </div>
                </div>
            </div>
            <div class="us-d-flex us-gap-8px us-ai-center">
                <button class="btn btn-sm" data-on-click="dismissAlertBanner" data-args="${escapeHTML(JSON.stringify([bannerId]))}">
                    ${t('it.assets.banner.close')}
                </button>
            </div>
        </div>
    `;

    container.insertAdjacentHTML('afterbegin', bannerHtml);
}

window.dismissAlertBanner = function(bannerId) {
    const el = document.getElementById(bannerId);
    if (el) {
        el.style.opacity = '0';
        el.style.transform = 'translateY(-10px)';
        el.style.transition = 'all 0.25s ease';
        setTimeout(() => el.remove(), 250);
    }
};

// The renderer of each tab ('alarms' is the history tab opened on its alarm log)
function renderTab(area, data) {
    if (itAssetsCurrentTab === 'ping') Omnia.it.renderInstantPingDiagnosticsView(area, data);
    else if (itAssetsCurrentTab === 'history') Omnia.it.renderHistoryAndAlarmsView(area, data, 'reliability');
    else if (itAssetsCurrentTab === 'alarms') Omnia.it.renderHistoryAndAlarmsView(area, data, 'alarms');
    else Omnia.it.renderNetworkMonitorView(area, data);
}

window.switchITTab = function(tab, subTab = null) {
    itAssetsCurrentTab = tab;
    if (subTab) Omnia.it.historySubTab = subTab;

    document.querySelectorAll('.hub-subnav-pill').forEach(pill => {
        const pillTab = pill.dataset.tab;
        pill.classList.toggle('active', pillTab === tab || (tab === 'alarms' && pillTab === 'history'));
    });

    const area = document.getElementById('it-tab-content-area');
    if (area && window.itAssetsDataCache) {
        renderTab(area, window.itAssetsDataCache);
    } else {
        loadITAssetsData(false);
    }
};

// Main data retrieval function
async function loadITAssetsData(showLoading = true) {
    const area = document.getElementById('it-tab-content-area');
    if (!area) return;

    if (showLoading && area.innerHTML.trim() === '') {
        area.innerHTML = `<div class="us-ta-center us-p-40px us-c-fg-slate-500">${t('it_updating_data')}</div>`;
    }

    try {
        const res = await Omnia.api.get('/api/it-assets/overview', { withStatus: true });
        if (!res.ok) throw new Error("Overview API call error");
        const data = res.data;
        window.itAssetsDataCache = data;

        // Update upper KPIs
        const stats = data.stats || {};
        const criticalEl = document.getElementById('kpi-critical-signal');
        if (criticalEl) criticalEl.innerText = stats.critical_signal_assets || 0;
        const apEl = document.getElementById('kpi-ap-count');
        if (apEl) apEl.innerText = (data.access_points || []).length;

        renderTab(area, data);
    } catch (e) {
        console.error("Error retrieving IT Asset data:", e);
        if (area) {
            area.innerHTML = `<div class="glass-panel us-p-20px us-c-fg-red-600 us-ta-center">${t('it.assets.load_error', { error: escapeHTML(e.message) })}</div>`;
        }
    }
}

// the IT view on screen redraws after a device was sorted in the "New hardware" window
window.addEventListener('omnia:hardware-assigned', () => {
    if (document.getElementById('it-tab-content-area')) loadITAssetsData(false);
});

// Router entry point (by name); loadITAssetsData is also called by the other IT modules
window.renderITAssetsView = renderITAssetsView;
window.loadITAssetsData = loadITAssetsData;
})();
