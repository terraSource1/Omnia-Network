// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Structure Monitor entry (places page) & main subnet
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

// AREA 1: MONITOR STRUTTURA / STRUKTUR-MONITOR
// =========================================================================

// Main subnet: the configured scan filter, else the subnet of the latest LAN scan; '' when unknown.
async function loadMainSubnet() {
    // the scan settings cover the whole network: not asked for a user of one site (V3-7)
    if (Omnia.access && typeof Omnia.access.reachesWholeNetwork === 'function' && !Omnia.access.reachesWholeNetwork()) return '';
    try {
        const cfgRes = await Omnia.api.get('/api/it-assets/scan-config', { withStatus: true });
        const cfg = cfgRes.ok ? cfgRes.data : {};
        const configured = String(cfg.subnet_filter || '').trim();
        if (configured) return configured;
        const histRes = await Omnia.api.get('/api/it-assets/scan-history?limit=1', { withStatus: true });
        const hist = histRes.ok ? histRes.data : {};
        return String((hist.scans && hist.scans[0] && hist.scans[0].subnet) || '').trim();
    } catch (e) {
        return '';
    }
}

// The Structure Monitor is the places page (views/places_view.js, session 4p): places and rooms.
async function renderMonitorStrutturaView(content) {
    content = content || getAppContentArea();
    if (!content) return;
    content.innerHTML = `<div class="us-d-flex us-jc-center us-ai-center us-p-60px"><div class="loader"></div><span class="us-ml-12px">${t('places.loading')}</span></div>`;
    try {
        const subnet = await loadMainSubnet();
        await Omnia.places.render(content, { subnet });
        if (typeof window.mountAlertChannelBanner === 'function') window.mountAlertChannelBanner(content.firstElementChild);
    } catch (e) {
        content.innerHTML = `<div class="workspace-panel us-p-20px us-c-fg-red-600">${t('fleet.sectors.load_error', { error: escapeHTML(e.message) })}</div>`;
    }
}

window.renderMonitorStrutturaView = renderMonitorStrutturaView;
window.renderStructureMonitorView = renderMonitorStrutturaView;

// =========================================================================
