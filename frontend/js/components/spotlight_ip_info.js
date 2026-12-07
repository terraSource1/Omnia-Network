// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia-Network - Spotlight Palette: IP & Device Information Modal, Single IP Ping
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function() {
    Omnia.spotlight = Omnia.spotlight || {};
    const { getCachedDevices } = Omnia.spotlight;

    // Modal to display General IP & Device Information Window
    Omnia.spotlight.showIpInfoModal = async function(devOrIp) {
        window.OmniaSpotlight.close();
        const overlay = document.getElementById('modal-overlay');
        const modalArea = document.getElementById('modal-content-area');
        if (!overlay || !modalArea) return;

        let dev = typeof devOrIp === 'object' && devOrIp !== null ? (devOrIp.raw || devOrIp) : null;
        let ip = dev ? (dev.IP_Address || dev.ip || dev.IP_AP || '') : String(devOrIp || '').trim();

        // If only IP was passed or device missing details, search in cachedDevices
        if (!dev && ip) {
            const found = getCachedDevices().find(d => (d.ip || '').toLowerCase() === ip.toLowerCase() || (d.nome || '').toLowerCase() === ip.toLowerCase());
            if (found) dev = found.raw || found;
        }

        const nome = dev ? (dev.Nome || dev.Nome_Fisico || `Host-${ip}`) : (ip ? `Host-${ip}` : t('spotlight.device.fallback'));
        const mac = dev ? (dev.MAC_Address || dev.MAC_AP || '-') : '-';
        const tipo = dev ? (dev.Tipo_Dispositivo || (dev.MAC_AP ? 'Access Point' : 'Hardware')) : t('spotlight.ip_info.network_host');
        const reparto = dev ? (dev.Reparto || dev.Zona || t('spotlight.ip_info.area_general')) : t('spotlight.ip_info.area_general');
        const apAssoc = dev ? (dev.Nome_AP || dev.Ultimo_MAC_AP || '-') : '-';
        const stato = dev ? (dev.Stato_Connessione || dev.Stato || 'Online') : t('spotlight.ip_info.status_checking');

        modalArea.classList.add('modal-wide');
        modalArea.innerHTML = `
            <div class="us-d-flex us-fd-column us-gap-14px us-maxw-680px us-w-100pc">
                <!-- Header -->
                <div class="us-d-flex us-jc-space-between us-ai-flex-start us-bb-1_5px-solid-ln-slate-200 us-pb-12px">
                    <div class="us-d-flex us-ai-center us-gap-10px">
                        <span class="us-fs-2rem us-bg-bg-sky-100 us-p-6px us-r-10px us-b-1px-solid-ln-sky-200">🖥️</span>
                        <div>
                            <div class="us-fs-0_72rem us-fw-800 us-c-fg-sky-600 us-tt-uppercase us-ls-0_5px">
                                ${t('spotlight.ip_info.heading')}
                            </div>
                            <h2 class="us-m-2px-0-0-0 us-fs-1_25rem us-c-fg-slate-900 us-fw-800 us-d-flex us-ai-center us-gap-8px">
                                <span>${escapeHTML(nome)}</span>
                                <span class="us-bg-bg-slate-100 us-c-fg-slate-600 us-fs-0_75rem us-p-2px-8px us-r-6px us-ff-font-mono us-b-1px-solid-ln-slate-300">${escapeHTML(ip || t('spotlight.ip_info.no_ip'))}</span>
                            </h2>
                        </div>
                    </div>
                    <button class="btn btn-ghost btn-icon" data-on-click="hideModalOverlay">✕</button>
                </div>

                <!-- Info Grid -->
                <div class="us-d-grid us-gtc-1fr-1fr us-gap-10px us-bg-bg-slate-50 us-b-1px-solid-ln-slate-200 us-r-10px us-p-14px">
                    <div>
                        <span class="us-fs-0_72rem us-c-fg-slate-500 us-fw-700 us-tt-uppercase">${t('spotlight.ip_info.label.ip')}</span>
                        <div class="us-fs-0_95rem us-fw-700 us-c-fg-sky-600 us-ff-font-mono us-mt-2px">
                            ${escapeHTML(ip || '-')}
                        </div>
                    </div>
                    <div>
                        <span class="us-fs-0_72rem us-c-fg-slate-500 us-fw-700 us-tt-uppercase">${t('spotlight.ip_info.label.mac')}</span>
                        <div class="us-fs-0_95rem us-fw-700 us-c-fg-slate-900 us-ff-font-mono us-mt-2px">
                            ${escapeHTML(mac)}
                        </div>
                    </div>
                    <div>
                        <span class="us-fs-0_72rem us-c-fg-slate-500 us-fw-700 us-tt-uppercase">${t('spotlight.ip_info.label.type')}</span>
                        <div class="us-fs-0_9rem us-fw-600 us-c-fg-slate-700 us-mt-2px">
                            ${escapeHTML(tipo)}
                        </div>
                    </div>
                    <div>
                        <span class="us-fs-0_72rem us-c-fg-slate-500 us-fw-700 us-tt-uppercase">${t('spotlight.ip_info.label.area')}</span>
                        <div class="us-fs-0_9rem us-fw-600 us-c-fg-slate-700 us-mt-2px">
                            ${escapeHTML(reparto)}
                        </div>
                    </div>
                    <div>
                        <span class="us-fs-0_72rem us-c-fg-slate-500 us-fw-700 us-tt-uppercase">${t('spotlight.ip_info.label.access_point')}</span>
                        <div class="us-fs-0_85rem us-fw-600 us-c-fg-slate-600 us-mt-2px">
                            📡 ${escapeHTML(apAssoc)}
                        </div>
                    </div>
                    <div>
                        <span class="us-fs-0_72rem us-c-fg-slate-500 us-fw-700 us-tt-uppercase">${t('spotlight.ip_info.label.status')}</span>
                        <div id="modal-ip-live-status" class="us-fs-0_85rem us-fw-700 us-c-fg-green-600 us-mt-2px">
                            🟢 ${escapeHTML(stato)}
                        </div>
                    </div>
                </div>

                <!-- Live Ping Result Pill -->
                <div id="modal-ip-ping-result" class="us-d-none us-bg-bg-sky-100 us-b-1px-solid-ln-sky-200 us-r-8px us-p-10px-12px us-fs-0_84rem us-c-fg-sky-700"></div>

                <!-- Action Toolbar -->
                <div class="us-d-flex us-gap-8px us-jc-space-between us-ai-center us-bt-1px-solid-ln-slate-200 us-pt-14px us-fwr-wrap">
                    <div class="us-d-flex us-gap-6px">
                        <button type="button" class="btn" data-on-click="testSingleIpPing" data-args="${escapeHTML(JSON.stringify([ip]))}">
                            Live-Ping
                        </button>
                        ${dev && dev.MAC_Address ? `
                            <button type="button" class="btn" data-on-click="spotlightEditHardware" data-args="${escapeHTML(JSON.stringify([dev.MAC_Address]))}">
                                ${t('spotlight.ip_info.button.edit')}
                            </button>
                        ` : `
                            <button type="button" class="btn btn-primary" data-on-click="spotlightRegisterAsset" data-args="${escapeHTML(JSON.stringify([ip, nome]))}">
                                ${t('spotlight.ip_info.button.register')}
                            </button>
                        `}
                        <button type="button" class="btn" data-on-click="spotlightOpenStructureMap" data-args="${escapeHTML(JSON.stringify([t('spotlight.intent.structure')]))}">
                            ${t('spotlight.ip_info.button.map')}
                        </button>
                        <button type="button" class="btn" data-on-click="spotlightOpenSecurity" data-args="${escapeHTML(JSON.stringify([ip]))}">
                            ${t('spotlight.ip_info.button.security')}
                        </button>
                    </div>
                    <button type="button" class="btn" data-on-click="hideModalOverlay">
                        ${t('close')}
                    </button>
                </div>
            </div>
        `;
        overlay.style.display = 'flex';
    };

    window.testSingleIpPing = async function(ip) {
        const resultEl = document.getElementById('modal-ip-ping-result');
        const statusEl = document.getElementById('modal-ip-live-status');
        if (!resultEl) return;

        resultEl.style.display = 'block';
        resultEl.innerHTML = `<span>⏳ ${t('spotlight.ip_info.ping.running')}</span>`;

        try {
            let ok = true;
            const data = await Omnia.api.get(`/api/it-assets/ping-single/${encodeURIComponent(ip)}`)
                .catch(err => { ok = false; return Omnia.api.errorBody(err); });
            if (ok && data.success) {
                const online = data.online;
                const rtt = data.rtt_ms !== undefined ? `${escapeHTML(data.rtt_ms)} ms` : '-';
                resultEl.style.background = online ? 'var(--bg-green-50)' : 'var(--bg-red-50)';
                resultEl.style.borderColor = online ? 'var(--ln-green-200)' : 'var(--ln-red-200)';
                resultEl.style.color = online ? 'var(--fg-green-700)' : 'var(--fg-red-700)';
                resultEl.innerHTML = online 
                    ? `✓ <strong>Online:</strong> ${t('spotlight.ip_info.ping.reply_in')} <strong>${rtt}</strong>`
                    : `✕ <strong>${t('spotlight.ip_info.ping.timeout')}</strong> ${t('spotlight.ip_info.ping.no_reply')}`;
                if (statusEl) {
                    statusEl.innerHTML = online ? `🟢 Online (${rtt})` : `🔴 Offline`;
                    statusEl.style.color = online ? 'var(--fg-green-600)' : 'var(--fg-red-600)';
                }
            } else {
                resultEl.innerHTML = `⚠️ ${escapeHTML(data.detail || t('spotlight.ip_info.ping.error'))}`;
            }
        } catch (e) {
            resultEl.innerHTML = `⚠️ ${t('spotlight.ip_info.ping.connection_error')}`;
        }
    };


    // Handlers referenced by data-on-click (CSP: no inline event handlers)
    window.spotlightEditHardware = function(mac) {
        document.getElementById('modal-overlay').style.display = 'none';
        if (typeof window.openEditHardwareModal === 'function') window.openEditHardwareModal(mac);
    };
    window.spotlightRegisterAsset = function(ip, nome) {
        document.getElementById('modal-overlay').style.display = 'none';
        if (typeof window.openNewAssetModal === 'function') window.openNewAssetModal({ IP_Address: ip, Nome: nome });
    };
    window.spotlightOpenStructureMap = function(title) {
        document.getElementById('modal-overlay').style.display = 'none';
        if (typeof loadView === 'function') loadView('monitor-struttura', title);
    };
    window.spotlightOpenSecurity = function(ip) {
        if (typeof window.openLocalSecurityModal === 'function') window.openLocalSecurityModal(ip);
    };

})();
