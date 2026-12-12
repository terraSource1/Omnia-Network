// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Fleet Monitor Alerts, Chimes & Audio Toasts
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

// =========================================================================
// Immediate WebSocket alerts: vehicle disconnection & new hardware detected
// =========================================================================
// GLOBAL SOUND CHIME & TOAST NOTIFICATION ENGINE
// =========================================================================

// File scope: only the explicit window.* assignments below are global.
(function() {
// Last alert time per device / threat key, to drop duplicates
const recentDisconnectAlerts = {};
const recentThreatAlerts = {};

// Toast/banner close buttons (data-on-click): remove the alert element by id
window.removeFleetAlertElement = function(id) {
    document.getElementById(id).remove();
};

// Security threat toast actions: run the action if loaded, then close the toast
window.dismissThreatToast = function(threatId, ip, mac, toastId) {
    if (typeof window.dismissThreat === 'function') window.dismissThreat(threatId, ip, mac);
    document.getElementById(toastId).remove();
};

window.whitelistThreatToastDevice = function(ip, mac, hostname, threatId, toastId) {
    if (typeof window.whitelistAdminRootDevice === 'function') window.whitelistAdminRootDevice(ip, mac, hostname, threatId);
    document.getElementById(toastId).remove();
};

window.isolateThreatToastDevice = function(ip, mac, threatId, toastId) {
    if (typeof window.isolateThreatDevice === 'function') window.isolateThreatDevice(ip, mac, threatId);
    document.getElementById(toastId).remove();
};

function playAlertChime(isError = true) {
    try {
        const AudioCtx = window.AudioContext || window.webkitAudioContext;
        if (!AudioCtx) return;
        const ctx = new AudioCtx();
        const now = ctx.currentTime;
        const osc = ctx.createOscillator();
        const gain = ctx.createGain();
        osc.type = 'sine';

        if (isError) {
            // High-pitched warning two-tone (880Hz -> 587Hz)
            osc.frequency.setValueAtTime(880, now);
            osc.frequency.setValueAtTime(587.33, now + 0.12);
            gain.gain.setValueAtTime(0.18, now);
            gain.gain.exponentialRampToValueAtTime(0.001, now + 0.42);
            osc.connect(gain);
            gain.connect(ctx.destination);
            osc.start(now);
            osc.stop(now + 0.45);
        } else {
            // Upbeat recovery tone (587Hz -> 880Hz)
            osc.frequency.setValueAtTime(587.33, now);
            osc.frequency.setValueAtTime(880, now + 0.12);
            gain.gain.setValueAtTime(0.14, now);
            gain.gain.exponentialRampToValueAtTime(0.001, now + 0.35);
            osc.connect(gain);
            gain.connect(ctx.destination);
            osc.start(now);
            osc.stop(now + 0.38);
        }
    } catch (e) {}
};

function showGlobalDisconnectToast(data) {
    if (!data) return;

    const tipo = String(data.tipo_dispositivo || '').toLowerCase();
    const nome = String(data.nome || '').toLowerCase();
    const isMobile = tipo.includes('smartphone') || tipo.includes('tablet') || tipo.includes('mobil') ||
                     nome.includes('iphone') || nome.includes('ipad') || nome.includes('smartphone') || nome.includes('tablet');
    if (isMobile) return;

    // Deduplicate rapid consecutive alerts for the same device (e.g. within 5 seconds)
    const devKey = (data.mac || data.ip || data.nome || '').toLowerCase();
    const cleanMac = (data.mac || data.ip || '').toLowerCase().replace(/[^a-z0-9]/g, '');
    const now = Date.now();
    if (devKey && recentDisconnectAlerts[devKey] && (now - recentDisconnectAlerts[devKey] < 5000)) {
        return;
    }
    // Also prevent duplicate card if one is already visible in the DOM
    if (cleanMac && document.getElementById(`global-disc-${cleanMac}`)) {
        return;
    }
    if (devKey) {
        recentDisconnectAlerts[devKey] = now;
    }

    // 1. Play audible alert chime
    playAlertChime(true);

    const _T = window._T || function(de, it, en, fr, es) {
        const lang = (window.currentLang || (typeof localStorage !== 'undefined' && localStorage.getItem('omnia_lang')) || 'en').toLowerCase();
        if (lang.startsWith('de')) return de !== undefined ? de : (en || it);
        if (lang.startsWith('it')) return it !== undefined ? it : (en || de);
        if (lang.startsWith('fr') && fr) return fr;
        if (lang.startsWith('es') && es) return es;
        return en || it || de || '';
    };

    // 2. System notification when allowed (components/desktop_alarms.js): no device name or address in it
    if (Omnia.desktopAlarms) {
        Omnia.desktopAlarms.show(t('fleet.monitor.alert.notify_title'), t('desktop_alarms.body_disconnect'), 'omnia-disconnect');
    }
    // no permission prompt here: browsers ask only after a click on "Attiva notifiche desktop"
    // (window.enableDesktopThreatNotifications in components/alert_channels.js)

    // 3. Register into bell notification queue
    window.disconnectionAlerts = window.disconnectionAlerts || [];
    window.disconnectionAlerts.unshift({
        id: 'disc-' + Date.now(),
        nome: data.nome || t('fleet.monitor.alert.device'),
        ip: data.ip || '',
        mac: data.mac || '',
        corsia: data.corsia || 'WLAN',
        tempo: data.tempo_online_pre_errore || '',
        tot: data.conteggio_disconnessioni || 1,
        timestamp: data.timestamp || new Date().toLocaleTimeString()
    });
    if (window.disconnectionAlerts.length > 20) window.disconnectionAlerts.pop();
    if (typeof window.updateNetworkNotifications === 'function') window.updateNetworkNotifications();

    // 4. Create or reuse global floating container
    let container = document.getElementById('omnia-global-alert-container');
    if (!container) {
        container = document.createElement('div');
        container.id = 'omnia-global-alert-container';
        container.style.cssText = 'position: fixed; top: 68px; right: 20px; z-index: 9999999; display: flex; flex-direction: column; gap: 10px; pointer-events: none; max-width: 460px; width: calc(100vw - 36px);';
        document.body.appendChild(container);
    }

    const toastId = `global-disc-${cleanMac || Date.now()}`;
    const toast = document.createElement('div');
    toast.id = toastId;
    toast.className = 'omnia-global-alert-card';
    toast.style.cssText = `
        pointer-events: auto;
        background: var(--bg-white);
        border-radius: 8px;
        border: 1.5px solid var(--ln-red-500);
        border-left: 6px solid var(--ln-red-600);
        box-shadow: 0 12px 30px rgba(220, 38, 38, 0.22), 0 4px 10px rgba(0, 0, 0, 0.08);
        padding: 14px 16px;
        animation: slideDownToast 0.3s cubic-bezier(0.16, 1, 0.3, 1);
        display: flex;
        flex-direction: column;
        gap: 8px;
        font-family: inherit;
    `;

    toast.innerHTML = `
        <div class="us-d-flex us-jc-space-between us-ai-flex-start us-gap-10px">
            <div class="us-d-flex us-ai-center us-gap-8px">
                <span class="us-fs-1_45rem us-lh-1 us-animation-pulseicon-1_5s-infinite">🚨</span>
                <div>
                    <div class="us-fw-800 us-c-fg-red-800 us-fs-0_95rem us-tt-uppercase us-ls-0_5px">
                        ${t('fleet.monitor.alert.detected')}
                    </div>
                    <div class="us-fw-700 us-c-fg-slate-900 us-fs-0_92rem us-mt-1px">
                        ${escapeHTML(data.nome || t('fleet.monitor.alert.device'))}
                    </div>
                </div>
            </div>
            <button type="button" class="btn btn-ghost btn-icon" data-on-click="removeFleetAlertElement" data-args="${escapeHTML(JSON.stringify([toastId]))}" title="${t('fleet.monitor.alert.dismiss')}">✕</button>
        </div>

        <div class="us-fs-0_8rem us-c-fg-slate-600 us-d-flex us-fwr-wrap us-gap-8px us-ai-center us-bg-bg-red-50 us-p-6px-10px us-r-4px us-b-1px-dashed-ln-red-300">
            <span>IP: <strong>${escapeHTML(data.ip || 'N/D')}</strong></span>
            <span>•</span>
            <span>MAC: <code>${escapeHTML(data.mac || 'N/D')}</code></span>
            <span>•</span>
            <span>${t('fleet.monitor.alert.area_label')} <strong>${escapeHTML(data.corsia || 'WLAN')}</strong></span>
        </div>

        <div class="us-d-flex us-jc-space-between us-ai-center us-gap-8px us-fs-0_76rem us-c-fg-slate-500">
            <span>⏱️ ${t('fleet.monitor.alert.was_online_label')} <strong class="us-c-fg-sky-600">${escapeHTML(data.tempo_online_pre_errore || 'N/D')}</strong> (${t('fleet.monitor.alert.drop_number', { n: escapeHTML(String(data.conteggio_disconnessioni || 1)) })})</span>
            <span class="us-c-fg-slate-400 us-ff-font-mono">📁 logs/verbindungsabbrueche.log</span>
        </div>

        <div class="us-d-flex us-jc-flex-end us-gap-6px us-mt-4px">
            <button class="btn btn-sm" data-on-click="removeFleetAlertElement" data-args="${escapeHTML(JSON.stringify([toastId]))}">
                ${t('fleet.monitor.alert.close')}
            </button>
        </div>
    `;

    container.appendChild(toast);

    // Auto dismiss after 20 seconds
    setTimeout(() => {
        if (toast.parentElement) {
            toast.style.opacity = '0';
            toast.style.transform = 'translateY(-10px)';
            toast.style.transition = 'all 0.3s ease';
            setTimeout(() => toast.remove(), 300);
        }
    }, 20000);
};

// Silenced as requested: PC/hardware connection states are updated in the inventory and departments silently without popup notifications.
Omnia.fleet.showGlobalReconnectedToast = function(data) {
    return;
};

Omnia.fleet.showDisconnectAlert = function(data) {
    if (!data) return;
    const tipo = String(data.tipo_dispositivo || '').toLowerCase();
    const nome = String(data.nome || '').toLowerCase();
    const isMobile = tipo.includes('smartphone') || tipo.includes('tablet') || tipo.includes('mobil') ||
                     nome.includes('iphone') || nome.includes('ipad') || nome.includes('smartphone') || nome.includes('tablet');
    if (isMobile) return;

    // 1. Show global floating alert regardless of active view (handles its own deduplication & DOM card check)
    showGlobalDisconnectToast(data);

    // 2. If dedicated fleet container is present, insert inline card
    const alertBox = document.getElementById('fleet-live-alerts-container');
    if (!alertBox) return;

    const bannerId = `drop-alert-${Date.now()}`;
    const html = `
        <div class="workspace-panel us-bl-5px-solid-ln-red-600 us-p-14px us-mb-12px us-bg-bg-rose-50 us-sh-0-4px-12px-rgba-220-38-38-0_15" id="${bannerId}">
            <div class="us-d-flex us-jc-space-between us-ai-flex-start us-gap-12px">
                <div class="us-d-flex us-gap-10px us-ai-flex-start">
                    <span class="us-fs-1_6rem us-lh-1">🚨</span>
                    <div>
                        <strong class="us-c-fg-red-800 us-fs-1_05rem">${t('fleet.monitor.alert.banner_title', { name: escapeHTML(data.nome || t('fleet.monitor.alert.banner_device')) })}</strong>
                        <div class="us-fs-0_84rem us-c-fg-slate-600 us-mt-3px">
                            IP: <code>${escapeHTML(data.ip || '')}</code> | MAC: <code>${escapeHTML(data.mac || '')}</code> | ${t('fleet.monitor.alert.aisle_label')} <strong>${escapeHTML(data.corsia || 'N/D')}</strong>
                        </div>
                        <div class="us-d-flex us-gap-12px us-mt-6px us-fs-0_82rem">
                            <span class="us-bg-bg-red-100 us-c-fg-red-800 us-p-3px-8px us-r-4px us-fw-700">
                                ⏱️ ${t('fleet.monitor.alert.online_since', { uptime: escapeHTML(data.tempo_online_pre_errore || 'N/D') })}
                            </span>
                            <span class="us-bg-bg-amber-100 us-c-fg-amber-800 us-p-3px-8px us-r-4px us-fw-700">
                                ⚠️ ${t('fleet.monitor.alert.total_drops', { count: escapeHTML(String(data.conteggio_disconnessioni || 1)) })}
                            </span>
                            <span class="us-bg-bg-slate-100 us-c-fg-slate-700 us-p-3px-8px us-r-4px us-ff-font-mono">
                                ${t('fleet.monitor.alert.logged_in', { file: 'logs/verbindungsabbrueche.log' })}
                            </span>
                        </div>
                    </div>
                </div>
                <div class="us-d-flex us-gap-6px">
                    <button class="panel-btn" data-on-click="downloadDisconnectionsLog">${t('fleet.monitor.alert.download_log')}</button>
                    <button class="panel-btn" data-on-click="removeFleetAlertElement" data-args="${escapeHTML(JSON.stringify([bannerId]))}">✕</button>
                </div>
            </div>
        </div>
    `;
    alertBox.insertAdjacentHTML('afterbegin', html);
};

// What the sorting API proposes for a device of the event or list (category and area), in words;
// '' when the event carries neither. Scanned values: the caller escapes the text.
function newHardwareProposal(d) {
    const api = Omnia.hardwareTriage && Omnia.hardwareTriage.api;
    if (!api) return '';
    const area = api.areaLabel(d.proposed_area);
    const category = d.category ? api.categoryText(String(d.category), []) : '';
    if (area && category) return t('fleet.monitor.alert.proposal', { category, area });
    if (area) return t('fleet.monitor.alert.proposal_area', { area });
    return category ? t('fleet.monitor.alert.proposal_category', { category }) : '';
}

Omnia.fleet.showNewHardwareAlert = function(newDevices) {
    if (!newDevices || newDevices.length === 0) return;

    // Se l'opzione "Ignora Smartphone" è attiva, escludi telefoni e tablet dal banner invadente
    const ignoreSmartphones = localStorage.getItem('omnia_ignore_smartphones') === 'true' || Omnia.it.scanIgnoreSmartphones === true;
    if (ignoreSmartphones) {
        newDevices = newDevices.filter(d => {
            const t = String(d.suggested_type || '').toLowerCase();
            const n = String(d.suggested_name || '').toLowerCase();
            const v = String(d.vendor || '').toLowerCase();
            const mac = String(d.mac_address || d.mac || '').trim();
            const secondChar = mac.length >= 2 ? mac[1].toUpperCase() : '';
            const isRandomMac = ['2', '6', 'A', 'E'].includes(secondChar);

            const isMobile = t.includes('smart') || t.includes('mobil') || t.includes('phone') || t.includes('tablet') ||
                             n.includes('iphone') || n.includes('ipad') || n.includes('galaxy') || n.includes('smartphone') ||
                             (isRandomMac && (v.includes('apple') || v.includes('samsung') || v.includes('xiaomi') || v.includes('unbekannt') || v.includes('sconosciuto') || v.includes('netzwerkgerät')));
            return !isMobile;
        });
    }
    if (newDevices.length === 0) return;

    const activeView = window.currentActiveView || '';
    const alertBox = document.getElementById('fleet-live-alerts-container') || 
        ((activeView.includes('fleet') || activeView.includes('scanner') || activeView.includes('lan')) ? document.getElementById('content-area') : null);
    if (!alertBox) return;

    // Rimuovi eventuali alert precedenti duplicati
    const existing = document.getElementById('fleet-new-hw-alert-box') || document.querySelector('[id^="hw-alert-"]');
    if (existing) existing.remove();

    const bannerId = `fleet-new-hw-alert-box`;
    const deviceCards = newDevices.map(d => {
        const typeLabel = (typeof window.locDeviceType === 'function') 
            ? window.locDeviceType(d.suggested_type || 'Hardware')
            : (d.suggested_type || 'Hardware');
        const nameLabel = (typeof window.locDeviceName === 'function')
            ? window.locDeviceName(d.suggested_name)
            : (d.suggested_name || t('fleet.monitor.alert.new_device'));
        const vendorLabel = (typeof Omnia.fleet.locVendor === 'function')
            ? Omnia.fleet.locVendor(d.vendor)
            : (d.vendor || t('fleet.monitor.lan_device'));

        const ip = d.ip_address || d.ip || '';
        const mac = d.mac_address || d.mac || '';
        const proposal = newHardwareProposal(d);

        return `
        <div data-hw-mac="${escapeHTML(mac)}" class="us-bg-bg-white us-b-1px-solid-ln-slate-300 us-r-4px us-p-10px us-mt-8px us-d-flex us-jc-space-between us-ai-center us-gap-10px">
            <div>
                <strong class="us-c-fg-slate-900 us-fs-0_9rem">${escapeHTML(nameLabel)}</strong>
                <span class="tech-badge info us-ml-6px">${escapeHTML(typeLabel)}</span>
                ${proposal ? `<div class="hwt-banner-proposal">${escapeHTML(proposal)}</div>` : ''}
                <div class="us-fs-0_8rem us-c-fg-slate-600 us-mt-2px">
                    IP: <strong class="us-c-fg-sky-600">${escapeHTML(ip)}</strong> | 
                    MAC: <code>${escapeHTML(mac)}</code> | 
                    ${t('fleet.monitor.alert.vendor_label')} <strong>${escapeHTML(vendorLabel)}</strong>
                </div>
            </div>
            <div class="us-d-flex us-gap-6px">
                <button class="panel-btn primary" data-requires="management" data-on-click="Omnia.hardwareTriage.open" data-args="${escapeHTML(JSON.stringify([{ ip, mac, hostname: d.hostname || '', vendor: d.vendor || '' }]))}">
                    ${t('fleet.monitor.alert.register_device')}
                </button>
                <button class="panel-btn" data-on-click="addNetworkExceptionPrompt" data-args="${escapeHTML(JSON.stringify([mac, ip, nameLabel]))}">
                    ${t('fleet.monitor.alert.ignore')}
                </button>
            </div>
        </div>
        `;
    }).join('');

    const html = `
        <div class="workspace-panel us-bl-5px-solid-ln-sky-600 us-p-14px us-mb-14px us-bg-bg-sky-50 us-sh-0-4px-12px-rgba-2-132-199-0_15" id="${bannerId}">
            <div class="us-d-flex us-jc-space-between us-ai-flex-start">
                <div>
                    <h3 class="us-m-0 us-c-fg-sky-700 us-fs-1_1rem us-d-flex us-ai-center us-gap-8px">
                        <span>🔍</span> ${t('fleet.monitor.alert.new_hardware_title')}
                    </h3>
                    <p class="us-m-3px-0-0-0 us-c-fg-sky-600 us-fs-0_84rem">
                        ${t('fleet.monitor.alert.new_hardware_found', { count: newDevices.length })}
                    </p>
                </div>
                <button class="panel-btn" data-on-click="removeFleetAlertElement" data-args="${escapeHTML(JSON.stringify([bannerId]))}">✕</button>
            </div>
            <div class="us-mt-6px">
                ${deviceCards}
            </div>
        </div>
    `;

    const liveAlertContainer = document.getElementById('fleet-live-alerts-container');
    if (liveAlertContainer) {
        liveAlertContainer.insertAdjacentHTML('afterbegin', html);
    } else if (alertBox) {
        alertBox.insertAdjacentHTML('afterbegin', html);
    }
};

Omnia.fleet.showSecurityThreatNotification = function(threat) {
    if (!threat) return;

    // Check if threat has been dismissed/ignored by the user
    if (window.isThreatDismissed && window.isThreatDismissed(threat.id, threat.source_ip, threat.source_mac)) {
        return;
    }

    // Deduplicate rapid consecutive alerts for same threat & IP (30 min anti-spam cooldown)
    const alertKey = `${threat.threat_type || 'threat'}_${threat.source_ip || ''}_${threat.source_mac || ''}`;
    const now = Date.now();
    if (recentThreatAlerts[alertKey] && (now - recentThreatAlerts[alertKey] < 1800000)) {
        return;
    }
    recentThreatAlerts[alertKey] = now;

    const isCriticalOrHigh = (String(threat.severity || '').toUpperCase() === 'CRITICAL' || String(threat.severity || '').toUpperCase() === 'HIGH');

    // Desktop notification (only when the user enabled it from the alert channel banner)
    if (isCriticalOrHigh && typeof window.notifyThreatOnDesktop === 'function') {
        window.notifyThreatOnDesktop(threat);
    }

    // Play warning sound only for verified critical/high threats
    if (isCriticalOrHigh && typeof playAlertChime === 'function') {
        playAlertChime(true);
    }

    // Refresh notifications badge
    if (typeof window.updateNetworkNotifications === 'function') {
        window.updateNetworkNotifications();
    }

    let container = document.getElementById('global-toast-container');
    if (!container) {
        container = document.createElement('div');
        container.id = 'global-toast-container';
        container.style.cssText = 'position: fixed; top: 18px; right: 18px; z-index: 99999; display: flex; flex-direction: column; gap: 12px; pointer-events: none; max-width: 480px; width: calc(100vw - 36px);';
        document.body.appendChild(container);
    }

    const toastId = `threat-toast-${Date.now()}-${Math.random().toString(36).substring(2, 6)}`;
    const toast = document.createElement('div');
    toast.id = toastId;
    toast.className = 'network-threat-toast';
    toast.style.cssText = 'pointer-events: auto; background: var(--bg-rose-50); border: 2px solid var(--ln-red-500); border-left: 7px solid var(--ln-red-600); border-radius: 8px; box-shadow: 0 10px 25px -5px rgba(220, 38, 38, 0.35); padding: 14px 16px; font-family: inherit; color: var(--fg-slate-900); transition: all 0.3s cubic-bezier(0.16, 1, 0.3, 1);';

    const severity = threat.severity || 'HIGH';
    const sevState = severity === 'CRITICAL' ? 'is-critical' : (severity === 'HIGH' ? 'is-high' : 'is-medium');

    const ip = threat.source_ip || '';
    const mac = threat.source_mac || '';
    const hostname = threat.hostname ? Omnia.storedValues.text(threat.hostname) : t('fleet.monitor.alert.unknown_device');
    const details = window.serverText(threat.details_msg, threat.details || '');

    const titleText = t('fleet.monitor.alert.security_title');

    toast.innerHTML = `
        <div class="us-d-flex us-jc-space-between us-ai-flex-start us-gap-8px us-mb-8px">
            <div class="us-d-flex us-ai-center us-gap-8px">
                <span class="us-fs-1_3rem">🚨</span>
                <strong class="us-c-fg-red-800 us-fs-0_95rem us-tt-uppercase us-ls-0_5px">${titleText}</strong>
            </div>
            <span class="fleet-threat-sev ${sevState}">
                ${escapeHTML(severity)}
            </span>
        </div>

        <div class="us-fs-0_85rem us-lh-1_4 us-c-fg-slate-700 us-mb-10px us-bg-bg-white us-p-8px-10px us-r-6px us-b-1px-solid-ln-red-200">
            <div><strong>${t('fleet.monitor.alert.origin_label')}</strong> <span class="us-c-fg-sky-700 us-fw-700">${escapeHTML(hostname)}</span></div>
            <div><strong>IP:</strong> <code class="us-fw-700 us-c-fg-red-700">${escapeHTML(ip)}</code> | <strong>MAC:</strong> <code>${escapeHTML(mac || 'N/A')}</code></div>
            ${details ? `<div class="us-mt-6px us-fs-0_8rem us-c-fg-slate-600 us-bt-1px-dashed-ln-red-300 us-pt-4px">${escapeHTML(details)}</div>` : ''}
        </div>

        <div class="us-d-flex us-jc-flex-end us-gap-8px us-fwr-wrap">
            <button class="btn btn-sm" data-on-click="dismissThreatToast" data-args="${escapeHTML(JSON.stringify([threat.id || 0, ip, mac, toastId]))}">
                ${t('fleet.monitor.alert.close')} ✕
            </button>
            <button class="btn btn-sm" data-on-click="whitelistThreatToastDevice" data-args="${escapeHTML(JSON.stringify([ip, mac, hostname, threat.id || 0, toastId]))}">
                Root-Whitelist
            </button>
            <button class="btn btn-danger btn-sm" data-on-click="isolateThreatToastDevice" data-args="${escapeHTML(JSON.stringify([ip, mac, threat.id || 0, toastId]))}">
                ${t('fleet.monitor.alert.isolate')}
            </button>
        </div>
    `;

    container.appendChild(toast);

    // Pulse notification bell button
    const bellBtn = document.getElementById('topbar-notification-btn');
    if (bellBtn) {
        bellBtn.style.animation = 'bellShake 0.6s ease 3';
        setTimeout(() => { if (bellBtn) bellBtn.style.animation = ''; }, 3000);
    }

    // Auto dismiss after 25 seconds
    setTimeout(() => {
        if (toast.parentElement) {
            toast.style.opacity = '0';
            toast.style.transform = 'translateY(-10px)';
            setTimeout(() => toast.remove(), 300);
        }
    }, 25000);
};
})();
