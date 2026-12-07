// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Navigation Notifications & Bell Manager
// Architecture: Modular Javascript Architecture (<= 500 lines per module)
Omnia.nav = Omnia.nav || {};
// used only in this module
let cableIssues;

Omnia.nav.securityThreats = [];
cableIssues = [];


// Threat defense, quarantine & root whitelist modularized in navigation_threats.js
// Cable diagnostics modal & TDR test modularized in components/cable_diagnostics_modal.js

// Notification panel buttons
window.markAllNotificationsRead = function() {
    window.disconnectionAlerts = [];
    window.dismissAllNotifications();
};

window.removeDisconnectionAlert = function(idx) {
    window.disconnectionAlerts.splice(idx, 1);
    window.handleNotificationBellClick();
};

// Session 20f: the vulnerability notices of the PCs, SNMP devices and SSH servers (backend/src/vuln/notices.rs)
// carry no address to isolate; their message names the device page (`#vuln/<kind>/<id>`, deep_link.js).
const VULN_NOTICE_TYPES = ['DEVICE_VULNERABILITY', 'DEVICE_VULNERABILITY_SUMMARY'];

function vulnNoticeLink(threat) {
    const params = threat && threat.details_msg && threat.details_msg.params;
    if (!params || !Omnia.deepLink) return null;
    return Omnia.deepLink.parse(String(params.link || ''));
}

Omnia.nav.openVulnNotice = function(kind, id) {
    window.hideModalOverlay();
    if (Omnia.deepLink) Omnia.deepLink.open({ kind: String(kind), id: Number(id) });
};

Omnia.nav.openVulnPage = function() {
    window.hideModalOverlay();
    loadView('vulnerabilita', t('vuln.title'));
};

window.openLanScannerFromNotifications = function() {
    window.hideModalOverlay();
    loadView('scanner-lan', t('nav_area_scanner_lan_title'));
};

window.handleNotificationBellClick = async function() {
    const isDe = (window.currentLang || 'en').startsWith('de');
    const modalArea = document.getElementById('modal-content-area');
    const overlay = document.getElementById('modal-overlay');
    if (!modalArea || !overlay) return;

    let unregDevices = [];
    try {
        const data = await Omnia.api.get('/api/it-assets/unregistered-devices');
        unregDevices = data.devices || [];
    } catch(e) {}

    // Fetch active threats
    let threats = [];
    try {
        const tData = await Omnia.api.get('/api/security/threats');
        threats = tData.threats || [];
    } catch(e) {}

    const dismissed = window.getDismissedNotifications();
    const activeUnreg = unregDevices.filter(d => !dismissed.includes(d.mac));
    const activeDisconnections = window.disconnectionAlerts || [];
    const activeThreats = threats.filter(t => {
        if (window.isThreatDismissed && window.isThreatDismissed(t.id, t.source_ip, t.source_mac)) return false;
        return t.status === 'active' || t.status === 'isolated';
    });
    const cableAlerts = cableIssues || [];
    // whether an isolation here blocks traffic or is only recorded (honest_quarantine.js)
    const enforcement = window.OmniaEnforcement ? await window.OmniaEnforcement.get(false) : null;
    const recordedOnly = !!enforcement && !enforcement.firewall_available;
    const totalActiveCount = activeUnreg.length + activeDisconnections.length + activeThreats.length + cableAlerts.length;

    modalArea.innerHTML = `
        <div class="us-bb-1px-solid-ln-slate-300 us-pb-10px us-mb-14px us-d-flex us-jc-space-between us-ai-center">
            <div class="us-d-flex us-ai-center us-gap-8px">
                <span class="us-fs-1_3rem">🔔</span>
                <div>
                    <h2 class="us-m-0 us-fs-1_15rem us-fw-700 us-c-fg-slate-900">
                        ${escapeHTML(window.t('notif_center_title'))}
                    </h2>
                    <p class="us-m-2px-0-0-0 us-c-fg-slate-500 us-fs-0_78rem">
                        <span id="notif-unread-count">${totalActiveCount}</span> ${escapeHTML(window.t('notif_unread_events'))}
                    </p>
                </div>
            </div>
            <div class="us-d-flex us-gap-6px us-ai-center">
                ${totalActiveCount > 0 ? `
                    <button type="button" class="btn btn-sm" data-on-click="markAllNotificationsRead" title="${escapeHTML(window.t('notif_mark_all_read'))}">
                        ✓ ${escapeHTML(window.t('notif_mark_all_read'))}
                    </button>
                ` : ''}
                <button type="button" class="btn btn-ghost btn-icon" data-on-click="hideModalOverlay">✕</button>
            </div>
        </div>

        ${activeThreats.length > 0 && window.OmniaEnforcement ? window.OmniaEnforcement.bannerHTML(enforcement) : ''}

        <div id="notif-modal-list" class="us-maxh-420px us-oy-auto us-d-flex us-fd-column us-gap-8px us-mb-14px">
            ${totalActiveCount === 0 ? `
                <div class="us-ta-center us-p-26px-16px us-c-fg-slate-500 us-fs-0_86rem us-bg-bg-slate-50 us-r-8px us-b-1px-dashed-ln-slate-300">
                    <div class="us-fs-1_6rem us-mb-6px">🎉</div>
                    <strong>${escapeHTML(window.t('notif_none_pending'))}</strong>
                    <div class="us-fs-0_78rem us-c-fg-slate-400 us-mt-2px">
                        ${escapeHTML(window.t('notif_all_clear'))}
                    </div>
                </div>
            ` : ''}

            <!-- MINACCE DI SICUREZZA (Priorità Massima / Difesa Attiva) -->
            ${activeThreats.map(t => {
                const isIsolated = t.status === 'isolated';
                const isRegisteredScan = t.threat_type === 'REGISTERED_DEVICE_SCAN';
                const isCanary = t.threat_type === 'CANARY_TRAP_TRIGGERED';
                const hasCtiMatch = t.details && (t.details.includes('CTI-Abgleich') || t.details.includes('CTI IoC Match'));

                const threatTitle = Omnia.nav.threatTitle(t.threat_type);
                const isVulnNotice = VULN_NOTICE_TYPES.includes(t.threat_type);
                const vulnLink = isVulnNotice ? vulnNoticeLink(t) : null;
                const vulnButton = vulnLink
                    ? `<button type="button" class="btn btn-sm" data-on-click="Omnia.nav.openVulnNotice" data-args="${escapeHTML(JSON.stringify([vulnLink.kind, vulnLink.id]))}">${escapeHTML(window.t('notif_open_vuln'))}</button>`
                    : `<button type="button" class="btn btn-sm" data-on-click="Omnia.nav.openVulnPage">${escapeHTML(window.t('notif_open_vuln'))}</button>`;

                const cardKind = isIsolated ? 'is-isolated' : (isCanary ? 'is-canary' : (isRegisteredScan ? 'is-registered' : 'is-threat'));
                const icon = isIsolated ? '🔒' : (isCanary ? '🍯' : (isRegisteredScan ? '🔍' : '🛡️'));

                return `
                    <div class="notif-threat-card ${cardKind}">
                        <div>
                            <div class="notif-threat-title">
                                <span>${icon}</span> ${escapeHTML(threatTitle)}
                                ${isIsolated ? `<span class="us-bg-bg-slate-700 us-c-fg-white us-fs-0_68rem us-p-1px-6px us-r-4px">${escapeHTML(window.t('notif_badge_isolated'))}</span>` : ''}
                                ${isIsolated && recordedOnly ? window.OmniaEnforcement.badgeHTML() : ''}
                                ${isCanary ? `<span class="us-bg-bg-amber-600 us-c-fg-white us-fs-0_68rem us-p-1px-6px us-r-4px us-fw-700">${escapeHTML(window.t('notif_badge_honeypot'))}</span>` : ''}
                                ${hasCtiMatch ? `<span class="us-bg-bg-indigo-700 us-c-fg-white us-fs-0_68rem us-p-1px-6px us-r-4px us-fw-700">🌐 ${escapeHTML(window.t('notif_badge_cti_match'))}</span>` : ''}
                                ${isRegisteredScan && !isIsolated ? `<span class="us-bg-bg-blue-600 us-c-fg-white us-fs-0_68rem us-p-1px-6px us-r-4px">${escapeHTML(window.t('notif_badge_registered'))}</span>` : ''}
                            </div>
                            <div class="us-mt-3px">${Omnia.nav.renderAttackBadge(t.attack)}</div>
                            <div class="us-fs-0_76rem us-c-fg-slate-800 us-mt-2px">
                                ${t.hostname && !['Unbekannt', 'Unbekanntes Gerät'].includes(t.hostname) ? `<strong>${escapeHTML(t.hostname)}</strong> • ` : ''}IP: <code>${escapeHTML(t.source_ip || 'N/A')}</code> • MAC: <code>${escapeHTML(t.source_mac || 'N/A')}</code> • ${escapeHTML(window.t('notif_vendor'))}: <strong>${escapeHTML((!t.vendor || ['sconosciuto', 'unknown', 'unbekannt'].includes(t.vendor.toLowerCase())) ? window.t('notif_unknown_vendor') : t.vendor)}</strong>
                            </div>
                            <div class="us-fs-0_73rem us-c-fg-slate-500 us-mt-2px">
                                ${escapeHTML(window.serverText(t.details_msg, isDe && t.details && t.details.includes('Rilevata scansione porte') 
                                    ? t.details.replace('Rilevata scansione porte aggressiva (Port Scan / Nmap):', 'Aggressiver Port-Scan erkannt (Nmap/Scan):')
                                               .replace('porte distinte scansionate in', 'verschiedene Ports gescannt in')
                                               .replace('secondi da', 'Sekunden von')
                                    : (t.details || '')))}
                            </div>
                        </div>
                        <div class="us-d-flex us-gap-6px us-ai-center us-flex-shrink-0">
                            ${isVulnNotice ? vulnButton : ''}
                            ${t.threat_type === 'ARP_SPOOFING' ? `
                                <button type="button" class="panel-btn omnia-accept-gateway-btn" data-on-click="acceptGatewayMac" title="${escapeHTML(window.t('honest_quarantine.accept_gateway_tip'))}">
                                    ${escapeHTML(window.t('honest_quarantine.accept_gateway'))}
                                </button>
                            ` : ''}
                            ${isVulnNotice ? '' : `<button type="button" class="btn btn-sm" data-on-click="whitelistAdminRootDevice" data-args="${escapeHTML(JSON.stringify([String(t.source_ip || ''), String(t.source_mac || ''), String(t.hostname || ''), t.id ?? null]))}" title="${escapeHTML(window.t('notif_root_whitelist_tip'))}">
                                ${escapeHTML(window.t('notif_root_whitelist'))}
                            </button>`}
                            ${isVulnNotice ? '' : !isIsolated ? `
                                <button type="button" class="btn btn-sm ${isRegisteredScan ? '' : 'btn-danger'}" data-on-click="isolateThreatDevice" data-args="${escapeHTML(JSON.stringify([String(t.source_ip || ''), String(t.source_mac || ''), t.id ?? null]))}" title="${escapeHTML(window.t('notif_isolate_tip'))}">
                                    ${escapeHTML(window.t('notif_isolate'))}
                                </button>
                            ` : `
                                <button type="button" class="btn btn-sm" data-on-click="unblockThreatDevice" data-args="${escapeHTML(JSON.stringify([String(t.source_ip || ''), String(t.source_mac || '')]))}" title="${escapeHTML(window.t('notif_unblock_tip'))}">
                                    ${escapeHTML(window.t('notif_unblock'))}
                                </button>
                            `}
                            <button type="button" class="btn btn-sm" data-on-click="dismissThreat" data-args="${escapeHTML(JSON.stringify([t.id ?? null, String(t.source_ip || ''), String(t.source_mac || '')]))}" title="${escapeHTML(window.t('notif_ignore'))}">
                                ✕
                            </button>
                        </div>
                    </div>
                `;
            }).join('')}

            <!-- Allarmi Cavo Fisico / Degrado Porta -->
            ${cableAlerts.map(c => `
                <div class="us-bg-bg-amber-50 us-b-1px-solid-ln-amber-200 us-bl-4px-solid-ln-amber-500 us-r-6px us-p-10px-12px us-d-flex us-jc-space-between us-ai-center us-gap-10px">
                    <div>
                        <div class="us-fw-800 us-c-fg-amber-700 us-fs-0_85rem us-d-flex us-ai-center us-gap-6px">
                            <span>🔌</span> ${window.t('nav.notifications.cable_port_diagnostics')} <code>${escapeHTML(c.interface)}</code>
                        </div>
                        <div class="us-fs-0_75rem us-c-fg-slate-600 us-mt-2px">
                            ${escapeHTML((c.issues || []).join(' • ') || window.t('nav.notifications.cable_anomaly_fallback'))}
                        </div>
                    </div>
                    <button type="button" class="btn btn-sm" data-on-click="openCableTestModal" data-args="${escapeHTML(JSON.stringify([String(c.interface ?? '')]))}">
                        ${window.t('nav.notifications.cable_test')}
                    </button>
                </div>
            `).join('')}

            <!-- Allarmi Recenti di Disconnessione (Priorità Alta) -->
            ${activeDisconnections.map((d, idx) => `
                <div class="us-bg-bg-rose-50 us-b-1px-solid-ln-rose-200 us-bl-4px-solid-ln-red-600 us-r-6px us-p-10px-12px us-d-flex us-jc-space-between us-ai-center us-gap-10px">
                    <div>
                        <div class="us-fw-800 us-c-fg-red-800 us-fs-0_85rem us-d-flex us-ai-center us-gap-6px">
                            <span>🚨</span> ${window.t('nav.notifications.disconnection')} <span>${escapeHTML(d.nome)}</span>
                        </div>
                        <div class="us-fs-0_76rem us-c-fg-slate-600 us-mt-2px">
                            IP: <code>${escapeHTML(d.ip)}</code> • MAC: <code>${escapeHTML(d.mac)}</code> • ${window.t('nav.notifications.zone')} ${escapeHTML(d.corsia)}
                        </div>
                        <div class="us-fs-0_72rem us-c-fg-slate-500 us-mt-2px">
                            ⏱️ ${window.t('nav.notifications.online_for')} ${escapeHTML(d.tempo)} • ${window.t('nav.notifications.time')} ${escapeHTML(d.timestamp)}
                        </div>
                    </div>
                    <div class="us-d-flex us-gap-6px us-ai-center us-flex-shrink-0">
                        <button type="button" class="btn btn-sm" data-on-click="removeDisconnectionAlert" data-args="${escapeHTML(JSON.stringify([idx]))}">
                            ✕
                        </button>
                    </div>
                </div>
            `).join('')}

            <!-- Dispositivi non registrati trovati nello Scanner -->
            ${activeUnreg.map(d => {
                const macKey = (d.mac || '').replace(/[^a-zA-Z0-9]/g, '');
                return `
                    <div id="notif-item-${macKey}" class="us-bg-bg-orange-50 us-b-1px-solid-ln-orange-200 us-bl-3px-solid-ln-orange-500 us-r-6px us-p-10px-12px us-d-flex us-jc-space-between us-ai-center us-gap-10px">
                        <div>
                            <div class="us-fw-700 us-c-fg-slate-900 us-fs-0_84rem">
                                ⚠️ ${escapeHTML(window.t('notif_unregistered_device'))}: <code>${escapeHTML(d.ip)}</code>
                            </div>
                            <div class="us-fs-0_76rem us-c-fg-slate-500 us-mt-2px">
                                MAC: <code>${escapeHTML(d.mac)}</code> • ${escapeHTML(d.vendor || window.t('scanner.vendor_unknown'))}${(d.suggested_type_key && window.tOpt(d.suggested_type_key)) || d.suggested_type ? ` • ${escapeHTML((d.suggested_type_key && window.tOpt(d.suggested_type_key)) || d.suggested_type)}` : ''}
                            </div>
                        </div>
                        <div class="us-d-flex us-gap-6px us-ai-center us-flex-shrink-0">
                            <button type="button" class="btn btn-sm" data-on-click="dismissNotification" data-args="${escapeHTML(JSON.stringify([String(d.mac ?? ''), String(d.ip || '')]))}" title="${escapeHTML(window.t('notif_mark_read_tip'))}">
                                ✓ ${escapeHTML(window.t('notif_mark_read'))}
                            </button>
                            <button type="button" class="btn btn-sm" data-on-click="openLanScannerFromNotifications">
                                ${escapeHTML(window.t('notif_verify'))}
                            </button>
                        </div>
                    </div>
                `;
            }).join('')}
        </div>

        <div class="us-d-flex us-jc-space-between us-ai-center us-bt-1px-solid-ln-slate-200 us-pt-10px">
            <div class="us-d-flex us-gap-6px">
                <button type="button" class="btn btn-sm" data-on-click="openCableDiagnosticsOverview" title="${escapeHTML(window.t('notif_cable_diagnostics'))}">
                    ${escapeHTML(window.t('notif_cable_diagnostics'))}
                </button>
                <button type="button" class="btn btn-sm" data-on-click="openLanScannerFromNotifications">
                    LAN-Scanner
                </button>
            </div>
            <button type="button" class="btn" data-on-click="hideModalOverlay">
                ${escapeHTML(window.t('close'))}
            </button>
        </div>
    `;
    if (typeof window.mountAlertChannelBanner === 'function') {
        window.mountAlertChannelBanner(document.getElementById('notif-modal-list'), true);
    }

    overlay.style.display = 'flex';
};


window.updateNetworkNotifications = async function() {
    try {
        // network-wide lists: a Local user's scope is refused them, so they are not asked for
        const wholeNetwork = !(Omnia.access && Omnia.access.reachesWholeNetwork) || Omnia.access.reachesWholeNetwork();
        // 1. Fetch unregistered devices
        const data = wholeNetwork ? await Omnia.api.get('/api/it-assets/unregistered-devices', { orNull: true }) : null;
        let unregCount = 0;
        if (data) {
            const devices = data.devices || [];
            const dismissed = window.getDismissedNotifications();
            unregCount = devices.filter(d => !dismissed.includes(d.mac)).length;
        }

        // 2. Fetch active security threats
        let threatCount = 0;
        try {
            const tData = await Omnia.api.get('/api/security/threats', { orNull: true });
            if (tData) {
                Omnia.nav.securityThreats = (tData.threats || []).filter(t => {
                    if (window.isThreatDismissed && window.isThreatDismissed(t.id, t.source_ip, t.source_mac)) return false;
                    return t.status === 'active' || t.status === 'isolated';
                });
                threatCount = Omnia.nav.securityThreats.length;
            }
        } catch(te) {}

        // 3. Fetch cable alerts
        let cableAlertCount = 0;
        try {
            const cData = wholeNetwork ? await Omnia.api.get('/api/security/cable-diagnostics', { orNull: true }) : null;
            if (cData) {
                cableIssues = (cData.interfaces || []).filter(i => i.status === 'FAULT_SUSPECTED' || i.status === 'DEGRADED');
                cableAlertCount = cableIssues.length;
            }
        } catch(ce) {}

        const activeDisconnections = (window.disconnectionAlerts || []).length;
        const totalCount = unregCount + activeDisconnections + threatCount + cableAlertCount;

        const badge = document.getElementById('topbar-notification-badge');
        const btn = document.getElementById('topbar-notification-btn');
        if (badge) {
            badge.innerText = totalCount;
            badge.style.display = totalCount > 0 ? 'inline-block' : 'none';
            // If security threats are present, highlight badge in high-priority red
            if (threatCount > 0) {
                badge.style.background = 'var(--bg-red-600)';
            } else {
                badge.style.background = '';
            }
        }
        if (btn) {
            btn.title = totalCount > 0 
                ? `${totalCount} ${window.t('notif_new_count')}`
                : window.t('notif_no_unread');
        }
    } catch (e) {
        // Silently continue
    }
};

