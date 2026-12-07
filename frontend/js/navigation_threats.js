// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Security Threat Defense & Notification Actions
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    Omnia.dialogs = Omnia.dialogs || {};
    Omnia.nav = Omnia.nav || {};
    // used only in this module
    let getDismissedThreatIds, getDismissedThreatIps;
    'use strict';


    // Localized title for a threat_type code (locale key threat_title_<type>)
    Omnia.nav.threatTitle = function(threatType) {
        const key = `threat_title_${String(threatType || '').toLowerCase()}`;
        return window.tOpt(key) || window.t('threat_title_generic');
    };

    // MITRE ATT&CK technique badge for the `attack` field of /api/security/threats
    Omnia.nav.renderAttackBadge = function(attack) {
        if (!attack || !attack.id) {
            return `<span class="us-fs-0_68rem us-c-fg-slate-400">${escapeHTML(window.t('attack_label'))}: ${escapeHTML(window.t('attack_no_technique'))}</span>`;
        }
        const techniqueKey = `attack_technique_${attack.id.toLowerCase().replace('.', '_')}`;
        // only a web link may become the href; anything else (javascript:, data:) is dropped
        const href = /^https?:\/\//i.test(String(attack.url || '')) ? attack.url : '#';
        const label = `${attack.id} · ${window.t(techniqueKey)} (${window.t(`attack_tactic_${attack.tactic}`)})`;
        return `<a href="${escapeHTML(href)}" target="_blank" rel="noopener noreferrer" title="${escapeHTML(window.t('attack_source_notice'))}" class="us-d-inline-block us-fs-0_68rem us-fw-700 us-c-fg-indigo-700 us-bg-bg-indigo-50 us-b-1px-solid-ln-indigo-200 us-p-1px-6px us-r-4px us-td-none">${escapeHTML(window.t('attack_label'))} ${escapeHTML(label)}</a>`;
    };

    // Notification Read / Resolved Management Helper
    window.getDismissedNotifications = function() {
        try {
            const stored = localStorage.getItem('omnia_dismissed_unreg_macs');
            return stored ? JSON.parse(stored) : [];
        } catch(e) {
            return [];
        }
    };

    window.dismissNotification = function(mac, ip) {
        if (!mac && !ip) return;
        const cleanMac = (mac || '').toUpperCase().trim();
        const cleanIp = (ip || '').trim();
        const dismissed = window.getDismissedNotifications();
        if (cleanMac && !dismissed.includes(cleanMac)) {
            dismissed.push(cleanMac);
            localStorage.setItem('omnia_dismissed_unreg_macs', JSON.stringify(dismissed));
        }

        // Also record the device as an exception on the server
        if (cleanMac || cleanIp) {
            Omnia.api.post('/api/it-assets/exceptions', {
                MAC_Address: cleanMac || null,
                IP_Address: cleanIp || null,
                Hostname: 'Dispositivo Archiviato',
                Motivo: window.t('nav.threats.authorized_dismissed_from_notification')
            }, { orNull: true }).catch(err => console.error("Could not register exception:", err));
        }

        const item = document.getElementById(`notif-item-${cleanMac.replace(/:/g, '')}`);
        if (item) {
            item.style.transition = 'all 0.3s ease';
            item.style.opacity = '0';
            item.style.transform = 'translateX(20px)';
            setTimeout(() => {
                item.remove();
                const listEl = document.getElementById('notifications-list-container');
                if (listEl && listEl.children.length === 0) {
                    listEl.innerHTML = `<div class="us-ta-center us-p-20px us-c-fg-slate-500">${window.t('nav.threats.all_notifications_resolved')}</div>`;
                }
            }, 300);
        }
        if (typeof window.showToast === 'function') {
            window.showToast(window.t('nav.threats.notification_marked_as_resolved'), 'info');
        }
        if (typeof window.updateNetworkNotifications === 'function') window.updateNetworkNotifications();
    };

    window.isolateThreatDevice = async function(ip, mac, threatId) {
        if (!window.canDo('admin')) { window.showToast(t('permission_denied_action'), 'error', 5000); return; }
        const confirmTitle = window.t('nav.threats.security_confirmation_isolate_device');
        const confirmMsg = window.t('nav.threats.confirm_isolate', { device: ip || mac });

        const confirmed = await window.showConfirmDialog({
            title: confirmTitle,
            message: confirmMsg,
            danger: true,
            confirmText: window.t('nav.threats.isolate'),
            cancelText: window.t('nav.threats.cancel')
        });
        if (!confirmed) return;

        try {
            let ok = true;
            const data = await Omnia.api.post('/api/security/threats/isolate', {
                ip: ip || '',
                mac: mac || '',
                reason: 'Azione di difesa eseguita da Centro Notifiche Omnia'
            }).catch(err => { ok = false; return Omnia.api.errorBody(err); });
            if (ok && data.success) {
                // `enforcement` says whether the traffic is really blocked (honest_quarantine.js)
                if (window.OmniaEnforcement) window.OmniaEnforcement.showIsolationResult(data, ip || mac);
                if (typeof window.updateNetworkNotifications === 'function') await window.updateNetworkNotifications();
                if (typeof window.handleNotificationBellClick === 'function') window.handleNotificationBellClick();
            } else {
                const err = data.detail || data.error || window.t('nav.threats.error_during_isolation');
                window.showToast(err, 'error');
            }
        } catch(e) {
            if (typeof window.showToast === 'function') {
                window.showToast(window.t('nav.threats.connection_error') + e.message, 'error');
            }
        }
    };

    window.unblockThreatDevice = async function(ip, mac) {
        if (!window.canDo('admin')) { window.showToast(t('permission_denied_action'), 'error', 5000); return; }
        try {
            const done = await Omnia.api.post('/api/security/threats/unblock',
                { ip: ip || null, mac: mac || null }).then(() => true, err => Omnia.api.errorBody(err) && false);
            if (done) {
                if (typeof window.showToast === 'function') {
                    window.showToast(window.t('nav.threats.isolation_removed_device_unblocked'), 'info');
                }
                if (typeof window.updateNetworkNotifications === 'function') await window.updateNetworkNotifications();
                if (typeof window.handleNotificationBellClick === 'function') window.handleNotificationBellClick();
            }
        } catch(e) {
            if (typeof window.showToast === 'function') window.showToast(e.message, 'error');
        }
    };

    window.whitelistAdminRootDevice = async function(ip, mac, hostname, threatId) {
        if (!window.canDo('admin')) { window.showToast(t('permission_denied_action'), 'error', 5000); return; }
        const confirmTitle = window.t('nav.threats.grant_software_root_permissions');
        const confirmMsg = window.t('nav.threats.confirm_root_exception', { device: hostname || ip || mac });
        const confirmed = await window.showConfirmDialog({
            title: confirmTitle,
            message: confirmMsg,
            variant: 'warning',
            confirmText: window.t('nav.threats.authorize'),
            cancelText: window.t('nav.threats.cancel')
        });
        if (!confirmed) return;

        try {
            await Omnia.api.post('/api/it-assets/exceptions', {
                MAC_Address: mac || null,
                IP_Address: ip || null,
                Hostname: hostname || 'Admin Pentest / Sniffer',
                Motivo: window.t('nav.threats.software_root_permission_security')
            }, { orNull: true });
            if (threatId) {
                await Omnia.api.post('/api/security/threats/dismiss', { threat_id: threatId }, { orNull: true });
            }
            if (typeof window.showToast === 'function') {
                window.showToast(window.t('nav.threats.device_authorized_as_root'), 'success');
            }
            if (typeof window.updateNetworkNotifications === 'function') await window.updateNetworkNotifications();
            if (typeof window.handleNotificationBellClick === 'function') window.handleNotificationBellClick();
        } catch(e) {
            window.showAlertDialog({ message: window.t('nav.threats.error') + e.message, variant: 'error' });
        }
    };

    getDismissedThreatIds = function() {
        try {
            return JSON.parse(localStorage.getItem('omnia_dismissed_threat_ids') || '[]');
        } catch(e) { return []; }
    };

    getDismissedThreatIps = function() {
        try {
            return JSON.parse(localStorage.getItem('omnia_dismissed_threat_ips') || '[]');
        } catch(e) { return []; }
    };

    window.isThreatDismissed = function(threatId, sourceIp, sourceMac) {
        const ids = getDismissedThreatIds();
        const ips = getDismissedThreatIps();
        if (threatId != null && (ids.includes(Number(threatId)) || ids.includes(String(threatId)))) return true;
        const cleanIp = sourceIp ? String(sourceIp).trim() : '';
        if (cleanIp && ips.includes(cleanIp)) return true;
        const cleanMac = sourceMac ? String(sourceMac).trim().toUpperCase() : '';
        if (cleanMac) {
            const dismissedMacs = window.getDismissedNotifications();
            if (dismissedMacs.includes(cleanMac)) return true;
        }
        // Correlate from asset inventory if available
        if (cleanIp && !cleanMac && Array.isArray(window.__inventoryAssets)) {
            const dev = window.__inventoryAssets.find(a => (a.ip || a.IP_Address || '').trim() === cleanIp);
            if (dev && dev.mac && window.getDismissedNotifications().includes(String(dev.mac).toUpperCase())) return true;
        }
        return false;
    };

    window.dismissThreat = async function(threatId, ip, mac) {
        try {
            if (threatId) {
                const ids = getDismissedThreatIds();
                if (!ids.includes(Number(threatId))) {
                    ids.push(Number(threatId));
                    localStorage.setItem('omnia_dismissed_threat_ids', JSON.stringify(ids));
                }
            }
            if (ip) {
                const ips = getDismissedThreatIps();
                const cleanIp = String(ip).trim();
                if (cleanIp && !ips.includes(cleanIp)) {
                    ips.push(cleanIp);
                    localStorage.setItem('omnia_dismissed_threat_ips', JSON.stringify(ips));
                }
            }
            if (mac) {
                const dismissedMacs = window.getDismissedNotifications();
                const cleanMac = String(mac).trim().toUpperCase();
                if (cleanMac && !dismissedMacs.includes(cleanMac)) {
                    dismissedMacs.push(cleanMac);
                    localStorage.setItem('omnia_dismissed_unreg_macs', JSON.stringify(dismissedMacs));
                }
            }
            await Omnia.api.post('/api/security/threats/dismiss',
                { threat_id: threatId, source_ip: ip, source_mac: mac }, { orNull: true });
            if (typeof window.updateNetworkNotifications === 'function') await window.updateNetworkNotifications();
            if (typeof window.handleNotificationBellClick === 'function') window.handleNotificationBellClick();
        } catch(e) {}
    };

    window.dismissAllNotifications = async function() {
        try {
            // 1. Archive every active / isolated threat
            await Omnia.api.post('/api/security/threats/dismiss-all', undefined, { orNull: true });
            const ids = getDismissedThreatIds();
            const ips = getDismissedThreatIps();
            if (Array.isArray(Omnia.nav.securityThreats)) {
                Omnia.nav.securityThreats.forEach(t => {
                    if (t.id && !ids.includes(Number(t.id))) ids.push(Number(t.id));
                    if (t.source_ip && !ips.includes(String(t.source_ip).trim())) ips.push(String(t.source_ip).trim());
                });
                localStorage.setItem('omnia_dismissed_threat_ids', JSON.stringify(ids));
                localStorage.setItem('omnia_dismissed_threat_ips', JSON.stringify(ips));
            }
            Omnia.nav.securityThreats = [];
        } catch(e) {}

        try {
            // 2. Archive every unregistered device
            const data = await Omnia.api.get('/api/it-assets/unregistered-devices');
            const devices = data.devices || [];
            const dismissed = window.getDismissedNotifications();
            devices.forEach(d => {
                if (d.mac && !dismissed.includes(d.mac)) dismissed.push(d.mac);
            });
            localStorage.setItem('omnia_dismissed_unreg_macs', JSON.stringify(dismissed));
        } catch(e) {}

        window.disconnectionAlerts = [];
        if (typeof window.updateNetworkNotifications === 'function') await window.updateNetworkNotifications();
        const overlay = document.getElementById('modal-overlay');
        if (overlay) overlay.style.display = 'none';
        if (typeof renderScannerLANView === 'function' && window.currentActiveView === 'scanner-lan') {
            renderScannerLANView();
        }
        if (typeof window.showToast === 'function') {
            window.showToast(window.t('nav.threats.all_notifications_marked_as'), 'success');
        }
    };

})(window);
