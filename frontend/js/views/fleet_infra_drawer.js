// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Network - Side panel of a device in the 3D infrastructure view
// Shows only what Omnia knows about the device. The two actions call real routes:
// "Check ports and services" opens the local port check (POST /api/security/local-audit) and
// "Isolate" calls POST /api/security/threats/isolate, whose answer says whether the firewall
// really blocks the traffic (honest_quarantine.js). Both are Admin routes.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)
(function(window) {
    'use strict';

    const TYPE_KEYS = {
        firewall: 'infra.type.gateway',
        switch: 'infra.type.switch',
        ap: 'infra.type.ap',
        server: 'infra.type.server',
        printer: 'infra.type.printer',
        mobile: 'infra.type.mobile',
        iot: 'infra.type.iot',
        endpoint: 'infra.type.endpoint'
    };

    function renderDrawer(container) {
        if (!container) return;

        let drawer = document.getElementById('infra-node-drawer');
        if (!drawer) {
            drawer = document.createElement('div');
            drawer.className = 'infra-node-drawer';
            drawer.id = 'infra-node-drawer';
            container.appendChild(drawer);
        }

        drawer.innerHTML = `
            <div class="infra-drawer-header">
                <div>
                    <div class="infra-drawer-kicker">${escapeHTML(t('infra.drawer.kicker'))}</div>
                    <h3 class="infra-drawer-title" id="infra-drawer-title"></h3>
                </div>
                <button type="button" class="infra-drawer-close" data-on-click="OmniaInfraDrawer.closeDrawer" aria-label="${escapeHTML(t('infra.drawer.close'))}">✕</button>
            </div>
            <div class="infra-drawer-body" id="infra-drawer-content"></div>
        `;
    }

    function row(labelKey, value) {
        const shown = value === null || value === undefined || value === '' ? '—' : String(value);
        return `
                    <div class="infra-drawer-row">
                        <span class="infra-drawer-label">${escapeHTML(t(labelKey))}</span>
                        <span class="infra-drawer-value">${escapeHTML(shown)}</span>
                    </div>`;
    }

    function connectionText(node) {
        if (node.connection === 'online') return t('infra.drawer.online');
        if (node.connection === 'offline') return t('infra.drawer.offline');
        return t('infra.drawer.not_measured');
    }

    function alertsText(node) {
        if (node.activeAlerts === null || node.activeAlerts === undefined) return t('infra.drawer.not_measured');
        return node.activeAlerts ? t('infra.drawer.alerts_count', { count: node.activeAlerts, critical: node.criticalAlerts || 0 }) : t('infra.drawer.no_alerts');
    }

    function servicesText(node) {
        const services = Array.isArray(node.services) ? node.services : [];
        return services.length ? services.join(', ') : t('infra.drawer.not_measured');
    }

    function actionsHtml(node) {
        const isAdmin = typeof window.canDo === 'function' && window.canDo('admin');
        if (!node.ip) return '';
        if (!isAdmin) return `<p class="infra-drawer-note">${escapeHTML(t('infra.drawer.admin_only'))}</p>`;
        return `
                <div class="infra-drawer-actions">
                    <div class="infra-drawer-section-title">${escapeHTML(t('infra.drawer.actions_title'))}</div>
                    <button type="button" class="infra-drawer-action" data-on-click="OmniaInfraDrawer.scanCurrent">
                        <span>
                            <span class="infra-drawer-action-title">${escapeHTML(t('infra.context.scan_ports'))}</span>
                            <small>${escapeHTML(t('infra.drawer.scan_desc'))}</small>
                        </span>
                    </button>
                    <button type="button" class="infra-drawer-action danger" data-on-click="OmniaInfraDrawer.isolateCurrent">
                        <span>
                            <span class="infra-drawer-action-title">${escapeHTML(t('infra.context.isolate'))}</span>
                            <small>${escapeHTML(t('infra.drawer.isolate_desc'))}</small>
                        </span>
                    </button>
                </div>`;
    }

    const Drawer = {
        currentNode: null,
        renderDrawer: renderDrawer,

        openDrawer(node) {
            this.currentNode = node;
            const drawer = document.getElementById('infra-node-drawer');
            const title = document.getElementById('infra-drawer-title');
            const content = document.getElementById('infra-drawer-content');
            if (!drawer || !content) return;

            if (title) title.textContent = node.hostname || node.ip || '';

            const latency = node.latencyMs !== null && node.latencyMs !== undefined ? `${node.latencyMs} ms` : t('infra.drawer.not_measured');
            const rowsHtml = [
                ['infra.drawer.ip', node.ip],
                ['infra.drawer.mac', node.mac],
                ['infra.drawer.type', t(TYPE_KEYS[node.type] || TYPE_KEYS.endpoint)],
                ['infra.drawer.recorded_type', node.typeLabel],
                ['infra.drawer.department', node.zone],
                ['infra.drawer.subnet', node.subnet],
                ['infra.drawer.connection', connectionText(node)],
                ['infra.drawer.latency', latency],
                ['infra.drawer.services', servicesText(node)],
                ['infra.drawer.alerts', alertsText(node)]
            ].map(([key, value]) => row(key, value)).join('');
            const status = Omnia.fleet.infraNodes3d.statusOf(node);
            const statusClass = status === 'critical' ? 'danger' : (status === 'warning' ? 'warning' : 'success');

            content.innerHTML = `
                <div class="infra-drawer-card">
                    ${rowsHtml}
                    <div class="infra-drawer-row">
                        <span class="infra-drawer-label">${escapeHTML(t('infra.drawer.status'))}</span>
                        <span class="tech-badge ${escapeHTML(statusClass)}">${escapeHTML(t('infra.legend.' + status))}</span>
                    </div>
                </div>
                ${actionsHtml(node)}
            `;

            drawer.classList.add('open');
        },

        closeDrawer() {
            const drawer = document.getElementById('infra-node-drawer');
            if (drawer) drawer.classList.remove('open');
        },

        scanCurrent() {
            if (this.currentNode) this.scanPorts(this.currentNode);
        },

        isolateCurrent() {
            if (this.currentNode) this.isolate(this.currentNode);
        },

        // The local port and service check of this IP (the same window as the IP context menu)
        scanPorts(node) {
            if (!node || !node.ip) return;
            if (typeof window.openLocalSecurityModal === 'function') window.openLocalSecurityModal(node.ip);
        },

        // The real isolation route; the answer says whether the traffic is blocked or only recorded
        async isolate(node) {
            if (!node || (!node.ip && !node.mac)) return;
            if (!window.canDo('admin')) { window.showToast(t('permission_denied_action'), 'error', 5000); return; }
            const device = node.hostname || node.ip;
            const message = t('nav.threats.confirm_isolate', { device: device });
            const confirmed = await window.showConfirmDialog({
                title: t('nav.threats.security_confirmation_isolate_device'),
                message: message,
                danger: true,
                confirmText: t('nav.threats.isolate'),
                cancelText: t('nav.threats.cancel')
            });
            if (!confirmed) return;
            let ok = true;
            const data = await Omnia.api.post('/api/security/threats/isolate', {
                ip: node.ip || '',
                mac: node.mac || '',
                reason: 'Isolated from the network infrastructure view'
            }).catch(err => { ok = false; return Omnia.api.errorBody(err); });
            if (ok && data && data.success) {
                if (window.OmniaEnforcement) window.OmniaEnforcement.showIsolationResult(data, device);
                this.closeDrawer();
            } else {
                const error = (data && (data.detail || data.error)) || t('nav.threats.error_during_isolation');
                window.showToast(error, 'error');
            }
        }
    };

    window.OmniaInfraDrawer = Drawer;
})(window);
