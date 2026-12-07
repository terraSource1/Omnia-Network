// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Network - Tab "Threats and metrics" of the network infrastructure view
// Only data Omnia has, from existing routes: the devices of the graph (fleet_infra_data.js: open
// services seen by the service check and the last LAN scan, active alerts per address), the active
// threats (GET /api/security/threats) and the known vulnerabilities per checked asset
// (GET /api/vuln/assets). "Not measured" only where Omnia really has no data.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)
(function(window) {
    'use strict';

    const esc = (value) => escapeHTML(value);
    const MAX_VULN_ROWS = 50;
    const KIND_KEYS = { agent: 'vuln.kind.agent', snmp: 'vuln.kind.snmp', iot: 'vuln.kind.iot', biomed: 'vuln.kind.biomed', ot: 'vuln.kind.ot', ssh: 'vuln.kind.ssh' };
    const TYPE_KEYS = {
        firewall: 'infra.type.gateway', switch: 'infra.type.switch', ap: 'infra.type.ap', server: 'infra.type.server',
        printer: 'infra.type.printer', mobile: 'infra.type.mobile', iot: 'infra.type.iot', endpoint: 'infra.type.endpoint'
    };

    // { assets, listsDownloaded } of /api/vuln/assets; null while not loaded or unavailable
    let vulnData = null;
    // below Admin the vulnerabilities are not asked for (the server refuses them): the card says why
    let vulnReserved = false;

    function loadVulnAssets() {
        vulnReserved = !(typeof window.canDo === 'function' && window.canDo('admin'));
        if (vulnReserved) {
            vulnData = null;
            return Promise.resolve();
        }
        return Omnia.api.get('/api/vuln/assets', { orNull: true }).then(data => {
            vulnData = data && Array.isArray(data.assets)
                ? { assets: data.assets, listsDownloaded: data.lists_downloaded === true }
                : null;
        }).catch(err => {
            vulnData = null;
            console.warn('[OmniaInfraMetrics] Vulnerability list could not be loaded:', err);
        });
    }

    // A checked asset belongs to a device when its name is the device's name or address
    function vulnFor(node, assets) {
        const keys = [node.hostname, node.ip].map(v => String(v || '').trim().toLowerCase()).filter(Boolean);
        const matches = assets.filter(a => keys.includes(String(a.name || '').trim().toLowerCase()));
        if (!matches.length) return null;
        return matches.reduce((sum, a) => ({
            findings: sum.findings + (Number(a.findings) || 0),
            critical: sum.critical + (Number(a.critical) || 0),
            kev: sum.kev + (Number(a.kev) || 0)
        }), { findings: 0, critical: 0, kev: 0 });
    }

    function card(title, value, detail, tone) {
        return `
                    <div class="infra-metric-card infra-metric-${escapeHTML(tone || 'neutral')}">
                        <span class="infra-metric-title">${esc(title)}</span>
                        <span class="infra-metric-value">${esc(value)}</span>
                        ${detail ? `<span class="infra-metric-detail">${esc(detail)}</span>` : ''}
                    </div>`;
    }

    function summaryCards(nodes, threats) {
        const registered = nodes.filter(n => n.dbId !== null && n.dbId !== undefined).length;
        const scanOnly = nodes.length - registered;
        const offline = nodes.filter(n => n.connection === 'offline').length;

        const devices = card(t('infra.metrics.devices'), String(registered),
            t('infra.metrics.devices_detail', { scan_only: scanOnly, offline: offline }), 'neutral');

        let alerts;
        if (!threats) {
            alerts = card(t('infra.metrics.alerts'), t('infra.drawer.not_measured'), t('infra.metrics.alerts_unavailable'), 'neutral');
        } else {
            const list = Array.isArray(threats.threats) ? threats.threats : [];
            const total = Number(threats.total_active) || list.length;
            const critical = list.filter(x => String(x.severity || '').toUpperCase() === 'CRITICAL').length;
            alerts = card(t('infra.metrics.alerts'), String(total),
                t('infra.metrics.alerts_detail', { critical: critical }), total ? (critical ? 'danger' : 'warning') : 'ok');
        }

        let vulns;
        if (!vulnData) {
            vulns = card(t('infra.metrics.vulns'), t('infra.drawer.not_measured'), t(vulnReserved ? 'vuln.admin_only' : 'infra.metrics.vulns_unavailable'), 'neutral');
        } else if (!vulnData.listsDownloaded) {
            vulns = card(t('infra.metrics.vulns'), t('infra.drawer.not_measured'), t('infra.metrics.vulns_no_lists'), 'neutral');
        } else {
            const sum = (key) => vulnData.assets.reduce((total, a) => total + (Number(a[key]) || 0), 0);
            const findings = sum('findings');
            vulns = card(t('infra.metrics.vulns'), String(findings),
                t('infra.metrics.vulns_detail', { assets: vulnData.assets.length, critical: sum('critical'), kev: sum('kev') }),
                findings ? (sum('critical') || sum('kev') ? 'danger' : 'warning') : 'ok');
        }

        return `<div class="infra-metric-grid">${[devices, alerts, vulns].join('')}</div>`;
    }

    function connectionCell(node) {
        if (node.connection === 'online') return `<span class="tech-badge success">${esc(t('infra.drawer.online'))}</span>`;
        if (node.connection === 'offline') return `<span class="tech-badge warning">${esc(t('infra.drawer.offline'))}</span>`;
        return `<span class="infra-muted">${esc(t('infra.drawer.not_measured'))}</span>`;
    }

    function alertsCell(node) {
        if (node.activeAlerts === null || node.activeAlerts === undefined) return `<span class="infra-muted">${esc(t('infra.drawer.not_measured'))}</span>`;
        if (!node.activeAlerts) return '0';
        return `<span class="tech-badge ${node.criticalAlerts ? 'danger' : 'warning'}">${esc(t('infra.drawer.alerts_count', { count: node.activeAlerts, critical: node.criticalAlerts || 0 }))}</span>`;
    }

    function cveCell(node) {
        if (!vulnData || !vulnData.listsDownloaded) return `<span class="infra-muted">${esc(t('infra.drawer.not_measured'))}</span>`;
        const match = vulnFor(node, vulnData.assets);
        if (!match) return `<span class="infra-muted">${esc(t('infra.metrics.cve_not_checked'))}</span>`;
        const text = t('infra.metrics.cve_counts', { findings: match.findings, critical: match.critical, kev: match.kev });
        return match.findings ? `<span class="tech-badge ${match.critical || match.kev ? 'danger' : 'warning'}">${esc(text)}</span>` : esc(text);
    }

    function servicesCell(node) {
        const services = Array.isArray(node.services) ? node.services : [];
        if (!services.length) return `<span class="infra-muted">${esc(t('infra.drawer.not_measured'))}</span>`;
        return services.map(s => `<code>${esc(s)}</code>`).join(' ');
    }

    // Devices with alerts first, then offline ones, then by name
    function sortedNodes(nodes) {
        return nodes.slice().sort((a, b) =>
            (Number(b.activeAlerts) || 0) - (Number(a.activeAlerts) || 0)
            || (a.connection === 'offline' ? 0 : 1) - (b.connection === 'offline' ? 0 : 1)
            || String(a.hostname || '').localeCompare(String(b.hostname || '')));
    }

    function deviceTable(nodes) {
        if (!nodes.length) return `<p class="infra-muted">${esc(t('riordino_d.infra_no_data'))}</p>`;
        const rows = sortedNodes(nodes).map(n => `
                        <tr>
                            <td><strong>${esc(n.hostname || n.ip || '')}</strong><div class="infra-muted">${esc(n.ip || '')}${n.mac ? ' · ' + esc(n.mac) : ''}</div></td>
                            <td>${esc(t(TYPE_KEYS[n.type] || TYPE_KEYS.endpoint))}${n.zone ? `<div class="infra-muted">${esc(n.zone)}</div>` : ''}</td>
                            <td>${connectionCell(n)}</td>
                            <td>${servicesCell(n)}</td>
                            <td>${alertsCell(n)}</td>
                            <td>${cveCell(n)}</td>
                        </tr>`).join('');
        return `
                <div class="infra-table-wrap">
                    <table class="infra-metrics-table">
                        <thead><tr>
                            <th>${esc(t('infra.metrics.col_device'))}</th>
                            <th>${esc(t('infra.metrics.col_type'))}</th>
                            <th>${esc(t('infra.metrics.col_connection'))}</th>
                            <th>${esc(t('infra.metrics.col_services'))}</th>
                            <th>${esc(t('infra.metrics.col_alerts'))}</th>
                            <th>${esc(t('infra.metrics.col_cves'))}</th>
                        </tr></thead>
                        <tbody>${rows}</tbody>
                    </table>
                </div>
                <p class="infra-metrics-note">${esc(t('infra.metrics.table_note'))}</p>`;
    }

    function vulnTable() {
        if (!vulnData || !vulnData.listsDownloaded || !vulnData.assets.length) return '';
        const rows = vulnData.assets.slice(0, MAX_VULN_ROWS).map(a => `
                        <tr>
                            <td>${esc(a.name || '')}</td>
                            <td>${esc(t(KIND_KEYS[a.kind] || 'vuln.kind.agent'))}</td>
                            <td>${esc(Number(a.findings) || 0)}</td>
                            <td>${esc(Number(a.critical) || 0)}</td>
                            <td>${esc(Number(a.kev) || 0)}</td>
                        </tr>`).join('');
        const more = vulnData.assets.length > MAX_VULN_ROWS
            ? `<p class="infra-metrics-note">${esc(t('infra.metrics.vulns_more', { shown: MAX_VULN_ROWS, total: vulnData.assets.length }))}</p>` : '';
        const args = esc(JSON.stringify(['vulnerabilita', t('vuln.title')]));
        return `
                <div class="infra-metric-panel">
                    <div class="infra-metric-panel-head">
                        <span class="infra-metric-title">${esc(t('infra.metrics.vuln_assets_title'))}</span>
                        <button type="button" class="panel-btn" data-on-click="loadView" data-args="${args}">${esc(t('infra.metrics.open_vulns'))}</button>
                    </div>
                    <div class="infra-table-wrap">
                        <table class="infra-metrics-table">
                            <thead><tr>
                                <th>${esc(t('vuln.col.asset'))}</th>
                                <th>${esc(t('vuln.col.kind'))}</th>
                                <th>${esc(t('vuln.col.findings'))}</th>
                                <th>${esc(t('vuln.col.critical'))}</th>
                                <th>${esc(t('vuln.col.kev'))}</th>
                            </tr></thead>
                            <tbody>${rows}</tbody>
                        </table>
                    </div>
                    ${more}
                </div>`;
    }

    function trafficNote() {
        const args = esc(JSON.stringify(['traffico', t('flows.title')]));
        return `
                <div class="infra-metric-panel">
                    <div class="infra-metric-panel-head">
                        <span class="infra-metric-title">${esc(t('infra.metrics.traffic_title'))}</span>
                        <button type="button" class="panel-btn" data-on-click="loadView" data-args="${args}">${esc(t('infra.metrics.open_traffic'))}</button>
                    </div>
                    <p class="infra-muted">${esc(t('riordino_d.infra_traffic_not_measured'))}</p>
                </div>`;
    }

    function drawInfraMetrics(container, graph, threats, loading) {
        const nodes = (graph && graph.nodes) || [];
        container.innerHTML = `
            <div class="infra-metrics">
                ${loading ? `<p class="infra-muted" role="status">${esc(t('loading'))}</p>` : ''}
                ${summaryCards(nodes, threats)}
                <div class="infra-metric-panel">
                    <div class="infra-metric-panel-head">
                        <span class="infra-metric-title">${esc(t('infra.metrics.devices_title'))}</span>
                    </div>
                    ${deviceTable(nodes)}
                </div>
                ${vulnTable()}
                ${trafficNote()}
            </div>
        `;
    }

    // Draws the tab at once with the data already loaded, then again with the server's answer
    function renderInfraMetricsView(container) {
        if (!container) return;
        const data = Omnia.fleet.infraData;
        drawInfraMetrics(container, data.getCurrentGraph(), data.getLastThreats(), true);
        Promise.all([data.fetchLiveNetworkData(), loadVulnAssets()]).then(([graph]) => {
            if (container.isConnected) drawInfraMetrics(container, graph, data.getLastThreats(), false);
        }).catch(err => {
            console.warn('[OmniaInfraMetrics] Live network data could not be loaded:', err);
            if (container.isConnected) drawInfraMetrics(container, data.getCurrentGraph(), data.getLastThreats(), false);
        });
    }

    Omnia.fleet.infraMetrics = {
        render: renderInfraMetricsView,
        vulnFor: vulnFor
    };
})(window);
