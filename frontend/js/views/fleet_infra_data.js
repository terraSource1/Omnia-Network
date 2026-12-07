// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Network - Graph of the network infrastructure view, built only from the server's data
// Nodes: the registered devices (GET /api/it-assets/devices) plus the hosts of the last LAN scan
// (GET /api/it-assets/scan-history/latest); every node is linked to the default gateway the scan
// saw. A node's `type` comes from Omnia's data (the device type recorded in the inventory, the
// scan's gateway and Omnia-host flags), never from its name or address. Active alerts per address
// come from GET /api/security/threats. Nothing is made up: a value Omnia does not have stays null.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)
(function(window) {
    'use strict';

    // The graph of the server's last answer. Empty until the first load: the view shows
    // "no data yet" instead of made-up nodes.
    let currentGraph = { nodes: [], links: [] };
    // The threat log of the last load (null when it could not be read)
    let lastThreats = null;
    // The newest active threats read per address (the route's largest page)
    const THREATS_URL = '/api/security/threats?limit=200';

    function copyGraph(graph) {
        return JSON.parse(JSON.stringify(graph));
    }

    // The /24 of a node's own address; '' when the address is not IPv4
    function subnetOf(ip) {
        const parts = String(ip || '').split('.');
        return parts.length === 4 ? `${parts[0]}.${parts[1]}.${parts[2]}.0/24` : '';
    }

    // The device type recorded by Omnia (inventory type, scanner category, in any of the
    // languages these values were stored in) -> the kind of node drawn
    const TYPE_RULES = [
        ['firewall', /router|gateway|firewall/],
        ['ap', /access ?point|wlan|wi-?fi/],
        ['switch', /switch/],
        ['server', /server|\bnas\b/],
        ['printer', /stampante|drucker|printer|imprimante|impresora/],
        ['mobile', /smartphone|tablet|mobil|rugged|handscanner|barcode/],
        ['iot', /\bsps\b|\bplc\b|\biot\b|sensor|camera|kamera|telecamera|automati/]
    ];

    function typeFromRecorded(recorded) {
        const text = String(recorded || '').toLowerCase();
        const rule = TYPE_RULES.find(([, pattern]) => pattern.test(text));
        return rule ? rule[0] : 'endpoint';
    }

    // Open services Omnia really saw: the inventory's service port check and the last scan
    function servicesOf(device, scanned) {
        const services = [];
        if (device && device.Porta_Servizio_Stato === 'Aktiv') {
            services.push(String(device.Dettaglio_Servizio || '').trim() || t('infra.drawer.service_port'));
        }
        const open = scanned && scanned.open_services ? scanned.open_services : {};
        if (open.raw_printer_port_9100) services.push('9100/tcp');
        if (open.web_management_port_80) services.push('80/tcp');
        return services;
    }

    function portsOf(scanned) {
        const open = scanned && scanned.open_services ? scanned.open_services : {};
        return [open.raw_printer_port_9100 ? 9100 : null, open.web_management_port_80 ? 80 : null].filter(Boolean);
    }

    // Active alerts per address: { ip: { total, critical } }; null when the log could not be read
    function alertsByIp(threatData) {
        if (!threatData || !Array.isArray(threatData.threats)) return null;
        const byIp = {};
        threatData.threats.forEach(threat => {
            const ip = String(threat.source_ip || '').trim();
            if (!ip) return;
            const entry = byIp[ip] || (byIp[ip] = { total: 0, critical: 0 });
            entry.total += 1;
            if (String(threat.severity || '').toUpperCase() === 'CRITICAL') entry.critical += 1;
        });
        return byIp;
    }

    function statusOf(connection, alerts) {
        if (alerts && alerts.critical > 0) return 'critical';
        if ((alerts && alerts.total > 0) || connection === 'offline') return 'warning';
        return 'safe';
    }

    function connectionOf(state) {
        if (state === 'Connesso') return 'online';
        if (state === 'Disconnesso') return 'offline';
        return 'unknown';
    }

    function node(fields, alerts) {
        const nodeAlerts = alerts ? (alerts[fields.ip] || { total: 0, critical: 0 }) : null;
        return Object.assign(fields, {
            subnet: subnetOf(fields.ip),
            activeAlerts: nodeAlerts ? nodeAlerts.total : null,
            criticalAlerts: nodeAlerts ? nodeAlerts.critical : null,
            status: statusOf(fields.connection, nodeAlerts),
            level: fields.type === 'firewall' ? 1 : 2,
            isCrownJewel: fields.type === 'firewall' || fields.type === 'server'
        });
    }

    // Builds the graph from the API answers (devices, last scan hosts, active threats)
    function buildRealGraphFromApi(devicesList, scanDevices = [], threatData = null) {
        const nodes = [];
        const links = [];
        const seenIps = new Set();
        const alerts = alertsByIp(threatData);
        const scanned = {};
        (scanDevices || []).forEach(sd => {
            const ip = sd && (sd.ip_address || sd.ip);
            if (ip) scanned[ip] = sd;
        });
        // The default gateway the last LAN scan saw, if any
        const scanGw = (scanDevices || []).find(sd => sd && sd.is_default_gateway);
        const gatewayIp = scanGw ? (scanGw.ip_address || scanGw.ip || '') : '';

        // 1. Registered devices
        (devicesList || []).forEach(d => {
            const ip = d.IP_Address || d.ip || '';
            const seen = scanned[ip];
            let type = typeFromRecorded(d.Tipo_Dispositivo);
            if (ip && ip === gatewayIp) type = 'firewall';
            else if (seen && seen.is_host_server && type === 'endpoint') type = 'server';
            if (ip) seenIps.add(ip);
            nodes.push(node({
                id: `dev-${d.ID || ip.replace(/\./g, '-')}`,
                dbId: d.ID || null,
                hostname: d.Nome || ip,
                ip: ip,
                mac: d.MAC_Address || '',
                type: type,
                typeLabel: d.Tipo_Dispositivo || '',
                zone: d.Reparto || '',
                connection: connectionOf(d.Stato_Connessione),
                latencyMs: d.Stato_Connessione === 'Connesso' && Number(d.Latenza_ms) > 0 ? Number(d.Latenza_ms) : null,
                services: servicesOf(d, seen),
                ports: portsOf(seen)
            }, alerts));
        });

        // 2. Hosts of the last scan that are in no inventory row
        (scanDevices || []).forEach(sd => {
            const ip = sd.ip_address || sd.ip || '';
            if (!ip || seenIps.has(ip)) return;
            seenIps.add(ip);
            let type = typeFromRecorded(sd.registered_type || sd.suggested_type);
            if (sd.is_default_gateway) type = 'firewall';
            else if (sd.is_host_server) type = 'server';
            nodes.push(node({
                id: `scan-${ip.replace(/\./g, '-')}`,
                dbId: null,
                hostname: sd.hostname || ip,
                ip: ip,
                mac: sd.mac_address || sd.mac || '',
                type: type,
                typeLabel: sd.vendor || '',
                zone: '',
                connection: sd.status === 'Online' ? 'online' : 'unknown',
                latencyMs: null,
                services: servicesOf(null, sd),
                ports: portsOf(sd)
            }, alerts));
        });

        // 3. Every node is linked to the gateway (the first node when the scan saw none)
        const hub = nodes.find(n => n.type === 'firewall' && n.ip === gatewayIp) || nodes.find(n => n.type === 'firewall') || nodes[0];
        nodes.forEach(n => {
            if (hub && n.id !== hub.id) links.push({ source: hub.id, target: n.id });
        });

        return { nodes, links };
    }

    // Loads the graph from the server; the threat log is optional (null when it cannot be read)
    async function fetchLiveNetworkData() {
        let graph = { nodes: [], links: [] };
        let threats = null;
        try {
            const [devRes, scanRes, threatRes] = await Promise.all([
                Omnia.api.get('/api/it-assets/devices', { orNull: true }).catch(() => null),
                Omnia.api.get('/api/it-assets/scan-history/latest', { orNull: true }).catch(() => null),
                Omnia.api.get(THREATS_URL, { orNull: true }).catch(() => null)
            ]);

            const devices = devRes && devRes.devices ? devRes.devices : [];
            const scanDevices = scanRes && scanRes.scan && scanRes.scan.devices ? scanRes.scan.devices : [];
            threats = threatRes || null;

            if (devices.length > 0 || scanDevices.length > 0) {
                graph = buildRealGraphFromApi(devices, scanDevices, threats);
            }
        } catch (err) {
            console.warn('[OmniaInfraData] Live API fetch failed, showing no nodes:', err);
        }
        currentGraph = graph;
        lastThreats = threats;
        return copyGraph(graph);
    }

    // The last graph loaded from the server (a copy)
    function getCurrentGraph() {
        return copyGraph(currentGraph);
    }

    Omnia.fleet.infraData = {
        buildRealGraphFromApi,
        fetchLiveNetworkData,
        getCurrentGraph,
        typeFromRecorded,
        getLastThreats: () => lastThreats
    };
})(window);
