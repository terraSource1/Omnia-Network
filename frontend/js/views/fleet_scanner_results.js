// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - LAN Scanner: Latest Scan State, Device Table & Live Scan
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

// -------------------------------------------------------------
// Caricamento e rendering stato ultima scansione salvata
// -------------------------------------------------------------
Omnia.fleet.loadLatestScanState = async function() {
    const container = document.getElementById('scan-results-tbody-container');
    const statusText = document.getElementById('scan-status-text');
    if (!container) return;

    try {
        const res = await Omnia.api.get('/api/it-assets/scan-history/latest', { withStatus: true });
        if (!res.ok) throw new Error('HTTP ' + res.status);
        const data = res.data;

        if (data.found && data.scan) {
            const scan = data.scan;
            Omnia.fleet.lastScanDevices = scan.devices || [];
            Omnia.fleet.lastScanSubnet = scan.subnet || '';
            Omnia.fleet.lastScanId = scan.id;

            if (statusText) {
                const trLabel = scan.trigger_type === 'scheduled' ? t('scanner.results.automatica') : (scan.trigger_type === 'passive' ? t('scanner.results.passiva') : t('scanner.results.manuale'));
                statusText.innerHTML = `🕒 <strong>${escapeHTML(scan.timestamp)}</strong> • ${escapeHTML(t('scanner.results.hosts_count', { count: scan.total_discovered }))} (${trLabel})`;
            }

            const lastRunBadge = document.getElementById('scan-last-run-badge');
            if (lastRunBadge) {
                lastRunBadge.textContent = typeof Omnia.fleet.formatLastRunText === 'function' 
                    ? Omnia.fleet.formatLastRunText(scan.timestamp, (window.currentLang || 'de') === 'de') 
                    : scan.timestamp;
            }

            Omnia.fleet.renderDiscoveredDevicesTable(Omnia.fleet.lastScanDevices, container, scan);
        } else {
            if (statusText) statusText.innerText = t('scanner.results.pronto_per_la_scansione');
            container.innerHTML = `
                <div class="us-p-24px us-ta-center us-c-fg-slate-500">
                    <div class="us-fs-1_8rem us-mb-6px">📡</div>
                    <div class="us-fw-600 us-mb-4px">${t('scanner.results.nessuna_scansione_precedente_salvata')}</div>
                    <div class="us-fs-0_8rem us-c-fg-slate-400">${t('scanner.results.clicca_su_avvia_scansione')}</div>
                </div>
            `;
        }
    } catch (e) {
        console.error('Omnia.fleet.loadLatestScanState error:', e);
        if (container) {
            container.innerHTML = `<div class="us-p-16px us-c-fg-slate-500 us-fs-0_82rem">${t('scanner.results.pronto_per_la_prima')}</div>`;
        }
    }
};

// -------------------------------------------------------------
// Render unificato tabella dispositivi rilevati (Live o Storico)
// -------------------------------------------------------------
Omnia.fleet.renderDiscoveredDevicesTable = function(devices, container, scanMeta = null) {
    // the scan is a snapshot: "seen" at its time, the live state is the inventory monitor's
    const seenHint = t('scanner.results.seen_hint', { time: (scanMeta && scanMeta.timestamp) || '' });
    if (!container) return;
    devices = Array.isArray(devices) ? devices : [];

    if (devices.length === 0) {
        const message = scanMeta && scanMeta.subnet
            ? t('scanner.results.nessun_dispositivo_rilevato_subnet', { subnet: escapeHTML(scanMeta.subnet) })
            : t('scanner.results.nessun_dispositivo_rilevato');
        container.innerHTML = `<p class="us-p-20px us-c-fg-slate-500">${message}</p>`;
        return;
    }

    let metaBannerHtml = '';
    if (scanMeta && scanMeta.timestamp) {
        const trType = scanMeta.trigger_type || 'manual';
        const trBadge = trType === 'scheduled' ? `<span class="tech-badge us-bg-bg-blue-100 us-c-fg-blue-800">⏰ ${t('scanner.results.pianificata')}</span>` : `<span class="tech-badge us-bg-bg-slate-100 us-c-fg-slate-600">👤 ${t('scanner.results.manuale')}</span>`;
        metaBannerHtml = `
            <div class="us-d-flex us-jc-space-between us-ai-center us-bg-bg-slate-50 us-b-1px-solid-ln-slate-200 us-r-6px us-p-6px-12px us-mb-10px us-fs-0_78rem us-c-fg-slate-600">
                <div>🕒 ${t('scanner.results.snapshot_del')} <strong class="us-c-fg-slate-900">${escapeHTML(scanMeta.timestamp)}</strong> &nbsp;|&nbsp; ${t('scanner.results.subnet_label')} <code>${escapeHTML(scanMeta.subnet || 'Auto')}</code> &nbsp;|&nbsp; ${trBadge}</div>
                <div><strong class="us-c-fg-sky-600">${devices.length}</strong> ${t('scanner.results.dispositivi_rilevati')}</div>
            </div>
        `;
    }

    container.innerHTML = `
        ${metaBannerHtml}
        <div class="us-ox-auto us-ta-left">
            <table class="tech-table">
                <thead>
                    <tr>
                        <th class="us-w-80px">${t('scanner.results.status')}</th>
                        <th>${t('scanner.results.ip_mac_address')}</th>
                        <th>${t('scanner.results.hostname_vendor')}</th>
                        <th>${t('scanner.results.device_type_services')}</th>
                        <th>${t('scanner.results.inventory_status')}</th>
                        <th class="us-ta-right us-w-220px">${t('scanner.results.actions')}</th>
                    </tr>
                </thead>
                <tbody>
                    ${devices.map(d => {
                        const isRegistered = Boolean(d.is_registered);
                        const isHostServer = Boolean(d.is_host_server);
                        const isGateway = Boolean(d.is_default_gateway);
                        const isManualException = Boolean(d.is_manual_exception);
                        const canRegister = !isRegistered && !isManualException;
                        // a stored scan: a row sorted (in this session or before the scan) shows where it went
                        const sortedBadge = canRegister && Omnia.hardwareTriage ? Omnia.hardwareTriage.sortedBadge(d.mac, d.sorted_area) : '';

                        const rawType = d.suggested_type || 'Dispositivo';
                        const displayType = (typeof window.locDeviceType === 'function') 
                            ? window.locDeviceType(rawType) 
                            : (rawType === 'Terminale Fisso' ? t('scanner.results.fixed_terminal') : rawType);
                        const displayVendor = (typeof Omnia.fleet.locVendor === 'function')
                            ? Omnia.fleet.locVendor(d.vendor || t('scanner.results.standard_nic'))
                            : (d.vendor || t('scanner.results.standard_nic'));

                        const icon = (rawType.includes('Stampante') || displayType.includes('Drucker')) ? '🖨️' 
                            : (rawType.includes('Access') || displayType.includes('Access')) ? '📡' 
                            : (rawType.includes('Router') || displayType.includes('Router')) ? '🌐' 
                            : (rawType.includes('Rugged') || displayType.includes('Rugged') || displayType.includes('Stapler')) ? '🖥️' 
                            : (rawType.includes('Smartphone') || displayType.includes('Smartphone') || displayType.includes('Mobil')) ? '📱' 
                            : ((rawType.includes('PC') || displayType.includes('PC')) ? '💻' 
                            : (rawType.includes('Terminale') || displayType.includes('Terminal') ? '🖥️' : '📟'));

                        return `
                            <tr>
                                <td title="${escapeHTML(seenHint)}">
                                    <span class="tech-status-dot green"></span>
                                    <strong class="us-fs-0_74rem us-c-fg-green-600">${t('scanner.results.seen')}</strong>
                                </td>
                                <td>
                                    <strong class="us-c-fg-slate-900 us-fs-0_88rem">${escapeHTML(d.ip)}</strong>
                                    <div class="us-ff-font-mono us-fs-0_74rem us-c-fg-slate-500">${escapeHTML(d.mac)}</div>
                                </td>
                                <td>
                                    <div class="us-fw-600 us-fs-0_84rem">${escapeHTML(d.hostname || t('scanner.results.unresolved_host'))}</div>
                                    <div class="us-fs-0_72rem us-c-fg-slate-500">${escapeHTML(displayVendor)}</div>
                                </td>
                                <td>
                                    <div class="us-d-flex us-ai-center us-gap-4px us-fwr-wrap">
                                        <span class="tech-badge us-bg-bg-slate-100 us-c-fg-slate-700 us-fs-0_74rem us-fw-600">
                                            ${icon} ${escapeHTML(displayType)}
                                        </span>
                                        ${d.open_services && d.open_services.raw_printer_port_9100 ? `<span class="us-fs-0_68rem us-p-2px-5px us-r-4px us-fw-700 us-bg-bg-emerald-50 us-c-fg-emerald-700" title="${t('scanner.results.raw_9100_open_title')}">RAW 9100</span>` : ''}
                                        ${d.open_services && d.open_services.web_management_port_80 ? `<span class="us-fs-0_68rem us-p-2px-5px us-r-4px us-fw-700 us-bg-bg-blue-50 us-c-fg-blue-700" title="${t('scanner.results.http_80_open_title')}">HTTP 80</span>` : ''}
                                    </div>
                                    ${d.open_services && !d.open_services.raw_printer_port_9100 && !d.open_services.web_management_port_80 ? `<div class="scanner-row-note scanner-row-note-muted">${t('scanner.results.no_checked_port_open')}</div>` : ''}
                                </td>
                                <td>
                                    ${sortedBadge ? sortedBadge : isRegistered ? `
                                        <span class="tech-badge success">${t('scanner.results.registered_system')}</span>
                                    ` : isHostServer ? `
                                        <span class="tech-badge us-bg-bg-sky-100 us-c-fg-sky-700 us-b-1px-solid-ln-sky-200 us-fw-600" title="${t('scanner.results.local_omnia_server_interface')}">
                                            🛡️ ${t('scanner.results.omnia_host_protected')}
                                        </span>
                                    ` : isGateway ? `
                                        <span class="tech-badge us-bg-bg-violet-100 us-c-fg-violet-700 us-b-1px-solid-ln-violet-200 us-fw-600" title="${t('scanner.results.main_network_gateway_router')}">
                                            🌐 ${t('scanner.results.network_gateway_protected')}
                                        </span>
                                    ` : isManualException ? `
                                        <span class="tech-badge warning">${t('scanner.results.exception_list')}</span>
                                        ${d.exception_reason ? `<div class="scanner-row-note">${escapeHTML(typeof locExceptionReason === 'function' ? locExceptionReason(d.exception_reason) : d.exception_reason)}</div>` : ''}
                                    ` : `
                                        <span class="tech-badge danger">${t('scanner.results.new_hardware')}</span>
                                    `}
                                </td>
                                <td class="us-ta-right">
                                    ${sortedBadge ? '' : isRegistered ? `
                                        <span class="us-fs-0_76rem us-c-fg-green-600 us-fw-600">✅ ${t('scanner.results.already_inventoried')}</span>
                                        ${d.registered_name ? `<div class="scanner-row-note">${escapeHTML(d.registered_name)}</div>` : ''}
                                    ` : canRegister ? `
                                        <button class="btn btn-primary btn-sm" data-requires="management" data-on-click="Omnia.hardwareTriage.open" data-args="${escapeHTML(JSON.stringify([{ ip: d.ip || '', mac: d.mac || '', hostname: d.hostname || '', vendor: d.vendor || '' }]))}">
                                            ${t('scanner.results.register')}
                                        </button>
                                        ${!isHostServer && !isGateway ? `
                                            <button class="panel-btn hosp-icon-btn" data-requires="management" data-on-click="Omnia.hardwareTriage.open" data-args="${escapeHTML(JSON.stringify([{ ip: d.ip || '', mac: d.mac || '', hostname: d.hostname || '', vendor: d.vendor || '', area: 'biomed' }]))}" title="${t('hospital.assign.title')}" aria-label="${t('hospital.assign.title')}">
                                                ${Omnia.icons.get('activity', 14)}
                                            </button>
                                            ${Omnia.sectorSuggest ? Omnia.sectorSuggest.slotHtml(d.mac) : ''}
                                        ` : ''}
                                        ${!isHostServer && !isGateway ? `
                                            <button class="btn btn-sm" data-requires="admin" data-on-click="Omnia.fleet.exceptions.addFromRow" data-args="${escapeHTML(JSON.stringify([d.ip ?? '', d.mac ?? '', d.hostname ?? '']))}" title="${t('scanner.quick_exception.title')}">
                                                ${t('scanner.results.exception')}
                                            </button>
                                        ` : ''}
                                    ` : `
                                        <span class="us-fs-0_76rem us-c-fg-slate-500">${t('scanner.results.excluded')}</span>
                                        ${isManualException ? `
                                            <button class="panel-btn scanner-row-remove" data-requires="admin" data-on-click="Omnia.fleet.exceptions.removeForRow" data-args="${escapeHTML(JSON.stringify([d.ip ?? '', d.mac ?? '']))}">
                                                ${t('scanner.results.remove_exception')}
                                            </button>
                                        ` : ''}
                                    `}
                                </td>
                            </tr>
                        `;
                    }).join('')}
                </tbody>
            </table>
        </div>
    `;
    // what the classifier recognised: device type and department, next to the "New hardware" buttons
    if (Omnia.sectorSuggest) Omnia.sectorSuggest.fill(container);
};

// -------------------------------------------------------------
// Esecuzione Scansione Manuale Live
// -------------------------------------------------------------
window.runLANScanNow = async function() {
    const container = document.getElementById('scan-results-tbody-container');
    const statusText = document.getElementById('scan-status-text');
    const modeSelect = document.getElementById('lan-scan-mode-select');
    const mode = modeSelect ? modeSelect.value : 'standard';

    if (statusText) statusText.innerText = t('scanner.results.scanning_progress');
    if (container) {
        const loadingMsg = mode === 'passive'
            ? t('scanner.results.lettura_passiva_tabella_arp')
            : t('scanner.results.ping_sweep_gentile_e');
        container.innerHTML = `<div class="us-d-flex us-jc-center us-ai-center us-p-30px"><div class="loader"></div><span class="us-ml-10px">${loadingMsg}</span></div>`;
    }

    try {
        const res = await Omnia.api.post('/api/it-assets/scan-network', { mode: mode }, { withStatus: true });
        const data = res.data || {};
        // no network address could be found: say so instead of showing an empty scan of a guessed network
        if (data.status === 'error') {
            const key = data.code === 'network_not_detected' ? 'scanner.results.network_not_detected' : 'scanner.results.scan_refused';
            if (statusText) statusText.innerText = t(key);
            throw new Error(t(key));
        }
        const modeLabel = mode === 'passive' ? t('scanner.results.modo_passivo_arp') : t('scanner.results.scansione_gentile');
        if (statusText) statusText.innerText = t('scanner.results.completata_s_host_nuovi', { mode_label: modeLabel, elapsed_seconds: data.elapsed_seconds, total_discovered: data.total_discovered, new_count: data.new_count });

        const devices = data.devices || [];
        Omnia.fleet.lastScanDevices = devices;
        Omnia.fleet.lastScanSubnet = data.subnet;
        Omnia.fleet.lastScanId = data.scan_id || null;

        const scanTimestamp = data.timestamp || new Date().toISOString().replace('T', ' ').substring(0, 19);

        // Updates the "last scan" and "next scan" badges in the top box
        const lastRunBadge = document.getElementById('scan-last-run-badge');
        if (lastRunBadge) {
            lastRunBadge.textContent = typeof Omnia.fleet.formatLastRunText === 'function' 
                ? Omnia.fleet.formatLastRunText(scanTimestamp, (window.currentLang || 'de') === 'de') 
                : scanTimestamp;
        }
        const intervalSelect = document.getElementById('scan-interval-select');
        const autoToggle = document.getElementById('scan-auto-toggle');
        const nextRunBadge = document.getElementById('scan-next-run-badge');
        if (nextRunBadge && typeof Omnia.fleet.calcNextRunText === 'function') {
            const intVal = intervalSelect ? parseInt(intervalSelect.value, 10) : 30;
            const isAuto = autoToggle ? autoToggle.checked : true;
            nextRunBadge.textContent = Omnia.fleet.calcNextRunText(scanTimestamp, intVal, isAuto, (window.currentLang || 'de') === 'de');
        }

        const scanMeta = {
            timestamp: scanTimestamp,
            subnet: data.subnet,
            trigger_type: mode === 'passive' ? 'passive' : 'manual',
            id: data.scan_id
        };

        Omnia.fleet.renderDiscoveredDevicesTable(devices, container, scanMeta);

        if (typeof window.showToast === 'function') {
            const scanRef = data.scan_id ? `#${data.scan_id}` : '';
            window.showToast(t('scanner.results.scansione_registrata_nel_sistema', { scan_ref: scanRef, total_discovered: data.total_discovered }), 'success');
        }

        // Se la modale cronologia o export è aperta, aggiornala
        if (document.getElementById('scan-history-modal-body')) {
            window.openScanHistoryModal();
        }
    } catch (e) {
        if (container) container.innerHTML = `<div class="us-c-fg-red-600 us-p-14px">${t('scanner.results.errore_scansione', { error: escapeHTML(e.message) })}</div>`;
    }
};
