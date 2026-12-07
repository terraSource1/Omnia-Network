// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - LAN Scanner View & Scan Trigger Engine
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

// AREA 2: SCANNER LAN / LAN-SCANNER
// =========================================================================

// The fixed reasons older versions stored in German, and the server's own text for an empty one
const STORED_EXCEPTION_REASONS = {
    'Device manually excluded from monitoring': 'scanner.view.device_excluded_from_monitoring',
    'IT-Management & Monitoring Probe (PRTG, Zabbix, Omnia)': 'scanner.exceptions.reason_monitoring_probe',
    'Offizielles Pentesting & Schwachstellen-Scanner': 'scanner.exceptions.reason_pentest',
    'Techniker-Wartungsnotebook (Temporärer Zugriff)': 'scanner.exceptions.reason_technician_laptop',
    'Backup-Server & Replikations-Agent': 'scanner.exceptions.reason_backup_server',
};

function locExceptionReason(motivo) {
    if (!motivo) return t('scanner.view.device_excluded_from_monitoring');
    const s = String(motivo);
    if (Object.prototype.hasOwnProperty.call(STORED_EXCEPTION_REASONS, s.trim())) return t(STORED_EXCEPTION_REASONS[s.trim()]);
    if (s.includes('Software-Root') || s.includes('Sicherheits-Audit') || s.includes('Sniffing')) {
        return t('scanner.view.software_root_authorization_security');
    }
    return motivo;
}

async function renderScannerLANView(content) {
    content = content || getAppContentArea();
    if (!content) return;
    content.innerHTML = `<div class="us-d-flex us-jc-center us-ai-center us-p-60px"><div class="loader"></div><span class="us-ml-12px">${t('scanner.view.caricamento_modulo_scanner_lan')}</span></div>`;

    try {
        const [configRes, excRes, unregRes] = await Promise.all([
            Omnia.api.get('/api/it-assets/scan-config', { withStatus: true }),
            Omnia.api.get('/api/it-assets/exceptions', { withStatus: true }),
            Omnia.api.get('/api/it-assets/unregistered-devices', { withStatus: true })
        ]);
        // a Local user's scope does not reach the scanner: say so instead of showing made-up values
        if (configRes.status === 403 && configRes.data && configRes.data.detail === 'scope_not_allowed') {
            content.innerHTML = `<div class="workspace-panel us-p-24px us-ta-center us-c-fg-slate-500">🔒 ${escapeHTML(t('scanner.view.scope_not_allowed'))}</div>`;
            return;
        }
        const config = configRes.ok ? configRes.data : { auto_enabled: false, interval_minutes: 30 };
        const excData = excRes.ok ? excRes.data : [];
        const exceptions = Array.isArray(excData) ? excData : (excData.exceptions || []);
        // the scan rows find their exception here (Remove exception, fleet_scanner_exceptions.js)
        Omnia.fleet.lastExceptions = exceptions;
        const unregData = unregRes.ok ? unregRes.data : { devices: [], count: 0 };
        const unregDevices = unregData.devices || [];
        Omnia.fleet.lastUnregDevices = unregDevices;
        const dismissed = typeof window.getDismissedNotifications === 'function' ? window.getDismissedNotifications() : [];
        const activeUnregDevices = unregDevices.filter(d => !dismissed.includes(d.mac));
        // IT Manager and Administrator: the same admin level the server asks for scan-config
        const isScanAdmin = typeof window.canDo === 'function' && window.canDo('admin');

        content.innerHTML = `
            <div class="us-d-flex us-fd-column us-gap-14px us-w-100pc">
                <div class="us-d-flex us-jc-space-between us-ai-flex-end us-fwr-wrap us-gap-12px us-bb-1px-solid-ln-slate-300 us-pb-12px">
                    <div>
                        <div class="us-fs-0_74rem us-c-fg-slate-500 us-fw-700 us-tt-uppercase">
                            ${t('scanner.view.omnia_network_area_2')}
                        </div>
                        <h1 class="us-m-0 us-fs-1_35rem us-c-fg-slate-900 us-fw-700 us-d-flex us-ai-center us-gap-8px">
                            ${t('scanner.view.lan_scanner_auto_discovery')}
                        </h1>
                        <p class="us-m-2px-0-0-0 us-c-fg-slate-500 us-fs-0_84rem">
                            ${t('scanner.view.active_subnet_scanning_automatic')}
                        </p>
                    </div>
                    <div class="us-d-flex us-ai-center us-gap-8px us-fwr-wrap">
                        <select id="lan-scan-mode-select" class="panel-select us-fs-0_82rem us-fw-600 us-p-6px-10px us-r-6px us-cur-pointer">
                            <option value="standard">${t('scanner.view.active_gentle_scan_standard')}</option>
                            <option value="passive">${t('scanner.view.passive_arp_scan_silent')}</option>
                        </select>
                        <button class="panel-btn primary" data-requires="admin" data-on-click="runLANScanNow">
                            ${t('scanner.view.scan_subnet_now')}
                        </button>
                        <button class="panel-btn" data-on-click="printScanResults" title="${t('scanner.view.print_search_results_device')}">
                            ${t('scanner.view.print_results')}
                        </button>
                    </div>
                </div>

                <!-- Unregistered devices on the company network (notification panel) -->
                ${activeUnregDevices.length > 0 ? `
                    <div class="workspace-panel us-b-2px-solid-ln-red-500 us-bg-bg-orange-50 us-sh-0-2px-8px-rgba-239-68-68-0_08" id="unregistered-devices-panel">
                        <div class="workspace-panel-header us-bg-bg-red-50 us-bb-1px-solid-ln-red-100">
                            <h2 class="workspace-panel-title us-c-fg-red-600 us-fs-0_95rem us-d-flex us-ai-center us-gap-8px">
                                <span>⚠️</span> ${t('scanner.view.dispositivi_non_censiti_rilevati', { active_unreg_devices_count: activeUnregDevices.length })}
                            </h2>
                            <div class="us-d-flex us-ai-center us-gap-8px">
                                <span class="tech-badge danger">${activeUnregDevices.length} ${t('scanner.view.nuovi_non_letti')}</span>
                                <button class="btn btn-sm" data-on-click="dismissAllNotifications" title="${t('scanner.view.segna_tutti_come_letti')}">
                                    ✓ ${t('scanner.view.segna_tutti_come_letti_risolti')}
                                </button>
                                <button class="btn btn-sm" data-on-click="printScanResults" data-args='["unregistered"]' title="${t('scanner.view.stampa_dispositivi_non_registrati')}">
                                    ${t('scanner.view.print')}
                                </button>
                            </div>
                        </div>
                        <div class="us-p-10px-14px us-fs-0_8rem us-c-fg-red-800 us-bb-1px-solid-ln-red-100 us-bg-bg-red-50">
                            ${t('scanner.view.questi_apparati_comunicano_sulla')}
                        </div>
                        <div class="us-ox-auto">
                            <table class="tech-table">
                                <thead>
                                    <tr>
                                        <th>${t('scanner.view.indirizzo_ip')}</th>
                                        <th>${t('scanner.view.mac_address')}</th>
                                        <th>${t('scanner.view.hostname_vendor')}</th>
                                        <th>${t('scanner.view.tipo_hardware')}</th>
                                        <th>${t('scanner.view.erkennung')}</th>
                                        <th class="us-ta-right us-w-280px">${t('scanner.view.azioni')}</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    ${activeUnregDevices.map(d => {
                                        // the server sends '' for an unknown vendor and the type's translation key
                                        const displayVendor = d.vendor || t('scanner.vendor_unknown');
                                        const displayType = (d.suggested_type_key && tOpt(d.suggested_type_key)) || locDeviceType(d.suggested_type || '') || '—';
                                        return `
                                            <tr>
                                                <td><strong class="us-c-fg-slate-900 us-fs-0_88rem">${escapeHTML(d.ip)}</strong></td>
                                                <td><code class="us-fs-0_78rem">${escapeHTML(d.mac)}</code></td>
                                                <td>
                                                    <div class="us-fw-600 us-fs-0_82rem">${escapeHTML(displayVendor)}</div>
                                                    ${d.hostname ? `<div class="us-fs-0_72rem us-c-fg-slate-500">${escapeHTML(d.hostname)}</div>` : ''}
                                                </td>
                                                <td><span class="tech-badge us-bg-bg-slate-100 us-c-fg-slate-700 us-fs-0_74rem">${escapeHTML(displayType)}</span></td>
                                                <td class="us-fs-0_74rem us-c-fg-slate-500">${escapeHTML(d.detected_at || '-')}</td>
                                                <td class="us-ta-right us-ws-nowrap">
                                                    <button class="btn btn-sm" data-requires="management" data-on-click="Omnia.hardwareTriage.open" data-args="${escapeHTML(JSON.stringify([{ ip: d.ip || '', mac: d.mac || '', hostname: d.hostname || '', vendor: d.vendor || '' }]))}" title="${t('scanner.view.inserisci_nel_software')}">
                                                        ${t('scanner.view.inserisci')}
                                                    </button>
                                                    <button class="panel-btn hosp-icon-btn" data-requires="management" data-on-click="Omnia.hardwareTriage.open" data-args="${escapeHTML(JSON.stringify([{ ip: d.ip || '', mac: d.mac || '', hostname: d.hostname || '', vendor: d.vendor || '', area: 'biomed' }]))}" title="${t('hospital.assign.title')}" aria-label="${t('hospital.assign.title')}">
                                                        ${Omnia.icons.get('activity', 14)}
                                                    </button>
                                                    ${Omnia.sectorSuggest ? Omnia.sectorSuggest.slotHtml(d.mac) : ''}
                                                    <button class="btn btn-sm" data-on-click="inspectUnregisteredDevice" data-args="${escapeHTML(JSON.stringify([d.ip ?? '', d.mac ?? '', displayVendor]))}" title="${t('scanner.view.verifica_chi_si_tratta')}">
                                                        ${t('scanner.view.verifica')}
                                                    </button>
                                                    <button class="btn btn-sm" data-on-click="dismissNotificationAndRefresh" data-args="${escapeHTML(JSON.stringify([d.mac ?? '']))}" title="${t('scanner.view.mark_as_resolved_read')}">
                                                        ✓ ${t('scanner.view.letto')}
                                                    </button>
                                                    <button class="btn btn-sm" data-requires="admin" data-on-click="Omnia.fleet.exceptions.addFromRow" data-args="${escapeHTML(JSON.stringify([d.ip ?? '', d.mac ?? '', d.hostname || '']))}" title="${t('scanner.view.ignore')}" aria-label="${t('scanner.quick_exception.title')}">
                                                        ${Omnia.icons.get('shield', 14)}
                                                    </button>
                                                </td>
                                            </tr>
                                        `;
                                    }).join('')}
                                </tbody>
                            </table>
                        </div>
                    </div>
                ` : ''}

                <!-- Scan schedule: interval and nightly hour (fleet_scanner_modals.js, session 4i) -->
                ${Omnia.fleet.renderScanSchedulePanel(config, isScanAdmin)}

                <div id="scan-subnets-slot"></div>
                <div id="sensitive-networks-slot"></div>
                <!-- Risultati Scansione Live -->
                <div class="workspace-panel" id="scan-results-box">
                    <div class="workspace-panel-header">
                        <h2 class="workspace-panel-title">
                            <span>📡</span> ${t('scanner.view.risultati_ultima_scansione')}
                        </h2>
                        <div class="us-d-flex us-ai-center us-gap-8px">
                            <span id="scan-status-text" class="us-fs-0_78rem us-c-fg-slate-500">${t('scanner.view.pronto_per_la_scansione')}</span>
                            <button class="btn btn-sm" data-on-click="openScanHistoryModal" title="${t('scanner.view.mostra_cronologia_scansioni_e')}">
                                ${t('scanner.view.cronologia')}
                            </button>
                            <button class="btn btn-sm" data-on-click="openMultiPlatformExportModal" title="${t('scanner.view.esporta_per_windows_linux')}">
                                ${t('scanner.view.esporta_os')}
                            </button>
                            <button class="btn btn-sm" data-on-click="printScanResults" data-args='["last_scan"]' title="${t('scanner.view.stampa_risultati_scansione')}">
                                ${t('scanner.view.print')}
                            </button>
                        </div>
                    </div>
                    <div id="scan-results-tbody-container" class="us-p-14px us-ta-center us-c-fg-slate-400 us-fs-0_85rem">
                        ${t('scanner.view.caricamento_ultima_scansione_salvata')}
                    </div>
                </div>

                <!-- Sezione Lista Eccezioni / Blacklist -->
                <div class="workspace-panel">
                    <div class="workspace-panel-header">
                        <h2 class="workspace-panel-title">
                            <span>🛡️</span> ${t('scanner.view.blacklist_exception_list_ignored')}
                        </h2>
                        <div class="us-d-flex us-ai-center us-gap-10px">
                            <span class="us-fs-0_78rem us-c-fg-slate-500">${exceptions.length} ${t('scanner.view.devices_excluded')}</span>
                            <button class="btn btn-sm" data-requires="admin" data-on-click="promptAddManualException">
                                ${t('scanner.view.add_exception')}
                            </button>
                        </div>
                    </div>

                    <div class="us-ox-auto us-maxh-250px">
                        <table class="tech-table">
                            <thead>
                                <tr>
                                    <th>${t('scanner.view.mac_address_alt')}</th>
                                    <th>${t('scanner.view.ip_address')}</th>
                                    <th>${t('scanner.exception_list.name')}</th>
                                    <th>${t('scanner.view.exception_reason')}</th>
                                    <th>${t('scanner.view.creation_date')}</th>
                                    <th class="us-ta-right us-w-200px">${t('scanner.view.actions')}</th>
                                </tr>
                            </thead>
                            <tbody>
                                ${exceptions.length === 0 ? `
                                    <tr><td colspan="6" class="us-ta-center us-p-26px us-c-fg-slate-400">
                                        <div class="us-mb-10px us-fs-0_88rem">${t('scanner.view.no_devices_present_exception')}</div>
                                        <button class="btn btn-sm" data-requires="admin" data-on-click="promptAddManualException">
                                            ${t('scanner.view.authorize_new_device_administrator')}
                                        </button>
                                    </td></tr>
                                ` : exceptions.map(ex => `
                                    <tr>
                                        <td><code class="us-fs-0_78rem">${escapeHTML(ex.MAC_Address || '-')}</code></td>
                                        <td><strong>${escapeHTML(ex.IP_Address || '-')}</strong></td>
                                        <td class="scanner-exception-name">${escapeHTML(ex.Hostname || '-')}</td>
                                        <td class="us-c-fg-slate-600 us-fs-0_82rem">${escapeHTML(locExceptionReason(ex.Motivo))}</td>
                                        <td class="us-fs-0_76rem us-c-fg-slate-500">${escapeHTML(ex.created_at || '-')}</td>
                                        <td class="us-ta-right us-ws-nowrap">
                                            <button class="panel-btn" data-requires="admin" data-on-click="Omnia.fleet.exceptions.edit" data-args="${escapeHTML(JSON.stringify([ex.ID]))}">
                                                ${t('scanner.exception_list.edit')}
                                            </button>
                                            <button class="btn btn-danger btn-sm" data-requires="admin" data-on-click="removeException" data-args="${escapeHTML(JSON.stringify([ex.ID]))}">
                                                ${t('scanner.view.remove')}
                                            </button>
                                        </td>
                                    </tr>
                                `).join('')}
                            </tbody>
                        </table>
                    </div>
                </div>
            </div>
        `;
        if (Omnia.sectorSuggest) Omnia.sectorSuggest.fill(content);
    } catch (e) {
        content.innerHTML = `<div class="workspace-panel us-p-20px us-c-fg-red-600">${t('scanner.view.errore_caricamento_scanner_lan', { error: escapeHTML(e.message) })}</div>`;
    }

    // Auto-carica l'ultima scansione salvata nel DB se presente
    setTimeout(() => {
        if (typeof Omnia.fleet.loadLatestScanState === 'function') {
            Omnia.fleet.loadLatestScanState();
        }
        if (window.OmniaScanSubnets) window.OmniaScanSubnets.mount();
        if (Omnia.fleet.mountScanSchedulePanel) Omnia.fleet.mountScanSchedulePanel();
        if (Omnia.sensitiveNetworks) Omnia.sensitiveNetworks.mount();
    }, 60);
}

window.renderScannerLANView = renderScannerLANView;
// the scanner on screen (unregistered devices, latest scan) redraws after a device was sorted in
// the "New hardware" window
window.addEventListener('omnia:hardware-assigned', () => {
    if (document.getElementById('unregistered-devices-panel') || document.getElementById('scan-results-tbody-container')) renderScannerLANView();
});
// "Read" button of an unregistered device: dismiss it, then redraw the list
window.dismissNotificationAndRefresh = function(mac) {
    window.dismissNotification(mac);
    renderScannerLANView();
};
window.renderLanScannerView = renderScannerLANView;
