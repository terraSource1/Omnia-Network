// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - LAN Scanner: Multi-Platform Export, IP Inspection & Print
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

// File scope: only the explicit window.* assignments below are global.
(function() {
// -------------------------------------------------------------
// Modale Multi-Platform Export (Windows / Linux / macOS)
// -------------------------------------------------------------
window.openMultiPlatformExportModal = async function(scanId = null) {
    const modalArea = document.getElementById('modal-content-area');
    const modalOverlay = document.getElementById('modal-overlay');
    if (!modalArea || !modalOverlay) return;

    modalArea.innerHTML = `
        <div class="us-minh-200px us-d-flex us-ai-center us-jc-center">
            <div class="loader"></div> <span class="us-ml-10px us-c-fg-slate-500">${t('scanner.export.caricamento_opzioni_di_esportazione')}</span>
        </div>
    `;
    modalOverlay.style.display = 'flex';

    let scansList = [];
    try {
        const histRes = await Omnia.api.get('/api/it-assets/scan-history?limit=25', { withStatus: true });
        if (histRes.ok) {
            const histData = histRes.data;
            scansList = (histData && histData.scans) ? histData.scans : [];
        }
    } catch (e) {
        console.debug('Failed to fetch scans list for export:', e);
    }

    let targetScanId = scanId || Omnia.fleet.lastScanId;

    if (!targetScanId && scansList.length > 0) {
        targetScanId = scansList[0].id;
    }

    if (!targetScanId) {
        try {
            const res = await Omnia.api.get('/api/it-assets/scan-history/latest', { withStatus: true });
            const data = res.data;
            if (data.found && data.scan) {
                targetScanId = data.scan.id;
                Omnia.fleet.lastScanId = targetScanId;
            }
        } catch (e) {
            console.debug('No latest scan id found:', e);
        }
    }

    if (!targetScanId) {
        modalArea.innerHTML = `
            <div class="us-bb-1px-solid-ln-slate-300 us-pb-8px us-mb-14px us-d-flex us-jc-space-between us-ai-center">
                <h2 class="us-m-0 us-fs-1_25rem us-c-fg-slate-900">📥 ${t('scanner.export.esportazione_multi_piattaforma')}</h2>
                <button class="panel-btn" data-on-click="hideModalOverlay">✕</button>
            </div>
            <div class="us-ta-center us-p-30px us-c-fg-slate-400">
                <div class="us-fs-2rem us-mb-8px">📭</div>
                <div class="us-fw-600">${t('scanner.export.nessuna_scansione_presente_nel')}</div>
                <div class="us-fs-0_8rem us-mt-4px">${t('scanner.export.esegui_prima_una_scansione')}</div>
                <div class="us-mt-14px">
                    <button class="panel-btn primary" data-requires="admin" data-on-click="closeModalAndRunLANScan">
                        ${t('scanner.export.avvia_scansione_adesso')}
                    </button>
                </div>
            </div>
        `;
        return;
    }

    Omnia.fleet.lastScanId = targetScanId;

    modalArea.innerHTML = `
        <div class="us-bb-1px-solid-ln-slate-300 us-pb-10px us-mb-14px us-d-flex us-jc-space-between us-ai-flex-start us-fwr-wrap us-gap-8px">
            <div>
                <h2 class="us-m-0 us-fs-1_25rem us-c-fg-slate-900">📥 ${t('scanner.export.esportazione_multi_piattaforma_ispezione')}</h2>
                <p class="us-m-3px-0-0-0 us-c-fg-slate-500 us-fs-0_84rem">
                    ${t('scanner.export.download_nativo_per_windows')}
                </p>
                ${scansList.length > 1 ? `
                    <div class="us-d-flex us-ai-center us-gap-8px us-mt-8px">
                        <span class="us-fs-0_78rem us-fw-700 us-c-fg-slate-700">${t('scanner.export.seleziona_snapshot')}</span>
                        <select id="export-scan-picker" class="panel-select us-fs-0_78rem us-fw-600 us-p-3px-8px us-cur-pointer" data-on-change="openMultiPlatformExportModal" data-args='["$value"]'>
                            ${scansList.map(s => `
                                <option value="${escapeHTML(s.id)}" ${s.id == targetScanId ? 'selected' : ''}>
                                    #${escapeHTML(s.id)} • ${escapeHTML(s.timestamp)} (${escapeHTML(s.subnet)}) • ${escapeHTML(s.total_discovered)} Hosts [${escapeHTML(s.trigger_type)}]
                                </option>
                            `).join('')}
                        </select>
                    </div>
                ` : ''}
            </div>
            <button class="panel-btn" data-on-click="hideModalOverlay">✕</button>
        </div>

        <div class="us-d-grid us-gtc-repeat-auto-fit-minmax-240px-1fr us-gap-14px us-mb-16px">
            <!-- CARD WINDOWS -->
            <div class="us-b-1_5px-solid-ln-sky-600 us-r-8px us-p-14px us-bg-bg-sky-50 us-d-flex us-fd-column us-jc-space-between">
                <div>
                    <div class="us-fs-1_05rem us-fw-800 us-c-fg-sky-700 us-mb-4px us-d-flex us-ai-center us-gap-6px">
                        <span>🪟</span> Microsoft Windows
                    </div>
                    <p class="us-fs-0_78rem us-c-fg-sky-900 us-mb-12px us-lh-1_35">
                        ${t('scanner.export.csv_con_bom_utf')}
                    </p>
                </div>
                <div class="us-d-flex us-fd-column us-gap-8px">
                    <a href="/api/it-assets/scan-history/${escapeHTML(encodeURIComponent(targetScanId))}/export?format=windows_csv" download class="panel-btn">
                        ${t('scanner.export.excel_csv_windows')}
                    </a>
                    <a href="/api/it-assets/scan-history/${escapeHTML(encodeURIComponent(targetScanId))}/export?format=windows_ps1" download class="panel-btn us-ta-center us-td-none us-fs-0_8rem">
                        ${t('scanner.export.script_powershell_ps1')}
                    </a>
                </div>
            </div>

            <!-- CARD LINUX -->
            <div class="us-b-1_5px-solid-ln-green-600 us-r-8px us-p-14px us-bg-bg-green-50 us-d-flex us-fd-column us-jc-space-between">
                <div>
                    <div class="us-fs-1_05rem us-fw-800 us-c-fg-green-700 us-mb-4px us-d-flex us-ai-center us-gap-6px">
                        <span>🐧</span> Linux Enterprise
                    </div>
                    <p class="us-fs-0_78rem us-c-fg-green-900 us-mb-12px us-lh-1_35">
                        ${t('scanner.export.mappatura_per_file_etc')}
                    </p>
                </div>
                <div class="us-d-flex us-fd-column us-gap-8px">
                    <a href="/api/it-assets/scan-history/${escapeHTML(encodeURIComponent(targetScanId))}/export?format=linux_hosts" download class="panel-btn">
                        ${t('scanner.export.file_etc_hosts')}
                    </a>
                    <a href="/api/it-assets/scan-history/${escapeHTML(encodeURIComponent(targetScanId))}/export?format=linux_json" download class="panel-btn us-ta-center us-td-none us-fs-0_8rem">
                        ${t('scanner.export.ansible_inventory_json')}
                    </a>
                </div>
            </div>

            <!-- CARD MACOS -->
            <div class="us-b-1_5px-solid-ln-violet-600 us-r-8px us-p-14px us-bg-bg-purple-50 us-d-flex us-fd-column us-jc-space-between">
                <div>
                    <div class="us-fs-1_05rem us-fw-800 us-c-fg-violet-700 us-mb-4px us-d-flex us-ai-center us-gap-6px">
                        <span>🍏</span> Apple macOS
                    </div>
                    <p class="us-fs-0_78rem us-c-fg-violet-900 us-mb-12px us-lh-1_35">
                        ${t('scanner.export.csv_nativo_con_virgola')}
                    </p>
                </div>
                <div class="us-d-flex us-fd-column us-gap-8px">
                    <a href="/api/it-assets/scan-history/${escapeHTML(encodeURIComponent(targetScanId))}/export?format=macos_csv" download class="panel-btn">
                        ${t('scanner.export.numbers_csv_macos')}
                    </a>
                    <a href="/api/it-assets/scan-history/${escapeHTML(encodeURIComponent(targetScanId))}/export?format=macos_json" download class="panel-btn us-ta-center us-td-none us-fs-0_8rem">
                        ${t('scanner.export.snapshot_json_completo')}
                    </a>
                </div>
            </div>
        </div>

        <!-- Finestra di Ispezione Immediata IP della Scansione -->
        <div class="us-bt-1px-solid-ln-slate-200 us-pt-12px">
            <div class="us-d-flex us-jc-space-between us-ai-center us-mb-8px">
                <label class="us-fw-700 us-fs-0_82rem us-c-fg-slate-800">
                    🔍 ${t('scanner.export.ispezione_rapida_indirizzi_ip', { target_scan_id: escapeHTML(targetScanId) })}
                </label>
                <button class="btn btn-sm" data-on-click="copyScanIpListToClipboard">
                    ${t('scanner.export.copia_lista_ip')}
                </button>
            </div>
            <textarea id="scan-inspection-ip-box" readonly class="us-w-100pc us-h-110px us-ff-monospace us-fs-0_78rem us-p-8px us-r-6px us-b-1px-solid-ln-slate-300 us-bg-bg-slate-50 us-box-sizing-border-box us-resize-vertical" placeholder="${t('scanner.export.caricamento_lista_ip')}"></textarea>
        </div>

        <div class="us-d-flex us-jc-flex-end us-mt-14px">
            <button class="panel-btn" data-on-click="hideModalOverlay">
                ${t('scanner.export.close')}
            </button>
        </div>
    `;
    modalOverlay.style.display = 'flex';

    // Popola immediatamente la textarea di ispezione IP
    populateScanIpInspectionBox(targetScanId);
};

// Recupera e formatta la lista IP per l'ispezione immediata
async function populateScanIpInspectionBox(scanId) {
    const box = document.getElementById('scan-inspection-ip-box');
    if (!box) return;

    try {
        const res = await Omnia.api.get(`/api/it-assets/scan-history/${scanId}`, { withStatus: true });
        const data = res.data;
        if (data.status === 'success' && data.scan && data.scan.devices) {
            const lines = data.scan.devices.map(d => {
                const host = d.hostname ? ` (${d.hostname})` : '';
                const vendor = d.vendor ? ` [${d.vendor}]` : '';
                return `${d.ip.padEnd(16, ' ')} ${d.mac || '-'} ${host}${vendor}`;
            });
            box.value = lines.join('\n');
        } else {
            box.value = t('scanner.export.nessun_dispositivo_presente_questo');
        }
    } catch (e) {
        box.value = t('scanner.export.errore_caricamento_lista_ip', { error: e.message });
    }
};

// Copia lista IP nella clipboard
window.copyScanIpListToClipboard = function() {
    const box = document.getElementById('scan-inspection-ip-box');
    if (!box || !box.value) return;
    navigator.clipboard.writeText(box.value).then(() => {
        window.showToast(t('scanner.export.lista_ip_copiata_negli'), 'success');
    }).catch(err => {
        console.error('Clipboard copy error:', err);
    });
};

window.printScanResults = function(targetType) {
    let devicesToPrint = [];
    let reportTitle = t('scanner.export.risultati_scansione_rete_discovery');

    if (targetType === 'unregistered') {
        devicesToPrint = Omnia.fleet.lastUnregDevices || [];
        reportTitle = t('scanner.export.dispositivi_non_censiti_rilevati');
    } else {
        devicesToPrint = Omnia.fleet.lastScanDevices || Omnia.fleet.lastUnregDevices || [];
    }

    if (!devicesToPrint || devicesToPrint.length === 0) {
        // Proviamo a estrarre le righe dalla tabella se presente a video
        const rows = document.querySelectorAll('#scan-results-tbody-container table tbody tr, #unregistered-devices-panel table tbody tr');
        if (rows.length === 0) {
            const emptyMsg = t('scanner.export.nessun_risultato_di_scansione');
            window.showToast(emptyMsg, 'warning');
            return;
        }
    }

    const curPrinter = (window.OmniaQuickTools && typeof window.OmniaQuickTools.getPrinter === 'function')
        ? window.OmniaQuickTools.getPrinter()
        : (localStorage.getItem('omnia_default_printer_name') || 'Systemstandard');
    const curFormat = (window.OmniaQuickTools && typeof window.OmniaQuickTools.getPrinterFormat === 'function')
        ? window.OmniaQuickTools.getPrinterFormat()
        : 'A4';
    const now = new Date().toLocaleString();
    const user = (typeof currentUser !== 'undefined' && currentUser && currentUser.username) ? currentUser.username : 'Operatore';
    const subnet = Omnia.fleet.lastScanSubnet || '-';

    const printFrame = document.createElement('iframe');
    printFrame.style.position = 'fixed';
    printFrame.style.right = '0';
    printFrame.style.bottom = '0';
    printFrame.style.width = '0';
    printFrame.style.height = '0';
    printFrame.style.border = '0';
    document.body.appendChild(printFrame);

    const doc = printFrame.contentWindow.document;
    doc.open();
    doc.write(`
        <!DOCTYPE html>
        <html>
        <head>
            <title>${escapeHTML(reportTitle)} - Omnia Network</title>
            <link rel="stylesheet" href="${window.location.origin}/css/print_scanner_export.css">
        </head>
        <body>
            <div class="report-header">
                <div>
                    <div class="logo-title">⚡ OMNIA-NETWORK ENTERPRISE</div>
                    <div class="report-subtitle">${escapeHTML(reportTitle)}</div>
                </div>
                <div class="report-meta">
                    <div>${t('scanner.export.stampante_di_emissione')} <strong>${escapeHTML(curPrinter)}</strong> (${escapeHTML(curFormat)})</div>
                    <div>${t('scanner.export.generato_il')} ${now}</div>
                </div>
            </div>

            <div class="meta-bar">
                <div><strong>${t('scanner.export.subnet')}</strong> <code>${escapeHTML(subnet)}</code></div>
                <div><strong>${t('scanner.export.host_totali')}</strong> ${devicesToPrint.length}</div>
                <div><strong>${t('scanner.export.operatore')}</strong> ${escapeHTML(user)}</div>
                <div><strong>${t('scanner.export.stato')}</strong> ${t('scanner.export.synced_with_company_network')}</div>
            </div>

            <table>
                <thead>
                    <tr>
                        <th class="col-status">${t('scanner.export.col_status')}</th>
                        <th class="col-ip">${t('scanner.export.col_ip_address')}</th>
                        <th class="col-mac">${t('scanner.export.col_mac_address')}</th>
                        <th>${t('scanner.export.col_hostname_vendor')}</th>
                        <th class="col-type">${t('scanner.export.col_device_type')}</th>
                        <th class="col-services">${t('scanner.export.col_services_ports')}</th>
                        <th class="col-registration">${t('scanner.export.col_registration')}</th>
                    </tr>
                </thead>
                <tbody>
                    ${devicesToPrint.map(d => {
                        const ip = d.ip || d.IP || 'N/A';
                        const mac = d.mac || d.MAC || 'N/A';
                        const host = d.hostname || d.vendor || (d.Nome ? d.Nome : t('scanner.export.unknown_host'));
                        const rawVendor = d.vendor || '';
                        const vendor = (typeof Omnia.fleet.locVendor === 'function') ? Omnia.fleet.locVendor(rawVendor) : rawVendor;
                        const rawType = d.suggested_type || d.Tipo_Dispositivo || 'Netzwerkgerät';
                        const type = (typeof window.locDeviceType === 'function') ? window.locDeviceType(rawType) : rawType;
                        const isReg = d.is_registered || false;
                        const isExc = d.is_exception || false;
                        
                        let services = [];
                        if (d.open_services) {
                            if (d.open_services.raw_printer_port_9100) services.push(t('scanner.export.raw_9100_printer'));
                            if (d.open_services.web_management_port_80) services.push('HTTP 80');
                        }

                        return `
                            <tr>
                                <td><span class="badge badge-success">Online</span></td>
                                <td><strong>${escapeHTML(ip)}</strong></td>
                                <td><code class="cell-small">${escapeHTML(mac)}</code></td>
                                <td>
                                    <strong>${escapeHTML(host)}</strong>
                                    ${vendor && vendor !== host ? `<div class="cell-vendor">${escapeHTML(vendor)}</div>` : ''}
                                </td>
                                <td><span class="badge badge-info">${escapeHTML(type)}</span></td>
                                <td class="cell-small">${services.length > 0 ? services.join(', ') : 'ICMP Ping'}</td>
                                <td>
                                    ${isReg ? `<span class="badge badge-success">${t('scanner.export.reg_registered')}</span>` : (isExc ? `<span class="badge badge-warning">${t('scanner.export.reg_blacklist')}</span>` : `<span class="badge badge-danger">${t('scanner.export.reg_not_registered')}</span>`)}
                                </td>
                            </tr>
                        `;
                    }).join('')}
                </tbody>
            </table>

            <div class="footer">
                <div>Omnia-Network IT Infrastructure Management System • Enterprise Network</div>
                <div>${t('scanner.export.footer_page_confidential')}</div>
            </div>
        </body>
        </html>
    `);
    // Print once the linked stylesheet and its fonts have loaded (listener set before close(), which fires load)
    printFrame.contentWindow.addEventListener('load', () => doc.fonts.ready.then(() => {
        try {
            printFrame.contentWindow.focus();
            printFrame.contentWindow.print();
        } catch (e) {
            window.print();
        }
        setTimeout(() => {
            if (document.body.contains(printFrame)) {
                document.body.removeChild(printFrame);
            }
        }, 1200);
    }));
    doc.close();
};
})();
