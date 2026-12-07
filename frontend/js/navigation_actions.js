// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Navigation Actions & System Diagnostics
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function() {
Omnia.nav = Omnia.nav || {};
// used only in this module
let exportHardwareInventoryCSV, exportNetworkInfrastructureCSV;


    // Export hub buttons: close the hub, then run the chosen export
    window.runExportHubOption = function(option) {
        window.hideModalOverlay();
        if (option === 'area') Omnia.nav.exportCurrentAreaData();
        else if (option === 'inventory') exportHardwareInventoryCSV();
        else if (option === 'infrastructure') exportNetworkInfrastructureCSV();
        else if (option === 'security-pdf') window.open('/api/security/report/pdf', '_blank');
        else if (option === 'backup' && typeof window.openBackupRecoveryModal === 'function') window.openBackupRecoveryModal('export');
    };

    Omnia.nav.openExportHubModal = function() {
        const activeTitle = Omnia.nav.currentViewTitle || 'Omnia-Network';
        const overlay = document.getElementById('modal-overlay');
        const modalArea = document.getElementById('modal-content-area');
        if (!overlay || !modalArea) return;

        modalArea.classList.remove('modal-wide');
        modalArea.innerHTML = `
            <div class="us-d-flex us-fd-column us-gap-14px us-maxw-560px">
                <div class="us-d-flex us-jc-space-between us-ai-center us-bb-1px-solid-ln-slate-200 us-pb-10px">
                    <div class="us-d-flex us-ai-center us-gap-8px">
                        <span class="us-fs-1_5rem">📥</span>
                        <div>
                            <h3 class="us-m-0 us-fs-1_15rem us-c-fg-slate-900 us-fw-700">
                                ${t('nav.actions.data_export_reports')}
                            </h3>
                            <p class="us-m-2px-0-0-0 us-fs-0_78rem us-c-fg-slate-500">
                                ${t('nav.actions.select_data_report_you')}
                            </p>
                        </div>
                    </div>
                    <button type="button" class="btn btn-ghost btn-icon" data-on-click="hideModalOverlay">✕</button>
                </div>

                <div class="us-d-flex us-fd-column us-gap-8px">
                    <!-- Option 1: Current View -->
                    <button type="button" class="btn btn-choice" data-on-click="runExportHubOption" data-args='["area"]'>
                        <div>
                            <div class="us-fw-700 us-c-fg-sky-700 us-fs-0_88rem">
                                ${t('nav.actions.export_current_view', { active_title: escapeHTML(activeTitle) })}
                            </div>
                            <div class="us-fs-0_76rem us-c-fg-slate-500">
                                ${t('nav.actions.downloads_tabular_data_logs')}
                            </div>
                        </div>
                    </button>

                    <!-- Option 2: Full Hardware Inventory -->
                    <button type="button" class="btn btn-choice" data-on-click="runExportHubOption" data-args='["inventory"]'>
                        <div>
                            <div class="us-fw-700 us-c-fg-slate-800 us-fs-0_88rem">
                                ${t('nav.actions.complete_hardware_inventory_csv')}
                            </div>
                            <div class="us-fs-0_76rem us-c-fg-slate-500">
                                ${t('nav.actions.all_registered_assets_terminals')}
                            </div>
                        </div>
                    </button>

                    <!-- Option 3: Network Infrastructure -->
                    <button type="button" class="btn btn-choice" data-on-click="runExportHubOption" data-args='["infrastructure"]'>
                        <div>
                            <div class="us-fw-700 us-c-fg-slate-800 us-fs-0_88rem">
                                ${t('nav.actions.network_infrastructure_access_points')}
                            </div>
                            <div class="us-fs-0_76rem us-c-fg-slate-500">
                                ${t('nav.actions.list_access_points_coverage')}
                            </div>
                        </div>
                    </button>

                    <!-- Option 4: NIS2 Audit PDF -->
                    <button type="button" class="btn btn-choice" data-on-click="runExportHubOption" data-args='["security-pdf"]'>
                        <div>
                            <div class="us-fw-700 us-c-fg-slate-800 us-fs-0_88rem">
                                ${t('nav.actions.nis2_security_audit_report')}
                            </div>
                            <div class="us-fs-0_76rem us-c-fg-slate-500">
                                ${t('nav.actions.official_print_ready_compliance')}
                            </div>
                        </div>
                    </button>

                    <!-- Option 5: Full DB Backup -->
                    <button type="button" class="btn btn-choice" data-on-click="runExportHubOption" data-args='["backup"]'>
                        <div>
                            <div class="us-fw-700 us-c-fg-slate-800 us-fs-0_88rem">
                                ${t('nav.actions.full_database_backup_zip')}
                            </div>
                            <div class="us-fs-0_76rem us-c-fg-slate-500">
                                ${t('nav.actions.opens_disaster_recovery_center')}
                            </div>
                        </div>
                    </button>
                </div>

                <div class="us-ta-right us-bt-1px-solid-ln-slate-200 us-pt-10px">
                    <button type="button" class="panel-btn" data-on-click="hideModalOverlay">
                        ${t('nav.actions.cancel')}
                    </button>
                </div>
            </div>
        `;
        overlay.style.display = 'flex';
    };

exportHardwareInventoryCSV = async function() {
    try {
        const data = await Omnia.api.get('/api/it-assets/devices').catch(Omnia.api.errorBody);
        const assets = data.devices || [];
        const nowTs = new Date().toISOString().replace('T', ' ').slice(0, 19);
        let csv = '\uFEFFID,Datum_Uhrzeit,Nome,Tipo,Reparto,IP_Address,MAC_Address,Stato_Connessione,Stato_Manutenzione\n';
        assets.forEach(a => {
            const dt = a.Data_Inserimento || a.Data_Rilevamento || a.created_at || a.last_seen || nowTs;
            csv += `${csvCell(a.ID)},${csvCell(dt)},${csvCell(a.Nome||'')},${csvCell(a.Tipo_Dispositivo||'')},${csvCell(a.Reparto||'')},${csvCell(a.IP_Address||'')},${csvCell(a.MAC_Address||'')},${csvCell(a.Stato_Connessione||'')},${csvCell(a.Stato_Manutenzione||'')}\n`;
        });
        const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
        const link = document.createElement('a');
        link.href = URL.createObjectURL(blob);
        link.setAttribute('download', `hardware_inventar_${new Date().toISOString().slice(0,10)}.csv`);
        document.body.appendChild(link);
        link.click();
        document.body.removeChild(link);
    } catch(e) {
        console.error('Error exporting inventory CSV:', e);
    }
};

exportNetworkInfrastructureCSV = async function() {
    try {
        const data = await Omnia.api.get('/api/it-assets/access-points').catch(Omnia.api.errorBody);
        const aps = data.access_points || [];
        const nowTs = new Date().toISOString().replace('T', ' ').slice(0, 19);
        let csv = '\uFEFFID,Datum_Uhrzeit,Nome_Fisico,MAC_AP,IP_AP,Zona,Stato,Dispositivi_Connessi\n';
        aps.forEach(a => {
            const dt = a.Data_Verifica || a.last_check || a.created_at || nowTs;
            csv += `${csvCell(a.ID||'')},${csvCell(dt)},${csvCell(a.Nome_Fisico||'')},${csvCell(a.MAC_AP||'')},${csvCell(a.IP_AP||'')},${csvCell(a.Zona||'')},${csvCell(a.Stato||'Attivo')},${csvCell(a.Dispositivi_Connessi||a.Total_Devices||0)}\n`;
        });
        const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
        const link = document.createElement('a');
        link.href = URL.createObjectURL(blob);
        link.setAttribute('download', `netzwerk_infrastruktur_${new Date().toISOString().slice(0,10)}.csv`);
        document.body.appendChild(link);
        link.click();
        document.body.removeChild(link);
    } catch(e) {
        console.error('Error exporting infrastructure CSV:', e);
    }
};

Omnia.nav.printCurrentModuleReport = function() {
    const activeView = (window.currentActiveView || 'monitor-struttura').toLowerCase();
    const activeTitle = Omnia.nav.currentViewTitle || 'Omnia-Network';

    // If scanner results exist, print scan results
    if (activeView.includes('scanner') && typeof window.printScanResults === 'function') {
        window.printScanResults();
        return;
    }

    // Insert temporary professional print header
    let printHeader = document.getElementById('omnia-print-report-header');
    if (!printHeader) {
        printHeader = document.createElement('div');
        printHeader.id = 'omnia-print-report-header';
        printHeader.className = 'omnia-print-header';
        printHeader.style.cssText = 'padding: 12px 0 16px 0; border-bottom: 2px solid var(--ln-sky-600); margin-bottom: 20px; display: none;';
        
        const contentView = document.querySelector('.content-view') || document.body;
        contentView.insertBefore(printHeader, contentView.firstChild);
    }

    const now = new Date();
    const l = (window.currentLang || 'it').toLowerCase();
    const locale = l.startsWith('de') ? 'de-DE' : (l.startsWith('fr') ? 'fr-FR' : (l.startsWith('es') ? 'es-ES' : (l.startsWith('en') ? 'en-US' : 'it-IT')));
    const dateStr = now.toLocaleDateString(locale, { year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' });
    const user = (typeof currentUser !== 'undefined' && currentUser) ? currentUser.username : 'Administrator';

    printHeader.innerHTML = `
        <div class="us-d-flex us-jc-space-between us-ai-flex-end">
            <div>
                <div class="us-fs-0_75rem us-fw-800 us-c-fg-sky-600 us-ls-0_5px us-tt-uppercase">
                    🛡️ OMNIA-NETWORK ENTERPRISE • ${t('nav.actions.system_report')}
                </div>
                <h1 class="us-m-2px-0-0-0 us-fs-1_4rem us-c-fg-slate-900">
                    ${escapeHTML(activeTitle)}
                </h1>
            </div>
            <div class="us-ta-right us-fs-0_78rem us-c-fg-slate-500">
                <div>${t('nav.actions.generated')} <strong>${dateStr}</strong></div>
                <div>${t('nav.actions.operator')} <strong>${escapeHTML(user)}</strong></div>
            </div>
        </div>
    `;

    // Make print header visible for print
    printHeader.style.display = 'block';

    window.print();

    // Hide print header after dialog closes
    setTimeout(() => {
        if (printHeader) printHeader.style.display = 'none';
    }, 1000);
};

Omnia.nav.exportCurrentAreaData = async function() {
    const activeView = (window.currentActiveView || 'monitor-struttura').toLowerCase();
    
    if (activeView.includes('manutenzione') || activeView.includes('valutazioni')) {
        if (Omnia.maintenance && Omnia.maintenance.page) {
            Omnia.maintenance.page.exportCsv();
            return;
        }
    } else if (activeView.includes('struttura') || activeView.includes('monitor-struttura') || activeView.includes('settori')) {
        try {
            // places and rooms with their device counts (the Structure Monitor, session 4p)
            const data = await Omnia.api.get('/api/structure/tree');
            const count = (x, key) => csvCell((x.counts && x.counts[key]) || 0);
            let csv = '\uFEFFPlace,Room,Label,Department,Devices_Total,Devices_Online,Devices_Offline,Status\n';
            ((data && data.sites) || []).forEach(site => {
                csv += `${csvCell(site.name || '')},,,,${count(site, 'total')},${count(site, 'online')},${count(site, 'offline')},${csvCell(site.status || '')}\n`;
                (site.zones || []).forEach(room => {
                    csv += `${csvCell(site.name || '')},${csvCell(room.name || '')},${csvCell(room.label || '')},${csvCell(room.department || '')},${count(room, 'total')},${count(room, 'online')},${count(room, 'offline')},${csvCell(room.status || '')}\n`;
                });
            });
            const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
            const link = document.createElement('a');
            link.href = URL.createObjectURL(blob);
            link.setAttribute('download', `struttura_luoghi_${new Date().toISOString().slice(0,10)}.csv`);
            document.body.appendChild(link);
            link.click();
            document.body.removeChild(link);
            return;
        } catch (e) {
            console.warn('Fallback to standard inventory export:', e);
        }
    }

    // Default: Hardware Inventory Export
    exportHardwareInventoryCSV();
};

window.downloadDatabaseBackup = function() {
    if (typeof window.openBackupRecoveryModal === 'function') {
        window.openBackupRecoveryModal('export');
    } else {
        window.downloadDatabaseBackup();
    }
};

window.testNetworkConnections = async function() {
    const startTime = performance.now();
    try {
        // The official status endpoint, with a fallback; the test reports the HTTP status itself
        let res = await Omnia.api.raw('/api/status');
        if (!res.ok) {
            res = await Omnia.api.raw('/api/system/status');
        }
        const elapsed = Math.round(performance.now() - startTime);
        const data = res.ok ? await res.json() : {};
        const isOk = res.ok && data.status === 'online';

        const msg = isOk
            ? (t('nav.actions.network_test_ok', { elapsed }))
            : (t('nav.actions.network_test_incomplete', { status: res.status }));

        window.showToast(msg, isOk ? 'success' : 'error');
    } catch (e) {
        const errMsg = t('nav.actions.network_connection_failed', { message: e.message });
        window.showToast(errMsg, 'error');
    }
};

})();
