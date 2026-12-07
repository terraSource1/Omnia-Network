// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - LAN Scanner: Scan History & Time-Travel Modal
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

// -------------------------------------------------------------
// Modale Cronologia Scansioni (Scan History & Time-Travel)
// -------------------------------------------------------------
// "Scan now" inside the history/export modals: close the modal first
window.closeModalAndRunLANScan = function() {
    window.hideModalOverlay();
    window.runLANScanNow();
};

window.openScanHistoryModal = async function(offset) {
    const pageStart = Math.max(0, Number(offset) || 0);
    const modalArea = document.getElementById('modal-content-area');
    const modalOverlay = document.getElementById('modal-overlay');
    if (!modalArea || !modalOverlay) return;

    modalArea.innerHTML = `
        <div class="us-bb-1px-solid-ln-slate-300 us-pb-8px us-mb-14px us-d-flex us-jc-space-between us-ai-center">
            <div>
                <h2 class="us-m-0 us-fs-1_25rem us-c-fg-slate-900">📜 ${t('scanner.history.cronologia_scansioni_di_rete')}</h2>
                <p class="us-m-3px-0-0-0 us-c-fg-slate-500 us-fs-0_84rem">${t('scanner.history.archivio_immutabile_di_tutte')}</p>
            </div>
            <button class="panel-btn" data-on-click="hideModalOverlay">✕</button>
        </div>
        <div id="scan-history-modal-body" class="us-minh-200px us-d-flex us-ai-center us-jc-center">
            <div class="loader"></div> <span class="us-ml-10px us-c-fg-slate-500">${t('scanner.history.caricamento_cronologia_scansioni')}</span>
        </div>
    `;
    modalOverlay.style.display = 'flex';

    try {
        const res = await Omnia.api.get(`/api/it-assets/scan-history?limit=50&offset=${pageStart}`, { withStatus: true });
        const data = res.data;
        const historyBody = document.getElementById('scan-history-modal-body');
        if (!historyBody) return;

        const scans = (data && data.scans) ? data.scans : [];
        if (scans.length === 0) {
            historyBody.innerHTML = `
                <div class="us-ta-center us-p-30px us-c-fg-slate-400">
                    <div class="us-fs-2rem us-mb-8px">📭</div>
                    <div class="us-fw-600">${t('scanner.history.nessuna_scansione_archiviata_al')}</div>
                    <div class="us-fs-0_8rem us-mt-4px">${t('scanner.history.le_scansioni_manuali_e')}</div>
                    <div class="us-mt-14px">
                        <button class="panel-btn primary" data-requires="admin" data-on-click="closeModalAndRunLANScan">
                            ${t('scanner.history.avvia_scansione_adesso')}
                        </button>
                    </div>
                </div>
            `;
            return;
        }

        historyBody.innerHTML = `
            <div class="us-d-flex us-fd-column us-gap-12px us-w-100pc">
                <div class="us-d-flex us-jc-space-between us-ai-center us-fwr-wrap us-gap-8px">
                    <span class="us-fs-0_82rem us-c-fg-slate-600">
                        <strong>${escapeHTML(data.total ?? scans.length)}</strong> ${t('scanner.history.scansioni_registrate_nel_sistema')}
                    </span>
                    <div class="us-d-flex us-ai-center us-gap-8px">
                        <button class="btn btn-sm" data-on-click="openScanHistoryModal" title="${t('scanner.history.refresh')}">
                            ${t('scanner.history.refresh')}
                        </button>
                        <button class="btn btn-danger btn-sm" data-requires="admin" data-on-click="clearAllScanHistory">
                            ${t('scanner.history.cancella_tutta_la_cronologia')}
                        </button>
                    </div>
                </div>
                <div class="us-ox-auto us-maxh-420px us-b-1px-solid-ln-slate-200 us-r-6px">
                    <table class="tech-table">
                        <thead>
                            <tr>
                                <th>#</th>
                                <th>${t('scanner.history.data_ora')}</th>
                                <th>${t('scanner.history.subnet')}</th>
                                <th>${t('scanner.history.tipo')}</th>
                                <th>${t('scanner.history.host_rilevati')}</th>
                                <th>${t('scanner.history.nuovi')}</th>
                                <th>${t('scanner.history.durata')}</th>
                                <th class="us-ta-right us-w-230px">${t('scanner.history.azioni')}</th>
                            </tr>
                        </thead>
                        <tbody>
                            ${scans.map(s => {
                                const trBadge = s.trigger_type === 'scheduled'
                                    ? `<span class="tech-badge us-bg-bg-blue-100 us-c-fg-blue-800">⏰ ${t('scanner.history.auto')}</span>`
                                    : (s.trigger_type === 'passive'
                                        ? `<span class="tech-badge us-bg-bg-amber-100 us-c-fg-amber-800">🤫 ${t('scanner.history.passivo')}</span>`
                                        : `<span class="tech-badge us-bg-bg-slate-100 us-c-fg-slate-600">👤 ${t('scanner.history.manuale')}</span>`);
                                return `
                                    <tr>
                                        <td><code class="us-fs-0_75rem us-c-fg-slate-500">#${escapeHTML(s.id)}</code></td>
                                        <td>
                                            <strong class="us-c-fg-slate-900 us-fs-0_82rem">${escapeHTML(s.timestamp)}</strong>
                                        </td>
                                        <td><code>${escapeHTML(s.subnet || '-')}</code></td>
                                        <td>${trBadge}</td>
                                        <td><strong class="us-c-fg-sky-600">${escapeHTML(s.total_discovered)}</strong></td>
                                        <td>${s.new_count > 0 ? `<span class="tech-badge danger us-fs-0_72rem">+${escapeHTML(s.new_count)}</span>` : `<span class="us-c-fg-slate-400 us-fs-0_76rem">0</span>`}</td>
                                        <td class="us-fs-0_74rem us-c-fg-slate-500">${s.duration_seconds ? `${escapeHTML(s.duration_seconds)}s` : '-'}</td>
                                        <td class="us-ta-right us-ws-nowrap">
                                            <button class="btn btn-sm" data-on-click="loadHistoricalScanById" data-args="${escapeHTML(JSON.stringify([s.id]))}" title="${t('scanner.history.carica_questo_snapshot_nella')}">
                                                ${t('scanner.history.carica')}
                                            </button>
                                            <button class="btn btn-sm" data-on-click="openMultiPlatformExportModal" data-args="${escapeHTML(JSON.stringify([s.id]))}" title="${t('scanner.history.esporta_per_windows_linux')}">
                                                ${t('scanner.history.export')}
                                            </button>
                                            <button class="btn btn-danger btn-sm" data-requires="admin" data-on-click="deleteScanHistoryEntry" data-args="${escapeHTML(JSON.stringify([s.id]))}" title="${t('scanner.history.elimina_snapshot')}">
                                                ${Omnia.icons.get('trash', 14)}
                                            </button>
                                        </td>
                                    </tr>
                                `;
                            }).join('')}
                        </tbody>
                    </table>
                </div>
                ${Omnia.pager.render({ total: data.total, limit: 50, offset: pageStart, action: 'openScanHistoryModal' })}
            </div>
        `;
    } catch (e) {
        const historyBody = document.getElementById('scan-history-modal-body');
        if (historyBody) historyBody.innerHTML = `<div class="us-c-fg-red-600 us-p-20px">${t('scanner.history.errore_recupero_cronologia', { error: escapeHTML(e.message) })}</div>`;
    }
};

// Carica snapshot storico nella schermata attiva
window.loadHistoricalScanById = async function(scanId) {
    const container = document.getElementById('scan-results-tbody-container');
    const statusText = document.getElementById('scan-status-text');
    if (!container) return;

    try {
        const res = await Omnia.api.get(`/api/it-assets/scan-history/${scanId}`, { withStatus: true });
        if (!res.ok) throw new Error('HTTP ' + res.status);
        const data = res.data;

        if (data.status === 'success' && data.scan) {
            const scan = data.scan;
            Omnia.fleet.lastScanDevices = scan.devices || [];
            Omnia.fleet.lastScanSubnet = scan.subnet;
            Omnia.fleet.lastScanId = scan.id;

            if (statusText) {
                statusText.innerHTML = `📜 <strong>${escapeHTML(scan.timestamp)}</strong> [Snapshot #${escapeHTML(scan.id)}] • ${escapeHTML(scan.total_discovered)} Hosts`;
            }

            Omnia.fleet.renderDiscoveredDevicesTable(Omnia.fleet.lastScanDevices, container, scan);

            // Chiudi modal
            const overlay = document.getElementById('modal-overlay');
            if (overlay) overlay.style.display = 'none';

            if (typeof window.showToast === 'function') {
                window.showToast(t('scanner.history.snapshot_del_caricato_con', { timestamp: scan.timestamp }), 'info');
            }
        }
    } catch (e) {
        window.showAlertDialog({ message: t('scanner.history.errore_caricamento_snapshot', { error: e.message }), variant: 'error' });
    }
};

// Elimina singola riga cronologia
window.deleteScanHistoryEntry = async function(scanId) {
    if (!(await window.showConfirmDialog({ message: t('scanner.history.eliminare_definitivamente_questo_snapshot'), danger: true, confirmText: t('scanner.history.elimina_snapshot') }))) return;
    try {
        const res = await Omnia.api.delete(`/api/it-assets/scan-history/${scanId}`, undefined, { withStatus: true });
        const data = res.data;
        if (data.status === 'success') {
            if (typeof window.showToast === 'function') window.showToast(t('scanner.history.snapshot_eliminato'), 'success');
            window.openScanHistoryModal();
            // Se avevamo caricato questo scan, ricarica latest
            if (Omnia.fleet.lastScanId === scanId) {
                Omnia.fleet.loadLatestScanState();
            }
        }
    } catch (e) {
        window.showAlertDialog({ message: t('scanner.history.errore_cancellazione', { error: e.message }), variant: 'error' });
    }
};

// Elimina tutta la cronologia
window.clearAllScanHistory = async function() {
    if (!(await window.showConfirmDialog({ message: t('scanner.history.sei_sicuro_di_voler'), danger: true, confirmText: t('scanner.history.cancella_tutta_la_cronologia') }))) return;
    try {
        const res = await Omnia.api.delete('/api/it-assets/scan-history', undefined, { withStatus: true });
        const data = res.data;
        if (data.status === 'success') {
            if (typeof window.showToast === 'function') window.showToast(t('scanner.history.cronologia_scansioni_svuotata_completamente'), 'success');
            window.openScanHistoryModal();
            Omnia.fleet.loadLatestScanState();
        }
    } catch (e) {
        window.showAlertDialog({ message: t('scanner.history.errore_svuotamento_cronologia', { error: e.message }), variant: 'error' });
    }
};
