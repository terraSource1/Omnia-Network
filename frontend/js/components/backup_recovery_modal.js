// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Backup & Disaster Recovery Center Component
// Multimodal backup generation, snapshot management, guarded restore and retention
// Architecture: Modular Javascript Component (<= 500 lines per module)

(function() {
    Omnia.backup = Omnia.backup || {};
    // State centralized in Omnia.backup.state
    Omnia.backup.state = Omnia.backup.state || {
        currentBackupTab: 'export',
        selectedFormat: 'zip',
        selectedScope: 'full',
        cachedBackups: [],
        cachedDbInfo: null
    };
    
    
    
    

    window.openBackupRecoveryModal = async function(initialTab = 'export') {
        Omnia.backup.state.currentBackupTab = initialTab;
        const modalArea = document.getElementById('modal-content-area');
        const overlay = document.getElementById('modal-overlay');
        if (!modalArea || !overlay) return;
        modalArea.classList.add('modal-wide');

        // Render skeleton / initial UI
        modalArea.innerHTML = `
            <div class="dr-modal-container us-maxw-900px us-w-95vw us-maxh-88vh us-d-flex us-fd-column">
                <!-- Header -->
                <div class="us-d-flex us-jc-space-between us-ai-center us-bb-1px-solid-ln-slate-200 us-pb-12px us-mb-12px">
                    <div class="us-d-flex us-ai-center us-gap-12px">
                        <div class="us-bg-linear-gradient-135deg-bg-sky-600-0pc-bg-sky-700-100pc us-c-fg-white us-w-42px us-h-42px us-r-10px us-d-flex us-ai-center us-jc-center us-fs-1_4rem us-sh-0-4px-12px-rgba-2-132-199-0_25">
                            🛡️
                        </div>
                        <div>
                            <h2 class="us-m-0 us-fs-1_25rem us-fw-800 us-c-fg-slate-900 us-d-flex us-ai-center us-gap-8px">
                                ${t('backup.modal.title')}
                            </h2>
                            <p class="us-m-2px-0-0-0 us-c-fg-slate-500 us-fs-0_82rem">
                                ${t('backup.modal.subtitle')}
                            </p>
                        </div>
                    </div>
                    <button type="button" class="btn btn-icon btn-ghost" data-on-click="closeModal" aria-label="${t('close')}">✕</button>
                </div>

                <!-- Navigation Tabs -->
                <div class="us-d-flex us-gap-8px us-bb-1px-solid-ln-slate-200 us-pb-8px us-mb-16px us-ox-auto">
                    <button type="button" id="dr-tab-btn-export" class="dr-nav-tab ${Omnia.backup.state.currentBackupTab === 'export' ? 'active' : ''}" data-on-click="switchBackupTab" data-args='["export"]'>
                        <span>🚀</span> ${t('backup.tab.export')}
                    </button>
                    <button type="button" id="dr-tab-btn-snapshots" class="dr-nav-tab ${Omnia.backup.state.currentBackupTab === 'snapshots' ? 'active' : ''}" data-on-click="switchBackupTab" data-args='["snapshots"]'>
                        <span>📦</span> ${t('backup.tab.snapshots')} <span id="dr-badge-count" class="us-bg-bg-sky-600 us-c-fg-white us-fs-0_7rem us-p-1px-6px us-r-10px us-ml-4px">...</span>
                    </button>
                    <button type="button" id="dr-tab-btn-upload" class="dr-nav-tab ${Omnia.backup.state.currentBackupTab === 'upload' ? 'active' : ''}" data-on-click="switchBackupTab" data-args='["upload"]'>
                        <span>📤</span> ${t('backup.tab.import')}
                    </button>
                    <button type="button" id="dr-tab-btn-settings" class="dr-nav-tab ${Omnia.backup.state.currentBackupTab === 'settings' ? 'active' : ''}" data-on-click="switchBackupTab" data-args='["settings"]'>
                        <span>⚙️</span> ${t('backup.tab.retention')}
                    </button>
                </div>

                <!-- Live DB Status Banner -->
                <div id="dr-db-status-banner" class="us-bg-bg-slate-50 us-b-1px-solid-ln-slate-200 us-r-8px us-p-8px-12px us-mb-14px us-fs-0_82rem us-c-fg-slate-600 us-d-flex us-jc-space-between us-ai-center us-fwr-wrap us-gap-8px">
                    <div><span class="spinner-sm us-d-inline-block us-va-middle us-mr-6px"></span> ${t('backup.modal.loading')}</div>
                </div>

                <!-- Dynamic Tab Content Pane -->
                <div id="dr-tab-content-area" class="us-oy-auto us-f-1 us-pr-4px">
                    <!-- Injected by tab switch -->
                </div>
            </div>
        `;

        overlay.style.display = 'flex';
        injectModalStyles();

        // Load background metadata
        await Omnia.backup.refreshData();
        window.switchBackupTab(Omnia.backup.state.currentBackupTab);
    };

    window.switchBackupTab = function(tabName) {
        Omnia.backup.state.currentBackupTab = tabName;
        document.querySelectorAll('.dr-nav-tab').forEach(b => b.classList.remove('active'));
        const activeBtn = document.getElementById(`dr-tab-btn-${tabName}`);
        if (activeBtn) activeBtn.classList.add('active');

        const contentPane = document.getElementById('dr-tab-content-area');
        if (!contentPane) return;

        if (tabName === 'export') {
            if (Omnia.backup.renderExportTab) Omnia.backup.renderExportTab(contentPane);
        } else if (tabName === 'snapshots') {
            if (Omnia.backup.renderSnapshotsTab) Omnia.backup.renderSnapshotsTab(contentPane);
        } else if (tabName === 'upload') {
            if (Omnia.backup.renderUploadTab) Omnia.backup.renderUploadTab(contentPane);
        } else if (tabName === 'settings') {
            if (Omnia.backup.renderSettingsTab) Omnia.backup.renderSettingsTab(contentPane);
        }
    };

    Omnia.backup.refreshData = async function() {
        try {
            const [info, listData] = await Promise.all([
                Omnia.api.get('/api/system/backup/info', { orNull: true }),
                Omnia.api.get('/api/system/backup/list', { orNull: true })
            ]);
            if (info) Omnia.backup.state.cachedDbInfo = info;
            if (listData) Omnia.backup.state.cachedBackups = listData.backups || [];

            const countBadge = document.getElementById('dr-badge-count');
            if (countBadge) countBadge.textContent = Omnia.backup.state.cachedBackups.length;

            updateDbStatusBanner();
        } catch (e) {
            console.warn('Backup Center data refresh error:', e);
        }
    };

    function updateDbStatusBanner() {
        const banner = document.getElementById('dr-db-status-banner');
        if (!banner || !Omnia.backup.state.cachedDbInfo) return;

        const db = Omnia.backup.state.cachedDbInfo.database || {};
        const st = Omnia.backup.state.cachedDbInfo.storage || {};
        const isOk = db.integrity === 'ok';

        banner.innerHTML = `
            <div class="us-d-flex us-ai-center us-gap-8px">
                <span class="dr-integrity-dot ${isOk ? 'is-ok' : 'is-bad'}"></span>
                <strong>SQLite WAL:</strong> <code>data/omnia_database.db</code> (${escapeHTML(db.size_kb || 0)} KB)
                <span class="us-c-fg-slate-500">•</span>
                <span>${t('backup.status.tables', { count: escapeHTML(db.tables_count || 0) })}</span>
                <span class="us-c-fg-slate-500">•</span>
                <span class="dr-integrity-text ${isOk ? 'is-ok' : 'is-bad'}">${isOk ? '✓ ' + t('backup.status.integrity_ok') : '⚠ ' + escapeHTML(db.integrity)}</span>
            </div>
            <div class="us-fs-0_78rem us-c-fg-slate-500">
                ${t('backup.status.stored_snapshots', { count: escapeHTML(st.backups_count || 0), size: escapeHTML(st.total_size_kb || 0) })}
            </div>
        `;
    }


    function injectModalStyles() {
        if (document.getElementById('dr-modal-styles') || document.getElementById('dr-modal-css')) return;
        const link = document.createElement('link');
        link.id = 'dr-modal-css';
        link.rel = 'stylesheet';
        link.href = `css/backup_recovery.css`;
        document.head.appendChild(link);
    }

    // Modal tabs and views modularized in backup_recovery_views.js
    // Operations & execution modularized in backup_recovery_actions.js
    // Styles modularized in css/backup_recovery.css

})();
