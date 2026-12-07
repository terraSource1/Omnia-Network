// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Backup & Disaster Recovery Tab Views
// Architecture: Modular Javascript Component (<= 500 lines per module)

(function(window) {
    'use strict';
    Omnia.backup = Omnia.backup || {};

    Omnia.backup.state = Omnia.backup.state || {
        currentBackupTab: 'export',
        selectedFormat: 'zip',
        selectedScope: 'full',
        cachedBackups: [],
        cachedDbInfo: null
    };

    function renderExportTab(container) {
        container.innerHTML = `
            <div class="us-d-flex us-fd-column us-gap-16px">
                <!-- Step 1: Format Selector -->
                <div>
                    <label class="us-fs-0_85rem us-fw-700 us-c-fg-slate-800 us-d-block us-mb-8px">
                        1. ${t('backup.export.format_title')}
                    </label>
                    <div class="dr-format-grid">
                        <div class="dr-format-card ${Omnia.backup.state.selectedFormat === 'zip' ? 'selected' : ''}" data-on-click="selectBackupFormat" data-args='["zip"]'>
                            <div class="dr-fmt-icon">🗜️</div>
                            <div class="dr-fmt-details">
                                <div class="dr-fmt-title">${t('backup.export.format_zip_title')}</div>
                                <div class="dr-fmt-desc">${t('backup.export.format_zip_desc')}</div>
                                <span class="dr-fmt-badge recommended">${t('backup.export.recommended')}</span>
                            </div>
                        </div>

                        <div class="dr-format-card ${Omnia.backup.state.selectedFormat === 'sqlite' ? 'selected' : ''}" data-on-click="selectBackupFormat" data-args='["sqlite"]'>
                            <div class="dr-fmt-icon">💾</div>
                            <div class="dr-fmt-details">
                                <div class="dr-fmt-title">${t('backup.export.format_db_title')}</div>
                                <div class="dr-fmt-desc">${t('backup.export.format_db_desc')}</div>
                                <span class="dr-fmt-badge">${t('backup.export.badge_native_wal')}</span>
                            </div>
                        </div>

                        <div class="dr-format-card ${Omnia.backup.state.selectedFormat === 'sql' ? 'selected' : ''}" data-on-click="selectBackupFormat" data-args='["sql"]'>
                            <div class="dr-fmt-icon">📜</div>
                            <div class="dr-fmt-details">
                                <div class="dr-fmt-title">${t('backup.export.format_sql_title')}</div>
                                <div class="dr-fmt-desc">${t('backup.export.format_sql_desc')}</div>
                                <span class="dr-fmt-badge">${t('backup.export.badge_portable')}</span>
                            </div>
                        </div>

                        <div class="dr-format-card ${Omnia.backup.state.selectedFormat === 'json' ? 'selected' : ''}" data-on-click="selectBackupFormat" data-args='["json"]'>
                            <div class="dr-fmt-icon">📊</div>
                            <div class="dr-fmt-details">
                                <div class="dr-fmt-title">${t('backup.export.format_json_title')}</div>
                                <div class="dr-fmt-desc">${t('backup.export.format_json_desc')}</div>
                                <span class="dr-fmt-badge">JSON</span>
                            </div>
                        </div>

                        <div class="dr-format-card ${Omnia.backup.state.selectedFormat === 'csv' ? 'selected' : ''}" data-on-click="selectBackupFormat" data-args='["csv"]'>
                            <div class="dr-fmt-icon">📋</div>
                            <div class="dr-fmt-details">
                                <div class="dr-fmt-title">${t('backup.export.format_csv_title')}</div>
                                <div class="dr-fmt-desc">${t('backup.export.format_csv_desc')}</div>
                                <span class="dr-fmt-badge">${t('backup.export.badge_excel')}</span>
                            </div>
                        </div>
                    </div>
                </div>

                <!-- Step 2: Scope Selector -->
                <div class="us-bg-bg-white us-b-1px-solid-ln-slate-200 us-r-10px us-p-12px-16px">
                    <label class="us-fs-0_85rem us-fw-700 us-c-fg-slate-800 us-d-block us-mb-8px">
                        2. ${t('backup.export.scope_title')}
                    </label>
                    <div class="us-d-grid us-gtc-repeat-auto-fit-minmax-200px-1fr us-gap-10px">
                        <label class="dr-scope-opt ${Omnia.backup.state.selectedScope === 'full' ? 'checked' : ''}">
                            <input type="radio" name="dr_scope" value="full" ${Omnia.backup.state.selectedScope === 'full' ? 'checked' : ''} data-on-change="selectBackupScope" data-args='["full"]'>
                            <div>
                                <strong>🌐 ${t('backup.export.scope_full')}</strong>
                                <small>${t('backup.export.scope_full_desc')}</small>
                            </div>
                        </label>
                        <label class="dr-scope-opt ${Omnia.backup.state.selectedScope === 'infrastructure' ? 'checked' : ''}">
                            <input type="radio" name="dr_scope" value="infrastructure" ${Omnia.backup.state.selectedScope === 'infrastructure' ? 'checked' : ''} data-on-change="selectBackupScope" data-args='["infrastructure"]'>
                            <div>
                                <strong>🏢 ${t('backup.export.scope_infra')}</strong>
                                <small>${t('backup.export.scope_infra_desc')}</small>
                            </div>
                        </label>
                        <label class="dr-scope-opt ${Omnia.backup.state.selectedScope === 'security' ? 'checked' : ''}">
                            <input type="radio" name="dr_scope" value="security" ${Omnia.backup.state.selectedScope === 'security' ? 'checked' : ''} data-on-change="selectBackupScope" data-args='["security"]'>
                            <div>
                                <strong>🛡️ ${t('backup.export.scope_security')}</strong>
                                <small>${t('backup.export.scope_security_desc')}</small>
                            </div>
                        </label>
                        <label class="dr-scope-opt ${Omnia.backup.state.selectedScope === 'logs' ? 'checked' : ''}">
                            <input type="radio" name="dr_scope" value="logs" ${Omnia.backup.state.selectedScope === 'logs' ? 'checked' : ''} data-on-change="selectBackupScope" data-args='["logs"]'>
                            <div>
                                <strong>📋 ${t('backup.export.scope_logs')}</strong>
                                <small>${t('backup.export.scope_logs_desc')}</small>
                            </div>
                        </label>
                    </div>
                </div>

                <!-- Step 3: Note & Actions -->
                <div class="us-d-flex us-jc-space-between us-ai-center us-fwr-wrap us-gap-12px us-mt-4px">
                    <div class="us-f-1 us-minw-240px">
                        <input type="text" id="dr-backup-note" placeholder="${t('backup.export.note_placeholder')}" class="us-w-100pc us-p-9px-12px us-b-1px-solid-ln-slate-300 us-r-8px us-fs-0_84rem">
                    </div>
                    <div class="us-d-flex us-gap-8px">
                        <button type="button" class="btn" data-on-click="executeCreateBackup" data-args='[false]'>
                            💾 ${t('backup.export.save_server')}
                        </button>
                        <button type="button" class="btn btn-primary" data-on-click="executeCreateBackup" data-args='[true]'>
                            📥 ${t('backup.export.create_download')}
                        </button>
                    </div>
                </div>
            </div>
        `;
    }

    function renderSnapshotsTab(container) {
        if (!Omnia.backup.state.cachedBackups || Omnia.backup.state.cachedBackups.length === 0) {
            container.innerHTML = `
                <div class="us-ta-center us-p-40px-20px us-c-fg-slate-500">
                    <div class="us-fs-2_5rem us-mb-10px">📦</div>
                    <h3 class="us-m-0-0-6px-0 us-c-fg-slate-800">${t('backup.snapshots.empty_title')}</h3>
                    <p class="us-m-0-0-16px-0 us-fs-0_85rem">${t('backup.snapshots.empty_desc')}</p>
                    <button class="btn btn-primary" data-on-click="switchBackupTab" data-args='["export"]'>${t('backup.snapshots.create_now')}</button>
                </div>
            `;
            return;
        }

        const itemsHtml = Omnia.backup.state.cachedBackups.map(b => {
            const isSafety = b.is_safety_rollback;
            const fmt = (b.format || 'sqlite').toLowerCase();
            const formatIcons = {
                sqlite: '💾',
                zip: '🗜️',
                sql: '📜',
                json: '📊',
                csv: '📋'
            };
            const icon = formatIcons[fmt] || '📦';
            const shortSha = b.sha256 ? `${b.sha256.substring(0, 8)}...${b.sha256.substring(b.sha256.length - 8)}` : '';

            return `
                <div class="dr-snapshot-item ${isSafety ? 'safety-item' : ''}">
                    <div class="us-d-flex us-ai-center us-gap-12px us-f-1 us-minw-200px us-maxw-100pc">
                        <div class="us-fs-1_6rem us-bg-bg-slate-100 us-w-44px us-h-44px us-r-10px us-d-flex us-ai-center us-jc-center us-flex-shrink-0">
                            ${icon}
                        </div>
                        <div class="us-minw-0 us-o-hidden us-wb-break-word">
                            <div class="us-d-flex us-ai-center us-gap-8px us-fwr-wrap">
                                <strong class="us-fs-0_9rem us-c-fg-slate-900 us-wb-break-all">${escapeHTML(b.filename)}</strong>
                                <span class="dr-tag tag-${escapeHTML(fmt)}">${escapeHTML(fmt.toUpperCase())}</span>
                                <span class="dr-tag tag-scope">${escapeHTML(b.scope || 'full')}</span>
                                ${isSafety ? `<span class="dr-tag tag-safety">🛡️ ${t('backup.snapshots.safety_rollback')}</span>` : ''}
                            </div>
                            <div class="us-fs-0_78rem us-c-fg-slate-500 us-mt-3px us-d-flex us-ai-center us-gap-10px us-fwr-wrap">
                                <span>🕒 ${escapeHTML(b.created_at)}</span>
                                <span>•</span>
                                <span>⚖️ <strong>${escapeHTML(b.size_kb)} KB</strong></span>
                                ${shortSha ? `<span>•</span> <span title="${escapeHTML(b.sha256)}" class="us-cur-pointer" data-on-click="copyBackupSha" data-args="${escapeHTML(JSON.stringify([b.sha256]))}">🔑 <code class="us-fs-0_75rem">${escapeHTML(shortSha)}</code> 📋</span>` : ''}
                                ${b.note ? `<span>•</span> <span class="us-c-fg-sky-700 us-font-style-italic">"${escapeHTML(b.note)}"</span>` : ''}
                            </div>
                        </div>
                    </div>

                    <div class="dr-snapshot-actions">
                        <a href="/api/system/backup/download?filename=${encodeURIComponent(b.filename)}" download class="btn btn-sm btn-icon" title="${t('backup.snapshots.download')}" aria-label="${t('backup.snapshots.download')}">
                            📥
                        </a>
                        ${(fmt === 'sqlite' || fmt === 'zip') ? `
                            <button type="button" class="btn btn-sm" data-on-click="restoreSelectedBackup" data-args="${escapeHTML(JSON.stringify([b.filename]))}" title="${t('backup.snapshots.restore_tooltip')}">
                                🔄 ${t('backup.snapshots.restore')}
                            </button>
                        ` : ''}
                        <button type="button" class="btn btn-sm btn-icon btn-danger" data-on-click="deleteSelectedBackup" data-args="${escapeHTML(JSON.stringify([b.filename]))}" title="${t('backup.snapshots.delete')}" aria-label="${t('backup.snapshots.delete')}">
                            🗑️
                        </button>
                    </div>
                </div>
            `;
        }).join('');

        container.innerHTML = `
            <div class="us-d-flex us-jc-space-between us-ai-center us-mb-10px">
                <div class="us-fs-0_85rem us-fw-700 us-c-fg-slate-700">
                    ${t('backup.snapshots.list_title', { count: Omnia.backup.state.cachedBackups.length })}
                </div>
                <button type="button" class="btn btn-sm" data-on-click="refreshBackupSnapshots">
                    🔄 ${t('backup.snapshots.refresh')}
                </button>
            </div>
            <div class="us-d-flex us-fd-column us-gap-8px">
                ${itemsHtml}
            </div>
        `;
    }

    function renderUploadTab(container) {
        container.innerHTML = `
            <div class="us-d-flex us-fd-column us-gap-16px">
                <div id="dr-dropzone" class="dr-dropzone" data-on-click="openBackupFilePicker">
                    <div class="us-fs-2_8rem us-mb-8px">📤</div>
                    <h3 class="us-m-0-0-6px-0 us-c-fg-slate-800">${t('backup.import.drop_hint')}</h3>
                    <p class="us-m-0 us-fs-0_82rem us-c-fg-slate-500">${t('backup.import.formats')}</p>
                    <input type="file" id="dr-file-input" class="us-d-none" accept=".db,.zip,.sql" data-on-change="onBackupFileInputChange">
                </div>

                <div id="dr-upload-status" class="us-d-none us-bg-bg-slate-50 us-b-1px-solid-ln-slate-300 us-r-8px us-p-12px us-fs-0_85rem"></div>

                <div class="us-bg-bg-blue-50 us-b-1px-solid-ln-blue-200 us-r-8px us-p-12px-14px us-fs-0_82rem us-c-fg-blue-800">
                    <strong>🛡️ ${t('backup.import.rollback_title')}</strong>
                    <p class="us-m-4px-0-0-0">
                        ${t('backup.import.rollback_desc')}
                    </p>
                </div>
            </div>
        `;

        setupDropzoneHandlers();
    }

    function renderSettingsTab(container) {
        const db = Omnia.backup.state.cachedDbInfo ? Omnia.backup.state.cachedDbInfo.database || {} : {};
        container.innerHTML = `
            <div class="us-d-flex us-fd-column us-gap-16px">
                <!-- DB Health Card -->
                <div class="us-bg-bg-white us-b-1px-solid-ln-slate-200 us-r-10px us-p-16px">
                    <h4 class="us-m-0-0-10px-0 us-fs-0_92rem us-c-fg-slate-900 us-d-flex us-ai-center us-gap-8px">
                        <span>🩺</span> ${t('backup.retention.diagnostics_title')}
                    </h4>
                    <div class="us-d-grid us-gtc-repeat-auto-fit-minmax-180px-1fr us-gap-12px us-fs-0_82rem">
                        <div class="us-bg-bg-slate-50 us-p-8px-12px us-r-6px us-b-1px-solid-ln-slate-200">
                            <div class="us-c-fg-slate-500">${t('backup.retention.path')}</div>
                            <strong class="us-c-fg-slate-900 us-wb-break-all">data/omnia_database.db</strong>
                        </div>
                        <div class="us-bg-bg-slate-50 us-p-8px-12px us-r-6px us-b-1px-solid-ln-slate-200">
                            <div class="us-c-fg-slate-500">${t('backup.retention.db_size')}</div>
                            <strong class="us-c-fg-slate-900">${escapeHTML(db.size_kb || 0)} KB</strong>
                        </div>
                        <div class="us-bg-bg-slate-50 us-p-8px-12px us-r-6px us-b-1px-solid-ln-slate-200">
                            <div class="us-c-fg-slate-500">${t('backup.retention.wal_size')}</div>
                            <strong class="us-c-fg-slate-900">${escapeHTML(db.wal_size_kb || 0)} KB</strong>
                        </div>
                        <div class="us-bg-bg-slate-50 us-p-8px-12px us-r-6px us-b-1px-solid-ln-slate-200">
                            <div class="us-c-fg-slate-500">${t('backup.retention.journal_mode')}</div>
                            <strong class="us-c-fg-emerald-600">${escapeHTML(db.journal_mode ? db.journal_mode.toUpperCase() : 'WAL')}</strong>
                        </div>
                        <div class="us-bg-bg-slate-50 us-p-8px-12px us-r-6px us-b-1px-solid-ln-slate-200">
                            <div class="us-c-fg-slate-500">${t('backup.retention.integrity')}</div>
                            <strong class="dr-integrity-value ${db.integrity === 'ok' ? 'is-ok' : 'is-bad'}">✓ ${escapeHTML(db.integrity || 'ok')}</strong>
                        </div>
                    </div>
                </div>

                <!-- Retention Policy Card -->
                <div class="us-bg-bg-white us-b-1px-solid-ln-slate-200 us-r-10px us-p-16px">
                    <h4 class="us-m-0-0-10px-0 us-fs-0_92rem us-c-fg-slate-900 us-d-flex us-ai-center us-gap-8px">
                        <span>🧹</span> ${t('backup.retention.policy_title')}
                    </h4>
                    <p class="us-m-0-0-12px-0 us-fs-0_82rem us-c-fg-slate-500">
                        ${t('backup.retention.policy_desc')}
                    </p>
                    <div class="us-d-flex us-ai-center us-gap-12px us-fwr-wrap">
                        <label class="us-fs-0_85rem us-fw-600 us-c-fg-slate-700">
                            ${t('backup.retention.keep_count')}
                        </label>
                        <select id="dr-retention-count" class="us-p-6px-12px us-b-1px-solid-ln-slate-300 us-r-6px us-fw-700">
                            <option value="5">5</option>
                            <option value="10" selected>10</option>
                            <option value="20">20</option>
                            <option value="50">50</option>
                        </select>
                        <button type="button" class="btn btn-primary" data-on-click="applyBackupRetention">
                            🧹 ${t('backup.retention.apply')}
                        </button>
                    </div>
                </div>
            </div>
        `;
    }



    function setupDropzoneHandlers() {
        const dropzone = document.getElementById('dr-dropzone');
        if (!dropzone) return;

        ['dragenter', 'dragover'].forEach(name => {
            dropzone.addEventListener(name, (e) => {
                e.preventDefault();
                dropzone.classList.add('drag-over');
            }, false);
        });

        ['dragleave', 'drop'].forEach(name => {
            dropzone.addEventListener(name, (e) => {
                e.preventDefault();
                dropzone.classList.remove('drag-over');
            }, false);
        });

        dropzone.addEventListener('drop', (e) => {
            const dt = e.dataTransfer;
            if (dt && dt.files) {
                Omnia.backup.handleFileSelect(dt.files);
            }
        }, false);
    }



    window.copyBackupSha = function(sha) {
        navigator.clipboard.writeText(sha);
        if (typeof window.showToast === 'function') window.showToast(t('backup.snapshots.sha_copied'), 'success');
    };
    window.refreshBackupSnapshots = () => Omnia.backup.refreshData().then(() => window.switchBackupTab('snapshots'));
    window.openBackupFilePicker = () => document.getElementById('dr-file-input').click();
    window.onBackupFileInputChange = function() {
        Omnia.backup.handleFileSelect(this.files);
    };

    Omnia.backup.renderExportTab = renderExportTab;
    Omnia.backup.renderSnapshotsTab = renderSnapshotsTab;
    Omnia.backup.renderUploadTab = renderUploadTab;
    Omnia.backup.renderSettingsTab = renderSettingsTab;

})(window);
