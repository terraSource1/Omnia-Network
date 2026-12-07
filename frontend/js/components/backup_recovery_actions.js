// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Backup & Disaster Recovery Actions & Operations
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

    // Omnia's own notice instead of a browser alert(); the texts are escaped by showSystemNotification
    function notify(title, desc, isError) {
        if (typeof window.showSystemNotification === 'function') {
            window.showSystemNotification({ title, desc, isError: !!isError });
        } else {
            window.showAlertDialog({ title, message: desc || '', variant: isError ? 'danger' : 'info' });
        }
    }

    // Names of the nightly automatic copies, the only files the cleanup deletes (auto_backup::is_auto_copy)
    const AUTO_COPY = /^omnia_auto_full_\d{8}_\d{6}\.zip$/;

    window.selectBackupFormat = function(fmt) {
        Omnia.backup.state.selectedFormat = fmt;
        document.querySelectorAll('.dr-format-card').forEach(c => c.classList.remove('selected'));
        this.classList.add('selected');
    };

    window.selectBackupScope = function(scope) {
        Omnia.backup.state.selectedScope = scope;
        document.querySelectorAll('.dr-scope-opt').forEach(c => c.classList.remove('checked'));
        this.classList.add('checked');
    };

    window.executeCreateBackup = async function(shouldDownload = true) {
        const noteInput = document.getElementById('dr-backup-note');
        const note = noteInput ? noteInput.value.trim() : '';

        try {
            const data = await Omnia.api.post('/api/system/backup/create', {
                format: Omnia.backup.state.selectedFormat,
                scope: Omnia.backup.state.selectedScope,
                note: note
            }).catch(Omnia.api.failWith(t('backup.export.failed')));
            await Omnia.backup.refreshData();

            if (shouldDownload) {
                const link = document.createElement('a');
                link.href = `/api/system/backup/download?filename=${encodeURIComponent(data.filename)}`;
                link.download = data.filename;
                document.body.appendChild(link);
                link.click();
                document.body.removeChild(link);
            }

            notify(t('backup.export.created_title'), `${data.filename} (${data.size_kb} KB)`);

            window.switchBackupTab('snapshots');

        } catch (e) {
            notify(t('error'), t('backup.export.error', { error: e.message }), true);
        }
    };

    window.restoreSelectedBackup = async function(filename) {
        const confirmed = await window.showConfirmDialog({
            title: t('backup.restore.confirm_title'),
            message: t('backup.restore.confirm_message', { file: escapeHTML(filename) }),
            variant: 'warning',
            confirmText: t('backup.restore.confirm_button')
        });

        if (!confirmed) return;

        try {
            const data = await Omnia.api.post('/api/system/backup/restore', { filename: filename })
                .catch(Omnia.api.failWith(t('backup.restore.failed')));

            await window.showAlertDialog({ message: t('backup.restore.done', { file: data.safety_rollback }), variant: 'success' });
            // a restore ends every session, this one included: log in again on the restored database
            window.location.href = 'login.html';

        } catch (e) {
            notify(t('error'), t('backup.restore.error', { error: e.message }), true);
        }
    };

    window.deleteSelectedBackup = async function(filename) {
        const confirmed = await window.showConfirmDialog({
            title: t('backup.delete.confirm_title'),
            message: t('backup.delete.confirm_message', { file: escapeHTML(filename) }),
            variant: 'danger',
            confirmText: t('backup.delete.confirm_button')
        });

        if (!confirmed) return;

        try {
            const { ok } = await Omnia.api.delete(`/api/system/backup/${encodeURIComponent(filename)}`, undefined, { withStatus: true });
            if (ok) {
                await Omnia.backup.refreshData();
                window.switchBackupTab('snapshots');
                if (typeof window.loadBackupsList === 'function') window.loadBackupsList();
                notify(t('backup.delete.done_title'), filename);
            } else {
                notify(t('error'), t('backup.snapshots.delete_error'), true);
            }
        } catch (e) {
            notify(t('error'), t('backup.error', { error: e.message }), true);
        }
    };

    window.applyBackupRetention = async function() {
        const sel = document.getElementById('dr-retention-count');
        const count = sel ? parseInt(sel.value, 10) : 10;
        await Omnia.backup.refreshData();
        const autoCopies = (Omnia.backup.state.cachedBackups || []).filter(b => AUTO_COPY.test(String(b.filename || '')));
        const toDelete = Math.max(0, autoCopies.length - count);
        if (toDelete === 0) {
            notify(t('backup.retention.title_done'), t('backup.retention.nothing', { keep: count }));
            return;
        }
        const confirmed = await window.showConfirmDialog({
            title: t('backup.retention.confirm_title'),
            message: t('backup.retention.confirm_message', { count: toDelete, keep: count }),
            variant: 'danger',
            confirmText: t('backup.retention.confirm_button')
        });
        if (!confirmed) return;
        try {
            const { ok, data } = await Omnia.api.post('/api/system/backup/cleanup', { keep_count: count }, { withStatus: true });
            if (ok) {
                notify(t('backup.retention.title_done'), t('backup.retention.done', { deleted: data.deleted_count, remaining: data.remaining_count }));
                await Omnia.backup.refreshData();
                window.switchBackupTab('snapshots');
            } else {
                notify(t('error'), t('backup.retention.failed'), true);
            }
        } catch (e) {
            notify(t('error'), t('backup.error', { error: e.message }), true);
        }
    };

    Omnia.backup.handleFileSelect = async function(files) {
        if (!files || files.length === 0) return;
        const file = files[0];
        const statusEl = document.getElementById('dr-upload-status');
        if (statusEl) {
            statusEl.style.display = 'block';
            statusEl.innerHTML = `⏳ ${t('backup.import.uploading')}`;
        }

        const formData = new FormData();
        formData.append('file', file);

        try {
            const data = await Omnia.api.post('/api/system/backup/upload', formData)
                .catch(Omnia.api.failWith(t('backup.import.failed')));
            if (statusEl) {
                statusEl.innerHTML = `
                    <div class="us-c-fg-emerald-600 us-fw-700">✓ ${t('backup.import.uploaded')}</div>
                    <div class="us-c-fg-slate-600 us-mt-4px">${escapeHTML(data.filename)} (${escapeHTML(data.size_kb)} KB) • SHA256: <code>${escapeHTML(data.sha256 ? data.sha256.substring(0,16) : '')}...</code></div>
                    <button type="button" class="btn btn-primary btn-sm" data-on-click="restoreSelectedBackup" data-args="${escapeHTML(JSON.stringify([String((data.filename) ?? '')]))}">
                        🔄 ${t('backup.import.restore_now')}
                    </button>
                `;
            }

            await Omnia.backup.refreshData();

        } catch (e) {
            if (statusEl) {
                statusEl.innerHTML = `<span class="us-c-fg-red-600 us-fw-700">✗ ${t('backup.import.error', { error: escapeHTML(e.message) })}</span>`;
            }
        }
    };



})(window);
