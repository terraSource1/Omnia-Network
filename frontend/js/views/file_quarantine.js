// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Scan: "Quarantined files" panel (session 19l), shown to Admins under the scan.
// GET /api/security/quarantined-files lists the files Omnia Scan moved to its quarantine folder
// (original path, size, SHA-256, detection, date). "Restore" (POST .../:id/restore) puts a file
// back only at its original path and only when that path is free; "Delete for good" (DELETE
// .../:id) erases it. Both ask first. Omnia never opens or runs a quarantined file.
// Paths and detections come from scanned files: escaped.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const API = '/api/security/quarantined-files';
    // refusal codes of backend/src/file_quarantine.rs with a text of their own
    const ERROR_KEYS = {
        restore_target_exists: 'dirscan.qfiles.error.restore_target_exists',
        restore_folder_missing: 'dirscan.qfiles.error.restore_folder_missing',
        restore_protected_path: 'dirscan.qfiles.error.restore_protected_path',
        quarantined_file_missing: 'dirscan.qfiles.error.quarantined_file_missing',
        quarantined_file_not_found: 'dirscan.qfiles.error.quarantined_file_not_found',
        restore_failed: 'dirscan.qfiles.error.restore_failed',
        delete_failed: 'dirscan.qfiles.error.delete_failed'
    };
    const UNITS = ['B', 'KB', 'MB', 'GB'];
    const state = { slot: null, items: null, total: 0, error: false, busy: false };

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    function isAdmin() {
        return typeof window.canDo === 'function' && window.canDo('admin');
    }

    function size(bytes) {
        let n = Number(bytes);
        if (!Number.isFinite(n) || n < 0) return '—';
        let unit = 0;
        while (n >= 1024 && unit < UNITS.length - 1) {
            n /= 1024;
            unit += 1;
        }
        return `${unit ? n.toFixed(1) : n} ${UNITS[unit]}`;
    }

    function date(value) {
        const d = new Date(String(value || ''));
        return Number.isNaN(d.getTime()) ? String(value || '—') : d.toLocaleString();
    }

    function row(item) {
        const id = esc(JSON.stringify([Number(item.id)]));
        const disabled = state.busy ? 'disabled' : '';
        const restore = item.present
            ? `<button type="button" class="btn btn-sm" data-on-click="Omnia.dirScan.quarantine.restore" data-args="${id}" ${disabled}>${esc(t('dirscan.qfiles.restore'))}</button>`
            : `<span class="tn-muted">${esc(t('dirscan.qfiles.missing'))}</span>`;
        return `<tr>
            <td class="qfiles-path">${esc(item.original_path)}</td>
            <td>${esc(size(item.size))}</td>
            <td class="qfiles-hash">${esc(item.sha256 || '—')}</td>
            <td>${esc(item.detection || '—')}</td>
            <td class="tn-muted">${esc(date(item.quarantined_at))}</td>
            <td class="qfiles-actions">${restore}
                <button type="button" class="btn btn-sm qfiles-delete" data-on-click="Omnia.dirScan.quarantine.remove" data-args="${id}" ${disabled}>${esc(t('dirscan.qfiles.delete'))}</button></td>
        </tr>`;
    }

    function body() {
        if (state.error) return `<p class="qfiles-warn" role="alert">${esc(t('dirscan.qfiles.error'))}</p>`;
        if (!state.items) return `<p class="tn-muted">${esc(t('loading'))}</p>`;
        if (!state.items.length) return `<p class="tn-muted">${esc(t('dirscan.qfiles.none'))}</p>`;
        const cols = ['dirscan.qfiles.col.path', 'dirscan.qfiles.col.size', 'dirscan.qfiles.col.sha256', 'dirscan.qfiles.col.detection',
            'dirscan.qfiles.col.date', 'dirscan.qfiles.col.actions'].map(key => `<th scope="col">${esc(t(key))}</th>`).join('');
        const more = state.total > state.items.length
            ? `<p class="tn-muted">${esc(t('dirscan.qfiles.more', { shown: state.items.length, total: state.total }))}</p>` : '';
        return `${more}<div class="qfiles-table-wrap"><table class="qfiles-table"><thead><tr>${cols}</tr></thead>
            <tbody>${state.items.map(row).join('')}</tbody></table></div>`;
    }

    function render() {
        if (!state.slot) return;
        state.slot.innerHTML = `
            <section class="qfiles-card" aria-labelledby="qfiles-title">
                <h3 id="qfiles-title">🗄️ ${esc(t('dirscan.qfiles.title'))}</h3>
                <p class="tn-muted">${esc(t('dirscan.qfiles.intro'))}</p>
                ${body()}
            </section>`;
    }

    async function load() {
        try {
            const data = await Omnia.api.get(API);
            state.items = data && Array.isArray(data.items) ? data.items : [];
            state.total = Number(data && data.total) || state.items.length;
            state.error = false;
        } catch (e) {
            console.debug('Quarantined files not loaded', e);
            state.error = true;
        }
        render();
    }

    function itemOf(id) {
        return (state.items || []).find(item => Number(item.id) === Number(id));
    }

    // asks first, sends the request, shows the code's text on a refusal, then reloads the list
    async function act(id, dialog, request, doneText) {
        const item = itemOf(id);
        if (!item || state.busy) return;
        const confirmed = await window.showConfirmDialog({
            title: t(dialog.title),
            message: t(dialog.text, { path: item.original_path }),
            confirmText: t(dialog.button),
            cancelText: t('cancel')
        });
        if (!confirmed) return;
        state.busy = true;
        render();
        try {
            const res = await request(item);
            if (res.ok) {
                window.showToast(t(doneText, { path: item.original_path }), 'success');
            } else {
                const code = res.data && (res.data.code || res.data.detail);
                window.showToast(t(ERROR_KEYS[code] || 'dirscan.qfiles.error'), 'error', 7000);
            }
        } catch (e) {
            window.showToast(t('dirscan.qfiles.error'), 'error');
        } finally {
            state.busy = false;
        }
        await load();
    }

    function restore(id) {
        return act(id, { title: 'dirscan.qfiles.confirm_restore_title', text: 'dirscan.qfiles.confirm_restore_text', button: 'dirscan.qfiles.restore' },
            item => Omnia.api.post(`${API}/${encodeURIComponent(item.id)}/restore`, {}, { withStatus: true }), 'dirscan.qfiles.restored');
    }

    function remove(id) {
        return act(id, { title: 'dirscan.qfiles.confirm_delete_title', text: 'dirscan.qfiles.confirm_delete_text', button: 'dirscan.qfiles.delete' },
            item => Omnia.api.delete(`${API}/${encodeURIComponent(item.id)}`, undefined, { withStatus: true }), 'dirscan.qfiles.deleted');
    }

    // only Admins quarantine, restore or delete files (and only they may read the list)
    function mount(slot) {
        state.slot = slot;
        if (!slot) return Promise.resolve();
        if (!isAdmin()) {
            slot.innerHTML = '';
            return Promise.resolve();
        }
        state.items = null;
        state.error = false;
        state.busy = false;
        render();
        return load();
    }

    Omnia.dirScan = Omnia.dirScan || {};
    Omnia.dirScan.quarantine = { mount, restore, remove, reload: load };
})(window);
