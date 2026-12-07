// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Core: confirmation and alert dialogs (Promise based), used instead of the browser's alert/confirm/prompt.
// Options: title, message, subtitle, detailsHtml (escaped by the caller), confirmText, cancelText,
// danger: true for destructive actions (red button: give it a verb, e.g. "Terminate process"), variant, showCancel.
// showAlertDialog(message) informs; showAlertDialog({ message, variant: 'error' }) reports a failure.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)
Omnia.dialogs = Omnia.dialogs || {};

window.showConfirmDialog = function(options) {
    return new Promise((resolve) => {
        let opts = {};
        if (typeof options === 'string') {
            opts = { message: options };
        } else if (options && typeof options === 'object') {
            opts = { ...options };
        }

        const message = opts.message || '';

        // Detect if danger / deletion
        let isDanger = opts.danger !== undefined ? !!opts.danger : opts.isDanger;
        const combined = ((opts.title || '') + ' ' + message).toLowerCase();
        const looksLikeDeletion = ['lösch', 'elimin', 'cancell', 'entfern', 'remov', 'rimuov', 'delet', 'supprim', 'borrar'].some(w => combined.includes(w));
        if (isDanger === undefined) {
            if (opts.variant === 'danger') {
                isDanger = true;
            } else if (['primary', 'info', 'warning', 'success', 'error'].includes(opts.variant)) {
                isDanger = false;
            } else {
                isDanger = looksLikeDeletion;
            }
        }

        const variant = opts.variant || (isDanger ? 'danger' : 'primary');
        const showCancel = opts.showCancel !== false;

        // Visual configurations based on variant
        let icon = opts.icon;
        let iconKind = 'is-primary';
        let defaultTitle = t('common.dialog.confirm_action');
        let defaultConfirm = t('common.dialog.confirm');

        if (variant === 'danger' || isDanger) {
            if (!icon) icon = '🗑️';
            iconKind = 'is-danger';
            // a dangerous action that is not a deletion (revoke, stop, reset) keeps a neutral title and button
            if (looksLikeDeletion) {
                defaultTitle = t('common.dialog.confirm_deletion');
                defaultConfirm = t('common.dialog.delete');
            } else {
                if (!opts.icon) icon = '⚠️';
                defaultConfirm = t('common.dialog.confirm');
            }
        } else if (variant === 'warning') {
            if (!icon) icon = '⚠️';
            iconKind = 'is-warning';
            defaultTitle = t('common.dialog.warning');
            defaultConfirm = t('common.dialog.proceed');
        } else if (variant === 'success') {
            if (!icon) icon = '✅';
            iconKind = 'is-success';
            defaultTitle = t('common.dialog.success');
            defaultConfirm = 'OK';
        } else if (variant === 'error') {
            if (!icon) icon = '⚠️';
            iconKind = 'is-error';
            defaultTitle = t('common.dialog.error');
            defaultConfirm = t('common.dialog.understood');
        } else if (variant === 'info') {
            if (!icon) icon = 'ℹ️';
            iconKind = 'is-info';
            defaultTitle = t('common.dialog.information');
            defaultConfirm = t('common.dialog.understood');
        } else {
            // primary
            if (!icon) icon = '⚡';
        }

        const title = opts.title || defaultTitle;
        const confirmText = opts.confirmText || defaultConfirm;
        const cancelText = opts.cancelText || t('common.dialog.cancel');
        const subtitle = opts.subtitle ? String(opts.subtitle) : '';
        // detailsHtml is inserted as raw HTML on purpose (formatted lists). Callers must escape every
        // value that is not a constant or a t(...) string (action_log.js passes an agent's request escaped by mcp_labels.js).
        const detailsHtml = opts.detailsHtml || '';

        let overlay = document.getElementById('omnia-confirm-dialog-overlay');
        if (!overlay) {
            overlay = document.createElement('div');
            overlay.id = 'omnia-confirm-dialog-overlay';
            overlay.style.cssText = 'position:fixed; top:0; left:0; width:100vw; height:100vh; background:rgba(15,23,42,0.65); backdrop-filter:blur(6px); -webkit-backdrop-filter:blur(6px); z-index:999999; display:flex; justify-content:center; align-items:center; opacity:0; transition:opacity 0.2s cubic-bezier(0.16,1,0.3,1);';
            document.body.appendChild(overlay);
        }

        const esc = window.escapeHTML || ((s) => String(s || ''));

        overlay.innerHTML = `
            <div class="us-bg-bg-white us-r-14px us-b-1px-solid-ln-slate-300 us-sh-0-25px-50px-12px-rgba-15-23-42-0_35-0-0-0-1px-rgba-15- us-w-500px us-maxw-92pc us-p-24px us-c-fg-slate-900 us-transform-scale-0_95 us-transition-transform-0_2s-cubic-bezier-0_16-1-0_3-1 us-ff-font-sans us-pos-relative" id="omnia-confirm-dialog-box" role="dialog" aria-modal="true">
                <button type="button" id="omnia-confirm-close-x" class="btn btn-ghost btn-icon btn-sm omnia-dialog-close" aria-label="${esc(t('close'))}">✕</button>
                <div class="us-d-flex us-ai-flex-start us-gap-16px us-mb-12px">
                    <div class="omnia-dialog-icon ${iconKind}">
                        ${esc(icon)}
                    </div>
                    <div class="us-f-1 us-pr-16px">
                        <h3 class="us-m-0-0-6px-0 us-fs-1_18rem us-fw-700 us-c-fg-slate-900 us-lh-1_35">${esc(title)}</h3>
                        ${subtitle ? `<div class="us-d-inline-block us-fs-0_75rem us-fw-700 us-c-fg-sky-700 us-bg-bg-sky-100 us-p-2px-8px us-r-6px us-b-1px-solid-ln-sky-200 us-mb-8px">${esc(subtitle)}</div>` : ''}
                        <p class="us-m-0 us-fs-0_92rem us-c-fg-slate-600 us-lh-1_5 us-ws-pre-line">${esc(message)}</p>
                    </div>
                </div>
                ${detailsHtml ? `<div class="us-bg-bg-slate-50 us-b-1px-solid-ln-slate-200 us-r-8px us-p-12px us-m-14px-0 us-fs-0_86rem us-c-fg-slate-700">${detailsHtml}</div>` : ''}
                <div class="us-d-flex us-jc-flex-end us-gap-10px us-mt-20px us-bt-1px-solid-ln-slate-100 us-pt-16px">
                    ${showCancel ? `
                        <button type="button" id="omnia-confirm-cancel-btn" class="btn">${esc(cancelText)}</button>
                    ` : ''}
                    <button type="button" id="omnia-confirm-ok-btn" class="btn ${variant === 'danger' || isDanger ? 'btn-danger' : 'btn-primary'}">${esc(confirmText)}</button>
                </div>
            </div>
        `;

        overlay.style.display = 'flex';
        void overlay.offsetWidth;
        overlay.style.opacity = '1';
        const box = document.getElementById('omnia-confirm-dialog-box');
        if (box) box.style.transform = 'scale(1)';

        const okBtn = document.getElementById('omnia-confirm-ok-btn');
        const cancelBtn = document.getElementById('omnia-confirm-cancel-btn');
        const closeX = document.getElementById('omnia-confirm-close-x');

        if (okBtn) okBtn.focus();

        let resolved = false;
        function cleanup(result) {
            if (resolved) return;
            resolved = true;
            document.removeEventListener('keydown', keyHandler);
            overlay.style.opacity = '0';
            if (box) box.style.transform = 'scale(0.95)';
            setTimeout(() => {
                overlay.style.display = 'none';
                resolve(result);
            }, 180);
        }

        function keyHandler(e) {
            if (e.key === 'Escape') {
                e.preventDefault();
                cleanup(false);
            } else if (e.key === 'Enter' && !e.shiftKey && !e.ctrlKey) {
                const active = document.activeElement;
                if (active !== cancelBtn) {
                    e.preventDefault();
                    cleanup(true);
                }
            }
        }
        document.addEventListener('keydown', keyHandler);

        if (cancelBtn) cancelBtn.onclick = () => cleanup(false);
        if (closeX) closeX.onclick = () => cleanup(false);
        if (okBtn) okBtn.onclick = () => cleanup(true);
        overlay.onclick = (e) => {
            if (e.target === overlay) cleanup(false);
        };
    });
};

Omnia.dialogs.showConfirmModal = window.showConfirmDialog;
window.showAlertDialog = function(options) {
    if (typeof options === 'string') {
        return window.showConfirmDialog({ message: options, showCancel: false, variant: 'info' });
    }
    // an alert only informs: its single button closes it ("OK"), whatever the variant
    return window.showConfirmDialog({ confirmText: t('common.dialog.understood'), ...options, showCancel: false });
};
