// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Central system notification (ping results, settings, backups)
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

// File scope: only the explicit window.* assignments below are global.
(function() {
// ================= Azioni Operative & Modali =================

// Close action of the notification buttons (data-on-click, `this` is the button)
window.closeITPingModalCard = function() {
    this.closest('.it-ping-modal-card').remove();
};

// Notifica In-System moderna per feedback operativi (posizionata centralmente)
function showSystemNotification(params) {
    let container = document.getElementById('it-system-notification-container');
    if (!container) {
        container = document.createElement('div');
        container.id = 'it-system-notification-container';
        document.body.appendChild(container);
    }
    // Posizionamento al centro esatto dello schermo
    container.style.position = 'fixed';
    container.style.top = '50%';
    container.style.left = '50%';
    container.style.transform = 'translate(-50%, -50%)';
    container.style.right = 'auto';
    container.style.bottom = 'auto';
    container.style.zIndex = '99999';
    container.style.display = 'flex';
    container.style.flexDirection = 'column';
    container.style.alignItems = 'center';
    container.style.justifyContent = 'center';
    container.style.maxWidth = '480px';
    container.style.width = 'calc(100vw - 40px)';
    container.style.pointerEvents = 'none';

    // Rimuove eventuali toast precedenti per avere un unico pop-up centrale pulito
    container.innerHTML = '';

    const toast = document.createElement('div');
    toast.className = 'it-ping-modal-card';
    toast.style.pointerEvents = 'auto';
    toast.style.background = params.isError ? 'var(--bg-rose-50)' : 'var(--bg-white)';
    toast.style.border = params.isError ? '1.5px solid var(--ln-rose-200)' : '1.5px solid var(--ln-slate-200)';
    toast.style.borderLeft = params.isError ? '6px solid var(--ln-red-500)' : '6px solid var(--ln-emerald-500)';
    toast.style.borderRadius = '16px';
    toast.style.boxShadow = '0 25px 50px -12px rgba(15, 23, 42, 0.35), 0 0 0 1px rgba(0, 0, 0, 0.05)';
    toast.style.padding = '22px 24px';
    toast.style.fontFamily = 'var(--font-sans)';
    toast.style.transition = 'all 0.35s cubic-bezier(0.16, 1, 0.3, 1)';
    toast.style.transform = 'scale(0.9)';
    toast.style.opacity = '0';
    toast.style.width = '100%';

    if (params.isError) {
        toast.innerHTML = `
            <div class="us-d-flex us-jc-space-between us-ai-flex-start us-gap-14px">
                <div class="us-d-flex us-gap-14px us-ai-flex-start">
                    <span class="us-fs-1_6rem us-lh-1">⚠️</span>
                    <div>
                        <div class="us-fw-700 us-c-fg-red-800 us-fs-1_05rem">${escapeHTML(params.title || t('error'))}</div>
                        <div class="us-c-fg-red-700 us-fs-0_88rem us-mt-6px us-lh-1_4">${escapeHTML(params.errorMessage)}</div>
                    </div>
                </div>
                <button class="btn btn-ghost btn-icon" data-on-click="closeITPingModalCard" title="${t('it.assets.notice.close')}">&times;</button>
            </div>
            <div class="us-d-flex us-jc-flex-end us-mt-16px">
                <button class="btn" data-on-click="closeITPingModalCard">${t('it.assets.notice.close')}</button>
            </div>
        `;
    } else {
        toast.innerHTML = `
            <div class="us-d-flex us-jc-space-between us-ai-flex-start us-gap-14px">
                <div class="us-d-flex us-gap-14px us-ai-flex-start">
                    <span class="us-fs-1_6rem us-lh-1">⚡</span>
                    <div>
                        <div class="us-fw-700 us-c-fg-slate-900 us-fs-1_05rem">${escapeHTML(params.title || t('it_ping_notice_title'))}</div>
                        <div class="us-c-fg-slate-500 us-fs-0_88rem us-mt-4px us-lh-1_4">${escapeHTML(params.desc || t('it_ping_notice_desc'))}</div>
                        ${params.scanned === undefined ? '' : `<div class="us-d-flex us-gap-10px us-mt-14px us-fwr-wrap">
                            <span class="us-bg-bg-slate-100 us-c-fg-slate-700 us-fs-0_82rem us-fw-700 us-p-6px-12px us-r-8px us-d-inline-flex us-ai-center us-gap-5px">
                                <span>📋</span> ${t('it_ping_scanned')}: ${escapeHTML(params.scanned)}
                            </span>
                            <span class="us-bg-bg-green-100 us-c-fg-green-700 us-fs-0_82rem us-fw-700 us-p-6px-12px us-r-8px us-d-inline-flex us-ai-center us-gap-5px">
                                <span>🟢</span> Online: ${escapeHTML(params.online)}
                            </span>
                            <span class="us-bg-bg-red-100 us-c-fg-red-700 us-fs-0_82rem us-fw-700 us-p-6px-12px us-r-8px us-d-inline-flex us-ai-center us-gap-5px">
                                <span>🔴</span> Offline: ${escapeHTML(params.offline)}
                            </span>
                        </div>`}
                    </div>
                </div>
                <button class="btn btn-ghost btn-icon" data-on-click="closeITPingModalCard" title="${t('it.assets.notice.close')}">&times;</button>
            </div>
            <div class="us-d-flex us-jc-flex-end us-mt-16px">
                <button class="btn btn-primary" data-on-click="closeITPingModalCard">OK</button>
            </div>
        `;
    }

    container.appendChild(toast);
    requestAnimationFrame(() => {
        toast.style.transform = 'scale(1)';
        toast.style.opacity = '1';
    });

    setTimeout(() => {
        if (toast.parentElement) {
            toast.style.transform = 'scale(0.9)';
            toast.style.opacity = '0';
            setTimeout(() => toast.remove(), 350);
        }
    }, 6000);
}

// Used by many settings, IT and backup modules
window.showSystemNotification = showSystemNotification;
})();
