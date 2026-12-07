// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Cable & Interface Diagnostics Modal
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    window.openCableDiagnosticsOverview = async function() {
        const modalArea = document.getElementById('modal-content-area');
        if (!modalArea) return;

        modalArea.innerHTML = `<div class="us-ta-center us-p-20px">🔬 ${t('cable.overview.loading')}</div>`;

        try {
            const data = await Omnia.api.get('/api/security/cable-diagnostics').catch(Omnia.api.errorBody);
            const ifaces = data.interfaces || [];

            modalArea.innerHTML = `
                <div class="us-bb-1px-solid-ln-slate-300 us-pb-8px us-mb-14px us-d-flex us-jc-space-between us-ai-center">
                    <div class="us-d-flex us-ai-center us-gap-8px">
                        <span class="us-fs-1_25rem">🔬</span>
                        <div>
                            <h3 class="us-m-0 us-fs-1_05rem us-c-fg-slate-900">${t('cable.overview.title')}</h3>
                            <div class="us-fs-0_74rem us-c-fg-slate-500">${t('cable.overview.subtitle')}</div>
                        </div>
                    </div>
                    <button type="button" class="btn btn-sm" data-on-click="handleNotificationBellClick">
                        ← ${t('cable.overview.back')}
                    </button>
                </div>
                <div class="us-maxh-380px us-oy-auto us-d-flex us-fd-column us-gap-8px">
                    ${ifaces.length === 0 ? `<div class="us-ta-center us-c-fg-slate-500 us-p-20px">${t(data.reason === 'not_available_on_os' ? 'cable.overview.not_available_on_os' : 'cable.overview.no_interfaces')}</div>` : ''}
                    ${ifaces.map(i => {
                        const isFault = i.status === 'FAULT_SUSPECTED';
                        const isDegraded = i.status === 'DEGRADED';
                        const badgeState = isFault ? 'is-fault' : (isDegraded ? 'is-degraded' : 'is-ok');
                        const statusLabel = isFault ? t('cable.status.fault_suspected') : (isDegraded ? t('cable.status.degraded') : t('cable.status.optimal'));

                        return `
                            <div class="us-b-1px-solid-ln-slate-200 us-r-6px us-p-10px us-bg-bg-slate-50 us-d-flex us-jc-space-between us-ai-center">
                                <div>
                                    <div class="us-d-flex us-ai-center us-gap-6px">
                                        <strong class="us-c-fg-slate-900">${escapeHTML(i.interface)}</strong>
                                        <span class="cable-status-badge ${badgeState}">${statusLabel}</span>
                                        <span class="us-fs-0_75rem us-c-fg-slate-500">${escapeHTML(i.speed || 'N/A')}</span>
                                    </div>
                                    <div class="us-fs-0_75rem us-c-fg-slate-600 us-mt-4px">
                                        ${t('cable.iface.rx_errors')}: <b>${escapeHTML(i.rx_errors || 0)}</b> | ${t('cable.iface.crc_errors')}: <b>${escapeHTML(i.crc_errors || 0)}</b> | ${t('cable.iface.drops')}: <b>${escapeHTML(i.rx_dropped || 0)}</b>
                                    </div>
                                    <div class="us-fs-0_72rem us-c-fg-slate-500 us-mt-2px">
                                        ${t('cable.iface.cable_type')}: ${escapeHTML(i.cable_type || 'Ethernet')} | ${t('cable.iface.last_tdr')}: ${i.last_test ? new Date(i.last_test).toLocaleTimeString() : t('cable.iface.never')}
                                    </div>
                                </div>
                                <div>
                                    <button type="button" class="btn btn-primary btn-sm" data-on-click="runInterfaceCableTest" data-args="${escapeHTML(JSON.stringify([String((i.interface) ?? '')]))}">
                                        ${t('cable.iface.test_button')}
                                    </button>
                                </div>
                            </div>
                        `;
                    }).join('')}
                </div>
                <div class="us-bt-1px-solid-ln-slate-200 us-pt-10px us-mt-10px us-d-flex us-jc-flex-end">
                    <button type="button" class="panel-btn" data-on-click="hideModalOverlay">
                        ${t('close')}
                    </button>
                </div>
            `;
            document.getElementById('modal-overlay').style.display = 'flex';
        } catch(e) {
            modalArea.innerHTML = `<div class="us-c-fg-red-600 us-p-20px">${t('cable.overview.load_error', { error: escapeHTML(e.message) })}</div>`;
        }
    };

    window.runInterfaceCableTest = async function(iface) {
        if (typeof window.showToast === 'function') {
            window.showToast(t('cable.test.running', { iface: iface }), 'info');
        }

        try {
            const body = await Omnia.api.post('/api/security/cable-test', { interface: iface });
            const d = body.data || {};
            let msg = `${d.summary || d.error || t('cable.test.completed')}`;
            if (d.pairs && Object.keys(d.pairs).length > 0) {
                msg += "\n" + Object.entries(d.pairs).map(([k, v]) => `${k}: ${v}`).join("\n");
            }
            window.showAlertDialog({ title: t('cable.test.result_title', { iface: iface }), message: msg });
            window.openCableDiagnosticsOverview();
        } catch(e) {
            window.showAlertDialog({ message: t('cable.test.error', { error: e.message }), variant: 'error' });
        }
    };

})(window);
