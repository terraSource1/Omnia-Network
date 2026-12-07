// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - IP Context: Local Security Modal and Host Audit
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window, document) {
    'use strict';
    Omnia.ipContext = Omnia.ipContext || {};

    /**
     * MODALE UNIVERSALE SICUREZZA LOCALE & ANALISI HOST
     * Sostituisce i servizi esterni (Shodan, Censys, FOFA, ZoomEye) con strumenti 100% locali:
     * Port scan interno, misurazione latenza RTT, Hostname/PTR e certificati SSL. Nessuna ricerca esterna.
     */
    window.openLocalSecurityModal = function(target) {
        target = String(target || (window.OmniaIPContext && window.OmniaIPContext.currentIP) || '').trim();
        if (!target) {
            if (typeof window.showToast === 'function') window.showToast(t('ip_context.toast.enter_valid_ip'), 'warning');
            return;
        }
        const isPrivate = typeof Omnia.ipContext.isPrivateIp === 'function' ? Omnia.ipContext.isPrivateIp(target) : true;

        const overlay = document.getElementById('modal-overlay');
        const modal = document.getElementById('modal-content-area');
        if (!overlay || !modal) return;

        modal.style.maxWidth = '840px';
        modal.style.width = '95%';

        modal.innerHTML = `
            <div class="us-d-flex us-fd-column us-gap-14px">
                <!-- Header -->
                <div class="us-d-flex us-jc-space-between us-ai-center us-bb-1px-solid-ln-slate-300 us-pb-12px">
                    <div>
                        <div class="us-fs-0_72rem us-c-fg-sky-400 us-fw-800 us-tt-uppercase us-ls-0_5px">
                            OMNIA LOCAL SECURITY • IN-DEPTH HOST & NETWORK AUDIT
                        </div>
                        <h2 class="us-m-0 us-fs-1_25rem us-c-fg-slate-900 us-fw-800 us-d-flex us-ai-center us-gap-8px">
                            🛡️ ${t('ip_context.audit.title')} <span class="us-ff-font-mono us-c-fg-sky-600">${escapeHTML(target)}</span>
                        </h2>
                    </div>
                    <button class="btn btn-ghost btn-icon" data-on-click="hideModalOverlay" aria-label="${t('close')}">✕</button>
                </div>

                ${isPrivate ? `
                    <div class="us-bg-bg-green-50 us-b-1px-solid-ln-green-200 us-r-8px us-p-10px-14px us-fs-0_82rem us-c-fg-green-800 us-d-flex us-gap-10px us-ai-center">
                        <span class="us-fs-1_2rem">🔒</span>
                        <div>
                            <b>${t('ip_context.audit.private_ip_label')}</b> 
                            ${t('ip_context.audit.private_ip_text')}
                        </div>
                    </div>
                ` : `
                    <div class="us-bg-bg-blue-50 us-b-1px-solid-ln-blue-200 us-r-8px us-p-10px-14px us-fs-0_82rem us-c-fg-blue-800 us-d-flex us-gap-10px us-ai-center">
                        <span class="us-fs-1_2rem">🌐</span>
                        <div>
                            <b>${t('ip_context.audit.public_ip_label')}</b> 
                            ${t('ip_context.audit.public_ip_text')}
                        </div>
                    </div>
                `}

                <!-- Sostituzione delle schede 1, 2, 3, 4 con strumenti diagnostici locali -->
                <div>
                    <div class="us-d-flex us-jc-space-between us-ai-center us-mb-8px">
                        <label class="us-fs-0_78rem us-fw-800 us-c-fg-slate-600 us-tt-uppercase us-ls-0_5px us-m-0">
                            🖥️ ${t('ip_context.audit.functions_title')}
                        </label>
                        <button class="btn btn-primary btn-sm" id="modal-audit-trigger-btn" data-on-click="runModalLocalAudit" data-args="${escapeHTML(JSON.stringify([target]))}">
                            ${t('ip_context.audit.start')}
                        </button>
                    </div>

                    <div class="us-d-grid us-gtc-repeat-auto-fit-minmax-180px-1fr us-gap-10px">
                        <!-- Card 1: Port- & Service-Scan -->
                        <div class="us-bg-bg-white us-b-1px-solid-ln-slate-300 us-r-8px us-p-12px us-sh-0-1px-3px-rgba-0-0-0-0_05">
                            <div class="us-d-flex us-jc-space-between us-ai-center us-mb-4px">
                                <span class="us-fw-800 us-c-fg-sky-600 us-fs-0_84rem">🔌 ${t('ip_context.audit.ports.title')}</span>
                                <span class="us-fs-0_70rem us-c-fg-slate-500">TCP Probe</span>
                            </div>
                            <div class="us-fs-0_74rem us-c-fg-slate-500 us-lh-1_3" id="modal-audit-ports-desc">
                                ${t('ip_context.audit.ports.desc')}
                            </div>
                            <div id="modal-audit-ports-result" class="us-mt-8px us-fs-0_72rem us-fw-700 us-c-fg-slate-900">
                                <span class="us-c-fg-slate-500">${t('ip_context.audit.ports.ready')}</span>
                            </div>
                        </div>

                        <!-- Card 2: Ping & Latenz -->
                        <div class="us-bg-bg-white us-b-1px-solid-ln-slate-300 us-r-8px us-p-12px us-sh-0-1px-3px-rgba-0-0-0-0_05">
                            <div class="us-d-flex us-jc-space-between us-ai-center us-mb-4px">
                                <span class="us-fw-800 us-c-fg-emerald-500 us-fs-0_84rem">📶 ${t('ip_context.audit.latency.title')}</span>
                                <span class="us-fs-0_70rem us-c-fg-slate-500">ICMP/TCP</span>
                            </div>
                            <div class="us-fs-0_74rem us-c-fg-slate-500 us-lh-1_3">
                                ${t('ip_context.audit.latency.desc')}
                            </div>
                            <div id="modal-audit-latency-result" class="us-mt-8px us-fs-0_74rem us-fw-700 us-c-fg-slate-900">
                                <span class="us-c-fg-slate-500">-- ms</span>
                            </div>
                        </div>

                        <!-- Card 3: Hostname & Reverse DNS -->
                        <div class="us-bg-bg-white us-b-1px-solid-ln-slate-300 us-r-8px us-p-12px us-sh-0-1px-3px-rgba-0-0-0-0_05">
                            <div class="us-d-flex us-jc-space-between us-ai-center us-mb-4px">
                                <span class="us-fw-800 us-c-fg-indigo-500 us-fs-0_84rem">🏷️ ${t('ip_context.audit.host.title')}</span>
                                <span class="us-fs-0_70rem us-c-fg-slate-500">PTR Lookup</span>
                            </div>
                            <div class="us-fs-0_74rem us-c-fg-slate-500 us-lh-1_3">
                                ${t('ip_context.audit.host.desc')}
                            </div>
                            <div id="modal-audit-host-result" class="us-mt-8px us-fs-0_74rem us-ff-font-mono us-fw-700 us-c-fg-sky-600 us-o-hidden us-text-overflow-ellipsis us-ws-nowrap">
                                <span class="us-c-fg-slate-500">${escapeHTML(target)}</span>
                            </div>
                        </div>

                        <!-- Card 4: HTTP & SSL Check -->
                        <div class="us-bg-bg-white us-b-1px-solid-ln-slate-300 us-r-8px us-p-12px us-sh-0-1px-3px-rgba-0-0-0-0_05">
                            <div class="us-d-flex us-jc-space-between us-ai-center us-mb-4px">
                                <span class="us-fw-800 us-c-fg-amber-600 us-fs-0_84rem">🔒 ${t('ip_context.audit.ssl.title')}</span>
                                <span class="us-fs-0_70rem us-c-fg-slate-500">Port 80/443</span>
                            </div>
                            <div class="us-fs-0_74rem us-c-fg-slate-500 us-lh-1_3">
                                ${t('ip_context.audit.ssl.desc')}
                            </div>
                            <div id="modal-audit-ssl-result" class="us-mt-8px us-fs-0_72rem us-fw-700 us-c-fg-slate-900">
                                <span class="us-c-fg-slate-500">${t('ip_context.audit.ssl.not_checked')}</span>
                            </div>
                        </div>
                    </div>
                </div>

                <!-- Footer Azioni -->
                <div class="us-d-flex us-jc-flex-end us-gap-8px us-mt-4px">
                    <button class="btn" data-on-click="hideModalOverlay">
                        ${t('close')}
                    </button>
                </div>
            </div>
        `;

        overlay.style.display = 'flex';

        // Avvio automatico audit locale
        window.runModalLocalAudit(target);
    };

    /**
     * Esegue l'audit locale e aggiorna le card nella modale
     */
    window.runModalLocalAudit = async function(target) {
        const portsResult = document.getElementById('modal-audit-ports-result');
        const latencyResult = document.getElementById('modal-audit-latency-result');
        const hostResult = document.getElementById('modal-audit-host-result');
        const sslResult = document.getElementById('modal-audit-ssl-result');
        const btn = document.getElementById('modal-audit-trigger-btn');

        if (btn) {
            btn.disabled = true;
            btn.innerText = t('ip_context.audit.scanning');
        }

        if (portsResult) portsResult.innerHTML = `<span class="us-c-fg-sky-400">⏳ ${t('ip_context.audit.ports.checking')}</span>`;
        if (latencyResult) latencyResult.innerHTML = `<span class="us-c-fg-sky-400">⏳ ...</span>`;

        try {
            const data = await Omnia.api.post('/api/security/local-audit',
                { target: target, lang: window.getSystemLanguage() }, { orNull: true });
            if (data) {

                // 1. Ports
                if (portsResult) {
                    if (data.open_ports && data.open_ports.length > 0) {
                        portsResult.innerHTML = data.open_ports.map(p => `
                            <span class="ipc-port-chip ${p.risky ? 'is-risky' : 'is-safe'}">
                                ${escapeHTML(p.port)}/${escapeHTML(p.service)}
                            </span>
                        `).join('');
                    } else {
                        portsResult.innerHTML = `<span class="us-c-fg-slate-500">${t('ip_context.audit.ports.none_open')}</span>`;
                    }
                }

                // 2. Latency
                if (latencyResult) {
                    if (data.latency_ms !== null && data.latency_ms !== undefined) {
                        latencyResult.innerHTML = `<span class="us-c-fg-emerald-500">● ${escapeHTML(data.latency_ms)} ms (Online)</span>`;
                    } else {
                        latencyResult.innerHTML = `<span class="us-c-fg-slate-400">${t('ip_context.audit.latency.no_response')}</span>`;
                    }
                }

                // 3. Hostname
                if (hostResult) {
                    hostResult.innerText = data.hostname || data.ip || target;
                }

                // 4. SSL / Web
                if (sslResult) {
                    if (data.ssl_info && data.ssl_info.notAfter) {
                        sslResult.innerHTML = `<span class="us-c-fg-green-800">✓ ${t('ip_context.audit.ssl.valid_until')} ${escapeHTML(data.ssl_info.notAfter)}</span>`;
                    } else if (data.open_ports && data.open_ports.some(p => p.port === 80)) {
                        sslResult.innerHTML = `<span class="us-c-fg-amber-600">⚠️ ${t('ip_context.audit.ssl.http_plaintext')}</span>`;
                    } else {
                        sslResult.innerHTML = `<span class="us-c-fg-slate-500">${t('ip_context.audit.ssl.no_web_service')}</span>`;
                    }
                }
            }
        } catch(e) {
            if (portsResult) portsResult.innerHTML = `<span class="us-c-fg-red-500">${escapeHTML(e?.message || 'Error')}</span>`;
        } finally {
            if (btn) {
                btn.disabled = false;
                btn.innerText = t('ip_context.audit.start');
            }
        }
    };

})(window, document);
