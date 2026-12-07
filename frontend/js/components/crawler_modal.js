// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// frontend/js/components/crawler_modal.js
// Omnia-Network — Web Crawler & Appliance Discovery Modal
// Compliant with WCAG 2.2 AA Accessibility & Omnia Glassmorphism UI

(function(window, document) {
    'use strict';
    Omnia.crawler = Omnia.crawler || {};

    let modalEl = null;
    let currentTab = 'fingerprint';

    // Scanned devices control titles, banners and certificates: never inject them as raw HTML
    function esc(value) {
        if (value === null || value === undefined) return '';
        return String(value)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;');
    }

    // Only allow http(s) links, so a scanned device cannot inject javascript: URLs
    function safeUrl(value) {
        try {
            const u = new URL(String(value), window.location.href);
            return (u.protocol === 'http:' || u.protocol === 'https:') ? esc(u.href) : '#';
        } catch (e) {
            return '#';
        }
    }

    // Requests the backend refuses, by the `code` of its answer
    function refusalText(data) {
        const reasons = {
            crawler_target_not_allowed: t('crawler.refusal.target_not_allowed'),
            crawler_subnet_not_allowed: t('crawler.refusal.subnet_not_allowed'),
            crawler_subnet_sensitive: t('sensitive_networks.crawler_refused'),
            crawler_too_many_ports: t('crawler.refusal.too_many_ports')
        };
        return (data && reasons[data.code]) || null;
    }

    function injectStyles() {
        if (document.getElementById('omnia-crawler-modal-styles') || document.getElementById('omnia-crawler-modal-css')) return;
        const link = document.createElement('link');
        link.id = 'omnia-crawler-modal-css';
        link.rel = 'stylesheet';
        link.href = `css/crawler_modal.css`;
        document.head.appendChild(link);
    }

    function buildModalDOM() {
        if (modalEl) return;
        injectStyles();

        modalEl = document.createElement('div');
        modalEl.className = 'crawler-modal-backdrop';
        modalEl.id = 'omnia-crawler-modal';
        modalEl.innerHTML = `
            <div class="crawler-modal-container" role="dialog" aria-modal="true" aria-labelledby="crawler-title">
                <div class="crawler-header">
                    <h3 id="crawler-title">${t('crawler.modal.title')}</h3>
                    <button class="crawler-close-btn" id="crawler-close-btn" aria-label="${t('close')}">✕</button>
                </div>
                <div class="crawler-tabs-bar">
                    <button class="crawler-tab-btn active" data-tab="fingerprint">${t('crawler.tab.fingerprint')}</button>
                    <button class="crawler-tab-btn" data-tab="spider">${t('crawler.tab.spider')}</button>
                    <button class="crawler-tab-btn" data-tab="cti">${t('crawler.tab.cti')}</button>
                    <button class="crawler-tab-btn" data-tab="history">${t('crawler.tab.history')}</button>
                </div>
                <div class="crawler-body">
                    <!-- Tab 1: Fingerprint -->
                    <div class="crawler-pane active" id="pane-fingerprint">
                        <p class="us-fs-0_88rem us-c-fg-slate-500 us-mt-0 us-mb-14px">${t('crawler.fingerprint.description')}</p>
                        <div class="crawler-form-grid">
                            <div class="crawler-input-group">
                                <label for="crawler-fp-target">${t('crawler.fingerprint.target_label')}</label>
                                <input type="text" id="crawler-fp-target" class="crawler-input" placeholder="${t('crawler.fingerprint.target_placeholder')}" value="127.0.0.1">
                            </div>
                            <button class="crawler-btn crawler-btn-primary" id="crawler-btn-run-fp">
                                <span>${t('crawler.fingerprint.run')}</span>
                            </button>
                        </div>
                        <div id="crawler-fp-status" class="us-d-none us-p-10px us-fs-0_88rem us-c-fg-sky-700 us-bg-bg-sky-100 us-r-8px us-mb-12px"></div>
                        <div id="crawler-fp-results"></div>
                    </div>

                    <!-- Tab 2: Subnet Spider -->
                    <div class="crawler-pane" id="pane-spider">
                        <p class="us-fs-0_88rem us-c-fg-slate-500 us-mt-0 us-mb-14px">${t('crawler.spider.description')}</p>
                        <div class="crawler-form-grid">
                            <div class="crawler-input-group">
                                <label for="crawler-spider-subnet">${t('crawler.spider.subnet_label')}</label>
                                <input type="text" id="crawler-spider-subnet" class="crawler-input" placeholder="${t('crawler.spider.subnet_placeholder')}" value="127.0.0.1/32">
                            </div>
                            <button class="crawler-btn crawler-btn-primary" id="crawler-btn-run-spider">
                                <span>${t('crawler.spider.run')}</span>
                            </button>
                        </div>
                        <div class="us-mb-12px">
                            <label class="us-fs-0_82rem us-c-fg-slate-600 us-d-flex us-ai-center us-gap-6px us-cur-pointer">
                                <input type="checkbox" id="crawler-spider-auto-update" checked>
                                ${t('crawler.spider.auto_update')}
                            </label>
                        </div>
                        <div id="crawler-spider-status" class="us-d-none us-p-10px us-fs-0_88rem us-c-fg-sky-700 us-bg-bg-sky-100 us-r-8px us-mb-12px"></div>
                        <div id="crawler-spider-results"></div>
                    </div>

                    <!-- Tab 3: CTI & CVE Harvester -->
                    <div class="crawler-pane" id="pane-cti">
                        <p class="us-fs-0_88rem us-c-fg-slate-500 us-mt-0 us-mb-14px">${t('crawler.cti.description')}</p>
                        <div class="us-d-flex us-gap-10px us-mb-16px">
                            <button class="crawler-btn crawler-btn-primary" id="crawler-btn-run-cti">
                                <span>${t('crawler.cti.run')}</span>
                            </button>
                        </div>
                        <div id="crawler-cti-status" class="us-d-none us-p-10px us-fs-0_88rem us-c-fg-sky-700 us-bg-bg-sky-100 us-r-8px us-mb-12px"></div>
                        <div id="crawler-cti-results"></div>
                    </div>

                    <!-- Tab 4: Storico -->
                    <div class="crawler-pane" id="pane-history">
                        <div class="us-d-flex us-jc-space-between us-ai-center us-mb-14px">
                            <span class="us-fs-0_88rem us-c-fg-slate-500">${t('crawler.history.subtitle')}</span>
                            <div class="us-d-flex us-gap-8px">
                                <button class="btn btn-sm" id="crawler-btn-refresh-history">${t('crawler.history.refresh')}</button>
                                <button class="btn btn-danger btn-sm" id="crawler-btn-clear-history">${t('crawler.history.clear')}</button>
                            </div>
                        </div>
                        <div id="crawler-history-results"></div>
                    </div>
                </div>
            </div>
        `;
        document.body.appendChild(modalEl);

        // Bind events
        modalEl.querySelector('#crawler-close-btn').addEventListener('click', closeModal);
        modalEl.addEventListener('click', (e) => {
            if (e.target === modalEl) closeModal();
        });

        // Tabs switching
        modalEl.querySelectorAll('.crawler-tab-btn').forEach(btn => {
            btn.addEventListener('click', () => {
                const tab = btn.getAttribute('data-tab');
                switchTab(tab);
            });
        });

        // Bind Action buttons
        modalEl.querySelector('#crawler-btn-run-fp').addEventListener('click', executeFingerprint);
        modalEl.querySelector('#crawler-btn-run-spider').addEventListener('click', executeSubnetSpider);
        modalEl.querySelector('#crawler-btn-run-cti').addEventListener('click', executeCtiHarvest);
        modalEl.querySelector('#crawler-btn-refresh-history').addEventListener('click', loadHistory);
        modalEl.querySelector('#crawler-btn-clear-history').addEventListener('click', clearHistory);
    }

    function switchTab(tabName) {
        currentTab = tabName;
        modalEl.querySelectorAll('.crawler-tab-btn').forEach(b => {
            b.classList.toggle('active', b.getAttribute('data-tab') === tabName);
        });
        modalEl.querySelectorAll('.crawler-pane').forEach(p => {
            p.classList.toggle('active', p.id === `pane-${tabName}`);
        });

        if (tabName === 'history') {
            loadHistory();
        }
    }

    async function executeFingerprint() {
        const target = modalEl.querySelector('#crawler-fp-target').value.trim();
        if (!target) return;

        const statusEl = modalEl.querySelector('#crawler-fp-status');
        const resultsEl = modalEl.querySelector('#crawler-fp-results');
        statusEl.style.display = 'block';
        statusEl.textContent = t('crawler.fingerprint.running', { target: target });
        resultsEl.innerHTML = '';

        try {
            const data = await Omnia.api.post('/api/crawler/fingerprint', { target: target }).catch(Omnia.api.errorBody);
            statusEl.style.display = 'none';

            const refused = refusalText(data);
            if (refused) {
                resultsEl.innerHTML = `<div class="crawler-result-card us-c-fg-red-700">${esc(refused)}</div>`;
                return;
            }
            if (!data.services || data.services.length === 0) {
                resultsEl.innerHTML = `<div class="crawler-result-card us-c-fg-slate-500">${t('crawler.fingerprint.no_services', { target: esc(target) })}</div>`;
                return;
            }

            let html = `<h4>${t('crawler.fingerprint.found', { count: esc(data.services_found_count), target: esc(target) })}</h4>`;
            data.services.forEach(srv => {
                const sslBadge = srv.ssl_info ? `
                    <span class="crawler-badge ${srv.ssl_info.is_expired ? 'crawler-badge-danger' : (srv.ssl_info.is_self_signed ? 'crawler-badge-warning' : 'crawler-badge-ssl')}">
                        🔒 TLS: ${esc(srv.ssl_info.common_name)} (${srv.ssl_info.days_left !== null ? t('crawler.fingerprint.days_left', { days: esc(srv.ssl_info.days_left) }) : 'OK'})
                    </span>` : '';

                const techBadges = (srv.technologies || []).map(tech => `
                    <span class="crawler-badge crawler-badge-tech">${esc(tech.icon || '🏷️')} ${esc(tech.vendor)} (${esc(tech.category)})</span>
                `).join(' ');

                html += `
                    <div class="crawler-result-card">
                        <div class="us-d-flex us-jc-space-between us-ai-flex-start us-mb-8px">
                            <div>
                                <strong class="us-fs-1rem us-c-fg-sky-600">
                                    <a href="${safeUrl(srv.url)}" target="_blank" rel="noopener" class="us-c-inherit us-td-none">${esc(srv.url)} ↗</a>
                                </strong>
                                <div class="us-fs-0_92rem us-fw-600 us-c-fg-slate-900 us-mt-4px">${esc(srv.title)}</div>
                            </div>
                            <span class="crawler-badge crawler-badge-tech us-fs-0_8rem">HTTP ${esc(srv.status_code)}</span>
                        </div>
                        <div class="us-fs-0_84rem us-c-fg-slate-600 us-mb-8px">
                            <strong>Server:</strong> ${esc(srv.server_banner)}
                        </div>
                        <div class="us-d-flex us-gap-6px us-fwr-wrap us-mb-8px">
                            ${sslBadge}
                            ${techBadges}
                        </div>
                        ${srv.sample_links && srv.sample_links.length > 0 ? `
                            <div class="us-fs-0_78rem us-c-fg-slate-500 us-mt-6px">
                                <strong>${t('crawler.fingerprint.routes', { count: esc(srv.discovered_links_count) })}</strong> ${srv.sample_links.slice(0, 3).map(esc).join(', ')}
                            </div>
                        ` : ''}
                    </div>
                `;
            });
            resultsEl.innerHTML = html;
        } catch (e) {
            statusEl.style.display = 'block';
            statusEl.style.color = 'var(--fg-red-700)';
            statusEl.textContent = t('crawler.fingerprint.error', { error: e.message });
        }
    }

    async function executeSubnetSpider() {
        const subnet = modalEl.querySelector('#crawler-spider-subnet').value.trim();
        const autoUpdate = modalEl.querySelector('#crawler-spider-auto-update').checked;
        if (!subnet) return;

        const statusEl = modalEl.querySelector('#crawler-spider-status');
        const resultsEl = modalEl.querySelector('#crawler-spider-results');
        statusEl.style.display = 'block';
        statusEl.textContent = t('crawler.spider.running', { subnet: subnet });
        resultsEl.innerHTML = '';

        try {
            const data = await Omnia.api.post('/api/crawler/spider-subnet',
                { subnet: subnet, auto_update_asset_db: autoUpdate }).catch(Omnia.api.errorBody);
            statusEl.style.display = 'none';

            if (data.status !== 'success') {
                resultsEl.innerHTML = `<div class="crawler-result-card us-c-fg-red-700">${esc(refusalText(data) || data.message || t('crawler.spider.failed'))}</div>`;
                return;
            }

            resultsEl.innerHTML = `
                <div class="us-mb-12px us-fs-0_9rem us-c-fg-slate-700">
                    ${t('crawler.spider.summary', { hosts: esc(data.hosts_scanned), seconds: esc(data.duration_seconds), count: esc(data.endpoints_found_count) })}
                </div>
            `;

            if (data.endpoints && data.endpoints.length > 0) {
                let listHtml = '';
                data.endpoints.forEach(ep => {
                    listHtml += `
                        <div class="crawler-result-card us-mt-8px us-p-12px">
                            <div class="us-d-flex us-jc-space-between us-ai-center">
                                <div>
                                    <strong class="us-c-fg-sky-600">${esc(ep.target_host)}:${esc(ep.port)}</strong> —
                                    <span>${esc(ep.title)}</span>
                                </div>
                                <span class="crawler-badge crawler-badge-tech">${esc(ep.server_banner)}</span>
                            </div>
                        </div>
                    `;
                });
                resultsEl.innerHTML += listHtml;
            }
        } catch (e) {
            statusEl.style.display = 'block';
            statusEl.style.color = 'var(--fg-red-700)';
            statusEl.textContent = t('crawler.spider.error', { error: e.message });
        }
    }

    async function executeCtiHarvest() {
        const statusEl = modalEl.querySelector('#crawler-cti-status');
        const resultsEl = modalEl.querySelector('#crawler-cti-results');
        statusEl.style.display = 'block';
        statusEl.textContent = t('crawler.cti.running');
        resultsEl.innerHTML = '';

        try {
            const data = await Omnia.api.post('/api/crawler/threat-feeds/harvest', { max_cves: 30 }).catch(Omnia.api.errorBody);
            statusEl.style.display = 'none';

            let html = `
                <div class="us-mb-12px us-fs-0_9rem us-c-fg-slate-700">
                    ${t('crawler.cti.summary', { cves: esc(data.total_cves_harvested), rules: esc(data.new_rules_injected) })}
                </div>
            `;
            (data.cves || []).slice(0, 10).forEach(cve => {
                html += `
                    <div class="crawler-result-card us-mt-8px">
                        <div class="us-d-flex us-jc-space-between">
                            <strong class="us-c-fg-red-700">${esc(cve.id)} — ${esc(cve.vendor)} ${esc(cve.product || '')}</strong>
                            <span class="crawler-badge crawler-badge-danger">CVSS ${esc(cve.cvss)} (${esc(cve.severity)})</span>
                        </div>
                        <div class="us-fs-0_88rem us-fw-600 us-c-fg-slate-800 us-m-4px-0">${esc(cve.title)}</div>
                        <div class="us-fs-0_82rem us-c-fg-slate-500">${esc(cve.description)}</div>
                        <div class="us-fs-0_8rem us-c-fg-sky-700 us-mt-6px">
                            <strong>${t('crawler.cti.remediation')}</strong> ${esc(cve.remediation)}
                        </div>
                    </div>
                `;
            });
            resultsEl.innerHTML = html;
        } catch (e) {
            statusEl.style.display = 'block';
            statusEl.style.color = 'var(--fg-red-700)';
            statusEl.textContent = t('crawler.cti.error', { error: e.message });
        }
    }

    async function loadHistory() {
        const resultsEl = modalEl.querySelector('#crawler-history-results');
        resultsEl.innerHTML = `<div class="us-c-fg-slate-500 us-fs-0_88rem">${t('crawler.history.loading')}</div>`;

        try {
            const data = await Omnia.api.get('/api/crawler/results?limit=25').catch(Omnia.api.errorBody);

            if (!data.results || data.results.length === 0) {
                resultsEl.innerHTML = `<div class="crawler-result-card us-c-fg-slate-500">${t('crawler.history.empty')}</div>`;
                return;
            }

            let html = '<div class="us-d-flex us-fd-column us-gap-8px">';
            data.results.forEach(item => {
                const typeIcon = item.scan_type === 'threat_intel' ? '🛡️' : (item.scan_type === 'knowledge_base' ? '📚' : '🔍');
                html += `
                    <div class="crawler-result-card us-mt-0 us-p-12px">
                        <div class="us-d-flex us-jc-space-between us-ai-center">
                            <div>
                                <span class="crawler-badge crawler-badge-tech">${typeIcon} ${esc(item.scan_type)}</span>
                                <strong class="us-ml-8px us-fs-0_92rem us-c-fg-slate-900">${esc(item.title || item.target)}</strong>
                            </div>
                            <span class="us-fs-0_75rem us-c-fg-slate-400">${esc(item.created_at || '')}</span>
                        </div>
                        <div class="us-fs-0_82rem us-c-fg-slate-600 us-mt-4px">
                            <strong>${t('crawler.history.target')}</strong> ${esc(item.target)} • <strong>Banner:</strong> ${esc(item.server_banner || 'N/A')}
                        </div>
                    </div>
                `;
            });
            html += '</div>';
            resultsEl.innerHTML = html;
        } catch (e) {
            resultsEl.innerHTML = `<div class="us-c-fg-red-700">${t('crawler.history.error', { error: esc(e.message) })}</div>`;
        }
    }

    async function clearHistory() {
        const confirmed = await window.showConfirmDialog({ message: t('crawler.history.clear_confirm'), danger: true, confirmText: t('crawler.history.clear') });
        if (!confirmed) return;
        try {
            await Omnia.api.delete('/api/crawler/results', undefined, { orNull: true });
            loadHistory();
        } catch (e) {
            window.showAlertDialog({ message: t('crawler.history.clear_error', { error: e.message }), variant: 'error' });
        }
    }

    function openModal(initialTab = 'fingerprint') {
        buildModalDOM();
        switchTab(initialTab);
        modalEl.classList.add('open');
    }

    function closeModal() {
        if (modalEl) {
            modalEl.classList.remove('open');
        }
    }

    // Expose global API
    Omnia.crawler.open = openModal;

})(window, document);
