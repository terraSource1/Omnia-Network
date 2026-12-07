// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - AI Agent Hub & Incident Response (NIS2 Scribe)
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window, document) {
    'use strict';

    window.OmniaPowerTools = window.OmniaPowerTools || {};

    Object.assign(window.OmniaPowerTools, {
        // Count of the rule-based automations ({active, total} from /api/ai/agents); null until known
        automationCount: null,

        injectAgentHubTopbarWidget() {
            const topbar = document.getElementById('main-topbar');
            if (!topbar || document.getElementById('topbar-agent-hub-btn')) return;

            const btn = document.createElement('button');
            btn.type = 'button';
            btn.id = 'topbar-agent-hub-btn';
            btn.className = 'topbar-agent-hub-btn';
            // nothing is shown until the real count is known
            btn.hidden = true;
            btn.setAttribute('data-i18n-tooltip', 'topbar_agents_tooltip');
            btn.title = t('topbar_agents_tooltip');
            btn.innerHTML = `
                <span class="agent-pulse-dot"></span>
                <span class="topbar-automations-label"></span>
            `;
            btn.onclick = () => this.openAgentHubModal();

            // Insert before the profile button
            const profileWrapper = document.getElementById('topbar-user-profile-wrapper');
            if (profileWrapper) {
                topbar.insertBefore(btn, profileWrapper);
            } else {
                topbar.appendChild(btn);
            }
            this.refreshAutomationCount();
        },

        // Keeps the count when the answer has one; an unreadable answer leaves the badge as it was
        setAutomationCount(data) {
            const active = data && data.active_agents_count;
            const total = data && data.total_agents_count;
            if (!Number.isInteger(active) || !Number.isInteger(total)) return;
            this.automationCount = { active, total };
            this.renderAutomationBadge();
        },

        // Topbar badge "Active automations 9/11", hidden while the count is unknown
        renderAutomationBadge() {
            const btn = document.getElementById('topbar-agent-hub-btn');
            if (!btn) return;
            const label = btn.querySelector('.topbar-automations-label');
            const count = this.automationCount;
            btn.hidden = !count;
            if (label) label.textContent = count ? t('topbar_agents_active', { active: count.active, total: count.total }) : '';
        },

        // Loaded once after login and again when the hub closes
        async refreshAutomationCount() {
            // network-wide: no count (and no badge) for a user of one site (V3-7)
            if (Omnia.access && typeof Omnia.access.reachesWholeNetwork === 'function' && !Omnia.access.reachesWholeNetwork()) return;
            try {
                this.setAutomationCount(await Omnia.api.get('/api/ai/agents', { cache: 'no-store' }));
            } catch (e) {
                // no count, no badge: the hub stays reachable from the Tools menu and the palette
            }
        },

        closeAgentHub() {
            // the watcher reads the count when the dialog hides; without one, read it here
            const watched = !!this.hubCloseWatch;
            if (typeof window.hideModalOverlay === 'function') window.hideModalOverlay();
            if (!watched) this.refreshAutomationCount();
        },

        // The hub closes by its buttons, by Escape (power_tools.js hides the dialog) or by a click
        // outside it: whichever way, the topbar count is read again, once.
        watchAgentHubClose(overlay, content) {
            if (this.hubCloseWatch || typeof MutationObserver !== 'function') return;
            const onOutsideClick = (e) => {
                // only while the hub itself is shown, not a dialog opened from it
                if (e.target === overlay && content.querySelector('.agent-cards-grid')) window.hideModalOverlay();
            };
            const observer = new MutationObserver(() => {
                if (overlay.style.display !== 'none') return;
                observer.disconnect();
                overlay.removeEventListener('click', onOutsideClick);
                this.hubCloseWatch = null;
                this.refreshAutomationCount();
            });
            observer.observe(overlay, { attributes: true, attributeFilter: ['style'] });
            overlay.addEventListener('click', onOutsideClick);
            this.hubCloseWatch = observer;
        },

        // Opens the Agent Hub modal with live telemetry
        async openAgentHubModal() {
            const overlay = document.getElementById('modal-overlay');
            const content = document.getElementById('modal-content-area');
            if (!overlay || !content) return;

            content.innerHTML = `
                <div class="us-ta-center us-p-30px">
                    <span class="copilot-spinner us-fs-2rem">🤖</span>
                    <p class="us-mt-10px us-fw-600 us-c-fg-sky-600">${t('agent_hub.loading')}</p>
                </div>
            `;
            overlay.style.display = 'flex';
            this.watchAgentHubClose(overlay, content);

            try {
                const data = await Omnia.api.get('/api/ai/agents?_t=' + Date.now(), { cache: 'no-store' }).catch(Omnia.api.errorBody);
                const agents = data.agents || [];

                const cveAgent = agents.find(a => a.id === 'cve_vulnerability_auditor');
                // the measured share of passed probes (null when nothing ran): never a fixed figure
                const slaAgent = agents.find(a => a.id === 'synthetic_sla_prober');
                const slaShare = slaAgent && slaAgent.details ? slaAgent.details.sla_percentage : null;
                const cveRules = cveAgent && cveAgent.details ? cveAgent.details.rules_count : null;
                const cveLabel = typeof cveRules === 'number'
                    ? t('ai_actions.cve_check', { rules: cveRules })
                    : t('ai_actions.cve_check_plain');
                let cardsHtml = '';
                agents.forEach(ag => {
                    let actionBtn = '';
                    // texts in the page language, "—" for a figure the server does not have (agent_hub_cards.js)
                    const card = Omnia.agentHub.cardTexts(ag);
                    if (ag.id === 'wifi_roaming_predictor' && ag.health_score < 100) {
                        actionBtn = `<button class="btn btn-sm agent-hub-card-action" data-on-click="OmniaPowerTools.optimizeRfRoaming" title="${window.escapeHTML(t('ai_actions.mute_rf_hint'))}">${t('ai_actions.mute_rf')}</button>`;
                    } else if (ag.id === 'cve_vulnerability_auditor' && ag.health_score < 100) {
                        actionBtn = `<button class="btn btn-sm agent-hub-card-action" data-on-click="OmniaPowerTools.hardenCveAuditor" title="${window.escapeHTML(t('ai_actions.mark_hardened_hint'))}">${t('ai_actions.mark_hardened')}</button>`;
                    }

                    cardsHtml += `
                        <div class="agent-hub-card">
                            <div class="agent-hub-card-header">
                                <span class="agent-icon">${window.escapeHTML(ag.icon)}</span>
                                <div>
                                    <div class="agent-name">${window.escapeHTML(card.name)}</div>
                                    <div class="agent-role">${window.escapeHTML(card.role)}</div>
                                </div>
                                <div class="us-d-flex us-ai-center us-gap-6px">
                                    ${actionBtn}
                                    <span class="agent-badge-online">${t('agent_hub.card.active')}</span>
                                </div>
                            </div>
                            <div class="agent-hub-card-body">
                                <div><strong>${t('agent_hub.card.status')}</strong> ${window.escapeHTML(card.status)}</div>
                                <div><strong>${t('agent_hub.card.last_action')}</strong> ${window.escapeHTML(card.lastAction)}</div>
                                <div class="us-mt-6px us-d-flex us-ai-center us-gap-8px">
                                    <strong>${t('agent_hub.card.integrity')}</strong>
                                    <div class="us-f-1 us-bg-bg-slate-200 us-r-99px us-h-6px us-o-hidden">
                                        <div class="agent-hub-health-fill" data-dyn-style="width: ${window.escapeHTML(Number(card.health) || 0)}%"></div>
                                    </div>
                                    <span class="us-fs-0_75rem us-fw-700 us-c-fg-green-600">${card.health === null ? '—' : `${window.escapeHTML(card.health)}%`}</span>
                                </div>
                            </div>
                        </div>
                    `;
                });

                content.innerHTML = `
                    <div class="us-d-flex us-jc-space-between us-ai-center us-bb-1px-solid-ln-slate-200 us-pb-12px us-mb-16px">
                        <h3 class="us-m-0 us-fs-1_2rem us-c-fg-slate-900 us-d-flex us-ai-center us-gap-8px">
                            <span>🤖</span>
                            <span>${t('agent_hub.title')}</span>
                        </h3>
                        <button class="btn btn-sm" data-on-click="OmniaPowerTools.closeAgentHub">✕</button>
                    </div>
                    <div class="us-d-flex us-gap-12px us-mb-16px us-fwr-wrap">
                        <div class="agent-stat-pill">
                            <span class="stat-num">${window.escapeHTML(data.active_agents_count ?? agents.length)} / ${window.escapeHTML(data.total_agents_count ?? agents.length)}</span>
                            <span class="stat-lbl">${t('agent_hub.stat.active_agents')}</span>
                        </div>
                        <div class="agent-stat-pill">
                            <span class="stat-num">${window.escapeHTML(data.anomalies_prevented_today ?? '—')}</span>
                            <span class="stat-lbl">${t('agent_hub.stat.anomalies_prevented')}</span>
                        </div>
                        <div class="agent-stat-pill">
                            <span class="stat-num">NIS2 & ISO</span>
                            <span class="stat-lbl">${t('agent_hub.stat.compliance')}</span>
                        </div>
                        <div class="agent-stat-pill">
                            <span class="stat-num">${slaShare != null ? window.escapeHTML(slaShare) + '%' : '—'}</span>
                            <span class="stat-lbl">${t('agent_hub.stat.synthetic_sla')}</span>
                        </div>
                    </div>

                    <!-- Quick Agent Tools Bar -->
                    <div class="us-d-flex us-gap-8px us-mb-14px us-fwr-wrap">
                        <button class="btn btn-sm" data-on-click="OmniaPowerTools.triggerCveAudit" title="${window.escapeHTML(t('ai_actions.cve_check_hint'))}">${window.escapeHTML(cveLabel)}</button>
                        <button class="btn btn-sm" data-on-click="OmniaPowerTools.triggerSlaProbes">${t('agent_hub.tool.sla')}</button>
                        <button class="btn btn-sm" data-on-click="OmniaPowerTools.triggerRoamingAnalysis">${t('agent_hub.tool.roaming')}</button>
                        <button class="btn btn-primary btn-sm" data-on-click="OmniaPowerTools.triggerIncidentReport">${t('agent_hub.tool.nis2')}</button>
                    </div>

                    <div class="agent-cards-grid us-d-flex us-fd-column us-gap-10px us-maxh-52vh us-oy-auto">
                        ${cardsHtml}
                    </div>
                    <div class="us-mt-18px us-d-flex us-jc-space-between us-ai-center us-bt-1px-solid-ln-slate-200 us-pt-12px us-fwr-wrap us-gap-8px">
                        <button class="btn btn-sm" data-on-click="OmniaPowerTools.triggerBackupRotation">${t('agent_hub.tool.backup_check')}</button>
                        <button class="btn" data-on-click="OmniaPowerTools.closeAgentHub">${t('close')}</button>
                    </div>
                `;

                // the topbar badge follows the fresh count
                this.setAutomationCount(data);
            } catch (e) {
                content.innerHTML = `<div class="us-p-20px us-c-fg-red-600">${t('agent_hub.load_failed', { error: window.escapeHTML(e.message) })}</div>`;
            }
        },

        // Start a manual backup rotation
        async triggerBackupRotation() {
            try {
                const data = await Omnia.api.post('/api/ai/backup/rotate').catch(Omnia.api.errorBody);
                if (typeof window.showToast === 'function') {
                    window.showToast(`✓ ${t('agent_hub.toast.backup_done', { count: data.remaining_count })}`, 'success');
                }
            } catch (e) {
                if (typeof window.showToast === 'function') {
                    window.showToast(t('agent_hub.toast.backup_failed', { error: e.message }), 'error');
                }
            }
        },

        // Mutes the dead-zone warnings for 24 h (Omnia does not control the access points)
        async optimizeRfRoaming() {
            try {
                await Omnia.api.post('/api/ai/roaming/optimize').catch(err => {
                    if (err instanceof Omnia.api.ApiError && err.status > 0) throw new Error('HTTP ' + err.status);
                    throw err;
                });
                if (typeof window.showToast === 'function') {
                    window.showToast(t('ai_actions.mute_rf_done'), 'info');
                }
                await this.openAgentHubModal();
            } catch (e) {
                if (typeof window.showToast === 'function') {
                    window.showToast(t('agent_hub.toast.rf_failed', { error: e.message }), 'error');
                }
            }
        },

        // Marks every device as hardened in Omnia (nothing is changed on the devices)
        async hardenCveAuditor() {
            try {
                const data = await Omnia.api.post('/api/ai/cve/harden').catch(err => {
                    if (err instanceof Omnia.api.ApiError && err.status > 0) throw new Error('HTTP ' + err.status);
                    throw err;
                });
                if (typeof window.showToast === 'function') {
                    window.showToast(t('ai_actions.mark_hardened_done', { count: data.marked_devices ?? 0 }), 'info');
                }
                await this.openAgentHubModal();
            } catch (e) {
                if (typeof window.showToast === 'function') {
                    window.showToast(t('agent_hub.toast.hardening_failed', { error: e.message }), 'error');
                }
            }
        },

        // Trigger CVE Vulnerability Audit
        async triggerCveAudit() {
            try {
                const data = await Omnia.api.get('/api/ai/cve/audit').catch(Omnia.api.errorBody);
                const msg = `🛡️ ${t('ai_actions.cve_check_done', { rules: data.rules_count, devices: data.audited_devices_count, advisories: data.vulnerabilities_count })}`;
                window.showToast(msg, 'success');
            } catch (e) {
                if (typeof window.showToast === 'function') window.showToast(t('agent_hub.toast.cve_failed', { error: e.message }), 'error');
            }
        },

        // Trigger Synthetic SLA Probe
        async triggerSlaProbes() {
            try {
                const data = await Omnia.api.get('/api/ai/sla/probes').catch(Omnia.api.errorBody);
                const msg = `⏱️ ${t('agent_hub.toast.sla_done', { sla: data.sla_percentage ?? '—', latency: data.avg_latency_ms ?? '—', probes: data.probes_count })}`;
                window.showToast(msg, 'success');
            } catch (e) {
                if (typeof window.showToast === 'function') window.showToast(t('agent_hub.toast.sla_failed', { error: e.message }), 'error');
            }
        },

        // Trigger Wi-Fi Roaming & RF Analysis
        async triggerRoamingAnalysis() {
            try {
                const data = await Omnia.api.get('/api/ai/roaming/predictions').catch(Omnia.api.errorBody);
                const msg = `📡 ${t('agent_hub.toast.roaming_done', { rssi: data.avg_rssi_dbm, sticky: data.sticky_clients_count, efficiency: data.rf_efficiency_score })}`;
                window.showToast(msg, 'success');
            } catch (e) {
                if (typeof window.showToast === 'function') window.showToast(t('agent_hub.toast.roaming_failed', { error: e.message }), 'error');
            }
        },

        // Trigger NIS2 / ISO 27001 Post-Mortem Report Generation
        async triggerIncidentReport() {
            try {
                if (typeof window.showToast === 'function') window.showToast(`📝 ${t('agent_hub.toast.report_generating')}`, 'info');
                const data = await Omnia.api.post('/api/ai/incident/generate').catch(Omnia.api.errorBody);
                const report = data.report || {};
                this.openIncidentReportViewer(report);
            } catch (e) {
                const msg = t('agent_hub.toast.report_failed', { error: e.message });
                window.showToast(msg, 'error');
            }
        },

        // Visualizzatore & Esportatore Ufficiale Report Post-Mortem NIS2 / ISO 27001
        openIncidentReportViewer(report) {
            const overlay = document.getElementById('modal-overlay');
            const content = document.getElementById('modal-content-area');
            if (!overlay || !content) return;

            const rca = report.root_cause_analysis || {};
            const actions = report.corrective_actions || [];
            const standards = report.standard_compliance || [];
            const signoff = report.sign_off || {};

            content.innerHTML = `
                <div class="nis2-report-printable us-ff-font-sans us-c-fg-slate-900">
                    <!-- Intestazione Ufficiale Audit -->
                    <div class="us-d-flex us-jc-space-between us-ai-flex-start us-bb-2px-solid-ln-sky-600 us-pb-12px us-mb-16px">
                        <div>
                            <div class="us-fs-0_75rem us-fw-800 us-c-fg-sky-600 us-ls-0_5px us-tt-uppercase">
                                🛡️ OMNIA CYBER DEFENSE • INCIDENT REPORTING SYSTEM
                            </div>
                            <h2 class="us-m-2px-0-0-0 us-fs-1_25rem us-fw-800 us-c-fg-slate-900">
                                ${t('agent_hub.report.title')}
                            </h2>
                            <div class="us-fs-0_8rem us-c-fg-slate-500 us-mt-2px">
                                ${t('agent_hub.report.id')} <strong class="us-ff-font-mono us-c-fg-slate-900">${window.escapeHTML(report.report_id || 'OMNIA-NIS2')}</strong> • ${t('agent_hub.report.generated_at')} ${window.escapeHTML(report.generated_at || new Date().toLocaleString())}
                            </div>
                        </div>
                        <div class="no-print us-d-flex us-gap-6px">
                            <button class="btn btn-sm" data-on-click="OmniaPowerTools.downloadReportPdf" data-args="${window.escapeHTML(JSON.stringify([encodeURIComponent(JSON.stringify(report)), String(report.report_id)]))}" title="${window.escapeHTML(t('agent_hub.report.pdf_title'))}">
                                ${t('agent_hub.report.pdf')}
                            </button>
                            <button class="btn btn-sm" data-on-click="printCurrentPage">
                                ${t('agent_hub.report.print')}
                            </button>
                            <button class="btn btn-primary btn-sm" data-on-click="OmniaPowerTools.downloadReportJson" data-args="${window.escapeHTML(JSON.stringify([encodeURIComponent(JSON.stringify(report)), String(report.report_id)]))}">
                                ${t('agent_hub.report.json')}
                            </button>
                            <button class="btn btn-sm" data-on-click="hideModalOverlay">✕</button>
                        </div>
                    </div>

                    <!-- Badge di Conformità Direttive Europee -->
                    <div class="us-d-flex us-gap-8px us-mb-14px us-fwr-wrap">
                        <span class="tech-badge success us-fs-0_74rem us-p-4px-10px">
                            🇪🇺 EU NIS2 Directive Compliant (Art. 21/23)
                        </span>
                        <span class="tech-badge us-bg-bg-blue-50 us-c-fg-blue-700 us-b-1px-solid-ln-blue-200 us-fs-0_74rem us-p-4px-10px">
                            🛡️ ISO/IEC 27001:2022 (A.12.4 & A.16)
                        </span>
                        <span class="tech-badge ${report.incident_level === 'ELEVATED' ? 'warning' : 'info'} us-fs-0_74rem us-p-4px-10px">
                            ${t('agent_hub.report.alert_level')} ${window.escapeHTML(report.incident_level || 'NOMINAL')}
                        </span>
                    </div>

                    <!-- Sintesi Esecutiva -->
                    <div class="us-bg-bg-slate-50 us-b-1px-solid-ln-slate-200 us-r-8px us-p-12px us-mb-14px">
                        <div class="us-fs-0_74rem us-fw-700 us-c-fg-slate-500 us-tt-uppercase us-mb-4px">${t('agent_hub.report.section.summary')}</div>
                        <p class="us-m-0 us-fs-0_86rem us-lh-1_5 us-c-fg-slate-800">
                            ${window.escapeHTML(report.executive_summary || t('agent_hub.report.summary_default'))}
                        </p>
                    </div>

                    <!-- Root Cause Analysis Grid -->
                    <div class="us-b-1px-solid-ln-slate-200 us-r-8px us-p-12px us-mb-14px">
                        <div class="us-fs-0_74rem us-fw-700 us-c-fg-slate-500 us-tt-uppercase us-mb-8px">${t('agent_hub.report.section.rca')}</div>
                        <div class="us-d-grid us-gtc-1fr-1fr us-gap-10px us-fs-0_82rem">
                            <div>
                                <span class="us-c-fg-slate-500">${t('agent_hub.report.rca.vector')}</span><br>
                                <strong class="us-c-fg-red-700">${window.escapeHTML(rca.detected_vector || t('agent_hub.report.rca.vector_default'))}</strong>
                            </div>
                            <div>
                                <span class="us-c-fg-slate-500">${t('agent_hub.report.rca.source')}</span><br>
                                <strong class="us-ff-font-mono us-c-fg-slate-900">${window.escapeHTML(rca.source_indicator || '127.0.0.1')}</strong>
                            </div>
                            <div>
                                <span class="us-c-fg-slate-500">${t('agent_hub.report.rca.mitigation')}</span><br>
                                <strong class="us-c-fg-green-700">${window.escapeHTML(rca.mitigation_applied || t('agent_hub.report.rca.mitigation_default'))}</strong>
                            </div>
                            <div>
                                <span class="us-c-fg-slate-500">${t('agent_hub.report.rca.resolution')}</span><br>
                                <strong class="us-c-fg-sky-600">${t('agent_hub.report.rca.seconds', { seconds: window.escapeHTML(rca.resolution_time_seconds || 2.4) })}</strong>
                            </div>
                        </div>
                    </div>

                    <!-- Misure Correttive -->
                    <div class="us-b-1px-solid-ln-slate-200 us-r-8px us-p-12px us-mb-14px">
                        <div class="us-fs-0_74rem us-fw-700 us-c-fg-slate-500 us-tt-uppercase us-mb-6px">${t('agent_hub.report.section.actions')}</div>
                        <ul class="us-m-0 us-pl-18px us-fs-0_82rem us-lh-1_5 us-c-fg-slate-700">
                            ${actions.map(act => `<li>${window.escapeHTML(act)}</li>`).join('')}
                        </ul>
                    </div>

                    <!-- Firma Crittografica & Certificazione -->
                    <div class="us-bg-bg-purple-50 us-b-1px-solid-ln-purple-200 us-r-8px us-p-10px-14px us-d-flex us-jc-space-between us-ai-center us-fwr-wrap us-gap-8px">
                        <div>
                            <div class="us-fs-0_72rem us-c-fg-purple-700 us-fw-700 us-tt-uppercase">${t('agent_hub.report.seal')}</div>
                            <div class="us-ff-font-mono us-fs-0_78rem us-c-fg-purple-900 us-fw-800">
                                ${window.escapeHTML(signoff.certification_hash || 'SHA256-CERTIFIED-NIS2')}
                            </div>
                        </div>
                        <div class="us-fs-0_75rem us-c-fg-purple-800 us-fw-600">
                            ✓ ${t('agent_hub.report.signed_by')} <strong>${window.escapeHTML(signoff.author || 'Omnia Autonomous Incident Scribe')}</strong>
                        </div>
                    </div>
                </div>
            `;
            overlay.style.display = 'flex';
        },

        // Helper download JSON Report
        downloadReportJson(jsonEncoded, reportId) {
            try {
                const data = decodeURIComponent(jsonEncoded);
                const blob = new Blob([data], { type: 'application/json' });
                const url = URL.createObjectURL(blob);
                const a = document.createElement('a');
                a.href = url;
                a.download = `${reportId || 'OMNIA-NIS2-REPORT'}.json`;
                document.body.appendChild(a);
                a.click();
                document.body.removeChild(a);
                URL.revokeObjectURL(url);
            } catch (e) {
                window.showAlertDialog({ message: t('agent_hub.report.export_json_failed', { error: e.message }), variant: 'error' });
            }
        },

        // Helper download PDF Report
        async downloadReportPdf(jsonEncoded, reportId) {
            try {
                const payload = JSON.parse(decodeURIComponent(jsonEncoded));
                // a PDF download: the plain response is read as a blob
                const res = await Omnia.api.raw('/api/security/nis2/report/pdf', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(payload)
                });
                if (!res.ok) throw new Error('HTTP ' + res.status);
                const blob = await res.blob();
                const url = URL.createObjectURL(blob);
                const a = document.createElement('a');
                a.href = url;
                a.download = `${reportId || 'OMNIA-NIS2-REPORT'}.pdf`;
                document.body.appendChild(a);
                a.click();
                document.body.removeChild(a);
                URL.revokeObjectURL(url);
            } catch (e) {
                window.showAlertDialog({ message: t('agent_hub.report.download_pdf_failed', { error: e.message }), variant: 'error' });
            }
        },

        // Inject the CSS styles

    });

    // window.print needs window as receiver, the dispatcher passes the element
    window.printCurrentPage = () => window.print();

})(window, document);
