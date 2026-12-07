// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - IT Assets reliability history & alarms
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

// File scope: only the explicit window.* assignments below are global.
(function() {
// =========================================================================
// 5. CRONOLOGIA E ALLARMI (Affidabilità Hardware & Registro Allarmi con Cause)
// =========================================================================
Omnia.it.historySubTab = Omnia.it.historySubTab || 'reliability';
const ALARMS_PAGE = 100;
// Stability levels sent by /api/it-assets/reliability (status_level) -> colour class
const STABILITY_TONES = { Excellent: 'is-ok', Good: 'is-info', Warning: 'is-warn', Critical: 'is-bad' };

async function renderHistoryAndAlarmsView(container, data, initialSubTab = null) {
    if (initialSubTab) Omnia.it.historySubTab = initialSubTab;

    // nothing loaded, nothing invented: the average shows '—'
    let relData = { devices: [], average_score: null, critical_count: 0, total_evaluated: 0 };
    try {
        const res = await Omnia.api.get('/api/it-assets/reliability', { withStatus: true });
        if (res.ok) relData = res.data;
    } catch (e) {}

    let alarmsData = { alarms: [], total: 0, unresolved_count: 0 };
    try {
        // one page at a time: a big network collects tens of thousands of alarms
        const aRes = await Omnia.api.get(`/api/it-assets/alarms?limit=${ALARMS_PAGE}&offset=${Omnia.it.alarmsOffset || 0}`, { withStatus: true });
        if (aRes.ok) alarmsData = aRes.data;
    } catch (e) {}

    let html = `
        <div class="us-d-flex us-fd-column us-gap-16px">
            <!-- History & Alarms Header -->
            <div class="glass-panel us-p-20px us-r-14px us-bg-bg-white us-b-1px-solid-ln-slate-200 us-d-flex us-jc-space-between us-ai-center us-fwr-wrap us-gap-14px">
                <div>
                    <h2 class="us-m-0 us-fs-1_3rem us-c-fg-slate-900 us-d-flex us-ai-center us-gap-8px">
                        <span>📊</span> ${t('it.assets.history.title')}
                    </h2>
                    <p class="us-m-4px-0-0-0 us-c-fg-slate-500 us-fs-0_88rem">
                        ${t('it.assets.history.desc')}
                    </p>
                </div>
                <div class="us-d-flex us-gap-10px">
                    <button class="btn" aria-pressed="${Omnia.it.historySubTab === 'reliability' ? 'true' : 'false'}" data-on-click="switchHistorySubTab" data-args='["reliability"]'>
                        ${t('it.assets.history.tab_reliability')} (${relData.devices.length})
                    </button>
                    <button class="btn" aria-pressed="${Omnia.it.historySubTab === 'alarms' ? 'true' : 'false'}" data-on-click="switchHistorySubTab" data-args='["alarms"]'>
                        ${t('it.assets.history.tab_alarms', { count: escapeHTML(alarmsData.unresolved_count) })}
                    </button>
                </div>
            </div>

            <!-- Subtab View Rendering -->
            <div id="it-history-subtab-container">
                ${Omnia.it.historySubTab === 'reliability'
                    ? renderReliabilitySection(relData, data)
                    : renderAlarmsSection(alarmsData)}
            </div>
        </div>
    `;

    container.innerHTML = html;
}

window.switchHistorySubTab = function(subTab) {
    Omnia.it.historySubTab = subTab;
    Omnia.it.alarmsOffset = 0;
    const area = document.getElementById('it-tab-content-area');
    if (area && window.itAssetsDataCache) {
        renderHistoryAndAlarmsView(area, window.itAssetsDataCache, subTab);
    }
};

function renderReliabilitySection(relData, data) {
    const devices = relData.devices || [];
    const recentLogs = data.recent_logs || [];

    return `
        <div class="us-d-flex us-fd-column us-gap-18px">
            <!-- Stability KPI & Recurring Issues -->
            <div class="stats-grid">
                <div class="stat-card">
                    <h3>${t('it.assets.history.kpi_avg_stability')}</h3>
                    <div class="value us-c-fg-green-600">${relData.average_score !== null && relData.average_score !== undefined ? `${escapeHTML(relData.average_score)}%` : '—'}</div>
                    <span class="us-fs-0_8rem us-c-fg-green-600">${t('it.assets.history.kpi_avg_window')}</span>
                </div>
                <div class="stat-card">
                    <h3>${t('it.assets.history.kpi_continuous_issues')}</h3>
                    <div class="value ${relData.critical_count > 0 ? 'ita-tone-bad' : 'ita-tone-ok'}">${escapeHTML(relData.critical_count)}</div>
                    <span class="us-fs-0_8rem us-c-fg-red-600">${t('it.assets.history.kpi_require_action')}</span>
                </div>
                <div class="stat-card">
                    <h3>${t('it.assets.history.kpi_total_evaluated')}</h3>
                    <div class="value">${escapeHTML(relData.total_evaluated || devices.length)}</div>
                    <span class="us-fs-0_8rem us-c-fg-slate-500">${t('it.assets.history.kpi_service_continuity')}</span>
                </div>
            </div>

            <!-- Device Ranking for Improvement Evaluation -->
            <div class="glass-panel us-p-20px us-r-14px us-bg-bg-white us-b-1px-solid-ln-slate-200">
                <div class="us-mb-14px">
                    <div class="us-fw-800 us-fs-1_05rem us-c-fg-slate-900">${t('it.assets.history.ranking_title')}</div>
                    <p class="us-m-3px-0-0-0 us-c-fg-slate-500 us-fs-0_84rem">
                        ${t('it.assets.history.ranking_desc')}
                    </p>
                </div>
                <div class="us-ox-auto">
                    <table class="report-table us-w-100pc us-border-collapse-collapse us-fs-0_85rem">
                        <thead>
                            <tr class="us-bg-bg-slate-50 us-bb-2px-solid-ln-slate-200 us-ta-left">
                                <th class="us-p-10px">${t('it.assets.history.th_hardware')}</th>
                                <th class="us-p-10px">${t('it.assets.history.th_dept_ap')}</th>
                                <th class="us-p-10px">${t('it.assets.history.th_stability')}</th>
                                <th class="us-p-10px">${t('it.assets.history.th_disconnects')}</th>
                                <th class="us-p-10px">${t('it.assets.history.th_alarms')}</th>
                                <th class="us-p-10px">${t('it.assets.history.th_diagnosis')}</th>
                                <th class="us-p-10px us-ta-right">${t('it.assets.history.th_action')}</th>
                            </tr>
                        </thead>
                        <tbody>
                            ${devices.map(d => `
                                <tr class="ita-row${d.has_continuous_issues ? ' is-flagged' : ''}">
                                    <td class="us-p-10px us-fw-700 us-c-fg-slate-800">
                                        <div class="us-d-flex us-ai-center us-gap-6px">
                                            <span class="${d.stato_connessione === 'Connesso' || d.stato_connessione === 'Connected' ? 'status-dot-online' : 'status-dot-offline'}"></span>
                                            <span>${escapeHTML(d.nome)}</span>
                                        </div>
                                        <div class="us-fs-0_74rem us-ff-font-mono us-c-fg-slate-500 us-ml-18px">${escapeHTML(d.mac)}</div>
                                    </td>
                                    <td class="us-p-10px">
                                        <div class="us-fw-600 us-c-fg-slate-700">${escapeHTML(d.reparto)}</div>
                                        <div class="us-fs-0_74rem us-c-fg-sky-600">📍 ${escapeHTML(d.nome_ap)}</div>
                                    </td>
                                    <td class="us-p-10px">
                                        <div class="us-d-flex us-ai-center us-gap-8px">
                                            <div class="us-f-1 us-h-7px us-bg-bg-slate-200 us-r-999px us-o-hidden us-w-60px">
                                                <div class="ita-stability-fill ${escapeHTML(STABILITY_TONES[d.status_level] || 'is-bad')}" data-dyn-style="width: ${escapeHTML(Number(d.stability_score) || 0)}%"></div>
                                            </div>
                                            <span class="ita-stability-text ${escapeHTML(STABILITY_TONES[d.status_level] || 'is-bad')}">${escapeHTML(d.stability_score)}%</span>
                                        </div>
                                    </td>
                                    <td class="u-p-10 u-fw-700 ${d.disconnect_events > 0 ? 'u-c-danger' : 'u-c-muted'}">
                                        ${t('it.assets.history.events', { count: escapeHTML(d.disconnect_events) })}
                                    </td>
                                    <td class="u-p-10 u-fw-700 ${d.total_alarms > 0 ? 'u-c-danger-strong' : 'u-c-muted'}">
                                        ${t('it.assets.history.alarms', { count: escapeHTML(d.total_alarms) })}
                                    </td>
                                    <td class="u-p-10 u-text-sm ${d.has_continuous_issues ? 'u-c-danger-strong u-fw-600' : 'u-c-body'}">
                                        ${escapeHTML(d.recommendation)}
                                    </td>
                                    <td class="us-p-10px us-ta-right">
                                        <button class="btn btn-sm" data-on-click="editAssetModal" data-args="${escapeHTML(JSON.stringify([d.mac || '']))}">
                                            ${t('it.assets.history.details')}
                                        </button>
                                    </td>
                                </tr>
                            `).join('')}
                        </tbody>
                    </table>
                </div>
            </div>

            <!-- Recent Historic Logs Table -->
            <div class="glass-panel us-p-20px us-r-14px us-bg-bg-white us-b-1px-solid-ln-slate-200">
                <div class="us-fw-800 us-fs-1_05rem us-c-fg-slate-900 us-mb-12px">${t('it.assets.history.recent_logs_title')}</div>
                <div class="us-ox-auto">
                    <table class="report-table us-w-100pc us-border-collapse-collapse us-fs-0_85rem">
                        <thead>
                            <tr class="us-bg-bg-slate-50 us-bb-2px-solid-ln-slate-200 us-ta-left">
                                <th class="us-p-10px">ID</th>
                                <th class="us-p-10px">${t('it.assets.history.th_datetime')}</th>
                                <th class="us-p-10px">${t('it_th_device')}</th>
                                <th class="us-p-10px">${t('it_th_log_mac_term')}</th>
                                <th class="us-p-10px">${t('it_th_log_ap')}</th>
                                <th class="us-p-10px">${t('it_th_log_signal')}</th>
                                <th class="us-p-10px">${t('it.assets.history.th_status')}</th>
                            </tr>
                        </thead>
                        <tbody>
                            ${recentLogs.map(l => `
                                <tr class="us-bb-1px-solid-ln-slate-100">
                                    <td class="us-p-10px us-c-fg-slate-500">#${escapeHTML(l.ID)}</td>
                                    <td class="us-p-10px us-fw-600">${escapeHTML(l.Timestamp)}</td>
                                    <td class="us-p-10px us-fw-700 us-c-fg-slate-800">${escapeHTML(l.Asset_Nome || 'N/A')}</td>
                                    <td class="us-p-10px us-ff-font-mono us-c-fg-slate-500">${escapeHTML(l.MAC_Address)}</td>
                                    <td class="us-p-10px us-c-fg-sky-600 us-fw-600">${escapeHTML(l.AP_Nome || l.MAC_AP || 'N/A')}</td>
                                    <td class="us-p-10px us-fw-700">${escapeHTML(l.Potenza_Segnale)} dBm</td>
                                    <td class="us-p-10px">
                                        <span class="ita-link-pill${l.Stato === 'Connesso' || l.Stato === 'Connected' ? ' is-up' : ''}">
                                            ${escapeHTML(l.Stato)}
                                        </span>
                                    </td>
                                </tr>
                            `).join('')}
                        </tbody>
                    </table>
                </div>
            </div>
        </div>
    `;
};

function renderAlarmsSection(alarmsData) {
    const alarms = alarmsData.alarms || [];

    return `
        <div class="glass-panel us-p-20px us-r-14px us-bg-bg-white us-b-1px-solid-ln-slate-200 us-d-flex us-fd-column us-gap-16px">
            <div class="us-d-flex us-jc-space-between us-ai-center us-fwr-wrap us-gap-12px">
                <div>
                    <h3 class="us-m-0 us-fs-1_15rem us-c-fg-slate-900">${t('it.assets.history.alarms_title')}</h3>
                    <p class="us-m-3px-0-0-0 us-c-fg-slate-500 us-fs-0_85rem">
                        ${t('it.assets.history.alarms_desc')}
                    </p>
                </div>
            </div>

            <div class="us-ox-auto">
                <table class="report-table us-w-100pc us-border-collapse-collapse us-fs-0_85rem">
                    <thead>
                        <tr class="us-bg-bg-slate-50 us-bb-2px-solid-ln-slate-200 us-ta-left">
                            <th class="us-p-10px">${t('it.assets.history.th_datetime')}</th>
                            <th class="us-p-10px">${t('it.assets.history.th_source_hw')}</th>
                            <th class="us-p-10px">${t('it.assets.history.th_department')}</th>
                            <th class="us-p-10px">${t('it.assets.history.th_alarm_type')}</th>
                            <th class="us-p-10px">${t('it.assets.history.th_severity')}</th>
                            <th class="us-p-10px">${t('it.assets.history.th_details')}</th>
                            <th class="us-p-10px">${t('it.assets.history.th_status')}</th>
                            <th class="us-p-10px us-ta-right">${t('it.assets.history.th_action')}</th>
                        </tr>
                    </thead>
                    <tbody>
                        ${alarms.length === 0 ? `
                            <tr><td colspan="8" class="us-ta-center us-p-30px us-c-fg-slate-400">${t('it.assets.history.no_alarms')}</td></tr>
                        ` : alarms.map(al => {
                            let tipoTone = '';
                            if (al.Tipo_Allarme.includes('Mancata') || al.Tipo_Allarme.includes('Missing') || al.Tipo_Allarme.includes('Failure')) tipoTone = ' is-failure';
                            else if (al.Tipo_Allarme.includes('Tentativi') || al.Tipo_Allarme.includes('Attempts')) tipoTone = ' is-attempts';
                            else if (al.Tipo_Allarme.includes('Segnale') || al.Tipo_Allarme.includes('Signal')) tipoTone = ' is-signal';

                            return `
                                <tr class="ita-row${al.Risolto === 0 ? ' is-open' : ''}">
                                    <td class="us-p-10px us-fw-600 us-ws-nowrap">${escapeHTML(al.Timestamp)}</td>
                                    <td class="us-p-10px us-fw-700 us-c-fg-slate-800">
                                        <div>${escapeHTML(al.Asset_Nome)}</div>
                                        <div class="us-ff-font-mono us-fs-0_72rem us-c-fg-slate-500">${escapeHTML(al.MAC_Address || '-')}</div>
                                    </td>
                                    <td class="us-p-10px us-c-fg-slate-600">${escapeHTML(al.Reparto || '-')}</td>
                                    <td class="us-p-10px">
                                        <span class="ita-alarm-type${tipoTone}">
                                            ${escapeHTML(al.Tipo_Allarme)}
                                        </span>
                                    </td>
                                    <td class="us-p-10px">
                                        <span class="ita-severity-pill${al.Severita === 'Critical' ? ' is-critical' : ''}">
                                            ${escapeHTML(al.Severita)}
                                        </span>
                                    </td>
                                    <td class="us-p-10px us-c-fg-slate-700">
                                        <div class="us-fw-600">${escapeHTML(al.Messaggio)}</div>
                                        ${al.Dettagli ? `<div class="us-fs-0_75rem us-c-fg-slate-500 us-mt-2px">${escapeHTML(al.Dettagli)}</div>` : ''}
                                    </td>
                                    <td class="us-p-10px">
                                        ${al.Risolto === 1 ? `
                                            <span class="us-fs-0_75rem us-fw-700 us-c-fg-green-700 us-bg-bg-green-100 us-p-3px-8px us-r-999px">
                                                ✅ ${t('it.assets.history.resolved')}
                                            </span>
                                        ` : `
                                            <span class="us-fs-0_75rem us-fw-800 us-c-fg-red-600 us-bg-bg-red-100 us-p-3px-8px us-r-999px">
                                                ⚠️ ${t('it.assets.history.active')}
                                            </span>
                                        `}
                                    </td>
                                    <td class="us-p-10px us-ta-right">
                                        ${al.Risolto === 0 ? `
                                            <button class="btn btn-sm" data-on-click="resolveAlarmFromPage" data-args="${escapeHTML(JSON.stringify([al.ID]))}">
                                                ${t('it.assets.history.resolve')}
                                            </button>
                                        ` : `
                                            <span class="us-fs-0_72rem us-c-fg-slate-400">${t('it.assets.history.archived')}</span>
                                        `}
                                    </td>
                                </tr>
                            `;
                        }).join('')}
                    </tbody>
                </table>
            </div>
            ${Omnia.pager.render({ total: alarmsData.total, limit: ALARMS_PAGE, offset: alarmsData.offset, action: 'Omnia.it.showAlarmsPage' })}
        </div>
    `;
};

Omnia.it.showAlarmsPage = function(offset) {
    const area = document.getElementById('it-tab-content-area');
    if (!area || !window.itAssetsDataCache) return;
    Omnia.it.alarmsOffset = Math.max(0, Number(offset) || 0);
    renderHistoryAndAlarmsView(area, window.itAssetsDataCache, 'alarms');
};

window.resolveAlarmFromPage = async function(alarmId) {
    try {
        const res = await Omnia.api.post(`/api/it-assets/alarms/${alarmId}/resolve`, undefined, { withStatus: true });
        if (res.ok) {
            showSystemNotification({
                title: t('it.assets.history.resolved_title'),
                desc: t('it.assets.history.resolved_desc', { id: alarmId })
            });
            await loadITAssetsData(false);
        }
    } catch (e) {
        window.showAlertDialog({ message: t('it.assets.history.resolve_error', { error: e.message }), variant: 'error' });
    }
};

Omnia.it.renderHistoryAndAlarmsView = renderHistoryAndAlarmsView;
})();
