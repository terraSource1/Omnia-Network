// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Server Monitor: Services, Security, Backup & Automation Panels
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function () {
    'use strict';

    // the local machine's metrics carry no active_server_id; a remote node's always do
    function isLocal(data) {
        return !data.active_server_id || data.active_server_id === 'local';
    }

    // shown where the page's actions would act on the Omnia server instead of the remote one
    function remoteNote(data) {
        return isLocal(data) ? '' : `<p class="server-remote-note">${escapeHTML(t('server_remote_actions_note'))}</p>`;
    }

    function renderServicesDetail(data) {
        const sList = Array.isArray(data.services?.list) ? data.services.list : [];
        const topProcs = Array.isArray(data.processes?.top_consumers) ? data.processes.top_consumers : [];
        // stopping a process acts on this machine: never offered for a remote server's PIDs
        const canKill = isLocal(data);

        const btnVerifyText = t('server_services_btn_verify');
        const btnKillText = t('server_services_btn_kill');

        let servicesRows = '';
        sList.forEach(s => {
            servicesRows += `
                <tr class="us-bb-1px-solid-ln-slate-200">
                    <td class="us-p-10px-12px us-fw-700 us-c-fg-slate-900">${escapeHTML(s.service)}</td>
                    <td class="us-p-10px-12px">
                        <span class="srv-state-pill${s.running ? ' is-up' : ''}">
                            ${escapeHTML(s.status)}
                        </span>
                    </td>
                    <td class="us-p-10px-12px us-c-fg-slate-700">${escapeHTML(s.pid_count)} (PID: ${escapeHTML((Array.isArray(s.pids) ? s.pids : []).join(', ') || '—')})</td>
                    <td class="us-p-10px-12px us-c-fg-slate-700">${escapeHTML(s.cpu_percent)}%</td>
                    <td class="us-p-10px-12px us-c-fg-slate-700">${escapeHTML(s.memory_mb)} MB</td>
                    <td class="us-p-10px-12px">
                        <button class="btn btn-sm" data-on-click="triggerServerActionRefresh">
                            ${btnVerifyText}
                        </button>
                    </td>
                </tr>
            `;
        });

        let procRows = '';
        topProcs.forEach(p => {
            procRows += `
                <tr class="us-bb-1px-solid-ln-slate-200">
                    <td class="us-p-8px-10px us-fw-700 us-c-fg-slate-900">${escapeHTML(p.pid)}</td>
                    <td class="us-p-8px-10px us-fw-600 us-c-fg-slate-800">${escapeHTML(p.name)}</td>
                    <td class="u-p-8-10 u-fw-600 ${p.cpu_percent > 50 ? 'u-c-danger' : 'u-c-body'}">${escapeHTML(p.cpu_percent)}%</td>
                    <td class="us-p-8px-10px us-c-fg-slate-700">${escapeHTML(p.memory_percent)}%</td>
                    <td class="us-p-8px-10px us-c-fg-slate-500">${escapeHTML(p.threads)}</td>
                    <td class="us-p-8px-10px us-c-fg-slate-500">${escapeHTML(p.handles)}</td>
                    <td class="us-p-8px-10px us-c-fg-slate-500">${escapeHTML(p.user || '—')}</td>
                    ${canKill ? `<td class="us-p-8px-10px">
                        <button class="btn btn-danger btn-sm" data-requires="admin" data-on-click="triggerKillProcess" data-args="${escapeHTML(JSON.stringify([p.pid, p.name]))}">
                            ${btnKillText}
                        </button>
                    </td>` : ''}
                </tr>
            `;
        });

        const titleText = t('server_services_title');
        const lblDaemons = t('server_services_daemons_title');
        const colSvc = t('server_services_col_svc');
        const colStatus = t('server_services_col_status');
        const colInst = t('server_services_col_instances');
        const colCpu = t('server_services_col_cpu');
        const colMem = t('server_services_col_mem');
        const colAct = t('server_services_col_action');
        const lblTop = t('server_services_top_title');
        const colPid = t('server_services_col_pid');
        const colName = t('server_services_col_procname');
        const colThr = t('server_services_col_threads');
        const colHnd = t('server_services_col_handles');
        const colUsr = t('server_services_col_user');

        return `
            <div class="us-bg-bg-card us-b-1px-solid-border-color us-r-8px us-p-20px">
                <h2 class="us-fs-1_15rem us-fw-800 us-c-text-primary us-m-0-0-16px-0">
                    ${titleText}
                </h2>
                
                ${remoteNote(data)}
                <h3 class="us-fs-0_95rem us-fw-700 us-c-fg-slate-700 us-m-0-0-10px-0">
                    ${lblDaemons}
                </h3>
                <div class="us-ox-auto us-mb-24px">
                    <table class="us-w-100pc us-border-collapse-collapse us-ta-left us-fs-0_82rem">
                        <thead>
                            <tr class="us-bg-bg-slate-100 us-bb-2px-solid-ln-slate-300 us-c-fg-slate-600">
                                <th class="us-p-10px-12px">${colSvc}</th>
                                <th class="us-p-10px-12px">${colStatus}</th>
                                <th class="us-p-10px-12px">${colInst}</th>
                                <th class="us-p-10px-12px">${colCpu}</th>
                                <th class="us-p-10px-12px">${colMem}</th>
                                <th class="us-p-10px-12px">${colAct}</th>
                            </tr>
                        </thead>
                        <tbody>
                            ${servicesRows || `<tr><td colspan="6" class="server-empty-cell">${escapeHTML(t('server_not_reported'))}</td></tr>`}
                        </tbody>
                    </table>
                </div>

                <h3 class="us-fs-0_95rem us-fw-700 us-c-fg-slate-700 us-m-0-0-10px-0">
                    ${lblTop}
                </h3>
                <div class="us-ox-auto">
                    <table class="us-w-100pc us-border-collapse-collapse us-ta-left us-fs-0_82rem">
                        <thead>
                            <tr class="us-bg-bg-slate-100 us-bb-2px-solid-ln-slate-300 us-c-fg-slate-600">
                                <th class="us-p-8px-10px">${colPid}</th>
                                <th class="us-p-8px-10px">${colName}</th>
                                <th class="us-p-8px-10px">${colCpu} %</th>
                                <th class="us-p-8px-10px">${colMem} %</th>
                                <th class="us-p-8px-10px">${colThr}</th>
                                <th class="us-p-8px-10px">${colHnd}</th>
                                <th class="us-p-8px-10px">${colUsr}</th>
                                ${canKill ? `<th class="us-p-8px-10px">${colAct}</th>` : ''}
                            </tr>
                        </thead>
                        <tbody>
                            ${procRows}
                        </tbody>
                    </table>
                </div>
            </div>
        `;
    }

    // literal key table (the unused-key check reads keys as written): the status of a stored threat
    const THREAT_STATUS_KEYS = { active: 'iot.threat_status.active', isolated: 'iot.threat_status.isolated', resolved: 'iot.threat_status.resolved', dismissed: 'iot.threat_status.dismissed' };
    const SEVERITY_TONES = { CRITICAL: 'is-critical', HIGH: 'is-high', MEDIUM: 'is-medium' };

    // View 7: Security & Logs
    function renderSecurityDetail(data) {
        if (!data.security) return notReportedPanel(t('server_sec_title'), t('server_sec_remote_none'));
        const sec = data.security || {};
        const ssl = data.ssl || {};
        const events = sec.recent_security_events || [];

        let evRows = '';
        events.forEach(ev => {
            // a threat that is no longer open is history: grey, with its status
            const open = !ev.status || ev.status === 'active';
            const sevTone = SEVERITY_TONES[String(ev.severity || '').toUpperCase()] || '';
            const statusKey = THREAT_STATUS_KEYS[ev.status];
            evRows += `
                <tr class="u-border-b${open ? '' : ' srv-row-closed'}">
                    <td class="us-p-8px-10px us-c-fg-slate-500">${escapeHTML(ev.timestamp || '—')}</td>
                    <td class="u-p-8-10 u-fw-700 ${open ? 'u-c-danger' : 'u-c-secondary'}">${escapeHTML(ev.type)}</td>
                    <td class="us-p-8px-10px us-ff-font-mono us-c-fg-slate-800">${escapeHTML(ev.source_ip)}</td>
                    <td class="us-p-8px-10px us-c-fg-slate-700">${escapeHTML(ev.details)}</td>
                    <td class="us-p-8px-10px">
                        <span class="srv-sev-pill ${escapeHTML(sevTone)}">
                            ${escapeHTML(ev.severity)}
                        </span>
                    </td>
                    <td class="server-sec-status ${open ? 'is-open' : 'is-closed'}">${escapeHTML(statusKey ? t(statusKey) : (ev.status || '—'))}</td>
                </tr>
            `;
        });

        const titleText = t('server_sec_title');
        const lblSsl = t('server_sec_ssl_label');
        // "unknown": something listens on 443 but its certificate is not read; "not_active": nothing answers
        const valSsl = ssl.status === 'valid' ? t('server_sec_ssl_valid')
            : ssl.status === 'unknown' ? escapeHTML(t('server_sec_ssl_unread'))
            : (ssl.configured ? escapeHTML(ssl.status) : t('server_sec_ssl_none'));
        const daysText = ssl.days_remaining != null ? (t('server_sec_ssl_days').replace('{days}', escapeHTML(ssl.days_remaining))) : escapeHTML(ssl.message || '');
        const lblThreats = t('server_sec_threats_label');
        const subThreats = t('server_sec_threats_hint');
        const lblBrute = t('server_sec_brute_label');
        const valBrute = sec.brute_force_detected ? t('server_sec_brute_detected') : t('server_sec_brute_ok');
        // the failed Omnia logins of the last 24 hours; null when the server could not count them
        const failed = sec.failed_logins_last_24h;
        const subBrute = Number.isInteger(failed) ? escapeHTML(t('server_sec_brute_failed', { count: failed })) : '—';
        const lblEvents = t('server_sec_events_title');
        const colTime = t('server_sec_col_time');
        const colType = t('server_sec_col_type');
        const colIp = t('server_sec_col_ip');
        const colDet = t('server_sec_col_details');
        const colSev = t('server_sec_col_severity');
        const colStatus = t('server_sec_col_status');
        // null: the server could not count (no threat table or a failed query), shown as a dash
        const threats = Number.isInteger(sec.critical_threats_count) ? sec.critical_threats_count : null;
        const emptySec = t('server_sec_empty');

        return `
            <div class="us-bg-bg-card us-b-1px-solid-border-color us-r-8px us-p-20px">
                <h2 class="us-fs-1_15rem us-fw-800 us-c-text-primary us-m-0-0-16px-0">
                    ${titleText}
                </h2>

                <div class="us-d-grid us-gtc-repeat-auto-fit-minmax-220px-1fr us-gap-14px us-mb-24px">
                    <div class="us-p-14px us-bg-bg-slate-50 us-r-6px us-b-1px-solid-ln-slate-200">
                        <div class="us-fs-0_75rem us-c-fg-slate-500 us-fw-700">${lblSsl}</div>
                        <div class="srv-big-value ${ssl.status === 'valid' ? 'u-c-ok' : 'u-c-warn'}">
                            ${valSsl}
                        </div>
                        <div class="us-fs-0_78rem us-c-fg-slate-500 us-mt-4px">
                            ${daysText}
                        </div>
                    </div>
                    <div class="us-p-14px us-bg-bg-slate-50 us-r-6px us-b-1px-solid-ln-slate-200">
                        <div class="us-fs-0_75rem us-c-fg-slate-500 us-fw-700">${lblThreats}</div>
                        <div class="srv-big-value ${threats === null ? 'u-c-muted' : (threats > 0 ? 'u-c-danger' : 'u-c-ok')}">
                            ${escapeHTML(threats === null ? '—' : threats)}
                        </div>
                        <div class="us-fs-0_78rem us-c-fg-slate-500 us-mt-4px">
                            ${subThreats}
                        </div>
                    </div>
                    <div class="us-p-14px us-bg-bg-slate-50 us-r-6px us-b-1px-solid-ln-slate-200">
                        <div class="us-fs-0_75rem us-c-fg-slate-500 us-fw-700">${lblBrute}</div>
                        <div class="srv-big-value ${sec.brute_force_detected ? 'u-c-danger' : 'u-c-ok'}">
                            ${valBrute}
                        </div>
                        <div class="us-fs-0_78rem us-c-fg-slate-500 us-mt-4px">
                            ${subBrute}
                        </div>
                    </div>
                </div>

                <h3 class="us-fs-0_95rem us-fw-700 us-c-fg-slate-700 us-m-0-0-10px-0">
                    ${lblEvents}
                </h3>
                <div class="us-ox-auto">
                    <table class="us-w-100pc us-border-collapse-collapse us-ta-left us-fs-0_82rem">
                        <thead>
                            <tr class="us-bg-bg-slate-100 us-bb-2px-solid-ln-slate-300 us-c-fg-slate-600">
                                <th class="us-p-8px-10px">${colTime}</th>
                                <th class="us-p-8px-10px">${colType}</th>
                                <th class="us-p-8px-10px">${colIp}</th>
                                <th class="us-p-8px-10px">${colDet}</th>
                                <th class="us-p-8px-10px">${colSev}</th>
                                <th class="server-sec-status-head">${colStatus}</th>
                            </tr>
                        </thead>
                        <tbody>
                            ${evRows || `<tr><td colspan="6" class="us-p-14px us-ta-center us-c-fg-slate-500">${emptySec}</td></tr>`}
                        </tbody>
                    </table>
                </div>
            </div>
        `;
    }

    // View 8: Backup & System Integrity
    function renderBackupDetail(data) {
        if (!isLocal(data)) return notReportedPanel(t('server_bk_title'), t('server_bk_remote_none'));
        const bk = data.backup || {};
        const titleText = t('server_bk_title');
        const lblSnap = t('server_bk_snapshot_title');
        const lblFile = t('server_bk_file');
        const lblDate = t('server_bk_date');
        const lblSize = t('server_bk_size');
        const lblInteg = t('server_bk_integrity');
        const lblFalseTitle = t('server_bk_false_sense_title');
        const lblFalseDesc = t('server_bk_false_sense_desc');
        const lblSimulate = t('server_bk_btn_simulate');

        return `
            <div class="us-bg-bg-card us-b-1px-solid-border-color us-r-8px us-p-20px">
                <h2 class="us-fs-1_15rem us-fw-800 us-c-text-primary us-m-0-0-16px-0">
                    ${titleText}
                </h2>

                <div class="us-p-16px us-bg-bg-slate-50 us-r-6px us-b-1px-solid-ln-slate-200 us-mb-20px">
                    <div class="us-fs-0_95rem us-fw-800 us-c-fg-slate-900 us-mb-8px">
                        ${lblSnap}
                    </div>
                    <div class="us-d-flex us-gap-24px us-fs-0_84rem us-c-fg-slate-700 us-fwr-wrap">
                        <div>${lblFile} <strong>${escapeHTML(bk.last_backup?.filename || t('server_bk_no_file'))}</strong></div>
                        <div>${lblDate} <strong>${escapeHTML(bk.last_backup?.timestamp || 'N/A')}</strong></div>
                        <div>${lblSize} <strong>${bk.last_backup?.size_mb != null ? escapeHTML(bk.last_backup.size_mb) + ' MB' : '0 MB'}</strong></div>
                        <div>${lblInteg} <strong class="${bk.integrity_ok ? 'u-c-ok' : 'u-c-danger'}">${bk.integrity_ok ? escapeHTML(t('server_bk_verified_agent')) : escapeHTML(bk.has_backups ? (bk.integrity_message || '—') : t('server_bk_no_file'))}</strong></div>
                    </div>
                </div>

                <div class="us-p-16px us-bg-bg-green-50 us-b-1px-solid-ln-green-200 us-r-6px us-mb-20px">
                    <div class="us-fs-0_92rem us-fw-800 us-c-fg-green-800 us-mb-4px">
                        ${lblFalseTitle}
                    </div>
                    <p class="us-fs-0_82rem us-c-fg-green-900 us-m-0-0-12px-0">
                        ${lblFalseDesc}
                    </p>
                    <button class="btn" data-requires="admin" data-on-click="triggerServerTestRestore">
                        ${lblSimulate}
                    </button>
                </div>

                <div id="server-test-restore-results" class="us-mt-14px"></div>
            </div>
        `;
    }

    // View 9: maintenance tools (every action starts from a click)
    function renderAutomationDetail(data) {
        const titleText = t('server_auto_title');
        const subText = t('server_auto_subtitle');
        const p1Title = t('server_auto_p1_title');
        const p1Desc = t('server_auto_p1_desc');
        const p2Title = t('server_auto_p2_title');
        const p2Desc = t('server_auto_p2_desc');
        const p3Title = t('server_auto_p3_title');
        const p3Desc = t('server_auto_p3_desc');
        const p5Title = t('server_auto_p5_title');
        const p5Desc = t('server_auto_p5_desc');
        const p6Title = t('server_auto_p6_title');
        const p6Desc = t('server_auto_p6_desc');

        const btnClean = t('server_btn_cleanup_disk');
        const btnInspect = t('server_tab_security');
        const btnServices = t('server_tab_services');
        const btnRestore = t('server_btn_test_backup');
        const btnCheckUpdates = t('server_services_btn_verify');

        return `
            <div class="us-bg-bg-card us-b-1px-solid-border-color us-r-8px us-p-20px">
                <h2 class="us-fs-1_15rem us-fw-800 us-c-text-primary us-m-0-0-8px-0">
                    ${titleText}
                </h2>
                <p class="us-fs-0_85rem us-c-fg-slate-500 us-m-0-0-20px-0">
                    ${subText}
                </p>
                ${remoteNote(data)}

                <div class="us-d-flex us-fd-column us-gap-14px">
                    <!-- Point 1 -->
                    <div class="us-p-14px us-b-1px-solid-ln-slate-200 us-r-6px us-bg-bg-white">
                        <div class="us-d-flex us-jc-space-between us-ai-center us-mb-6px">
                            <strong class="us-fs-0_92rem us-c-fg-slate-900">${p1Title}</strong>
                            <button class="btn btn-primary btn-sm server-local-only" data-requires="admin" data-on-click="triggerServerDiskCleanup">
                                ${btnClean}
                            </button>
                        </div>
                        <p class="us-fs-0_82rem us-c-fg-slate-500 us-m-0">
                            ${p1Desc}
                        </p>
                    </div>

                    <!-- Point 2 -->
                    <div class="us-p-14px us-b-1px-solid-ln-slate-200 us-r-6px us-bg-bg-white">
                        <div class="us-d-flex us-jc-space-between us-ai-center us-mb-6px">
                            <strong class="us-fs-0_92rem us-c-fg-slate-900">${p2Title}</strong>
                            <button class="btn btn-sm" data-on-click="switchServerTab" data-args='["security"]'>
                                ${btnInspect}
                            </button>
                        </div>
                        <p class="us-fs-0_82rem us-c-fg-slate-500 us-m-0">
                            ${p2Desc}
                        </p>
                    </div>

                    <!-- Point 3 -->
                    <div class="us-p-14px us-b-1px-solid-ln-slate-200 us-r-6px us-bg-bg-white">
                        <div class="us-d-flex us-jc-space-between us-ai-center us-mb-6px">
                            <strong class="us-fs-0_92rem us-c-fg-slate-900">${p3Title}</strong>
                            <button class="btn btn-sm" data-on-click="switchServerTab" data-args='["services"]'>
                                ${btnServices}
                            </button>
                        </div>
                        <p class="us-fs-0_82rem us-c-fg-slate-500 us-m-0">
                            ${p3Desc}
                        </p>
                    </div>

                    <!-- Point 5 -->
                    <div class="us-p-14px us-b-1px-solid-ln-slate-200 us-r-6px us-bg-bg-white">
                        <div class="us-d-flex us-jc-space-between us-ai-center us-mb-6px">
                            <strong class="us-fs-0_92rem us-c-fg-slate-900">${p5Title}</strong>
                            <button class="btn btn-sm server-local-only" data-requires="admin" data-on-click="triggerServerTestRestore">
                                ${btnRestore}
                            </button>
                        </div>
                        <p class="us-fs-0_82rem us-c-fg-slate-500 us-m-0">
                            ${p5Desc}
                        </p>
                    </div>

                    <!-- Point 6 -->
                    <div class="us-p-14px us-b-1px-solid-ln-slate-200 us-r-6px us-bg-bg-white">
                        <div class="us-d-flex us-jc-space-between us-ai-center us-mb-6px">
                            <strong class="us-fs-0_92rem us-c-fg-slate-900">${p6Title}</strong>
                            <button class="btn btn-sm server-local-only" data-requires="admin" data-on-click="triggerCheckUpdates">
                                ${btnCheckUpdates}
                            </button>
                        </div>
                        <p class="us-fs-0_82rem us-c-fg-slate-500 us-m-0">
                            ${p6Desc}
                        </p>
                    </div>
                </div>
            </div>
        `;
    }

    // A panel for data the selected server does not send
    function notReportedPanel(title, text) {
        return `<div class="server-panel">
                <h2 class="server-panel-title">${escapeHTML(title)}</h2>
                <p class="server-inv-note">${escapeHTML(text)}</p>
            </div>`;
    }

    // "Ports & software": the servers Omnia reads over SSH or receives from the Omnia agent
    // (views/host_inventory_list.js); a remote server linked by its endpoint token opens its own detail
    function mountInventory(workspace, data) {
        const link = data.server_node && data.server_node.inventory;
        const note = link ? 'server_inv_linked' : (isLocal(data) ? 'server_inv_local' : 'server_inv_not_linked');
        workspace.innerHTML = `<div class="server-panel">
                <h2 class="server-panel-title">${escapeHTML(t('server_tab_inventory'))}</h2>
                <p class="server-inv-note">${escapeHTML(t(note))}</p>
                <div id="server-inv-list-slot"></div>
            </div>`;
        const list = Omnia.hostInventory && Omnia.hostInventory.list;
        const slot = workspace.querySelector('#server-inv-list-slot');
        if (!list || !slot) return Promise.resolve();
        return Promise.resolve(list.mount(slot)).then(() => {
            if (!link || (link.kind !== 'agent' && link.kind !== 'ssh')) return undefined;
            // the open ports first: what the Server area is asked for
            return Promise.resolve(list.open(link.kind, Number(link.id))).then(() => {
                const detail = Omnia.hostInventory.detail;
                if (detail && detail.state && detail.state.status === 'ok') detail.showTab('ports');
            });
        });
    }

    // Shared with the other server_monitor_*.js modules
    Omnia.serverMonitor = Object.assign(Omnia.serverMonitor || {}, { isLocal, mountInventory, renderAutomationDetail, renderBackupDetail, renderSecurityDetail, renderServicesDetail });

})();
