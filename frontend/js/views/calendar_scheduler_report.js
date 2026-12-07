// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Calendar & Scan Scheduler: Scan Result Details, Deletion & Export Engine
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';
    Omnia.calendar = Omnia.calendar || {};

    const { getLocalizedStatus, getLocalizedDepartment, getLocalizedTarget, getLocalizedScanTitle, exportAsPdf, exportAsWord, exportAsTxt, exportAsCsv, exportAsExcel, exportAsJpeg, escapeHTML } = Omnia.calendar;

    // View device details of completed scan
    window.viewScanResultDetails = async function(resultId) {
        const lang = (window.currentLang || 'de').toLowerCase();
        const isIt = lang.startsWith('it');

        try {
            const { ok, data } = await Omnia.api.get(`/api/calendar/results/${resultId}`, { withStatus: true });
            if (!ok) {
                Omnia.calendar.showNoticeModal(data.detail || (t('calendar.report.unable_load_details')));
                return;
            }
            const r = data.result;
            const devs = r.devices || [];

            const modalOverlay = document.getElementById('modal-overlay');
            const modalContent = document.getElementById('modal-content-area');
            if (!modalOverlay || !modalContent) return;

            const closeText = t('calendar.report.close');
            const subtitleText = t('calendar.report.executed_duration_s', { execution_timestamp: escapeHTML(r.execution_timestamp), duration_seconds: escapeHTML(String(r.duration_seconds)) });

            const localizedTitle = getLocalizedScanTitle(r.scan_title);

            // Localized summary generation (avoids static Italian text stored in backend DB)
            let localizedSummary = r.summary || '';
            const newCount = r.new_devices != null ? r.new_devices : devs.filter(d => !d.is_registered).length;
            const regCount = r.registered_devices != null ? r.registered_devices : devs.filter(d => d.is_registered).length;
            const totalCount = devs.length || r.total_devices || 0;

            // Italian keeps the summary the backend stored, which is written in Italian
            if (!isIt) {
                const typeStr = ['printers', 'pc', 'subnet', 'global'].includes(r.scan_type) ? t(`calendar.report.type_${r.scan_type}`) : (r.scan_type || t('calendar.report.type_global'));
                localizedSummary = t('calendar.report.summary', { title: localizedTitle, type: typeStr, total: totalCount, new: newCount, registered: regCount, seconds: r.duration_seconds });
            }

            const nodesHeader = t('calendar.report.detected_nodes', { devs_count: devs.length });
            const thIp = t('calendar.report.col_ip');
            const thMac = t('calendar.report.col_mac');
            const thVendor = t('calendar.report.vendor_device');
            const thHostname = 'Hostname';
            const thRegistered = t('calendar.report.registered');

            const yesText = t('calendar.report.yes');
            const newBadgeText = t('calendar.report.new');

            modalContent.innerHTML = `
                <div class="us-p-24px us-minw-550px us-maxw-750px us-bg-bg-white us-c-fg-slate-900 us-r-8px">
                    <div class="us-d-flex us-jc-space-between us-ai-center us-bb-1px-solid-ln-slate-200 us-pb-12px us-mb-16px">
                        <div>
                            <h3 class="us-m-0 us-fs-1_25rem us-c-fg-slate-900 us-fw-700">${escapeHTML(localizedTitle)}</h3>
                            <span class="us-fs-0_78rem us-c-fg-slate-500">${subtitleText}</span>
                        </div>
                        <button class="btn btn-ghost" type="button" data-on-click="closeCalendarModal">${closeText}</button>
                    </div>

                    <p class="us-m-0-0-14px-0 us-fs-0_85rem us-c-fg-sky-600 us-fw-600">${escapeHTML(localizedSummary)}</p>

                    <h4 class="us-m-0-0-8px-0 us-fs-0_9rem us-c-fg-slate-700">${nodesHeader}</h4>
                    <div class="us-maxh-320px us-oy-auto us-bg-bg-slate-50 us-b-1px-solid-ln-slate-300 us-r-6px">
                        <table class="us-w-100pc us-border-collapse-collapse us-fs-0_78rem us-c-fg-slate-700">
                            <thead>
                                <tr class="us-bg-bg-slate-200 us-c-fg-slate-800 us-bb-1px-solid-ln-slate-300">
                                    <th class="us-p-8px-10px us-ta-left">${thIp}</th>
                                    <th class="us-p-8px-10px us-ta-left">${thMac}</th>
                                    <th class="us-p-8px-10px us-ta-left">${thVendor}</th>
                                    <th class="us-p-8px-10px us-ta-left">${thHostname}</th>
                                    <th class="us-p-8px-10px us-ta-center">${thRegistered}</th>
                                </tr>
                            </thead>
                            <tbody>
                                ${devs.map(d => `
                                    <tr class="us-bb-1px-solid-ln-slate-200">
                                        <td class="us-p-7px-10px us-ff-font-mono us-c-fg-sky-600 us-fw-600">${escapeHTML(d.ip_address || '-')}</td>
                                        <td class="us-p-7px-10px us-ff-font-mono">${escapeHTML(d.mac || d.mac_address || '-')}</td>
                                        <td class="us-p-7px-10px">${escapeHTML(d.vendor || d.suggested_type || '-')}</td>
                                        <td class="us-p-7px-10px">${escapeHTML(d.hostname || '-')}</td>
                                        <td class="us-p-7px-10px us-ta-center">
                                            ${d.is_registered ? `<span class="us-c-fg-green-800 us-fw-600">${yesText}</span>` : `<span class="us-c-fg-amber-700 us-fw-600">${newBadgeText}</span>`}
                                        </td>
                                    </tr>
                                `).join('')}
                            </tbody>
                        </table>
                    </div>

                    <div class="us-d-flex us-jc-flex-end us-gap-10px us-mt-16px">
                        <button class="btn" data-on-click="openMultiFormatExportModal" data-args="${escapeHTML(JSON.stringify([r.id]))}">
                            <span>${t('calendar.view.export')}</span>
                        </button>
                        <button class="btn btn-primary" data-on-click="closeCalendarModal">${closeText}</button>
                    </div>
                </div>
            `;
            modalOverlay.style.display = 'flex';
        } catch (err) {
            console.error('Error viewing result details:', err);
        }
    };

    // Delete completed scan report (Admin only)
    window.deleteScanResultPrompt = function(resultId) {

        const modalOverlay = document.getElementById('modal-overlay');
        const modalContent = document.getElementById('modal-content-area');
        if (!modalOverlay || !modalContent) return;

        const titleText = t('calendar.report.delete_scan_report');
        const descText = t('calendar.report.enter_administrator_password_permanently');
        const placeholderText = t('calendar.report.admin_password');
        const cancelText = t('calendar.report.cancel');
        const deleteText = t('calendar.report.delete');

        modalContent.innerHTML = `
            <div class="us-p-24px us-minw-360px us-maxw-440px us-bg-bg-white us-c-fg-slate-900 us-r-8px">
                <h3 class="us-m-0-0-10px-0 us-c-fg-red-600 us-fs-1_15rem us-fw-700">${titleText}</h3>
                <p class="us-m-0-0-14px-0 us-fs-0_85rem us-c-fg-slate-600">${descText}</p>
                
                <form data-on-submit="submitDeleteScanResult" data-args="${escapeHTML(JSON.stringify(['$event', resultId]))}">
                    <input type="text" class="omnia-secret us-w-100pc us-p-8px-12px us-bg-bg-white us-b-1px-solid-ln-red-600 us-r-6px us-c-fg-slate-900 us-fs-0_85rem us-mb-16px" autocomplete="off" spellcheck="false" id="delete-res-password" required placeholder="${placeholderText}" />
                    <div class="us-d-flex us-jc-flex-end us-gap-10px">
                        <button type="button" class="btn" data-on-click="closeCalendarModal">${cancelText}</button>
                        <button type="submit" class="btn btn-danger">${deleteText}</button>
                    </div>
                </form>
            </div>
        `;
        modalOverlay.style.display = 'flex';
    };

    window.submitDeleteScanResult = async function(event, resultId) {
        event.preventDefault();

        const pwd = document.getElementById('delete-res-password')?.value;
        try {
            const { ok, status, data } = await Omnia.api.delete(`/api/calendar/results/${resultId}`, { admin_password: pwd }, { withStatus: true });
            if (!ok) {
                Omnia.calendar.showNoticeModal(Omnia.calendar.refusalText(status, data, t('calendar.report.incorrect_password')));
                return;
            }
            window.closeCalendarModal();
            const successMsg = t('calendar.report.report_deleted_successfully');
            if (typeof window.showToast === 'function') window.showToast(data.message || successMsg, 'info');
            loadCalendarResults();
        } catch (err) {
            console.error('Error deleting scan result:', err);
        }
    };

    // ================= Requirement 4 & 5: Unified Multi-Format Export Engine =================
    // Supports: PDF, Word (.doc), TXT (.txt), CSV (.csv), Excel (.xls), JPEG (.jpeg)
    // Guarantees 100% full timestamp and localized fields on all exports

    window.openMultiFormatExportModal = async function(targetScanId) {

        let selectedIds = [];
        if (targetScanId) {
            selectedIds = [parseInt(targetScanId, 10)];
        } else {
            const checked = document.querySelectorAll('.cal-scan-checkbox:checked');
            selectedIds = Array.from(checked).map(cb => parseInt(cb.value, 10));
        }

        const modalOverlay = document.getElementById('modal-overlay');
        const modalContent = document.getElementById('modal-content-area');
        if (!modalOverlay || !modalContent) return;

        let scopeDescription = '';
        if (selectedIds.length === 1) {
            scopeDescription = t('calendar.report.scope_one', { selected_ids: escapeHTML(selectedIds[0]) });
        } else if (selectedIds.length > 1) {
            scopeDescription = t('calendar.report.scope_many', { selected_ids_count: selectedIds.length });
        } else {
            scopeDescription = t('calendar.report.scope_all');
        }

        const modalTitle = t('calendar.report.export_report_scan_data');
        const modalSubtitle = t('calendar.report.select_desired_export_format');
        const closeText = t('calendar.report.cancel');

        modalContent.innerHTML = `
            <div class="us-p-24px us-minw-540px us-maxw-680px us-bg-bg-white us-c-fg-slate-900 us-r-10px us-sh-0-10px-25px-rgba-0-0-0-0_12">
                <div class="us-d-flex us-jc-space-between us-ai-center us-bb-1px-solid-ln-slate-200 us-pb-12px us-mb-16px">
                    <div>
                        <h3 class="us-m-0 us-fs-1_25rem us-c-fg-slate-900 us-fw-700">${modalTitle}</h3>
                        <span class="us-fs-0_8rem us-c-fg-sky-600 us-fw-600">${scopeDescription}</span>
                    </div>
                    <button class="btn btn-ghost btn-icon" type="button" data-on-click="closeCalendarModal">✕</button>
                </div>

                <p class="us-m-0-0-16px-0 us-fs-0_84rem us-c-fg-slate-600">${modalSubtitle}</p>

                <!-- Grid of 6 Export Formats: PDF, Word, TXT, CSV, Excel, JPEG -->
                <div class="us-d-grid us-gtc-repeat-2-1fr us-gap-12px us-mb-20px">
                    
                    <!-- 1. PDF -->
                    <button type="button" data-on-click="executeScanExport" data-args="${escapeHTML(JSON.stringify(['pdf', selectedIds]))}" class="btn btn-choice">
                        <div>
                            <strong class="us-d-block us-fs-0_92rem us-c-fg-red-800">${t('calendar.report.format_pdf')}</strong>
                            <span class="us-fs-0_76rem us-c-fg-slate-600">${t('calendar.report.print_ready_audit_report')}</span>
                        </div>
                    </button>

                    <!-- 2. Word (.doc) -->
                    <button type="button" data-on-click="executeScanExport" data-args="${escapeHTML(JSON.stringify(['word', selectedIds]))}" class="btn btn-choice">
                        <div>
                            <strong class="us-d-block us-fs-0_92rem us-c-fg-blue-800">${t('calendar.report.format_word')}</strong>
                            <span class="us-fs-0_76rem us-c-fg-slate-600">${t('calendar.report.formatted_microsoft_word_libreoffice')}</span>
                        </div>
                    </button>

                    <!-- 3. TXT -->
                    <button type="button" data-on-click="executeScanExport" data-args="${escapeHTML(JSON.stringify(['txt', selectedIds]))}" class="btn btn-choice">
                        <div>
                            <strong class="us-d-block us-fs-0_92rem us-c-fg-slate-700">${t('calendar.report.format_txt')}</strong>
                            <span class="us-fs-0_76rem us-c-fg-slate-600">${t('calendar.report.monospace_text_table_detailed')}</span>
                        </div>
                    </button>

                    <!-- 4. CSV -->
                    <button type="button" data-on-click="executeScanExport" data-args="${escapeHTML(JSON.stringify(['csv', selectedIds]))}" class="btn btn-choice">
                        <div>
                            <strong class="us-d-block us-fs-0_92rem us-c-fg-green-800">${t('calendar.report.format_csv')}</strong>
                            <span class="us-fs-0_76rem us-c-fg-slate-600">${t('calendar.report.standard_utf_8_csv')}</span>
                        </div>
                    </button>

                    <!-- 5. Excel (.xls) -->
                    <button type="button" data-on-click="executeScanExport" data-args="${escapeHTML(JSON.stringify(['excel', selectedIds]))}" class="btn btn-choice">
                        <div>
                            <strong class="us-d-block us-fs-0_92rem us-c-fg-emerald-800">${t('calendar.report.format_excel')}</strong>
                            <span class="us-fs-0_76rem us-c-fg-slate-600">${t('calendar.report.formatted_microsoft_excel_spreadsheet')}</span>
                        </div>
                    </button>

                    <!-- 6. JPEG (.jpeg) -->
                    <button type="button" data-on-click="executeScanExport" data-args="${escapeHTML(JSON.stringify(['jpeg', selectedIds]))}" class="btn btn-choice">
                        <div>
                            <strong class="us-d-block us-fs-0_92rem us-c-fg-purple-800">${t('calendar.report.format_jpeg')}</strong>
                            <span class="us-fs-0_76rem us-c-fg-slate-600">${t('calendar.report.high_resolution_rendered_visual')}</span>
                        </div>
                    </button>

                </div>

                <div class="us-d-flex us-jc-flex-end">
                    <button type="button" class="btn" data-on-click="closeCalendarModal">${closeText}</button>
                </div>
            </div>
        `;
        modalOverlay.style.display = 'flex';
    };

    // Core Export Execution Engine
    window.executeScanExport = async function(format, targetIds) {

        const nowTs = new Date().toISOString().replace('T', ' ').slice(0, 19);
        const dateStamp = new Date().toISOString().slice(0, 10);

        try {
            // 1. Fetch full scan reports data with devices snapshots
            let scanReports = [];
            if (targetIds && targetIds.length > 0) {
                for (const id of targetIds) {
                    try {
                        const data = await Omnia.api.get(`/api/calendar/results/${id}`, { orNull: true });
                        if (data && data.result) scanReports.push(data.result);
                    } catch (e) {
                        console.warn(`Could not load scan #${id}:`, e);
                    }
                }
            }

            // Fallback: If no specific scan selected or couldn't load, fetch all archive scans
            if (scanReports.length === 0) {
                const data = await Omnia.api.get('/api/calendar/results?limit=50', { orNull: true });
                if (data) {
                    const list = data.results || [];
                    for (const item of list.slice(0, 20)) {
                        try {
                            const { ok, data: detailData } = await Omnia.api.get(`/api/calendar/results/${item.id}`, { withStatus: true });
                            if (ok) {
                                if (detailData.result) scanReports.push(detailData.result);
                            } else {
                                scanReports.push(item);
                            }
                        } catch (e) {
                            scanReports.push(item);
                        }
                    }
                }
            }

            if (scanReports.length === 0) {
                Omnia.calendar.showNoticeModal(t('calendar.report.no_scan_reports_available'));
                return;
            }

            // Localize scan reports fields
            scanReports.forEach(r => {
                r.scan_title = getLocalizedScanTitle(r.scan_title);
                r.target = getLocalizedTarget(r.target);
                r.department = getLocalizedDepartment(r.department);
                r.status = getLocalizedStatus(r.status);
                r.execution_timestamp = r.execution_timestamp || nowTs;
            });

            const singleReport = scanReports.length === 1 ? scanReports[0] : null;
            const safeTitle = (singleReport ? singleReport.scan_title : 'archiv_scans').replace(/[^a-zA-Z0-9_-]/g, '_');

            // Dispatch to specific format generator
            if (format === 'pdf') {
                exportAsPdf(singleReport || scanReports[0], scanReports);
            } else if (format === 'word') {
                exportAsWord(singleReport || scanReports[0], scanReports, `omnia_scan_${safeTitle}_${dateStamp}.doc`);
            } else if (format === 'txt') {
                exportAsTxt(scanReports, `omnia_scan_${safeTitle}_${dateStamp}.txt`);
            } else if (format === 'csv') {
                exportAsCsv(scanReports, `omnia_scan_${safeTitle}_${dateStamp}.csv`);
            } else if (format === 'excel') {
                exportAsExcel(singleReport || scanReports[0], scanReports, `omnia_scan_${safeTitle}_${dateStamp}.xls`);
            } else if (format === 'jpeg') {
                exportAsJpeg(singleReport || scanReports[0], `omnia_scan_${safeTitle}_${dateStamp}.jpeg`);
            }

            window.closeCalendarModal();
            const msg = t('calendar.report.export_started_successfully', { to_upper_case: format.toUpperCase() });
            if (typeof window.showToast === 'function') window.showToast(msg, 'success');

        } catch (err) {
            console.error('Error executing scan export:', err);
            Omnia.calendar.showNoticeModal(t('calendar.report.export_failed'));
        }
    };

})(window);
