// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Calendar & Scan Scheduler: Results Archive & Diff Comparison
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    Omnia.calendar = Omnia.calendar || {};
    // used only in this module
    let _lastDiffData;
    'use strict';

    const { getLocalizedStatus, getLocalizedDepartment, getLocalizedTarget, getLocalizedScanTitle, escapeHTML } = Omnia.calendar;

    // ================= Requirement 5: Results Classification Archive (Light Theme) =================

    window.loadCalendarResults = async function() {
        const container = document.getElementById('calendar-results-table-container');
        if (!container) return;


        container.innerHTML = `<div class="us-ta-center us-p-40px us-c-fg-slate-500">${t('calendar.results.loading')}</div>`;

        try {
            const data = await Omnia.api.get('/api/calendar/results?limit=50').catch(Omnia.api.errorBody);
            const results = data.results || [];

            if (results.length === 0) {
                container.innerHTML = `
                    <div class="us-ta-center us-p-50px-20px us-c-fg-slate-500">
                        <h4 class="us-m-0 us-c-fg-slate-600 us-fs-1_05rem">${t('calendar.results.no_scan_results_archive')}</h4>
                        <p class="us-m-6px-0-0-0 us-fs-0_82rem">${t('calendar.results.scheduled_scans_will_classified')}</p>
                    </div>
                `;
                return;
            }

            let html = `
                <div class="us-ox-auto">
                    <table class="us-w-100pc us-border-collapse-collapse us-fs-0_82rem us-c-fg-slate-800 us-ta-left">
                        <thead>
                            <tr class="us-bg-bg-slate-50 us-bb-2px-solid-ln-slate-200 us-c-fg-slate-600 us-fs-0_76rem us-tt-uppercase">
                                <th class="us-p-10px-10px us-w-44px us-ta-center">
                                    <input type="checkbox" id="cal-select-all-results" data-on-change="handleSelectAllResults" data-args='["$el"]' class="us-cur-pointer" title="${t('calendar.results.select_all')}" />
                                </th>
                                <th class="us-p-10px-12px">${t('calendar.results.date_time')}</th>
                                <th class="us-p-10px-12px">${t('calendar.results.scan_title')}</th>
                                <th class="us-p-10px-12px">${t('calendar.results.type')}</th>
                                <th class="us-p-10px-12px">${t('calendar.results.target_scope')}</th>
                                <th class="us-p-10px-12px">${t('calendar.results.location_department')}</th>
                                <th class="us-p-10px-12px us-ta-center">${t('calendar.results.devices')}</th>
                                <th class="us-p-10px-12px us-ta-center">${t('calendar.results.email')}</th>
                                <th class="us-p-10px-12px us-ta-center">${t('calendar.results.status')}</th>
                                <th class="us-p-10px-12px us-ta-right">${t('calendar.results.actions')}</th>
                            </tr>
                        </thead>
                        <tbody>
            `;

            results.forEach(r => {
                const scanTypeBadge = r.scan_type === 'stampanti' 
                    ? `<span class="us-bg-bg-amber-100 us-c-fg-amber-700 us-b-1px-solid-ln-amber-200 us-p-2px-7px us-r-4px us-fw-600">${t('calendar.results.printers')}</span>`
                    : (r.scan_type === 'pc' 
                        ? `<span class="us-bg-bg-purple-100 us-c-fg-purple-700 us-b-1px-solid-ln-purple-200 us-p-2px-7px us-r-4px us-fw-600">${t('calendar.results.pc_term')}</span>`
                        : (r.scan_type === 'mirata'
                            ? `<span class="us-bg-bg-yellow-100 us-c-fg-yellow-800 us-b-1px-solid-ln-yellow-200 us-p-2px-7px us-r-4px us-fw-600">${t('calendar.results.targeted')}</span>`
                            : `<span class="us-bg-bg-sky-100 us-c-fg-sky-700 us-b-1px-solid-ln-sky-200 us-p-2px-7px us-r-4px us-fw-600">${t('calendar.results.global')}</span>`));

                const locText = (!r.location || r.location === 'Tutte')
                    ? (t('calendar.results.all_workplaces'))
                    : escapeHTML(r.location);

                const scanTitleText = getLocalizedScanTitle(r.scan_title);
                const targetText = getLocalizedTarget(r.target);
                const deptText = getLocalizedDepartment(r.department);

                const statusText = getLocalizedStatus(r.status);
                const stLower = (r.status || '').toLowerCase();
                const isSuccess = stLower.includes('completat') || stLower.includes('abgeschlossen') || stLower.includes('completed');
                const isFailed = stLower.includes('fallit') || stLower.includes('failed') || stLower.includes('fehlgeschlagen');

                const statusState = isSuccess ? ' is-ok' : (isFailed ? ' is-failed' : '');

                html += `
                    <tr class="us-bb-1px-solid-ln-slate-200 us-transition-background-0_15s" data-on-mouseover="calendarResultRowHoverIn" data-on-mouseout="calendarResultRowHoverOut">
                        <td class="us-p-10px-10px us-ta-center">
                            <input type="checkbox" class="cal-diff-checkbox cal-scan-checkbox us-cur-pointer" value="${escapeHTML(r.id)}" data-on-change="handleDiffCheckboxChange" data-args='["$el"]' title="${t('calendar.results.select_export_diff')}" />
                        </td>
                        <td class="us-p-10px-12px us-ff-font-mono us-c-fg-slate-600">${escapeHTML(r.execution_timestamp)}</td>
                        <td class="us-p-10px-12px us-fw-600 us-c-fg-slate-900">${escapeHTML(scanTitleText)}</td>
                        <td class="us-p-10px-12px">${scanTypeBadge}</td>
                        <td class="us-p-10px-12px us-ff-font-mono us-fs-0_78rem us-c-fg-slate-700">${escapeHTML(targetText)}</td>
                        <td class="us-p-10px-12px us-c-fg-slate-500">${locText} ${deptText ? `• ${escapeHTML(deptText)}` : ''}</td>
                        <td class="us-p-10px-12px us-ta-center">
                            <span class="us-fw-700 us-c-fg-green-800">${escapeHTML(String(r.total_devices))}</span>
                            ${r.new_devices > 0 ? `<span class="us-fs-0_72rem us-c-fg-amber-700 us-ml-4px">${t('calendar.results.new_count', { count: escapeHTML(r.new_devices) })}</span>` : ''}
                        </td>
                        <td class="us-p-10px-12px us-ta-center">
                            ${r.email_sent ? `<span title="${t('calendar.results.sent_to', { email: escapeHTML(r.email_recipient || 'Admin') })}" class="us-c-fg-green-800 us-fw-600">${t('calendar.results.sent')}</span>` : `<span class="us-c-fg-slate-400">—</span>`}
                        </td>
                        <td class="us-p-10px-12px us-ta-center">
                            <span class="cal-result-pill${statusState}">
                                ${escapeHTML(statusText)}
                            </span>
                        </td>
                        <td class="us-p-10px-12px us-ta-right us-ws-nowrap">
                            <button class="btn btn-sm" data-on-click="viewScanResultDetails" data-args="${escapeHTML(JSON.stringify([r.id]))}">
                                ${t('calendar.results.details')}
                            </button>
                            <button class="btn btn-sm" data-on-click="openMultiFormatExportModal" data-args="${escapeHTML(JSON.stringify([r.id]))}" title="${t('calendar.results.export')}">
                                ${t('calendar.view.export')}
                            </button>
                            <button class="btn btn-danger btn-sm" data-requires="management" data-on-click="deleteScanResultPrompt" data-args="${escapeHTML(JSON.stringify([r.id]))}">
                                ${t('calendar.results.delete')}
                            </button>
                        </td>
                    </tr>
                `;
            });

            html += `
                        </tbody>
                    </table>
                </div>
            `;
            container.innerHTML = html;
        } catch (err) {
            console.error('Error loading scan results archive:', err);
            container.innerHTML = `<div class="us-ta-center us-p-20px us-c-fg-red-600">${t('calendar.results.error_loading_scan_results')}</div>`;
        }
    };

    // Row hover highlight in the scan results table
    window.calendarResultRowHoverIn = function() {
        this.style.background = 'var(--bg-slate-50)';
    };
    window.calendarResultRowHoverOut = function() {
        this.style.background = 'var(--bg-white)';
    };

    // Master Select/Deselect all rows for bulk export
    window.handleSelectAllResults = function(masterEl) {
        const checkboxes = document.querySelectorAll('.cal-scan-checkbox');
        checkboxes.forEach(cb => {
            cb.checked = !!masterEl.checked;
        });
        window.handleDiffCheckboxChange(null);
    };

    // Handle selection of scans for Export and Diff Comparison
    window.handleDiffCheckboxChange = function(el) {

        const checked = document.querySelectorAll('.cal-diff-checkbox:checked');
        const count = checked.length;

        // Update Diff button state (exactly 2 required for diff)
        const btnDiff = document.getElementById('cal-btn-diff-compare');
        if (btnDiff) {
            if (count === 2) {
                btnDiff.disabled = false;
                btnDiff.classList.add('btn-primary');
                btnDiff.textContent = t('calendar.results.compare_2_scans');
            } else {
                btnDiff.disabled = true;
                btnDiff.classList.remove('btn-primary');
                btnDiff.textContent = t('calendar.results.compare_progress', { progress: count === 1 ? '1/2' : (count > 2 ? t('calendar.results.selected_short', { count }) : '0/2') });
            }
        }

        // Update unified top Export button badge with selection count
        const btnExport = document.getElementById('cal-btn-unified-export');
        if (btnExport) {
            btnExport.innerHTML = `<span>${t('calendar.view.export')}</span>${count > 0 ? ` <span class="us-bg-accent-soft us-c-accent-text us-p-1px-6px us-r-999px us-fs-0_72rem us-ml-2px">${count}</span>` : ''}`;
        }
    };

    // Open Diff Comparison Modal between two selected scans
    window.openDiffComparisonModal = async function() {

        const checked = Array.from(document.querySelectorAll('.cal-diff-checkbox:checked')).map(cb => parseInt(cb.value, 10));
        if (checked.length !== 2) {
            Omnia.calendar.showNoticeModal(
                t('calendar.results.select_exactly_2_scans')
            );
            return;
        }

        const modalOverlay = document.getElementById('modal-overlay');
        const modalContent = document.getElementById('modal-content-area');
        if (!modalOverlay || !modalContent) return;

        const loadingMsg = t('calendar.results.calculating_diff_between_scans', { checked: escapeHTML(checked[0]), checked_a: escapeHTML(checked[1]) });
        modalContent.innerHTML = `
            <div class="us-p-30px us-ta-center us-c-fg-slate-500 us-bg-bg-white us-r-8px">
                ${loadingMsg}
            </div>
        `;
        modalOverlay.style.display = 'flex';

        try {
            const { ok, data } = await Omnia.api.get(`/api/calendar/results/compare?id1=${checked[0]}&id2=${checked[1]}`, { withStatus: true });
            if (!ok) {
                Omnia.calendar.showNoticeModal(data.detail || (t('calendar.results.error_during_scan_comparison')));
                modalOverlay.style.display = 'none';
                return;
            }

            const s1 = data.scan1;
            const s2 = data.scan2;
            const diff = data.diff;
            _lastDiffData = diff;
            const counts = diff.counts || { new: 0, missing: 0, confirmed: 0 };

            const modalTitle = t('calendar.results.differential_scan_comparison');
            const modalSubtitle = t('calendar.results.hardware_analysis_between_two');
            const closeText = t('calendar.results.close');

            const refTitle = t('calendar.results.reference_scan_previous');
            const compTitle = t('calendar.results.comparison_scan_recent');
            const dateText = t('calendar.results.date');
            const devText = t('calendar.results.devices');

            const newCardTitle = t('calendar.results.newly_detected');
            const newCardSub = t('calendar.results.only_recent_scan');
            const missingCardTitle = t('calendar.results.missing_devices');
            const missingCardSub = t('calendar.results.offline_disconnected');
            const confirmedCardTitle = t('calendar.results.confirmed_active');
            const confirmedCardSub = t('calendar.results.present_both');

            const filterAllText = t('calendar.results.all');
            const filterNewText = t('calendar.results.tab_new');
            const filterMissingText = t('calendar.results.missing_offline');
            const filterConfirmedText = t('calendar.results.confirmed');

            const thDiff = t('calendar.results.diff_status');
            const thIp = t('calendar.report.col_ip');
            const thMac = t('calendar.report.col_mac');
            const thVendor = t('calendar.results.vendor_type');
            const thHostname = 'Hostname';

            modalContent.innerHTML = `
                <div class="us-p-24px us-minw-650px us-maxw-860px us-bg-bg-white us-c-fg-slate-900 us-r-8px">
                    <div class="us-d-flex us-jc-space-between us-ai-center us-bb-1px-solid-ln-slate-200 us-pb-12px us-mb-16px">
                        <div>
                            <h3 class="us-m-0 us-fs-1_25rem us-c-fg-slate-900 us-fw-700">${modalTitle}</h3>
                            <span class="us-fs-0_8rem us-c-fg-slate-500">${modalSubtitle}</span>
                        </div>
                        <button class="btn btn-ghost" type="button" data-on-click="closeCalendarModal">${closeText}</button>
                    </div>

                    <!-- Comparison Header: Scan 1 vs Scan 2 -->
                    <div class="us-d-grid us-gtc-1fr-1fr us-gap-14px us-mb-16px">
                        <div class="us-bg-bg-slate-50 us-b-1px-solid-ln-slate-300 us-r-6px us-p-10px-14px">
                            <div class="us-fs-0_72rem us-tt-uppercase us-c-fg-slate-500 us-fw-700">${refTitle}</div>
                            <div class="us-fw-700 us-c-fg-slate-900 us-fs-0_95rem us-mt-2px">${escapeHTML(s1.title)}</div>
                            <div class="us-fs-0_78rem us-c-fg-slate-600 us-mt-2px">${dateText}: ${escapeHTML(s1.timestamp)} • ${devText}: <strong>${escapeHTML(String(s1.total_devices))}</strong></div>
                        </div>
                        <div class="us-bg-bg-slate-50 us-b-1px-solid-ln-slate-300 us-r-6px us-p-10px-14px">
                            <div class="us-fs-0_72rem us-tt-uppercase us-c-fg-slate-500 us-fw-700">${compTitle}</div>
                            <div class="us-fw-700 us-c-fg-slate-900 us-fs-0_95rem us-mt-2px">${escapeHTML(s2.title)}</div>
                            <div class="us-fs-0_78rem us-c-fg-slate-600 us-mt-2px">${dateText}: ${escapeHTML(s2.timestamp)} • ${devText}: <strong>${escapeHTML(String(s2.total_devices))}</strong></div>
                        </div>
                    </div>

                    <!-- Differential Summary Cards -->
                    <div class="us-d-grid us-gtc-1fr-1fr-1fr us-gap-12px us-mb-18px">
                        <div class="us-bg-bg-green-50 us-b-1px-solid-ln-green-200 us-r-6px us-p-10px us-ta-center">
                            <div class="us-fs-0_75rem us-c-fg-green-800 us-fw-600">${newCardTitle}</div>
                            <div class="us-fs-1_4rem us-fw-800 us-c-fg-green-800">+${escapeHTML(String(counts.new))}</div>
                            <div class="us-fs-0_7rem us-c-fg-green-700">${newCardSub}</div>
                        </div>
                        <div class="us-bg-bg-red-50 us-b-1px-solid-ln-red-300 us-r-6px us-p-10px us-ta-center">
                            <div class="us-fs-0_75rem us-c-fg-red-800 us-fw-600">${missingCardTitle}</div>
                            <div class="us-fs-1_4rem us-fw-800 us-c-fg-red-600">-${escapeHTML(String(counts.missing))}</div>
                            <div class="us-fs-0_7rem us-c-fg-red-700">${missingCardSub}</div>
                        </div>
                        <div class="us-bg-bg-sky-50 us-b-1px-solid-ln-sky-200 us-r-6px us-p-10px us-ta-center">
                            <div class="us-fs-0_75rem us-c-fg-sky-700 us-fw-600">${confirmedCardTitle}</div>
                            <div class="us-fs-1_4rem us-fw-800 us-c-fg-sky-600">${escapeHTML(String(counts.confirmed))}</div>
                            <div class="us-fs-0_7rem us-c-fg-sky-600">${confirmedCardSub}</div>
                        </div>
                    </div>

                    <!-- Filter Buttons for Diff Table -->
                    <div class="us-d-flex us-gap-6px us-mb-12px">
                        <button class="btn btn-sm" data-on-click="filterDiffTable" data-args='["all"]' id="diff-filter-all" aria-pressed="true">
                            ${filterAllText} (${escapeHTML(String(counts.new + counts.missing + counts.confirmed))})
                        </button>
                        <button class="btn btn-sm" data-on-click="filterDiffTable" data-args='["new"]' id="diff-filter-new" aria-pressed="false">
                            ${filterNewText} (${escapeHTML(String(counts.new))})
                        </button>
                        <button class="btn btn-sm" data-on-click="filterDiffTable" data-args='["missing"]' id="diff-filter-missing" aria-pressed="false">
                            ${filterMissingText} (${escapeHTML(String(counts.missing))})
                        </button>
                        <button class="btn btn-sm" data-on-click="filterDiffTable" data-args='["confirmed"]' id="diff-filter-confirmed" aria-pressed="false">
                            ${filterConfirmedText} (${escapeHTML(String(counts.confirmed))})
                        </button>
                    </div>

                    <!-- Differential Devices Table -->
                    <div class="us-maxh-320px us-oy-auto us-b-1px-solid-ln-slate-300 us-r-6px us-bg-bg-white">
                        <table class="us-w-100pc us-border-collapse-collapse us-fs-0_78rem us-ta-left">
                            <thead>
                                <tr class="us-bg-bg-slate-100 us-bb-2px-solid-ln-slate-300 us-c-fg-slate-700 us-fs-0_74rem us-tt-uppercase">
                                    <th class="us-p-8px-10px">${thDiff}</th>
                                    <th class="us-p-8px-10px">${thIp}</th>
                                    <th class="us-p-8px-10px">${thMac}</th>
                                    <th class="us-p-8px-10px">${thVendor}</th>
                                    <th class="us-p-8px-10px">${thHostname}</th>
                                </tr>
                            </thead>
                            <tbody id="diff-table-body">
                                ${renderDiffRows(diff)}
                            </tbody>
                        </table>
                    </div>

                    <div class="us-d-flex us-jc-flex-end us-mt-16px">
                        <button class="btn btn-primary" data-on-click="closeCalendarModal">${closeText}</button>
                    </div>
                </div>
            `;
        } catch (err) {
            console.error('Error comparing scans:', err);
            Omnia.calendar.showNoticeModal(t('calendar.results.communication_error_during_comparison'));
            modalOverlay.style.display = 'none';
        }
    };

    function renderDiffRows(diff, filter = 'all') {

        const newBadge = t('calendar.results.badge_new');
        const missingBadge = t('calendar.results.badge_missing');
        const confirmedBadge = t('calendar.results.badge_confirmed');
        const emptyText = t('calendar.results.no_items_this_category');

        const rows = [];
        
        if (filter === 'all' || filter === 'new') {
            (diff.new_devices || []).forEach(d => {
                rows.push(`
                    <tr class="diff-row diff-row-new us-bb-1px-solid-ln-slate-200 us-bg-bg-green-50">
                        <td class="us-p-7px-10px"><span class="us-bg-bg-green-100 us-c-fg-green-800 us-b-1px-solid-ln-green-200 us-p-2px-6px us-r-3px us-fw-700 us-fs-0_72rem">${newBadge}</span></td>
                        <td class="us-p-7px-10px us-ff-font-mono us-fw-700 us-c-fg-green-800">${escapeHTML(d.ip_address || '-')}</td>
                        <td class="us-p-7px-10px us-ff-font-mono">${escapeHTML(d.mac || d.mac_address || '-')}</td>
                        <td class="us-p-7px-10px">${escapeHTML(d.vendor || d.suggested_type || '-')}</td>
                        <td class="us-p-7px-10px">${escapeHTML(d.hostname || '-')}</td>
                    </tr>
                `);
            });
        }

        if (filter === 'all' || filter === 'missing') {
            (diff.missing_devices || []).forEach(d => {
                rows.push(`
                    <tr class="diff-row diff-row-missing us-bb-1px-solid-ln-slate-200 us-bg-bg-red-50">
                        <td class="us-p-7px-10px"><span class="us-bg-bg-red-100 us-c-fg-red-800 us-b-1px-solid-ln-red-300 us-p-2px-6px us-r-3px us-fw-700 us-fs-0_72rem">${missingBadge}</span></td>
                        <td class="us-p-7px-10px us-ff-font-mono us-fw-700 us-c-fg-red-600">${escapeHTML(d.ip_address || '-')}</td>
                        <td class="us-p-7px-10px us-ff-font-mono">${escapeHTML(d.mac || d.mac_address || '-')}</td>
                        <td class="us-p-7px-10px">${escapeHTML(d.vendor || d.suggested_type || '-')}</td>
                        <td class="us-p-7px-10px">${escapeHTML(d.hostname || '-')}</td>
                    </tr>
                `);
            });
        }

        if (filter === 'all' || filter === 'confirmed') {
            (diff.confirmed_devices || []).forEach(d => {
                rows.push(`
                    <tr class="diff-row diff-row-confirmed us-bb-1px-solid-ln-slate-200 us-bg-bg-white">
                        <td class="us-p-7px-10px"><span class="us-bg-bg-slate-100 us-c-fg-slate-600 us-b-1px-solid-ln-slate-300 us-p-2px-6px us-r-3px us-fw-600 us-fs-0_72rem">${confirmedBadge}</span></td>
                        <td class="us-p-7px-10px us-ff-font-mono us-fw-600 us-c-fg-sky-600">${escapeHTML(d.ip_address || '-')}</td>
                        <td class="us-p-7px-10px us-ff-font-mono">${escapeHTML(d.mac || d.mac_address || '-')}</td>
                        <td class="us-p-7px-10px">${escapeHTML(d.vendor || d.suggested_type || '-')}</td>
                        <td class="us-p-7px-10px">${escapeHTML(d.hostname || '-')}</td>
                    </tr>
                `);
            });
        }

        if (rows.length === 0) {
            return `<tr><td colspan="5" class="us-ta-center us-p-20px us-c-fg-slate-500">${emptyText}</td></tr>`;
        }

        return rows.join('');
    }

    window.filterDiffTable = function(filter) {
        ['all', 'new', 'missing', 'confirmed'].forEach(f => {
            const btn = document.getElementById(`diff-filter-${f}`);
            if (btn) {
                btn.setAttribute('aria-pressed', f === filter ? 'true' : 'false');
            }
        });

        const tbody = document.getElementById('diff-table-body');
        if (!tbody || !_lastDiffData) return;
        tbody.innerHTML = renderDiffRows(_lastDiffData, filter);
    };

})(window);
