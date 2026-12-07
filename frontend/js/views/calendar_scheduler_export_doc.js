// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Calendar & Scan Scheduler: PDF & Word Export Formats
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';
    Omnia.calendar = Omnia.calendar || {};

    const { escapeHTML } = Omnia.calendar;

    // Format 1: PDF Export via Clean Print Layout
    function exportAsPdf(primaryReport, allReports) {
        const printWin = window.open('', '_blank');
        if (!printWin) {
            window.showAlertDialog({ message: t('calendar.export.allow_popups'), variant: 'warning' });
            return;
        }

        const reports = allReports && allReports.length > 1 ? allReports : [primaryReport];
        const nowFormatted = new Date().toLocaleString();

        let sectionsHtml = '';
        reports.forEach((scanReport, sIdx) => {
            const devs = scanReport.devices || [];
            sectionsHtml += `
                <div class="scan-section${sIdx > 0 ? ' is-next-page' : ''}">
                    <div class="header-bar">
                        <div>
                            <h1 class="title">OMNIA NETWORK</h1>
                            <div class="scan-subtitle">${escapeHTML(scanReport.scan_title)}</div>
                        </div>
                        <div class="header-side">
                            <span class="badge">${escapeHTML(scanReport.scan_type || 'Global')}</span>
                            <div class="header-date">${escapeHTML(t('calendar.export.date_time'))}: <strong>${escapeHTML(scanReport.execution_timestamp)}</strong></div>
                        </div>
                    </div>

                    <table class="meta-table">
                        <tr>
                            <td><strong>${escapeHTML(t('calendar.export.target'))}:</strong> ${escapeHTML(scanReport.target || '-')}</td>
                            <td><strong>${escapeHTML(t('calendar.export.location'))}:</strong> ${escapeHTML(scanReport.department || scanReport.location || t('calendar.export.all_locations'))}</td>
                        </tr>
                        <tr>
                            <td><strong>${escapeHTML(t('calendar.export.devices_total'))}:</strong> ${escapeHTML(t('calendar.export.devices_breakdown', { total: scanReport.total_devices || devs.length, new: scanReport.new_devices || 0, registered: scanReport.registered_devices || 0 }))}</td>
                            <td><strong>${escapeHTML(t('calendar.export.status'))}:</strong> ${escapeHTML(scanReport.status || t('calendar.export.status_completed'))} (${escapeHTML(t('calendar.export.duration', { seconds: scanReport.duration_seconds || 0 }))})</td>
                        </tr>
                    </table>

                    <h3 class="nodes-title">${escapeHTML(t('calendar.export.detected_nodes_title', { count: devs.length }))}</h3>
                    <table class="devices-table">
                        <thead>
                            <tr>
                                <th class="col-index">#</th>
                                <th>${escapeHTML(t('calendar.report.col_ip'))}</th>
                                <th>${escapeHTML(t('calendar.report.col_mac'))}</th>
                                <th>${escapeHTML(t('calendar.export.col_hostname'))}</th>
                                <th>${escapeHTML(t('calendar.report.vendor_device'))}</th>
                                <th class="col-center">${escapeHTML(t('calendar.export.status'))}</th>
                                <th>${escapeHTML(t('calendar.export.date_time'))}</th>
                            </tr>
                        </thead>
                        <tbody>
                            ${devs.length === 0 ? `
                                <tr><td colspan="7" class="no-devices">${escapeHTML(t('calendar.export.no_devices'))}</td></tr>
                            ` : devs.map((d, i) => `
                                <tr>
                                    <td>${i + 1}</td>
                                    <td class="cell-ip">${escapeHTML(d.ip || d.ip_address || '-')}</td>
                                    <td class="cell-mono">${escapeHTML(d.mac || d.mac_address || '-')}</td>
                                    <td>${escapeHTML(d.hostname || '-')}</td>
                                    <td>${escapeHTML(d.vendor || d.suggested_type || '-')}</td>
                                    <td class="col-center">${d.is_registered ? `<span class="state-registered">${escapeHTML(t('calendar.report.registered'))}</span>` : `<span class="state-new">${escapeHTML(t('calendar.report.new'))}</span>`}</td>
                                    <td class="cell-mono cell-time">${escapeHTML(scanReport.execution_timestamp)}</td>
                                </tr>
                            `).join('')}
                        </tbody>
                    </table>
                </div>
            `;
        });

        const html = `
            <!DOCTYPE html>
            <html>
            <head>
                <title>Omnia Network - Scan Export</title>
                <meta charset="utf-8">
                <link rel="stylesheet" href="${window.location.origin}/css/print_calendar_export.css">
            </head>
            <body>
                ${sectionsHtml}
                <div class="footer">
                    Omnia Network Enterprise System Audit • ${escapeHTML(t('calendar.export.generated_at', { date: nowFormatted }))}
                </div>
            </body>
            </html>
        `;
        printWin.document.open();
        printWin.document.write(html);
        // Print from here once the stylesheet and its fonts are in: the window inherits the CSP, an inline script would not run
        printWin.addEventListener('load', () => printWin.document.fonts.ready.then(() => printWin.print()));
        printWin.document.close();
    }

    // Format 2: Word (.doc) Export
    function exportAsWord(primaryReport, allReports, filename) {
        const reports = allReports && allReports.length > 0 ? allReports : [primaryReport];
        let contentHtml = '';

        reports.forEach((scanReport, sIdx) => {
            const devs = scanReport.devices || [];
            contentHtml += `
                <div${sIdx > 0 ? ' class="next-page"' : ''}>
                    <h1>${escapeHTML(t('calendar.export.report_title_audit'))}</h1>
                    <div class="meta-box">
                        <p><strong>${escapeHTML(t('calendar.export.scan_title'))}:</strong> ${escapeHTML(scanReport.scan_title)}</p>
                        <p><strong>${escapeHTML(t('calendar.export.date_time'))}:</strong> ${escapeHTML(scanReport.execution_timestamp)}</p>
                        <p><strong>${escapeHTML(t('calendar.export.target'))}:</strong> ${escapeHTML(scanReport.target || '-')}</p>
                        <p><strong>${escapeHTML(t('calendar.export.location'))}:</strong> ${escapeHTML(scanReport.department || scanReport.location || t('calendar.export.all_locations'))}</p>
                        <p><strong>${escapeHTML(t('calendar.export.devices_detected'))}:</strong> ${escapeHTML(t('calendar.export.devices_breakdown', { total: scanReport.total_devices || devs.length, new: scanReport.new_devices || 0, registered: scanReport.registered_devices || 0 }))}</p>
                        <p><strong>${escapeHTML(t('calendar.export.status'))}:</strong> ${escapeHTML(scanReport.status || t('calendar.export.status_completed'))} (${escapeHTML(t('calendar.export.duration', { seconds: scanReport.duration_seconds || 0 }))})</p>
                    </div>
                    <h2>${escapeHTML(t('calendar.export.detected_nodes_title', { count: devs.length }))}</h2>
                    <table border="1">
                        <thead>
                            <tr class="head-row">
                                <th>#</th>
                                <th>${escapeHTML(t('calendar.report.col_ip'))}</th>
                                <th>${escapeHTML(t('calendar.report.col_mac'))}</th>
                                <th>${escapeHTML(t('calendar.export.col_hostname'))}</th>
                                <th>${escapeHTML(t('calendar.report.vendor_device'))}</th>
                                <th>${escapeHTML(t('calendar.export.status'))}</th>
                                <th>${escapeHTML(t('calendar.export.date_time'))}</th>
                            </tr>
                        </thead>
                        <tbody>
                            ${devs.length === 0 ? `
                                <tr><td colspan="7" class="center">${escapeHTML(t('calendar.export.no_devices'))}</td></tr>
                            ` : devs.map((d, i) => `
                                <tr>
                                    <td>${i + 1}</td>
                                    <td>${escapeHTML(d.ip || d.ip_address || '-')}</td>
                                    <td>${escapeHTML(d.mac || d.mac_address || '-')}</td>
                                    <td>${escapeHTML(d.hostname || '-')}</td>
                                    <td>${escapeHTML(d.vendor || d.suggested_type || '-')}</td>
                                    <td>${escapeHTML(d.is_registered ? t('calendar.report.registered') : t('calendar.report.new'))}</td>
                                    <td>${escapeHTML(scanReport.execution_timestamp)}</td>
                                </tr>
                            `).join('')}
                        </tbody>
                    </table>
                </div>
            `;
        });

        const fullWordHtml = `
            <html xmlns:o="urn:schemas-microsoft-com:office:office" xmlns:w="urn:schemas-microsoft-com:office:word" xmlns="http://www.w3.org/TR/REC-html40">
            <head>
                <meta charset="utf-8">
                <style>
                    body { font-family: Calibri, Arial, sans-serif; font-size: 11pt; color: #1e293b; padding: 20px; }
                    h1 { color: #0284c7; font-size: 20pt; border-bottom: 2px solid #0284c7; padding-bottom: 6px; }
                    h2 { color: #0f172a; font-size: 13pt; margin-top: 16px; }
                    table { width: 100%; border-collapse: collapse; margin-top: 10px; }
                    th { background-color: #0284c7; color: #ffffff; padding: 6px 10px; font-weight: bold; border: 1px solid #cbd5e1; text-align: left; }
                    td { padding: 6px 10px; border: 1px solid #e2e8f0; font-size: 10pt; }
                    .next-page { page-break-before: always; margin-top: 30px; }
                    .meta-box { background: #f8fafc; border: 1px solid #cbd5e1; padding: 12px; margin-bottom: 16px; }
                    .head-row { background: #0284c7; color: #ffffff; }
                    .center { text-align: center; }
                    .doc-footer { font-size: 8.5pt; color: #64748b; margin-top: 30px; }
                </style>
            </head>
            <body>
                ${contentHtml}
                <p class="doc-footer">${escapeHTML(t('calendar.export.exported_at', { date: new Date().toLocaleString() }))} • Omnia Network Enterprise</p>
            </body>
            </html>
        `;

        const blob = new Blob([fullWordHtml], { type: 'application/msword;charset=utf-8;' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
    }

    // Shared with the other calendar_scheduler_*.js modules
    Object.assign(Omnia.calendar, { exportAsPdf, exportAsWord });

})(window);
