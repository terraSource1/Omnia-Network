// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Calendar & Scan Scheduler: TXT, CSV, Excel & JPEG Export Formats
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';
    Omnia.calendar = Omnia.calendar || {};

    const { escapeHTML } = Omnia.calendar;

    // Format 3: TXT Monospace Table Export
    function exportAsTxt(scanReports, filename) {
        let txt = '================================================================================\n';
        txt += t('calendar.export.report_title_detailed') + '\n';
        txt += '================================================================================\n';
        txt += `${t('calendar.export.generated_at', { date: new Date().toLocaleString() })}\n`;
        txt += `${t('calendar.export.scan_count')}: ${scanReports.length}\n`;
        txt += '================================================================================\n\n';

        scanReports.forEach((r) => {
            const devs = r.devices || [];
            txt += `--- SCAN #${r.id}: ${r.scan_title} ---\n`;
            txt += `${t('calendar.export.date_time').padEnd(21)}: ${r.execution_timestamp || '-'}\n`;
            txt += `${t('calendar.export.scan_type').padEnd(21)}: ${r.scan_type || 'global'}\n`;
            txt += `${t('calendar.export.target').padEnd(21)}: ${r.target || '-'}\n`;
            txt += `${t('calendar.export.location').padEnd(21)}: ${r.department || r.location || t('calendar.export.all_locations')}\n`;
            txt += `${t('calendar.export.devices_total').padEnd(21)}: ${t('calendar.export.devices_breakdown', { total: r.total_devices || devs.length, new: r.new_devices || 0, registered: r.registered_devices || 0 })}\n`;
            txt += `${t('calendar.export.status').padEnd(21)}: ${r.status || t('calendar.export.status_completed')} (${t('calendar.export.duration', { seconds: r.duration_seconds || 0 })})\n`;
            txt += '--------------------------------------------------------------------------------\n';
            txt += `${t('calendar.export.col_number').padEnd(3)} | ${t('calendar.export.date_time').padEnd(19)} | ${t('calendar.report.col_ip').padEnd(15)} | ${t('calendar.report.col_mac').padEnd(17)} | ${t('calendar.export.col_hostname').padEnd(20)} | ${t('calendar.report.vendor_device').padEnd(20)} | ${t('calendar.export.status')}\n`;
            txt += '--------------------------------------------------------------------------------\n';
            if (devs.length === 0) {
                txt += `    ${t('calendar.export.no_devices')}\n`;
            } else {
                devs.forEach((d, i) => {
                    const nr = String(i + 1).padEnd(3);
                    const dt = String(r.execution_timestamp || '').padEnd(19);
                    const ip = String(d.ip || d.ip_address || '-').padEnd(15);
                    const mac = String(d.mac || d.mac_address || '-').padEnd(17);
                    const host = String(d.hostname || '-').slice(0, 20).padEnd(20);
                    const vendor = String(d.vendor || d.suggested_type || '-').slice(0, 20).padEnd(20);
                    const st = d.is_registered ? t('calendar.report.registered') : t('calendar.report.new');
                    txt += `${nr} | ${dt} | ${ip} | ${mac} | ${host} | ${vendor} | ${st}\n`;
                });
            }
            txt += '--------------------------------------------------------------------------------\n\n';
        });

        txt += '================================================================================\n';
        txt += t('calendar.export.end_of_report') + '\n';
        txt += '================================================================================\n';

        const blob = new Blob([txt], { type: 'text/plain;charset=utf-8;' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
    }

    // Format 4: CSV Export with full timestamps
    function exportAsCsv(scanReports, filename) {
        let csv = '\uFEFF';
        csv += 'Scan_ID;Datum_Uhrzeit;Scan_Titel;Scan_Typ;Ziel_Bereich;Standort_Abteilung;Geraete_Gesamt;Geraete_Neu;Status;Dauer_Sekunden;Geraet_Nr;Geraet_IP;Geraet_MAC;Geraet_Hostname;Geraet_Hersteller;Geraet_Status;Erkennungszeitpunkt\n';

        scanReports.forEach(r => {
            const devs = r.devices || [];
            const baseRow = [
                csvCell(r.id),
                csvCell(r.execution_timestamp || ''),
                csvCell(r.scan_title || ''),
                csvCell(r.scan_type || ''),
                csvCell(r.target || ''),
                csvCell(r.department || r.location || ''),
                csvCell(r.total_devices || devs.length),
                csvCell(r.new_devices || 0),
                csvCell(r.status || ''),
                csvCell(r.duration_seconds || 0)
            ];

            if (devs.length === 0) {
                csv += baseRow.concat(['-', '-', '-', '-', '-', '-', csvCell(r.execution_timestamp || '')]).join(';') + '\n';
            } else {
                devs.forEach((d, idx) => {
                    const devRow = [
                        idx + 1,
                        csvCell(d.ip || d.ip_address || ''),
                        csvCell(d.mac || d.mac_address || ''),
                        csvCell(d.hostname || ''),
                        csvCell(d.vendor || d.suggested_type || ''),
                        csvCell(d.is_registered ? t('calendar.report.registered') : t('calendar.report.new')),
                        csvCell(r.execution_timestamp || '')
                    ];
                    csv += baseRow.concat(devRow).join(';') + '\n';
                });
            }
        });

        const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
    }

    // Format 5: Excel (.xls) Export
    function exportAsExcel(primaryReport, allReports, filename) {
        const reports = allReports && allReports.length > 0 ? allReports : [primaryReport];
        let tablesHtml = '';

        reports.forEach(scanReport => {
            const devs = scanReport.devices || [];
            tablesHtml += `
                <h3>${escapeHTML(t('calendar.export.report_title_audit'))}</h3>
                <p><strong>${escapeHTML(t('calendar.export.scan_title'))}:</strong> ${escapeHTML(scanReport.scan_title)} | <strong>${escapeHTML(t('calendar.export.date_time'))}:</strong> ${escapeHTML(scanReport.execution_timestamp)}</p>
                <p><strong>${escapeHTML(t('calendar.export.target'))}:</strong> ${escapeHTML(scanReport.target || '-')} | <strong>${escapeHTML(t('calendar.export.location_short'))}:</strong> ${escapeHTML(scanReport.department || scanReport.location || t('calendar.export.all_locations'))}</p>
                <table border="1">
                    <thead>
                        <tr>
                            <th>#</th>
                            <th>${escapeHTML(t('calendar.export.date_time'))}</th>
                            <th>${escapeHTML(t('calendar.report.col_ip'))}</th>
                            <th>${escapeHTML(t('calendar.report.col_mac'))}</th>
                            <th>${escapeHTML(t('calendar.export.col_hostname'))}</th>
                            <th>${escapeHTML(t('calendar.report.vendor_device'))}</th>
                            <th>${escapeHTML(t('calendar.export.status'))}</th>
                        </tr>
                    </thead>
                    <tbody>
                        ${devs.length === 0 ? `
                            <tr><td colspan="7">${escapeHTML(t('calendar.export.no_devices'))}</td></tr>
                        ` : devs.map((d, i) => `
                            <tr>
                                <td>${i + 1}</td>
                                <td>${escapeHTML(scanReport.execution_timestamp)}</td>
                                <td>${escapeHTML(d.ip || d.ip_address || '-')}</td>
                                <td>${escapeHTML(d.mac || d.mac_address || '-')}</td>
                                <td>${escapeHTML(d.hostname || '-')}</td>
                                <td>${escapeHTML(d.vendor || d.suggested_type || '-')}</td>
                                <td>${escapeHTML(d.is_registered ? t('calendar.report.registered') : t('calendar.report.new'))}</td>
                            </tr>
                        `).join('')}
                    </tbody>
                </table>
                <br/><br/>
            `;
        });

        const fullExcelHtml = `
            <html xmlns:o="urn:schemas-microsoft-com:office:office" xmlns:x="urn:schemas-microsoft-com:office:excel" xmlns="http://www.w3.org/TR/REC-html40">
            <head>
                <meta charset="utf-8">
                <style>
                    th { background-color: #0284c7; color: #ffffff; font-weight: bold; border: 1px solid #cbd5e1; padding: 6px 10px; }
                    td { border: 1px solid #e2e8f0; padding: 5px 8px; font-size: 10pt; }
                </style>
            </head>
            <body>
                ${tablesHtml}
            </body>
            </html>
        `;

        const blob = new Blob([fullExcelHtml], { type: 'application/vnd.ms-excel;charset=utf-8;' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
    }

    // Format 6: JPEG (.jpeg) Canvas Graphic Export
    function exportAsJpeg(scanReport, filename) {
        const devs = scanReport.devices || [];
        const canvas = document.createElement('canvas');
        const width = 1100;
        const rowHeight = 32;
        const headerHeight = 210;
        const footerHeight = 60;
        const tableHeaderHeight = 36;
        const height = Math.min(3600, headerHeight + tableHeaderHeight + (Math.max(1, devs.length) * rowHeight) + footerHeight);

        canvas.width = width;
        canvas.height = height;
        const ctx = canvas.getContext('2d');

        // Background
        ctx.fillStyle = '#ffffff';
        ctx.fillRect(0, 0, width, height);

        // Top banner
        ctx.fillStyle = '#0f172a';
        ctx.fillRect(0, 0, width, 85);

        // Header Title
        ctx.fillStyle = '#ffffff';
        ctx.font = 'bold 22px -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif';
        ctx.fillText('OMNIA NETWORK • SCAN AUDIT REPORT', 24, 40);

        ctx.fillStyle = '#38bdf8';
        ctx.font = '13px monospace';
        ctx.fillText(`${t('calendar.export.date_time')}: ${scanReport.execution_timestamp || new Date().toISOString()}`, 24, 68);

        // Metadata Card
        ctx.fillStyle = '#f8fafc';
        ctx.fillRect(20, 100, width - 40, 95);
        ctx.strokeStyle = '#cbd5e1';
        ctx.lineWidth = 1;
        ctx.strokeRect(20, 100, width - 40, 95);

        ctx.fillStyle = '#0f172a';
        ctx.font = 'bold 15px sans-serif';
        ctx.fillText(scanReport.scan_title || 'Scan Report', 35, 128);

        ctx.fillStyle = '#475569';
        ctx.font = '13px sans-serif';
        ctx.fillText(`${t('calendar.export.type')}: ${scanReport.scan_type || 'global'}   |   ${t('calendar.export.target_short')}: ${scanReport.target || '-'}   |   ${t('calendar.export.location_short')}: ${scanReport.department || scanReport.location || t('calendar.export.all_locations')}`, 35, 154);
        ctx.fillText(`${t('calendar.export.devices_total')}: ${t('calendar.export.devices_breakdown', { total: scanReport.total_devices || devs.length, new: scanReport.new_devices || 0, registered: scanReport.registered_devices || 0 })}   |   ${t('calendar.export.status')}: ${scanReport.status || t('calendar.export.status_completed')}`, 35, 178);

        // Table Header
        const tableTop = headerHeight;
        ctx.fillStyle = '#0284c7';
        ctx.fillRect(20, tableTop, width - 40, tableHeaderHeight);

        ctx.fillStyle = '#ffffff';
        ctx.font = 'bold 12px sans-serif';
        ctx.fillText('#', 32, tableTop + 23);
        ctx.fillText(t('calendar.report.col_ip'), 70, tableTop + 23);
        ctx.fillText(t('calendar.report.col_mac'), 220, tableTop + 23);
        ctx.fillText(t('calendar.export.col_hostname'), 400, tableTop + 23);
        ctx.fillText(t('calendar.report.vendor_device'), 580, tableTop + 23);
        ctx.fillText(t('calendar.export.status'), 790, tableTop + 23);
        ctx.fillText(t('calendar.export.date_time'), 910, tableTop + 23);

        // Device Rows
        ctx.font = '12px monospace';
        if (devs.length === 0) {
            ctx.fillStyle = '#94a3b8';
            ctx.fillText(t('calendar.export.no_devices'), 40, tableTop + tableHeaderHeight + 22);
        } else {
            devs.slice(0, 90).forEach((d, idx) => {
                const y = tableTop + tableHeaderHeight + (idx * rowHeight);
                ctx.fillStyle = idx % 2 === 0 ? '#ffffff' : '#f8fafc';
                ctx.fillRect(20, y, width - 40, rowHeight);
                ctx.strokeStyle = '#e2e8f0';
                ctx.strokeRect(20, y, width - 40, rowHeight);

                ctx.fillStyle = '#64748b';
                ctx.fillText(String(idx + 1), 32, y + 20);

                ctx.fillStyle = '#0284c7';
                ctx.fillText(d.ip || d.ip_address || '-', 70, y + 20);

                ctx.fillStyle = '#334155';
                ctx.fillText(d.mac || d.mac_address || '-', 220, y + 20);
                ctx.fillText((d.hostname || '-').slice(0, 20), 400, y + 20);
                ctx.fillText((d.vendor || d.suggested_type || '-').slice(0, 22), 580, y + 20);

                const isReg = d.is_registered;
                ctx.fillStyle = isReg ? '#166534' : '#b45309';
                ctx.fillText(isReg ? t('calendar.report.registered') : t('calendar.report.new'), 790, y + 20);

                ctx.fillStyle = '#475569';
                ctx.fillText(scanReport.execution_timestamp || new Date().toISOString().slice(0, 19), 910, y + 20);
            });
        }

        // Footer
        const footerY = height - 25;
        ctx.fillStyle = '#94a3b8';
        ctx.font = '11px sans-serif';
        ctx.fillText(`Omnia Network Enterprise System • ${t('calendar.export.detailed_audit_report')} • ${t('calendar.export.generated_at', { date: new Date().toLocaleString() })}`, 24, footerY);

        // Download JPEG Blob
        canvas.toBlob((blob) => {
            if (!blob) return;
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = filename;
            document.body.appendChild(a);
            a.click();
            document.body.removeChild(a);
            URL.revokeObjectURL(url);
        }, 'image/jpeg', 0.95);
    }

    // Shared with the other calendar_scheduler_*.js modules
    Object.assign(Omnia.calendar, { exportAsTxt, exportAsCsv, exportAsExcel, exportAsJpeg });

})(window);
