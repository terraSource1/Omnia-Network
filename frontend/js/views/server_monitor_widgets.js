// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Server Monitor: Gauges, Charts, Counters & Status Bar
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function () {
    'use strict';

    // Helper to format bytes/MB: a size the server did not send is a dash, not "0 MB"
    function formatMB(mb) {
        if (mb == null || mb === '' || isNaN(mb)) return '—';
        if (mb >= 1024) {
            return (mb / 1024).toFixed(2) + ' GB';
        }
        return Number(mb).toFixed(1) + ' MB';
    }

    // High precision SVG Circular Gauge Generator (Classic Tachometer Open Arc)
    function renderSvgGauge(percentage, valueLabel, subLabel, minVal, avgVal, maxVal, unit = '%', isMemoryFree = false) {
        const pct = Math.max(0, Math.min(100, percentage || 0));
        // Classical instrument tachometer: 220 degree arc from bottom-left (160°) to bottom-right (380°/20°)
        // Top semi-circle is filled, bottom open space contains the metric and needle pivot
        const radius = 54;
        const cx = 95;
        const cy = 68;
        const startAngle = 160;
        const totalAngle = 220;
        const currentAngle = startAngle + (totalAngle * (pct / 100));

        const polarToCartesian = (centerX, centerY, r, angleInDegrees) => {
            const angleInRadians = (angleInDegrees - 90) * Math.PI / 180.0;
            return {
                x: centerX + (r * Math.cos(angleInRadians)),
                y: centerY + (r * Math.sin(angleInRadians))
            };
        };

        const describeArc = (x, y, r, startAng, endAng) => {
            const start = polarToCartesian(x, y, r, endAng);
            const end = polarToCartesian(x, y, r, startAng);
            const largeArcFlag = endAng - startAng <= 180 ? '0' : '1';
            return [
                'M', start.x, start.y,
                'A', r, r, 0, largeArcFlag, 0, end.x, end.y
            ].join(' ');
        };

        const trackPath = describeArc(cx, cy, radius, startAngle, startAngle + totalAngle);
        const fillPath = pct > 0 ? describeArc(cx, cy, radius, startAngle, currentAngle) : '';

        // Color ramp
        let gaugeTone;
        if (!isMemoryFree) {
            if (pct >= 85) gaugeTone = 'is-bad';
            else if (pct >= 70) gaugeTone = 'is-warn';
            else gaugeTone = 'is-ok';
        } else {
            if (pct <= 15) gaugeTone = 'is-bad';
            else if (pct <= 30) gaugeTone = 'is-warn';
            else gaugeTone = 'is-ok';
        }

        // Needle coordinates
        const needleEnd = polarToCartesian(cx, cy, radius - 6, currentAngle);
        const safeGradId = 'gaugeGrad-' + Math.abs(subLabel.split('').reduce((a,b)=>{a=((a<<5)-a)+b.charCodeAt(0);return a&a},0));

        const lblMin = t('server_metric_min');
        const lblAvg = t('server_metric_avg');
        const lblMax = t('server_metric_max');

        return `
            <div class="sysgauge-gauge-box us-d-flex us-fd-column us-ai-center us-jc-space-between us-p-12px us-bg-bg-card us-b-1px-solid-border-color us-r-8px us-sh-0-1px-3px-rgba-0-0-0-0_04 us-minw-220px us-f-1">
                <div class="us-fs-0_78rem us-fw-700 us-c-text-secondary us-tt-uppercase us-ls-0_5px-5db9ed us-ta-center us-mb-4px">
                    ${subLabel}
                </div>
                <svg width="190" height="135" viewBox="0 0 190 135" class="us-o-visible">
                    <defs>
                        <linearGradient id="${safeGradId}" x1="0%" y1="0%" x2="100%" y2="100%">
                            <stop offset="0%" class="srv-gauge-stop ${gaugeTone}" stop-opacity="0.85"/>
                            <stop offset="100%" class="srv-gauge-stop ${gaugeTone}" stop-opacity="1"/>
                        </linearGradient>
                    </defs>
                    <!-- Background Track -->
                    <path d="${trackPath}" fill="none" class="srv-gauge-track" stroke-width="11" stroke-linecap="round" />
                    <!-- Filled Active Arc (Contagiri) -->
                    ${fillPath ? `<path d="${fillPath}" fill="none" stroke="url(#${safeGradId})" stroke-width="11" stroke-linecap="round" />` : ''}
                    
                    <!-- Pivot -->
                    <circle cx="${cx}" cy="${cy}" r="5.5" class="srv-gauge-pivot" />
                    <!-- Needle -->
                    <line x1="${cx}" y1="${cy}" x2="${needleEnd.x}" y2="${needleEnd.y}" class="srv-gauge-needle" stroke-width="2.5" stroke-linecap="round" />
                    
                    <!-- Center Metric Value: elevated inside the upper circle, completely clear of bottom arch tips -->
                    <text x="${cx}" y="${cy + 24}" text-anchor="middle" font-size="17" font-weight="800" class="srv-gauge-value">
                        ${escapeHTML(valueLabel)}
                    </text>
                    <text x="${cx}" y="${cy + 37}" text-anchor="middle" font-size="10" font-weight="600" class="srv-gauge-unit">
                        ${unit}
                    </text>
                </svg>
                <div class="us-d-flex us-gap-8px us-fs-0_74rem us-c-text-secondary us-mt-10px us-pt-6px us-bt-1px-solid-border-color us-w-100pc us-jc-center us-fw-600">
                    <span>${lblMin} <strong class="us-c-text-primary">${escapeHTML(minVal)}</strong></span>
                    <span>•</span>
                    <span>${lblAvg} <strong class="us-c-text-primary">${escapeHTML(avgVal)}</strong></span>
                    <span>•</span>
                    <span>${lblMax} <strong class="us-c-text-primary">${escapeHTML(maxVal)}</strong></span>
                </div>
            </div>
        `;
    }

    // High precision SVG Dynamic Line Chart for CPU Usage - Last 2 Minutes
    function renderCpuChart(history, stats) {
        const points = history || [];
        const width = 580;
        const height = 150;
        const padX = 35;
        const padY = 20;
        const chartW = width - padX - 15;
        const chartH = height - padY * 2;

        let pathD = '';
        let areaD = '';

        if (points.length > 1) {
            const stepX = chartW / Math.max(1, points.length - 1);
            const coords = points.map((p, idx) => {
                const x = padX + (idx * stepX);
                const val = Math.max(0, Math.min(100, p.cpu || 0));
                const y = (padY + chartH) - (val / 100 * chartH);
                return { x, y };
            });

            pathD = coords.reduce((acc, pt, i) => i === 0 ? `M ${pt.x} ${pt.y}` : `${acc} L ${pt.x} ${pt.y}`, '');
            areaD = `${pathD} L ${coords[coords.length - 1].x} ${padY + chartH} L ${coords[0].x} ${padY + chartH} Z`;
        }

        // a statistic the server did not send is a dash, not 0 %
        const pct = v => (v != null && v !== '' && Number.isFinite(Number(v)) ? v + '%' : '—');
        const curr = pct(stats?.current);
        const minVal = pct(stats?.min);
        const avgVal = pct(stats?.avg);
        const maxVal = pct(stats?.max);

        const titleText = t('server_cpu_usage_2min');
        const lblCurr = t('server_metric_current');
        const lblMin = t('server_metric_min');
        const lblAvg = t('server_metric_avg');
        const lblMax = t('server_metric_max');

        return `
            <div class="sysgauge-chart-card us-f-2 us-minw-320px us-bg-bg-card us-b-1px-solid-border-color us-r-8px us-p-12px us-sh-0-1px-3px-rgba-0-0-0-0_04">
                <div class="us-d-flex us-jc-space-between us-ai-center us-bb-1px-solid-border-color us-pb-8px us-mb-8px">
                    <div class="us-fs-0_82rem us-fw-700 us-c-text-secondary us-tt-uppercase us-ls-0_5px-5db9ed">
                        ${titleText}
                    </div>
                    <div class="us-fs-0_78rem us-fw-600 us-c-text-secondary us-d-flex us-gap-8px">
                        <span>${lblCurr} <strong class="us-c-fg-blue-600">${escapeHTML(curr)}</strong></span>
                        <span>${lblMin} <strong class="us-c-text-primary">${escapeHTML(minVal)}</strong></span>
                        <span>${lblAvg} <strong class="us-c-text-primary">${escapeHTML(avgVal)}</strong></span>
                        <span>${lblMax} <strong class="us-c-fg-red-600">${escapeHTML(maxVal)}</strong></span>
                    </div>
                </div>
                <div class="us-w-100pc us-o-hidden">
                    <svg width="100%" height="${height}" viewBox="0 0 ${width} ${height}" preserveAspectRatio="none">
                        <defs>
                            <linearGradient id="cpuAreaGrad" x1="0" y1="0" x2="0" y2="1">
                                <stop offset="0%" class="srv-chart-area-stop" stop-opacity="0.35"/>
                                <stop offset="100%" class="srv-chart-area-stop" stop-opacity="0.02"/>
                            </linearGradient>
                        </defs>
                        <!-- Grid lines -->
                        <line x1="${padX}" y1="${padY}" x2="${width - 15}" y2="${padY}" class="srv-chart-grid" stroke-dasharray="3,3" />
                        <text x="${padX - 8}" y="${padY + 4}" text-anchor="end" font-size="10" class="srv-chart-label">100%</text>
                        
                        <line x1="${padX}" y1="${padY + chartH * 0.5}" x2="${width - 15}" y2="${padY + chartH * 0.5}" class="srv-chart-grid" stroke-dasharray="3,3" />
                        <text x="${padX - 8}" y="${padY + chartH * 0.5 + 4}" text-anchor="end" font-size="10" class="srv-chart-label">50%</text>
                        
                        <line x1="${padX}" y1="${padY + chartH}" x2="${width - 15}" y2="${padY + chartH}" class="srv-chart-axis" />
                        <text x="${padX - 8}" y="${padY + chartH + 4}" text-anchor="end" font-size="10" class="srv-chart-label">0%</text>

                        <!-- Chart Path and Area -->
                        ${areaD ? `<path d="${areaD}" fill="url(#cpuAreaGrad)" />` : ''}
                        ${pathD ? `<path d="${pathD}" fill="none" class="srv-chart-line" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" />` : ''}
                    </svg>
                </div>
            </div>
        `;
    }

    // Counter Card Generator (SysGauge 9 Metrics Cards: Areas 5 - 13)
    function renderCounterCard(title, statObj, unit = '', isDangerHigh = false) {
        // a statistic the server did not send (e.g. disk I/O of a remote agent) shows dashes, not zeros
        const raw = statObj?.current;
        const known = raw !== null && raw !== undefined && raw !== '' && Number.isFinite(Number(raw));
        const dash = v => (known && v != null ? v : '—');
        const minVal = dash(statObj?.min);
        const avgVal = dash(statObj?.avg);
        const maxVal = dash(statObj?.max);

        let displayVal;
        if (!known) {
            displayVal = '—';
        } else if (unit === 'MB/s') {
            displayVal = Number(raw).toFixed(2);
        } else if (unit === 'MB' || unit === 'GB' || unit === '%') {
            displayVal = Number(raw).toFixed(1);
        } else {
            displayVal = Math.round(Number(raw));
        }

        const lblMin = t('server_metric_min');
        const lblAvg = t('server_metric_avg');
        const lblMax = t('server_metric_max');

        return `
            <div class="sysgauge-counter-card us-bg-bg-card us-b-1px-solid-border-color us-r-6px us-p-10px-14px us-sh-0-1px-2px-rgba-0-0-0-0_03 us-d-flex us-fd-column us-jc-space-between">
                <div class="us-fs-0_74rem us-fw-700 us-c-text-secondary us-tt-uppercase us-ls-0_4px">
                    ${title}
                </div>
                <div class="us-fs-1_45rem us-fw-800 us-c-text-primary us-m-6px-0-4px-0">
                    ${displayVal} <span class="us-fs-0_8rem us-fw-600 us-c-text-secondary">${unit}</span>
                </div>
                <div class="us-d-flex us-gap-8px us-fs-0_72rem us-c-text-secondary-9904d0 us-fw-600 us-bt-1px-solid-border-color us-pt-4px">
                    <span>${lblMin} ${escapeHTML(minVal)}</span>
                    <span>•</span>
                    <span>${lblAvg} ${escapeHTML(avgVal)}</span>
                    <span>•</span>
                    <span>${lblMax} ${escapeHTML(maxVal)}</span>
                </div>
            </div>
        `;
    }

    // Render Status Bar (Bottom of SysGauge)
    function renderStatusBar(data) {
        const sInfo = data?.server_info || {};
        const errors = (data?.proactive_alarms || []).filter(a => a.severity === 'CRITICAL').length;
        // the node's real state: a remote server that stopped pushing carries a SERVER_OFFLINE alarm
        const offline = (data?.proactive_alarms || []).some(a => a && a.type === 'SERVER_OFFLINE');
        const warnings = (data?.proactive_alarms || []).filter(a => a.severity !== 'CRITICAL').length;
        // the counters the server sent, and those with a current value
        const stats = Object.values(data?.stats || {});
        const counters = stats.length;
        const activeCounters = stats.filter(s => s && s.current != null).length;

        const lblExtended = t('server_status_extended');
        const lblState = t(offline ? 'server_status_offline' : 'server_status_online');
        const lblActive = t('server_status_active');
        const lblCounters = t('server_status_counters');
        const lblErrors = t('server_status_errors');
        const lblWarnings = t('server_status_warnings');
        const lblHost = t('server_status_host');
        const lblOs = t('server_status_os');
        const lblUptime = t('server_status_uptime');

        return `
            <div class="sysgauge-status-bar us-d-flex us-jc-space-between us-ai-center us-bg-bg-card us-b-1px-solid-border-color us-r-6px us-p-8px-14px us-fs-0_78rem us-fw-600 us-c-text-secondary us-mt-12px us-sh-0-1px-2px-rgba-0-0-0-0_03">
                <div class="us-d-flex us-gap-16px us-ai-center">
                    <span>${lblExtended} <strong class="${offline ? 'u-c-danger' : 'u-c-ok'}">${escapeHTML(lblState)}</strong></span>
                    <span>|</span>
                    <span>${lblCounters} <strong class="us-c-text-primary">${counters}</strong></span>
                    <span>|</span>
                    <span>${lblActive}: <strong class="us-c-fg-blue-600">${activeCounters}</strong></span>
                    <span>|</span>
                    <span>${lblErrors} <strong class="${errors > 0 ? 'u-c-danger' : 'u-c-muted'}">${errors}</strong></span>
                    <span>|</span>
                    <span>${lblWarnings} <strong class="${warnings > 0 ? 'u-c-warn' : 'u-c-muted'}">${warnings}</strong></span>
                </div>
                <div class="us-d-flex us-gap-14px us-ai-center">
                    <span>${lblHost} <strong class="us-c-text-primary">${escapeHTML(sInfo.hostname || '—')}</strong></span>
                    <span>${lblOs} <strong class="us-c-text-primary">${escapeHTML(sInfo.os || '—')}</strong></span>
                    <span>${lblUptime} <strong class="us-c-fg-blue-600">${escapeHTML(sInfo.uptime_formatted || '—')}</strong></span>
                </div>
            </div>
        `;
    }

    // Main Render Function for Server Monitor

    // Shared with the other server_monitor_*.js modules
    Omnia.serverMonitor = Object.assign(Omnia.serverMonitor || {}, { formatMB, renderCounterCard, renderCpuChart, renderStatusBar, renderSvgGauge });

})();
