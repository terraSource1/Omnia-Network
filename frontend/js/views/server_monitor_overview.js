// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Server Monitor: SysGauge, Hardware, Memory, Disk & Network Panels
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function () {
    'use strict';

    const { formatMB, renderCounterCard, renderCpuChart, renderSvgGauge } = Omnia.serverMonitor;

    // a value the server did not send (or could not read): a dash, never an invented number
    function valueOr(value, unit) {
        return value === null || value === undefined || value === '' ? '—' : `${value}${unit ? ' ' + unit : ''}`;
    }

    // a number the server sent (finite), else null
    function num(value) {
        return value === null || value === undefined || value === '' || !Number.isFinite(Number(value)) ? null : Number(value);
    }

    // a statistic of the gauge footer: a dash when it was not sent
    function statOr(value) {
        return num(value) === null ? '—' : value;
    }

    // the certificate on port 443 of this machine (`ssl_status`): read and valid, something listens
    // there but the certificate is not read ("unknown"), or nothing answers
    function sslText(ssl) {
        if (!ssl) return '—';
        if (ssl.status === 'valid') return ssl.days_remaining != null ? `${ssl.days_remaining} d` : t('server_sec_ssl_valid');
        if (ssl.status === 'unknown') return t('server_sec_ssl_unread');
        if (ssl.status === 'not_active') return t('server_sec_ssl_none');
        return ssl.status ? String(ssl.status) : '—';
    }

    // SMART is not read by Omnia nor by the server agent: "not read", never a made-up "healthy"
    function smartText(disk) {
        return disk && disk.smart_status ? String(disk.smart_status) : t('server_not_read');
    }

    function renderSysGaugeOverview(data) {
        const stats = data.stats || {};
        const mem = data.hardware?.memory || {};

        const lblMemUsage = t('server_gauge_mem_usage');
        const lblMemFree = t('server_gauge_mem_free');
        const lblAvailable = t('server_gauge_available');

        const cpuChartHtml = renderCpuChart(data.cpu_history, stats.cpu_usage);
        // values the server did not send are dashes, never 0
        const memGaugeHtml = renderSvgGauge(
            num(mem.percent) ?? 0,
            num(mem.percent) !== null ? Number(mem.percent).toFixed(1) : '—',
            lblMemUsage,
            statOr(stats.memory_usage?.min),
            statOr(stats.memory_usage?.avg),
            statOr(stats.memory_usage?.max),
            '%'
        );
        const freeGaugeHtml = renderSvgGauge(
            num(mem.total_mb) > 0 && num(mem.free_mb) !== null ? (mem.free_mb / mem.total_mb * 100) : 0,
            formatMB(mem.free_mb),
            lblMemFree,
            formatMB(stats.free_memory?.min),
            formatMB(stats.free_memory?.avg),
            formatMB(stats.free_memory?.max),
            lblAvailable,
            true
        );

        return `
            <div class="us-d-flex us-fd-column us-gap-14px">
                <!-- Row 1: Charts & Tachometer Gauges (Areas 3 & 4 & Right Gauge) -->
                <div class="us-d-flex us-gap-14px us-fwr-wrap us-ai-stretch">
                    ${cpuChartHtml}
                    ${memGaugeHtml}
                    ${freeGaugeHtml}
                </div>

                <!-- Row 2: SysGauge 9 Counter Metric Cards (Areas 5 - 13) -->
                <div class="us-d-grid us-gtc-repeat-auto-fit-minmax-200px-1fr us-gap-12px">
                    <!-- Area 5: Total Processes -->
                    ${renderCounterCard(t('server_card_processes'), stats.total_processes, '')}
                    <!-- Area 6: Total Threads -->
                    ${renderCounterCard(t('server_card_threads'), stats.total_threads, '')}
                    <!-- Area 7: Total Handles -->
                    ${renderCounterCard(t('server_card_handles'), stats.total_handles, '')}
                    <!-- Area 8: Disk Transfer -->
                    ${renderCounterCard(t('server_card_disk_transfer'), stats.disk_transfer, 'MB/s')}
                    <!-- Area 9: Network Transfer -->
                    ${renderCounterCard(t('server_card_net_transfer'), stats.network_transfer, 'MB/s')}
                    <!-- Area 10: Used Memory -->
                    ${renderCounterCard(t('server_card_used_memory'), stats.used_memory, 'MB')}
                    <!-- Area 11: Disk IOPS Rate -->
                    ${renderCounterCard(t('server_card_disk_iops'), stats.disk_iops, 'IOPS')}
                    <!-- Area 12: Kernel CPU Usage -->
                    ${renderCounterCard(t('server_card_kernel_cpu'), stats.kernel_cpu, '%')}
                    <!-- Area 13: Memory Cache -->
                    ${renderCounterCard(t('server_card_memory_cache'), stats.memory_cache, 'MB')}
                </div>

                <!-- Quick Insight Strip: Hardware & DB & Uptime -->
                <div class="us-bg-bg-card us-b-1px-solid-border-color us-r-8px us-p-12px-16px us-d-flex us-jc-space-between us-ai-center us-fwr-wrap us-gap-12px">
                    <div>
                        <span class="us-fs-0_78rem us-fw-700 us-c-fg-slate-500 us-tt-uppercase">${t('server_strip_cpu_temp')}</span>
                        <strong class="srv-inline-value ${data.server_info?.cpu_temperature_c > 75 ? 'u-c-danger' : 'u-c-primary'}">
                            ${escapeHTML(valueOr(data.server_info?.cpu_temperature_c, '°C'))}
                        </strong>
                    </div>
                    <div>
                        <span class="us-fs-0_78rem us-fw-700 us-c-fg-slate-500 us-tt-uppercase">${t('server_strip_sqlite_latency')}</span>
                        <strong class="srv-inline-value ${(num(data.services?.database?.query_latency_ms) ?? -1) >= 0 ? 'u-c-ok' : 'u-c-muted'}">
                            ${escapeHTML((num(data.services?.database?.query_latency_ms) ?? -1) >= 0 ? valueOr(data.services.database.query_latency_ms, 'ms') : '—')}
                        </strong>
                    </div>
                    <div>
                        <span class="us-fs-0_78rem us-fw-700 us-c-fg-slate-500 us-tt-uppercase">${t('server_strip_smart_health')}</span>
                        <strong class="srv-inline-value ${data.hardware?.disk?.smart_status ? 'u-c-ok' : 'u-c-muted'}">
                            ${escapeHTML(smartText(data.hardware?.disk))}
                        </strong>
                    </div>
                    <div>
                        <span class="us-fs-0_78rem us-fw-700 us-c-fg-slate-500 us-tt-uppercase">${t('server_strip_ssl_cert')}</span>
                        <strong class="us-fs-0_92rem us-c-fg-blue-600 us-ml-6px">
                            ${escapeHTML(sslText(data.ssl))}
                        </strong>
                    </div>
                </div>
            </div>
        `;
    }

    // View 2: Hardware & CPU
    function renderHardwareDetail(data) {
        const sInfo = data.server_info || {};
        const hw = data.hardware || {};
        const cores = hw.cpu_cores_pct || [];

        let coresHtml = '';
        cores.forEach((cVal, idx) => {
            const barW = Math.max(2, Math.min(100, cVal));
            const barTone = cVal > 80 ? 'is-bad' : (cVal > 50 ? 'is-warn' : 'is-info');
            coresHtml += `
                <div class="us-bg-bg-slate-50 us-b-1px-solid-ln-slate-200 us-r-6px us-p-10px">
                    <div class="us-d-flex us-jc-space-between us-fs-0_78rem us-fw-700 us-mb-6px">
                        <span>Core #${idx}</span>
                        <span class="srv-meter-text ${barTone}">${escapeHTML(cVal)}%</span>
                    </div>
                    <div class="us-w-100pc us-h-8px us-bg-bg-slate-200 us-r-4px us-o-hidden">
                        <div class="srv-meter-fill ${barTone}" data-dyn-style="width: ${escapeHTML(barW)}%"></div>
                    </div>
                </div>
            `;
        });

        const titleText = t('server_hw_title');
        const lblCores = t('server_hw_cores_label');
        const lblClock = t('server_hw_clock_label');
        const lblTemp = t('server_hw_temp_label');
        const lblKernel = t('server_hw_kernel_label');
        const lblLogical = t('server_hw_logical_cores_title');

        return `
            <div class="us-bg-bg-card us-b-1px-solid-border-color us-r-8px us-p-20px">
                <h2 class="us-fs-1_15rem us-fw-800 us-c-text-primary us-m-0-0-16px-0">
                    ${titleText}
                </h2>
                <div class="us-d-grid us-gtc-repeat-auto-fit-minmax-220px-1fr us-gap-14px us-mb-20px">
                    <div class="us-p-12px us-bg-bg-slate-50 us-r-6px us-b-1px-solid-ln-slate-200">
                        <div class="us-fs-0_75rem us-c-fg-slate-500 us-fw-700">${lblCores}</div>
                        <div class="us-fs-1_25rem us-fw-800 us-c-fg-slate-900 us-mt-4px">
                            ${escapeHTML(num(sInfo.cpu_physical_count) > 0 ? sInfo.cpu_physical_count : '—')} / ${escapeHTML(num(sInfo.cpu_count) > 0 ? sInfo.cpu_count : '—')}
                        </div>
                    </div>
                    <div class="us-p-12px us-bg-bg-slate-50 us-r-6px us-b-1px-solid-ln-slate-200">
                        <div class="us-fs-0_75rem us-c-fg-slate-500 us-fw-700">${lblClock}</div>
                        <div class="us-fs-1_25rem us-fw-800 us-c-fg-slate-900 us-mt-4px">
                            ${escapeHTML(num(sInfo.cpu_frequency_mhz) > 0 ? sInfo.cpu_frequency_mhz + ' MHz' : '—')}
                        </div>
                    </div>
                    <div class="us-p-12px us-bg-bg-slate-50 us-r-6px us-b-1px-solid-ln-slate-200">
                        <div class="us-fs-0_75rem us-c-fg-slate-500 us-fw-700">${lblTemp}</div>
                        <div class="srv-big-value ${sInfo.cpu_temperature_c > 75 ? 'u-c-danger' : 'u-c-ok'}">
                            ${escapeHTML(valueOr(sInfo.cpu_temperature_c, '°C'))}
                        </div>
                    </div>
                    <div class="us-p-12px us-bg-bg-slate-50 us-r-6px us-b-1px-solid-ln-slate-200">
                        <div class="us-fs-0_75rem us-c-fg-slate-500 us-fw-700">${lblKernel}</div>
                        <div class="us-fs-1_25rem us-fw-800 us-c-fg-blue-600 us-mt-4px">
                            ${escapeHTML(valueOr(num(hw.cpu_kernel_pct), '%'))}
                        </div>
                    </div>
                </div>

                <h3 class="us-fs-0_95rem us-fw-700 us-c-fg-slate-700 us-m-0-0-10px-0">
                    ${lblLogical}
                </h3>
                <div class="us-d-grid us-gtc-repeat-auto-fit-minmax-180px-1fr us-gap-10px">
                    ${coresHtml}
                </div>
            </div>
        `;
    }

    // View 3: Memory & Cache Detail
    function renderMemoryDetail(data) {
        const mem = data.hardware?.memory || {};
        const titleText = t('server_mem_title');
        const lblTotal = t('server_mem_total');
        const lblUsed = t('server_mem_used');
        const lblFree = t('server_mem_free');
        const lblCache = t('server_mem_cache');
        // cache and buffers: a dash when the server sent neither
        const cacheMb = num(mem.cached_mb) === null && num(mem.buffers_mb) === null ? null : (num(mem.cached_mb) || 0) + (num(mem.buffers_mb) || 0);

        return `
            <div class="us-bg-bg-card us-b-1px-solid-border-color us-r-8px us-p-20px">
                <h2 class="us-fs-1_15rem us-fw-800 us-c-text-primary us-m-0-0-16px-0">
                    ${titleText}
                </h2>
                <div class="us-d-grid us-gtc-repeat-auto-fit-minmax-200px-1fr us-gap-14px us-mb-20px">
                    <div class="us-p-12px us-bg-bg-slate-50 us-r-6px us-b-1px-solid-ln-slate-200">
                        <div class="us-fs-0_75rem us-c-fg-slate-500 us-fw-700">${lblTotal}</div>
                        <div class="us-fs-1_35rem us-fw-800 us-c-fg-slate-900 us-mt-4px">${formatMB(mem.total_mb)}</div>
                    </div>
                    <div class="us-p-12px us-bg-bg-slate-50 us-r-6px us-b-1px-solid-ln-slate-200">
                        <div class="us-fs-0_75rem us-c-fg-slate-500 us-fw-700">${lblUsed}</div>
                        <div class="us-fs-1_35rem us-fw-800 us-c-fg-red-600 us-mt-4px">${formatMB(mem.used_mb)}</div>
                    </div>
                    <div class="us-p-12px us-bg-bg-slate-50 us-r-6px us-b-1px-solid-ln-slate-200">
                        <div class="us-fs-0_75rem us-c-fg-slate-500 us-fw-700">${lblFree}</div>
                        <div class="us-fs-1_35rem us-fw-800 us-c-fg-green-600 us-mt-4px">${formatMB(mem.free_mb)}</div>
                    </div>
                    <div class="us-p-12px us-bg-bg-slate-50 us-r-6px us-b-1px-solid-ln-slate-200">
                        <div class="us-fs-0_75rem us-c-fg-slate-500 us-fw-700">${lblCache}</div>
                        <div class="us-fs-1_35rem us-fw-800 us-c-fg-blue-600 us-mt-4px">${formatMB(cacheMb)}</div>
                    </div>
                </div>
            </div>
        `;
    }

    // View 4: Storage, Disks & SMART
    function renderDiskDetail(data) {
        const disk = data.hardware?.disk || {};
        // not sent: a dash and an empty grey bar, never "0 % used"
        const pct = num(disk.percent);
        const barTone = pct === null ? 'is-unknown' : (pct > 90 ? 'is-bad' : (pct > 75 ? 'is-warn' : 'is-ok'));

        const titleText = t('server_disk_title');
        const lblPart = t('server_disk_main_part');
        const lblUsed = t('server_disk_used_label')
            .replace('{pct}', escapeHTML(statOr(pct)))
            .replace('{used}', escapeHTML(statOr(disk.used_gb)))
            .replace('{total}', escapeHTML(statOr(disk.total_gb)));
        const lblFree = t('server_disk_free_label')
            .replace('{free}', escapeHTML(statOr(disk.free_gb)));
        const lblThreshold = t('server_disk_threshold');
        const lblTransfer = t('server_disk_transfer_label');
        const lblIops = t('server_disk_iops_label');
        const lblSmart = t('server_disk_smart_label');
        const lblCleanBtn = t('server_disk_clean_btn');
        const lblCleanHint = t('server_disk_clean_hint');

        return `
            <div class="us-bg-bg-card us-b-1px-solid-border-color us-r-8px us-p-20px">
                <h2 class="us-fs-1_15rem us-fw-800 us-c-text-primary us-m-0-0-16px-0">
                    ${titleText}
                </h2>
                <div class="us-mb-24px">
                    <div class="us-d-flex us-jc-space-between us-fs-0_86rem us-fw-700 us-mb-6px">
                        <span>${lblPart}</span>
                        <span class="srv-meter-text ${barTone}">${lblUsed}</span>
                    </div>
                    <div class="us-w-100pc us-h-12px us-bg-bg-slate-200 us-r-6px us-o-hidden">
                        <div class="srv-meter-fill ${barTone}" data-dyn-style="width: ${escapeHTML(Math.max(0, Math.min(100, pct || 0)))}%"></div>
                    </div>
                    <div class="us-d-flex us-jc-space-between us-fs-0_78rem us-c-fg-slate-500 us-mt-4px">
                        <span>${lblFree}</span>
                        <span>${lblThreshold}</span>
                    </div>
                </div>

                <div class="us-d-grid us-gtc-repeat-auto-fit-minmax-220px-1fr us-gap-14px us-mb-20px">
                    <div class="us-p-12px us-bg-bg-slate-50 us-r-6px us-b-1px-solid-ln-slate-200">
                        <div class="us-fs-0_75rem us-c-fg-slate-500 us-fw-700">${lblTransfer}</div>
                        <div class="us-fs-1_25rem us-fw-800 us-c-fg-slate-900 us-mt-4px">${escapeHTML(valueOr(disk.transfer_mb_s, 'MB/s'))}</div>
                    </div>
                    <div class="us-p-12px us-bg-bg-slate-50 us-r-6px us-b-1px-solid-ln-slate-200">
                        <div class="us-fs-0_75rem us-c-fg-slate-500 us-fw-700">${lblIops}</div>
                        <div class="us-fs-1_25rem us-fw-800 us-c-fg-slate-900 us-mt-4px">${escapeHTML(valueOr(disk.iops_rate, 'IOPS'))}</div>
                    </div>
                    <div class="us-p-12px us-bg-bg-slate-50 us-r-6px us-b-1px-solid-ln-slate-200">
                        <div class="us-fs-0_75rem us-c-fg-slate-500 us-fw-700">${lblSmart}</div>
                        <div class="us-fs-1_25rem us-fw-800 us-c-fg-green-600 us-mt-4px">${escapeHTML(smartText(disk))}</div>
                    </div>
                </div>

                <div class="us-d-flex us-gap-10px us-ai-center us-bt-1px-solid-ln-slate-200 us-pt-14px us-fwr-wrap">
                    <!-- Text-only button, no logos -->
                    <button class="btn btn-primary server-local-only" data-requires="admin" data-on-click="triggerServerDiskCleanup">
                        ${lblCleanBtn}
                    </button>
                    <span class="server-local-only us-fs-0_8rem us-c-fg-slate-500">
                        ${lblCleanHint}
                    </span>
                </div>
            </div>
        `;
    }

    // View 5: Network Detail
    function renderNetworkDetail(data) {
        const net = data.hardware?.network || {};
        const ifaces = net.interfaces || [];

        let ifaceRows = '';
        ifaces.forEach(iface => {
            ifaceRows += `
                <tr class="us-bb-1px-solid-ln-slate-200">
                    <td class="us-p-10px-12px us-fw-700 us-c-fg-slate-900">${escapeHTML(iface.name)}</td>
                    <td class="us-p-10px-12px us-c-fg-slate-700">${escapeHTML(iface.ip)}</td>
                    <td class="us-p-10px-12px us-ff-font-mono us-c-fg-slate-500">${escapeHTML(iface.mac)}</td>
                    <td class="us-p-10px-12px">
                        <span class="srv-state-pill${iface.isup ? ' is-up' : ''}">
                            ${iface.isup ? 'UP' : 'DOWN'}
                        </span>
                    </td>
                    <td class="us-p-10px-12px us-c-fg-slate-700">${escapeHTML(num(iface.speed_mbps) > 0 ? iface.speed_mbps + ' Mbps' : '—')}</td>
                </tr>
            `;
        });

        // drops and errors: a dash when the server did not send the counters
        const counters = [net.packet_drop_in, net.packet_drop_out, net.packet_err_in, net.packet_err_out].map(num);
        const countersKnown = counters.every(c => c !== null);
        const drops = (counters[0] || 0) + (counters[1] || 0);
        const errs = (counters[2] || 0) + (counters[3] || 0);
        const titleText = t('server_net_title');
        const lblTransfer = t('server_net_transfer_label');
        const lblTx = t('server_net_tx_label');
        const lblRx = t('server_net_rx_label');
        const lblDrop = t('server_net_drop_err_label');
        const lblIfaces = t('server_net_ifaces_title');
        const colIface = t('server_net_col_iface');
        const colIpv4 = t('server_net_col_ipv4');
        const colMac = t('server_net_col_mac');
        const colLink = t('server_net_col_link');
        const colSpeed = t('server_net_col_speed');

        return `
            <div class="us-bg-bg-card us-b-1px-solid-border-color us-r-8px us-p-20px">
                <h2 class="us-fs-1_15rem us-fw-800 us-c-text-primary us-m-0-0-16px-0">
                    ${titleText}
                </h2>
                <div class="us-d-grid us-gtc-repeat-auto-fit-minmax-200px-1fr us-gap-14px us-mb-20px">
                    <div class="us-p-12px us-bg-bg-slate-50 us-r-6px us-b-1px-solid-ln-slate-200">
                        <div class="us-fs-0_75rem us-c-fg-slate-500 us-fw-700">${lblTransfer}</div>
                        <div class="us-fs-1_25rem us-fw-800 us-c-fg-slate-900 us-mt-4px">${escapeHTML(valueOr(net.transfer_mb_s, 'MB/s'))}</div>
                    </div>
                    <div class="us-p-12px us-bg-bg-slate-50 us-r-6px us-b-1px-solid-ln-slate-200">
                        <div class="us-fs-0_75rem us-c-fg-slate-500 us-fw-700">${lblTx}</div>
                        <div class="us-fs-1_25rem us-fw-800 us-c-fg-blue-600 us-mt-4px">${escapeHTML(valueOr(num(net.total_sent_mb), 'MB'))}</div>
                    </div>
                    <div class="us-p-12px us-bg-bg-slate-50 us-r-6px us-b-1px-solid-ln-slate-200">
                        <div class="us-fs-0_75rem us-c-fg-slate-500 us-fw-700">${lblRx}</div>
                        <div class="us-fs-1_25rem us-fw-800 us-c-fg-green-600 us-mt-4px">${escapeHTML(valueOr(num(net.total_recv_mb), 'MB'))}</div>
                    </div>
                    <div class="us-p-12px us-bg-bg-slate-50 us-r-6px us-b-1px-solid-ln-slate-200">
                        <div class="us-fs-0_75rem us-c-fg-slate-500 us-fw-700">${lblDrop}</div>
                        <div class="srv-big-value ${!countersKnown ? 'u-c-muted' : (drops + errs > 0 ? 'u-c-danger' : 'u-c-ok')}">
                            ${countersKnown ? `${escapeHTML(drops)} drop / ${escapeHTML(errs)} err` : '—'}
                        </div>
                    </div>
                </div>

                <h3 class="us-fs-0_95rem us-fw-700 us-c-fg-slate-700 us-m-0-0-10px-0">
                    ${lblIfaces}
                </h3>
                <div class="us-ox-auto">
                    <table class="us-w-100pc us-border-collapse-collapse us-ta-left us-fs-0_82rem">
                        <thead>
                            <tr class="us-bg-bg-slate-100 us-bb-2px-solid-ln-slate-300 us-c-fg-slate-600">
                                <th class="us-p-10px-12px">${colIface}</th>
                                <th class="us-p-10px-12px">${colIpv4}</th>
                                <th class="us-p-10px-12px">${colMac}</th>
                                <th class="us-p-10px-12px">${colLink}</th>
                                <th class="us-p-10px-12px">${colSpeed}</th>
                            </tr>
                        </thead>
                        <tbody>
                            ${ifaceRows || `<tr><td colspan="5" class="us-p-14px us-ta-center us-c-fg-slate-500">${escapeHTML(t('server_not_reported'))}</td></tr>`}
                        </tbody>
                    </table>
                </div>
            </div>
        `;
    }

    // View 6: Services, Daemons & Top Processes

    // Shared with the other server_monitor_*.js modules
    Omnia.serverMonitor = Object.assign(Omnia.serverMonitor || {}, { renderDiskDetail, renderHardwareDetail, renderMemoryDetail, renderNetworkDetail, renderSysGaugeOverview });

})();
