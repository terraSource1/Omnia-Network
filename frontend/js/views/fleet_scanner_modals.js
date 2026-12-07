// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - LAN Scanner Modals & Device Inspector
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

// The automatic scan interval: a short list instead of every minute from 1 to 1440 (session 4i,
// V1-24). A value stored before (any minute 1..1440) stays in the list, so nothing changes by itself.
Omnia.fleet.SCAN_INTERVALS = [5, 10, 15, 30, 60, 120, 240, 360, 720, 1440];

Omnia.fleet.scanIntervalLabel = function(minutes) {
    const m = parseInt(minutes, 10) || 0;
    if (m === 1440) return t('scanner.schedule.one_day');
    if (m === 60) return t('scanner.schedule.one_hour');
    if (m > 60 && m % 60 === 0) return t('scanner.schedule.hours', { count: m / 60 });
    return t(m === 1 ? 'scanner.modals.interval_minute' : 'scanner.modals.interval_minutes', { count: m });
};

// "ogni giorno", "ogni ora", "ogni 2 ore", "ogni 15 minuti" (messages and the Configurazione summary)
Omnia.fleet.everyText = function(minutes) {
    const m = parseInt(minutes, 10) || 0;
    if (m === 1440) return t('scanner.schedule.every_day');
    if (m === 60) return t('scanner.schedule.every_hour');
    if (m > 60 && m % 60 === 0) return t('scanner.schedule.every_hours', { count: m / 60 });
    return t('scanner.schedule.every_minutes', { count: m });
};

Omnia.fleet.buildScanIntervalOptionsHtml = function(selectedMin) {
    const selected = parseInt(selectedMin, 10) || 30;
    const values = Omnia.fleet.SCAN_INTERVALS.includes(selected)
        ? Omnia.fleet.SCAN_INTERVALS
        : Omnia.fleet.SCAN_INTERVALS.concat([selected]).sort((a, b) => a - b);
    return values.map(m => `<option value="${m}"${m === selected ? ' selected' : ''}>${escapeHTML(Omnia.fleet.scanIntervalLabel(m))}</option>`).join('');
};

// The scanner's schedule box: a choice (only when I start it / repeat automatically every N), the
// hour of the nightly scan (settings_nightly_scan.js, moved here from Configurazione in 4i; same
// /api/automations/nightly-scan route) and the last and next run. Changes are saved at once (Admin).
Omnia.fleet.renderScanSchedulePanel = function(config, isScanAdmin) {
    const cfg = config || {};
    const auto = !!cfg.auto_enabled;
    const off = isScanAdmin ? '' : 'disabled';
    const nextText = Omnia.fleet.calcNextRunText(cfg.last_run, cfg.interval_minutes, auto);
    return `
        <div class="workspace-panel scan-schedule" id="scan-schedule-panel">
            <div class="scan-schedule-head">
                <strong>⏱️ ${t('scanner.schedule.title')}</strong>
                <span>${t('scanner.schedule.desc')}</span>
                ${isScanAdmin ? '' : `<span class="scan-schedule-note">🔒 ${t('scanner.view.only_administrators_can_modify')}</span>`}
            </div>
            <fieldset class="scan-schedule-mode" ${off}>
                <legend>${t('scanner.schedule.mode')}</legend>
                <label><input type="radio" name="scan-mode" value="manual" ${auto ? '' : 'checked'} data-on-change="saveScanConfig" data-args="[true]"> ${t('scanner.schedule.manual')}</label>
                <label><input type="radio" name="scan-mode" value="auto" ${auto ? 'checked' : ''} data-on-change="saveScanConfig" data-args="[true]"> ${t('scanner.schedule.auto')}</label>
                <label class="scan-schedule-interval">${t('scanner.schedule.every')}
                    <select id="scan-interval-select" ${auto ? '' : 'disabled'} aria-label="${escapeHTML(t('scanner.schedule.interval_label'))}" data-on-change="saveScanConfig" data-args="[true]">
                        ${Omnia.fleet.buildScanIntervalOptionsHtml(cfg.interval_minutes)}
                    </select>
                </label>
            </fieldset>
            <div class="scan-schedule-night">
                <div id="nightly-scan-hour-slot"></div>
                <span class="scan-schedule-note">${t('scanner.schedule.nightly_hint')}</span>
            </div>
            <div class="scan-schedule-runs">
                <span>${t('scanner.view.last_scan')} <strong id="scan-last-run-badge">${escapeHTML(Omnia.fleet.formatLastRunText(cfg.last_run))}</strong></span>
                <span>${t('scanner.view.next_scan')} <strong id="scan-next-run-badge">${escapeHTML(nextText)}</strong></span>
                <span id="scan-short-interval-warning" class="scan-schedule-warn" ${(Number(cfg.interval_minutes) < 5 && auto) ? '' : 'hidden'}>⚠️ ${t('scanner.view.frequent_interval_5_min')}</span>
            </div>
        </div>`;
};

// After the panel is on the page: the nightly hour reads its own route
Omnia.fleet.mountScanSchedulePanel = function() {
    if (window.OmniaNightlyScan && document.getElementById('nightly-scan-hour-slot')) window.OmniaNightlyScan.load();
};

Omnia.fleet.formatLastRunText = function(lastRunIso, isDe) {
    if (!lastRunIso) return t('scanner.modals.no_scan_yet');
    const ts = Date.parse(lastRunIso);
    if (isNaN(ts)) return lastRunIso;
    const d = new Date(ts);
    const dateStr = d.toLocaleDateString([], { day: '2-digit', month: '2-digit' });
    const timeStr = d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    return `${dateStr} ${timeStr}`;
};

Omnia.fleet.calcNextRunText = function(lastRunIso, intervalMin, isEnabled, isDe) {
    if (!isEnabled) return t('scanner.modals.disabled');
    if (!lastRunIso) return t('scanner.modals.next_cycle');
    const lastTs = Date.parse(lastRunIso);
    if (isNaN(lastTs)) return t('scanner.modals.unknown');
    const nextTs = lastTs + (intervalMin * 60 * 1000);
    const diff = nextTs - Date.now();
    if (diff <= 0) return t('scanner.modals.starting_shortly');
    const remainingMin = Math.round(diff / 60000);
    const d = new Date(nextTs);
    const timeStr = d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
    if (remainingMin < 60) return t('scanner.modals.next_run_in', { minutes: remainingMin, time: timeStr });
    // further away: the day and the time, not a count of minutes
    return d.toLocaleDateString([], { day: '2-digit', month: '2-digit' }) + ' ' + timeStr;
};

window.saveScanConfig = async function() {
    const toast = (message, type) => { if (typeof window.showToast === 'function') window.showToast(message, type); };
    const isAdmin = typeof window.canDo === 'function' && window.canDo('admin');
    if (!isAdmin) {
        toast(t('scanner.modals.access_denied_this_function'), 'error');
        return;
    }

    const mode = document.querySelector('input[name="scan-mode"]:checked');
    const autoEnabled = mode ? mode.value === 'auto' : false;
    const intervalEl = document.getElementById('scan-interval-select');
    const intervalMin = Math.max(1, Math.min(1440, parseInt(intervalEl ? intervalEl.value : '30', 10) || 30));

    // the interval counts only for "Ripeti in automatico"
    if (intervalEl) intervalEl.disabled = !autoEnabled;
    const warnEl = document.getElementById('scan-short-interval-warning');
    if (warnEl) warnEl.hidden = !(intervalMin < 5 && autoEnabled);

    try {
        const res = await Omnia.api.post('/api/it-assets/scan-config', { auto_enabled: autoEnabled, interval_minutes: intervalMin }, { withStatus: true });
        const result = res.data;
        if (result.status === 'success') {
            const nextBadge = document.getElementById('scan-next-run-badge');
            if (nextBadge) nextBadge.textContent = Omnia.fleet.calcNextRunText(result.last_run || new Date().toISOString(), intervalMin, autoEnabled);
            toast(autoEnabled
                ? t('scanner.schedule.saved_auto', { every: Omnia.fleet.everyText(intervalMin) })
                : t('scanner.schedule.saved_manual'), 'success');
        }
    } catch (e) {
        toast(t('scanner.modals.error_saving', { error: e.message }), 'error');
    }
};

// Buttons of the device inspector: close it, then open the exception form or the "New hardware" window
window.addExceptionFromInspector = function(ip, mac) {
    window.hideModalOverlay();
    window.promptAddException(ip, mac, '');
};

window.registerFromInspector = function(ip, mac, vendor) {
    return Omnia.hardwareTriage.open({ ip, mac, vendor: vendor || '' });
};

window.inspectUnregisteredDevice = async function(ip, mac, vendor) {
    const modalArea = document.getElementById('modal-content-area');
    if (!modalArea) return;

    modalArea.innerHTML = `
        <div class="us-bb-1px-solid-ln-slate-300 us-pb-8px us-mb-14px">
            <h2 class="us-m-0 us-fs-1_25rem us-c-fg-slate-900 us-d-flex us-ai-center us-gap-8px">
                <span>🔍</span> ${t('scanner.modals.device_identification_fast_diagnostics')}
            </h2>
            <p class="us-m-3px-0-0-0 us-c-fg-slate-500 us-fs-0_84rem">
                ${t('scanner.modals.inspection_network_identity_ping')}
            </p>
        </div>
        <div class="us-d-flex us-fd-column us-gap-12px">
            <div class="us-d-grid us-gtc-1fr-1fr us-gap-10px us-bg-bg-slate-50 us-p-12px us-r-6px us-b-1px-solid-ln-slate-200 us-fs-0_85rem">
                <div><strong>${t('scanner.modals.ip_address')}</strong> <code>${escapeHTML(ip)}</code></div>
                <div><strong>${t('scanner.modals.mac_address')}</strong> <code>${escapeHTML(mac)}</code></div>
                <div><strong>${t('scanner.modals.vendor_nic')}</strong> ${escapeHTML(vendor || t('scanner.modals.unknown'))}</div>
                <div><strong>${t('scanner.modals.network_status')}</strong> <span class="tech-status-dot green"></span> ${t('scanner.modals.active_subnet')}</div>
            </div>

            <div class="workspace-panel us-p-12px us-bg-bg-white">
                <h3 class="us-m-0-0-8px-0 us-fs-0_88rem us-c-fg-slate-900">⚡ ${t('scanner.modals.live_connectivity_test')}</h3>
                <div id="unreg-diag-result" class="us-ff-font-mono us-fs-0_78rem us-bg-bg-slate-900 us-c-fg-sky-400 us-p-10px us-r-4px us-minh-60px">
                    ${t('scanner.modals.checking_ip', { ip: escapeHTML(ip) })}
                </div>
            </div>

            <div class="us-d-flex us-jc-space-between us-ai-center us-bt-1px-solid-ln-slate-200 us-pt-12px">
                <button type="button" class="btn" data-on-click="hideModalOverlay">${t('scanner.modals.close')}</button>
                <div class="us-d-flex us-gap-8px">
                    <button type="button" class="btn" data-on-click="addExceptionFromInspector" data-args="${escapeHTML(JSON.stringify([ip, mac]))}">
                        🛡️ ${t('scanner.modals.add_exceptions')}
                    </button>
                    <button type="button" class="btn btn-primary" data-requires="management" data-on-click="registerFromInspector" data-args="${escapeHTML(JSON.stringify([ip, mac, vendor || '']))}">
                        ➕ ${t('scanner.modals.register_software')}
                    </button>
                </div>
            </div>
        </div>
    `;
    document.getElementById('modal-overlay').style.display = 'flex';

    // A real ping from the server (the same one as the inventory's quick ping); nothing else is
    // tested here, so nothing else is shown
    let line;
    try {
        const res = await Omnia.api.get(`/api/it-assets/ping-single/${encodeURIComponent(ip)}`, { withStatus: true });
        const d = res.data || {};
        if (!res.ok) line = t('riordino_d.ping_unavailable');
        else if (d.online) line = t('riordino_d.ping_reply', { rtt: d.rtt_ms });
        else line = t('riordino_d.ping_no_reply');
    } catch (e) {
        line = t('riordino_d.ping_unavailable');
    }
    const diagBox = document.getElementById('unreg-diag-result');
    if (diagBox) diagBox.textContent = `[${new Date().toLocaleTimeString()}] PING ${ip}: ${line}`;
};
