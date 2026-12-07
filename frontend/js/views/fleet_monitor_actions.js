// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Fleet Monitor: Vehicle Table Rows, LAN Scan, Log Download & Raw Log View
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

// File scope: only the explicit window.* assignments below are global.
(function() {
// The states the network monitor writes for a device that stopped answering (presence.rs)
const OFFLINE_STATES = ['disconnesso', 'offline'];
// literal key table (the unused-key check reads keys as written)
const STATE_KEYS = { online: 'fleet.monitor.table.status_online', offline: 'fleet.monitor.table.status_offline', unchecked: 'fleet.monitor.table.status_unchecked' };
const STATE_DOTS = { online: 'green', offline: 'red', unchecked: 'gray' };
const STATE_BADGES = { online: 'success', offline: 'danger', unchecked: 'neutral' };

// 'online' (answers), 'offline' (the monitor marked it down) or 'unchecked' (no state written yet)
function connectionState(v) {
    if (Omnia.status.isOnline(v)) return 'online';
    return OFFLINE_STATES.includes(String((v && v.Stato_Connessione) || '').trim().toLowerCase()) ? 'offline' : 'unchecked';
}
Omnia.fleet.connectionState = connectionState;

function renderFleetTableRows(vehicles) {
    if (!vehicles || vehicles.length === 0) {
        return `<tr><td colspan="8" class="us-ta-center us-p-30px us-c-fg-slate-400">${t('fleet.monitor.table.empty')}</td></tr>`;
    }

    return vehicles.map(v => {
        const state = connectionState(v);
        const dropCount = Number(v.Conteggio_Disconnessioni) || 0;
        // the online time before the last drop: "—" when Omnia never saw the device online before it
        const onlineSecs = Number(v.Tempo_Online_Pre_Errore) || 0;
        const uptimePreError = onlineSecs > 0 ? Omnia.fleet.formatSecondsToUptime(onlineSecs) : (dropCount > 0 ? '—' : t('fleet.monitor.table.no_drop'));
        const lastDisc = v.Ultima_Disconnessione ? Omnia.fleet.formatTimestamp(v.Ultima_Disconnessione) : t('fleet.monitor.table.no_recent_drop');
        const deviceTypeLabel = (typeof window.locDeviceType === 'function') ? window.locDeviceType(v.Tipo_Dispositivo || '—') : (v.Tipo_Dispositivo || '—');
        const deptLabel = (typeof window.locDept === 'function') ? window.locDept(v.Reparto || '—') : (v.Reparto || '—');

        return `
            <tr data-mac="${escapeHTML(v.MAC_Address)}" data-ip="${escapeHTML(v.IP_Address || '')}" data-name="${escapeHTML(String(v.Nome || '').toLowerCase())}"
                data-area="${escapeHTML((String(v.Reparto || '') + ' ' + deptLabel).toLowerCase())}" data-state="${escapeHTML(state)}">
                <td>
                    <span class="tech-status-dot ${escapeHTML(STATE_DOTS[state])}"></span>
                    <strong class="fleet-conn-state is-${escapeHTML(state)}">${escapeHTML(t(STATE_KEYS[state]))}</strong>
                </td>
                <td>
                    <strong class="us-c-fg-slate-900 us-fs-0_88rem">🚜 ${escapeHTML(v.Nome || v.MAC_Address)}</strong>
                    <div class="us-fs-0_72rem us-c-fg-slate-500">${escapeHTML(deviceTypeLabel)}</div>
                </td>
                <td>
                    <span class="tech-badge us-bg-bg-slate-100 us-c-fg-slate-700">🏢 ${escapeHTML(deptLabel)}</span>
                    <div class="us-fs-0_7rem us-c-fg-slate-500 us-mt-2px">${t('fleet.monitor.table.antenna_label')} ${escapeHTML(v.Ultimo_MAC_AP || '—')}</div>
                </td>
                <td>
                    <code class="us-fs-0_78rem us-c-fg-sky-600 us-fw-700">${escapeHTML(v.IP_Address || 'N/D')}</code>
                    <div class="us-fs-0_7rem us-c-fg-slate-500 us-ff-font-mono">MAC: ${escapeHTML(v.MAC_Address)}</div>
                </td>
                <td class="us-bg-bg-slate-50 us-fw-700 us-c-fg-sky-700 us-fs-0_85rem">
                    ⏱️ ${escapeHTML(uptimePreError)}
                </td>
                <td class="us-bg-bg-amber-50 us-ta-center">
                    <span class="tech-badge fleet-drop-badge ${dropCount > 0 ? 'warning' : 'neutral'}">
                        ${t('fleet.monitor.drops_count', { count: escapeHTML(dropCount) })}
                    </span>
                </td>
                <td class="us-fs-0_76rem us-c-fg-slate-500">
                    ${escapeHTML(lastDisc)}
                </td>
                <td class="us-ta-right">
                    <div class="us-d-flex us-gap-4px us-jc-flex-end">
                        <span class="tech-badge ${escapeHTML(STATE_BADGES[state])}">
                            ${escapeHTML(t(STATE_KEYS[state]))}
                        </span>
                    </div>
                </td>
            </tr>
        `;
    }).join('');
}

// =========================================================================
// Azioni Operative: Scansione LAN, Download Log, Simulazione Drop
// =========================================================================

Omnia.fleet.renderFleetTableRows = renderFleetTableRows;

window.triggerFleetLanScan = async function() {
    const alertBox = document.getElementById('fleet-live-alerts-container');
    if (alertBox) {
        alertBox.innerHTML = `
            <div class="workspace-panel us-bl-4px-solid-ln-sky-600 us-p-12px us-mb-12px us-bg-bg-sky-50">
                <div class="us-d-flex us-ai-center us-gap-10px">
                    <div class="loader us-w-20px us-h-20px"></div>
                    <div>
                        <strong class="us-c-fg-sky-700">${t('fleet.monitor.scan.running')}</strong>
                        <div class="us-fs-0_78rem us-c-fg-sky-600">${t('fleet.monitor.scan.running_hint')}</div>
                    </div>
                </div>
            </div>
        `;
    }

    try {
        const res = await Omnia.api.post('/api/it-assets/scan-network', {}, { withStatus: true });
        // a refused scan (role, scan terms) is no success; the server says why
        if (!res.ok) throw new Error(res.status === 403 ? t('permission_denied_action') : 'HTTP ' + res.status);
        const result = res.data || {};
        if (result.status === 'already_in_progress') throw new Error(t('fleet.monitor.scan.already_running'));

        if (result.new_count > 0) {
            Omnia.fleet.showNewHardwareAlert(result.devices.filter(d => !d.is_registered && !d.is_exception));
        } else {
            if (alertBox) {
                alertBox.innerHTML = `
                    <div class="workspace-panel us-bl-4px-solid-ln-green-600 us-p-12px us-mb-12px us-bg-bg-green-50">
                        <strong class="us-c-fg-green-700">${t('fleet.monitor.scan.done')}</strong>
                        <div class="us-fs-0_78rem us-c-fg-green-800">${t('fleet.monitor.scan.all_registered', { count: escapeHTML(result.total_discovered), subnet: escapeHTML(result.subnet) })}</div>
                    </div>
                `;
                setTimeout(() => { if (alertBox) alertBox.innerHTML = ''; }, 6000);
            }
        }
    } catch (e) {
        if (alertBox) {
            alertBox.innerHTML = `
                <div class="workspace-panel us-bl-4px-solid-ln-red-600 us-p-12px us-mb-12px us-bg-bg-red-50">
                    <strong class="us-c-fg-red-600">${t('fleet.monitor.scan.error')}</strong> ${escapeHTML(e.message)}
                </div>
            `;
        }
    }
};

window.downloadDisconnectionsLog = function() {
    const a = document.createElement('a');
    a.href = '/api/fleet/verbindungsabbrueche/log-file?download=true&lang=' + encodeURIComponent(window.currentLang || 'it');
    a.download = 'verbindungsabbrueche.log';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
};

window.refreshRawLogView = async function() {
    const container = document.getElementById('fleet-raw-log-container');
    if (!container) return;
    try {
        const res = await Omnia.api.get('/api/fleet/verbindungsabbrueche/log-file?lang=' + encodeURIComponent(window.currentLang || 'it'), { withStatus: true });
        if (res.ok) {
            const data = res.data;
            const text = (data.content || '').trim();
            const eventLines = text.split('\n').filter(l => l.trim() && !l.trim().startsWith('#'));
            // a long log: the server sends only its end, the download has all of it
            const cut = data.truncated ? '# ' + t('fleet.monitor.log.truncated') + '\n' : '';
            if (eventLines.length === 0) {
                container.innerText = cut + text + '\n\n' + t('fleet.monitor.log.no_disconnections');
            } else {
                container.innerText = cut + text;
            }
        } else {
            container.innerText = '# ' + t('fleet.monitor.log.read_error');
        }
    } catch (e) {
        container.innerText = '# ' + t('fleet.monitor.log.read_error_detail', { error: e.message });
    }
};
})();
