// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Navigation: Advanced Diagnostics Modal & CTI Quick Test
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function() {

window.openPrinterFromDiagnostics = function() {
    if (window.OmniaQuickTools) window.OmniaQuickTools.openPrinterModal();
};

window.closeDiagnosticsModal = function() {
    if (typeof closeModal === 'function') closeModal();
    else window.hideModalOverlay();
};

// The threat-intel sources really in use (GET /api/security/threat-intel/status), names escaped
function feedSourcesHtml(status) {
    if (!status) return '';
    const lines = (status.sources || []).map(src => {
        const name = escapeHTML(src.name || src.id || '');
        if (!src.entries) return t('threat_feeds.source_missing', { name });
        const date = escapeHTML(String(src.updated_at || '').slice(0, 10));
        const line = t('threat_feeds.source_line', { name, entries: escapeHTML(src.entries), date });
        return src.error ? `${line} (${t('threat_feeds.source_failed')})` : line;
    });
    if (status.builtin && status.builtin.active) {
        lines.push(t('threat_feeds.builtin_active', { entries: escapeHTML(status.builtin.entries) }));
    }
    return `<div class="threat-feeds-sources"><strong>${t('threat_feeds.sources_label')}</strong> ${lines.join(' • ')}</div>`;
}

window.openAdvancedDiagnosticsModal = async function() {
    const modalArea = document.getElementById('modal-content-area');
    const overlay = document.getElementById('modal-overlay');
    if (!modalArea || !overlay) return;
    modalArea.classList.add('modal-wide');

    const startTime = performance.now();
    let apiStatus = t('nav.diagnostics.checking_progress');
    let dbStatus = t('nav.diagnostics.checking_progress');
    let pingMs = 0;

    let ctiStats = { monitored_subnets: 0, threat_hits: 0 };
    let feedStatus = null;
    let canaryStats = { active_honey_routes: [], total_triggers: 0 };
    let version = '';

    try {
        const [res, cd, cad, feedData, versionData] = await Promise.all([
            // the diagnostics show the HTTP status itself
            Omnia.api.raw('/api/status'),
            Omnia.api.get('/api/security/threat-intel/stats', { orNull: true }),
            Omnia.api.get('/api/security/canary/stats', { orNull: true }),
            Omnia.api.get('/api/security/threat-intel/status', { orNull: true }),
            Omnia.api.get('/api/system/version', { orNull: true })
        ]);
        pingMs = Math.round(performance.now() - startTime);
        if (res.ok) {
            const data = await res.json();
            apiStatus = data.status === 'online' ? '🟢 Online' : '🟡 ' + data.status;
            dbStatus = data.database_connected ? t('nav.diagnostics.connected') : t('nav.diagnostics.disconnected');
        } else {
            apiStatus = `🔴 HTTP ${res.status}`;
            dbStatus = t('nav.diagnostics.error');
        }
        if (cd) ctiStats = cd.stats || ctiStats;
        if (cad) canaryStats = cad.canary || canaryStats;
        if (feedData) feedStatus = feedData.threat_intel || null;
        if (versionData && versionData.version) version = String(versionData.version);
    } catch (e) {
        apiStatus = '🔴 Offline';
        dbStatus = t('nav.diagnostics.unreachable');
    }

    const storageKeys = Object.keys(localStorage);
    const storageSize = Math.round(JSON.stringify(localStorage).length / 1024);
    const curPrinter = localStorage.getItem('omnia_default_printer_name') || t('nav.diagnostics.system_default');
    const curUser = (typeof currentUser !== 'undefined' && currentUser && currentUser.username) ? currentUser.username : '—';
    const curRole = (typeof currentUser !== 'undefined' && currentUser && currentUser.role) ? currentUser.role : '—';

    modalArea.innerHTML = `
        <div class="us-bb-1px-solid-ln-slate-300 us-pb-10px us-mb-14px">
            <div class="us-d-flex us-jc-space-between us-ai-center">
                <div class="us-d-flex us-ai-center us-gap-10px">
                    <span class="us-fs-1_8rem">🧪</span>
                    <div>
                        <h2 class="us-m-0 us-fs-1_25rem us-fw-700 us-c-fg-slate-900">
                            ${t('nav.diagnostics.advanced_options_system_diagnostics')}
                        </h2>
                        <p class="us-m-2px-0-0-0 us-c-fg-slate-500 us-fs-0_82rem">
                            ${t('nav.diagnostics.real_time_integrity_verification')}
                        </p>
                    </div>
                </div>
                ${version ? `<span class="tech-badge us-bg-bg-sky-100 us-c-fg-sky-700 us-fs-0_78rem">
                    v${escapeHTML(version)}
                </span>` : ''}
            </div>
        </div>

        <!-- Griglia stato servizi e diagnostica -->
        <div class="us-d-grid us-gtc-repeat-auto-fit-minmax-200px-1fr us-gap-10px us-mb-16px">
            <div class="us-bg-bg-slate-50 us-b-1px-solid-ln-slate-200 us-r-6px us-p-10px">
                <div class="us-fs-0_72rem us-c-fg-slate-500 us-fw-700 us-tt-uppercase">Rust Backend</div>
                <div class="us-fs-1rem us-fw-700 us-c-fg-slate-900 us-mt-2px">${escapeHTML(apiStatus)}</div>
                <div class="us-fs-0_74rem us-c-fg-slate-500 us-mt-2px">${t('nav.diagnostics.latency')} <strong>${pingMs} ms (RTT)</strong></div>
            </div>

            <div class="us-bg-bg-slate-50 us-b-1px-solid-ln-slate-200 us-r-6px us-p-10px">
                <div class="us-fs-0_72rem us-c-fg-slate-500 us-fw-700 us-tt-uppercase">SQLite Database</div>
                <div class="us-fs-1rem us-fw-700 us-c-fg-slate-900 us-mt-2px">${dbStatus}</div>
                <div class="us-fs-0_74rem us-c-fg-slate-500 us-mt-2px">${t('nav.diagnostics.file')} <code>omnia_database.db</code></div>
            </div>

            <div class="us-bg-bg-slate-50 us-b-1px-solid-ln-slate-200 us-r-6px us-p-10px">
                <div class="us-fs-0_72rem us-c-fg-slate-500 us-fw-700 us-tt-uppercase">${t('nav.diagnostics.local_storage')}</div>
                <div class="us-fs-1rem us-fw-700 us-c-fg-slate-900 us-mt-2px">${storageSize} KB</div>
                <div class="us-fs-0_74rem us-c-fg-slate-500 us-mt-2px">${storageKeys.length} ${t('nav.diagnostics.keys_browser')}</div>
            </div>

            <div class="us-bg-bg-slate-50 us-b-1px-solid-ln-slate-200 us-r-6px us-p-10px">
                <div class="us-fs-0_72rem us-c-fg-slate-500 us-fw-700 us-tt-uppercase">${t('nav.diagnostics.default_printer')}</div>
                <div class="us-fs-0_88rem us-fw-700 us-c-fg-slate-900 us-mt-2px us-text-overflow-ellipsis us-o-hidden us-ws-nowrap">🖨️ ${escapeHTML(curPrinter)}</div>
                <div class="us-fs-0_74rem us-c-fg-slate-500 us-mt-2px">${t('nav.diagnostics.active_workstation')}</div>
            </div>
        </div>

        <!-- Dettagli Ambiente Operativo -->
        <div class="us-bg-bg-white us-b-1px-solid-ln-slate-200 us-r-6px us-p-12px us-mb-16px us-fs-0_80rem">
            <div class="us-fw-700 us-c-fg-slate-900 us-mb-8px">⚙️ ${t('nav.diagnostics.runtime_workstation_parameters')}</div>
            <div class="us-d-grid us-gtc-1fr-1fr us-gap-8px us-c-fg-slate-700">
                <div>• <strong>${t('nav.diagnostics.logged_user')}</strong> ${escapeHTML(curUser)} (${escapeHTML(curRole)})</div>
                <div>• <strong>${t('nav.diagnostics.host_port')}</strong> ${window.location.host}</div>
                <div>• <strong>${t('nav.diagnostics.screen_resolution')}</strong> ${window.screen.width}x${window.screen.height} (Zoom: ${Math.round((parseFloat(document.body.style.zoom || '1.0')) * 100)}%)</div>
                <div>• <strong>${t('nav.diagnostics.localization')}</strong> ${(window.currentLang || 'de').toUpperCase()}</div>
            </div>
        </div>

        <!-- Passive Cyber Threat Intelligence & Canary Traps (Out-of-Band) -->
        <div class="us-bg-bg-slate-50 us-b-1px-solid-ln-slate-200 us-bl-4px-solid-ln-indigo-700 us-r-6px us-p-12px us-mb-16px">
            <div class="us-d-flex us-jc-space-between us-ai-center us-mb-8px">
                <div class="us-fw-700 us-c-fg-indigo-950 us-fs-0_85rem us-d-flex us-ai-center us-gap-6px">
                    <span>🛡️</span> ${t('nav.diagnostics.passive_threat_intel_canary')}
                </div>
                <span class="us-fs-0_72rem us-bg-bg-indigo-100 us-c-fg-indigo-700 us-p-2px-7px us-r-99px us-fw-700">
                    ${t('nav.diagnostics.zero_interference_out_band')}
                </span>
            </div>
            <div class="us-d-grid us-gtc-repeat-auto-fit-minmax-130px-1fr us-gap-8px us-mb-10px us-fs-0_76rem">
                <div class="us-bg-bg-white us-b-1px-solid-ln-slate-300 us-r-4px us-p-6px-8px">
                    <div class="us-c-fg-slate-500">${t('nav.diagnostics.cti_subnets')}</div>
                    <div class="us-fw-800 us-fs-0_95rem us-c-fg-slate-900">${escapeHTML(ctiStats.monitored_subnets ?? 0)}</div>
                </div>
                <div class="us-bg-bg-white us-b-1px-solid-ln-slate-300 us-r-4px us-p-6px-8px">
                    <div class="us-c-fg-slate-500">${t('nav.diagnostics.decoy_routes')}</div>
                    <div class="us-fw-800 us-fs-0_95rem us-c-fg-slate-900">${(canaryStats.active_honey_routes || []).length || 9}</div>
                </div>
                <div class="us-bg-bg-white us-b-1px-solid-ln-slate-300 us-r-4px us-p-6px-8px">
                    <div class="us-c-fg-slate-500">${t('nav.diagnostics.canary_triggers')}</div>
                    <div class="diag-canary-count ${canaryStats.total_triggers > 0 ? 'is-alert' : 'is-ok'}">${escapeHTML(canaryStats.total_triggers || 0)}</div>
                </div>
            </div>
            ${feedSourcesHtml(feedStatus)}

            <!-- Interactive quick test for an IP / domain (POST, Admin only on the server) -->
            <div data-requires="admin" class="us-bg-bg-white us-b-1px-solid-ln-slate-300 us-r-4px us-p-8px us-fs-0_78rem">
                <div class="us-c-fg-slate-700 us-fw-600 us-mb-6px">
                    ${t('nav.diagnostics.quick_ip_domain_verification')}
                </div>
                <div class="us-d-flex us-gap-6px">
                    <input type="text" id="diag-cti-input" placeholder="${t('nav.diagnostics.verify_placeholder')}" class="us-f-1 us-p-5px-8px us-fs-0_78rem us-b-1px-solid-ln-slate-300 us-r-4px">
                    <button type="button" class="btn btn-sm" data-on-click="runQuickCtiTest">
                        ${t('nav.diagnostics.verify')}
                    </button>
                </div>
                <div id="diag-cti-output" class="us-mt-6px us-fs-0_75rem us-d-none"></div>
            </div>
        </div>

        <!-- Diagnostic actions -->
        <div class="us-d-flex us-gap-8px us-fwr-wrap us-mb-12px">
            <button type="button" class="btn btn-sm" data-on-click="testNetworkConnections">
                ${t('nav.diagnostics.rerun_live_ping_test')}
            </button>
            <button type="button" class="btn btn-sm" data-on-click="openPrinterFromDiagnostics">
                ${t('nav.diagnostics.printer_configuration')}
            </button>
            <button type="button" class="btn btn-sm" data-on-click="openClearCacheModal">
                ${t('nav.diagnostics.clear_cache')}
            </button>
        </div>

        <div class="us-d-flex us-jc-flex-end us-bt-1px-solid-ln-slate-200 us-pt-10px">
            <button type="button" class="panel-btn primary" data-on-click="closeDiagnosticsModal">
                ${t('nav.diagnostics.close')}
            </button>
        </div>
    `;

    overlay.style.display = 'flex';
};

window.runQuickCtiTest = async function() {
    const input = document.getElementById('diag-cti-input');
    const output = document.getElementById('diag-cti-output');
    if (!input || !output) return;

    const val = (input.value || '').trim();
    if (!val) {
        output.style.display = 'block';
        output.style.color = 'var(--fg-red-600)';
        output.textContent = t('nav.diagnostics.enter_valid_ip_address');
        return;
    }

    output.style.display = 'block';
    output.style.color = 'var(--fg-indigo-700)';
    output.textContent = t('nav.diagnostics.checking_progress');

    const isIp = /^([0-9]{1,3}\.){3}[0-9]{1,3}$/.test(val);

    try {
        if (isIp) {
            const data = await Omnia.api.post('/api/security/threat-intel/check', { ip: val });
            if (data.is_threat) {
                const det = data.details || {};
                output.style.color = 'var(--fg-red-600)';
                output.innerHTML = `<strong>${t('nav.diagnostics.threat_detected')}</strong> ${escapeHTML(det.feed || '')}: ${escapeHTML(det.threat || '')} (${escapeHTML(det.severity || 'HIGH')})`;
            } else {
                const det = data.details || {};
                output.style.color = 'var(--fg-green-600)';
                output.innerHTML = `<strong>${t('nav.diagnostics.safe')}</strong> ${escapeHTML(t('nav.diagnostics.no_match_known_cti'))}`;
            }
        } else {
            const data = await Omnia.api.post('/api/security/dga/check', { domain: val });
            const a = data.analysis || {};
            if (a.is_dga) {
                output.style.color = 'var(--fg-red-600)';
                output.innerHTML = `<strong>${t('nav.diagnostics.suspected_dga_malware')}</strong> (${escapeHTML(t('nav.diagnostics.score'))}: ${(a.score * 100).toFixed(0)}%, ${escapeHTML(t('nav.diagnostics.entropy'))}: ${escapeHTML(a.entropy)})`;
            } else if (a.verdict === 'SUSPICIOUS') {
                output.style.color = 'var(--fg-amber-700)';
                output.innerHTML = `<strong>${t('nav.diagnostics.unusual_pattern')}</strong> (${escapeHTML(t('nav.diagnostics.score'))}: ${(a.score * 100).toFixed(0)}%, ${escapeHTML(t('nav.diagnostics.entropy'))}: ${escapeHTML(a.entropy)})`;
            } else {
                output.style.color = 'var(--fg-green-600)';
                output.innerHTML = `<strong>${t('nav.diagnostics.legitimate_pattern')}</strong> ${t('nav.diagnostics.normal_linguistic_pattern_no')} (${escapeHTML(t('nav.diagnostics.entropy'))}: ${escapeHTML(a.entropy)})`;
            }
        }
    } catch(err) {
        output.style.color = 'var(--fg-red-600)';
        output.textContent = t('nav.diagnostics.verification_error') + err.message;
    }
};

})();
