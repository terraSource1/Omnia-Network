// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Server Monitor: Server Actions, Remote Server Modal & Test Alert
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function () {
    'use strict';

    window.triggerServerDiskCleanup = async function () {
        const confirmed = await window.showConfirmDialog({ message: t('server_confirm_cleanup'), danger: true, confirmText: t('server_btn_cleanup_disk') });
        if (!confirmed) return;
        try {
            const { ok, data } = await Omnia.api.post('/api/server/actions/cleanup-disk', undefined, { withStatus: true });
            if (ok) {
                if (typeof window.showToast === 'function') {
                    window.showToast(data.message || t('server.monitor.cleanup_done'), 'success');
                }
                await window.fetchServerTelemetry(false);
            } else {
                throw new Error(data.detail || t('server.monitor.cleanup_failed'));
            }
        } catch (err) {
            window.showAlertDialog({ message: t('server.monitor.disk_error', { error: err.message }), variant: 'error' });
        }
    };

    window.triggerServerTestRestore = async function () {
        const targetContainer = document.getElementById('server-test-restore-results');
        const loadingMsg = t('server_restore_simulating');
        if (targetContainer) {
            targetContainer.innerHTML = `<div class="us-p-12px us-bg-bg-blue-50 us-c-fg-blue-800 us-r-6px us-fs-0_85rem us-fw-600">${loadingMsg}</div>`;
        }
        try {
            const { ok, data } = await Omnia.api.post('/api/server/actions/test-backup-restore', undefined, { withStatus: true });
            if (ok && data.status === 'success') {
                if (typeof window.showToast === 'function') {
                    const toastMsg = t('server_toast_restore_success');
                    window.showToast(toastMsg, 'success');
                }
                if (targetContainer) {
                    targetContainer.innerHTML = `
                        <div class="us-p-14px us-bg-bg-green-50 us-b-1px-solid-ln-green-300 us-r-6px us-fs-0_84rem us-c-fg-green-700">
                            <strong>${escapeHTML(data.message)}</strong><br>
                            ${escapeHTML(t('server_restore_backup_tested'))} <code>${escapeHTML(data.backup_tested)}</code><br>
                            ${escapeHTML(t('server_restore_tables_verified'))} <strong>${escapeHTML(data.tables_verified)}</strong>
                        </div>
                    `;
                }
            } else {
                throw new Error(data.message || data.detail || t('server.monitor.restore_test_failed'));
            }
        } catch (err) {
            if (targetContainer) {
                targetContainer.innerHTML = `<div class="us-p-12px us-bg-bg-red-50 us-b-1px-solid-ln-red-300 us-c-fg-red-800 us-r-6px us-fs-0_85rem">${t('server.monitor.restore_test_error', { error: escapeHTML(err.message) })}</div>`;
            } else if (typeof window.showToast === 'function') {
                // started from another tab (the top button): the result box is not on screen
                window.showToast(t('server.monitor.restore_test_error', { error: err.message }), 'error', 8000);
            }
        }
    };

    window.triggerKillProcess = async function (pid, name) {
        const confirmMsg = t('server_confirm_kill').replace('{name}', name).replace('{pid}', pid);
        const confirmed = await window.showConfirmDialog({ message: confirmMsg, danger: true, confirmText: t('server.monitor.kill_confirm_button') });
        if (!confirmed) return;
        try {
            const { ok, data } = await Omnia.api.post('/api/server/actions/kill-orphan', { pid: pid }, { withStatus: true });
            if (ok) {
                if (typeof window.showToast === 'function') {
                    window.showToast(data.message, 'success');
                }
                await window.fetchServerTelemetry(false);
            } else {
                throw new Error(data.detail || t('server.monitor.kill_failed'));
            }
        } catch (err) {
            window.showAlertDialog({ message: err.message, variant: 'error' });
        }
    };

    window.triggerCheckUpdates = async function () {
        try {
            const data = await Omnia.api.post('/api/server/actions/check-updates').catch(Omnia.api.errorBody);
            window.showAlertDialog(window.Omnia.serverUpdatesText(data));
        } catch (err) {
            window.showAlertDialog({ message: t('server.monitor.updates_error', { error: err.message }), variant: 'error' });
        }
    };

    // The update check in the user's language: a check that could not run never reads "up to date"
    window.Omnia.serverUpdatesText = function (data) {
        const d = data || {};
        if (d.status === 'not_supported') return t('server.monitor.updates_not_supported');
        if (d.status === 'not_checked') return t('server.monitor.updates_not_checked');
        if (d.status === 'success' && d.package_manager === 'apt') {
            return t('server.monitor.updates_pending', { count: Number(d.pending_updates_count) || 0 });
        }
        return d.detail || d.message || t('server.monitor.updates_checked');
    };

    window.triggerServerActionRefresh = async function () {
        await window.fetchServerTelemetry(true);
    };

    // The commands shown to start the server agent (backend/tools/omnia_server_agent.py). The
    // agent adds the telemetry path to --omnia-url itself and sends --token as X-Server-Token:
    // the server's own token (Server agent tokens, T-013). backend/tests/test_server_agent_command.py
    // parses the start command with the script's own parser.
    Omnia.serverAgent = {
        downloadCommand(origin) {
            return `curl -sSL ${origin}/api/server/agent/script -o omnia_server_agent.py`;
        },
        startCommand(origin) {
            // the token goes in the environment, not on the command line (visible to every local user in ps)
            return `OMNIA_SERVER_TOKEN="<TOKEN>" python3 omnia_server_agent.py --omnia-url "${origin}" --server-id "server-01" --server-name "Server 01" --site "Site 1" --interval 2`;
        }
    };

    // Modal: Connect Remote Server (Multi-Sede Onboarding)
    window.openConnectRemoteServerModal = async function () {
        // the employee-monitoring notice comes before the agent's commands and download (session 20a)
        if (Omnia.monitoringNotice && !(await Omnia.monitoringNotice.ensure('server'))) return;
        const existing = document.getElementById('omnia-connect-remote-server-modal');
        if (existing) existing.remove();

        const origin = window.location.origin || 'http://127.0.0.1:8000';

        const modal = document.createElement('div');
        modal.id = 'omnia-connect-remote-server-modal';
        modal.style.position = 'fixed';
        modal.style.top = '0';
        modal.style.left = '0';
        modal.style.width = '100vw';
        modal.style.height = '100vh';
        modal.style.background = 'rgba(15, 23, 42, 0.7)';
        modal.style.backdropFilter = 'blur(4px)';
        modal.style.zIndex = '99999';
        modal.style.display = 'flex';
        modal.style.alignItems = 'center';
        modal.style.justifyContent = 'center';
        modal.style.padding = '20px';

        modal.innerHTML = `
            <div class="us-bg-bg-white us-r-10px us-maxw-680px us-w-100pc us-sh-0-20px-25px-5px-rgba-0-0-0-0_2 us-o-hidden us-b-1px-solid-ln-slate-300 us-ff-font-sans">
                <div class="us-bg-bg-slate-900 us-p-18px-24px us-c-fg-white us-d-flex us-jc-space-between us-ai-center">
                    <div>
                        <h2 class="us-m-0 us-fs-1_15rem us-fw-800 us-ls-0_3px">
                            ${t('server_modal_title')}
                        </h2>
                        <p class="us-m-4px-0-0-0 us-fs-0_8rem us-c-fg-slate-400">
                            ${t('server_modal_subtitle')}
                        </p>
                    </div>
                    <button class="btn btn-sm" data-on-click="closeConnectRemoteServerModal">
                        ${t('server_modal_btn_close')}
                    </button>
                </div>

                <div class="us-p-24px us-maxh-calc-85vh-120px us-oy-auto us-c-fg-slate-700 us-fs-0_85rem us-lh-1_5">
                    <div class="us-bg-bg-blue-50 us-bl-4px-solid-ln-blue-500 us-p-12px-16px us-r-4px us-mb-18px">
                        <strong class="us-c-fg-blue-800">${t('server_modal_how_title')}</strong>
                        <p class="us-m-6px-0-0-0 us-c-fg-blue-900 us-fs-0_82rem">
                            ${t('server_modal_how_desc')}
                        </p>
                    </div>

                    ${Omnia.monitoringNotice ? Omnia.monitoringNotice.shortHtml() : ''}

                    <h3 class="us-fs-0_95rem us-fw-700 us-c-fg-slate-900 us-m-16px-0-8px-0">
                        ${t('server_modal_step1_title')}
                    </h3>
                    <p class="us-m-0-0-8px-0 us-fs-0_82rem us-c-fg-slate-500">
                        ${t('server_modal_step1_desc')}
                    </p>
                    <div class="us-bg-bg-slate-900 us-c-fg-sky-400 us-p-10px-14px us-r-6px us-ff-font-mono us-fs-0_8rem us-ox-auto us-mb-16px">
                        ${escapeHTML(Omnia.serverAgent.downloadCommand(origin))}
                    </div>

                    <h3 class="us-fs-0_95rem us-fw-700 us-c-fg-slate-900 us-m-16px-0-8px-0">
                        ${t('server_modal_step2_title')}
                    </h3>
                    <p class="us-m-0-0-8px-0 us-fs-0_82rem us-c-fg-slate-500">
                        ${escapeHTML(t('server_modal_step2_desc'))}
                    </p>
                    <div class="us-bg-bg-slate-900 us-c-fg-green-400 us-p-10px-14px us-r-6px us-ff-font-mono us-fs-0_8rem us-ox-auto us-mb-18px">
                        ${escapeHTML(Omnia.serverAgent.startCommand(origin))}
                    </div>

                    <h3 class="us-fs-0_95rem us-fw-700 us-c-fg-slate-900 us-m-16px-0-8px-0">
                        ${t('server_modal_step3_title')}
                    </h3>
                    <p class="us-m-0-0-16px-0 us-fs-0_82rem us-c-fg-slate-500">
                        ${t('server_modal_step3_desc')}
                    </p>

                    <div class="us-d-flex us-jc-flex-end us-gap-10px us-bt-1px-solid-ln-slate-200 us-pt-16px">
                        <button class="btn btn-primary" data-on-click="downloadAgentScriptDirect">
                            ${t('server_modal_btn_download')}
                        </button>
                        <button class="btn" data-on-click="closeConnectRemoteServerModal">
                            ${t('server_modal_btn_done')}
                        </button>
                    </div>
                </div>
            </div>
        `;

        document.body.appendChild(modal);
    };

    window.closeConnectRemoteServerModal = function () {
        const modal = document.getElementById('omnia-connect-remote-server-modal');
        if (modal) modal.remove();
    };

    window.downloadAgentScriptDirect = function () {
        window.open('/api/server/agent/script', '_blank');
    };

    // Toggle NOC Wallboard Mode (Full-screen high-contrast dark dashboard for NOC wall displays)

    window.sendDiagnosticTestAlert = async function () {
        // a real alarm goes out on every channel (e-mail, Telegram, webhook): only when asked twice
        if (!(await window.showConfirmDialog({ message: t('server.monitor.test_alert_confirm'), confirmText: t('server_btn_test_alert') }))) return;
        try {
            const { ok, data } = await Omnia.api.post('/api/server/actions/send-test-alert', undefined, { withStatus: true });
            if (ok) {
                if (typeof window.showToast === 'function') {
                    window.showToast(t('server_toast_alert_sent'), 'warning');
                }
                await window.fetchServerTelemetry(false);
            } else {
                throw new Error(data.detail || t('server.monitor.test_alert_failed'));
            }
        } catch (err) {
            window.showAlertDialog({ message: t('server.monitor.test_alert_error', { error: err.message }), variant: 'error' });
        }
    };

})();
