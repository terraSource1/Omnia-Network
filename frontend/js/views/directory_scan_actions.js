// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Omnia Scan: Target Selection, Extension Discovery, Audit Run, Results & Quarantine
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window, document) {
    'use strict';
    Omnia.dirScan = Omnia.dirScan || {};

    const { renderDirectoryScanView } = Omnia.dirScan;

    window.clearUploadedScanFiles = function(reRender = true) {
        Omnia.dirScan.uploadedFiles = null;
        Omnia.dirScan.uploadedFolderName = '';
        const folderPicker = document.getElementById('dir-native-folder-picker');
        if (folderPicker) folderPicker.value = '';
        const filesPicker = document.getElementById('dir-native-files-picker');
        if (filesPicker) filesPicker.value = '';
        if (reRender) renderDirectoryScanView();
    };

    window.handleDirectoryPickerChange = function(event) {
        const files = (event && event.target && event.target.files) || document.getElementById('dir-native-folder-picker')?.files || document.getElementById('dir-native-files-picker')?.files;
        if (!files || files.length === 0) return;
        Omnia.dirScan.uploadedFiles = Array.from(files);
        const firstFile = files[0];
        let folderName = '';
        if (firstFile.webkitRelativePath) {
            folderName = firstFile.webkitRelativePath.split('/')[0];
        } else if (files.length === 1) {
            folderName = firstFile.name;
        } else {
            folderName = t('dirscan.upload.n_files', { count: files.length });
        }
        Omnia.dirScan.uploadedFolderName = folderName;

        if (typeof window.showToast === 'function') {
            window.showToast(t('dirscan.upload.folder_loaded', { count: files.length, folder: folderName }), 'success');
        }
        renderDirectoryScanView();
    };

    window.handleDirectoryDrop = function(event) {
        event.preventDefault();
        const dt = event.dataTransfer;
        if (!dt || !dt.files || dt.files.length === 0) return;
        Omnia.dirScan.uploadedFiles = Array.from(dt.files);
        Omnia.dirScan.uploadedFolderName = dt.files.length === 1 ? dt.files[0].name : t('dirscan.upload.n_items', { count: dt.files.length });
        if (typeof window.showToast === 'function') {
            window.showToast(t('dirscan.upload.items_loaded', { count: dt.files.length }), 'success');
        }
        renderDirectoryScanView();
    };

    window.switchDirectoryScanTarget = function(type) {
        Omnia.dirScan.targetType = type;
        renderDirectoryScanView();
    };

    window.clearDirTerminal = function() {
        const consoleEl = document.getElementById('dir-scan-terminal-console');
        if (consoleEl) consoleEl.innerHTML = `<div class="us-c-fg-slate-500">${t('dirscan.console.cleared')}</div>`;
    };

    window.discoverDirectoryExtensions = async function(evt) {
        const path = document.getElementById('dir-scan-local-path')?.value || '.';
        const btn = evt?.target || document.getElementById('discover-extensions-btn');
        if (btn) btn.innerText = t('dirscan.local.detecting');
        try {
            const data = await Omnia.api.get(`/api/security/directory-extensions?path=${encodeURIComponent(path)}`, { orNull: true });
            if (data) {
                if (data.extensions && data.extensions.length > 0) {
                    Omnia.dirScan.availableExtensions = data.extensions;
                    Omnia.dirScan.selectedExtensions = new Set(data.extensions);
                    if (typeof window.showToast === 'function') window.showToast(t('dirscan.local.extensions_found', { count: data.extensions.length }), 'success');
                    renderDirectoryScanView();
                    return;
                }
            }
        } catch(e) {}
        if (btn) btn.innerText = t('dirscan.local.detect_extensions');
    };

    // What the scan recorded in the threat list (`threat_alerts` of the scan answer), with a link to it
    function renderThreatAlertsNotice(alerts) {
        if (!alerts || !Array.isArray(alerts.threats) || alerts.threats.length === 0) return '';
        const recorded = Number(alerts.recorded) || 0;
        let text = t('scan_alerts.already_handled');
        if (recorded > 0) text = t(alerts.alert_sent ? 'scan_alerts.recorded_alert_sent' : 'scan_alerts.recorded_no_new_alert', { count: recorded });
        if (recorded > 0 && typeof window.updateNetworkNotifications === 'function') window.updateNetworkNotifications();
        return `
            <div class="scan-alerts-notice" role="status">
                <span>${escapeHTML(text)}</span>
                <button type="button" class="panel-btn scan-alerts-link" data-on-click="handleNotificationBellClick">${escapeHTML(t('scan_alerts.open_threat_list'))}</button>
            </div>`;
    }

    function renderScanResults(data) {
        const consoleEl = document.getElementById('dir-scan-terminal-console');
        const threatsCard = document.getElementById('dir-scan-threats-card');

        if (!data || data.status !== 'success') {
            if (threatsCard) threatsCard.style.display = 'none';
            if (data && data.detail && consoleEl) {
                consoleEl.innerHTML += `<div class="us-c-fg-red-500">${t('dirscan.console.error', { error: escapeHTML(data.detail) })}</div>`;
            }
            return;
        }

        if (data.logs && data.logs.length > 0 && consoleEl) {
            consoleEl.innerHTML = data.logs.map((log, i) => {
                const isAlert = log.includes('ALLARME') || log.includes('ALARM') || log.includes('CRITICO') || log.includes('KRITISCH') || log.includes('FEHLER') || log.includes('ERROR');
                const tone = isAlert ? ' is-alert' : (log.startsWith('$') ? ' is-command' : '');
                return `<div class="dir-log-line${tone}">${escapeHTML(window.serverText((data.logs_msg || [])[i], log))}</div>`;
            }).join('');
        }

        if (threatsCard) {
            if (data.threats && data.threats.length > 0) {
                threatsCard.style.display = 'block';
                threatsCard.innerHTML = `
                    <div class="workspace-panel us-p-16px us-bl-4px-solid-ln-red-500 us-bg-bg-rose-50">
                        <h3 class="us-m-0-0-8px-0 us-c-fg-red-600 us-fs-0_95rem us-fw-800">${t('dirscan.results.threats_detected', { count: data.threats.length })}</h3>
                        ${renderThreatAlertsNotice(data.threat_alerts)}
                        <div class="us-d-flex us-fd-column us-gap-10px">
                            ${data.threats.map((threat, idx) => `
                                <div class="us-fs-0_8rem us-c-fg-red-800 us-bg-bg-white us-p-10px-12px us-r-6px us-b-1px-solid-ln-red-200 us-d-flex us-jc-space-between us-ai-center us-gap-8px us-fwr-wrap">
                                    <div class="us-f-1 us-minw-250px">
                                        <div><strong>[${escapeHTML(threat.threat_type || 'THREAT')}]</strong>: ${escapeHTML(window.serverText(threat.detail_msg, threat.detail || ''))}</div>
                                        ${threat.explanation_key && window.tOpt(threat.explanation_key) ? `<div class="scan-threat-explanation">${escapeHTML(window.tOpt(threat.explanation_key))}</div>` : ''}
                                        <div class="us-ff-font-mono us-fs-0_74rem us-c-fg-slate-500 us-mt-2px">${t('dirscan.results.file_label')} ${escapeHTML(threat.file || '')}</div>
                                        ${threat.sha256 ? `<div class="us-ff-font-mono us-fs-0_72rem us-c-fg-sky-600 us-mt-2px">SHA256: <code>${escapeHTML(threat.sha256)}</code></div>` : ''}
                                    </div>
                                    ${threat.file && !threat.file.includes(':') ? `
                                        <button class="btn btn-danger btn-sm" id="quarantine-btn-${idx}" data-on-click="quarantineFile" data-args="${escapeHTML(JSON.stringify([threat.file, `quarantine-btn-${idx}`, threat.sandbox_path || '']))}">
                                            ${t('dirscan.results.quarantine_button')}
                                        </button>
                                    ` : ''}
                                </div>
                            `).join('')}
                        </div>
                    </div>
                `;
            } else {
                threatsCard.style.display = 'block';
                threatsCard.innerHTML = `
                    <div class="workspace-panel us-p-14px us-bl-4px-solid-ln-emerald-500 us-bg-bg-green-50">
                        <div class="us-c-fg-green-800 us-fw-700 us-fs-0_90rem">${t('dirscan.results.no_threats')}</div>
                    </div>
                `;
            }
        }
    }

    window.startDirectoryScanAudit = async function() {
        const targetType = Omnia.dirScan.targetType;
        const consoleEl = document.getElementById('dir-scan-terminal-console');
        const activeLang = (window.currentLang || (window.getSystemLanguage ? window.getSystemLanguage() : 'it')).toLowerCase();
        if (!consoleEl) return;

        const allButtons = document.querySelectorAll('.omnia-scan-action-btn');
        allButtons.forEach(btn => {
            btn.disabled = true;
            btn.dataset.prevHtml = btn.innerHTML;
            btn.innerHTML = `<span>${t('dirscan.action.scan_in_progress')}</span>`;
            btn.setAttribute('aria-busy', 'true');
        });

        const restoreButtons = () => {
            allButtons.forEach(btn => {
                btn.disabled = false;
                if (btn.dataset.prevHtml) btn.innerHTML = btn.dataset.prevHtml;
                btn.removeAttribute('aria-busy');
            });
        };

        try {
            consoleEl.innerHTML = `<div class="us-c-fg-sky-400">[${new Date().toLocaleTimeString()}] ${t('dirscan.console.audit_start', { target: targetType.toUpperCase() })}</div>`;

            // 1. Scansione URL (Requirement #2)
            if (targetType === 'url') {
                const urlVal = (document.getElementById('dir-scan-url-input')?.value || Omnia.dirScan.scanUrl || '').trim();
                if (!urlVal) {
                    consoleEl.innerHTML += `<div class="us-c-fg-red-500">[!] ${t('dirscan.url.invalid')}</div>`;
                    return;
                }
                try {
                    const { ok, status, data } = await Omnia.api.post('/api/security/scan-url',
                        { url: urlVal, lang: activeLang, download_sample: true }, { withStatus: true });
                    if (!ok) throw new Error(data.detail || `HTTP Error ${status}`);
                    renderScanResults(data);
                } catch (e) {
                    consoleEl.innerHTML += `<div class="us-c-fg-red-500">${t('dirscan.console.url_error', { error: escapeHTML(e?.message || String(e)) })}</div>`;
                }
                return;
            }

            // 2. Scansione File caricati dal browser
            if (targetType === 'directory' && Omnia.dirScan.uploadedFiles && Omnia.dirScan.uploadedFiles.length > 0) {
                const formData = new FormData();
                for (let i = 0; i < Omnia.dirScan.uploadedFiles.length; i++) {
                    formData.append('files', Omnia.dirScan.uploadedFiles[i]);
                }
                formData.append('lang', activeLang);

                consoleEl.innerHTML = `<div class="us-c-fg-sky-400">[${new Date().toLocaleTimeString()}] [OMNIA UPLOAD] ${t('dirscan.console.uploading', { count: Omnia.dirScan.uploadedFiles.length })}</div>`;

                try {
                    const { ok, status, data } = await Omnia.api.post('/api/security/scan-uploaded-files', formData, { withStatus: true });
                    if (!ok) {
                        const tooLarge = t('dirscan.upload.too_large');
                        throw new Error(data.code === 'upload_too_large' ? tooLarge : (data.detail || `HTTP Error ${status}`));
                    }
                    renderScanResults(data);
                } catch(e) {
                    consoleEl.innerHTML += `<div class="us-c-fg-red-500">${t('dirscan.console.upload_error', { error: escapeHTML(e?.message || String(e)) })}</div>`;
                }
                return;
            }

            // 3. Scansione Directory locale o IP
            const payload = {
                target_type: targetType,
                target_path: document.getElementById('dir-scan-local-path')?.value,
                target_url: targetType === 'url' ? document.getElementById('dir-scan-url-input')?.value : null,
                selected_extensions: Array.from(Omnia.dirScan.selectedExtensions),
                ip_address: document.getElementById('dir-scan-ip-address')?.value,
                ip_port: parseInt(document.getElementById('dir-scan-ip-port')?.value || '22', 10),
                lang: activeLang
            };

            try {
                const { ok, status, data } = await Omnia.api.post('/api/security/scan-directory', payload, { withStatus: true });
                if (!ok) throw new Error(data.code === 'scan_server_target_removed' ? t('dirscan.server_moved') : (data.detail || `HTTP Error ${status}`));
                renderScanResults(data);
            } catch(e) {
                consoleEl.innerHTML += `<div class="us-c-fg-red-500">${t('dirscan.console.error', { error: escapeHTML(e?.message || String(e)) })}</div>`;
            }
        } finally {
            restoreButtons();
        }
    };

    window.quarantineFile = async function(filePath, btnId, sandboxPath) {
        const btn = document.getElementById(btnId);
        if (btn) {
            btn.disabled = true;
            btn.innerText = t('dirscan.quarantine.isolating');
        }

        try {
            const { ok, status, data } = await Omnia.api.post('/api/security/quarantine-file',
                { file_path: filePath, sandbox_path: sandboxPath || null }, { withStatus: true });
            if (ok && data.status === 'success') {
                if (typeof window.showToast === 'function') {
                    window.showToast(t('dirscan.quarantine.success', { path: data.quarantine_path }), 'success');
                    if (Omnia.dirScan.quarantine) Omnia.dirScan.quarantine.reload();
                }
                if (btn) {
                    btn.innerText = t('dirscan.quarantine.done');
                    btn.style.background = 'var(--bg-green-700)';
                    btn.style.borderColor = 'var(--ln-green-800)';
                }
            } else {
                const reasons = {
                    quarantine_protected_path: t('dirscan.quarantine.protected_path'),
                    quarantine_not_a_threat: t('dirscan.quarantine.not_a_threat')
                };
                const adminOnly = t('dirscan.quarantine.admin_only');
                throw new Error(reasons[data.code] || (status === 403 ? adminOnly : (data.detail || t('dirscan.quarantine.failed'))));
            }
        } catch (err) {
            if (typeof window.showToast === 'function') window.showToast(err.message, 'error');
            if (btn) {
                btn.disabled = false;
                btn.innerText = t('dirscan.quarantine.retry');
            }
        }
    };

})(window, document);
