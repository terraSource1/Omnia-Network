// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Omnia Scan (VirusTotal-inspired Deep Security Scanner)
// Conforme alle regole architetturali Omnia Network: English source identifiers, decoupled i18n

(function(window, document) {
    'use strict';
    Omnia.dirScan = Omnia.dirScan || {};

    Omnia.dirScan.targetType = Omnia.dirScan.targetType || 'directory';
    Omnia.dirScan.availableExtensions = Omnia.dirScan.availableExtensions || ['.exe', '.sh', '.py', '.bin', '.elf', '.dll', '.php', '.js', '.bat', '.zip', '.ps1'];
    Omnia.dirScan.selectedExtensions = Omnia.dirScan.selectedExtensions || new Set(['.exe', '.sh', '.py', '.bin', '.elf', '.dll', '.php', '.js', '.bat', '.zip', '.ps1']);
    Omnia.dirScan.scanUrl = Omnia.dirScan.scanUrl || '';

    async function renderDirectoryScanView(content) {
        content = content || getAppContentArea();
        if (!content) return;

        // the SERVER target is gone (session 19l): Linux servers are in Endpoint, SSH inventory
        if (!['directory', 'url', 'ip'].includes(Omnia.dirScan.targetType)) Omnia.dirScan.targetType = 'directory';
        const targetType = Omnia.dirScan.targetType;

        content.innerHTML = `
            <div class="us-d-flex us-fd-column us-gap-16px us-w-100pc us-maxw-1200px us-m-0-auto">
                
                <!-- OMNIA SCAN HERO CONTAINER (Stile Omnia: Chiaro, Elegante, Non Nero) -->
                <div class="workspace-panel us-bg-bg-white us-b-1px-solid-ln-slate-300 us-r-16px us-p-28px-24px-22px-24px us-sh-0-4px-20px-rgba-15-23-42-0_05 us-d-flex us-fd-column us-ai-center us-ta-center us-gap-18px">
                    
                    <!-- Header Omnia Scan: Clean Minimalist Enterprise Brand -->
                    <div class="us-d-flex us-fd-column us-ai-center us-gap-6px">
                        <h1 class="us-m-0 us-fs-2rem us-fw-800 us-ls-1px us-c-fg-slate-900 us-ff-font-sans us-tt-uppercase">
                            OMNIA <span class="us-c-fg-sky-600">SCAN</span>
                        </h1>
                        <p class="us-m-0 us-maxw-680px us-c-fg-slate-600 us-fs-0_90rem us-lh-1_45">
                            ${t('dirscan.header.subtitle')}
                        </p>
                    </div>

                    <!-- Tab Bar: Clean Enterprise Tabs -->
                    <div class="us-d-flex us-jc-center us-w-100pc us-maxw-650px us-bb-2px-solid-ln-slate-200 us-mt-4px">
                        <button class="btn btn-ghost u-flex-1" aria-pressed="${targetType === 'directory' ? 'true' : 'false'}" data-on-click="switchDirectoryScanTarget" data-args='["directory"]'>
                            ${t('dirscan.target.file_folder')}
                        </button>
                        <button class="btn btn-ghost u-flex-1" aria-pressed="${targetType === 'url' ? 'true' : 'false'}" data-on-click="switchDirectoryScanTarget" data-args='["url"]'>
                            ${t('dirscan.target.url')}
                        </button>
                        <button class="btn btn-ghost u-flex-1" aria-pressed="${targetType === 'ip' ? 'true' : 'false'}" data-on-click="switchDirectoryScanTarget" data-args='["ip"]'>
                            ${t('dirscan.target.search_ip')}
                        </button>
                    </div>

                    <!-- AREA CENTRALE INTERATTIVA: Sfondo chiaro Omnia (#f8fafc) e Layout Minimale Professionale -->
                    <div class="us-w-100pc us-maxw-800px us-minh-210px us-d-flex us-fd-column us-jc-center us-ai-center us-b-2px-dashed-ln-slate-400 us-r-12px us-bg-bg-slate-50 us-p-24px-20px us-pos-relative us-transition-all-0_2s" data-on-dragover="onDirDropzoneDragOver" data-on-dragleave="onDirDropzoneDragLeave" data-on-drop="handleDirectoryDrop" data-args='["$event"]'>
                        
                        ${targetType === 'directory' ? `
                            <!-- SCHERMATA FILE -->
                            <div class="us-d-flex us-fd-column us-ai-center us-gap-14px us-w-100pc">
                                
                                <div class="us-d-flex us-jc-center us-ai-center us-c-fg-sky-600 us-mb-2px">
                                    <svg width="38" height="38" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
                                        <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/>
                                        <polyline points="17 8 12 3 7 8"/>
                                        <line x1="12" y1="3" x2="12" y2="15"/>
                                    </svg>
                                </div>
                                
                                <div>
                                    <input type="file" id="dir-native-folder-picker" webkitdirectory directory multiple class="us-d-none" data-on-change="handleDirectoryPickerChange" data-args='["$event"]'>
                                    <input type="file" id="dir-native-files-picker" multiple class="us-d-none" data-on-change="handleDirectoryPickerChange" data-args='["$event"]'>
                                    
                                    <div class="us-d-flex us-gap-10px us-jc-center us-fwr-wrap">
                                        <button class="btn" data-on-click="openDirScanPicker" data-args='["dir-native-files-picker"]'>
                                            ${t('dirscan.upload.select_files')}
                                        </button>
                                        <button class="btn" data-on-click="openDirScanPicker" data-args='["dir-native-folder-picker"]'>
                                            ${t('dirscan.upload.upload_folder')}
                                        </button>
                                    </div>
                                    <div class="us-c-fg-slate-500 us-fs-0_78rem us-mt-8px">
                                        ${t('dirscan.upload.drop_hint')}
                                    </div>
                                </div>

                                ${Omnia.dirScan.uploadedFiles && Omnia.dirScan.uploadedFiles.length > 0 ? `
                                    <div class="us-bg-bg-sky-50 us-b-1px-solid-ln-sky-600 us-r-8px us-p-10px-16px us-d-flex us-jc-space-between us-ai-center us-w-100pc us-maxw-580px us-mt-6px">
                                        <div class="us-ta-left">
                                            <div class="us-fs-0_86rem us-fw-700 us-c-fg-sky-700">
                                                ${t('dirscan.upload.files_loaded', { count: Omnia.dirScan.uploadedFiles.length, folder: `<code>${escapeHTML(Omnia.dirScan.uploadedFolderName || t('dirscan.upload.folder'))}</code>` })}
                                            </div>
                                            <div class="us-fs-0_74rem us-c-fg-slate-500 us-mt-2px">
                                                ${t('dirscan.upload.ready')}
                                            </div>
                                        </div>
                                        <div class="us-d-flex us-ai-center us-gap-8px">
                                            <button class="btn omnia-scan-action-btn" data-on-click="startDirectoryScanAudit">
                                                ${t('dirscan.action.start_scan')}
                                            </button>
                                            <button class="btn btn-danger btn-sm" data-on-click="clearUploadedScanFiles">
                                                ${t('dirscan.upload.remove')}
                                            </button>
                                        </div>
                                    </div>
                                ` : ''}

                                <!-- Percorso locale su Server (Direktscan) -->
                                <div class="us-w-100pc us-bt-1px-solid-ln-slate-200 us-pt-12px us-mt-4px us-d-flex us-fd-column us-gap-6px us-ta-left">
                                    <div class="us-d-flex us-jc-space-between us-ai-center us-fwr-wrap us-gap-6px">
                                        <label class="us-fs-0_76rem us-fw-700 us-c-fg-slate-600">
                                            ${t('dirscan.local.path_label')}
                                        </label>
                                    </div>
                                    <div class="us-d-flex us-gap-8px">
                                        <input type="text" id="dir-scan-local-path" value="${escapeHTML(Omnia.dirScan.localScanPath || '')}" placeholder="/srv/share/folder" class="us-f-1 us-p-8px-12px us-b-1px-solid-ln-slate-300 us-bg-bg-white us-c-fg-slate-900 us-r-6px us-ff-font-mono us-fs-0_84rem" data-on-input="onDirLocalPathInput">
                                        <button class="btn btn-sm" id="discover-extensions-btn" data-on-click="discoverDirectoryExtensions" data-args='["$event"]'>
                                            ${t('dirscan.local.detect_extensions')}
                                        </button>
                                        <button class="btn btn-sm omnia-scan-action-btn" data-on-click="startDirectoryScanAudit">
                                            ${t('dirscan.local.start_scan')}
                                        </button>
                                    </div>
                                </div>
                            </div>
                        ` : targetType === 'url' ? `
                            <!-- SCHERMATA URL -->
                            <div class="us-d-flex us-fd-column us-ai-center us-gap-14px us-w-100pc us-maxw-680px">
                                
                                <div class="us-d-flex us-jc-center us-ai-center us-c-fg-sky-600 us-mb-2px">
                                    <svg width="38" height="38" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
                                        <path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/>
                                        <path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/>
                                    </svg>
                                </div>

                                <div class="us-w-100pc">
                                    <div class="us-d-flex us-gap-8px">
                                        <input type="text" id="dir-scan-url-input" value="${escapeHTML(Omnia.dirScan.scanUrl || '')}" placeholder="${t('dirscan.url.placeholder')}" class="us-f-1 us-p-11px-14px us-b-1_5px-solid-ln-sky-600 us-bg-bg-white us-c-fg-slate-900 us-r-6px us-ff-font-mono us-fs-0_90rem" data-on-input="onDirScanUrlInput" data-on-keydown="onDirScanUrlKeydown" data-args='["$event"]'>
                                        <button class="btn omnia-scan-action-btn" data-on-click="startDirectoryScanAudit">
                                            ${t('dirscan.url.scan_button')}
                                        </button>
                                    </div>
                                    <div class="us-d-flex us-jc-space-between us-ai-center us-mt-8px us-fwr-wrap us-gap-6px">
                                        <span class="us-fs-0_74rem us-c-fg-slate-500">
                                            ${t('dirscan.url.description')}
                                        </span>
                                        <div class="us-d-flex us-gap-6px">
                                            <button class="btn btn-sm" data-on-click="setDirScanExampleUrl" data-args='["https://secure.eicar.org/eicar.com.txt"]'>
                                                Eicar Test-Payload
                                            </button>
                                        </div>
                                    </div>
                                </div>
                            </div>
                        ` : targetType === 'ip' ? `
                            <!-- SCHERMATA SEARCH / IP -->
                            <div class="us-d-flex us-fd-column us-ai-center us-gap-14px us-w-100pc us-maxw-680px">
                                
                                <div class="us-d-flex us-jc-center us-ai-center us-c-fg-sky-600 us-mb-2px">
                                    <svg width="38" height="38" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
                                        <circle cx="11" cy="11" r="8"/>
                                        <line x1="21" y1="21" x2="16.65" y2="16.65"/>
                                    </svg>
                                </div>

                                <div class="us-w-100pc us-d-flex us-fd-column us-gap-8px">
                                    <div class="us-d-grid us-gtc-3fr-1fr us-gap-10px">
                                        <div>
                                            <input type="text" id="dir-scan-ip-address" value="${escapeHTML((window.OmniaIPContext && window.OmniaIPContext.currentIP) || '')}" list="omnia-known-ips-list" placeholder="192.0.2.10" class="us-w-100pc us-p-11px-14px us-b-1_5px-solid-ln-slate-300 us-bg-bg-white us-c-fg-slate-900 us-r-6px us-ff-font-mono us-fs-0_90rem" data-on-input="onDirScanIpInput" data-on-change="onDirScanIpChange">
                                        </div>
                                        <div>
                                            <input type="number" id="dir-scan-ip-port" value="22" placeholder="Port (22, 80...)" class="us-w-100pc us-p-11px-14px us-b-1_5px-solid-ln-slate-300 us-bg-bg-white us-c-fg-slate-900 us-r-6px us-ff-font-mono us-fs-0_90rem">
                                        </div>
                                    </div>

                                    <div class="us-d-flex us-jc-space-between us-ai-center us-mt-4px us-fwr-wrap us-gap-8px">
                                        <div class="us-d-flex us-gap-8px">
                                            <button class="btn btn-sm" id="dir-scan-ip-manage-btn" data-on-click="manageDirScanIp">
                                                ${t('dirscan.ip.manage')}
                                            </button>
                                            <button class="btn btn-sm" data-on-click="openDirScanSecurityFor" data-args='["dir-scan-ip-address"]' title="${t('dirscan.ip.audit_tooltip')}">
                                                ${t('dirscan.ip.security_audit')}
                                            </button>
                                        </div>
                                        <button class="btn omnia-scan-action-btn" data-on-click="startDirectoryScanAudit">
                                            ${t('dirscan.ip.start_scan')}
                                        </button>
                                    </div>
                                    <div id="dir-scan-ip-info-badge" class="us-d-none"></div>
                                </div>
                            </div>
                        ` : ''}
                    </div>

                    <!-- Pulsante Principale di Avvio Scansione: Pulito, Enterprise -->
                    <div class="us-mt-14px us-mb-4px us-d-flex us-jc-center us-w-100pc">
                        <button class="btn btn-primary omnia-scan-action-btn" id="main-start-dir-scan-btn" data-on-click="startDirectoryScanAudit">
                            <span>${targetType === 'url' ? t('dirscan.action.scan_url') : targetType === 'ip' ? t('dirscan.action.start_scan') : (Omnia.dirScan.uploadedFiles && Omnia.dirScan.uploadedFiles.length > 0 ? t('dirscan.action.start_security_scan_count', { count: Omnia.dirScan.uploadedFiles.length }) : t('dirscan.action.start_security_scan'))}</span>
                        </button>
                    </div>

                    <!-- Linux servers: the SSH inventory of Endpoint (no password typed here) -->
                    <p class="dirscan-server-note">
                        ${escapeHTML(t('dirscan.server_moved'))}
                        <button type="button" class="panel-btn" data-on-click="Omnia.dirScan.openEndpointServers">${escapeHTML(t('dirscan.server_moved_open'))}</button>
                    </p>

                    <!-- Note di Sicurezza Omnia -->
                    <div class="us-maxw-720px us-c-fg-slate-500 us-fs-0_74rem us-lh-1_4 us-bt-1px-solid-ln-slate-200 us-pt-12px us-mt-2px">
                        ${t('dirscan.action.consent_notice')}
                    </div>

                </div>

                <!-- Malware engine status: rules, hash list, sources (malware_engine_status.js) -->
                <div id="malware-engine-status" class="malware-engine-card"></div>

                <!-- Files moved to quarantine: list, restore, delete (file_quarantine.js, Admin) -->
                <div id="dirscan-quarantine-slot"></div>

                <!-- OMNIA INTERNAL SECURITY TERMINAL (Mantenuto ed integrato nella pagina) -->
                <div class="workspace-panel us-bg-bg-white us-b-1px-solid-ln-slate-300 us-r-12px us-d-flex us-fd-column us-o-hidden us-sh-0-4px-16px-rgba-15-23-42-0_05">
                    <div class="us-bg-bg-slate-50 us-bb-1px-solid-ln-slate-200 us-p-10px-16px us-d-flex us-jc-space-between us-ai-center">
                        <div class="us-d-flex us-ai-center us-gap-8px">
                            <span class="us-d-inline-block us-w-10px us-h-10px us-r-50pc us-bg-bg-emerald-500 us-sh-0-0-8px-ln-emerald-500"></span>
                            <span class="us-c-fg-slate-900 us-ff-font-mono us-fs-0_82rem us-fw-800">
                                OMNIA INTERNAL SECURITY TERMINAL (Live Audit & Payload Forensics)
                            </span>
                        </div>
                        <div class="us-d-flex us-gap-8px us-ai-center">
                            <button class="btn btn-sm" data-on-click="clearDirTerminal">
                                ${t('dirscan.console.clear')}
                            </button>
                        </div>
                    </div>
                    <div id="dir-scan-terminal-console" class="us-p-14px us-minh-240px us-maxh-380px us-oy-auto us-ff-font-mono us-fs-0_82rem us-lh-1_5 us-c-fg-cyan-200 us-bg-bg-slate-950">
                        <div class="us-c-fg-slate-500">${t('dirscan.console.ready')}</div>
                    </div>
                </div>

                <!-- Risultati Minacce Trovate -->
                <div id="dir-scan-threats-card" class="us-d-none"></div>
            </div>
        `;

        if (window.OmniaIPContext && typeof window.OmniaIPContext.syncCurrentViewBadges === 'function') {
            window.OmniaIPContext.syncCurrentViewBadges();
        }
        if (typeof Omnia.dirScan.loadMalwareEngineStatus === 'function') Omnia.dirScan.loadMalwareEngineStatus();
        if (Omnia.dirScan.quarantine) Omnia.dirScan.quarantine.mount(document.getElementById('dirscan-quarantine-slot'));
    }

    function openEndpointServers() {
        if (typeof loadView === 'function') loadView('endpoint', t('endpoint.title'));
    }



    // Handlers referenced by data-on-* attributes (CSP: no inline event handlers)
    window.onDirDropzoneDragOver = function(event) {
        event.preventDefault();
        this.style.borderColor = 'var(--ln-sky-600)';
        this.style.background = 'var(--bg-sky-50)';
    };
    window.onDirDropzoneDragLeave = function() {
        this.style.borderColor = 'var(--ln-slate-400)';
        this.style.background = 'var(--bg-slate-50)';
    };
    window.openDirScanPicker = (id) => document.getElementById(id).click();
    window.onDirLocalPathInput = function() {
        Omnia.dirScan.localScanPath = this.value;
    };
    window.onDirScanUrlInput = function() {
        Omnia.dirScan.scanUrl = this.value;
    };
    window.onDirScanUrlKeydown = function(event) {
        if (event.key === 'Enter') window.startDirectoryScanAudit();
    };
    window.setDirScanExampleUrl = function(url) {
        document.getElementById('dir-scan-url-input').value = url;
        Omnia.dirScan.scanUrl = url;
    };
    window.onDirScanIpInput = function() {
        window.OmniaIPContext && window.OmniaIPContext.onIpInput(this.value, 'dir-scan-ip-manage-btn', 'dir-scan-ip-info-badge');
    };
    window.onDirScanIpChange = function() {
        window.OmniaIPContext && window.OmniaIPContext.setActiveIP(this.value, 'directory_scan');
    };
    window.manageDirScanIp = () => window.manageIpAddress(document.getElementById('dir-scan-ip-address').value);
    window.openDirScanSecurityFor = (inputId) => window.openLocalSecurityModal(document.getElementById(inputId).value);

    window.renderDirectoryScanView = renderDirectoryScanView;

    // Shared with the other directory_scan_*.js modules
    Object.assign(Omnia.dirScan, { renderDirectoryScanView, openEndpointServers });

})(window, document);
