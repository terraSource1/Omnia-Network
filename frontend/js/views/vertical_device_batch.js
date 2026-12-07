// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Vertical Device Manager: Batch IP Range Onboarding & CSV Import Modals
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function() {

    const { getLang, loadPresets } = Omnia.verticalDevices;

    // =========================================================================
    // 2. BATCH IP RANGE ONBOARDING MODAL
    // =========================================================================

    window.openBatchRangeModal = async function(activeVertId = 'corporate') {
        const modalArea = document.getElementById('modal-content-area');
        const overlay = document.getElementById('modal-overlay');
        if (!modalArea || !overlay) return;

        const presets = await loadPresets();
        const preset = presets.find(p => p.id === activeVertId) || presets[0] || {};
        const devTypes = preset.device_types || [];

        let sectors = [];
        try {
            const sData = await Omnia.api.get('/api/fleet/sectors', { orNull: true });
            if (sData) sectors = sData.sectors || [];
        } catch(e) {}

        const lang = getLang();

        modalArea.innerHTML = `
            <div class="us-bb-1px-solid-ln-slate-300 us-pb-10px us-mb-14px us-d-flex us-jc-space-between us-ai-center">
                <div class="us-d-flex us-ai-center us-gap-8px">
                    <span class="us-fs-1_5rem">🚀</span>
                    <div>
                        <h2 class="us-m-0 us-fs-1_15rem us-c-fg-slate-900 us-fw-700">
                            ${t('smartdevice.batch.title')}
                        </h2>
                        <span class="us-fs-0_76rem us-c-fg-sky-600 us-fw-600">
                            ${t('smartdevice.batch.subtitle')}
                        </span>
                    </div>
                </div>
                <button class="btn btn-ghost btn-icon" data-on-click="hideModalOverlay">✕</button>
            </div>

            <form data-on-submit="submitBatchRange" data-args="${escapeHTML(JSON.stringify(['$event', activeVertId]))}" class="us-d-flex us-fd-column us-gap-12px">
                <div class="us-d-grid us-gtc-1fr-1fr us-gap-10px">
                    <div>
                        <label class="us-d-block us-fs-0_78rem us-fw-700 us-mb-3px">${t('smartdevice.batch.start_ip')}</label>
                        <input type="text" id="batch-ip-start" class="panel-search-input us-w-100pc us-ff-font-mono" required placeholder="${t('smartdevice.batch.start_ip_placeholder')}">
                    </div>
                    <div>
                        <label class="us-d-block us-fs-0_78rem us-fw-700 us-mb-3px">${t('smartdevice.batch.end_ip')}</label>
                        <input type="text" id="batch-ip-end" class="panel-search-input us-w-100pc us-ff-font-mono" required placeholder="${t('smartdevice.batch.end_ip_placeholder')}">
                    </div>
                </div>

                <div class="us-d-grid us-gtc-1fr-1fr us-gap-10px">
                    <div>
                        <label class="us-d-block us-fs-0_78rem us-fw-700 us-mb-3px">${t('smartdevice.batch.prefix_label')}</label>
                        <input type="text" id="batch-name-prefix" class="panel-search-input us-w-100pc us-fw-600" required value="${activeVertId === 'healthcare' ? 'MONITOR-ICU-' : 'DEVICE-'}" placeholder="${t('smartdevice.batch.prefix_placeholder')}">
                    </div>
                    <div>
                        <label class="us-d-block us-fs-0_78rem us-fw-700 us-mb-3px">${t('smartdevice.batch.type_label')}</label>
                        <select id="batch-device-type" class="panel-select us-w-100pc">
                            ${devTypes.map(d => {
                                let dName = d.name;
                                if (lang.startsWith('de') && d.name_de) dName = d.name_de;
                                else if (lang.startsWith('en') && d.name_en) dName = d.name_en;
                                else if (lang.startsWith('fr') && d.name_fr) dName = d.name_fr;
                                else if (lang.startsWith('es') && d.name_es) dName = d.name_es;
                                return `<option value="${escapeHTML(d.id)}">${escapeHTML(d.icon || '📍')} ${escapeHTML(dName)}</option>`;
                            }).join('')}
                        </select>
                    </div>
                </div>

                <div>
                    <label class="us-d-block us-fs-0_78rem us-fw-700 us-mb-3px">${t('smartdevice.batch.department_label')}</label>
                    <select id="batch-reparto" class="panel-select us-w-100pc">
                        ${sectors.length > 0 ? sectors.map(s => {
                            const secName = typeof locDept === 'function' ? locDept(s.Nome) : (typeof locSectorName === 'function' ? locSectorName(s.Nome) : s.Nome);
                            return `<option value="${escapeHTML(s.Nome)}">${escapeHTML(s.Icona || '📍')} ${escapeHTML(secName)}</option>`;
                        }).join('') : `
                            <option value="${t('smartdevice.batch.default_department')}">📍 ${t('smartdevice.batch.default_department')}</option>
                        `}
                    </select>
                </div>

                <div class="us-d-flex us-jc-flex-end us-gap-8px us-bt-1px-solid-ln-slate-200 us-pt-10px us-mt-8px">
                    <button type="button" class="panel-btn" data-on-click="hideModalOverlay">${t('smartdevice.batch.cancel')}</button>
                    <button type="submit" class="btn btn-primary">${t('smartdevice.batch.start')}</button>
                </div>
            </form>
        `;
        overlay.style.display = 'flex';
    };

    window.submitBatchRange = async function(e, vertId) {
        e.preventDefault();
        const ipStart = document.getElementById('batch-ip-start').value.trim();
        const ipEnd = document.getElementById('batch-ip-end').value.trim();
        const namePrefix = document.getElementById('batch-name-prefix').value.trim();
        const devType = document.getElementById('batch-device-type').value;
        const reparto = document.getElementById('batch-reparto').value;

        try {
            const { ok, data } = await Omnia.api.post('/api/fleet/assets/batch-create', {
                ip_start: ipStart,
                ip_end: ipEnd,
                name_prefix: namePrefix,
                device_type: devType,
                reparto: reparto,
                facility_type: vertId
            }, { withStatus: true });
            if (ok && data.status === 'success') {
                document.getElementById('modal-overlay').style.display = 'none';
                if (typeof window.showToast === 'function') {
                    window.showToast(t('smartdevice.batch.created', { count: data.created_count, department: reparto }), 'success');
                }
                if (typeof window.renderMonitorStrutturaView === 'function') window.renderMonitorStrutturaView();
            } else {
                // a restricted scope creates devices only in its own site and department (server-checked)
                const detail = data.code === 'device_out_of_scope' ? t('smartdevice.batch.out_of_scope') : (data.detail || t('smartdevice.batch.check_range'));
                window.showAlertDialog({ message: t('smartdevice.batch.error', { detail }), variant: 'error' });
            }
        } catch(err) {
            window.showAlertDialog({ message: t('smartdevice.batch.connection_error', { error: err.message }), variant: 'error' });
        }
    };

    // =========================================================================
    // 3. VERTICAL CSV IMPORT & TEMPLATE MODAL
    // =========================================================================

    window.openVerticalCsvModal = async function(activeVertId = 'corporate') {
        const modalArea = document.getElementById('modal-content-area');
        const overlay = document.getElementById('modal-overlay');
        if (!modalArea || !overlay) return;

        const presets = await loadPresets();
        const preset = presets.find(p => p.id === activeVertId) || presets[0] || {};
        const lang = getLang();
        let pName = preset.name || 'General';
        if (lang.startsWith('de') && preset.name_de) pName = preset.name_de;
        else if (lang.startsWith('en') && preset.name_en) pName = preset.name_en;
        else if (lang.startsWith('fr') && preset.name_fr) pName = preset.name_fr;
        else if (lang.startsWith('es') && preset.name_es) pName = preset.name_es;

        modalArea.innerHTML = `
            <div class="us-bb-1px-solid-ln-slate-300 us-pb-10px us-mb-14px us-d-flex us-jc-space-between us-ai-center">
                <div class="us-d-flex us-ai-center us-gap-8px">
                    <span class="us-fs-1_5rem">📄</span>
                    <div>
                        <h2 class="us-m-0 us-fs-1_15rem us-c-fg-slate-900 us-fw-700">
                            ${t('smartdevice.csv.title')}
                        </h2>
                        <span class="us-fs-0_76rem us-c-fg-sky-600 us-fw-600">
                            ${t('smartdevice.csv.subtitle')}
                        </span>
                    </div>
                </div>
                <button class="btn btn-ghost btn-icon" data-on-click="hideModalOverlay">✕</button>
            </div>

            <div class="us-d-flex us-fd-column us-gap-14px">
                <div class="us-bg-bg-slate-50 us-b-1px-solid-ln-slate-200 us-r-6px us-p-12px">
                    <strong class="us-fs-0_84rem us-c-fg-slate-900 us-d-block us-mb-4px">
                        ${t('smartdevice.csv.step_download')}
                    </strong>
                    <p class="us-fs-0_78rem us-c-fg-slate-500 us-m-0-0-10px-0">
                        ${t('smartdevice.csv.template_desc', { preset: `<strong>${escapeHTML(pName)}</strong>` })}
                    </p>
                    <a href="/api/fleet/assets/template-csv?preset_id=${escapeHTML(encodeURIComponent(activeVertId))}" class="panel-btn us-d-inline-flex us-ai-center us-gap-6px us-fw-700 us-c-fg-sky-600 us-b-1px-solid-ln-sky-400 us-bg-bg-sky-50 us-td-none" download>
                        ${t('smartdevice.csv.download_template')} (${escapeHTML(pName.split(' ')[0])})
                    </a>
                </div>

                <div class="us-bg-bg-white us-b-1_5-px-dashed-ln-slate-300 us-r-6px us-p-16px us-ta-center">
                    <strong class="us-fs-0_86rem us-c-fg-slate-900 us-d-block us-mb-6px">
                        ${t('smartdevice.csv.step_upload')}
                    </strong>
                    <input type="file" id="vertical-csv-file" accept=".csv,text/csv" class="us-mb-12px">
                    <div class="us-d-flex us-jc-center us-gap-8px">
                        <button type="button" class="btn btn-primary" data-on-click="submitUploadCsv">
                            ${t('smartdevice.csv.import_button')}
                        </button>
                    </div>
                </div>
            </div>
        `;
        overlay.style.display = 'flex';
    };

    window.submitUploadCsv = async function() {
        const fileInput = document.getElementById('vertical-csv-file');
        if (!fileInput || !fileInput.files.length) {
            window.showAlertDialog({ message: t('smartdevice.csv.file_required'), variant: 'warning' });
            return;
        }

        const file = fileInput.files[0];
        const formData = new FormData();
        formData.append('file', file);
        formData.append('tenant_id', 'default');

        try {
            const { ok, data } = await Omnia.api.post('/api/fleet/assets/import-csv', formData, { withStatus: true });
            if (ok && data.status === 'success') {
                document.getElementById('modal-overlay').style.display = 'none';
                if (typeof window.showToast === 'function') {
                    window.showToast(t('smartdevice.csv.imported', { count: data.imported_count }), 'success');
                }
                if (typeof window.renderMonitorStrutturaView === 'function') window.renderMonitorStrutturaView();
            } else {
                const detail = data.detail === 'too_many_rows' ? t('smartdevice.csv.too_many_rows', { max: data.max_rows }) : (data.detail || t('smartdevice.csv.read_failed'));
                window.showAlertDialog({ message: t('smartdevice.csv.import_error', { detail }), variant: 'error' });
            }
        } catch(err) {
            window.showAlertDialog({ message: t('smartdevice.csv.network_error', { error: err.message }), variant: 'error' });
        }
    };

})();
