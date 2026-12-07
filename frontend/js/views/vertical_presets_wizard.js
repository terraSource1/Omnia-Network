// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Vertical Presets & Multi-Facility Wizard
// Opens the facility structure templates (sector template wizard) for:
// - 🏥 Healthcare (Hospitals & Clinics)
// - 📦 Logistics (Warehouses & Hubs)
// - 🏭 Manufacturing (Factories & Industry 4.0)
// - 🏢 Corporate (Offices & Campuses)

(function() {
    // Every preset card opens the sector template wizard (sessions 19b, 19e): areas, departments
    // and rooms to tick. The old one-click POST /api/fleet/vertical-presets/apply stays on the
    // server for compatibility only.
    const PRESET_SECTORS = { healthcare: 'hospital', logistics: 'logistics', manufacturing: 'manufacturing', corporate: 'corporate' };
    window.applyVerticalPreset = function(presetId) {
        const sector = PRESET_SECTORS[presetId];
        if (sector && Omnia.hospital && Omnia.hospital.wizard) return Omnia.hospital.wizard.open(sector);
        return undefined;
    };

    window.openVerticalPresetModal = async function() {
        const modalArea = document.getElementById('modal-content-area');
        if (!modalArea) return;

        modalArea.innerHTML = `
            <div class="us-d-flex us-jc-center us-ai-center us-p-40px">
                <div class="loader"></div>
                <span class="us-ml-12px">${t('presets.modal.loading')}</span>
            </div>
        `;
        document.getElementById('modal-overlay').style.display = 'flex';

        try {
            const data = await Omnia.api.get('/api/fleet/vertical-presets', { orNull: true }) || { presets: [] };
            const presets = data.presets || [];

            modalArea.innerHTML = `
                <div class="us-bb-1px-solid-ln-slate-300 us-pb-10px us-mb-16px">
                    <div class="us-d-flex us-jc-space-between us-ai-center">
                        <h2 class="us-m-0 us-fs-1_25rem us-c-fg-slate-900 us-d-flex us-ai-center us-gap-8px">
                            <span>📋</span> ${t('presets.modal.title')}
                        </h2>
                        <button class="btn" data-on-click="hideModalOverlay">✕</button>
                    </div>
                    <p class="us-m-4px-0-0-0 us-c-fg-slate-500 us-fs-0_84rem">
                        ${t('presets.modal.subtitle')}
                    </p>
                </div>

                <div class="us-d-grid us-gtc-repeat-auto-fit-minmax-280px-1fr us-gap-14px us-maxh-65vh us-oy-auto us-pr-4px">
                    ${presets.map(p => {
                        const cur = (window.currentLang || 'it').toLowerCase();
                        let displayName = p.name;
                        let displayDesc = p.description;
                        if (cur.startsWith('de')) {
                            displayName = p.name_de || p.name;
                            displayDesc = p.description_de || p.description;
                        } else if (cur.startsWith('en')) {
                            displayName = p.name_en || p.name;
                            displayDesc = p.description_en || p.description;
                        }

                        return `
                        <div class="us-b-1px-solid-ln-slate-200 us-r-8px us-p-14px us-bg-bg-white us-d-flex us-fd-column us-jc-space-between us-sh-0-1px-3px-rgba-0-0-0-0_05 us-transition-border-color-0_2s" data-on-mouseover="onVerticalCardHover" data-on-mouseout="onVerticalCardLeave" data-hover-border="var(--ln-sky-400)">
                            <div>
                                <div class="us-d-flex us-ai-center us-jc-space-between us-mb-8px">
                                    <span class="us-fs-1_8rem">${escapeHTML(p.icon)}</span>
                                    <span class="us-fs-0_68rem us-fw-700 us-c-fg-sky-700 us-bg-bg-sky-100 us-p-2px-8px us-r-12px us-b-1px-solid-ln-sky-200">
                                        ${escapeHTML(p.compliance ? p.compliance.split('•')[0].trim() : 'Compliance')}
                                    </span>
                                </div>
                                <h3 class="us-m-0-0-6px-0 us-fs-1_05rem us-c-fg-slate-900 us-fw-700">
                                    ${escapeHTML(displayName)}
                                </h3>
                                <p class="us-m-0-0-10px-0 us-fs-0_82rem us-c-fg-slate-500 us-lh-1_4">
                                    ${escapeHTML(displayDesc)}
                                </p>
                                <div class="us-mb-12px">
                                    <div class="us-fs-0_72rem us-fw-700 us-c-fg-slate-600 us-tt-uppercase us-mb-4px">
                                        ${t('presets.modal.departments_label')}
                                    </div>
                                    <div class="us-d-flex us-fwr-wrap us-gap-4px">
                                        ${(p.sectors || []).map(s => {
                                            const secName = typeof locSectorName === 'function' ? locSectorName(s.Nome) : s.Nome;
                                            return `
                                                <span class="us-fs-0_72rem us-bg-bg-slate-100 us-c-fg-slate-700 us-p-2px-6px us-r-4px us-b-1px-solid-ln-slate-200">
                                                    ${escapeHTML(s.Icona || '')} ${escapeHTML(secName)}
                                                </span>
                                            `;
                                        }).join('')}
                                    </div>
                                </div>
                            </div>
                            <button class="btn btn-block u-mt-1" data-requires="management" data-on-click="applyVerticalPreset" data-args="${escapeHTML(JSON.stringify([String(p.id)]))}">
                                ${t('presets.modal.apply_button')}
                            </button>
                        </div>
                    `}).join('')}
                </div>

                <div class="us-d-flex us-jc-flex-end us-mt-14px us-bt-1px-solid-ln-slate-200 us-pt-10px">
                    <button class="panel-btn" data-on-click="hideModalOverlay">
                        ${t('presets.modal.close')}
                    </button>
                </div>
            `;
        } catch (err) {
            modalArea.innerHTML = `<div class="us-c-red us-p-20px">${t('presets.modal.load_error', { error: escapeHTML(err.message) })}</div>`;
        }
    };

    // Hover style for the preset cards (data-on-mouseover / data-on-mouseout)
    window.onVerticalCardHover = function() {
        this.style.borderColor = this.dataset.hoverBorder;
        if (this.dataset.hoverBg) this.style.background = this.dataset.hoverBg;
    };
    window.onVerticalCardLeave = function() {
        this.style.borderColor = 'var(--ln-slate-200)';
        if (this.dataset.hoverBg) this.style.background = 'var(--bg-slate-50)';
    };

    window.renderVerticalPresetsEmptyStateHtml = function() {
        return `
            <div class="workspace-panel us-p-32px-24px us-b-1px-solid-ln-slate-300 us-bg-bg-white us-r-8px us-mt-6px">
                <div class="us-ta-center us-maxw-680px us-m-0-auto-24px-auto">
                    <div class="us-fs-2_8rem us-mb-8px">🌐</div>
                    <h2 class="us-m-0-0-8px-0 us-c-fg-slate-900 us-fs-1_35rem us-fw-700">
                        ${t('presets.empty.title')}
                    </h2>
                    <p class="us-m-0 us-c-fg-slate-500 us-fs-0_88rem us-lh-1_5">
                        ${t('presets.empty.subtitle')}
                    </p>
                </div>

                <div class="us-d-grid us-gtc-repeat-auto-fit-minmax-260px-1fr us-gap-14px us-mb-24px">
                    <!-- Card 1: Healthcare -->
                    <div class="us-b-1px-solid-ln-slate-200 us-r-8px us-p-16px us-bg-bg-slate-50 us-d-flex us-fd-column us-jc-space-between us-transition-all-0_2s" data-on-mouseover="onVerticalCardHover" data-on-mouseout="onVerticalCardLeave" data-hover-border="var(--ln-sky-400)" data-hover-bg="var(--bg-sky-50)">
                        <div>
                            <div class="us-d-flex us-jc-flex-end us-ai-center us-mb-8px">
                                <span class="us-fs-0_65rem us-fw-700 us-c-fg-sky-600 us-bg-bg-sky-100 us-p-2px-6px us-r-10px">${t('presets.empty.healthcare_badge')}</span>
                            </div>
                            <strong class="us-d-block us-fs-1rem us-c-fg-slate-900 us-mb-4px">
                                ${t('presets.empty.healthcare_title')}
                            </strong>
                            <p class="us-fs-0_78rem us-c-fg-slate-500 us-m-0-0-10px-0 us-lh-1_4">
                                ${t('presets.empty.healthcare_desc')}
                            </p>
                        </div>
                        <button class="btn btn-block" data-requires="management" data-on-click="applyVerticalPreset" data-args='["healthcare"]'>
                            ${t('presets.empty.healthcare_button')}
                        </button>
                    </div>

                    <!-- Card 2: Logistics -->
                    <div class="us-b-1px-solid-ln-slate-200 us-r-8px us-p-16px us-bg-bg-slate-50 us-d-flex us-fd-column us-jc-space-between us-transition-all-0_2s" data-on-mouseover="onVerticalCardHover" data-on-mouseout="onVerticalCardLeave" data-hover-border="var(--ln-amber-500)" data-hover-bg="var(--bg-amber-50)">
                        <div>
                            <div class="us-d-flex us-jc-flex-end us-ai-center us-mb-8px">
                                <span class="us-fs-0_65rem us-fw-700 us-c-fg-amber-700 us-bg-bg-amber-100 us-p-2px-6px us-r-10px">${t('presets.empty.logistics_badge')}</span>
                            </div>
                            <strong class="us-d-block us-fs-1rem us-c-fg-slate-900 us-mb-4px">
                                ${t('presets.empty.logistics_title')}
                            </strong>
                            <p class="us-fs-0_78rem us-c-fg-slate-500 us-m-0-0-10px-0 us-lh-1_4">
                                ${t('presets.empty.logistics_desc')}
                            </p>
                        </div>
                        <button class="btn btn-block" data-requires="management" data-on-click="applyVerticalPreset" data-args='["logistics"]'>
                            ${t('presets.empty.logistics_button')}
                        </button>
                    </div>

                    <!-- Card 3: Manufacturing -->
                    <div class="us-b-1px-solid-ln-slate-200 us-r-8px us-p-16px us-bg-bg-slate-50 us-d-flex us-fd-column us-jc-space-between us-transition-all-0_2s" data-on-mouseover="onVerticalCardHover" data-on-mouseout="onVerticalCardLeave" data-hover-border="var(--ln-emerald-500)" data-hover-bg="var(--bg-emerald-50)">
                        <div>
                            <div class="us-d-flex us-jc-flex-end us-ai-center us-mb-8px">
                                <span class="us-fs-0_65rem us-fw-700 us-c-fg-emerald-700 us-bg-bg-emerald-100 us-p-2px-6px us-r-10px">IEC 62443 OT</span>
                            </div>
                            <strong class="us-d-block us-fs-1rem us-c-fg-slate-900 us-mb-4px">
                                ${t('presets.empty.manufacturing_title')}
                            </strong>
                            <p class="us-fs-0_78rem us-c-fg-slate-500 us-m-0-0-10px-0 us-lh-1_4">
                                ${t('presets.empty.manufacturing_desc')}
                            </p>
                        </div>
                        <button class="btn btn-block" data-requires="management" data-on-click="applyVerticalPreset" data-args='["manufacturing"]'>
                            ${t('presets.empty.manufacturing_button')}
                        </button>
                    </div>

                    <!-- Card 4: Corporate -->
                    <div class="us-b-1px-solid-ln-slate-200 us-r-8px us-p-16px us-bg-bg-slate-50 us-d-flex us-fd-column us-jc-space-between us-transition-all-0_2s" data-on-mouseover="onVerticalCardHover" data-on-mouseout="onVerticalCardLeave" data-hover-border="var(--ln-violet-500)" data-hover-bg="var(--bg-violet-50)">
                        <div>
                            <div class="us-d-flex us-jc-flex-end us-ai-center us-mb-8px">
                                <span class="us-fs-0_65rem us-fw-700 us-c-fg-violet-700 us-bg-bg-violet-100 us-p-2px-6px us-r-10px">ISO 27001</span>
                            </div>
                            <strong class="us-d-block us-fs-1rem us-c-fg-slate-900 us-mb-4px">
                                ${t('presets.empty.corporate_title')}
                            </strong>
                            <p class="us-fs-0_78rem us-c-fg-slate-500 us-m-0-0-10px-0 us-lh-1_4">
                                ${t('presets.empty.corporate_desc')}
                            </p>
                        </div>
                        <button class="btn btn-block" data-requires="management" data-on-click="applyVerticalPreset" data-args='["corporate"]'>
                            ${t('presets.empty.corporate_button')}
                        </button>
                    </div>
                </div>

                <div class="us-ta-center us-bt-1px-solid-ln-slate-200 us-pt-16px">
                    <span class="us-fs-0_84rem us-c-fg-slate-500 us-mr-12px">
                        ${t('presets.empty.manual_question')}
                    </span>
                    <button class="btn btn-sm" data-requires="management" data-on-click="openCreateSectorModal">
                        ${t('presets.empty.manual_button')}
                    </button>
                </div>
            </div>
        `;
    };
})();
