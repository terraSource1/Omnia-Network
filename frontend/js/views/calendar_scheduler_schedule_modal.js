// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Calendar & Scan Scheduler: Schedule Modal, Notice Modal & Save
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';
    Omnia.calendar = Omnia.calendar || {};

    const { escapeHTML } = Omnia.calendar;

    // ================= Modals: Schedule, Edit, Move, Delete (Light Theme, No Emojis) =================

    // 1) Pianifica / Agenda Modal
    window.openScheduleModal = function(dateStr, defaultType = 'scan', defaultSubtype = 'globale') {

        const curDate = dateStr || Omnia.calendar.state.selectedDate || new Date().toISOString().split('T')[0];
        const defaultTime = '08:00';

        const modalOverlay = document.getElementById('modal-overlay');
        const modalContent = document.getElementById('modal-content-area');
        if (!modalOverlay || !modalContent) return;

        modalContent.innerHTML = `
            <div class="us-p-24px us-minw-440px us-maxw-560px us-bg-bg-white us-c-fg-slate-900 us-r-8px">
                <div class="us-d-flex us-jc-space-between us-ai-center us-bb-1px-solid-ln-slate-200 us-pb-12px us-mb-16px">
                    <h3 class="us-m-0 us-fs-1_2rem us-c-fg-slate-900 us-fw-700">
                        ${t('calendar.schedule.new_calendar_schedule')}
                    </h3>
                    <button class="btn btn-ghost" type="button" data-on-click="closeCalendarModal">${t('calendar.schedule.close')}</button>
                </div>

                <form id="calendar-schedule-form" data-on-submit="saveCalendarSchedule" data-args='["$event"]'>
                    <!-- Type Selector (Scan vs Agenda) -->
                    <div class="us-mb-14px">
                        <label class="us-d-block us-fs-0_8rem us-c-fg-slate-600 us-fw-600 us-mb-6px">
                            ${t('calendar.schedule.activity_type')}
                        </label>
                        <div class="us-d-flex us-gap-10px">
                            <label class="us-f-1 us-d-flex us-ai-center us-gap-8px us-bg-bg-slate-50 us-p-8px-12px us-r-6px us-cur-pointer us-b-1px-solid-ln-slate-300">
                                <input type="radio" name="item_type" value="scan" ${defaultType === 'scan' ? 'checked' : ''} data-on-change="toggleScheduleTypeFields" data-args='["$value"]'>
                                <span class="us-fs-0_82rem us-fw-600 us-c-fg-sky-600">${t('calendar.schedule.network_scan')}</span>
                            </label>
                            <label class="us-f-1 us-d-flex us-ai-center us-gap-8px us-bg-bg-slate-50 us-p-8px-12px us-r-6px us-cur-pointer us-b-1px-solid-ln-slate-300">
                                <input type="radio" name="item_type" value="agenda_note" ${defaultType === 'agenda_note' ? 'checked' : ''} data-on-change="toggleScheduleTypeFields" data-args='["$value"]'>
                                <span class="us-fs-0_82rem us-fw-600 us-c-fg-purple-700">${t('calendar.schedule.agenda_task')}</span>
                            </label>
                            <label class="sched-type-malware">
                                <input type="radio" name="item_type" value="malware_scan" ${defaultType === 'malware_scan' ? 'checked' : ''} data-on-change="toggleScheduleTypeFields" data-args='["$value"]'>
                                <span>${t('malware_engine.calendar_type')}</span>
                            </label>
                        </div>
                    </div>

                    <!-- Malware scan folder (Visible if item_type == 'malware_scan'; Admin only) -->
                    <div id="sched-malware-fields" class="sched-malware-fields${defaultType === 'malware_scan' ? '' : ' is-hidden'}">
                        <label for="sched-malware-target">${t('malware_engine.calendar_target')}</label>
                        <input type="text" id="sched-malware-target" placeholder="/srv/condivisa" spellcheck="false" autocomplete="off" />
                        <span class="sched-malware-hint">${t('malware_engine.calendar_admin_only')}</span>
                    </div>

                    <!-- Title -->
                    <div class="us-mb-14px">
                        <label class="us-d-block us-fs-0_8rem us-c-fg-slate-700 us-fw-600 us-mb-6px">
                            ${t('calendar.schedule.title_task_description')}
                        </label>
                        <input type="text" id="sched-title" required placeholder="${t('calendar.schedule.e_g_monthly_network')}" class="us-w-100pc us-p-8px-12px us-bg-bg-white us-b-1px-solid-ln-slate-300 us-r-6px us-c-fg-slate-900 us-fs-0_85rem" />
                    </div>

                    <!-- Scan Subsections (Visible if item_type == 'scan') -->
                    <div id="sched-scan-fields" class="cal-sched-scan-fields${defaultType === 'scan' ? '' : ' u-hide'}">
                        <label class="us-d-block us-fs-0_8rem us-c-fg-sky-600 us-fw-600 us-mb-6px">
                            ${t('calendar.schedule.scan_scope_hardware_filter')}
                        </label>
                        <select id="sched-scan-type" data-on-change="toggleScanFilterInputs" data-args='["$value"]' class="us-w-100pc us-p-8px-10px us-bg-bg-white us-b-1px-solid-ln-slate-300 us-r-6px us-c-fg-slate-900 us-fs-0_85rem us-mb-10px">
                            <option value="globale" ${defaultSubtype === 'globale' ? 'selected' : ''}>${t('calendar.schedule.global_scan_full_subnet')}</option>
                            <option value="mirata" ${defaultSubtype === 'mirata' ? 'selected' : ''}>${t('calendar.schedule.targeted_scan_specific_ip')}</option>
                            <option value="stampanti" ${defaultSubtype === 'stampanti' ? 'selected' : ''}>${t('calendar.schedule.printers_only_zebra_thermal')}</option>
                            <option value="pc" ${defaultSubtype === 'pc' ? 'selected' : ''}>${t('calendar.schedule.pcs_terminals_only')}</option>
                            <option value="reparto">${t('calendar.schedule.filter_department')}</option>
                        </select>

                        <!-- Dynamic Target / Department Input -->
                        <div id="sched-target-group" class="u-mb-10${defaultSubtype === 'mirata' ? '' : ' u-hide'}">
                            <label class="us-d-block us-fs-0_78rem us-c-fg-slate-500 us-mb-4px">${t('calendar.schedule.target_ip_label')}</label>
                            <input type="text" id="sched-target" placeholder="${t('calendar.schedule.target_ip_placeholder')}" class="us-w-100pc us-p-7px-10px us-bg-bg-white us-b-1px-solid-ln-slate-300 us-r-6px us-c-fg-slate-900 us-fs-0_82rem" />
                        </div>

                        <p class="sched-scan-hint us-m-0-0-10px us-fs-0_75rem us-c-fg-slate-500">${t('calendar.schedule.scan_admin_only_hint')}</p>

                        <div id="sched-dept-group" class="us-d-none us-mb-10px">
                            <label class="us-d-block us-fs-0_78rem us-c-fg-slate-500 us-mb-4px">${t('calendar.schedule.target_department')}</label>
                            <select id="sched-dept" class="us-w-100pc us-p-7px-10px us-bg-bg-white us-b-1px-solid-ln-slate-300 us-r-6px us-c-fg-slate-900 us-fs-0_82rem">
                                <option value="">${t('calendar.schedule.loading_departments')}</option>
                            </select>
                        </div>
                    </div>

                    <!-- Date & Time Row -->
                    <div class="us-d-flex us-gap-12px us-mb-14px">
                        <div class="us-f-1">
                            <label class="us-d-block us-fs-0_8rem us-c-fg-slate-700 us-fw-600 us-mb-6px">${t('calendar.schedule.date')}</label>
                            <input type="date" id="sched-date" required value="${escapeHTML(curDate)}" class="us-w-100pc us-p-8px-10px us-bg-bg-white us-b-1px-solid-ln-slate-300 us-r-6px us-c-fg-slate-900 us-fs-0_85rem" />
                        </div>
                        <div class="us-f-1">
                            <label class="us-d-block us-fs-0_8rem us-c-fg-slate-700 us-fw-600 us-mb-6px">${t('calendar.schedule.exact_time_hh_mm')}</label>
                            <input type="time" id="sched-time" required value="${defaultTime}" class="us-w-100pc us-p-8px-10px us-bg-bg-white us-b-1px-solid-ln-slate-300 us-r-6px us-c-fg-slate-900 us-fs-0_85rem" />
                        </div>
                    </div>

                    <!-- Workplace / Sede assignment: User Standorte Only -->
                    <div class="us-mb-14px">
                        <label class="us-d-block us-fs-0_8rem us-c-fg-slate-700 us-fw-600 us-mb-6px">${t('calendar.schedule.assigned_workplace_location')}</label>
                        <select id="sched-location" class="us-w-100pc us-p-8px-10px us-bg-bg-white us-b-1px-solid-ln-slate-300 us-r-6px us-c-fg-slate-900 us-fs-0_85rem">
                            <option value="Tutte">${t('calendar.schedule.all_workplaces_global')}</option>
                            ${(Omnia.calendar.state.userWarehouses || []).map(wh => {
                                const val = wh.name || wh.city || ('Standort #' + wh.id);
                                const label = wh.city && wh.city !== wh.name ? `${wh.name} (${wh.city})` : val;
                                return `<option value="${escapeHTML(val)}">${escapeHTML(label)}</option>`;
                            }).join('')}
                        </select>
                        <span class="us-fs-0_72rem us-c-fg-slate-500 us-mt-3px us-d-block">
                            ${t('calendar.schedule.visible_users_assigned_this')}
                        </span>
                    </div>

                    <!-- Automatic Recurrence Selector -->
                    <div class="us-mb-14px">
                        <label class="us-d-block us-fs-0_8rem us-c-fg-slate-700 us-fw-600 us-mb-6px">
                            ${t('calendar.schedule.automatic_recurrence')}
                        </label>
                        <select id="sched-recurrence" class="us-w-100pc us-p-8px-10px us-bg-bg-white us-b-1px-solid-ln-slate-300 us-r-6px us-c-fg-slate-900 us-fs-0_85rem">
                            <option value="none">${t('calendar.schedule.none_single_execution')}</option>
                            <option value="weekly">${t('calendar.schedule.weekly_every_7_days')}</option>
                            <option value="monthly">${t('calendar.schedule.monthly_same_day_every')}</option>
                            <option value="quarterly">${t('calendar.schedule.quarterly_every_3_months')}</option>
                        </select>
                        <span class="us-fs-0_72rem us-c-fg-slate-500 us-mt-3px us-d-block">
                            ${t('calendar.schedule.upon_completion_task_will')}
                        </span>
                    </div>

                    <!-- Email Notification Requirement -->
                    <div class="us-mb-14px us-bg-bg-green-50 us-b-1px-solid-ln-green-200 us-r-6px us-p-12px">
                        <label class="us-d-flex us-ai-center us-gap-8px us-cur-pointer us-mb-6px">
                            <input type="checkbox" id="sched-email-notify" checked data-on-change="toggleScheduleEmailRecipient" data-args='["$checked"]' />
                            <span class="us-fs-0_82rem us-fw-600 us-c-fg-green-800">
                                ${t('calendar.schedule.receive_email_when_scan')}
                            </span>
                        </label>
                        <div id="sched-email-recipient-group" class="us-mt-8px">
                            <input type="email" id="sched-recipient-email" placeholder="${t('calendar.schedule.recipient_email')}" class="us-w-100pc us-p-7px-10px us-bg-bg-white us-b-1px-solid-ln-slate-300 us-r-6px us-c-fg-slate-900 us-fs-0_8rem" />
                        </div>
                    </div>

                    <!-- Notes / Intervento -->
                    <div class="us-mb-18px">
                        <label class="us-d-block us-fs-0_8rem us-c-fg-slate-600 us-fw-600 us-mb-6px">${t('calendar.schedule.notes')}</label>
                        <textarea id="sched-notes" rows="2" placeholder="${t('calendar.schedule.optional_details')}" class="us-w-100pc us-p-8px-10px us-bg-bg-white us-b-1px-solid-ln-slate-300 us-r-6px us-c-fg-slate-900 us-fs-0_82rem us-resize-vertical"></textarea>
                    </div>

                    <!-- Submit / Cancel -->
                    <div class="us-d-flex us-jc-flex-end us-gap-10px us-bt-1px-solid-ln-slate-200 us-pt-14px">
                        <button type="button" class="btn" data-on-click="closeCalendarModal">
                            ${t('calendar.schedule.cancel')}
                        </button>
                        <button type="submit" class="btn btn-primary">
                            ${t('calendar.schedule.save_schedule')}
                        </button>
                    </div>
                </form>
            </div>
        `;

        modalOverlay.style.display = 'flex';
        fillScheduleDepartments();
    };

    // The department choice lists the departments stored in Omnia (GET /api/departments)
    async function fillScheduleDepartments() {
        let departments = [];
        try {
            const res = await Omnia.api.get('/api/departments', { withStatus: true });
            if (res.ok && Array.isArray(res.data)) {
                // the route answers the names; older answers were {name} objects
                departments = res.data.map(d => (typeof d === 'string' ? d : (d && d.name) || '')).filter(Boolean);
            }
        } catch (e) { /* the empty choice below says so */ }
        const select = document.getElementById('sched-dept');
        if (!select) return;
        select.innerHTML = departments.length
            ? departments.map(name => `<option value="${escapeHTML(name)}">${escapeHTML(name)}</option>`).join('')
            : `<option value="">${t('calendar.schedule.no_departments')}</option>`;
    }

    window.toggleScheduleTypeFields = function(val) {
        const scanFields = document.getElementById('sched-scan-fields');
        if (scanFields) scanFields.style.display = (val === 'scan') ? 'block' : 'none';
        const malwareFields = document.getElementById('sched-malware-fields');
        if (malwareFields) malwareFields.classList.toggle('is-hidden', val !== 'malware_scan');
    };

    window.toggleScanFilterInputs = function(val) {
        const targetGroup = document.getElementById('sched-target-group');
        const deptGroup = document.getElementById('sched-dept-group');
        if (targetGroup) targetGroup.style.display = (val === 'mirata') ? 'block' : 'none';
        if (deptGroup) deptGroup.style.display = (val === 'reparto') ? 'block' : 'none';
    };

    window.toggleScheduleEmailRecipient = function(checked) {
        document.getElementById('sched-email-recipient-group').style.display = checked ? 'block' : 'none';
    };

    window.closeCalendarModal = function() {
        const modalOverlay = document.getElementById('modal-overlay');
        if (modalOverlay) modalOverlay.style.display = 'none';
    };

    // Modal buttons: close the modal, then run the chosen window function (looked up at click time)
    window.closeCalendarModalThen = function(action, ...args) {
        window.closeCalendarModal();
        window[action](...args);
    };

    // Classic Warning / Notice Modal (Requirement: classic dialog without logos with close button, replacing native browser alerts)
    Omnia.calendar.showNoticeModal = function(message, title = null) {

        const defaultTitle = t('calendar.schedule.notice');
        const closeBtnText = t('calendar.schedule.close');
        const modalTitle = title || defaultTitle;

        const modalOverlay = document.getElementById('modal-overlay');
        const modalContent = document.getElementById('modal-content-area');
        if (!modalOverlay || !modalContent) {
            console.warn('Modal overlay or content area not found for notice:', message);
            return;
        }

        modalContent.innerHTML = `
            <div class="us-p-24px-28px us-minw-360px us-maxw-480px us-bg-bg-white us-c-fg-slate-900 us-r-8px us-sh-0-10px-25px-5px-rgba-0-0-0-0_1-0-8px-10px-6px-rgba-0-0 us-b-1px-solid-ln-slate-200">
                <div class="us-d-flex us-ai-center us-jc-space-between us-bb-1px-solid-ln-slate-200 us-pb-12px us-mb-16px">
                    <h3 class="us-m-0 us-fs-1_15rem us-fw-700 us-c-fg-slate-900 us-ls-0_01em">
                        ${escapeHTML(modalTitle)}
                    </h3>
                    <button class="btn btn-ghost btn-icon" type="button" data-on-click="hideModalOverlay" 
                       
                        aria-label="${closeBtnText}">✕</button>
                </div>
                <div class="us-fs-0_92rem us-c-fg-slate-700 us-lh-1_5 us-mb-22px">
                    ${escapeHTML(message)}
                </div>
                <div class="us-d-flex us-jc-flex-end">
                    <button type="button" class="btn btn-primary" data-on-click="hideModalOverlay" 
                       >
                        ${closeBtnText}
                    </button>
                </div>
            </div>
        `;
        modalOverlay.style.display = 'flex';
    };

    // Save schedule via POST /api/calendar/schedule
    window.saveCalendarSchedule = async function(event) {
        event.preventDefault();
        const itemType = document.querySelector('input[name="item_type"]:checked')?.value || 'scan';
        const title = document.getElementById('sched-title')?.value || '';
        const scanType = document.getElementById('sched-scan-type')?.value || 'globale';
        const target = itemType === 'malware_scan'
            ? (document.getElementById('sched-malware-target')?.value || '').trim()
            : (document.getElementById('sched-target')?.value || '');
        const dept = document.getElementById('sched-dept')?.value || '';
        const date = document.getElementById('sched-date')?.value || '';
        const time = document.getElementById('sched-time')?.value || '';
        const location = document.getElementById('sched-location')?.value || 'Tutte';
        const recurrence = document.getElementById('sched-recurrence')?.value || 'none';
        const sendEmail = document.getElementById('sched-email-notify')?.checked ?? true;
        const recipientEmail = document.getElementById('sched-recipient-email')?.value || '';
        const notes = document.getElementById('sched-notes')?.value || '';

        const payload = {
            title: title,
            item_type: itemType,
            scan_type: scanType,
            target: target,
            department: dept,
            device_filter: scanType === 'stampanti' ? 'stampanti' : (scanType === 'pc' ? 'pc' : ''),
            scheduled_date: date,
            scheduled_time: time,
            recurrence: recurrence,
            send_email: sendEmail,
            recipient_email: recipientEmail,
            notes: notes,
            location: location
        };

        try {
            const { ok, status, data } = await Omnia.api.post('/api/calendar/schedule', payload, { withStatus: true });
            if (!ok) {
                Omnia.calendar.showNoticeModal(Omnia.calendar.refusalText(status, data, t('calendar.schedule.save_failed')));
                return;
            }
            window.closeCalendarModal();
            if (typeof window.showToast === 'function') {
                window.showToast(data.message || t('calendar.schedule.saved'), 'success');
            }
            await Omnia.calendar.refreshData();
        } catch (err) {
            console.error('Error saving schedule:', err);
            Omnia.calendar.showNoticeModal(t('calendar.schedule.server_error'));
        }
    };

})(window);
