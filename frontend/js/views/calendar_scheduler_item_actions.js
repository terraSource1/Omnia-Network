// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Calendar & Scan Scheduler: Edit, Move, Delete, Run Now & Item Detail
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';
    Omnia.calendar = Omnia.calendar || {};

    const { getLocalizedStatus, escapeHTML } = Omnia.calendar;

    // 2) Modifica Modal (Requirement 3.2 & 4: Admin password required, Light theme)
    window.openEditModal = function(itemId) {
        const item = Omnia.calendar.state.items.find(i => i.id === itemId);
        if (!item) return;


        const modalOverlay = document.getElementById('modal-overlay');
        const modalContent = document.getElementById('modal-content-area');
        if (!modalOverlay || !modalContent) return;

        modalContent.innerHTML = `
            <div class="us-p-24px us-minw-440px us-maxw-540px us-bg-bg-white us-c-fg-slate-900 us-r-8px">
                <div class="us-d-flex us-jc-space-between us-ai-center us-bb-1px-solid-ln-slate-200 us-pb-12px us-mb-16px">
                    <h3 class="us-m-0 us-fs-1_2rem us-c-fg-slate-900 us-fw-700">
                        ${t('calendar.item.edit_schedule')}
                    </h3>
                    <button class="btn btn-ghost" type="button" data-on-click="closeCalendarModal">${t('calendar.item.close')}</button>
                </div>

                <form data-on-submit="submitEditSchedule" data-args="${escapeHTML(JSON.stringify(['$event', item.id]))}">
                    <div class="us-mb-14px">
                        <label class="us-d-block us-fs-0_8rem us-c-fg-slate-700 us-fw-600 us-mb-6px">${t('calendar.item.activity_title')}</label>
                        <input type="text" id="edit-sched-title" required value="${escapeHTML(item.title)}" class="us-w-100pc us-p-8px-12px us-bg-bg-white us-b-1px-solid-ln-slate-300 us-r-6px us-c-fg-slate-900 us-fs-0_85rem" />
                    </div>

                    <div class="us-d-flex us-gap-12px us-mb-14px">
                        <div class="us-f-1">
                            <label class="us-d-block us-fs-0_8rem us-c-fg-slate-700 us-fw-600 us-mb-6px">${t('calendar.item.date')}</label>
                            <input type="date" id="edit-sched-date" required value="${escapeHTML(item.scheduled_date)}" class="us-w-100pc us-p-8px-10px us-bg-bg-white us-b-1px-solid-ln-slate-300 us-r-6px us-c-fg-slate-900 us-fs-0_85rem" />
                        </div>
                        <div class="us-f-1">
                            <label class="us-d-block us-fs-0_8rem us-c-fg-slate-700 us-fw-600 us-mb-6px">${t('calendar.item.time')}</label>
                            <input type="time" id="edit-sched-time" required value="${escapeHTML(item.scheduled_time)}" class="us-w-100pc us-p-8px-10px us-bg-bg-white us-b-1px-solid-ln-slate-300 us-r-6px us-c-fg-slate-900 us-fs-0_85rem" />
                        </div>
                    </div>

                    <div class="us-mb-14px">
                        <label class="us-d-block us-fs-0_8rem us-c-fg-slate-700 us-fw-600 us-mb-6px">
                            ${t('calendar.item.automatic_recurrence')}
                        </label>
                        <select id="edit-sched-recurrence" class="us-w-100pc us-p-8px-10px us-bg-bg-white us-b-1px-solid-ln-slate-300 us-r-6px us-c-fg-slate-900 us-fs-0_85rem">
                            <option value="none" ${(!item.recurrence || item.recurrence === 'none') ? 'selected' : ''}>${t('calendar.item.none_single_execution')}</option>
                            <option value="weekly" ${item.recurrence === 'weekly' ? 'selected' : ''}>${t('calendar.item.weekly_every_7_days')}</option>
                            <option value="monthly" ${item.recurrence === 'monthly' ? 'selected' : ''}>${t('calendar.item.monthly_same_day_every')}</option>
                            <option value="quarterly" ${item.recurrence === 'quarterly' ? 'selected' : ''}>${t('calendar.item.quarterly_every_3_months')}</option>
                        </select>
                    </div>

                    <div class="us-mb-14px">
                        <label class="us-d-block us-fs-0_8rem us-c-fg-slate-600 us-fw-600 us-mb-6px">${t('calendar.item.notes')}</label>
                        <textarea id="edit-sched-notes" rows="2" class="us-w-100pc us-p-8px-10px us-bg-bg-white us-b-1px-solid-ln-slate-300 us-r-6px us-c-fg-slate-900 us-fs-0_82rem">${escapeHTML(item.notes || '')}</textarea>
                    </div>

                    <!-- Security Admin Password Required (Requirement 4) -->
                    <div class="us-bg-bg-red-50 us-b-1px-solid-ln-red-300 us-r-6px us-p-14px us-mb-18px">
                        <div class="us-c-fg-red-700 us-fw-700 us-fs-0_82rem us-mb-4px">
                            ${t('calendar.item.administrator_authorization_required')}
                        </div>
                        <p class="us-m-0-0-8px-0 us-fs-0_74rem us-c-fg-slate-500">
                            ${t('calendar.item.modifications_can_only_executed')}
                        </p>
                        <input type="text" class="omnia-secret us-w-100pc us-p-8px-12px us-bg-bg-white us-b-1px-solid-ln-red-600 us-r-6px us-c-fg-slate-900 us-fs-0_85rem" autocomplete="off" spellcheck="false" id="edit-admin-password" required placeholder="${t('calendar.item.admin_password')}" />
                    </div>

                    <div class="us-d-flex us-jc-flex-end us-gap-10px">
                        <button type="button" class="btn" data-on-click="closeCalendarModal">${t('calendar.item.cancel')}</button>
                        <button type="submit" class="btn btn-primary">${t('calendar.item.save_changes')}</button>
                    </div>
                </form>
            </div>
        `;
        modalOverlay.style.display = 'flex';
    };

    window.submitEditSchedule = async function(event, itemId) {
        event.preventDefault();
        const title = document.getElementById('edit-sched-title')?.value;
        const date = document.getElementById('edit-sched-date')?.value;
        const time = document.getElementById('edit-sched-time')?.value;
        const recurrence = document.getElementById('edit-sched-recurrence')?.value || 'none';
        const notes = document.getElementById('edit-sched-notes')?.value;
        const adminPwd = document.getElementById('edit-admin-password')?.value;

        try {
            const { ok, status, data } = await Omnia.api.put(`/api/calendar/items/${itemId}`, {
                title: title,
                scheduled_date: date,
                scheduled_time: time,
                recurrence: recurrence,
                notes: notes,
                admin_password: adminPwd
            }, { withStatus: true });
            if (!ok) {
                Omnia.calendar.showNoticeModal(Omnia.calendar.refusalText(status, data, t('calendar.item.update_failed')));
                return;
            }
            window.closeCalendarModal();
            if (typeof window.showToast === 'function') window.showToast(data.message || t('calendar.item.updated'), 'success');
            await Omnia.calendar.refreshData();
        } catch (err) {
            console.error('Error modifying item:', err);
            Omnia.calendar.showNoticeModal(t('calendar.item.server_connection_error'));
        }
    };

    // 3) Sposta Modal (Requirement 3.3 & Drag-Drop, Light theme)
    window.openRescheduleModal = function(itemId, targetNewDate = null) {
        const item = Omnia.calendar.state.items.find(i => i.id === itemId);
        if (!item) return;


        const effectiveNewDate = targetNewDate || item.scheduled_date;

        const modalOverlay = document.getElementById('modal-overlay');
        const modalContent = document.getElementById('modal-content-area');
        if (!modalOverlay || !modalContent) return;

        modalContent.innerHTML = `
            <div class="us-p-24px us-minw-400px us-maxw-480px us-bg-bg-white us-c-fg-slate-900 us-r-8px">
                <div class="us-d-flex us-jc-space-between us-ai-center us-bb-1px-solid-ln-slate-200 us-pb-12px us-mb-16px">
                    <h3 class="us-m-0 us-fs-1_2rem us-c-fg-slate-900 us-fw-700">
                        ${t('calendar.item.reschedule_move_plan')}
                    </h3>
                    <button class="btn btn-ghost" type="button" data-on-click="closeCalendarModal">${t('calendar.item.close')}</button>
                </div>

                <form data-on-submit="submitReschedule" data-args="${escapeHTML(JSON.stringify(['$event', item.id]))}">
                    <p class="us-m-0-0-14px-0 us-fs-0_85rem us-c-fg-slate-600">
                        ${t('calendar.item.task')} <strong class="us-c-fg-sky-600">${escapeHTML(item.title)}</strong><br>
                        ${t('calendar.item.current_date_time', { date: escapeHTML(item.scheduled_date), time: escapeHTML(item.scheduled_time) })}
                        ${targetNewDate && targetNewDate !== item.scheduled_date ? `
                            <span class="us-d-block us-mt-6px us-p-6px-10px us-bg-bg-sky-100 us-b-1px-solid-ln-sky-200 us-r-5px us-c-fg-sky-700 us-fw-600 us-fs-0_82rem">
                                ${t('calendar.item.moving', { target_new_date: escapeHTML(targetNewDate) })}
                            </span>
                        ` : ''}
                    </p>

                    <div class="us-d-flex us-gap-12px us-mb-14px">
                        <div class="us-f-1">
                            <label class="us-d-block us-fs-0_8rem us-c-fg-slate-700 us-fw-600 us-mb-6px">${t('calendar.item.new_date')}</label>
                            <input type="date" id="move-new-date" required value="${escapeHTML(effectiveNewDate)}" class="us-w-100pc us-p-8px-10px us-bg-bg-white us-b-1px-solid-ln-slate-300 us-r-6px us-c-fg-slate-900 us-fs-0_85rem" />
                        </div>
                        <div class="us-f-1">
                            <label class="us-d-block us-fs-0_8rem us-c-fg-slate-700 us-fw-600 us-mb-6px">${t('calendar.item.new_time')}</label>
                            <input type="time" id="move-new-time" required value="${escapeHTML(item.scheduled_time)}" class="us-w-100pc us-p-8px-10px us-bg-bg-white us-b-1px-solid-ln-slate-300 us-r-6px us-c-fg-slate-900 us-fs-0_85rem" />
                        </div>
                    </div>

                    <!-- Admin password verification -->
                    <div class="us-bg-bg-red-50 us-b-1px-solid-ln-red-300 us-r-6px us-p-12px us-mb-18px">
                        <label class="us-d-block us-fs-0_78rem us-c-fg-red-700 us-fw-700 us-mb-6px">
                            ${t('calendar.item.admin_password_required')}
                        </label>
                        <input type="text" class="omnia-secret us-w-100pc us-p-8px-12px us-bg-bg-white us-b-1px-solid-ln-red-600 us-r-6px us-c-fg-slate-900 us-fs-0_85rem" autocomplete="off" spellcheck="false" id="move-admin-password" required autofocus placeholder="${t('calendar.item.enter_password')}" />
                    </div>

                    <div class="us-d-flex us-jc-flex-end us-gap-10px">
                        <button type="button" class="btn" data-on-click="closeCalendarModal">${t('calendar.item.cancel')}</button>
                        <button type="submit" class="btn btn-primary">${t('calendar.item.confirm_move')}</button>
                    </div>
                </form>
            </div>
        `;
        modalOverlay.style.display = 'flex';
    };

    window.submitReschedule = async function(event, itemId) {
        event.preventDefault();
        const newDate = document.getElementById('move-new-date')?.value;
        const newTime = document.getElementById('move-new-time')?.value;
        const adminPwd = document.getElementById('move-admin-password')?.value;

        try {
            const { ok, status, data } = await Omnia.api.post(`/api/calendar/items/${itemId}/reschedule`, {
                new_date: newDate,
                new_time: newTime,
                admin_password: adminPwd
            }, { withStatus: true });
            if (!ok) {
                Omnia.calendar.showNoticeModal(Omnia.calendar.refusalText(status, data, t('calendar.item.move_failed')));
                return;
            }
            window.closeCalendarModal();
            if (typeof window.showToast === 'function') window.showToast(data.message || t('calendar.item.moved'), 'success');
            await Omnia.calendar.refreshData();
        } catch (err) {
            console.error('Error rescheduling item:', err);
            Omnia.calendar.showNoticeModal(t('calendar.item.server_connection_error'));
        }
    };

    // 4) Elimina Modal (Requirement: Agenda notes do NOT require admin password; Scans require admin password)
    window.openDeleteModal = function(itemId) {
        const item = Omnia.calendar.state.items.find(i => i.id === itemId);
        if (!item) return;

        const isNote = item.item_type === 'agenda_note';

        const modalOverlay = document.getElementById('modal-overlay');
        const modalContent = document.getElementById('modal-content-area');
        if (!modalOverlay || !modalContent) return;

        const titleText = isNote
            ? (t('calendar.item.delete_note_task'))
            : (t('calendar.item.delete_schedule'));

        const subTitleText = isNote
            ? (t('calendar.item.confirmation_required'))
            : (t('calendar.item.security_authorization_required'));

        const promptText = isNote
            ? (t('calendar.item.confirm_delete_note'))
            : (t('calendar.item.confirm_delete_task'));

        const deleteBtnText = isNote
            ? (t('calendar.item.delete'))
            : (t('calendar.item.delete_permanently'));

        modalContent.innerHTML = `
            <div class="us-p-24px us-minw-380px us-maxw-460px us-bg-bg-white us-c-fg-slate-900 us-r-8px">
                <div class="us-mb-14px">
                    <h3 class="us-m-0 us-fs-1_2rem us-c-fg-red-600 us-fw-700">
                        ${titleText}
                    </h3>
                    <span class="us-fs-0_78rem us-c-fg-slate-500">${subTitleText}</span>
                </div>

                <p class="us-m-0-0-14px-0 us-fs-0_85rem us-c-fg-slate-700 us-lh-1_4">
                    ${promptText}<br>
                    <strong class="us-c-fg-slate-900 us-fs-0_95rem us-d-block us-mt-4px">${escapeHTML(item.title)} (${escapeHTML(item.scheduled_date)} ${escapeHTML(item.scheduled_time)})</strong>
                </p>

                <form data-on-submit="submitDeleteSchedule" data-args="${escapeHTML(JSON.stringify(['$event', item.id, isNote]))}">
                    ${!isNote ? `
                    <div class="us-bg-bg-red-50 us-b-1px-solid-ln-red-300 us-r-6px us-p-14px us-mb-18px">
                        <label class="us-d-block us-fs-0_8rem us-fw-700 us-c-fg-red-700 us-mb-6px">
                            ${t('calendar.item.enter_administrator_password')}
                        </label>
                        <input type="text" class="omnia-secret us-w-100pc us-p-8px-12px us-bg-bg-white us-b-1px-solid-ln-red-600 us-r-6px us-c-fg-slate-900 us-fs-0_85rem" autocomplete="off" spellcheck="false" id="delete-admin-password" required autofocus placeholder="Password admin..." />
                    </div>
                    ` : '<div class="us-mb-18px"></div>'}

                    <div class="us-d-flex us-jc-flex-end us-gap-10px">
                        <button type="button" class="btn" data-on-click="closeCalendarModal">${t('calendar.item.cancel')}</button>
                        <button type="submit" class="btn btn-danger">${deleteBtnText}</button>
                    </div>
                </form>
            </div>
        `;
        modalOverlay.style.display = 'flex';
    };

    window.submitDeleteSchedule = async function(event, itemId, isNote = false) {
        event.preventDefault();
        const adminPwd = isNote ? '' : (document.getElementById('delete-admin-password')?.value || '');

        try {
            const { ok, status, data } = await Omnia.api.delete(`/api/calendar/items/${itemId}`, { admin_password: adminPwd }, { withStatus: true });
            if (!ok) {
                Omnia.calendar.showNoticeModal(Omnia.calendar.refusalText(status, data, t('calendar.item.error_deleting_task')));
                return;
            }
            window.closeCalendarModal();
            const successMsg = isNote
                ? (t('calendar.item.note_removed_successfully'))
                : (data.message || (t('calendar.item.schedule_deleted')));
            if (typeof window.showToast === 'function') window.showToast(successMsg, 'info');
            await Omnia.calendar.refreshData();
        } catch (err) {
            console.error('Error deleting item:', err);
            Omnia.calendar.showNoticeModal(t('calendar.item.connection_error'));
        }
    };

    // Instant Execution: Run Now
    window.triggerRunNow = async function(itemId) {
        const item = Omnia.calendar.state.items.find(i => i.id === itemId);
        const confirmMsg = t('calendar.item.run_now_confirm', { title: item ? item.title : '' });
        if (!(await window.showConfirmDialog({ message: confirmMsg, confirmText: t('calendar.item.run_now') }))) return;

        try {
            if (typeof window.showToast === 'function') window.showToast(t('calendar.item.scan_starting'), 'info');
            const { ok, status, data } = await Omnia.api.post(`/api/calendar/items/${itemId}/run-now`, undefined, { withStatus: true });
            if (status === 409) {
                Omnia.calendar.showNoticeModal(window.t('calendar_run_now_already_running'));
                return;
            }
            if (!ok || data.status === 'error') {
                Omnia.calendar.showNoticeModal(data.detail || data.message || data.summary || t('calendar.item.scan_failed'));
                return;
            }
            if (typeof window.showToast === 'function') {
                const done = data.scanned_files !== undefined
                    ? t('malware_engine.calendar_done', { files: data.scanned_files, threats: data.threats_count })
                    : t('calendar.item.scan_done', { count: data.total_devices });
                window.showToast(done, data.threats_count ? 'warning' : 'success');
            }
            await Omnia.calendar.refreshData();
            if (Omnia.calendar.state.activeTab === 'results') {
                await window.loadCalendarResults();
            }
        } catch (err) {
            console.error('Error running scan now:', err);
            Omnia.calendar.showNoticeModal(t('calendar.item.start_failed'));
        }
    };

    // Item Detail Modal
    Omnia.calendar.openItemDetailModal = function(item) {

        const modalOverlay = document.getElementById('modal-overlay');
        const modalContent = document.getElementById('modal-content-area');
        if (!modalOverlay || !modalContent) return;

        const isScan = item.item_type === 'scan' || item.item_type === 'malware_scan';

        modalContent.innerHTML = `
            <div class="us-p-24px us-minw-420px us-maxw-520px us-bg-bg-white us-c-fg-slate-900 us-r-8px">
                <div class="us-d-flex us-jc-space-between us-ai-center us-bb-1px-solid-ln-slate-200 us-pb-12px us-mb-16px">
                    <h3 class="us-m-0 us-fs-1_2rem us-c-fg-slate-900 us-fw-700">${escapeHTML(item.title)}</h3>
                    <button class="btn btn-ghost" type="button" data-on-click="closeCalendarModal">${t('calendar.item.close')}</button>
                </div>

                <div class="us-fs-0_85rem us-c-fg-slate-700 us-lh-1_6 us-mb-18px">
                    <div class="us-d-grid us-gtc-140px-1fr us-gap-8px us-mb-12px">
                        <span class="us-c-fg-slate-500">${t('calendar.item.status')}</span>
                        <span><strong class="cal-status-text${(item.status === 'Completata' || item.status === 'Completed' || item.status === 'Abgeschlossen') ? ' is-done' : ''}">${escapeHTML(getLocalizedStatus(item.status))}</strong></span>

                        <span class="us-c-fg-slate-500">${t('calendar.item.date_time')}</span>
                        <span>${t('calendar.item.date_at_time', { date: escapeHTML(item.scheduled_date), time: escapeHTML(item.scheduled_time) })}</span>

                        <span class="us-c-fg-slate-500">${t('calendar.item.type')}</span>
                        <span class="us-tt-capitalize">${escapeHTML(item.item_type)} ${item.scan_type ? `(${escapeHTML(item.scan_type)})` : ''}</span>

                        <span class="us-c-fg-slate-500">${t('calendar.item.location')}</span>
                        <span>${item.location === 'Tutte' ? (t('calendar.item.all_workplaces')) : escapeHTML(item.location || 'Tutte')}</span>

                        ${item.department ? `
                            <span class="us-c-fg-slate-500">${t('calendar.item.department')}</span>
                            <span>${escapeHTML(item.department)}</span>
                        ` : ''}

                        ${item.target ? `
                            <span class="us-c-fg-slate-500">${t('calendar.item.target_scope')}</span>
                            <span><code class="us-bg-bg-slate-100 us-p-2px-6px us-r-4px us-c-fg-slate-900">${escapeHTML(item.target)}</code></span>
                        ` : ''}

                        <span class="us-c-fg-slate-500">${t('calendar.item.email_notification')}</span>
                        <span>${item.send_email ? t('calendar.item.email_enabled', { email: escapeHTML(item.recipient_email || t('calendar.item.email_default')) }) : (t('calendar.item.disabled'))}</span>

                        <span class="us-c-fg-slate-500">${t('calendar.item.recurrence')}</span>
                        <span>${item.recurrence && item.recurrence !== 'none' ? `<strong class="us-c-fg-sky-600 us-tt-capitalize">${escapeHTML(item.recurrence)}</strong> ${t('calendar.item.auto_cycle')}` : (t('calendar.item.none_single'))}</span>
                    </div>

                    ${item.notes ? `
                        <div class="us-bg-bg-slate-50 us-b-1px-solid-ln-slate-200 us-r-6px us-p-10px us-mt-10px">
                            <strong class="us-c-fg-slate-600 us-fs-0_78rem">${t('calendar.item.details_notes')}</strong>
                            <p class="us-m-4px-0-0-0 us-c-fg-slate-800 us-fs-0_82rem">${escapeHTML(item.notes)}</p>
                        </div>
                    ` : ''}
                </div>

                <div class="us-d-flex us-jc-space-between us-ai-center us-bt-1px-solid-ln-slate-200 us-pt-14px">
                    <div>
                        ${isScan ? `
                            <button class="btn btn-primary btn-sm" data-requires="admin" data-on-click="closeCalendarModalThen" data-args="${escapeHTML(JSON.stringify(['triggerRunNow', item.id]))}">
                                ${t('calendar.item.run_now')}
                            </button>
                        ` : ''}
                    </div>
                    <div class="us-d-flex us-gap-8px">
                        <button class="btn btn-sm" data-requires="management" data-on-click="closeCalendarModalThen" data-args="${escapeHTML(JSON.stringify(['openEditModal', item.id]))}">
                            ${t('calendar.item.edit')}
                        </button>
                        <button class="btn btn-sm" data-requires="management" data-on-click="closeCalendarModalThen" data-args="${escapeHTML(JSON.stringify(['openRescheduleModal', item.id]))}">
                            ${t('calendar.item.move')}
                        </button>
                        <button class="btn btn-danger btn-sm" data-requires="management" data-on-click="closeCalendarModalThen" data-args="${escapeHTML(JSON.stringify(['openDeleteModal', item.id]))}">
                            ${t('calendar.item.delete')}
                        </button>
                    </div>
                </div>
            </div>
        `;
        modalOverlay.style.display = 'flex';
    };

})(window);
