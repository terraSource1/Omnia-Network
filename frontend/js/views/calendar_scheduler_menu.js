// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Calendar & Scan Scheduler: Day Overview Modal & Context Menu
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';
    Omnia.calendar = Omnia.calendar || {};

    const { getLocalizedStatus, selectDayCell, escapeHTML } = Omnia.calendar;

    // Day Overview Modal for when a cell has multiple items (+X altri)
    window.openDayOverviewModal = function(dateStr) {
        if (typeof Omnia.calendar.closeContextMenu === 'function') {
            Omnia.calendar.closeContextMenu();
        }
        const lang = (window.currentLang || document.documentElement.lang || 'it').toLowerCase();
        const isDe = lang.startsWith('de');
        const isIt = lang.startsWith('it');

        const activeNations = Omnia.calendar.state.activeNations || ['IT', 'DE', 'ENG'];
        const dayHolidays = (Omnia.calendar.state.holidays || []).filter(h => h.date === dateStr && activeNations.includes((h.country || '').toUpperCase()));
        const dayItems = (Omnia.calendar.state.items || []).filter(i => i.scheduled_date === dateStr);

        const modalOverlay = document.getElementById('modal-overlay');
        const modalContent = document.getElementById('modal-content-area');
        if (!modalOverlay || !modalContent) return;

        modalContent.innerHTML = `
            <div class="us-p-24px us-minw-520px us-maxw-680px us-bg-bg-white us-c-fg-slate-900 us-r-8px">
                <div class="us-d-flex us-jc-space-between us-ai-center us-bb-1px-solid-ln-slate-200 us-pb-12px us-mb-16px">
                    <div>
                        <h3 class="us-m-0 us-fs-1_25rem us-c-fg-slate-900 us-fw-700">
                            ${t('calendar.menu.day_overview', { date_str: escapeHTML(dateStr) })}
                        </h3>
                        <span class="us-fs-0_8rem us-c-fg-slate-500">
                            ${t('calendar.menu.scheduled_tasks', { day_items_count: dayItems.length })}
                        </span>
                    </div>
                    <button class="btn btn-ghost" type="button" data-on-click="closeCalendarModal">${t('calendar.menu.close')}</button>
                </div>

                ${dayHolidays.length > 0 ? `
                    <div class="us-mb-14px us-p-10px-12px us-bg-bg-red-50 us-b-1px-solid-ln-red-300 us-r-6px">
                        <strong class="us-c-fg-red-800 us-fs-0_82rem us-d-block us-mb-4px">${t('calendar.menu.holidays_this_date')}</strong>
                        <div class="us-d-flex us-gap-8px us-fwr-wrap">
                            ${dayHolidays.map(h => {
                                const hTitle = isDe ? (h.name_de || h.name) : (isIt ? h.name : (h.name_en || h.name));
                                return `<span class="us-fs-0_78rem us-bg-bg-white us-b-1px-solid-ln-red-300 us-c-fg-red-700 us-p-2px-8px us-r-4px">${escapeHTML(hTitle)}</span>`;
                            }).join('')}
                        </div>
                    </div>
                ` : ''}

                <div class="us-maxh-380px us-oy-auto us-d-flex us-fd-column us-gap-10px">
                    ${dayItems.length === 0 ? `
                        <div class="us-ta-center us-p-30px us-c-fg-slate-500">
                            ${t('calendar.menu.no_tasks_scheduled_this')}
                        </div>
                    ` : dayItems.map(item => {
                        const isMalware = item.item_type === 'malware_scan';
                        const isScan = item.item_type === 'scan' || isMalware;
                        const isCompleted = (item.status === 'Completata' || item.status === 'Completed' || item.status === 'Abgeschlossen');
                        const isRecur = (item.recurrence && item.recurrence !== 'none');
                        const recurLabel = isRecur ? `${t('calendar.menu.recurrence')} ${escapeHTML(item.recurrence)}` : '';
                        const typeBadgeText = isMalware ? t('malware_engine.calendar_type') : isScan
                            ? (item.scan_type === 'stampanti' ? (t('calendar.menu.printers')) : (item.scan_type === 'pc' ? 'PC' : (t('calendar.menu.global_scan')))) 
                            : (t('calendar.menu.task_agenda'));

                        return `
                            <div class="us-b-1px-solid-ln-slate-200 us-r-6px us-p-12px us-bg-bg-slate-50 us-d-flex us-jc-space-between us-ai-center us-gap-12px">
                                <div class="us-f-1">
                                    <div class="us-d-flex us-ai-center us-gap-6px us-mb-4px">
                                        <span class="us-ff-font-mono us-fw-700 us-c-fg-sky-600 us-fs-0_85rem">${escapeHTML(item.scheduled_time)}</span>
                                        <span class="cal-type-badge${isScan ? ' is-scan' : ''}">
                                            ${typeBadgeText}
                                        </span>
                                        ${isRecur ? `<span class="us-fs-0_72rem us-p-1px-6px us-r-3px us-bg-bg-sky-100 us-c-fg-sky-600 us-fw-700">[Auto: ${escapeHTML(item.recurrence)}]</span>` : ''}
                                    </div>
                                    <div class="us-fw-700 us-fs-0_9rem us-c-fg-slate-900">${escapeHTML(item.title)}</div>
                                    <div class="us-fs-0_76rem us-c-fg-slate-500 us-mt-2px">
                                        ${t('calendar.menu.location')} ${item.location === 'Tutte' ? (t('calendar.menu.all_workplaces')) : escapeHTML(item.location || 'Tutte')} ${item.department ? `• ${t('calendar.menu.department')} ${escapeHTML(item.department)}` : ''} • ${t('calendar.menu.status')} <strong class="cal-status-text${isCompleted ? ' is-done' : ''}">${escapeHTML(getLocalizedStatus(item.status))}</strong>
                                    </div>
                                </div>
                                <div class="us-d-flex us-gap-6px us-flex-shrink-0">
                                    ${isScan ? `
                                        <button class="btn btn-primary btn-sm" data-requires="admin" data-on-click="closeCalendarModalThen" data-args="${escapeHTML(JSON.stringify(['triggerRunNow', item.id]))}">
                                            ${t('calendar.menu.run')}
                                        </button>
                                    ` : ''}
                                    <button class="btn btn-sm" data-requires="management" data-on-click="closeCalendarModalThen" data-args="${escapeHTML(JSON.stringify(['openEditModal', item.id]))}">
                                        ${t('calendar.menu.edit')}
                                    </button>
                                    <button class="btn btn-sm" data-requires="management" data-on-click="closeCalendarModalThen" data-args="${escapeHTML(JSON.stringify(['openRescheduleModal', item.id]))}">
                                        ${t('calendar.menu.move')}
                                    </button>
                                    <button class="btn btn-danger btn-sm" data-requires="management" data-on-click="closeCalendarModalThen" data-args="${escapeHTML(JSON.stringify(['openDeleteModal', item.id]))}">
                                        ${t('calendar.menu.delete')}
                                    </button>
                                </div>
                            </div>
                        `;
                    }).join('')}
                </div>

                <div class="us-d-flex us-jc-space-between us-ai-center us-bt-1px-solid-ln-slate-200 us-pt-14px us-mt-16px">
                    <button class="btn" data-requires="management" data-on-click="closeCalendarModalThen" data-args="${escapeHTML(JSON.stringify(['openScheduleModal', dateStr, 'scan']))}">
                        + ${t('calendar.menu.new_task_this_date')}
                    </button>
                    <button class="btn" data-on-click="closeCalendarModal">
                        ${t('calendar.menu.close')}
                    </button>
                </div>
            </div>
        `;

        modalOverlay.style.display = 'flex';
    };

    // Left click on calendar day: strictly select day cell in blue on the calendar and dismiss any open context menu
    window.handleCalendarDayClick = function(event, dateStr) {
        if (typeof Omnia.calendar.closeContextMenu === 'function') {
            Omnia.calendar.closeContextMenu();
        }
        if (event) {
            event.stopPropagation();
        }
        selectDayCell(dateStr);
    };

    // Right click on calendar day: Select day in blue and open context menu
    window.handleCalendarDayContextMenu = function(event, dateStr) {
        event.preventDefault();
        event.stopPropagation();
        selectDayCell(dateStr);
        Omnia.calendar.state.selectedItem = null;
        showContextMenu(event.clientX, event.clientY, dateStr, null);
    };

    // Right click on specific calendar item
    window.handleCalendarItemContextMenu = function(event, itemId, dateStr) {
        event.preventDefault();
        event.stopPropagation();
        selectDayCell(dateStr);
        const item = Omnia.calendar.state.items.find(i => i.id === itemId);
        Omnia.calendar.state.selectedItem = item;
        showContextMenu(event.clientX, event.clientY, dateStr, item);
    };

    // Left click on specific item: dismiss context menu and open detail
    window.handleCalendarItemClick = function(event, itemId) {
        if (typeof Omnia.calendar.closeContextMenu === 'function') {
            Omnia.calendar.closeContextMenu();
        }
        const item = Omnia.calendar.state.items.find(i => i.id === itemId);
        if (!item) return;
        Omnia.calendar.openItemDetailModal(item);
    };

    // Show floating right-click context menu: Clean text without emojis
    function showContextMenu(x, y, dateStr, item) {
        const menu = document.getElementById('calendar-day-context-menu');
        if (!menu) return;


        let menuHtml = `
            <div class="us-fs-0_76rem us-fw-700 us-c-fg-sky-600 us-p-4px-8px us-bb-1px-solid-ln-slate-200 us-mb-4px">
                ${escapeHTML(dateStr)} ${item ? `• ${escapeHTML(item.title)}` : ''}
            </div>

            <!-- 1) Pianifica -->
            <div class="cal-context-item" data-requires="management" data-on-click="closeContextMenuThen" data-args="${escapeHTML(JSON.stringify(['openScheduleModal', dateStr, 'scan', 'globale']))}">
                ${t('calendar.menu.schedule_global_scan')}
            </div>
            <div class="cal-context-item" data-requires="management" data-on-click="closeContextMenuThen" data-args="${escapeHTML(JSON.stringify(['openScheduleModal', dateStr, 'scan', 'mirata']))}">
                ${t('calendar.menu.schedule_targeted_scan')}
            </div>
            <div class="cal-context-item" data-requires="management" data-on-click="closeContextMenuThen" data-args="${escapeHTML(JSON.stringify(['openScheduleModal', dateStr, 'scan', 'stampanti']))}">
                ${t('calendar.menu.schedule_printers_only')}
            </div>
            <div class="cal-context-item" data-requires="management" data-on-click="closeContextMenuThen" data-args="${escapeHTML(JSON.stringify(['openScheduleModal', dateStr, 'scan', 'pc']))}">
                ${t('calendar.menu.schedule_pcs_terminals')}
            </div>

            <div class="cal-context-divider"></div>

            <!-- Agenda Note -->
            <div class="cal-context-item" data-requires="management" data-on-click="closeContextMenuThen" data-args="${escapeHTML(JSON.stringify(['openScheduleModal', dateStr, 'agenda_note']))}">
                ${t('calendar.menu.agenda_add_task_note')}
            </div>
        `;

        if (item) {
            menuHtml += `
                <div class="cal-context-divider"></div>
                <div class="cal-context-item" data-requires="management" data-on-click="closeContextMenuThen" data-args="${escapeHTML(JSON.stringify(['openEditModal', item.id]))}">
                    ${t('calendar.menu.edit_admin_password')}
                </div>
                <div class="cal-context-item" data-requires="management" data-on-click="closeContextMenuThen" data-args="${escapeHTML(JSON.stringify(['openRescheduleModal', item.id]))}">
                    ${t('calendar.menu.move_date_time')}
                </div>
                <div class="cal-context-item" data-requires="admin" data-on-click="closeContextMenuThen" data-args="${escapeHTML(JSON.stringify(['triggerRunNow', item.id]))}">
                    ${t('calendar.menu.run_immediately')}
                </div>
                <div class="cal-context-item us-c-fg-red-600 us-fw-600" data-requires="management" data-on-click="closeContextMenuThen" data-args="${escapeHTML(JSON.stringify(['openDeleteModal', item.id]))}">
                    ${item.item_type === 'agenda_note' 
                        ? (t('calendar.menu.delete'))
                        : (t('calendar.menu.delete_admin_password'))}
                </div>
            `;
        }

        menu.innerHTML = menuHtml;

        menu.style.display = 'block';
        const menuRect = menu.getBoundingClientRect();
        let posX = x;
        let posY = y;
        if (posX + menuRect.width > window.innerWidth - 10) posX = window.innerWidth - menuRect.width - 15;
        if (posY + menuRect.height > window.innerHeight - 10) posY = window.innerHeight - menuRect.height - 15;
        menu.style.left = `${Math.max(10, posX)}px`;
        menu.style.top = `${Math.max(10, posY)}px`;
    }

    Omnia.calendar.closeContextMenu = function() {
        const menu = document.getElementById('calendar-day-context-menu');
        if (menu) menu.style.display = 'none';
    };

    // Context menu entries: close the menu, then run the chosen window function (looked up at click time)
    window.closeContextMenuThen = function(action, ...args) {
        Omnia.calendar.closeContextMenu();
        window[action](...args);
    };

})(window);
