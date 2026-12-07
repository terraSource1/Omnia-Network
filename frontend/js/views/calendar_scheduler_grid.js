// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Calendar & Scan Scheduler: Monthly Grid, Export & Drag-Drop
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';
    Omnia.calendar = Omnia.calendar || {};

    const { escapeHTML } = Omnia.calendar;

    // Render 7-column monthly grid (Monday to Sunday)
    function renderCalendarGrid() {
        const container = document.getElementById('calendar-grid-container');
        if (!container) return;

        const lang = (window.currentLang || document.documentElement.lang || 'it').toLowerCase();
        const isDe = lang.startsWith('de');
        const isIt = lang.startsWith('it');

        const dayNames = ['mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun'].map(d => t(`calendar.weekday.${d}`));

        const y = Omnia.calendar.state.currentYear;
        const m = Omnia.calendar.state.currentMonth;

        const firstDay = new Date(y, m - 1, 1);
        const lastDay = new Date(y, m, 0);
        const totalDays = lastDay.getDate();

        // Convert JS Sunday (0) to European Monday-first (0-6, Sunday=6)
        let firstDayOfWeek = (firstDay.getDay() + 6) % 7;
        const prevLastDay = new Date(y, m - 1, 0).getDate();
        const todayStr = new Date().toISOString().split('T')[0];

        // Map items by date
        const itemsByDate = {};
        Omnia.calendar.state.items.forEach(it => {
            if (!itemsByDate[it.scheduled_date]) itemsByDate[it.scheduled_date] = [];
            itemsByDate[it.scheduled_date].push(it);
        });

        // Map holidays by date
        const holidaysByDate = {};
        Omnia.calendar.state.holidays.forEach(h => {
            if (!holidaysByDate[h.date]) holidaysByDate[h.date] = [];
            holidaysByDate[h.date].push(h);
        });

        let html = `
            <table class="calendar-table">
                <thead>
                    <tr>
                        ${dayNames.map((name, idx) => `
                            <th class="calendar-th ${idx === 6 ? 'th-sunday' : ''}">${name}</th>
                        `).join('')}
                    </tr>
                </thead>
                <tbody>
        `;

        let currentDayCount = 1;
        let nextMonthDay = 1;
        const totalCells = Math.ceil((firstDayOfWeek + totalDays) / 7) * 7;
        const activeNations = Omnia.calendar.state.activeNations || ['IT', 'DE', 'ENG'];

        for (let cell = 0; cell < totalCells; cell++) {
            if (cell % 7 === 0) html += '<tr>';

            const dayOfWeekIdx = cell % 7;
            const isSunday = (dayOfWeekIdx === 6);

            let cellDateStr = '';
            let displayNum = '';
            let isCurrentMonth = false;

            if (cell < firstDayOfWeek) {
                const pDay = prevLastDay - firstDayOfWeek + cell + 1;
                const prevM = m === 1 ? 12 : m - 1;
                const prevY = m === 1 ? y - 1 : y;
                cellDateStr = `${prevY}-${String(prevM).padStart(2, '0')}-${String(pDay).padStart(2, '0')}`;
                displayNum = pDay;
                isCurrentMonth = false;
            } else if (currentDayCount <= totalDays) {
                cellDateStr = `${y}-${String(m).padStart(2, '0')}-${String(currentDayCount).padStart(2, '0')}`;
                displayNum = currentDayCount;
                isCurrentMonth = true;
                currentDayCount++;
            } else {
                const nextM = m === 12 ? 1 : m + 1;
                const nextY = m === 12 ? y + 1 : y;
                cellDateStr = `${nextY}-${String(nextM).padStart(2, '0')}-${String(nextMonthDay).padStart(2, '0')}`;
                displayNum = nextMonthDay;
                nextMonthDay++;
                isCurrentMonth = false;
            }

            const isToday = (cellDateStr === todayStr);
            const isSelected = (Omnia.calendar.state.selectedDate === cellDateStr);

            // Filter holidays by active nations (Requirement 3: IT, DE, ENG)
            const dayHolidays = (holidaysByDate[cellDateStr] || []).filter(h => {
                const c = (h.country || '').toUpperCase();
                return activeNations.includes(c);
            });
            const isHoliday = dayHolidays.length > 0;
            const dayItems = itemsByDate[cellDateStr] || [];

            let cellClasses = ['calendar-day-cell'];
            if (!isCurrentMonth) cellClasses.push('other-month');
            if (isToday) cellClasses.push('is-today');
            if (isSelected) cellClasses.push('is-selected');
            if (isSunday) cellClasses.push('is-sunday');
            if (isHoliday) cellClasses.push('is-holiday');

            const holidayNations = [...new Set(dayHolidays.map(h => h.country))];

            // Calculate network traffic load from planned scans
            const dayScans = dayItems.filter(it => it.item_type === 'scan');
            const scanCount = dayScans.length;
            const trafficPct = scanCount >= 3 ? 100 : (scanCount === 2 ? 66 : (scanCount === 1 ? 33 : 0));
            const trafficLevel = scanCount >= 3 ? 'is-high' : (scanCount === 2 ? 'is-medium' : 'is-low');
            const trafficTitle = scanCount > 0 
                ? t('calendar.grid.network_load', { level: t(scanCount >= 3 ? 'calendar.grid.load_high' : (scanCount === 2 ? 'calendar.grid.load_medium' : 'calendar.grid.load_low')), count: scanCount })
                : '';

            // Cap items displayed to 2 to prevent row distortion, with +X badge
            const maxBadges = 2;
            const visibleItems = dayItems.slice(0, maxBadges);
            const remainingCount = dayItems.length - maxBadges;

            html += `
                <td class="${cellClasses.join(' ')}" 
                    data-date="${cellDateStr}"
                    draggable="false"
                    data-on-dragover="handleCalendarDayDragOver"
                    data-on-dragleave="handleCalendarDayDragLeave"
                    data-on-drop="handleCalendarDayDrop"
                    data-on-click="handleCalendarDayClick"
                    data-on-dblclick="handleCalendarDayDblClick"
                    data-on-contextmenu="handleCalendarDayContextMenu"
                    data-args="${escapeHTML(JSON.stringify(['$event', cellDateStr]))}">
                    
                    <!-- Day Header: Number + Holiday Tag -->
                    <div class="us-d-flex us-jc-space-between us-ai-center us-mb-4px">
                        <div class="us-d-flex us-ai-center us-gap-4px">
                            <span class="day-number cal-day-num${isSunday || isHoliday ? ' is-red' : ''}">
                                ${displayNum}
                            </span>
                            ${isHoliday ? `<span class="us-fs-0_62rem us-fw-800 us-c-fg-red-700 us-bg-bg-red-100 us-b-1px-solid-ln-red-300 us-p-0-4px us-r-3px">${t('calendar.grid.holiday')}</span>` : ''}
                        </div>
                        ${isToday ? `<span class="us-fs-0_65rem us-bg-bg-sky-600 us-c-fg-white us-p-1px-5px us-r-4px us-fw-600">${t('calendar.grid.today')}</span>` : ''}
                    </div>

                    <!-- Holidays Badges (Localized to active country) -->
                    ${dayHolidays.map(h => {
                        const hTitle = isDe ? (h.name_de || h.name) : (isIt ? h.name : (h.name_en || h.name));
                        return `
                            <div class="cal-badge cal-badge-holiday" title="${escapeHTML(hTitle)}">
                                ${escapeHTML(h.short_name || hTitle)}
                            </div>
                        `;
                    }).join('')}

                    <!-- Biomedical maintenance: read only, opens the product card (biomed_list.js) -->
                    ${Omnia.biomed && Omnia.biomed.calendar ? Omnia.biomed.calendar.badges(cellDateStr) : ''}

                    <!-- Maintenance due items: read only, open the maintenance page (calendar_maintenance.js) -->
                    ${Omnia.maintenanceCalendar ? Omnia.maintenanceCalendar.badges(cellDateStr) : ''}

                    <!-- Scheduled Items & Agenda Notes Badges (Draggable, with [Auto] indicator) -->
                    ${visibleItems.map(item => {
                        const isMalware = item.item_type === 'malware_scan';
                        const isScan = item.item_type === 'scan' || isMalware;
                        const isCompleted = (item.status === 'Completata' || item.status === 'Completed' || item.status === 'Abgeschlossen');
                        const badgeCls = isScan ? (isCompleted ? 'cal-badge-scan completed' : 'cal-badge-scan') : 'cal-badge-agenda';
                        const prefix = isMalware ? t('malware_engine.calendar_badge') : isScan
                            ? (item.scan_type === 'stampanti' ? (t('calendar.grid.printers')) : (item.scan_type === 'pc' ? 'PC' : 'Scan')) 
                            : (t('calendar.grid.note'));
                        const isRecur = (item.recurrence && item.recurrence !== 'none');
                        const recurTag = isRecur ? '<span class="us-fw-700 us-c-fg-sky-600">[Auto] </span>' : '';

                        return `
                            <div class="cal-badge ${badgeCls}" 
                                 draggable="true"
                                 data-on-dragstart="handleCalendarBadgeDragStart"
                                 title="${escapeHTML(item.scheduled_time + ' ' + item.title + (isRecur ? ' (' + item.recurrence + ')' : '') + ' (' + item.status + ')')}"
                                 data-on-click="handleCalendarItemClick"
                                 data-on-contextmenu="handleCalendarItemContextMenu"
                                 data-stop="1"
                                 data-args="${escapeHTML(JSON.stringify(['$event', item.id, cellDateStr]))}">
                                <span class="us-fw-700">${escapeHTML(item.scheduled_time)}</span> 
                                <span>[${prefix}]</span> 
                                ${recurTag}<span>${escapeHTML(item.title)}</span>
                            </div>
                        `;
                    }).join('')}

                    <!-- +X More Badge if more items exist -->
                    ${remainingCount > 0 ? `
                        <div class="cal-badge cal-badge-more" 
                             data-on-click="openDayOverviewModal" data-stop="1" data-args="${escapeHTML(JSON.stringify([cellDateStr]))}"
                             title="${t('calendar.grid.view_all_tasks_this', { day_items_count: dayItems.length })}">
                            ${t('calendar.grid.more_count', { count: remainingCount })}
                        </div>
                    ` : ''}

                    <!-- Traffic Bar at bottom of day cell -->
                    ${scanCount > 0 ? `
                        <div class="cal-traffic-container" title="${escapeHTML(trafficTitle)}">
                            <div class="cal-traffic-bar ${trafficLevel}" data-dyn-style="width: ${trafficPct}%"></div>
                        </div>
                    ` : ''}
                </td>
            `;

            if (cell % 7 === 6) html += '</tr>';
        }

        html += `
                </tbody>
            </table>
        `;

        container.innerHTML = html;
    }

    // Helper: Select day cell visually in blue (Requirement 1)
    function selectDayCell(dateStr) {
        Omnia.calendar.state.selectedDate = dateStr;
        document.querySelectorAll('.calendar-day-cell').forEach(c => c.classList.remove('is-selected'));
        const target = document.querySelector(`.calendar-day-cell[data-date="${dateStr}"]`);
        if (target) {
            target.classList.add('is-selected');
        }
    }

    // Export calendar schedules (iCal / CSV)
    window.exportCalendar = function(format) {
        const f = (format || 'ical').toLowerCase();
        window.open(`/api/calendar/export/${f}`, '_blank');
    };

    // Double click on a day cell opens the scan scheduler for that day
    window.handleCalendarDayDblClick = function(event, dateStr) {
        window.openScheduleModal(dateStr, 'scan');
    };

    // Drag & Drop Handlers for Calendar items between days
    window.handleCalendarBadgeDragStart = function(event, itemId) {
        event.stopPropagation();
        event.dataTransfer.setData('text/plain', String(itemId));
        event.dataTransfer.effectAllowed = 'move';
    };

    window.handleCalendarDayDragOver = function(event) {
        event.preventDefault();
        event.dataTransfer.dropEffect = 'move';
        const cell = event.currentTarget;
        if (cell && !cell.classList.contains('drag-hover')) {
            cell.classList.add('drag-hover');
        }
    };

    window.handleCalendarDayDragLeave = function(event) {
        const cell = event.currentTarget;
        if (cell) {
            cell.classList.remove('drag-hover');
        }
    };

    window.handleCalendarDayDrop = function(event, targetDateStr) {
        event.preventDefault();
        const cell = event.currentTarget;
        if (cell) {
            cell.classList.remove('drag-hover');
        }
        const rawId = event.dataTransfer.getData('text/plain');
        const itemId = parseInt(rawId, 10);
        if (!itemId) return;
        const item = Omnia.calendar.state.items.find(i => i.id === itemId);
        if (!item) return;

        if (item.scheduled_date === targetDateStr) return;

        // Open reschedule modal with target date pre-filled and request admin password confirmation
        window.openRescheduleModal(itemId, targetDateStr);
    };

    // Shared with the other calendar_scheduler_*.js modules
    Object.assign(Omnia.calendar, { renderCalendarGrid, selectDayCell });

})(window);
