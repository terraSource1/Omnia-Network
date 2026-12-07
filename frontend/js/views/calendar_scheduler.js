// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Calendar & Scan Scheduler Subsystem
// Architecture: Modular Javascript Architecture (<= 800 lines)
// Clean Light Theme, Automatic User-Language Holiday Binding, No Extra Symbols

(function(window) {
    Omnia.calendar = Omnia.calendar || {};
    // used only in this module
    let _calContextMenuDismissBound;
    'use strict';

    const { getActiveLanguageCountry, getMonthNames, loadUserWarehouses, renderCalendarGrid, escapeHTML } = Omnia.calendar;


    // Main entry point called by router.js
    async function renderCalendarSchedulerView(contentArea) {
        const container = contentArea || document.querySelector('.content-view');
        if (!container) return;

        await loadUserWarehouses();


        const titleText = t('calendar.view.calendar_scan_scheduling');
        const descText = t('calendar.view.central_calendar_scheduled_network');

        const btnSchedule = t('calendar.view.schedule_scan');
        const btnNote = t('calendar.view.new_note');
        const tabCalendar = t('calendar.view.monthly_calendar_agenda');
        const tabResults = t('calendar.view.scheduled_scan_results');
        const locLabel = t('calendar.view.workplace');
        const allLoc = t('calendar.view.all_workplaces');
        const monthNames = getMonthNames();

        const userWhs = Omnia.calendar.state.userWarehouses || [];
        const whOptionsHtml = userWhs.map(wh => {
            const val = wh.name || wh.city || `Standort #${wh.id}`;
            const label = wh.city && wh.city !== wh.name ? `${wh.name} (${wh.city})` : val;
            return `<option value="${escapeHTML(val)}" ${Omnia.calendar.state.selectedLocation === val ? 'selected' : ''}>${escapeHTML(label)}</option>`;
        }).join('');

        container.innerHTML = `
            <div class="calendar-module-container us-d-flex us-fd-column us-gap-14px us-p-8px-4px-40px-4px">
                
                <!-- 1) Header Banner: No logo/emoji next to title, light clean theme, redundant refresh removed -->
                <div class="us-p-16px-20px us-r-10px us-d-flex us-fwr-wrap us-jc-space-between us-ai-center us-gap-16px us-bg-bg-white us-b-1px-solid-ln-slate-200 us-sh-0-1px-3px-rgba-0-0-0-0_04">
                    <div>
                        <h2 class="us-m-0 us-fs-1_35rem us-fw-700 us-c-fg-slate-900">
                            ${titleText}
                        </h2>
                        <p class="us-m-4px-0-0-0 us-fs-0_85rem us-c-fg-slate-500">${descText}</p>
                    </div>

                    <!-- Top Action Controls: Clean text without emojis -->
                    <div class="us-d-flex us-ai-center us-gap-8px us-fwr-wrap">
                        <button class="btn btn-primary" data-requires="management" data-on-click="openScheduleModal" data-args='[null, "scan"]'>
                            ${btnSchedule}
                        </button>
                        <button class="btn" data-requires="management" data-on-click="openScheduleModal" data-args='[null, "agenda_note"]'>
                            ${btnNote}
                        </button>
                        <button class="btn" data-on-click="exportCalendar" data-args='["ical"]' title="${t('calendar.view.export_all_scheduled_scans')}">
                            ${t('calendar.view.export_calendar_outlook_google')}
                        </button>
                        <button id="cal-btn-unified-export" class="btn" data-on-click="openMultiFormatExportModal" title="${t('calendar.view.export_selected_all_reports')}">
                            <span>${t('calendar.view.export')}</span>
                        </button>
                    </div>
                </div>

                <!-- 2) Tabs & Workplace Filter Bar (Holidays bound automatically to user language in Settings) -->
                <div class="us-p-8px-14px us-r-8px us-d-flex us-fwr-wrap us-jc-space-between us-ai-center us-gap-12px us-bg-bg-white us-b-1px-solid-ln-slate-200">
                    <!-- Main Tabs -->
                    <div class="us-d-flex us-gap-4px us-bg-bg-slate-100 us-p-3px us-r-6px us-b-1px-solid-ln-slate-200">
                        <button class="calendar-tab-btn ${Omnia.calendar.state.activeTab === 'calendar' ? 'active' : ''}" id="cal-tab-calendar" data-on-click="switchCalendarTab" data-args='["calendar"]'>
                            ${tabCalendar}
                        </button>
                        <button class="calendar-tab-btn ${Omnia.calendar.state.activeTab === 'results' ? 'active' : ''}" id="cal-tab-results" data-on-click="switchCalendarTab" data-args='["results"]'>
                            ${tabResults}
                        </button>
                    </div>

                    <div class="us-d-flex us-ai-center us-gap-16px us-fwr-wrap">
                        <!-- Workplace / Sede Selector: User Standorte Only -->
                        <div class="us-d-flex us-ai-center us-gap-8px us-fs-0_82rem us-c-fg-slate-600">
                            <span>${locLabel}</span>
                            <select id="calendar-location-sel" data-on-change="changeCalendarLocation" data-args='["$value"]' class="us-bg-bg-white us-c-fg-slate-900 us-b-1px-solid-ln-slate-300 us-p-6px-10px us-r-6px us-fs-0_82rem us-cur-pointer">
                                <option value="Tutte" ${Omnia.calendar.state.selectedLocation === 'Tutte' ? 'selected' : ''}>${allLoc}</option>
                                ${whOptionsHtml}
                            </select>
                        </div>
                    </div>
                </div>

                <!-- 3) Tab Pane 1: Calendar Grid (Light Theme) -->
                <div id="calendar-pane-calendar"${Omnia.calendar.state.activeTab === 'calendar' ? '' : ' class="u-hide"'}>
                    <div class="us-p-16px us-r-10px us-bg-bg-white us-b-1px-solid-ln-slate-200 us-sh-0-1px-3px-rgba-0-0-0-0_03">
                        
                        <!-- 5) Month & Date Selection: Interaktive Datumsauswahl (Monat, Jahr, Navigation) -->
                        <div class="us-d-flex us-jc-center us-ai-center us-gap-8px us-mb-16px us-p-6px-14px us-bg-bg-slate-50 us-b-1px-solid-ln-slate-200 us-r-8px us-w-fit-content us-ml-auto us-mr-auto us-fwr-wrap us-sh-0-1px-2px-rgba-0-0-0-0_02">
                            <button class="btn" data-on-click="navCalendarMonth" data-args='[-1]' aria-label="${t('calendar.view.previous_month')}">${Omnia.icons.get('chevron-left', 14)}</button>
                            
                            <!-- Month Select Dropdown -->
                            <select id="calendar-select-month" data-on-change="handleCalendarMonthSelect" data-args='["$value"]' class="us-p-6px-12px us-bg-bg-white us-b-1px-solid-ln-slate-300 us-r-6px us-c-fg-slate-900 us-fs-0_92rem us-fw-700 us-cur-pointer">
                                ${monthNames.map((name, idx) => `<option value="${idx + 1}" ${Omnia.calendar.state.currentMonth === (idx + 1) ? 'selected' : ''}>${name}</option>`).join('')}
                            </select>

                            <!-- Year Select Dropdown -->
                            <select id="calendar-select-year" data-on-change="handleCalendarYearSelect" data-args='["$value"]' class="us-p-6px-12px us-bg-bg-white us-b-1px-solid-ln-slate-300 us-r-6px us-c-fg-slate-900 us-fs-0_92rem us-fw-700 us-cur-pointer">
                                ${[2024, 2025, 2026, 2027, 2028, 2029, 2030].map(yr => `<option value="${yr}" ${Omnia.calendar.state.currentYear === yr ? 'selected' : ''}>${yr}</option>`).join('')}
                            </select>

                            <button class="btn" data-on-click="navCalendarMonth" data-args='[1]' aria-label="${t('calendar.view.next_month')}">${Omnia.icons.get('chevron-right', 14)}</button>

                            <button class="btn" data-on-click="navCalendarToday">
                                ${t('calendar.view.today')}
                            </button>
                        </div>

                        <!-- Legend: Clean Text, No Emoji -->
                        <div class="us-d-flex us-jc-center us-ai-center us-gap-18px us-fs-0_78rem us-c-fg-slate-500 us-mb-14px us-fwr-wrap">
                            <div class="us-d-flex us-ai-center us-gap-6px">
                                <span class="us-w-10px us-h-10px us-r-2px us-bg-bg-red-600 us-d-inline-block"></span>
                                <span>${t('calendar.view.sundays_holidays_red')}</span>
                            </div>
                            <div class="us-d-flex us-ai-center us-gap-6px">
                                <span class="us-w-10px us-h-10px us-r-2px us-bg-bg-sky-600 us-d-inline-block"></span>
                                <span>${t('calendar.view.scheduled_scans')}</span>
                            </div>
                            <div class="us-d-flex us-ai-center us-gap-6px">
                                <span class="us-w-10px us-h-10px us-r-2px us-bg-bg-purple-700 us-d-inline-block"></span>
                                <span>${t('calendar.view.agenda_tasks')}</span>
                            </div>
                            <div class="us-c-fg-sky-600">
                                <span>${t('calendar.view.click_select_day_right')}</span>
                            </div>
                        </div>

                        <!-- Calendar Grid Canvas -->
                        <div id="calendar-grid-container" class="us-ox-auto">
                            <!-- Injected dynamically -->
                        </div>
                    </div>
                </div>

                <!-- Tab Pane 2: Scan Results Archive (Light Theme) -->
                <div id="calendar-pane-results"${Omnia.calendar.state.activeTab === 'results' ? '' : ' class="u-hide"'}>
                    <div class="us-p-18px us-r-10px us-bg-bg-white us-b-1px-solid-ln-slate-200 us-sh-0-1px-3px-rgba-0-0-0-0_03">
                        <div class="us-d-flex us-jc-space-between us-ai-center us-mb-16px us-fwr-wrap us-gap-12px">
                            <div>
                                <h3 class="us-m-0 us-fs-1_15rem us-c-fg-slate-900 us-fw-700">
                                    ${t('calendar.view.executed_scans_archive')}
                                </h3>
                                <p class="us-m-3px-0-0-0 us-fs-0_82rem us-c-fg-slate-500">
                                    ${t('calendar.view.classified_date_time_scan')}
                                </p>
                            </div>
                            <div class="us-d-flex us-ai-center us-gap-8px">
                                <button id="cal-btn-diff-compare" class="btn btn-sm" data-on-click="openDiffComparisonModal" disabled>
                                    ${t('calendar.view.compare_scans_empty')}
                                </button>
                                <button class="btn btn-sm" data-on-click="loadCalendarResults">
                                    ${t('calendar.view.refresh')}
                                </button>
                            </div>
                        </div>

                        <div id="calendar-results-table-container">
                            <!-- Injected dynamically -->
                        </div>
                    </div>
                </div>

            </div>

            <!-- Custom Context Menu: Light Theme, Text-only -->
            <div id="calendar-day-context-menu" class="us-d-none us-pos-fixed us-z-999999 us-minw-240px us-p-6px us-r-8px us-bg-bg-white us-b-1px-solid-ln-slate-300 us-sh-0-10px-25px-rgba-0-0-0-0_12">
                <!-- Dynamic options injected here -->
            </div>
        `;

        // Global dismiss for context menu in capture phase (so stopPropagation doesn't block it)
        if (!_calContextMenuDismissBound) {
            _calContextMenuDismissBound = true;

            const dismissContextMenu = (e) => {
                const menu = document.getElementById('calendar-day-context-menu');
                if (menu && menu.style.display !== 'none') {
                    if (!menu.contains(e.target)) {
                        menu.style.display = 'none';
                    }
                }
            };

            // Capture phase intercepts before any child element stops propagation
            window.addEventListener('pointerdown', dismissContextMenu, true);
            window.addEventListener('click', dismissContextMenu, true);
            window.addEventListener('scroll', () => {
                if (typeof Omnia.calendar.closeContextMenu === 'function') Omnia.calendar.closeContextMenu();
            }, true);
            window.addEventListener('keydown', (e) => {
                if (e.key === 'Escape' && typeof Omnia.calendar.closeContextMenu === 'function') {
                    Omnia.calendar.closeContextMenu();
                }
            });
        }

        // Load initial data
        await Omnia.calendar.refreshData();
    }

    // Switch between calendar view and classification results view
    window.switchCalendarTab = function(tabKey) {
        Omnia.calendar.state.activeTab = tabKey;
        const p1 = document.getElementById('calendar-pane-calendar');
        const p2 = document.getElementById('calendar-pane-results');
        const b1 = document.getElementById('cal-tab-calendar');
        const b2 = document.getElementById('cal-tab-results');
        if (p1 && p2 && b1 && b2) {
            p1.style.display = tabKey === 'calendar' ? 'block' : 'none';
            p2.style.display = tabKey === 'results' ? 'block' : 'none';
            b1.classList.toggle('active', tabKey === 'calendar');
            b2.classList.toggle('active', tabKey === 'results');
        }
        if (tabKey === 'results') {
            loadCalendarResults();
        }
    };

    // Change workplace location filter
    window.changeCalendarLocation = function(loc) {
        Omnia.calendar.state.selectedLocation = loc;
        Omnia.calendar.refreshData();
    };

    // Interactive Calendar Date Selection Handlers
    window.handleCalendarMonthSelect = function(val) {
        Omnia.calendar.state.currentMonth = parseInt(val, 10);
        Omnia.calendar.refreshData();
    };

    window.handleCalendarYearSelect = function(val) {
        Omnia.calendar.state.currentYear = parseInt(val, 10);
        Omnia.calendar.refreshData();
    };

    // Month Navigation
    window.navCalendarMonth = function(delta) {
        let m = Omnia.calendar.state.currentMonth + delta;
        let y = Omnia.calendar.state.currentYear;
        if (m < 1) { m = 12; y--; }
        else if (m > 12) { m = 1; y++; }
        Omnia.calendar.state.currentMonth = m;
        Omnia.calendar.state.currentYear = y;
        Omnia.calendar.refreshData();
    };

    window.navCalendarToday = function() {
        const d = new Date();
        Omnia.calendar.state.currentMonth = d.getMonth() + 1;
        Omnia.calendar.state.currentYear = d.getFullYear();
        Omnia.calendar.refreshData();
    };

    // Fetch calendar events and holidays from backend (IT, DE, ENG)
    Omnia.calendar.refreshData = async function() {
        const y = Omnia.calendar.state.currentYear;
        const m = Omnia.calendar.state.currentMonth;
        const loc = Omnia.calendar.state.selectedLocation;
        const activeCountry = getActiveLanguageCountry();
        Omnia.calendar.state.activeNations = [activeCountry];

        // Synchronize interactive month and year selection controls
        const monthSelect = document.getElementById('calendar-select-month');
        if (monthSelect) monthSelect.value = String(m);
        const yearSelect = document.getElementById('calendar-select-year');
        if (yearSelect) yearSelect.value = String(y);

        // Update centered month label (if present)
        const monthLabel = document.getElementById('calendar-current-month-label');
        if (monthLabel) {
            const dt = new Date(y, m - 1, 1);
            const lang = (window.currentLocale || window.currentLang || (typeof localStorage !== 'undefined' && (localStorage.getItem('omnia_lang') || localStorage.getItem('omnia_language'))) || document.documentElement.lang || 'it').toLowerCase();
            const locCode = { it: 'it-IT', de: 'de-DE', fr: 'fr-FR', es: 'es-ES' }[lang.slice(0, 2)] || 'en-US';
            monthLabel.textContent = dt.toLocaleDateString(locCode, { month: 'long', year: 'numeric' });
        }

        try {
            // 1. Fetch holidays strictly for user active country (IT, DE, ENG)
            const countryParam = activeCountry === 'ENG' ? 'en' : activeCountry.toLowerCase();
            const holData = await Omnia.api.get(`/api/calendar/holidays?year=${y}&country=${countryParam}`).catch(Omnia.api.errorBody);
            Omnia.calendar.state.holidays = holData.holidays || [];

            // 2. Fetch scheduled items & agenda notes
            let itemsUrl = `/api/calendar/items?year=${y}&month=${m}`;
            if (loc && loc !== 'Tutte') itemsUrl += `&location=${encodeURIComponent(loc)}`;
            const itemData = await Omnia.api.get(itemsUrl).catch(Omnia.api.errorBody);
            Omnia.calendar.state.items = itemData.items || [];

            // 3. Maintenance of the biomedical products: a separate, read-only source (biomed_list.js)
            if (Omnia.biomed && Omnia.biomed.calendar) await Omnia.biomed.calendar.load(y, m);
            // 3b. Maintenance due items of the plans: another read-only source (calendar_maintenance.js)
            if (Omnia.maintenanceCalendar) await Omnia.maintenanceCalendar.load(y, m);

            // 4. Render Calendar Grid
            renderCalendarGrid();
        } catch (err) {
            console.error('Error refreshing calendar data:', err);
        }
    };

    // Expose global render function
    window.renderCalendarSchedulerView = renderCalendarSchedulerView;

})(window);
