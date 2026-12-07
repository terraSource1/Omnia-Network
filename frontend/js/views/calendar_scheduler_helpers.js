// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Calendar & Scan Scheduler: Shared Helpers (localization, state, warehouses, escaping)
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';
    Omnia.calendar = Omnia.calendar || {};

    // Helper: Determine holiday country strictly from user default language
    function getActiveLanguageCountry() {
        const lang = (window.currentLocale || window.currentLang || (typeof localStorage !== 'undefined' && (localStorage.getItem('omnia_lang') || localStorage.getItem('omnia_language'))) || (typeof currentUser !== 'undefined' && currentUser && currentUser.language) || document.documentElement.lang || 'it').toLowerCase();
        if (lang.startsWith('de')) return 'DE';
        if (lang.startsWith('en')) return 'ENG';
        return 'IT';
    }

    // Helper: Localize status strings across DE, IT, EN
    function getLocalizedStatus(status) {
        if (!status) return '-';
        const s = String(status).toLowerCase().trim();
        if (s === 'completata' || s === 'completed' || s === 'abgeschlossen') {
            return window.t('calendar.labels.completed');
        }
        if (s === 'in corso' || s === 'in progress' || s === 'in bearbeitung') {
            return window.t('calendar.labels.in_progress');
        }
        if (s === 'fallita' || s === 'failed' || s === 'fehlgeschlagen') {
            return window.t('calendar.labels.failed');
        }
        if (s === 'pianificata' || s === 'scheduled' || s === 'geplant') {
            return window.t('calendar.labels.scheduled');
        }
        return status;
    }

    // Helper: Localize department names across DE, IT, EN
    function getLocalizedDepartment(dept) {
        if (!dept) return '';
        const d = String(dept).trim().toLowerCase();

        if (d.includes('logistica') || d.includes('spedizion') || d.includes('logistik') || d.includes('versand') || d.includes('shipping') || d.includes('logistics')) {
            return window.t('calendar.labels.logistics_shipping');
        }
        if (d.includes('produzione') || d.includes('produktion') || d.includes('production') || d.includes('linee di taglio') || d.includes('zuschnitt')) {
            return window.t('calendar.labels.production_cutting_lines');
        }
        if (d.includes('uffici') || d.includes('direzione') || d.includes('büro') || d.includes('geschäftsleitung') || d.includes('management') || d.includes('office')) {
            return window.t('calendar.labels.offices_management');
        }
        return dept;
    }

    // Helper: Localize target / scope strings across DE, IT, EN
    function getLocalizedTarget(target) {
        if (!target) return '-';
        const t = String(target).trim();

        if (/^rete\s*locale$/i.test(t) || /^local\s*network$/i.test(t) || /^lokales\s*netzwerk$/i.test(t)) {
            return window.t('calendar.labels.local_network');
        }

        const deptMatch = t.match(/^(?:Reparto|Abteilung|Department)\s*:\s*(.*)$/i);
        if (deptMatch) {
            const localizedDept = getLocalizedDepartment(deptMatch[1].trim());
            return window.t('calendar.labels.department', { localized_dept: localizedDept });
        }

        return target;
    }

    // Helper: Localize scan titles across DE, IT, EN
    function getLocalizedScanTitle(title) {
        if (!title) return '';
        const t = String(title).trim();

        if (/^test\s+esecuzione\s+run\s*now$/i.test(t) || /^test\s+run\s+now\s+execution$/i.test(t) || /^testausf[üu]hrung\s+jetzt\s+ausf[üu]hren$/i.test(t)) {
            return window.t('calendar.labels.test_run_now_execution');
        }
        if (/^weekly\s+audit\s+recurring$/i.test(t) || /^audit\s+settimanale\s+ricorrente$/i.test(t) || /^w[öo]chentliches\s+audit(\s+\(wiederkehrend\))?$/i.test(t)) {
            return window.t('calendar.labels.weekly_audit_recurring');
        }
        if (/^probe$/i.test(t)) {
            return window.t('calendar.labels.probe_scan');
        }
        return title;
    }

    // Helper: Localize 12-month names for calendar navigation & picker
    const MONTH_KEYS = ['january', 'february', 'march', 'april', 'may', 'june', 'july', 'august', 'september', 'october', 'november', 'december'];
    function getMonthNames() {
        return MONTH_KEYS.map(m => window.t(`calendar.month.${m}`));
    }

    // State management for Calendar & Scheduler
    Omnia.calendar.state = Omnia.calendar.state || {
        currentYear: new Date().getFullYear(),
        currentMonth: new Date().getMonth() + 1, // 1-12
        activeTab: 'calendar', // 'calendar' or 'results'
        selectedLocation: 'Tutte',
        activeNations: [getActiveLanguageCountry()],
        userWarehouses: [],
        items: [],
        holidays: [],
        results: [],
        selectedDate: null,
        selectedItem: null
    };

    // Helper: Load user-created Standorte (Warehouses) only
    async function loadUserWarehouses() {
        try {
            const baseApi = typeof API_URL !== 'undefined' ? API_URL : '';
            const warehouses = await Omnia.api.get(`${baseApi}/api/warehouses`, { orNull: true });
            if (warehouses) Omnia.calendar.state.userWarehouses = warehouses;
        } catch (e) {
            console.warn('Could not load user warehouses:', e);
        }
    }


    // Helper: HTML Escaper
    function escapeHTML(str) {
        if (str === null || str === undefined) return '';
        return String(str)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;');
    }

    // Helper: the text of a refused calendar request. Too many wrong admin passwords (429) and the
    // network-scan rules have their own translated text; anything else keeps the server's detail.
    const REFUSAL_KEYS = {
        scan_admin_only: 'calendar.refusal.scan_admin_only',
        scan_target_outside_list: 'calendar.refusal.scan_target_outside_list'
    };
    function refusalText(status, data, fallback) {
        if (status === 429) return window.t('calendar.refusal.too_many_attempts');
        const key = data && REFUSAL_KEYS[data.code];
        if (key) return window.t(key);
        return (data && typeof data.detail === 'string' && data.detail) || fallback;
    }

    // Shared with the other calendar_scheduler_*.js modules
    Object.assign(Omnia.calendar, { getActiveLanguageCountry, getLocalizedStatus, getLocalizedDepartment, getLocalizedTarget, getLocalizedScanTitle, getMonthNames, loadUserWarehouses, escapeHTML, refusalText });

})(window);
