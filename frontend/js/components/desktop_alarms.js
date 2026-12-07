// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia as an installed web app (session 4l): registers the service worker (frontend/sw.js, it caches
// nothing) and shows serious alarms as system notifications. The browser permission is asked only
// after a click (Configurazione › Avvisi e notifiche › Notifiche di sistema, or the alert banner),
// never on page load; a switch turns them off in this browser only (localStorage). The text carries
// the severity and the kind of alarm only: never device names, addresses, user names or details,
// since the system keeps notifications in its own list. A click brings the Omnia window to the front.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window, document) {
    'use strict';

    const OFF_KEY = 'omnia_system_notifications_off';
    const CARD_ID = 'cfg-desktop-alarms-card';
    const ICON = 'assets/pwa/icon-192.png';
    const SERIOUS = ['CRITICAL', 'HIGH'];

    const t = (key, params) => (typeof window.t === 'function' ? window.t(key, params) : key);

    function supported() {
        return typeof window.Notification === 'function';
    }

    function permission() {
        return supported() ? window.Notification.permission : 'unsupported';
    }

    function enabled() {
        try { return localStorage.getItem(OFF_KEY) !== '1'; } catch (e) { return true; }
    }

    function setEnabled(on) {
        try {
            if (on) localStorage.removeItem(OFF_KEY);
            else localStorage.setItem(OFF_KEY, '1');
        } catch (e) { /* private mode: the choice lasts this page only */ }
    }

    function toast(key, type) {
        if (typeof window.showToast === 'function') window.showToast(t(key), type);
    }

    // Registered on every load of the app page; the browser needs a secure context (HTTPS or localhost)
    function registerWorker() {
        if (!window.isSecureContext || !navigator.serviceWorker) return;
        navigator.serviceWorker.register('sw.js').catch(() => { /* the app still works without it */ });
    }

    async function workerRegistration() {
        if (!navigator.serviceWorker) return null;
        try { return await navigator.serviceWorker.getRegistration(); } catch (e) { return null; }
    }

    // One system notification, plain text only. Through the service worker when it runs (its click
    // handler focuses Omnia), otherwise from the page.
    async function show(title, body, tag) {
        if (permission() !== 'granted' || !enabled()) return false;
        const options = { body, tag, icon: ICON };
        const registration = await workerRegistration();
        if (registration && registration.active) {
            try {
                await registration.showNotification(title, options);
                return true;
            } catch (e) { /* falls back to a page notification */ }
        }
        try {
            const note = new window.Notification(title, options);
            note.onclick = () => { window.focus(); note.close(); };
            return true;
        } catch (e) {
            return false;
        }
    }

    // A HIGH or CRITICAL threat from the live channel: the kind of threat, nothing about the device
    function notifyThreat(threat) {
        const severity = String((threat && threat.severity) || '').toUpperCase();
        if (!SERIOUS.includes(severity)) return;
        const kind = typeof Omnia.nav.threatTitle === 'function' ? Omnia.nav.threatTitle(threat.threat_type) : '';
        const title = t(severity === 'CRITICAL' ? 'desktop_alarms.title_critical' : 'desktop_alarms.title_high');
        // the tag shows one notification per threat even when two live listeners report it
        const tag = `omnia-threat-${threat.id ?? String(threat.threat_type || '')}`;
        show(title, String(kind || t('desktop_alarms.body_generic')), tag);
    }

    // Asks for the permission; only ever called from a click. Granting it also turns the switch on.
    async function requestPermission() {
        if (!supported()) return 'unsupported';
        let result = window.Notification.permission;
        try {
            if (result === 'default') result = await window.Notification.requestPermission();
        } catch (e) {
            result = 'denied';
        }
        if (result === 'granted') setEnabled(true);
        toast(result === 'granted' ? 'alerts_status.desktop_enabled' : 'alerts_status.desktop_denied', result === 'granted' ? 'success' : 'warning');
        return result;
    }

    // Configurazione › Avvisi e notifiche › Notifiche di sistema (every user, this browser only)
    function cardBody() {
        const state = permission();
        if (state === 'unsupported') return `<p class="cfg-muted">${t('desktop_alarms.unsupported')}</p>`;
        if (state === 'denied') return `<p class="cfg-muted">${t('desktop_alarms.blocked')}</p>`;
        if (state !== 'granted') {
            return `<div class="cfg-row">
                    <span>${t('desktop_alarms.offer')}</span>
                    <button type="button" class="btn btn-primary" data-on-click="desktopAlarmsAsk">${t('desktop_alarms.enable')}</button>
                </div>`;
        }
        return `<label class="cfg-row">
                    <span>${t('desktop_alarms.switch')} <span class="cfg-badge">${t('config.only_this_browser')}</span></span>
                    <input type="checkbox" id="desktop-alarms-switch" data-on-change="desktopAlarmsSwitch" data-args='["$checked"]' ${enabled() ? 'checked' : ''}>
                </label>
                <div class="cfg-row">
                    <button type="button" class="btn btn-sm" data-on-click="desktopAlarmsTest">${t('desktop_alarms.test')}</button>
                </div>`;
    }

    function renderCard() {
        return `<div class="settings-card" id="${CARD_ID}">
                ${cardBody()}
                <p class="cfg-muted">${t('desktop_alarms.install_hint')}</p>
            </div>`;
    }

    function refreshCard() {
        const card = document.getElementById(CARD_ID);
        if (card) card.outerHTML = renderCard();
    }

    window.desktopAlarmsAsk = async function() {
        await requestPermission();
        refreshCard();
    };

    window.desktopAlarmsSwitch = function(on) {
        setEnabled(!!on);
    };

    window.desktopAlarmsTest = async function() {
        const shown = await show(t('desktop_alarms.test_title'), t('desktop_alarms.test_body'), 'omnia-test');
        if (!shown) toast(enabled() ? 'alerts_status.desktop_denied' : 'desktop_alarms.switched_off', 'warning');
    };

    Omnia.settings = Omnia.settings || {};
    Omnia.settings.renderDesktopAlarmsCard = renderCard;
    Omnia.desktopAlarms = { show, notifyThreat, requestPermission, enabled, setEnabled };
    registerWorker();
})(window, document);
