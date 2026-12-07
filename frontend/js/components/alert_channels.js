// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Alert channel status banner and desktop notifications for threats.
// GET /api/alerts/status says whether e-mail, webhook or Telegram alerts reach anyone; when none does, the
// dashboard and the notification centre show a dismissible warning linking to the SMTP settings.
// Session 20a-ssh: for an Admin the warning says that Omnia finds vulnerabilities but cannot tell anyone
// (not dismissible, it goes when a channel is configured and enabled); the same notice sits on the Threat
// centre and the Vulnerabilities page (Omnia.alerts.mountVulnNotice) and a badge in the topbar.
// Desktop notifications for HIGH/CRITICAL threats are offered by a button: the browser
// permission is requested only after that click, never on page load (components/desktop_alarms.js).

(function(window, document) {
    Omnia.nav = Omnia.nav || {};
    const DISMISS_KEY = 'omnia_alerts_email_warning_dismissed';
    const STATUS_TTL_MS = 60000;
    let cached = null;
    let cachedAt = 0;

    const t = (key, params) => (typeof window.t === 'function' ? window.t(key, params) : key);

    function storageGet(key) {
        try { return localStorage.getItem(key); } catch (e) { return null; }
    }

    function storageSet(key, value) {
        try { localStorage.setItem(key, value); } catch (e) { /* private mode: dismissal lasts this page only */ }
    }

    async function loadStatus() {
        if (cached && Date.now() - cachedAt < STATUS_TTL_MS) return cached;
        try {
            const data = await Omnia.api.get('/api/alerts/status', { orNull: true });
            if (!data) return null;
            cached = data;
            cachedAt = Date.now();
            return cached;
        } catch (e) {
            return null;
        }
    }

    function desktopSupported() {
        return typeof window.Notification === 'function';
    }

    function isAdmin() {
        return typeof window.canDo === 'function' && window.canDo('admin');
    }

    function channelActive(channel) {
        return !!(channel && channel.configured && channel.enabled);
    }

    // The alert state as one fixed id: 'ok' when any channel (e-mail, webhook, Telegram) reaches
    // someone, otherwise the e-mail state 'not_configured' or 'disabled'
    function emailState(status) {
        const s = status || {};
        if (channelActive(s.email) || channelActive(s.webhook) || channelActive(s.telegram)) return 'ok';
        const email = s.email || {};
        return email.configured ? 'disabled' : 'not_configured';
    }

    // An Admin with no channel: the vulnerability notice, which cannot be dismissed
    function vulnNoticeWanted(status) {
        return isAdmin() && emailState(status) !== 'ok';
    }

    function button(label, handler, args) {
        const b = document.createElement('button');
        b.type = 'button';
        b.className = 'panel-btn';
        b.textContent = label;
        b.setAttribute('data-on-click', handler);
        if (args) b.setAttribute('data-args', JSON.stringify(args));
        return b;
    }

    function textBlock(title, desc) {
        const text = document.createElement('div');
        text.className = 'alert-channel-banner-text';
        const strong = document.createElement('strong');
        strong.textContent = title;
        const span = document.createElement('span');
        span.textContent = desc;
        text.append(strong, span);
        return text;
    }

    function buildVulnNotice() {
        const box = document.createElement('div');
        box.className = 'alert-channel-banner vuln-alert-notice';
        box.setAttribute('role', 'alert');
        const actions = document.createElement('div');
        actions.className = 'alert-channel-banner-actions';
        actions.append(button(t('alerts_status.open_notification_settings'), 'openEmailAlertSettings'));
        box.append(textBlock(t('alerts_status.vuln_title'), t('alerts_status.vuln_desc')), actions);
        return box;
    }

    function buildBanner(status) {
        const state = emailState(status);
        const showDesktop = desktopSupported() && Notification.permission === 'default';
        if (vulnNoticeWanted(status)) {
            const notice = buildVulnNotice();
            if (showDesktop) notice.lastChild.append(button(t('alerts_status.enable_desktop'), 'enableDesktopThreatNotifications'));
            return notice;
        }
        // only an Admin can set up e-mail: the others are not sent to settings they cannot change (V3-25)
        const showEmail = isAdmin() && state !== 'ok' && storageGet(DISMISS_KEY) !== state;
        if (!showEmail && !showDesktop) return null;

        const box = document.createElement('div');
        box.className = 'alert-channel-banner';
        box.setAttribute('role', 'status');
        let text;
        if (showEmail) {
            text = textBlock(t(`alerts_status.email_${state}_title`), t(`alerts_status.email_${state}_desc`));
        } else {
            text = document.createElement('div');
            text.className = 'alert-channel-banner-text';
            const desc = document.createElement('span');
            desc.textContent = t('alerts_status.desktop_offer');
            text.append(desc);
        }
        const actions = document.createElement('div');
        actions.className = 'alert-channel-banner-actions';
        if (showEmail) actions.append(button(t('alerts_status.open_smtp_settings'), 'openEmailAlertSettings'));
        if (showDesktop) actions.append(button(t('alerts_status.enable_desktop'), 'enableDesktopThreatNotifications'));
        if (showEmail) actions.append(button('✕', 'dismissEmailAlertWarning', [state]));
        box.append(text, actions);
        return box;
    }

    // Puts the banner as first child of `container`, or just before it when `before` is true.
    window.mountAlertChannelBanner = async function(container, before) {
        if (!container) return;
        const status = await loadStatus();
        if (!status || !container.isConnected) return;
        const parent = before ? container.parentNode : container;
        if (!parent) return;
        parent.querySelectorAll(':scope > .alert-channel-banner').forEach(el => el.remove());
        const banner = buildBanner(status);
        if (!banner) return;
        if (before) parent.insertBefore(banner, container);
        else container.prepend(banner);
    };

    // The vulnerability notice alone, first child of `container` (Threat centre, Vulnerabilities page)
    Omnia.alerts = Omnia.alerts || {};
    Omnia.alerts.mountVulnNotice = async function(container) {
        if (!container || !isAdmin()) return;
        const status = await loadStatus();
        if (!status || !container.isConnected) return;
        container.querySelectorAll(':scope > .vuln-alert-notice').forEach(el => el.remove());
        if (vulnNoticeWanted(status)) container.prepend(buildVulnNotice());
    };

    // The topbar badge "Alerts off" (Admins only), created before the update badge the first time
    function badgeElement() {
        let badge = document.getElementById('topbar-alerts-off-badge');
        if (badge) return badge;
        const anchor = document.getElementById('topbar-update-badge');
        if (!anchor || !anchor.parentNode) return null;
        badge = document.createElement('button');
        badge.type = 'button';
        badge.id = 'topbar-alerts-off-badge';
        badge.className = 'topbar-alerts-off-badge';
        badge.hidden = true;
        badge.setAttribute('data-on-click', 'openEmailAlertSettings');
        const icon = document.createElement('span');
        icon.setAttribute('aria-hidden', 'true');
        icon.textContent = '🔕';
        const label = document.createElement('span');
        label.setAttribute('data-i18n', 'alerts_status.badge');
        label.textContent = t('alerts_status.badge');
        badge.append(icon, label);
        anchor.parentNode.insertBefore(badge, anchor);
        return badge;
    }

    async function refreshBadge() {
        const status = isAdmin() ? await loadStatus() : null;
        const show = !!status && vulnNoticeWanted(status);
        const badge = show ? badgeElement() : document.getElementById('topbar-alerts-off-badge');
        if (!badge) return;
        badge.hidden = !show;
        badge.title = show ? t('alerts_status.vuln_title') : '';
    }

    // Forgets the cached status, e.g. after an alert channel was saved; the badge and the notices follow
    window.refreshAlertChannelStatus = async function() {
        cached = null;
        cachedAt = 0;
        await refreshBadge();
        const status = cached;
        if (status && !vulnNoticeWanted(status)) document.querySelectorAll('.vuln-alert-notice').forEach(el => el.remove());
    };

    function removeBanners() {
        document.querySelectorAll('.alert-channel-banner').forEach(el => el.remove());
    }

    window.dismissEmailAlertWarning = function(state) {
        storageSet(DISMISS_KEY, String(state || ''));
        removeBanners();
    };

    window.openEmailAlertSettings = async function() {
        if (typeof window.hideModalOverlay === 'function') window.hideModalOverlay();
        try { sessionStorage.setItem('omnia_settings_active_tab', 'network'); } catch (e) { /* tab falls back to default */ }
        if (typeof window.loadView === 'function') await window.loadView('settings', t('settings'));
        const card = document.getElementById('email-alerts-settings-card');
        if (card) card.scrollIntoView({ behavior: 'smooth', block: 'start' });
    };

    // Asks for the browser permission; only ever called from a click on the banner button.
    window.enableDesktopThreatNotifications = async function() {
        if (Omnia.desktopAlarms) await Omnia.desktopAlarms.requestPermission();
        removeBanners();
    };

    // Desktop notification for a HIGH/CRITICAL threat (components/desktop_alarms.js: plain text, no
    // device name or address, off when the user turned it off in this browser)
    window.notifyThreatOnDesktop = function(threat) {
        if (threat && Omnia.desktopAlarms) Omnia.desktopAlarms.notifyThreat(threat);
    };
    refreshBadge();
})(window, document);
