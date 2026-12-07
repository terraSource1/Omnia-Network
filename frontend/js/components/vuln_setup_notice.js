// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - "new vulnerabilities on your devices" setup notice (session 20f).
// From GET /api/vuln/status: when the list downloads are off, Omnia checks nothing, so a new
// vulnerability is neither shown nor e-mailed; when no SMTP server or report recipient is set
// (`warnings.email_ready` false), the e-mail warnings are off and new findings only appear in Omnia.
// Each case is one line with a button to its settings (Admins; other users are told to ask one).
// Shown on the Vulnerabilities page (views/vuln_view.js) and the Threat centre (views/threat_news_view.js).
// Built with textContent only. The downloads stay off until an Admin switches them on.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window, document) {
    'use strict';

    const CLASS = 'vuln-setup-notice';
    const t = (key, params) => (typeof window.t === 'function' ? window.t(key, params) : key);

    function isAdmin() {
        return typeof window.canDo === 'function' && window.canDo('admin');
    }

    // `detail`: an optional extra sentence (a server error text: set as text, never as HTML)
    function line(titleKey, descKey, buttonKey, handler, detail) {
        const box = document.createElement('div');
        box.className = `alert-channel-banner ${CLASS}`;
        box.setAttribute('role', 'status');
        const text = document.createElement('div');
        text.className = 'alert-channel-banner-text';
        const strong = document.createElement('strong');
        strong.textContent = t(titleKey);
        const desc = document.createElement('span');
        desc.textContent = isAdmin() ? t(descKey) : `${t(descKey)} ${t('vuln.setup.ask_admin')}`;
        text.append(strong, desc);
        if (detail) {
            const extra = document.createElement('span');
            extra.className = 'vuln-setup-detail';
            extra.textContent = detail;
            text.append(extra);
        }
        box.append(text);
        if (isAdmin()) {
            const actions = document.createElement('div');
            actions.className = 'alert-channel-banner-actions';
            const button = document.createElement('button');
            button.type = 'button';
            button.className = 'panel-btn';
            button.textContent = t(buttonKey);
            button.setAttribute('data-on-click', handler);
            actions.append(button);
            box.append(actions);
        }
        return box;
    }

    // The lines `status` (GET /api/vuln/status) calls for
    function lines(status) {
        const s = status || {};
        const out = [];
        if (s.env_enabled !== false && s.enabled === false) {
            out.push(line('vuln.setup.downloads_off_title', 'vuln.setup.downloads_off_desc', 'vuln.setup.open_downloads', 'Omnia.vulnSetup.openDownloads'));
        }
        // downloads on but no CVE list stored (the KEV catalogue alone checks nothing): not "0 vulnerabilities"
        if (s.env_enabled !== false && s.enabled === true && s.cve_lists_downloaded === false && !s.running) {
            const error = s.cve_list_error ? t('vuln.setup.no_cve_failed', { error: String(s.cve_list_error) }) : '';
            out.push(line('vuln.setup.no_cve_title', 'vuln.setup.no_cve_desc', 'vuln.setup.download_now', 'Omnia.vulnSetup.downloadNow', error));
        }
        if (s.warnings && s.warnings.email_ready === false) {
            out.push(line('vuln.setup.email_off_title', 'vuln.setup.email_off_desc', 'vuln.setup.open_email', 'openEmailAlertSettings'));
        }
        return out;
    }

    // Replaces the notice lines inside `container` with the ones `status` calls for
    function mount(container, status) {
        if (!container) return;
        container.querySelectorAll(`:scope > .${CLASS}`).forEach(el => el.remove());
        if (!status) return;
        lines(status).forEach(el => container.append(el));
    }

    // Reads the status first (users without the network area get nothing, quietly)
    async function mountFetched(container) {
        if (!container || !Omnia.api) return;
        const status = await Omnia.api.get('/api/vuln/status', { orNull: true }).catch(() => null);
        if (container.isConnected) mount(container, status);
    }

    // The Admin card that switches the downloads on (views/vuln_settings.js)
    async function openDownloads() {
        if (typeof window.hideModalOverlay === 'function') window.hideModalOverlay();
        if (window.currentActiveView !== 'vulnerabilita' && typeof window.loadView === 'function') {
            await window.loadView('vulnerabilita', t('vuln.title'));
        }
        const card = document.getElementById('vuln-settings-slot');
        if (card && typeof card.scrollIntoView === 'function') card.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }

    // Starts the due downloads now (POST /api/vuln/refresh, Admin; the server checks it too)
    async function downloadNow() {
        if (!isAdmin() || !Omnia.api) return;
        const toast = (key, type) => { if (typeof window.showToast === 'function') window.showToast(t(key), type, 4500); };
        try {
            await Omnia.api.post('/api/vuln/refresh', {});
            toast('vuln.settings.refresh_started', 'info');
        } catch (e) {
            console.debug('Vulnerability refresh refused', e);
            toast('vuln.settings.refresh_error', 'error');
        }
        if (window.currentActiveView === 'vulnerabilita' && Omnia.vuln && typeof Omnia.vuln.reload === 'function') await Omnia.vuln.reload();
    }

    Omnia.vulnSetup = { mount, mountFetched, openDownloads, downloadNow };
})(window, document);
