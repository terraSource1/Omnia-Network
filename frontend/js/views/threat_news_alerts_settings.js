// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Threat news summaries (session 11): Settings → Notifications card, Admin only.
// GET/POST /api/notifications/threat-news {mode: off|immediate|daily, daily_hour: 0-23}; the answer
// also carries the state of the e-mail, webhook and Telegram channels (no address or secret).
// Rendered into #threat-news-alerts-slot (settings_sections.js); `mount(element)` renders it into
// any other container (the threat center settings page). Server values are set through `.value`
// and `textContent`, never through HTML.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window, document) {
    'use strict';

    const MODES = ['off', 'immediate', 'daily'];
    const CHANNELS = ['email', 'webhook', 'telegram'];

    function toast(message, type) {
        if (typeof window.showToast === 'function') window.showToast(message, type, 5000);
    }

    function cardHtml() {
        const modes = MODES.map(m => `<option value="${m}">${t('threatnews.alerts.mode_' + m)}</option>`).join('');
        const hours = Array.from({ length: 24 }, (_, h) => `<option value="${h}">${String(h).padStart(2, '0')}:00</option>`).join('');
        return `
            <div class="settings-card" id="threat-news-alerts-card">
                <div class="settings-card-header">
                    <div>
                        <h3><span>🌍</span> ${t('threatnews.alerts.card_title')}</h3>
                        <p>${t('threatnews.alerts.card_desc')}</p>
                    </div>
                </div>
                <div class="alert-ext-section">
                    <div class="alert-ext-grid">
                        <label class="alert-ext-field">
                            <span>${t('threatnews.alerts.mode')}</span>
                            <select id="threat-news-alerts-mode">${modes}</select>
                        </label>
                        <label class="alert-ext-field">
                            <span>${t('threatnews.alerts.daily_hour')}</span>
                            <select id="threat-news-alerts-hour">${hours}</select>
                        </label>
                    </div>
                    <p class="alert-ext-help" id="threat-news-alerts-channels"></p>
                    <div class="alert-ext-actions">
                        <span></span>
                        <button type="button" class="btn" data-on-click="OmniaThreatNewsAlerts.save">${t('threatnews.alerts.save')}</button>
                    </div>
                </div>
            </div>`;
    }

    function fill(data) {
        const config = (data && data.config) || {};
        const mode = document.getElementById('threat-news-alerts-mode');
        const hour = document.getElementById('threat-news-alerts-hour');
        if (mode) mode.value = MODES.includes(config.mode) ? config.mode : 'off';
        if (hour) hour.value = String(Number.isInteger(config.daily_hour) ? config.daily_hour : 8);
        const channels = (data && data.channels) || {};
        const ready = CHANNELS.filter(c => channels[c] && channels[c].enabled && channels[c].configured)
            .map(c => t('threatnews.alerts.channel_' + c));
        const note = document.getElementById('threat-news-alerts-channels');
        if (note) {
            note.textContent = ready.length
                ? t('threatnews.alerts.channels_ready', { channels: ready.join(', ') })
                : t('threatnews.alerts.no_channel');
        }
    }

    async function mount(container) {
        if (!container) return;
        container.innerHTML = cardHtml();
        try {
            const data = await Omnia.api.get(`${API_URL}/api/notifications/threat-news`, { orNull: true });
            if (data) fill(data);
        } catch (e) {
            console.debug('Threat news alerts: loading failed', e);
        }
    }

    function load() {
        return mount(document.getElementById('threat-news-alerts-slot'));
    }

    async function save() {
        const payload = {
            mode: document.getElementById('threat-news-alerts-mode')?.value || 'off',
            daily_hour: Number(document.getElementById('threat-news-alerts-hour')?.value || 8)
        };
        try {
            const res = await Omnia.api.post(`${API_URL}/api/notifications/threat-news`, payload, { withStatus: true })
                .catch(err => { if (err.code === 'invalid_json') return { ok: false, status: err.status, data: {} }; throw err; });
            const data = res.data || {};
            if (res.ok && data.success) {
                fill(data);
                toast(t('threatnews.alerts.saved'), 'success');
            } else {
                toast(t('threatnews.alerts.save_failed', { error: String(data.detail || res.status) }), 'error');
            }
        } catch (e) {
            toast(t('threatnews.alerts.connection_error'), 'error');
        }
    }

    window.OmniaThreatNewsAlerts = { load, mount, save };
})(window, document);
