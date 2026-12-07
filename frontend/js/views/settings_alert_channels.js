// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Difesa Reale: Settings → Rete → webhook and Telegram alert channels (Admin only).
// GET/POST /api/notifications/webhook {enabled, url, secret, min_severity} and
// /api/notifications/telegram {enabled, bot_token, chat_id, min_severity}; secrets come back masked
// and an empty or masked value keeps the stored one. POST /api/alerts/test/<channel> sends a test.
// Rendered into #alert-channels-ext-slot (settings_sections.js); server values are set through
// `.value`, never through HTML.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window, document) {
    'use strict';

    const SEVERITIES = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
    // channel → [field name, input type ('text' | 'secret'), locale key, placeholder]
    const FIELDS = {
        webhook: [
            ['url', 'text', 'alert_channels_ext.webhook_url', 'https://hooks.example.org/omnia'],
            ['secret', 'secret', 'alert_channels_ext.webhook_secret', '••••••••']
        ],
        telegram: [
            ['bot_token', 'secret', 'alert_channels_ext.telegram_token', '••••••••'],
            ['chat_id', 'text', 'alert_channels_ext.telegram_chat_id', '-1001234567890']
        ]
    };
    const ICONS = { webhook: '🔗', telegram: '✈️' };

    // literal keys (the unused-key check reads keys as written)
    const TELEGRAM_HINT_KEYS = {
        bad_request: 'alert_channels_ext.telegram_hint.bad_request',
        unauthorized: 'alert_channels_ext.telegram_hint.unauthorized',
        forbidden: 'alert_channels_ext.telegram_hint.forbidden'
    };

    function toast(message, type) {
        if (typeof window.showToast === 'function') window.showToast(message, type, 5000);
    }

    function inputId(channel, field) {
        return `alert-ext-${channel}-${field}`;
    }

    function fieldHtml(channel, [field, kind, labelKey, placeholder]) {
        const secretAttrs = kind === 'secret' ? 'class="omnia-secret" autocomplete="off" spellcheck="false"' : 'autocomplete="off"';
        return `
            <label class="alert-ext-field">
                <span>${t(labelKey)}</span>
                <input type="text" ${secretAttrs} id="${inputId(channel, field)}" placeholder="${placeholder}">
            </label>`;
    }

    function sectionHtml(channel) {
        const severityOptions = SEVERITIES.map(s => `<option value="${s}">${t('alert_channels_ext.severity_' + s.toLowerCase())}</option>`).join('');
        return `
            <div class="alert-ext-section">
                <div class="alert-ext-section-head">
                    <strong>${ICONS[channel]} ${t('alert_channels_ext.' + channel + '_title')}</strong>
                    <label class="alert-ext-toggle">
                        <input type="checkbox" id="${inputId(channel, 'enabled')}">
                        <span>${t('alert_channels_ext.enabled')}</span>
                    </label>
                </div>
                <p class="alert-ext-help">${t('alert_channels_ext.' + channel + '_help')}</p>
                <div class="alert-ext-grid">
                    ${FIELDS[channel].map(f => fieldHtml(channel, f)).join('')}
                    <label class="alert-ext-field">
                        <span>${t('alert_channels_ext.min_severity')}</span>
                        <select id="${inputId(channel, 'min_severity')}">${severityOptions}</select>
                    </label>
                </div>
                <div class="alert-ext-actions">
                    <button type="button" class="btn" data-on-click="OmniaAlertChannelsExt.test" data-args='["${channel}"]'>🧪 ${t('alert_channels_ext.send_test')}</button>
                    <button type="button" class="btn btn-primary" data-on-click="OmniaAlertChannelsExt.save" data-args='["${channel}"]'>💾 ${t('alert_channels_ext.save')}</button>
                </div>
            </div>`;
    }

    function render() {
        const slot = document.getElementById('alert-channels-ext-slot');
        if (!slot) return false;
        slot.innerHTML = `
            <div class="settings-card" id="alert-channels-ext-card">
                <div class="settings-card-header">
                    <div>
                        <h3><span>📣</span> ${t('alert_channels_ext.card_title')}</h3>
                        <p>${t('alert_channels_ext.card_desc')}</p>
                    </div>
                </div>
                ${sectionHtml('webhook')}
                ${sectionHtml('telegram')}
            </div>`;
        return true;
    }

    function fill(channel, config) {
        const set = (field, value) => {
            const el = document.getElementById(inputId(channel, field));
            if (el) el.value = value == null ? '' : String(value);
        };
        const enabled = document.getElementById(inputId(channel, 'enabled'));
        if (enabled) enabled.checked = !!config.enabled;
        FIELDS[channel].forEach(([field]) => set(field, config[field]));
        set('min_severity', SEVERITIES.includes(config.min_severity) ? config.min_severity : 'MEDIUM');
    }

    async function loadChannel(channel) {
        try {
            const data = await Omnia.api.get(`${API_URL}/api/notifications/${channel}`, { orNull: true });
            if (data && data.config) fill(channel, data.config);
        } catch (e) {
            console.debug(`Alert channel ${channel}: loading failed`, e);
        }
    }

    async function load() {
        if (!render()) return;
        await Promise.all(Object.keys(FIELDS).map(loadChannel));
    }

    function collect(channel) {
        const payload = {
            enabled: !!document.getElementById(inputId(channel, 'enabled'))?.checked,
            min_severity: document.getElementById(inputId(channel, 'min_severity'))?.value || 'MEDIUM'
        };
        FIELDS[channel].forEach(([field]) => {
            payload[field] = (document.getElementById(inputId(channel, field))?.value || '').trim();
        });
        return payload;
    }

    async function save(channel) {
        if (!FIELDS[channel]) return;
        try {
            const res = await Omnia.api.post(`${API_URL}/api/notifications/${channel}`, collect(channel), { withStatus: true })
                .catch(err => { if (err.code === 'invalid_json') return { ok: true, status: err.status, data: {} }; throw err; });
            const data = res.data || {};
            if (res.ok && data.success) {
                if (data.config) fill(channel, data.config);
                toast(t('alert_channels_ext.saved'), 'success');
                if (typeof window.refreshAlertChannelStatus === 'function') window.refreshAlertChannelStatus();
            } else {
                toast(t('alert_channels_ext.save_failed', { error: String(data.detail || res.status) }), 'error');
            }
        } catch (e) {
            toast(t('alert_channels_ext.connection_error'), 'error');
        }
    }

    async function test(channel) {
        if (!FIELDS[channel]) return;
        try {
            const res = await Omnia.api.post(`${API_URL}/api/alerts/test/${channel}`, undefined, { withStatus: true })
                .catch(err => { if (err.code === 'invalid_json') return { ok: true, status: err.status, data: {} }; throw err; });
            const data = res.data || {};
            if (res.ok && data.success) {
                toast(t('alert_channels_ext.test_sent'), 'success');
            } else {
                // Telegram's own explanation is in the message; a fixed hint code adds a tip (400/401/403)
                const hint = Object.prototype.hasOwnProperty.call(TELEGRAM_HINT_KEYS, data.hint) ? ' ' + t(TELEGRAM_HINT_KEYS[data.hint]) : '';
                toast(t('alert_channels_ext.test_failed', { error: String(data.message || data.detail || res.status) }) + hint, 'error');
            }
        } catch (e) {
            toast(t('alert_channels_ext.connection_error'), 'error');
        }
    }

    window.OmniaAlertChannelsExt = { load, save, test };
})(window, document);
