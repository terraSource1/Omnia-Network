// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Settings Email & SMTP Alert Configuration
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

Omnia.settings.loadEmailSettings = async function() {
    try {
        const data = await Omnia.api.get(`${API_URL}/api/notifications/email`, { orNull: true });
        if (!data) return;
        if (data && data.config) {
            const c = data.config;
            const enabledEl = document.getElementById('email-alerts-enabled');
            const senderEmailEl = document.getElementById('email-sender-email');
            const recipientsEl = document.getElementById('email-recipients-list');
            const senderNameEl = document.getElementById('email-sender-name');
            const minSeverityEl = document.getElementById('email-min-severity');
            const smtpServerEl = document.getElementById('email-smtp-server');
            const smtpPortEl = document.getElementById('email-smtp-port');
            const smtpUserEl = document.getElementById('email-smtp-user');
            const smtpPassEl = document.getElementById('email-smtp-password');
            const tlsEl = document.getElementById('email-use-tls');
            const sslEl = document.getElementById('email-use-ssl');
            const statusBadge = document.getElementById('email-settings-status-badge');

            if (enabledEl) enabledEl.checked = !!c.enabled;
            if (senderEmailEl) senderEmailEl.value = c.sender_email || '';
            if (recipientsEl) recipientsEl.value = Array.isArray(c.recipient_emails) ? c.recipient_emails.join(', ') : (c.recipient_emails || '');
            if (senderNameEl) senderNameEl.value = c.sender_name || 'Omnia-Network Security Defense';
            if (minSeverityEl) minSeverityEl.value = c.min_severity || 'MEDIUM';
            if (smtpServerEl) smtpServerEl.value = c.smtp_server || '';
            if (smtpPortEl) smtpPortEl.value = c.smtp_port || 587;
            if (smtpUserEl) smtpUserEl.value = c.smtp_user || '';
            if (smtpPassEl && c.smtp_password) smtpPassEl.value = c.smtp_password;
            if (tlsEl) tlsEl.checked = c.use_tls !== undefined ? !!c.use_tls : true;
            if (sslEl) sslEl.checked = !!c.use_ssl;

            // Update status badge dynamically based on configuration and email inputs
            if (typeof window.updateEmailStatusBadge === 'function') {
                window.updateEmailStatusBadge();
            }
        }
    } catch(e) {
        console.debug('Error loading email settings:', e);
    }
};

window.updateEmailStatusBadge = function() {
    const statusBadge = document.getElementById('email-settings-status-badge');
    if (!statusBadge) return;

    const enabledEl = document.getElementById('email-alerts-enabled');
    const senderEmailEl = document.getElementById('email-sender-email');
    const recipientsEl = document.getElementById('email-recipients-list');

    const isEnabled = enabledEl ? enabledEl.checked : false;
    const sender = senderEmailEl ? senderEmailEl.value.trim() : '';
    const recipients = recipientsEl ? recipientsEl.value.trim() : '';

    const hasEmail = (recipients.length > 0) || (sender.length > 0);

    if (isEnabled && hasEmail) {
        statusBadge.innerText = t('settings.email.active');
        statusBadge.style.background = 'var(--bg-green-100)';
        statusBadge.style.color = 'var(--fg-green-700)';
        statusBadge.style.border = '1px solid #bbf7d0';
    } else {
        statusBadge.innerText = t('settings.email.inactive');
        statusBadge.style.background = 'var(--bg-red-100)';
        statusBadge.style.color = 'var(--fg-red-600)';
        statusBadge.style.border = '1px solid #fecaca';
    }
};

window.saveEmailSettings = async function() {
    const enabled = document.getElementById('email-alerts-enabled')?.checked || false;
    const senderEmail = document.getElementById('email-sender-email')?.value.trim() || '';
    const recipientsRaw = document.getElementById('email-recipients-list')?.value || '';
    const senderName = document.getElementById('email-sender-name')?.value.trim() || 'Omnia-Network Security Defense';
    const minSeverity = document.getElementById('email-min-severity')?.value || 'MEDIUM';
    const smtpServer = document.getElementById('email-smtp-server')?.value.trim() || '';
    const smtpPort = parseInt(document.getElementById('email-smtp-port')?.value || '587', 10);
    const smtpUser = document.getElementById('email-smtp-user')?.value.trim() || '';
    const smtpPassword = document.getElementById('email-smtp-password')?.value || '';
    const useTls = document.getElementById('email-use-tls')?.checked || false;
    const useSsl = document.getElementById('email-use-ssl')?.checked || false;

    const recipientEmails = recipientsRaw.split(',').map(s => s.trim()).filter(Boolean);

    const payload = {
        enabled: enabled,
        smtp_server: smtpServer,
        smtp_port: smtpPort,
        smtp_user: smtpUser,
        smtp_password: smtpPassword,
        use_tls: useTls,
        use_ssl: useSsl,
        sender_name: senderName,
        sender_email: senderEmail,
        recipient_emails: recipientEmails,
        min_severity: minSeverity
    };

    try {
        const { ok, data } = await Omnia.api.post(`${API_URL}/api/notifications/email`, payload, { withStatus: true });
        if (ok && data.success) {
            if (typeof Omnia.settings.loadEmailSettings === 'function') Omnia.settings.loadEmailSettings();
            if (typeof window.refreshAlertChannelStatus === 'function') window.refreshAlertChannelStatus();
            const successMsg = t('settings.email.email_settings_successfully_saved');
            if (typeof window.showToast === 'function') {
                window.showToast(successMsg, 'success');
            } else {
                window.showAlertDialog({ message: successMsg, variant: 'success' });
            }
        } else {
            window.showAlertDialog({ message: data.detail || data.message || t('settings.email.error_saving_email_settings'), variant: 'danger' });
        }
    } catch(e) {
        window.showAlertDialog({ message: t('settings.email.connection_error_while_saving'), variant: 'danger' });
    }
};

window.sendTestEmailNotification = async function() {
    const recipientsRaw = document.getElementById('email-recipients-list')?.value || '';
    const firstRecipient = recipientsRaw.split(',')[0]?.trim() || '';

    // the test goes to the first recipient of the list (no browser prompt, session 4i)
    const targetEmail = firstRecipient;
    if (!targetEmail) {
        window.showAlertDialog({ message: t('settings.email.enter_destination_email_address'), variant: 'warning' });
        return;
    }

    try {
        const { ok, data } = await Omnia.api.post(`${API_URL}/api/notifications/email/test`, { recipient_email: targetEmail.trim() }, { withStatus: true });
        if (ok && data.success) {
            window.showAlertDialog({ message: t('settings.email.test_email_successfully_sent', { target_email: targetEmail }), variant: 'success' });
        } else {
            window.showAlertDialog({ message: t('settings.email.error_sending_test_email', { error: (data.message || 'SMTP Error') }), variant: 'danger' });
        }
    } catch(e) {
        window.showAlertDialog({ message: t('settings.email.connection_error_during_email'), variant: 'danger' });
    }
};





})(window);
