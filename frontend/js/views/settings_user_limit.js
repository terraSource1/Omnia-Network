// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Settings → user management: the server's answers on a refused user save
// (POST/PUT /api/users answer 400 invalid_role / invalid_scope / invalid_area for values the
// server does not know, 400 site_required for a Local user below the admin level without a site; PUT/DELETE answer 409 last_admin / cannot_delete_self, 404 user_not_found,
// 409 ambiguous_name). Changing the password or role of an Administrator, or deleting one, needs
// the caller's own password (`current_password`, security test 2026-11-17 B15): 400
// current_password_required / current_password_wrong, 403 session_required, 429 too_many_attempts.

// The message for a refused user save: the server's fixed ids are translated, anything else
// is shown as the server wrote it.
Omnia.settings.userSaveErrorText = function(err) {
    const id = err && err.detail;
    if (id === 'weak_password') return Omnia.passwordPolicy.refusalText(err.reasons);
    if (id === 'invalid_role' || id === 'invalid_scope' || id === 'invalid_area') {
        return t('auth_hardening.' + id, { value: String(err.value) });
    }
    // the last active Administrator cannot be demoted or deleted, nor your own account deleted (session 19l)
    if (id === 'site_required') return t('auth_hardening.site_required');
    if (id === 'last_admin') return t('auth_hardening.last_admin');
    if (id === 'cannot_delete_self') return t('auth_hardening.cannot_delete_self');
    const refusals = ['current_password_required', 'current_password_wrong', 'session_required', 'too_many_attempts', 'user_not_found', 'ambiguous_name'];
    if (refusals.includes(id)) return t('auth_hardening.' + id);
    return t('settings.modals.error_saving') + (typeof id === 'string' ? id : t('error'));
};

// Asks for the caller's own password before an Administrator account is deleted: resolves to the
// typed password, or null when cancelled (the shared prompt of js/components/reauth_prompt.js).
Omnia.settings.askOwnPassword = function(username) {
    return Omnia.reauth.ask({
        title: t('auth_hardening.delete_admin_title'),
        message: t('auth_hardening.delete_admin_message', { username })
    });
};
