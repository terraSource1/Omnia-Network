// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Network - First-run setup: the names and the username, checked before sending as
// POST /api/setup/initialize checks them (backend/src/setup_routes.rs `identity`), and the username
// proposed from the names. Moved out of js/setup_and_recovery.js (500-line limit), which loads it
// with the wizard's steps; no window global of its own: it joins OmniaSetupRecovery.
// API: OmniaSetupRecovery.identity = { proposeUsername(first, last), identityError(form) }

(function () {
    const NAME_MAX = 60;
    const ORG_LENGTH = [2, 120];
    const USERNAME = /^[a-z0-9._-]{3,64}$/;
    const FOLD = { 'ß': 'ss', 'æ': 'ae', 'œ': 'oe', 'ø': 'o', 'ł': 'l', 'đ': 'd', 'ð': 'd', 'þ': 'th', 'ı': 'i' };

    // One name as a username part: lower case, accents folded to ASCII, spaces as '-', only [a-z0-9._-]
    function usernamePart(name) {
        return String(name || '').toLowerCase().normalize('NFD').replace(/[̀-ͯ]/g, '')
            .replace(/[ßæœøłđðþı]/g, c => FOLD[c]).replace(/\s+/g, '-').replace(/[^a-z0-9._-]/g, '')
            .replace(/[._-]{2,}/g, m => m[0]).replace(/^[._-]+|[._-]+$/g, '');
    }

    // "first.last", at most 64 characters
    function proposeUsername(first, last) {
        return [usernamePart(first), usernamePart(last)].filter(Boolean).join('.').slice(0, 64).replace(/[._-]+$/, '');
    }

    function validName(value) {
        const length = Array.from(value).length;
        return length >= 1 && length <= NAME_MAX && !/\p{Cc}/u.test(value);
    }

    // The code of the first wrong field (as the server checks them), else null
    function identityError(form) {
        if (form.kind !== 'company' && form.kind !== 'private') return 'install_kind_invalid';
        if (!validName(form.first_name)) return 'first_name_invalid';
        if (!validName(form.last_name)) return 'last_name_invalid';
        if (form.kind === 'company') {
            const length = Array.from(form.organization_name).length;
            if (!length) return 'organization_required';
            if (length < ORG_LENGTH[0] || length > ORG_LENGTH[1] || /\p{Cc}/u.test(form.organization_name)) return 'organization_invalid';
        }
        return USERNAME.test(form.username) ? null : 'username_invalid';
    }

    window.OmniaSetupRecovery.identity = { proposeUsername, identityError };
})();
