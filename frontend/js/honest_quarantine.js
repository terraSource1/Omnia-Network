// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Honest quarantine: what an isolation really did
// Architecture: Modular Javascript Architecture (<= 500 lines per module)
//
// The backend answers `enforcement: "firewall"` only when the drop rules are in this server's
// firewall; `recorded_only` means the quarantine row was written but the traffic is NOT blocked.
// `GET /api/security/enforcement` says whether Omnia may change the firewall at all.

(function() {
    Omnia.dialogs = Omnia.dialogs || {};
    const CACHE_MS = 60000;
    let cached = null;
    let cachedAt = 0;
    // `reason` of /api/security/enforcement -> banner text (any other reason: no permission)
    const BANNER_KEYS = {
        iptables_missing: 'honest_quarantine.banner_iptables_missing',
        netsh_missing: 'honest_quarantine.banner_netsh_missing',
        pf_missing: 'honest_quarantine.banner_pf_missing',
        pf_anchor_missing: 'honest_quarantine.banner_pf_anchor_missing',
        // the host firewall mode (0.3.0): Omnia changes no rule by choice, no permission is missing
        mode_off: 'honest_quarantine.banner_mode_off',
        mode_propose: 'honest_quarantine.banner_mode_propose',
    };

    // `force` skips this cache and asks the server to probe the firewall again (`?refresh=1`)
    async function enforcement(force) {
        if (!force && cached && Date.now() - cachedAt < CACHE_MS) return cached;
        try {
            const data = await Omnia.api.get(force ? '/api/security/enforcement?refresh=1' : '/api/security/enforcement');
            cached = { firewall_available: data.firewall_available === true, reason: String(data.reason || '') };
            cachedAt = Date.now();
        } catch (e) {}
        return cached;
    }

    // Banner for the security views when the firewall cannot be applied ('' otherwise).
    // With `containerId` it carries a "Check again" button that re-renders that container.
    function bannerHTML(state, containerId) {
        if (!state || state.firewall_available) return '';
        const key = BANNER_KEYS[state.reason] || 'honest_quarantine.banner_no_firewall';
        if (state.reason === 'mode_off' || state.reason === 'mode_propose') {
            return `<div class="omnia-enforcement-banner" role="status"><strong>ℹ️ ${escapeHTML(window.t(key))}</strong></div>`;
        }
        const recheck = containerId
            ? `<button type="button" class="panel-btn omnia-enforcement-recheck" data-on-click="OmniaEnforcement.recheck" data-args="${escapeHTML(JSON.stringify([containerId]))}">${escapeHTML(window.t('honest_quarantine.check_again'))}</button>`
            : '';
        return `
            <div class="omnia-enforcement-banner" role="alert">
                <strong>⚠️ ${escapeHTML(window.t(key))}</strong>
                <ol class="omnia-enforcement-banner-hint">
                    <li>${escapeHTML(window.t('honest_quarantine.banner_step_permission'))}</li>
                    <li>${escapeHTML(window.t('honest_quarantine.banner_step_restart'))}</li>
                    <li>${escapeHTML(window.t('honest_quarantine.banner_step_check'))}</li>
                </ol>
                <div class="omnia-enforcement-banner-hint">${escapeHTML(window.t('honest_quarantine.banner_hint_switch'))}</div>
                ${recheck}
            </div>`;
    }

    // Warning badge for a quarantined device whose traffic is not blocked.
    function badgeHTML() {
        return `<span class="omnia-recorded-only-badge" title="${escapeHTML(window.t('honest_quarantine.badge_recorded_only_tip'))}">${escapeHTML(window.t('honest_quarantine.badge_recorded_only'))}</span>`;
    }

    // Toast for an isolation answer (`/threats/isolate` or `isolation_details` of `/remediate`).
    function showIsolationResult(details, device) {
        if (typeof window.showToast !== 'function') return;
        if (details && details.enforcement === 'firewall') {
            window.showToast(window.t('honest_quarantine.isolated_firewall', { device: device }), 'success', 6000);
        } else {
            window.showToast(window.t('honest_quarantine.isolated_recorded_only', { device: device }), 'warning', 9000);
        }
        // an isolation that was only recorded means the firewall state changed or was unknown
        enforcement(true);
    }

    // Fills `#<containerId>` with the banner (used by the security views after they render).
    async function renderBanner(containerId) {
        const el = document.getElementById(containerId);
        if (!el) return;
        el.innerHTML = bannerHTML(await enforcement(false), containerId);
    }

    // "Check again": a new probe on the server; the banner goes away once the permission is there
    async function recheck(containerId) {
        cached = null;
        const state = await enforcement(true);
        const el = document.getElementById(containerId);
        if (el) el.innerHTML = bannerHTML(state, containerId);
        if (typeof window.showToast !== 'function') return;
        if (state && state.firewall_available) window.showToast(window.t('honest_quarantine.check_again_ok'), 'success');
        else if (state) window.showToast(window.t('honest_quarantine.check_again_still'), 'warning');
        else window.showToast(window.t('honest_quarantine.check_again_failed'), 'error');
    }

    // A legitimate gateway replacement: the current gateway MAC becomes the remembered one.
    window.acceptGatewayMac = async function() {
        if (!window.canDo('admin')) { window.showToast(window.t('permission_denied_action'), 'error', 5000); return; }
        const message = window.t('honest_quarantine.accept_gateway_confirm');
        const confirmed = await window.showConfirmDialog({ title: window.t('honest_quarantine.accept_gateway'), message: message,
            variant: 'warning', confirmText: window.t('honest_quarantine.accept_gateway'), cancelText: window.t('nav.threats.cancel') });
        if (!confirmed) return;
        try {
            const data = await Omnia.api.post('/api/security/arp/accept-gateway').catch(err => {
                if (err instanceof Omnia.api.ApiError && err.code === 'invalid_json') return {};
                throw err;
            });
            window.showToast(window.t('honest_quarantine.accept_gateway_done', { mac: String((data || {}).gateway_mac || '') }), 'success');
        } catch (e) {
            window.showToast(window.t('honest_quarantine.accept_gateway_failed'), 'error');
        }
    };

    window.OmniaEnforcement = { get: enforcement, bannerHTML, badgeHTML, showIsolationResult, renderBanner, recheck };
})();
