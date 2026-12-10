// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Shield: protections (lifecycle, expiry, verification, remove) and exploitation attempts
// (session 12, VP4/VP5).
// GET /api/shield/protections, DELETE /api/shield/protections/:id (Admin, confirm: restores the
// previous state), POST /api/shield/verify (Admin: re-check reachability now), GET /api/shield/attempts.
// The states are honest: "copied" means the Admin says the rule was put on the device (Omnia cannot see
// it), "recorded only" means the traffic is NOT blocked, "verified" means the latest scan data no longer
// sees the port reachable from where Omnia stands. Nothing here ever says a device "is protected".
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    // lifecycle states (backend shield_protections.state) → [label key, css class, hint key]
    const STATES = {
        proposed: ['shield.state.proposed', 'sh-st-proposed', 'shield.state.proposed_hint'],
        copied: ['shield.state.copied', 'sh-st-copied', 'shield.state.copied_hint'],
        applied: ['shield.state.applied', 'sh-st-applied', 'shield.state.applied_hint'],
        recorded_only: ['shield.state.recorded_only', 'sh-st-recorded', 'shield.state.recorded_only_hint'],
        removed: ['shield.state.removed', 'sh-st-removed', 'shield.state.removed_hint']
    };
    const ACTIVE = ['proposed', 'copied', 'applied', 'recorded_only', 'verified'];
    const REMINDER_DAYS = 3;
    const ATTEMPTS_SHOWN = 50;
    const DAY = 86400;

    const state = { protections: [], attempts: [], protectionsError: false, attemptsError: false, watchEnabled: null, loaded: false, showRemoved: false, busy: false };

    const v = () => Omnia.shield.view;
    const esc = value => v().esc(value);

    // a verified protection is shown by where its rules are (the verification is its own badge):
    // "verified" never hides that a rule was only recorded or only copied
    function stateOf(p) {
        const s = String((p && p.state) || '');
        // applied, but its rules left with Omnia's chains (host firewall mode changed): not blocking
        if (s === 'applied' && p.enforcement !== 'firewall') return 'recorded_only';
        if (s !== 'verified') return s;
        if (p.enforcement === 'firewall') return 'applied';
        return p.enforcement === 'recorded_only' ? 'recorded_only' : 'copied';
    }

    function isActive(p) {
        return ACTIVE.includes(String((p && p.state) || ''));
    }

    function epoch(value) {
        if (value === null || value === undefined || value === '') return null;
        const n = Number(value);
        if (Number.isFinite(n)) return n;
        const ms = Date.parse(String(value));
        return Number.isNaN(ms) ? null : ms / 1000;
    }

    // the badge of a protection's lifecycle; no protection → "not protected"
    function stateBadge(p) {
        if (!p) return `<span class="sh-badge sh-st-none">${esc(t('shield.state.none'))}</span>`;
        const entry = STATES[stateOf(p)];
        if (!entry) return `<span class="sh-badge sh-st-none">${esc(t('shield.state.unknown'))}</span>`;
        let badges = `<span class="sh-badge ${esc(entry[1])}" title="${esc(t(entry[2]))}">${esc(t(entry[0]))}</span>`;
        if (!['removed', 'proposed'].includes(stateOf(p))) badges += ` ${checkBadge(p)}`;
        return badges;
    }

    // the last re-check: verified, still reachable, or not checked yet
    function checkBadge(p) {
        if (p.check === 'still_reachable') return `<span class="sh-badge sh-badge-reach" title="${esc(t('shield.check.still_reachable_hint'))}">${esc(t('shield.check.still_reachable'))}</span>`;
        if (epoch(p.verified_at)) return `<span class="sh-badge sh-badge-ok" title="${esc(t('shield.check.verified_hint'))}">${esc(t('shield.check.verified', { date: v().when(p.verified_at) }))}</span>`;
        const hint = p.check === 'unknown' ? ` title="${esc(t('shield.check.unknown_hint'))}"` : '';
        return `<span class="sh-badge sh-badge-unknown"${hint}>${esc(t('shield.check.not_verified'))}</span>`;
    }

    function activeFor(c) {
        const key = v().keyOf(c);
        return state.protections
            .filter(p => isActive(p) && v().keyOf(p) === key)
            .sort((a, b) => (epoch(b.created_at) || 0) - (epoch(a.created_at) || 0))[0] || null;
    }

    // "expires in 2 days" (a reminder when close), "expired" before the job removes it
    function expiry(p, now) {
        const at = epoch(p.expires_at);
        if (!at) return '';
        if (stateOf(p) === 'removed') return `<span class="sh-muted">${esc(v().when(p.removed_at) || '')}</span>`;
        const days = Math.ceil((at - now) / DAY);
        const date = v().when(p.expires_at);
        if (days <= 0) return `<span class="sh-badge sh-badge-reach">${esc(t('shield.expiry.expired'))}</span>`;
        const text = esc(t('shield.expiry.in_days', { days, date }));
        return days <= REMINDER_DAYS ? `<span class="sh-badge sh-badge-warn" role="status">${text}</span>` : `<span class="sh-muted">${text}</span>`;
    }

    function sourcesOf(p) {
        let list = p.allowed_sources;
        if (typeof list === 'string') {
            try { list = JSON.parse(list); } catch (e) { list = list.split(/[\s,]+/); }
        }
        list = Array.isArray(list) ? list.filter(Boolean) : [];
        return list.length ? list.map(s => `<code>${esc(s)}</code>`).join(' ') : `<span class="sh-muted">—</span>`;
    }

    // what the state means for the traffic, said in the row and not only in a tooltip
    function stateNote(p) {
        const st = stateOf(p);
        let key = '';
        if (st === 'copied') key = 'shield.note.copied';
        else if (st === 'recorded_only') key = 'shield.note.recorded_only';
        else if (st === 'applied' && p.host_chain === 'FORWARD') key = 'shield.note.forward';
        return key ? `<div class="sh-muted">${esc(t(key))}</div>` : '';
    }

    function protectionRow(p, now) {
        const id = Number(p.id);
        const remove = v().isAdmin() && isActive(p) && Number.isInteger(id)
            ? `<button type="button" class="btn sh-btn-small" data-on-click="Omnia.shield.lists.remove" data-args="${esc(JSON.stringify([id]))}">${esc(t('shield.remove.button'))}</button>`
            : '';
        return `<tr>
            <td>${esc(p.name || p.ip || String(p.asset_kind || '') + ' #' + p.asset_id)}</td>
            <td><code>${esc(p.cve)}</code><div class="sh-muted">${esc(p.measure_id)}</div></td>
            <td>${stateBadge(p)}${stateNote(p)}</td>
            <td>${sourcesOf(p)}</td>
            <td>${expiry(p, now)}</td>
            <td>${remove}</td>
        </tr>`;
    }

    function renderProtections() {
        if (state.protectionsError) return `<p class="sh-banner sh-banner-warn" role="alert">${esc(t('shield.protections.load_error'))}</p>`;
        if (!state.loaded) return `<p class="sh-muted">${esc(t('loading'))}</p>`;
        const shown = state.protections.filter(p => state.showRemoved || stateOf(p) !== 'removed');
        if (!shown.length) return `<p class="sh-muted">${esc(t('shield.protections.empty'))}</p>`;
        const head = ['shield.col.device', 'shield.col.cve', 'shield.col.state', 'shield.col.sources', 'shield.col.expiry', 'shield.col.action']
            .map(k => `<th scope="col">${esc(t(k))}</th>`).join('');
        const now = Date.now() / 1000;
        return `<div class="sh-table-wrap"><table class="sh-table"><thead><tr>${head}</tr></thead>
            <tbody>${shown.map(p => protectionRow(p, now)).join('')}</tbody></table></div>`;
    }

    function mountProtections(slot) {
        const verify = v().isAdmin()
            ? `<button type="button" class="btn sh-btn-small" data-on-click="Omnia.shield.lists.verifyNow" ${state.busy ? 'disabled' : ''}>${esc(t('shield.verify.button'))}</button>`
            : '';
        slot.innerHTML = `<section class="glass-panel sh-panel" aria-label="${esc(t('shield.protections.title'))}">
                <div class="sh-panel-head"><h3>${esc(t('shield.protections.title'))}</h3>${verify}</div>
                <p class="sh-muted">${esc(t('shield.protections.hint'))}</p>
                <label class="sh-check"><input type="checkbox" ${state.showRemoved ? 'checked' : ''} data-on-change="Omnia.shield.lists.toggleRemoved" data-args='["$checked"]'> ${esc(t('shield.protections.show_removed'))}</label>
                ${renderProtections()}
            </section>`;
    }

    const VIA_KEYS = { flow: 'server_msg.shield.via_flow', probe: 'server_msg.shield.via_probe', log: 'server_msg.shield.via_log' };

    // why the attempt matters: outside the allowed sources of a protection, or an exploited vulnerability
    function attemptKind(a) {
        if (a.protected) return `<span class="sh-badge sh-badge-reach">${esc(t('shield.attempts.protected'))}</span>`;
        return a.kev ? `<span class="sh-badge sh-badge-kev">${esc(t('shield.attempts.kev'))}</span>` : '';
    }

    function attemptRow(a) {
        const count = Number(a.count) > 1 ? ` <span class="sh-muted">×${esc(Number(a.count))}</span>` : '';
        const port = Number(a.port);
        const via = VIA_KEYS[a.via] ? `<div class="sh-muted">${esc(t(VIA_KEYS[a.via]))}</div>` : '';
        return `<tr>
            <td class="sh-muted">${esc(v().when(a.last_seen))}</td>
            <td><code>${esc(a.source_ip || '')}</code>${count}${via}</td>
            <td><code>${esc(a.target_ip || '')}</code></td>
            <td>${Number.isInteger(port) && port > 0 ? esc(`${port}/${a.proto === 'udp' ? 'udp' : 'tcp'}`) : ''}</td>
            <td><code>${esc(a.cve || '')}</code> ${attemptKind(a)}</td>
        </tr>`;
    }

    function renderAttempts() {
        if (state.attemptsError) return `<p class="sh-banner sh-banner-warn" role="alert">${esc(t('shield.attempts.load_error'))}</p>`;
        if (!state.loaded) return `<p class="sh-muted">${esc(t('loading'))}</p>`;
        const off = state.watchEnabled === false ? `<p class="sh-banner sh-banner-warn" role="status">${esc(t('shield.attempts.watch_off'))}</p>` : '';
        if (!state.attempts.length) return `${off}<p class="sh-muted">${esc(t('shield.attempts.empty'))}</p>`;
        const head = ['shield.attempts.when', 'shield.attempts.source', 'shield.col.device', 'shield.attempts.port', 'shield.col.cve']
            .map(k => `<th scope="col">${esc(t(k))}</th>`).join('');
        return `${off}<div class="sh-table-wrap"><table class="sh-table"><thead><tr>${head}</tr></thead>
            <tbody>${state.attempts.slice(0, ATTEMPTS_SHOWN).map(attemptRow).join('')}</tbody></table></div>`;
    }

    function mountAttempts(slot) {
        slot.innerHTML = `<section class="glass-panel sh-panel" aria-label="${esc(t('shield.attempts.title'))}">
                <h3>${esc(t('shield.attempts.title'))}</h3>
                <p class="sh-muted">${esc(t('shield.attempts.hint'))}</p>
                ${renderAttempts()}
            </section>`;
    }

    // [...] or {protections|attempts|checks|items: [...]}
    function itemsOf(data) {
        if (Array.isArray(data)) return data;
        const list = data && (data.protections || data.attempts || data.checks || data.items);
        return Array.isArray(list) ? list : [];
    }

    // the last re-check of each protection (GET /api/shield/checks) joined by id
    function withChecks(protections, checks) {
        const byId = new Map((checks || []).map(c => [Number(c.protection_id), String(c.result || '')]));
        return protections.map(p => ({ ...p, check: byId.get(Number(p.id)) || '' }));
    }

    async function load() {
        const [protections, attempts, checks] = await Promise.all([
            Omnia.api.get('/api/shield/protections?include_removed=1').then(itemsOf).catch(() => null),
            Omnia.api.get(`/api/shield/attempts?limit=${ATTEMPTS_SHOWN}`).catch(() => null),
            Omnia.api.get('/api/shield/checks').then(itemsOf).catch(() => [])
        ]);
        state.protectionsError = protections === null;
        state.attemptsError = attempts === null;
        state.protections = withChecks(protections || [], checks);
        state.attempts = itemsOf(attempts);
        state.watchEnabled = attempts && typeof attempts.enabled === 'boolean' ? attempts.enabled : null;
        state.loaded = true;
    }

    function toggleRemoved(checked) {
        state.showRemoved = !!checked;
        const slot = document.getElementById('sh-protections-slot');
        if (slot) mountProtections(slot);
    }

    function toast(text, kind) {
        if (typeof window.showToast === 'function') window.showToast(text, kind, kind === 'error' ? 6000 : 4000);
    }

    async function remove(id) {
        const p = state.protections.find(x => Number(x.id) === Number(id));
        if (!p || !v().isAdmin()) return;
        const ok = await window.showConfirmDialog({
            title: t('shield.remove.confirm_title'),
            message: t('shield.remove.confirm_text', { cve: p.cve || '', device: p.name || p.ip || '' }),
            confirmText: t('shield.remove.button'),
            variant: 'danger'
        });
        if (!ok) return;
        try {
            await Omnia.api.delete(`/api/shield/protections/${Number(id)}`);
            toast(t('shield.remove.done'), 'success');
        } catch (e) {
            toast(t('shield.action_failed'), 'error');
        }
        await v().reload();
    }

    async function verifyNow() {
        if (!v().isAdmin() || state.busy) return;
        state.busy = true;
        try {
            const r = await Omnia.api.post('/api/shield/verify', {});
            toast(t('shield.verify.done', { verified: Number(r && r.verified) || 0, reachable: Number(r && r.still_reachable) || 0, unknown: Number(r && r.unknown) || 0 }), 'info');
        } catch (e) {
            toast(t('shield.action_failed'), 'error');
        }
        state.busy = false;
        await v().reload();
    }

    Omnia.shield = Omnia.shield || {};
    Omnia.shield.lists = {
        load, mountProtections, mountAttempts, stateBadge, stateNote, activeFor, expiry, toggleRemoved, remove, verifyNow, withChecks
    };
})(window);
