// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Configurazione (session 4i): the live state on the tiles of the summary home, read from the
// existing GET routes (no route of its own). Each group gives a few lines {kind: ok|warn|info, text};
// "warn" lines are counted in the box "N cose da guardare". Only routes the user's role and areas
// may read are asked (a refused request would show the role toast of api_client.js); the requests
// are sent as background ones and a failed one leaves its line out.
//   Omnia.settings.status.load({warehouses})   fills #cfg-tile-status-<group> and #cfg-attention
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const esc = value => escapeHTML(String(value === null || value === undefined ? '' : value));
    const LANGUAGE_NAMES = { it: 'Italiano', de: 'Deutsch', en: 'English', fr: 'Français', es: 'Español' };
    const two = n => String(Number(n) || 0).padStart(2, '0');

    const isAdmin = () => typeof window.canDo === 'function' && window.canDo('admin');
    const canOpen = view => !(Omnia.access && typeof Omnia.access.canOpenView === 'function') || Omnia.access.canOpenView(view);

    // the answer's body, or null for any failure
    async function read(url) {
        try {
            const res = await Omnia.api.get(url, { withStatus: true, background: true });
            return res && res.ok ? res.data : null;
        } catch (e) {
            return null;
        }
    }

    const line = (kind, key, params) => ({ kind, text: t(key, params || {}) });
    // on: a green line; off: an orange one (something to look at), or grey when `offKind` says so
    const onOff = (on, onKey, offKey, offKind) => line(on ? 'ok' : (offKind || 'warn'), on ? onKey : offKey);

    function when(value) {
        const ts = Date.parse(value);
        if (!value || isNaN(ts)) return String(value || '');
        try {
            return new Date(ts).toLocaleString(window.currentLang || 'it', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' });
        } catch (e) {
            return new Date(ts).toLocaleString();
        }
    }

    // "ogni giorno", "ogni 2 ore", "ogni 15 minuti": the scanner's own words (fleet_scanner_modals.js)
    function intervalText(minutes) {
        return Omnia.fleet.everyText(minutes);
    }

    const shows = (group, id) => Omnia.settings.catalog.sections(group).some(s => s.id === id);

    async function org(ctx) {
        const lines = [];
        // a home install has no sites and departments to show (settings_catalog.js)
        if (shows('org', 'sites')) {
            const sites = Array.isArray(ctx.warehouses) ? ctx.warehouses.length : 0;
            lines.push(sites ? line('ok', 'config.status.sites', { count: sites }) : line('warn', 'config.status.no_sites'));
            const depts = await read('/api/departments');
            if (Array.isArray(depts)) lines.push(line(depts.length ? 'ok' : 'warn', depts.length ? 'config.status.departments' : 'config.status.no_departments', { count: depts.length }));
        }
        if (isAdmin()) {
            const users = await read('/api/users?page=1&limit=1');
            const total = users && (users.total !== undefined ? users.total : (Array.isArray(users) ? users.length : null));
            if (total !== null && total !== undefined) lines.push(line('info', 'config.status.users', { count: total }));
        }
        return lines;
    }

    async function account(ctx) {
        const user = ctx.user || {};
        const lang = String(window.currentLang || 'it').slice(0, 2);
        const lines = [
            line('info', 'config.status.signed_in', { user: user.username || '—', role: Omnia.settings.roleName(user.role) || '—' }),
            line('ok', 'config.status.language', { language: LANGUAGE_NAMES[lang] || lang })
        ];
        const twofa = await read('/api/auth/2fa/status');
        if (twofa && typeof twofa.enabled === 'boolean') lines.push(onOff(twofa.enabled, 'config.status.twofa_on', 'config.status.twofa_off'));
        ctx.twofa = twofa;
        return lines;
    }

    function channelOn(data) {
        const c = data && (data.config || data);
        return !!(c && c.enabled);
    }

    async function alerts() {
        if (!isAdmin()) return [line('info', 'config.status.admin_managed')];
        const [email, telegram, webhook] = await Promise.all([
            read('/api/notifications/email'), read('/api/notifications/telegram'), read('/api/notifications/webhook')
        ]);
        const lines = [];
        if (email) lines.push(onOff(channelOn(email), 'config.status.email_on', 'config.status.email_off'));
        if (telegram) lines.push(onOff(channelOn(telegram), 'config.status.telegram_on', 'config.status.telegram_off', 'info'));
        if (webhook) lines.push(onOff(channelOn(webhook), 'config.status.webhook_on', 'config.status.webhook_off', 'info'));
        return lines;
    }

    async function security(ctx) {
        const lines = [];
        if (isAdmin()) {
            const [login, mcp, bans] = await Promise.all([
                read('/api/security/self-defense/login'), read('/api/mcp/settings'), read('/api/security/self-defense/bans')
            ]);
            const ban = login && (typeof login.ban_enabled === 'boolean' ? login.ban_enabled : (login.settings && login.settings.ban_enabled));
            if (typeof ban === 'boolean') lines.push(onOff(ban, 'config.status.login_block_on', 'config.status.login_block_off'));
            const twofa = ctx.twofa;
            if (twofa && typeof twofa.admin_required === 'boolean') lines.push(onOff(twofa.admin_required, 'config.status.twofa_admin_on', 'config.status.twofa_admin_off'));
            const banned = bans && Array.isArray(bans.bans) ? bans.bans.length : null;
            if (banned) lines.push(line('warn', 'config.status.banned', { count: banned }));
            if (mcp && typeof mcp.enabled === 'boolean') lines.push(onOff(mcp.enabled, 'config.status.mcp_on', 'config.status.mcp_off', 'info'));
        }
        const autom = await read('/api/automations');
        const list = autom && Array.isArray(autom.activities) ? autom.activities : null;
        if (list) lines.push(line('info', 'config.status.automatic', { count: list.filter(a => a.level === 'auto').length }));
        return lines;
    }

    async function system() {
        if (!isAdmin()) return [line('info', 'config.status.admin_managed')];
        const [list, auto, updates] = await Promise.all([
            read('/api/system/backup/list'), read('/api/system/backup/auto'), read('/api/updates/status')
        ]);
        const lines = [];
        // the newest of the backup files and the last automatic backup (as Backup e ripristino shows them)
        const lastAuto = auto && auto.last && typeof auto.last === 'object' ? auto.last : null;
        const dates = [];
        if (list && Array.isArray(list.backups) && list.backups.length) dates.push(list.backups[0].created_at);
        if (lastAuto && lastAuto.status === 'ok' && lastAuto.at) dates.push(lastAuto.at);
        const newest = dates.map(d => [d, Date.parse(d)]).sort((a, b) => (b[1] || 0) - (a[1] || 0))[0];
        if (lastAuto && lastAuto.status && lastAuto.status !== 'ok') {
            lines.push(line('warn', 'config.status.backup_failed', { date: when(lastAuto.at) }));
        } else if (newest) {
            lines.push(line('ok', 'config.status.backup_last', { date: when(newest[0]) }));
        } else if (list || lastAuto !== null || auto) {
            lines.push(line('warn', 'config.status.backup_none'));
        }
        if (auto && typeof auto.enabled === 'boolean') {
            lines.push(auto.enabled
                ? line('ok', 'config.status.autobackup_on', { time: two(auto.hour) + ':' + two(auto.minute) })
                : line('warn', 'config.status.autobackup_off'));
        }
        if (updates && updates.version) {
            const latest = updates.latest && updates.latest.version && updates.latest.version !== updates.version ? updates.latest.version : '';
            lines.push(latest ? line('warn', 'config.status.update_available', { version: latest })
                : line('ok', 'config.status.update_ok', { version: updates.version }));
        }
        return lines;
    }

    async function modules() {
        const lines = [line('info', 'config.status.modules', { count: Omnia.settings.catalog.moduleLinks().length })];
        // the scan schedule is network-wide data: a Local user (one site) is refused it by the server
        const wide = !(Omnia.access && typeof Omnia.access.reachesWholeNetwork === 'function') || Omnia.access.reachesWholeNetwork();
        if (canOpen('scanner-lan') && wide) {
            const scan = await read('/api/it-assets/scan-config');
            if (scan && typeof scan.auto_enabled === 'boolean') {
                lines.push(scan.auto_enabled
                    ? line('ok', 'config.status.autoscan_on', { interval: intervalText(scan.interval_minutes) })
                    : line('info', 'config.status.autoscan_off'));
            }
        }
        return lines;
    }

    const ICON = { ok: '✓', warn: '!', info: '•' };

    function paint(group, lines) {
        const el = document.getElementById('cfg-tile-status-' + group);
        if (!el) return;
        el.innerHTML = (lines.length ? lines : [line('info', 'config.status.unknown')]).map(l =>
            `<span class="cfg-st cfg-st-${esc(l.kind)}"><span class="cfg-st-mark" aria-hidden="true">${ICON[l.kind] || '•'}</span>${esc(l.text)}</span>`
        ).join('');
    }

    const GROUPS = { org, account, alerts, security, system, modules };
    // account first: its 2FA answer is reused by security
    const ORDER = ['org', 'account', 'alerts', 'security', 'system', 'modules'];
    const warnings = {};
    let lastContext = {};

    async function paintGroup(group) {
        let lines = [];
        try { lines = await GROUPS[group](lastContext); } catch (e) { console.debug('Settings status ' + group, e); }
        paint(group, lines);
        warnings[group] = lines.filter(l => l.kind === 'warn').length;
    }

    function attention() {
        const count = Object.values(warnings).reduce((a, b) => a + b, 0);
        const box = document.getElementById('cfg-attention');
        if (box) {
            box.hidden = !count;
            box.textContent = count ? t('config.home.attention', { count }) : '';
        }
        return count;
    }

    async function load(ctx) {
        lastContext = ctx || {};
        ORDER.forEach(group => { delete warnings[group]; });
        for (const group of ORDER) await paintGroup(group);
        return attention();
    }

    // one tile again after a change on the page (a department added, a user created)
    async function refresh(group) {
        if (!GROUPS[group] || !document.getElementById('cfg-tile-status-' + group)) return;
        await paintGroup(group);
        attention();
    }

    Omnia.settings = Omnia.settings || {};
    Omnia.settings.status = { load, refresh, intervalText };
})(window);
