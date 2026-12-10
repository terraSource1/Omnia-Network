// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Configurazione (session 4i): the map of the settings page. Six groups, the sections inside each
// group (each one an element id on the page), the searchable entries and the links to settings that
// live in other pages ("Moduli"). Texts: config.group.<id>.*, config.sec.<id>.*, config.item.<id>.*,
// config.mod.<id>.* (name + one explanation line, 5 languages). `level` hides an entry below that
// role level (window.canDo); 'wide' hides a section that reads data of the whole network from a
// Local user (one site), whom the server refuses it (Omnia.access.reachesWholeNetwork). At home
// (install kind "private", Omnia.setupHome) the multi-site parts are left out: sites and departments,
// assignment rules and NIS2. The server stays the authority on every save.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    // id, icon (the existing emoji set of the menu), sections in page order:
    // [section id, element id on the page, level or null]
    const GROUPS = [
        { id: 'org', icon: '🏢', sections: [
            ['sites', 'settings-tab-warehouses', null],
            ['users', 'settings-tab-users', null],
            ['assign', 'cfg-assign-card', 'wide']
        ] },
        { id: 'account', icon: '👤', sections: [
            ['profile', 'cfg-profile-card', null],
            ['mymenu', 'settings-tab-mymenu', null],
            ['appearance', 'cfg-appearance-card', null],
            ['password', 'cfg-password-card', null],
            ['twofa', 'account-security-card', null],
            ['device', 'cfg-device-card', null]
        ] },
        { id: 'alerts', icon: '🔔', sections: [
            ['desktop', 'cfg-desktop-alarms-card', null],
            ['email', 'email-alerts-settings-card', 'admin'],
            ['channels', 'alert-channels-ext-slot', 'admin'],
            ['news', 'threat-news-alerts-slot', 'admin'],
            ['more', 'cfg-alerts-more', null]
        ] },
        { id: 'security', icon: '🛡️', sections: [
            ['twofa_policy', 'cfg-twofa-admin-card', 'admin'],
            ['selfdefense', 'settings-tab-selfdefense', 'admin'],
            ['automations', 'automations-settings-card', null],
            ['baseline', 'defence-watch-card', 'wide'],
            ['privacy', 'settings-tab-privacy', 'admin'],
            ['mcp', 'settings-tab-mcp', 'admin'],
            ['neighbour', 'cfg-neighbour-card', 'admin']
        ] },
        { id: 'system', icon: '💾', sections: [
            ['backup', 'cfg-backup-card', 'admin'],
            ['updates', 'settings-tab-updates', 'admin'],
            ['https', 'cfg-https-card', 'admin'],
            ['maintenance', 'cfg-maintenance-card', null],
            ['edition', 'cfg-edition-card', 'admin']
        ] },
        { id: 'modules', icon: '🧩', sections: [
            // central configuration of the Omnia agents (moved here from the Endpoint page, session 4m)
            ['agents', 'cfg-agent-config-card', 'admin'],
            ['links', 'cfg-module-links', null]
        ] }
    ];

    // Settings that live in other pages: [id, view, level]. Most of them are saved by an Admin.
    const MODULE_LINKS = [
        ['scanner', 'scanner-lan', 'admin'],
        ['iot', 'dispositivi-smart', 'admin'],
        ['endpoint', 'endpoint', 'admin'],
        ['servers', 'server', 'admin'],
        ['flows', 'traffico', 'admin'],
        ['logs', 'registro-log', 'admin'],
        ['rogue', 'dispositivi-non-autorizzati', 'admin'],
        ['vuln', 'vulnerabilita', 'admin'],
        ['news', 'centro-minacce', 'admin'],
        ['snmp', 'snmp', 'admin'],
        ['netconfig', 'configurazioni-rete', 'admin'],
        ['digests', 'riepiloghi', 'admin'],
        ['metrics', 'metriche', 'admin'],
        ['cloud', 'cloud', 'admin'],
        ['compliance', 'conformita', 'admin']
    ];
    // the alert-related ones are offered again under Avvisi e notifiche › Altri avvisi
    const ALERT_LINKS = ['servers', 'digests', 'metrics', 'iot'];

    // Extra search entries inside a section: [id, group, section, element id or null (= the section),
    // level, technical words that match in every language]
    const ITEMS = [
        ['departments', 'org', 'sites', null, null, 'reparti abteilungen departments services departamentos'],
        ['invite', 'org', 'users', null, 'admin', 'user utente benutzer usuario utilisateur'],
        ['session', 'org', 'users', 'session-timeout-settings-card', 'admin', 'timeout logout'],
        ['language', 'account', 'profile', 'cfg-lang-select', null, 'language lingua sprache idioma langue'],
        ['graphics', 'account', 'device', 'cfg-graphics', null, 'performance'],
        ['printer', 'account', 'device', 'cfg-printer', null, 'printer'],
        ['smtp', 'alerts', 'email', null, 'admin', 'smtp mail e-mail starttls ssl'],
        ['telegram', 'alerts', 'channels', null, 'admin', 'telegram bot'],
        ['webhook', 'alerts', 'channels', null, 'admin', 'webhook hmac json'],
        ['loginblock', 'security', 'selfdefense', null, 'admin', 'brute force ban'],
        ['pwrules', 'security', 'selfdefense', null, 'admin', 'password'],
        ['bans', 'security', 'selfdefense', null, 'admin', 'ban unlock'],
        ['audit', 'security', 'selfdefense', null, 'admin', 'audit log'],
        ['networkcheck', 'security', 'automations', 'network-check-hour-slot', null, 'network check'],
        ['actionlog', 'security', 'automations', null, null, 'log'],
        ['autobackup', 'system', 'backup', 'auto-backup-panel', 'admin', 'backup'],
        ['restoretest', 'system', 'backup', 'restore-test-panel', 'admin', 'restore'],
        ['snapshots', 'system', 'backup', null, 'admin', 'snapshot disaster recovery'],
        ['housekeeping', 'system', 'updates', null, 'admin', 'cleanup'],
        ['antimalware', 'system', 'updates', null, 'admin', 'yara malware'],
        ['sourceurl', 'system', 'maintenance', 'source-url-settings-card', 'admin', 'agpl source git'],
        ['nightlyscan', 'modules', 'links', 'cfg-mod-scanner', 'admin', 'scan nightly'],
        ['autoscan', 'modules', 'links', 'cfg-mod-scanner', 'admin', 'scan interval'],
        ['sshinventory', 'modules', 'links', 'cfg-mod-endpoint', 'admin', 'ssh winrm']
    ];

    // technical words of the sections and links (matched in every language)
    const KEYWORDS = {
        sites: 'sedi standorte sites sites sedes warehouse',
        twofa: '2fa totp mfa qr authenticator',
        desktop: 'notification desktop pwa app push',
        twofa_policy: '2fa totp mfa',
        mcp: 'mcp ai token',
        neighbour: 'crowdsec fail2ban wazuh firewall egress outbound feed proxy',
        edition: 'private company home casa azienda',
        privacy: 'gdpr dsgvo rgpd',
        backup: 'backup',
        updates: 'update',
        https: 'https tls ssl certificate certificato zertifikat certificado ca',
        baseline: 'baseline anomaly',
        automations: 'automation autopilot',
        assign: 'cidr subnet',
        scanner: 'scan lan subnet',
        iot: 'iot smart',
        endpoint: 'agent endpoint fim yara',
        agents: 'agent endpoint fim yara heartbeat',
        servers: 'cpu ram disk threshold',
        flows: 'netflow ipfix sflow',
        logs: 'syslog wazuh',
        rogue: 'rogue',
        vuln: 'cve kev nvd',
        snmp: 'snmp trap',
        netconfig: 'config backup switch router',
        digests: 'digest report',
        metrics: 'trigger metrics',
        cloud: 'cloud',
        compliance: 'nis2 incident'
    };

    // Old tab names (links and stored choices from before 4i) → [group, element id to show]
    const LEGACY_TABS = {
        warehouses: ['org', 'settings-tab-warehouses'],
        users: ['org', 'settings-tab-users'],
        network: ['alerts', 'email-alerts-settings-card'],
        ai: ['security', 'automations-settings-card'],
        system: ['system', 'cfg-backup-card'],
        mymenu: ['account', 'settings-tab-mymenu'],
        updates: ['system', 'settings-tab-updates'],
        mcp: ['security', 'settings-tab-mcp'],
        selfdefense: ['security', 'settings-tab-selfdefense'],
        privacy: ['security', 'settings-tab-privacy']
    };

    // left out of a home install (install kind "private")
    // (the MCP page stays: it explains itself in private use, ADR 0001 section 10; the way back from
    // company to private use is a company-only card)
    const PRIVATE_HIDDEN = ['sites', 'assign', 'compliance', 'edition'];
    let home = false;
    // settings.js says once per page whether this is a home install
    function setPrivate(on) {
        home = !!on;
    }

    function allowed(level) {
        if (level === 'wide') {
            return !(Omnia.access && typeof Omnia.access.reachesWholeNetwork === 'function') || Omnia.access.reachesWholeNetwork();
        }
        return !level || (typeof window.canDo === 'function' && window.canDo(level));
    }

    const shown = id => !(home && PRIVATE_HIDDEN.includes(id));

    function group(id) {
        return GROUPS.find(g => g.id === id) || null;
    }

    // the sections of a group the current user may see: [{id, anchor}]
    function sections(groupId) {
        const g = group(groupId);
        if (!g) return [];
        return g.sections.filter(s => allowed(s[2]) && shown(s[0])).map(s => ({ id: s[0], anchor: s[1] }));
    }

    function canOpen(view) {
        return !(Omnia.access && typeof Omnia.access.canOpenView === 'function') || Omnia.access.canOpenView(view);
    }

    // the links of "Moduli" the user can open: [{id, view, adminOnly}]
    function moduleLinks(only) {
        return MODULE_LINKS
            .filter(l => (!only || only.includes(l[0])) && shown(l[0]))
            .filter(l => canOpen(l[1]))
            .map(l => ({ id: l[0], view: l[1], adminOnly: !allowed(l[2]) }));
    }

    // Every searchable entry the user may see, with its texts in the current language:
    // {id, group, anchor, name, desc, where, haystack}
    function entries() {
        const out = [];
        const groupName = id => t('config.group.' + id + '.name');
        GROUPS.forEach(g => {
            sections(g.id).forEach(s => {
                // the links are found one by one below
                if (s.id === 'links') return;
                out.push({ id: 'sec-' + s.id, group: g.id, anchor: s.anchor,
                    name: t('config.sec.' + s.id + '.name'), desc: t('config.sec.' + s.id + '.desc'),
                    where: groupName(g.id), kw: KEYWORDS[s.id] || '' });
            });
        });
        ITEMS.forEach(([id, groupId, sectionId, anchor, level, kw]) => {
            if (!allowed(level)) return;
            const section = sections(groupId).find(s => s.id === sectionId);
            if (!section) return;
            if (groupId === 'modules' && !moduleLinks().length) return;
            out.push({ id: 'item-' + id, group: groupId, anchor: anchor || section.anchor,
                name: t('config.item.' + id + '.name'), desc: t('config.item.' + id + '.desc'),
                where: groupName(groupId) + ' › ' + t('config.sec.' + sectionId + '.name'), kw });
        });
        moduleLinks().forEach(l => {
            out.push({ id: 'mod-' + l.id, group: 'modules', anchor: 'cfg-mod-' + l.id,
                name: t('config.mod.' + l.id + '.name'), desc: t('config.mod.' + l.id + '.desc'),
                where: groupName('modules'), kw: KEYWORDS[l.id] || '' });
        });
        return out.map(e => ({ ...e, words: wordsOf([e.name, e.desc, e.where, e.kw].join(' ')), nameWords: wordsOf(e.name) }));
    }

    // lower case without accents, so "verifica" finds "Verifica" and "geraet" does not need "ä"
    function normalize(text) {
        return String(text || '').toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '');
    }

    function wordsOf(text) {
        return normalize(text).split(/[^a-z0-9]+/).filter(Boolean);
    }

    // a query word matches the start of a word ("sis" finds "Sistema", "tema" does not)
    const startsOne = (list, w) => list.some(word => word.startsWith(w));

    // the entries matching every word of the query, best first (the exact name, then a match in the
    // name, then one in the text)
    function search(query, limit) {
        const words = wordsOf(query);
        if (!words.length) return [];
        const whole = words.join(' ');
        return entries()
            .filter(e => words.every(w => startsOne(e.words, w)))
            .map(e => ({ e, score: words.filter(w => startsOne(e.nameWords, w)).length + (e.nameWords.join(' ') === whole ? words.length + 1 : 0) }))
            .sort((a, b) => b.score - a.score)
            .slice(0, limit || 12)
            .map(x => x.e);
    }

    Omnia.settings = Omnia.settings || {};
    Omnia.settings.catalog = {
        GROUPS, LEGACY_TABS, ALERT_LINKS,
        groupIds: () => GROUPS.map(g => g.id),
        group, sections, moduleLinks, entries, search, normalize, wordsOf, setPrivate,
        isPrivate: () => home
    };
})(window);
