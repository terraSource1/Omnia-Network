// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - texts of the automation cards of the hub (components/agent_hub.js)
// The server sends English texts for API clients and the figures of each card; the hub shows these
// texts in the page language, and "—" for a figure the server does not have (never a made-up one).
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    // [name, role] of the cards whose texts the hub writes itself (literal keys: test_i18n_unused_keys)
    const CARD_KEYS = {
        sentinel_watchdog: ['agent_hub.agent.sentinel.name', 'agent_hub.agent.sentinel.role'],
        network_hunter: ['agent_hub.agent.hunter.name', 'agent_hub.agent.hunter.role'],
        self_healing_daemon: ['agent_hub.agent.healing.name', 'agent_hub.agent.healing.role'],
        backup_keeper: ['agent_hub.agent.backup.name', 'agent_hub.agent.backup.role'],
        network_troubleshooter: ['agent_hub.agent.troubleshooter.name', 'agent_hub.agent.troubleshooter.role'],
        synthetic_sla_prober: ['agent_hub.agent.sla.name', 'agent_hub.card.sla_role'],
    };
    const DASH = '—';
    const figure = value => (value === null || value === undefined ? DASH : value);

    // { name, role, status, lastAction, health } of one card, in the page language
    function agentCardTexts(ag) {
        const keys = CARD_KEYS[ag.id];
        const health = typeof ag.health_score === 'number' ? ag.health_score : null;
        const texts = {
            name: keys ? t(keys[0]) : ag.name,
            role: keys ? t(keys[1]) : ag.role,
            status: ag.status_text,
            lastAction: figure(ag.last_action),
            health,
        };
        if (ag.id === 'sentinel_watchdog' && typeof ag.printer_count === 'number') {
            texts.status = t('agent_hub.card.sentinel_status', { printers: ag.printer_count, terminals: ag.terminal_count });
            texts.lastAction = t('agent_hub.card.sentinel_last_action', { devices: figure(ag.device_count) });
        } else if (ag.id === 'backup_keeper') {
            texts.status = t('agent_hub.card.backup_status', { count: figure(ag.backup_count), days: figure(ag.retention_days) });
            texts.lastAction = t('agent_hub.card.backup_last_action', { rotated: figure(ag.rotated_count) });
        } else if (ag.id === 'synthetic_sla_prober' && ag.details) {
            const probe = { passed: ag.details.passed_count, total: ag.details.probes_count, latency: figure(ag.details.avg_latency_ms) };
            texts.status = t('agent_hub.card.sla_status', probe);
            texts.lastAction = t('agent_hub.card.sla_last_action', probe);
        } else if (keys) {
            // a card without its own measurements
            texts.status = t('agent_hub.card.no_data');
        }
        return texts;
    }

    Omnia.agentHub = Object.assign(Omnia.agentHub || {}, { cardTexts: agentCardTexts });
})(window);
