// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - One "online" decision for the frontend
// Architecture: Modular Javascript Architecture (<= 500 lines per module)
//
//   Omnia.status.isOnline(obj)  true when the device / asset / node answers
//   Omnia.status.label(obj)     translated "Online" / "Offline"
//   Omnia.status.dotClass(obj)  'green' / 'red' (for `.tech-status-dot`)
//
// The server stores the state; this only reads it the same way everywhere. Until the backend's
// single presence rule lands (session 6, Agent A) it mirrors today's most common frontend rule:
// - an IT asset row has `Stato_Connessione`: online when it is 'Connesso' or 'Online' (any case);
// - otherwise a node / server / probe has `status`: online when it is 'online' (any case);
// - otherwise an asset has `Stato`: online when it is 'Online'.
// `online: true|false` (ping and agent answers) wins over all of them.

window.Omnia = window.Omnia || {};

(function() {
    const ONLINE_CONNECTION_STATES = ['connesso', 'online'];

    function lower(value) {
        return String(value || '').toLowerCase();
    }

    function isOnline(obj) {
        if (!obj || typeof obj !== 'object') return false;
        if (typeof obj.online === 'boolean') return obj.online;
        if (typeof obj.Stato_Connessione === 'string') return ONLINE_CONNECTION_STATES.includes(lower(obj.Stato_Connessione));
        if (typeof obj.status === 'string') return lower(obj.status) === 'online';
        return obj.Stato === 'Online';
    }

    function label(obj) {
        return t(isOnline(obj) ? 'common.db_status.online' : 'common.db_status.offline');
    }

    function dotClass(obj) {
        return isOnline(obj) ? 'green' : 'red';
    }

    window.Omnia.status = { isOnline, label, dotClass };
})();
