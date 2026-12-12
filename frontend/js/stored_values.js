// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia stored values (session 19l, review point 23): older versions stored some values as German
// text in the database (sector types, maintenance states, the cause of a network drop, an unknown
// vendor or device; the server's twin for software answers is backend/src/stored_text.rs). Rows are
// never rewritten: these texts are translated when they are shown, and new rows store a neutral
// code (sector types) that is translated the same way.
//   Omnia.storedValues.text(value)        the value in the user's language (unknown: unchanged)
//   Omnia.storedValues.has(value)         true for a stored value or code this module knows
//   Omnia.storedValues.sectorCode(value)  the neutral sector type code for a code or old text
// The result is plain text: callers escape it like any other value.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    // Sector types: neutral code -> [locale key, text stored before 19l].
    const SECTOR_TYPES = {
        general: ['fleet.sectors.category_default.general', 'Bereich / Abteilung'],
        office: ['fleet.sectors.category_default.office', 'Büro & Verwaltung'],
        production: ['fleet.sectors.category_default.production', 'Produktion & Fertigungslinie'],
        logistics: ['fleet.sectors.category_default.logistics', 'Logistik & Versand'],
        clinic: ['fleet.sectors.category_default.clinic', 'Klinik & Station'],
        it_room: ['fleet.sectors.category_default.it_room', 'IT-Werkstatt & Serverraum'],
        forklift_aisle: ['fleet.sectors.category_default.forklift_aisle', 'Staplergang'],
        other: ['fleet.sectors.category_default.other', 'Anderer operativer Bereich']
    };

    // Whole stored texts -> locale key (maintenance states and fixed drop causes).
    const EXACT = {
        'Voll einsatzbereit': 'stored_value.maintenance.ready',
        'Prüfung empfohlen': 'stored_value.maintenance.check',
        'Hardware-Austausch / Reparatur erforderlich': 'stored_value.maintenance.repair',
        '📱 Mobilgerät: Standby / Normaler Ruhemodus (Energiesparen)': 'stored_value.cause.mobile_standby',
        '🔌 ICMP Ping Timeout (Netzwerkverbindung unterbrochen)': 'stored_value.cause.ping_timeout',
        'Timeout Ping': 'stored_value.cause.ping_timeout',
        'Unbekannt': 'stored_value.unknown',
        'Unbekanntes Gerät': 'stored_value.unknown_device',
        'Unbekannter Hersteller': 'stored_value.unknown_vendor'
    };

    // Drop causes with values inside (backend/src/network_monitor/transitions.rs) -> locale key.
    const PATTERNS = [
        [/^🚨 Causa Caduta Rete: Conflitto IP con Gateway \((.*)\)$/u, 'stored_value.cause.gateway_conflict', ['ip']],
        [/^⚠️ Conflitto IP: MAC (.*) contende l'indirizzo (.*)$/u, 'stored_value.cause.ip_conflict', ['mac', 'ip']],
        [/^⚡ Instabile LAN-Verbindung: (\d+) Wechsel in 5 Min \(Kabel \/ Switch prüfen\)$/u, 'stored_value.cause.flapping', ['count']],
        [/^🚨 Kaskadierender Ausfall: Access Point '(.*)' überlastet \/ gestört$/u, 'stored_value.cause.ap_overload', ['ap']],
        [/^Unbekanntes Gerät \((.*)\)$/u, 'stored_value.unknown_device_ip', ['ip']]
    ];

    const LEGACY_SECTOR = Object.fromEntries(Object.entries(SECTOR_TYPES).map(([code, entry]) => [entry[1], code]));

    function sectorCode(value) {
        const raw = String(value === null || value === undefined ? '' : value).trim();
        if (Object.prototype.hasOwnProperty.call(SECTOR_TYPES, raw)) return raw;
        return LEGACY_SECTOR[raw] || '';
    }

    function match(value) {
        const raw = String(value === null || value === undefined ? '' : value).trim();
        const code = sectorCode(raw);
        if (code) return { key: SECTOR_TYPES[code][0], params: {} };
        if (Object.prototype.hasOwnProperty.call(EXACT, raw)) return { key: EXACT[raw], params: {} };
        for (const [re, key, names] of PATTERNS) {
            const m = raw.match(re);
            if (m) return { key, params: Object.fromEntries(names.map((name, i) => [name, m[i + 1]])) };
        }
        return null;
    }

    function has(value) {
        return match(value) !== null;
    }

    function text(value) {
        const hit = match(value);
        if (!hit || typeof window.t !== 'function') return value === null || value === undefined ? '' : String(value);
        return window.t(hit.key, hit.params);
    }

    Omnia.storedValues = { text, has, sectorCode, SECTOR_CODES: Object.keys(SECTOR_TYPES) };
})(window);
