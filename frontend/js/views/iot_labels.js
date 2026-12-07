// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia IoT (session 15): label tables and small render helpers shared by the "Smart devices (IoT)"
// section of Inventario hardware (iot_devices.js), the device detail (iot_device_detail.js), the
// settings (iot_settings.js) and the advice log (iot_advice_log.js).
// Every fixed id the server sends (category, exposure, evidence source, level, advice) maps to a
// literal locale key here; an id this build does not know is shown as escaped text, never as HTML.
// Every value a device reports (names, UPnP/mDNS/HTTP/TLS strings) is attacker data: escaped.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    // category id -> [icon, locale key] (backend/src/iot/mod.rs CATEGORIES)
    const CATEGORY = {
        smart_appliance: ['🧊', 'iot.category.smart_appliance'],
        camera: ['📷', 'iot.category.camera'],
        tv_media: ['📺', 'iot.category.tv_media'],
        speaker: ['🔊', 'iot.category.speaker'],
        smart_plug_light: ['💡', 'iot.category.smart_plug_light'],
        hub: ['🏠', 'iot.category.hub'],
        printer: ['🖨️', 'iot.category.printer'],
        router_ap: ['📶', 'iot.category.router_ap'],
        nas: ['🗄️', 'iot.category.nas'],
        voip: ['☎️', 'iot.category.voip'],
        game_console: ['🎮', 'iot.category.game_console'],
        computer: ['💻', 'iot.category.computer'],
        phone_tablet: ['📱', 'iot.category.phone_tablet'],
        medical: ['🩺', 'iot.category.medical'],
        industrial: ['🏭', 'iot.category.industrial'],
        logistics: ['📦', 'iot.category.logistics'],
        access_control: ['🚪', 'iot.category.access_control'],
        av_conference: ['📽️', 'iot.category.av_conference'],
        unknown: ['❔', 'iot.category.unknown']
    };

    // kind of a medical device (backend/src/iot/rules.rs MEDICAL_KINDS)
    const MEDICAL_KIND = {
        patient_monitor: 'iot.medical_kind.patient_monitor',
        infusion_pump: 'iot.medical_kind.infusion_pump',
        ventilator: 'iot.medical_kind.ventilator',
        imaging: 'iot.medical_kind.imaging',
        lab_analyser: 'iot.medical_kind.lab_analyser',
        dialysis: 'iot.medical_kind.dialysis',
        workstation: 'iot.medical_kind.workstation',
        serial_converter: 'iot.medical_kind.serial_converter'
    };

    // kind of an industrial, logistics or office device (backend/src/iot/kinds.rs): the key of the
    // device type in the sector catalogue. Kinds that only repeat their category (VoIP phone, NAS,
    // IP camera) have no text of their own.
    const KIND = {
        plc: 'iot.kind.plc',
        safety_plc: 'iot.kind.safety_plc',
        remote_io: 'iot.kind.remote_io',
        io_link_master: 'iot.kind.io_link_master',
        hmi_panel: 'iot.kind.hmi_panel',
        drive: 'iot.kind.drive',
        industrial_robot: 'iot.kind.industrial_robot',
        cnc_controller: 'iot.kind.cnc_controller',
        vision_system: 'iot.kind.vision_system',
        fixed_code_reader: 'iot.kind.fixed_code_reader',
        industrial_pc: 'iot.kind.industrial_pc',
        scada_server: 'iot.kind.scada_server',
        industrial_gateway: 'iot.kind.industrial_gateway',
        iiot_gateway: 'iot.kind.iiot_gateway',
        remote_access_router: 'iot.kind.remote_access_router',
        industrial_switch: 'iot.kind.industrial_switch',
        industrial_firewall: 'iot.kind.industrial_firewall',
        industrial_access_point: 'iot.kind.industrial_access_point',
        energy_meter: 'iot.kind.energy_meter',
        handheld_terminal: 'iot.kind.handheld_terminal',
        barcode_scanner: 'iot.kind.barcode_scanner',
        ring_scanner: 'iot.kind.ring_scanner',
        voice_picking_terminal: 'iot.kind.voice_picking_terminal',
        label_printer: 'iot.kind.label_printer',
        mobile_printer: 'iot.kind.mobile_printer',
        rfid_reader: 'iot.kind.rfid_reader',
        forklift_terminal: 'iot.kind.forklift_terminal',
        forklift_telematics: 'iot.kind.forklift_telematics',
        agv_amr: 'iot.kind.agv_amr',
        industrial_scale: 'iot.kind.industrial_scale',
        desktop_pc: 'iot.kind.desktop_pc',
        laptop: 'iot.kind.laptop',
        tablet: 'iot.kind.tablet',
        multifunction_printer: 'iot.kind.multifunction_printer',
        network_printer: 'iot.kind.network_printer',
        dect_base: 'iot.kind.dect_base',
        ip_pbx: 'iot.kind.ip_pbx',
        access_point: 'iot.kind.access_point',
        router: 'iot.kind.router',
        firewall: 'iot.kind.firewall',
        nvr: 'iot.kind.nvr',
        badge_reader: 'iot.kind.badge_reader',
        access_controller: 'iot.kind.access_controller',
        door_intercom: 'iot.kind.door_intercom',
        time_clock: 'iot.kind.time_clock',
        conference_system: 'iot.kind.conference_system',
        projector_display: 'iot.kind.projector_display',
        av_controller: 'iot.kind.av_controller'
    };

    // exposure id -> [locale key of the badge, locale key of its explanation]
    const EXPOSURE = {
        telnet: ['iot.exposure.telnet', 'iot.exposure_help.telnet'],
        tr069: ['iot.exposure.tr069', 'iot.exposure_help.tr069'],
        upnp: ['iot.exposure.upnp', 'iot.exposure_help.upnp'],
        rtsp: ['iot.exposure.rtsp', 'iot.exposure_help.rtsp'],
        mqtt: ['iot.exposure.mqtt', 'iot.exposure_help.mqtt'],
        mqtts: ['iot.exposure.mqtts', 'iot.exposure_help.mqtts'],
        cast: ['iot.exposure.cast', 'iot.exposure_help.cast'],
        printing: ['iot.exposure.printing', 'iot.exposure_help.printing'],
        http: ['iot.exposure.http', 'iot.exposure_help.http'],
        https: ['iot.exposure.https', 'iot.exposure_help.https']
    };
    // the exposures the policy counts as risky (IOT_EXPOSED_SERVICE): shown in red
    const RISKY = ['telnet', 'tr069', 'upnp'];

    const SOURCE = {
        ssdp: 'iot.source.ssdp', upnp: 'iot.source.upnp', mdns: 'iot.source.mdns',
        http: 'iot.source.http', tls: 'iot.source.tls', ports: 'iot.source.ports',
        // not probe answers: the SNMP identity of a monitored device, the maker of the network card, the scan's host name
        snmp: 'iot.source.snmp', oui: 'iot.source.oui', hostname: 'iot.source.hostname'
    };

    const LEVEL = { confirmed: 'iot.level.confirmed', probable: 'iot.level.probable' };

    const SEVERITY = {
        CRITICAL: 'vuln.severity.critical', HIGH: 'vuln.severity.high', MEDIUM: 'vuln.severity.medium',
        LOW: 'vuln.severity.low', UNKNOWN: 'vuln.severity.unknown'
    };

    // advice ids (backend/src/iot/advice.rs): the "what to do" steps
    const ADVICE = {
        update_to_fixed: 'iot.advice_id.update_to_fixed',
        check_version: 'iot.advice_id.check_version',
        isolate_iot: 'iot.advice_id.isolate_iot',
        close_exposed_service: 'iot.advice_id.close_exposed_service',
        change_default_password: 'iot.advice_id.change_default_password',
        follow_kev_action: 'iot.advice_id.follow_kev_action',
        monitor: 'iot.advice_id.monitor'
    };

    const CHANNEL = { email: 'iot.advice.channel.email', telegram: 'iot.advice.channel.telegram', webhook: 'iot.advice.channel.webhook' };

    const RESULT = {
        sent: 'iot.result.sent', failed: 'iot.result.failed', skipped: 'iot.result.skipped',
        to_check_sent: 'iot.result.to_check_sent', to_check_failed: 'iot.result.to_check_failed'
    };

    const ASSET_KIND = { agent: 'vuln.kind.agent', snmp: 'vuln.kind.snmp', iot: 'vuln.kind.iot' };

    // categories whose factory password is a known way in (advice change_default_password)
    const DEFAULT_PASSWORD_CATEGORIES = ['camera', 'router_ap', 'nas', 'voip', 'hub', 'printer'];

    const has = (table, id) => Object.prototype.hasOwnProperty.call(table, id);

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    // A fixed id's text, or the id itself (escaped by the caller) when this build does not know it
    // (EXPOSURE rows hold [badge, help]: the badge text is used)
    function label(table, id) {
        if (!has(table, id)) return String(id === null || id === undefined ? '' : id);
        const key = table[id];
        return t(Array.isArray(key) ? key[0] : key);
    }

    function categoryText(category) {
        return t((has(CATEGORY, category) ? CATEGORY[category] : CATEGORY.unknown)[1]);
    }

    // Seconds since the epoch or an ISO date (UTC "…Z"), in local time; any other text as sent
    function when(value) {
        if (value === null || value === undefined || value === '') return t('iot.never');
        const n = Number(value);
        if (Number.isFinite(n) && n > 0) return new Date(n * 1000).toLocaleString(window.currentLang || undefined);
        const text = String(value);
        const date = /^\d{4}-\d{2}-\d{2}T/.test(text) ? new Date(text) : null;
        return date && !Number.isNaN(date.getTime()) ? date.toLocaleString(window.currentLang || undefined) : text;
    }

    // The kind of a device in words, or '' when it has none or this build does not know it:
    // `medical_kind` for a medical device, `kind` (the catalogue key) for the others.
    function kindText(device) {
        const d = device || {};
        if (d.category === 'medical') {
            const kind = d.medical_kind || d.kind;
            return has(MEDICAL_KIND, kind) ? t(MEDICAL_KIND[kind]) : '';
        }
        return d.category && d.category !== 'unknown' && has(KIND, d.kind) ? t(KIND[d.kind]) : '';
    }

    // `kind`: the kind the server sent, shown after the category when this build knows it
    function categoryCell(category, kind) {
        const icon = (has(CATEGORY, category) ? CATEGORY[category] : CATEGORY.unknown)[0];
        const words = kindText({ category, kind, medical_kind: kind });
        const detail = words ? ` <span class="vuln-muted">· ${esc(words)}</span>` : '';
        return `<span class="iot-category"><span class="iot-category-icon" aria-hidden="true">${esc(icon)}</span> ${esc(categoryText(category))}${detail}</span>`;
    }

    function confidenceBadge(value) {
        const n = Math.max(0, Math.min(100, Math.round(Number(value) || 0)));
        const level = n >= 70 ? 'high' : (n >= 40 ? 'medium' : 'low');
        const text = { high: 'iot.confidence.high', medium: 'iot.confidence.medium', low: 'iot.confidence.low' }[level];
        return `<span class="iot-confidence iot-confidence-${esc(level)}" title="${esc(t('iot.confidence_help'))}">${esc(t(text, { n }))}</span>`;
    }

    function exposureBadges(list) {
        const items = Array.isArray(list) ? list : [];
        if (!items.length) return `<span class="vuln-muted">${esc(t('iot.exposure.none'))}</span>`;
        return items.map(id => {
            const known = has(EXPOSURE, id);
            const cls = RISKY.includes(id) ? 'iot-badge iot-badge-risky' : 'iot-badge';
            const title = known ? ` title="${esc(t(EXPOSURE[id][1]))}"` : '';
            return `<span class="${cls}"${title}>${esc(known ? t(EXPOSURE[id][0]) : id)}</span>`;
        }).join(' ');
    }

    function severityBadge(severity) {
        const sev = has(SEVERITY, severity) ? severity : 'UNKNOWN';
        return `<span class="vuln-sev vuln-sev-${esc(sev.toLowerCase())}">${esc(t(SEVERITY[sev]))}</span>`;
    }

    function levelBadge(level) {
        const cls = level === 'confirmed' ? 'iot-level iot-level-confirmed' : 'iot-level iot-level-probable';
        return `<span class="${cls}">${esc(label(LEVEL, level))}</span>`;
    }

    // Vulnerability counts of a device, already exploited (KEV) first
    function vulnSummary(v) {
        const vulns = v || {};
        const total = Number(vulns.total) || 0;
        if (!total) return `<span class="vuln-muted">${esc(t('iot.vulns.none'))}</span>`;
        const parts = [];
        const kev = Number(vulns.kev) || 0;
        const critical = Number(vulns.critical) || 0;
        const high = Number(vulns.high) || 0;
        if (kev) parts.push(`<span class="vuln-kev" title="${esc(t('vuln.kev_help'))}">${esc(t('iot.vulns.kev', { n: kev }))}</span>`);
        if (critical) parts.push(`<span class="vuln-sev vuln-sev-critical">${esc(t('iot.vulns.critical', { n: critical }))}</span>`);
        if (high) parts.push(`<span class="vuln-sev vuln-sev-high">${esc(t('iot.vulns.high', { n: high }))}</span>`);
        parts.push(`<span class="vuln-muted">${esc(t('iot.vulns.total', { n: total }))}</span>`);
        return parts.join(' ');
    }

    // Order: already exploited, critical, high, any vulnerability, then risky exposure, then name
    function riskOrder(a, b) {
        const va = a.vulns || {};
        const vb = b.vulns || {};
        const keys = [v => Number(v.kev) || 0, v => Number(v.critical) || 0, v => Number(v.high) || 0, v => Number(v.total) || 0];
        for (const key of keys) {
            const diff = key(vb) - key(va);
            if (diff) return diff;
        }
        const risky = d => (Array.isArray(d.exposure) ? d.exposure : []).filter(id => RISKY.includes(id)).length;
        const diff = risky(b) - risky(a);
        if (diff) return diff;
        return String(a.vendor || a.ip || '').localeCompare(String(b.vendor || b.ip || ''));
    }

    // The "what to do" steps for one device, by fixed rules (the same ids the advice messages use).
    // Returns [{id, params}] without duplicates; Omnia proposes them, it never does them itself.
    function adviceFor(device, findings) {
        const d = device || {};
        const list = Array.isArray(findings) ? findings : [];
        const out = [];
        const add = (id, params) => {
            const key = id + JSON.stringify(params || {});
            if (!out.some(a => a.key === key)) out.push({ key, id, params: params || {} });
        };
        list.forEach(f => {
            if (f.kev) add('follow_kev_action');
            if (f.fixed_version) add('update_to_fixed', { version: String(f.fixed_version) });
            if (f.level === 'probable') add('check_version');
        });
        const exposure = (Array.isArray(d.exposure) ? d.exposure : []).filter(id => RISKY.includes(id));
        if (exposure.length) add('close_exposed_service', { ports: exposure.map(id => label(EXPOSURE, id)).join(', ') });
        if (d.is_iot) add('isolate_iot');
        if (d.is_iot || DEFAULT_PASSWORD_CATEGORIES.includes(d.category)) add('change_default_password');
        if (list.some(f => !f.fixed_version && f.level === 'confirmed') || (!list.length && !out.length)) add('monitor');
        return out.map(({ id, params }) => ({ id, params }));
    }

    function adviceText(item) {
        return has(ADVICE, item.id) ? t(ADVICE[item.id], item.params || {}) : String(item.id);
    }

    function isAdmin() {
        return typeof window.canDo === 'function' && window.canDo('admin');
    }

    function toast(message, type) {
        if (typeof window.showToast === 'function') window.showToast(message, type, 5000);
    }

    Omnia.iot = Omnia.iot || {};
    Omnia.iot.labels = { CATEGORY, MEDICAL_KIND, DEVICE_KIND: KIND, EXPOSURE, SOURCE, LEVEL, SEVERITY, ADVICE, CHANNEL, RESULT, KIND: ASSET_KIND, RISKY };
    Omnia.iot.ui = {
        esc, label, when, categoryText, kindText, categoryCell, confidenceBadge, exposureBadges, severityBadge, levelBadge,
        vulnSummary, riskOrder, adviceFor, adviceText, isAdmin, toast
    };
})(window);
