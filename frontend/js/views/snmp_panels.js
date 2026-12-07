// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Monitoraggio Avanzato: the "Traps", "MAC table" and "Settings" tabs of the SNMP view.
// GET /api/snmp/traps, GET /api/snmp/mac-ports, GET/PUT /api/snmp/settings (writes are Admin).
// Trap varbinds, port names and MACs come from the network: always escaped. The trap community
// is write-only (`{"set": true}` from the server); an empty field keeps it, the clear box removes it.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function() {
    Omnia.snmp = Omnia.snmp || {};

    const esc = (value) => escapeHTML(value == null ? '' : String(value));
    const TRAP_LIMIT = 100;
    const panel = { seq: 0, settings: null, saving: false };
    const TRAP_KEYS = {
        coldStart: 'snmp.trap.coldStart', warmStart: 'snmp.trap.warmStart', linkDown: 'snmp.trap.linkDown', linkUp: 'snmp.trap.linkUp',
        authenticationFailure: 'snmp.trap.authenticationFailure', egpNeighborLoss: 'snmp.trap.egpNeighborLoss'
    };
    const STAT_KEYS = [
        ['accepted', 'snmp.settings.stat_accepted'], ['dropped_source', 'snmp.settings.stat_dropped_source'],
        ['dropped_auth', 'snmp.settings.stat_dropped_auth'], ['dropped_malformed', 'snmp.settings.stat_dropped_malformed'],
        ['dropped_queue', 'snmp.settings.stat_dropped_queue']
    ];

    function stale(seq, slot) {
        return seq !== panel.seq || !slot || !slot.isConnected;
    }

    // --- traps ----------------------------------------------------------------------------------

    function trapLabel(trap) {
        return TRAP_KEYS[trap.trap_name] ? t(TRAP_KEYS[trap.trap_name]) : trap.trap_oid;
    }

    function trapsHtml(traps) {
        if (!traps.length) return `<p class="snmp-muted">${esc(t('snmp.traps.empty'))}</p>`;
        const devices = Omnia.snmp.state.devices || [];
        const rows = traps.map(trap => {
            const device = devices.find(d => d.id === trap.device_id);
            const varbinds = (trap.varbinds || []).map(vb => `<li><span class="snmp-mono">${esc(vb.oid)}</span> = ${esc(vb.value)}</li>`).join('');
            return `
                <tr>
                    <td>${esc(Omnia.snmp.formatTime(trap.received_at))}</td>
                    <td class="snmp-mono">${esc(trap.source_ip)}${device ? ' · ' + esc(device.name) : ''}</td>
                    <td>${esc(trap.version)}</td>
                    <td>${esc(trapLabel(trap))}</td>
                    <td><details><summary>${esc(t('snmp.traps.values', { count: (trap.varbinds || []).length }))}</summary><ul class="snmp-varbinds">${varbinds}</ul></details></td>
                </tr>`;
        }).join('');
        return `
            <table class="snmp-table">
                <thead><tr><th>${esc(t('snmp.traps.time'))}</th><th>${esc(t('snmp.traps.source'))}</th><th>${esc(t('snmp.traps.version'))}</th><th>${esc(t('snmp.traps.trap'))}</th><th>${esc(t('snmp.traps.details'))}</th></tr></thead>
                <tbody>${rows}</tbody>
            </table>`;
    }

    async function renderTraps(slot, seq) {
        try {
            const data = await Omnia.api.get(`/api/snmp/traps?limit=${TRAP_LIMIT}`);
            if (stale(seq, slot)) return;
            slot.innerHTML = `
                <div class="snmp-toolbar"><span class="snmp-muted">${esc(t('snmp.traps.help'))}</span>
                <button type="button" class="btn" data-on-click="Omnia.snmp.openTab" data-args='["traps"]'>${esc(t('snmp.refresh'))}</button></div>
                ${trapsHtml(Array.isArray(data && data.traps) ? data.traps : [])}`;
        } catch (e) {
            if (!stale(seq, slot)) slot.innerHTML = `<p class="snmp-error" role="alert">${esc(t('snmp.load_error'))}</p>`;
        }
    }

    // --- MAC table ------------------------------------------------------------------------------

    function macHtml(entries, limit) {
        if (!entries.length) return `<p class="snmp-muted">${esc(t('snmp.mac.empty'))}</p>`;
        const devices = Omnia.snmp.state.devices || [];
        const rows = entries.map(e => {
            const device = devices.find(d => d.id === e.switch_device_id);
            return `
                <tr>
                    <td>${esc(device ? device.name : '#' + e.switch_device_id)}</td>
                    <td class="snmp-mono">${esc(e.mac)}</td>
                    <td>${esc(e.port_name || '')} <span class="snmp-muted">(${esc(e.port_index)})</span></td>
                    <td>${esc(e.vlan == null ? '—' : e.vlan)}</td>
                    <td>${esc(Omnia.snmp.formatTime(e.seen_at))}</td>
                </tr>`;
        }).join('');
        const capped = entries.length >= limit ? `<p class="snmp-muted">${esc(t('snmp.mac.capped', { count: limit }))}</p>` : '';
        return `
            <table class="snmp-table">
                <thead><tr><th>${esc(t('snmp.mac.switch'))}</th><th>MAC</th><th>${esc(t('snmp.mac.port'))}</th><th>VLAN</th><th>${esc(t('snmp.mac.seen'))}</th></tr></thead>
                <tbody>${rows}</tbody>
            </table>${capped}`;
    }

    async function renderMac(slot, seq) {
        try {
            const data = await Omnia.api.get('/api/snmp/mac-ports');
            if (stale(seq, slot)) return;
            const entries = Array.isArray(data && data.entries) ? data.entries : [];
            slot.innerHTML = `<p class="snmp-muted">${esc(t('snmp.mac.help'))}</p>${macHtml(entries, Number(data && data.limit) || 1000)}`;
        } catch (e) {
            if (!stale(seq, slot)) slot.innerHTML = `<p class="snmp-error" role="alert">${esc(t('snmp.load_error'))}</p>`;
        }
    }

    // --- settings -------------------------------------------------------------------------------

    function statsHtml(s) {
        const stats = s.trap_stats || {};
        const items = STAT_KEYS
            .map(([k, key]) => `<li>${esc(t(key))}: <strong>${esc(Number(stats[k]) || 0)}</strong></li>`).join('');
        return `<ul class="snmp-stats">${items}</ul>`;
    }

    function envNote(s) {
        const off = [];
        if (s.env && s.env.poller === false) off.push('OMNIA_SNMP=off');
        if (s.env && s.env.traps === false) off.push('OMNIA_SNMP_TRAPS=off');
        return off.length ? `<p class="snmp-error" role="alert">${esc(t('snmp.settings.env_off', { switches: off.join(', ') }))}</p>` : '';
    }

    function settingsHtml(s) {
        const admin = Omnia.snmp.isAdmin();
        const disabled = admin ? '' : 'disabled';
        const listening = s.trap_listening ? t('snmp.settings.listening', { port: Number(s.trap_port) || 10162 }) : t('snmp.settings.not_listening');
        return `
            <form class="glass-panel snmp-form" data-on-submit="Omnia.snmp.saveSettings" data-prevent="1" autocomplete="off">
                ${envNote(s)}
                <h3>${esc(t('snmp.settings.poll_title'))}</h3>
                <label class="snmp-check"><input type="checkbox" id="snmp-set-poll_enabled" ${disabled}> ${esc(t('snmp.settings.poll_enabled'))}</label>
                <label><span>${esc(t('snmp.settings.poll_interval', { min: Number(s.poll_interval_min) || 60, max: Number(s.poll_interval_max) || 3600 }))}</span>
                    <input type="number" id="snmp-set-poll_interval" min="${Number(s.poll_interval_min) || 60}" max="${Number(s.poll_interval_max) || 3600}" ${disabled}></label>
                <h3>${esc(t('snmp.settings.trap_title'))}</h3>
                <p class="snmp-muted">${esc(t('snmp.settings.trap_help', { port: Number(s.trap_port) || 10162 }))}</p>
                <label class="snmp-check"><input type="checkbox" id="snmp-set-trap_enabled" ${disabled}> ${esc(t('snmp.settings.trap_enabled'))}</label>
                <p class="snmp-muted">${esc(listening)}</p>
                <label><span>${esc(t('snmp.settings.trap_allow'))}</span>
                    <textarea id="snmp-set-trap_allow" rows="4" spellcheck="false" ${disabled}></textarea></label>
                <label><span>${esc(t('snmp.settings.trap_community'))}</span>
                    <input type="text" class="omnia-secret" autocomplete="off" spellcheck="false" id="snmp-set-trap_community" maxlength="64" ${disabled}>
                    ${s.trap_community && s.trap_community.set ? `<small class="snmp-muted">${esc(t('snmp.form.secret_kept'))}</small>` : ''}</label>
                <label class="snmp-check"><input type="checkbox" id="snmp-set-clear_community" ${disabled}> ${esc(t('snmp.settings.clear_community'))}</label>
                <h3>${esc(t('snmp.settings.stats_title'))}</h3>
                ${statsHtml(s)}
                ${admin ? `<div class="snmp-actions"><button type="submit" class="btn primary" id="snmp-set-save">${esc(t('snmp.form.save'))}</button></div>` : ''}
            </form>`;
    }

    function fillSettings(slot, s) {
        const get = id => slot.querySelector('#snmp-set-' + id);
        get('poll_enabled').checked = !!s.poll_enabled;
        get('poll_interval').value = Number(s.poll_interval) || 300;
        get('trap_enabled').checked = !!s.trap_enabled;
        get('trap_allow').value = (Array.isArray(s.trap_allow) ? s.trap_allow : []).join('\n');
    }

    async function renderSettings(slot, seq) {
        try {
            const s = await Omnia.api.get('/api/snmp/settings');
            if (stale(seq, slot)) return;
            panel.settings = s;
            slot.innerHTML = settingsHtml(s);
            fillSettings(slot, s);
        } catch (e) {
            if (!stale(seq, slot)) slot.innerHTML = `<p class="snmp-error" role="alert">${esc(t('snmp.load_error'))}</p>`;
        }
    }

    Omnia.snmp.saveSettings = async function() {
        const slot = document.getElementById('snmp-panel-slot');
        if (!slot || panel.saving || !Omnia.snmp.isAdmin()) return;
        const get = id => slot.querySelector('#snmp-set-' + id);
        const body = {
            poll_enabled: get('poll_enabled').checked,
            poll_interval: Number(get('poll_interval').value) || 300,
            trap_enabled: get('trap_enabled').checked,
            trap_allow: get('trap_allow').value.split(/[\s,]+/).map(x => x.trim()).filter(Boolean)
        };
        const community = get('trap_community').value;
        if (get('clear_community').checked) body.trap_community = '';
        else if (community) body.trap_community = community;
        panel.saving = true;
        try {
            const s = await Omnia.api.put('/api/snmp/settings', body);
            Omnia.snmp.toast(t('snmp.settings.saved'), 'success');
            if (slot.isConnected) {
                slot.innerHTML = settingsHtml(s);
                fillSettings(slot, s);
            }
        } catch (err) {
            Omnia.snmp.toast(Omnia.snmp.errorText(err), 'error');
        }
        panel.saving = false;
    };

    Omnia.snmp.renderPanel = function(tab, slot) {
        panel.seq += 1;
        const seq = panel.seq;
        if (tab === 'traps') renderTraps(slot, seq);
        else if (tab === 'mac') renderMac(slot, seq);
        else if (tab === 'settings') renderSettings(slot, seq);
    };
})();
