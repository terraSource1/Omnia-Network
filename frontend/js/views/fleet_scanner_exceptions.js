// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - LAN Scanner Whitelist & Exceptions Management
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    let allExceptionSelectDevices = null;
    // the exception the open form changes (null: the form adds a new one)
    let editingExceptionId = null;

    window.promptAddManualException = function(ip = '', mac = '', hostname = '') {
        window.promptAddException(ip, mac, hostname);
    };

    window.promptAddException = async function(ip = '', mac = '', hostname = '', reason = null, exceptionId = null) {
        editingExceptionId = exceptionId;
        const modalArea = document.getElementById('modal-content-area');
        const defaultMotivo = reason === null ? t('scanner.assets.permesso_root_software_audit') : String(reason);
        // the preset reasons are stored in the user's language, like a reason typed by hand
        const preset = key => escapeHTML(t(key));
        const title = exceptionId ? t('scanner.exception_edit.title') : t('scanner.exceptions.administrator_gerat_autorisieren_ausnahme');
        modalArea.innerHTML = `
            <div class="us-bb-1px-solid-ln-slate-300 us-pb-8px us-mb-14px">
                <div class="us-d-flex us-jc-space-between us-ai-center">
                    <h2 class="us-m-0 us-fs-1_25rem us-c-fg-slate-900">${escapeHTML(title)}</h2>
                    <span class="tech-badge success us-fs-0_72rem us-p-2px-8px us-r-999px">${t('scanner.exceptions.software_root_whitelist')}</span>
                </div>
                <p class="us-m-4px-0-0-0 us-c-fg-slate-500 us-fs-0_84rem">
                    ${t('scanner.exceptions.wahlen_sie_einen_pc')}
                </p>
            </div>
            <form data-on-submit="submitAddException" data-args='["$event"]'>
                <!-- Sezione Ricerca e Selezione a Tendina -->
                <div class="us-bg-bg-slate-50 us-b-1_5px-solid-ln-slate-200 us-r-8px us-p-12px us-mb-14px">
                    <label class="us-d-block us-fw-700 us-mb-6px us-fs-0_82rem us-c-fg-slate-800">
                        🔍 ${t('scanner.exceptions.schnell_auswahl_aus_netzwerk')}
                    </label>
                    <div class="us-d-flex us-gap-8px us-mb-6px">
                        <input type="text" id="exc-filter-search" placeholder="${t('scanner.exceptions.filter_nach_name_ip')}" class="us-f-1 us-p-6px-10px us-fs-0_82rem us-b-1px-solid-ln-slate-300 us-r-6px" data-on-input="filterExceptionDeviceList" data-args='["$value"]'>
                    </div>
                    <select id="exc-device-selector" class="us-w-100pc us-p-8px-10px us-fs-0_84rem us-b-1_5px-solid-ln-sky-600 us-r-6px us-bg-bg-white us-c-fg-slate-900 us-fw-600" data-on-change="onExceptionDeviceSelected" data-args='["$value"]'>
                        <option value="">-- ${t('scanner.exceptions.lade_gerate_aus_dem')} --</option>
                    </select>
                    <div class="us-fs-0_73rem us-c-fg-slate-500 us-mt-5px">
                        💡 ${t('scanner.exceptions.tipp_wenn_sie_oben')}
                    </div>
                </div>

                <div class="us-d-grid us-gtc-1fr-1fr us-gap-10px us-mb-10px">
                    <div>
                        <label class="us-d-block us-fw-600 us-mb-4px us-fs-0_82rem">${t('scanner.exceptions.ip_address_lan')}</label>
                        <input type="text" id="exc-ip" class="search-input us-w-100pc us-p-7px-10px us-fs-0_84rem" value="${escapeHTML(ip)}" placeholder="${t('scanner.exceptions.example_ip')}">
                    </div>
                    <div>
                        <label class="us-d-block us-fw-600 us-mb-4px us-fs-0_82rem">${t('scanner.exceptions.mac_address')}</label>
                        <input type="text" id="exc-mac" class="search-input us-w-100pc us-p-7px-10px us-fs-0_84rem" value="${escapeHTML(mac)}" placeholder="${t('scanner.exceptions.example_mac')}">
                    </div>
                </div>
                <div class="us-mb-10px">
                    <label class="us-d-block us-fw-600 us-mb-4px us-fs-0_82rem">${t('scanner.exceptions.hostname_device_name')}</label>
                    <input type="text" id="exc-host" class="search-input us-w-100pc us-p-7px-10px us-fs-0_84rem" value="${escapeHTML(hostname)}" placeholder="${t('scanner.exceptions.example_hostname')}">
                </div>
                <div class="us-mb-14px">
                    <label class="us-d-block us-fw-600 us-mb-4px us-fs-0_82rem">${t('scanner.exceptions.autorisierungsgrund_vorlage')}</label>
                    <select id="exc-motivo-preset" class="us-w-100pc us-p-7px-10px us-fs-0_82rem us-mb-6px us-b-1px-solid-ln-slate-300 us-r-6px" data-on-change="onExceptionReasonPreset" data-args='["$value"]'>
                        <option value="${preset('scanner.assets.permesso_root_software_audit')}" ${reason === null ? 'selected' : ''}>🛡️ ${t('scanner.assets.permesso_root_software_audit')}</option>
                        <option value="${preset('scanner.exceptions.reason_monitoring_probe')}">📊 ${t('scanner.exceptions.reason_monitoring_probe')}</option>
                        <option value="${preset('scanner.exceptions.reason_pentest')}">🔍 ${t('scanner.exceptions.reason_pentest')}</option>
                        <option value="${preset('scanner.exceptions.reason_technician_laptop')}">💻 ${t('scanner.exceptions.reason_technician_laptop')}</option>
                        <option value="${preset('scanner.exceptions.reason_backup_server')}">💾 ${t('scanner.exceptions.reason_backup_server')}</option>
                        <option value="" ${reason === null ? '' : 'selected'}>✏️ ${t('scanner.exceptions.reason_other')}</option>
                    </select>
                    <input type="text" id="exc-motivo" class="search-input us-w-100pc us-p-7px-10px us-fs-0_84rem" value="${escapeHTML(defaultMotivo)}" placeholder="${t('scanner.exceptions.reason_placeholder')}">
                </div>
                <div class="us-d-flex us-jc-flex-end us-gap-8px">
                    <button type="button" class="panel-btn" data-on-click="hideModalOverlay">${t('scanner.exceptions.abbrechen')}</button>
                    <button type="submit" class="btn btn-primary btn-sm">${t('scanner.exceptions.gerat_autorisieren_speichern')}</button>
                </div>
            </form>
        `;
        document.getElementById('modal-overlay').style.display = 'flex';

        setTimeout(() => {
            loadExceptionDeviceDropdown(ip, mac);
        }, 50);
    };

    async function loadExceptionDeviceDropdown(selectedIp, selectedMac) {
        const selectEl = document.getElementById('exc-device-selector');
        if (!selectEl) return;

        let allDevices = [];

        try {
            const [invRes, unregRes] = await Promise.all([
                Omnia.api.get('/api/it-assets/devices', { withStatus: true }),
                Omnia.api.get('/api/it-assets/unregistered-devices', { withStatus: true })
            ]);

            if (invRes.ok) {
                const invData = invRes.data;
                const assets = Array.isArray(invData) ? invData : (invData.devices || invData.assets || []);
                assets.forEach(a => {
                    allDevices.push({
                        source: 'inventory',
                        name: a.Nome || a.Modello || 'Asset',
                        ip: (a.IP_Address || '').trim(),
                        mac: (a.MAC_Address || '').trim(),
                        brand: a.Marca || '',
                        type: a.Tipo || 'Asset',
                        label: `${t('scanner.exceptions.source_inventory')} ${a.Nome || t('scanner.exceptions.unnamed')} - ${a.IP_Address || t('scanner.exceptions.no_ip')} (${a.MAC_Address || t('scanner.exceptions.no_mac')})`
                    });
                });
            }

            if (unregRes.ok) {
                const unregData = unregRes.data;
                const unregs = unregData.devices || [];
                unregs.forEach(u => {
                    allDevices.push({
                        source: 'unregistered',
                        name: u.hostname || u.vendor || t('fleet.monitor.lan_device'),
                        ip: (u.ip || '').trim(),
                        mac: (u.mac || '').trim(),
                        brand: u.vendor || '',
                        type: t('scanner.exceptions.type_detected'),
                        label: `${t('scanner.exceptions.source_scan')} ${u.hostname || u.vendor || t('fleet.monitor.lan_device')} - ${u.ip} (${u.mac})`
                    });
                });
            }

            allExceptionSelectDevices = allDevices;
            renderExceptionDeviceOptions(allDevices, selectedIp, selectedMac);

        } catch (e) {
            selectEl.innerHTML = `<option value="">-- ${t('scanner.exceptions.fehler_beim_laden_der')} --</option>`;
        }
    };

    function renderExceptionDeviceOptions(devices, selectedIp, selectedMac) {
        const selectEl = document.getElementById('exc-device-selector');
        if (!selectEl) return;

        let html = `<option value="">-- ${t('scanner.exceptions.bitte_gerat_aus_liste')} --</option>`;

        const cleanSelIp = (selectedIp || '').trim();
        const cleanSelMac = (selectedMac || '').toUpperCase().trim();

        devices.forEach((d, idx) => {
            const isMatch = (cleanSelIp && d.ip === cleanSelIp) || (cleanSelMac && d.mac.toUpperCase() === cleanSelMac);
            const selAttr = isMatch ? ' selected' : '';
            html += `<option value="${idx}"${selAttr}>${escapeHTML(d.label)}</option>`;
        });

        selectEl.innerHTML = html;

        if (cleanSelIp || cleanSelMac) {
            const matchIdx = devices.findIndex(d => (cleanSelIp && d.ip === cleanSelIp) || (cleanSelMac && d.mac.toUpperCase() === cleanSelMac));
            if (matchIdx !== -1) {
                selectEl.value = String(matchIdx);
            }
        }
    };

    window.filterExceptionDeviceList = function(query) {
        if (!allExceptionSelectDevices) return;
        const q = (query || '').toLowerCase().trim();
        if (!q) {
            renderExceptionDeviceOptions(allExceptionSelectDevices);
            return;
        }

        const filtered = allExceptionSelectDevices.filter(d => {
            return (d.name && d.name.toLowerCase().includes(q)) ||
                   (d.ip && d.ip.includes(q)) ||
                   (d.mac && d.mac.toLowerCase().includes(q)) ||
                   (d.brand && d.brand.toLowerCase().includes(q)) ||
                   (d.type && d.type.toLowerCase().includes(q));
        });

        renderExceptionDeviceOptions(filtered);
    };

    window.onExceptionDeviceSelected = function(indexStr) {
        if (indexStr === "" || indexStr === null) return;
        const list = allExceptionSelectDevices || [];
        const idx = parseInt(indexStr, 10);
        if (isNaN(idx) || !list[idx]) return;

        const d = list[idx];
        const ipInput = document.getElementById('exc-ip');
        const macInput = document.getElementById('exc-mac');
        const hostInput = document.getElementById('exc-host');

        if (ipInput && d.ip) ipInput.value = d.ip;
        if (macInput && d.mac) macInput.value = d.mac;
        if (hostInput && d.name) hostInput.value = d.name;
    };

    window.onExceptionReasonPreset = function(val) {
        const motivoInput = document.getElementById('exc-motivo');
        if (!motivoInput) return;
        if (!val) {
            motivoInput.value = '';
            motivoInput.focus();
        } else {
            motivoInput.value = val;
        }
    };

    window.submitAddException = async function(e) {
        e.preventDefault();
        const ip = (document.getElementById('exc-ip').value || '').trim();
        const mac = (document.getElementById('exc-mac').value || '').trim();
        const host = (document.getElementById('exc-host').value || '').trim();
        const motivo = (document.getElementById('exc-motivo').value || '').trim();

        if (!ip && !mac) {
            window.showAlertDialog({ message: t('scanner.exceptions.bitte_geben_sie_mindestens'), variant: 'warning' });
            return;
        }

        const payload = {
            IP_Address: ip || null,
            MAC_Address: mac || null,
            Hostname: host || null,
            Motivo: motivo || t('scanner.assets.permesso_root_software_audit')
        };

        try {
            const res = editingExceptionId
                ? await Omnia.api.put(`/api/it-assets/exceptions/${encodeURIComponent(editingExceptionId)}`, payload, { withStatus: true })
                : await Omnia.api.post('/api/it-assets/exceptions', payload, { withStatus: true });
            const result = res.data || {};
            if (res.ok && result.status === 'success') {
                editingExceptionId = null;
                document.getElementById('modal-overlay').style.display = 'none';
                if (typeof renderScannerLANView === 'function') {
                    renderScannerLANView();
                }
            } else if (res.status !== 403) {
                // 403 is explained once by api_client.js
                window.showAlertDialog({ message: result.detail || t('scanner.exceptions.fehler_beim_hinzufugen_der'), variant: 'error' });
            }
        } catch (err) {
            window.showAlertDialog({ message: t('scanner.exceptions.error', { error: err.message }), variant: 'error' });
        }
    };

    window.removeException = async function(id) {
        const confirmed = await window.showConfirmDialog({
            title: t('it.assets.exception.remove_title'),
            message: t('scanner.exceptions.remove_confirm'),
            confirmText: t('remove'),
            cancelText: t('cancel')
        });
        if (!confirmed) return;
        try {
            await Omnia.api.delete(`/api/it-assets/exceptions/${id}`, undefined, { withStatus: true });
            renderScannerLANView();
        } catch (e) {
            window.showAlertDialog({ message: t('scanner.exceptions.error', { error: e.message }), variant: 'error' });
        }
    };

    // --- one step from a scan row, change and remove (session 20x) ---------------------------

    function exceptionsOnScreen() {
        return (Omnia.fleet && Array.isArray(Omnia.fleet.lastExceptions)) ? Omnia.fleet.lastExceptions : [];
    }

    // a scan row's MAC, '' when the scanner could not read it
    function realMac(mac) {
        const value = String(mac || '').trim();
        return /^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$/.test(value) ? value : '';
    }

    // The exception that covers a scan row (by MAC first, then by IP), or null.
    function exceptionFor(ip, mac) {
        const m = realMac(mac).toUpperCase();
        const list = exceptionsOnScreen();
        return list.find(ex => m && String(ex.MAC_Address || '').toUpperCase() === m)
            || list.find(ex => ip && String(ex.IP_Address || '') === String(ip)) || null;
    }

    // "Exception" on a scan row: one confirmation, then the device is on the list (no form to fill).
    async function addExceptionFromRow(ip = '', mac = '', hostname = '') {
        const name = String(hostname || '').trim();
        const shown = [name, ip, realMac(mac)].filter(Boolean).join(' · ');
        const confirmed = await window.showConfirmDialog({
            title: t('scanner.quick_exception.title'),
            message: t('scanner.quick_exception.confirm', { device: shown }),
            confirmText: t('scanner.quick_exception.button'),
            cancelText: t('cancel'),
            variant: 'warning',
            icon: '🛡️'
        });
        if (!confirmed) return;
        const payload = { IP_Address: ip || null, MAC_Address: realMac(mac) || null, Hostname: name || null, Motivo: t('scanner.quick_exception.reason') };
        try {
            const res = await Omnia.api.post('/api/it-assets/exceptions', payload, { withStatus: true });
            if (!res.ok || !res.data || res.data.status !== 'success') {
                if (res.status !== 403) window.showAlertDialog({ message: (res.data && res.data.detail) || t('scanner.exceptions.fehler_beim_hinzufugen_der'), variant: 'error' });
                return;
            }
            if (typeof window.showToast === 'function') window.showToast(t('scanner.quick_exception.added'), 'success', 4500);
            renderScannerLANView();
        } catch (e) {
            window.showAlertDialog({ message: t('scanner.exceptions.error', { error: e.message }), variant: 'error' });
        }
    }

    // "Remove exception" on an excluded scan row: the list entry of that device, by id when known.
    function removeExceptionForRow(ip = '', mac = '') {
        const found = exceptionFor(ip, mac);
        const key = found ? found.ID : (realMac(mac) || ip);
        if (key === undefined || key === null || key === '') return undefined;
        return window.removeException(encodeURIComponent(String(key)));
    }

    // "Edit" in the exception list: the same form, filled with the entry, saved with PUT.
    function editException(id) {
        const found = exceptionsOnScreen().find(ex => Number(ex.ID) === Number(id));
        if (!found) return;
        window.promptAddException(found.IP_Address || '', found.MAC_Address || '', found.Hostname || '', found.Motivo || '', Number(found.ID));
    }

    Omnia.fleet = Omnia.fleet || {};
    Omnia.fleet.exceptions = { addFromRow: addExceptionFromRow, removeForRow: removeExceptionForRow, edit: editException };
})(window);
