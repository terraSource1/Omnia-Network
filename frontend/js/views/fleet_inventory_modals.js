// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Fleet Inventory Modals Subsystem
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

Omnia.fleet = Omnia.fleet || {};

/** The device types of the edit window: [stored value, icon, text key]. */
const EDIT_DEVICE_TYPES = [
    ['Terminale Rugged', '📟', 'fleet.inventory.edit.type_rugged'],
    ['Terminale Fisso', '🖥️', 'fleet.inventory.edit.type_fixed'],
    ['PC Fisso', '🖥️', 'fleet.inventory.edit.type_office_pc'],
    ['PC Industriale', '⚙️', 'fleet.inventory.edit.type_industrial_pc'],
    ['Smartphone', '📱', 'fleet.inventory.edit.type_mobile'],
    ['Stampante', '🖨️', 'hardware_type.stampante'],
    ['Stampante Multifunzione', '🖨️', 'hardware_type.stampante_multifunzione'],
    ['Stampante Etichette', '🏷️', 'fleet.inventory.edit.type_label_printer'],
    ['Stampante Mobile', '🖨️', 'hardware_type.stampante_mobile'],
    ['Stampante Ufficio', '🖨️', 'fleet.inventory.edit.type_office_printer'],
    ['Access Point', '📡', 'fleet.inventory.edit.type_access_point']
];

/**
 * The <option>s of the type select. The stored type is selected as it is: a type outside the list
 * stays as its own selected option, so saving without touching the select never clears or
 * changes it.
 */
Omnia.fleet.editTypeOptions = function(currentTipo) {
    const current = String(currentTipo ?? '');
    const known = EDIT_DEVICE_TYPES.some(([value]) => value === current);
    const shown = typeof window.locDeviceType === 'function' ? window.locDeviceType(current) : current;
    const kept = current && !known
        ? `<option value="${escapeHTML(current)}" selected>${escapeHTML(shown)} (${t('fleet.inventory.edit.current')})</option>`
        : '';
    const options = EDIT_DEVICE_TYPES.map(([value, icon, key]) =>
        `<option value="${escapeHTML(value)}" ${value === current ? 'selected' : ''}>${escapeHTML(icon)} ${t(key)}</option>`);
    return `<option value="" ${current ? '' : 'selected'}>—</option>${kept}${options.join('')}`;
};

/**
 * Apre la finestra modale per modificare e spostare l'hardware.
 * Carica dinamicamente tutte le aree create dall'utente (Settori_Aziendali e Dipartimenti)
 * per consentire selezione pulita e spostamento rapido con un clic.
 */
window.openEditHardwareModal = async function(mac) {
    let dev = (window.__inventoryAssets || []).find(d => d.MAC_Address === mac);
    if (!dev) {
        try {
            const res = await Omnia.api.get('/api/it-assets/devices', { withStatus: true });
            if (res.ok) {
                const data = res.data;
                window.__inventoryAssets = data.devices || [];
                dev = window.__inventoryAssets.find(d => d.MAC_Address === mac);
            }
        } catch (e) {
            console.debug('Failed to fetch devices:', e);
        }
    }
    if (!dev) {
        if (window.showToast) window.showToast(t('fleet.inventory.edit.not_found', { mac: mac }), 'error');
        return;
    }

    const currentReparto = (dev.Reparto || '').trim();
    const currentTipo = dev.Tipo_Dispositivo || '';

    // Caricamento dinamico delle aree aziendali (Settori_Aziendali e Dipartimenti)
    let sectors = [];
    let departments = [];
    try {
        const [secRes, depRes] = await Promise.allSettled([
            Omnia.api.get('/api/fleet/sectors', { orNull: true }),
            Omnia.api.get('/api/departments', { orNull: true })
        ]);
        if (secRes.status === 'fulfilled' && secRes.value && Array.isArray(secRes.value.sectors)) {
            sectors = secRes.value.sectors;
        }
        if (depRes.status === 'fulfilled' && Array.isArray(depRes.value)) {
            departments = depRes.value;
        }
    } catch (e) {
        console.debug('Failed to load sectors/departments:', e);
    }

    // Se non ci sono settori nel DB, non forziamo alcun fallback demo

    // Deduplica e catalogazione aree per la select
    const knownSectorNames = new Set(sectors.map(s => s.Nome.toLowerCase().trim()));
    const knownDeptNames = new Set(departments.map(d => d.toLowerCase().trim()));
    const existingAssetDepts = Array.from(new Set(
        (window.__inventoryAssets || [])
            .map(a => (a.Reparto || '').trim())
            .filter(r => r && !knownSectorNames.has(r.toLowerCase()) && !knownDeptNames.has(r.toLowerCase()))
    ));

    const isCurrentKnown = knownSectorNames.has(currentReparto.toLowerCase()) ||
                           knownDeptNames.has(currentReparto.toLowerCase()) ||
                           existingAssetDepts.some(d => d.toLowerCase() === currentReparto.toLowerCase());

    // Opzioni Aree & Corsie Aziendali (Settori_Aziendali)
    const sectorOpts = sectors.map(s => {
        const isSel = s.Nome.toLowerCase().trim() === currentReparto.toLowerCase();
        return `<option value="${escapeHTML(s.Nome)}" ${isSel ? 'selected' : ''}>${escapeHTML(s.Icona || '📍')} ${escapeHTML(s.Nome)}${s.Codice ? ` (${escapeHTML(s.Codice)})` : ''}</option>`;
    }).join('');

    // Opzioni Dipartimenti
    const deptOpts = departments
        .filter(d => !knownSectorNames.has(d.toLowerCase().trim()))
        .map(d => {
            const isSel = d.toLowerCase().trim() === currentReparto.toLowerCase();
            return `<option value="${escapeHTML(d)}" ${isSel ? 'selected' : ''}>🏢 ${escapeHTML(d)}</option>`;
        }).join('');

    // Opzioni altre zone storiche dagli apparati
    const extraOpts = existingAssetDepts.map(r => {
        const isSel = r.toLowerCase().trim() === currentReparto.toLowerCase();
        return `<option value="${escapeHTML(r)}" ${isSel ? 'selected' : ''}>📍 ${escapeHTML(r)}</option>`;
    }).join('');

    // Lista per pill di spostamento rapido (1-Klick) basata sulle aree create
    const quickAreas = [];
    sectors.forEach(s => quickAreas.push({ name: s.Nome, icon: s.Icona || '📍' }));
    departments.forEach(d => {
        if (!quickAreas.some(qa => qa.name.toLowerCase() === d.toLowerCase())) {
            quickAreas.push({ name: d, icon: '🏢' });
        }
    });
    existingAssetDepts.forEach(r => {
        if (!quickAreas.some(qa => qa.name.toLowerCase() === r.toLowerCase())) {
            quickAreas.push({ name: r, icon: '📍' });
        }
    });

    const quickPillsHtml = quickAreas.map(a => {
        const isCurrent = a.name.toLowerCase().trim() === currentReparto.toLowerCase();
        return `
            <button type="button" class="btn btn-sm quick-reparto-pill" data-area="${escapeHTML(a.name)}" aria-pressed="${isCurrent ? 'true' : 'false'}"
                    data-on-click="selectQuickArea" data-args="${escapeHTML(JSON.stringify([String((a.name) ?? '')]))}">
                ${escapeHTML(a.icon)} ${escapeHTML(a.name)}
            </button>
        `;
    }).join('');

    const modalArea = document.getElementById('modal-content-area');
    modalArea.style.maxWidth = '640px';
    modalArea.style.width = '95%';

    modalArea.innerHTML = `
        <div class="us-d-flex us-jc-space-between us-ai-flex-start us-bb-1px-solid-ln-slate-300 us-pb-10px us-mb-14px">
            <div>
                <h2 class="us-m-0 us-fs-1_22rem us-c-fg-slate-900 us-d-flex us-ai-center us-gap-8px">
                    <span>✏️</span> ${t('fleet.inventory.edit.title')}
                </h2>
                <p class="us-m-3px-0-0-0 us-c-fg-slate-500 us-fs-0_82rem">
                    ${t('fleet.inventory.edit.subtitle')}
                </p>
            </div>
            <button class="btn btn-ghost btn-icon" type="button" data-on-click="closeModal" title="${t('fleet.inventory.edit.close')}">✕</button>
        </div>

        <form id="edit-hw-form" data-on-submit="saveEditedHardware"data-args="${escapeHTML(JSON.stringify(['$event', String((mac) ?? '')]))}">
            <div class="us-d-grid us-gtc-1fr-1fr us-gap-12px us-mb-14px">
                <div class="us-grid-column-1-1">
                    <label class="us-d-block us-fw-700 us-mb-4px us-fs-0_82rem us-c-fg-slate-800">
                        ${t('fleet.inventory.edit.name_label')}
                    </label>
                    <input type="text" id="edit-nome" class="panel-search-input us-w-100pc us-fw-600" value="${escapeHTML(dev.Nome)}" required>
                </div>

                <div>
                    <label class="us-d-block us-fw-700 us-mb-4px us-fs-0_82rem us-c-fg-slate-800">
                        ${t('fleet.inventory.edit.type_label')}
                    </label>
                    <select id="edit-tipo" class="panel-select us-w-100pc">
                        ${Omnia.fleet.editTypeOptions(currentTipo)}
                    </select>
                </div>

                <div>
                    <label class="us-d-block us-fw-700 us-mb-4px us-fs-0_82rem us-c-fg-slate-800">
                        📍 ${t('fleet.inventory.edit.department_label')}
                    </label>
                    <select id="edit-reparto" class="panel-select us-w-100pc us-fw-600" data-on-change="onRepartoSelectChange" data-args='["$el"]' required>
                        ${(!isCurrentKnown && currentReparto) ? `<option value="${escapeHTML(currentReparto)}" selected>📍 ${escapeHTML(currentReparto)} (${t('fleet.inventory.edit.current')})</option>` : ''}
                        ${sectorOpts ? `<optgroup label="🚜 ${t('fleet.inventory.edit.group_sectors')}">${sectorOpts}</optgroup>` : ''}
                        ${deptOpts ? `<optgroup label="🏢 ${t('fleet.inventory.edit.group_departments')}">${deptOpts}</optgroup>` : ''}
                        ${extraOpts ? `<optgroup label="📍 ${t('fleet.inventory.edit.group_other')}">${extraOpts}</optgroup>` : ''}
                        <option value="__custom__">➕ ${t('fleet.inventory.edit.custom_department')}</option>
                    </select>
                    <div id="custom-reparto-container" class="us-d-none us-mt-6px">
                        <input type="text" id="edit-reparto-custom" class="panel-search-input us-w-100pc us-fs-0_82rem" placeholder="${t('fleet.inventory.edit.custom_department_placeholder')}">
                    </div>
                </div>

                <!-- Quick area choice (pills from the areas really created) -->
                <div class="us-grid-column-1-1 us-bg-bg-slate-50 us-b-1px-solid-ln-slate-200 us-r-8px us-p-10px">
                    <div class="us-fs-0_75rem us-fw-700 us-c-fg-slate-600 us-mb-8px us-tt-uppercase us-d-flex us-ai-center us-gap-6px">
                        <span>⚡</span> ${t('fleet.inventory.edit.quick_move_label')}
                    </div>
                    <div id="quick-pills-wrapper" class="us-d-flex us-gap-6px us-fwr-wrap">
                        ${quickPillsHtml}
                    </div>
                </div>

                <div>
                    <div class="us-d-flex us-jc-space-between us-ai-center us-mb-4px">
                        <label class="us-fw-700 us-fs-0_82rem us-c-fg-slate-800">
                            ${t('fleet.inventory.edit.ip_label')}
                        </label>
                        <button type="button" class="btn btn-sm" data-on-click="openEditHardwareSecurityCheck" title="${t('fleet.inventory.edit.security_check_tooltip')}">
                            ${t('fleet.inventory.edit.security_check')}
                        </button>
                    </div>
                    <input type="text" id="edit-ip" class="panel-search-input us-w-100pc us-ff-font-mono" value="${escapeHTML(dev.IP_Address || '')}" required>
                </div>

                <div>
                    <label class="us-d-block us-fw-700 us-mb-4px us-fs-0_82rem us-c-fg-slate-500">
                        ${t('fleet.inventory.edit.mac_label')}
                    </label>
                    <input type="text" class="panel-search-input us-w-100pc us-bg-bg-slate-100 us-c-fg-slate-500 us-ff-font-mono" value="${escapeHTML(mac)}" readonly>
                </div>

                <!-- Assigned network printer -->
                <div class="us-grid-column-1-1 us-bg-bg-slate-50 us-b-1_5px-dashed-ln-slate-300 us-r-8px us-p-10px">
                    <div class="us-fs-0_76rem us-fw-700 us-c-fg-slate-900 us-mb-8px us-d-flex us-ai-center us-gap-6px">
                        <span>🖨️</span> ${t('fleet.inventory.edit.printer_section')}
                    </div>
                    <div class="us-d-grid us-gtc-1fr-1fr us-gap-8px">
                        <div>
                            <label class="us-d-block us-fs-0_74rem us-fw-600 us-c-fg-slate-600 us-mb-3px">
                                ${t('fleet.inventory.edit.printer_name_label')}
                            </label>
                            <input type="text" id="edit-printer-name" class="panel-search-input us-w-100pc us-fs-0_8rem" value="${escapeHTML(dev.Stampante_Associata || '')}" placeholder="${t('fleet.inventory.edit.printer_name_placeholder')}">
                        </div>
                        <div>
                            <label class="us-d-block us-fs-0_74rem us-fw-600 us-c-fg-slate-600 us-mb-3px">
                                ${t('fleet.inventory.edit.printer_ip_label')}
                            </label>
                            <input type="text" id="edit-printer-ip" class="panel-search-input us-w-100pc us-fs-0_8rem us-ff-font-mono" value="${escapeHTML(dev.Stampante_IP || '')}" placeholder="${t('fleet.inventory.edit.printer_ip_placeholder')}">
                        </div>
                    </div>
                </div>
            </div>

            <div class="us-d-flex us-jc-flex-end us-gap-8px us-bt-1px-solid-ln-slate-200 us-pt-12px">
                <button type="button" class="panel-btn" data-on-click="closeModal">${t('fleet.inventory.edit.cancel')}</button>
                <button type="submit" class="btn btn-primary btn-sm">${t('fleet.inventory.edit.save')}</button>
            </div>
        </form>
    `;
    const overlay = document.getElementById('modal-overlay');
    if (overlay) overlay.style.display = 'flex';
    // the "Details" / "Maintenance" tabs of the device (views/inventory_device_maintenance.js)
    if (Omnia.inventory && Omnia.inventory.deviceTabs) Omnia.inventory.deviceTabs.attach(dev);
};

/**
 * Seleziona un'area rapidamente con 1 clic aggiornando il menu e lo stile della pill
 */
window.selectQuickArea = function(areaName) {
    const sel = document.getElementById('edit-reparto');
    if (!sel) return;

    let found = false;
    for (let i = 0; i < sel.options.length; i++) {
        if (sel.options[i].value.toLowerCase().trim() === areaName.toLowerCase().trim()) {
            sel.selectedIndex = i;
            found = true;
            break;
        }
    }
    if (!found) {
        const opt = document.createElement('option');
        opt.value = areaName;
        opt.textContent = '📍 ' + areaName;
        sel.appendChild(opt);
        sel.value = areaName;
    }

    const customCont = document.getElementById('custom-reparto-container');
    if (customCont) customCont.style.display = 'none';

    // Aggiorna stile visivo delle pill
    document.querySelectorAll('.quick-reparto-pill').forEach(btn => {
        const btnArea = btn.getAttribute('data-area') || '';
        btn.setAttribute('aria-pressed', btnArea.toLowerCase().trim() === areaName.toLowerCase().trim() ? 'true' : 'false');
    });
};

// Security check button (data-on-click): reads the IP field when clicked
window.openEditHardwareSecurityCheck = function() {
    if (typeof window.openLocalSecurityModal === 'function') window.openLocalSecurityModal(document.getElementById('edit-ip').value);
};

/**
 * Gestisce il cambio di valore nel menu a tendina reparto
 */
window.onRepartoSelectChange = function(sel) {
    const customCont = document.getElementById('custom-reparto-container');
    if (sel.value === '__custom__') {
        if (customCont) {
            customCont.style.display = 'block';
            document.getElementById('edit-reparto-custom')?.focus();
        }
    } else {
        if (customCont) customCont.style.display = 'none';
    }

    // Sincronizza lo stato evidenziato delle pill rapide
    document.querySelectorAll('.quick-reparto-pill').forEach(btn => {
        const btnArea = btn.getAttribute('data-area') || '';
        btn.setAttribute('aria-pressed', btnArea.toLowerCase().trim() === sel.value.toLowerCase().trim() ? 'true' : 'false');
    });
};

/**
 * Salva le modifiche all'hardware e il cambio reparto/area con validazione preventiva
 */
window.saveEditedHardware = async function(e, mac) {
    e.preventDefault();

    const nome = (document.getElementById('edit-nome')?.value || '').trim();
    const tipo = (document.getElementById('edit-tipo')?.value || '').trim();
    const selReparto = document.getElementById('edit-reparto');
    let reparto = selReparto ? selReparto.value.trim() : '';

    if (reparto === '__custom__') {
        reparto = (document.getElementById('edit-reparto-custom')?.value || '').trim();
    }

    const ip = (document.getElementById('edit-ip')?.value || '').trim();
    const printerName = (document.getElementById('edit-printer-name')?.value || '').trim();
    const printerIp = (document.getElementById('edit-printer-ip')?.value || '').trim();

    if (!nome) {
        if (window.showToast) window.showToast(t('fleet.inventory.edit.name_required'), 'error');
        return;
    }
    if (!reparto) {
        if (window.showToast) window.showToast(t('fleet.inventory.edit.department_required'), 'error');
        return;
    }

    // Validazione IPv4 per IP primario e stampante
    const ipv4Regex = /^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$/;
    if (!ipv4Regex.test(ip)) {
        const msg = t('fleet.inventory.edit.invalid_ip');
        window.showToast(msg, 'error');
        document.getElementById('edit-ip')?.focus();
        return;
    }

    if (printerIp && !ipv4Regex.test(printerIp)) {
        const msg = t('fleet.inventory.edit.invalid_printer_ip');
        window.showToast(msg, 'error');
        document.getElementById('edit-printer-ip')?.focus();
        return;
    }

    const payload = {
        Nome: nome,
        Tipo_Dispositivo: tipo,
        Reparto: reparto,
        IP_Address: ip,
        Stampante_Associata: printerName || null,
        Stampante_IP: printerIp || null,
        Stampante_Porta: 9100
    };

    try {
        const res = await Omnia.api.put(`/api/it-assets/devices/${encodeURIComponent(mac)}`, payload, { withStatus: true });
        const result = res.data;
        if (result.status === 'success') {
            closeModal();
            if (window.OmniaIPContext && typeof window.OmniaIPContext.notifyAssetUpdated === 'function') {
                window.OmniaIPContext.notifyAssetUpdated(payload);
            }

            // Aggiornamento reattivo in memoria
            if (window.__inventoryAssets) {
                const dev = window.__inventoryAssets.find(d => d.MAC_Address === mac);
                if (dev) {
                    dev.Nome = nome;
                    dev.Tipo_Dispositivo = tipo;
                    dev.Reparto = reparto;
                    dev.IP_Address = ip;
                    dev.Stampante_Associata = printerName || null;
                    dev.Stampante_IP = printerIp || null;
                }
            }

            if (typeof renderInventarioHardwareView === 'function') {
                renderInventarioHardwareView();
            }
            if (typeof window.loadFleetSectorsDiagram === 'function') {
                window.loadFleetSectorsDiagram();
            }

            if (window.showToast) {
                window.showToast(t('fleet.inventory.edit.saved'), 'success');
            }
        } else {
            const errMsg = result.detail || t('fleet.inventory.edit.update_error');
            window.showToast(errMsg, 'error');
        }
    } catch (err) {
        const errMsg = t('fleet.inventory.error_detail', { error: err.message });
        window.showToast(errMsg, 'error');
    }
};

/**
 * Elimina l'hardware con dialogo di conferma
 */
window.deleteHardware = async function(mac, name) {
    const confirmed = await window.showConfirmDialog({
        title: t('fleet.inventory.delete.title'),
        message: t('fleet.inventory.delete.message', { name: name, mac: mac }),
        confirmText: t('fleet.inventory.delete.confirm'),
        cancelText: t('fleet.inventory.edit.cancel')
    });
    if (!confirmed) return;
    try {
        const res = await Omnia.api.delete(`/api/it-assets/devices/${encodeURIComponent(mac)}`, undefined, { withStatus: true });
        if (!res.ok) {
            // refused (level, scope) or already gone: say so, never "deleted"
            const key = res.status === 404 ? 'fleet.inventory.delete.not_found' : 'fleet.inventory.delete.failed';
            if (window.showToast) window.showToast(t(key), 'error');
            if (res.status === 404) renderInventarioHardwareView();
            return;
        }
        renderInventarioHardwareView();
        if (window.showToast) {
            window.showToast(t('fleet.inventory.delete.done'), 'success');
        }
    } catch (e) {
        if (window.showToast) window.showToast(t('fleet.inventory.error_detail', { error: e.message }), 'error');
    }
};

// "➕ Nuovo Hardware" of the inventory: the "New hardware" window, typed by hand (empty fields)
window.openCreateHardwareModal = function() {
    return Omnia.hardwareTriage.open({});
};

// the inventory on screen redraws after a device was sorted into it
window.addEventListener('omnia:hardware-assigned', () => {
    if (document.getElementById('inventory-tbody') && typeof window.renderInventarioHardwareView === 'function') {
        window.renderInventarioHardwareView();
    }
});
