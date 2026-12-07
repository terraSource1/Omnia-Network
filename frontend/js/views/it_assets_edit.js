// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - IT Assets: Edit Asset Modal, Printer Socket Test, Save & Delete
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

window.editAssetModal = async function(mac) {
    try {
        const res = await Omnia.api.get(`/api/it-assets/devices?search=${encodeURIComponent(mac)}`, { withStatus: true });
        const data = res.data;
        const dev = (data.devices || []).find(d => d.MAC_Address === mac);
        if (!dev) return;

        const modal = document.getElementById('modal-content-area');
        const overlay = document.getElementById('modal-overlay');
        if (!modal || !overlay) return;

        modal.innerHTML = `
            <div class="us-d-flex us-jc-space-between us-ai-center us-bb-1px-solid-ln-slate-200 us-pb-12px us-mb-16px">
                <h2 class="us-m-0 us-fs-1_3rem us-c-fg-slate-800">${t('it_modal_edit_title')} ${escapeHTML(dev.Nome)}</h2>
                <button class="btn btn-ghost btn-icon" data-on-click="closeModal" aria-label="${t('close')}">✕</button>
            </div>

            <form data-on-submit="saveAssetEdit" data-args="${escapeHTML(JSON.stringify(['$event', dev.MAC_Address]))}" class="us-d-flex us-fd-column us-gap-14px">
                <div class="us-d-grid us-gtc-1fr-1fr us-gap-12px">
                    <div>
                        <label class="us-d-block us-fs-0_85rem us-fw-600 us-c-fg-slate-700 us-mb-4px">${t('it_device_name')}</label>
                        <input type="text" id="edit-asset-nome" value="${escapeHTML(dev.Nome)}" required class="us-w-100pc us-p-8px-10px us-b-1px-solid-ln-slate-300 us-r-6px">
                    </div>

                    <div>
                        <label class="us-d-block us-fs-0_85rem us-fw-700 us-c-fg-sky-600 us-mb-4px">📍 ${t('lane_ap_location')}</label>
                        <select id="edit-asset-ap" class="us-w-100pc us-p-8px-10px us-b-2px-solid-ln-blue-300 us-r-6px us-fw-600">
                            <option value="" ${dev.Ultimo_MAC_AP ? '' : 'selected'}>—</option>
                            ${dev.Ultimo_MAC_AP ? `<option value="${escapeHTML(dev.Ultimo_MAC_AP)}" selected>${escapeHTML(dev.Ultimo_MAC_AP)}</option>` : ''}
                        </select>
                    </div>
                </div>

                <div class="us-d-grid us-gtc-1fr-1fr us-gap-12px">
                    <div>
                        <label class="us-d-block us-fs-0_85rem us-fw-600 us-c-fg-slate-700 us-mb-4px">${t('it_field_maint_status')}</label>
                        <select id="edit-asset-manutenzione" class="us-w-100pc us-p-8px-10px us-b-1px-solid-ln-slate-300 us-r-6px">
                            <option value="Operativo" ${dev.Stato_Manutenzione === 'Operativo' ? 'selected' : ''}>${t('it_maint_op')}</option>
                            <option value="In Manutenzione" ${dev.Stato_Manutenzione === 'In Manutenzione' ? 'selected' : ''}>${t('it_maint_repair')}</option>
                            <option value="Di Scorta" ${dev.Stato_Manutenzione === 'Di Scorta' ? 'selected' : ''}>${t('it_maint_backup')}</option>
                            <option value="Guasto" ${dev.Stato_Manutenzione === 'Guasto' ? 'selected' : ''}>${t('common.db_status.faulty')}</option>
                        </select>
                    </div>

                    <div>
                        <label class="us-d-block us-fs-0_85rem us-fw-600 us-c-fg-slate-700 us-mb-4px">${t('it_conn_status')}</label>
                        <select id="edit-asset-connessione" class="us-w-100pc us-p-8px-10px us-b-1px-solid-ln-slate-300 us-r-6px">
                            <option value="Connesso" ${dev.Stato_Connessione === 'Connesso' ? 'selected' : ''}>${t('it_connected')}</option>
                            <option value="Disconnesso" ${dev.Stato_Connessione === 'Disconnesso' ? 'selected' : ''}>${t('it_disconnected')}</option>
                        </select>
                    </div>
                </div>

                <div class="us-bg-bg-slate-50 us-b-1_5px-dashed-ln-slate-300 us-r-8px us-p-10px-12px">
                    <div class="us-fw-700 us-fs-0_84rem us-c-fg-slate-900 us-mb-6px us-d-flex us-ai-center us-jc-space-between">
                        <span class="us-d-flex us-ai-center us-gap-6px">
                            <span>🖨️</span> ${t('it.assets.paired_printer_edit')}
                        </span>
                        ${dev.Stampante_IP ? `
                            <button type="button" class="btn btn-sm" data-on-click="testPrinterSocket" data-args="${escapeHTML(JSON.stringify([dev.Stampante_IP]))}">
                                ${t('it.assets.printer.test_socket')}
                            </button>
                        ` : ''}
                    </div>
                    <div class="us-d-grid us-gtc-1fr-1fr us-gap-10px">
                        <div>
                            <label class="us-d-block us-fs-0_78rem us-fw-600 us-c-fg-slate-600 us-mb-3px">${t('it.assets.printer.name_label')}</label>
                            <input type="text" id="edit-asset-printer-name" value="${escapeHTML(dev.Stampante_Associata || '')}" placeholder="${t('it.assets.printer.name_placeholder')}" class="us-w-100pc us-p-7px-9px us-fs-0_82rem us-b-1px-solid-ln-slate-300 us-r-6px">
                        </div>
                        <div>
                            <label class="us-d-block us-fs-0_78rem us-fw-600 us-c-fg-slate-600 us-mb-3px">${t('it.assets.printer.ip_label')}</label>
                            <input type="text" id="edit-asset-printer-ip" value="${escapeHTML(dev.Stampante_IP || '')}" placeholder="${t('fleet.inventory.edit.printer_ip_placeholder')}" class="us-w-100pc us-p-7px-9px us-fs-0_82rem us-b-1px-solid-ln-slate-300 us-r-6px">
                        </div>
                    </div>
                    <div id="printer-socket-status-box" class="us-fs-0_72rem us-c-fg-slate-500 us-mt-5px">
                        ${t('it.assets.printer.edit_hint')}
                    </div>
                </div>

                <div>
                    <label class="us-d-block us-fs-0_85rem us-fw-600 us-c-fg-slate-700 us-mb-4px">${t('it_field_notes')} / Manutenzione</label>
                    <textarea id="edit-asset-note" rows="3" class="us-w-100pc us-p-8px-10px us-b-1px-solid-ln-slate-300 us-r-6px us-ff-inherit">${escapeHTML(dev.Note || '')}</textarea>
                </div>

                <div class="us-d-flex us-jc-space-between us-ai-center us-mt-10px">
                    <button type="button" class="btn" data-on-click="deleteAsset" data-args="${escapeHTML(JSON.stringify([dev.MAC_Address]))}">
                        ${t('it_btn_delete_asset')}
                    </button>
                    <div class="us-d-flex us-gap-10px">
                        <button type="button" class="btn" data-on-click="closeModal">${t('cancel')}</button>
                        <button type="submit" class="btn btn-primary">${t('it_btn_save_changes')}</button>
                    </div>
                </div>
            </form>
        `;

        overlay.style.display = 'flex';
    } catch (e) {
        window.showAlertDialog({ message: `${t('it_error_open_card')}: ` + e.message, variant: 'error' });
    }
};

window.testPrinterSocket = async function(ip) {
    const box = document.getElementById('printer-socket-status-box');
    if (box) {
        box.innerHTML = `⏳ ${t('it.assets.printer_test.checking', { address: escapeHTML(ip) + ':9100' })}`;
        box.style.color = 'var(--fg-sky-600)';
    }
    try {
        const res = await Omnia.api.get(`/api/printers/status?ip=${encodeURIComponent(ip)}&port=9100`, { withStatus: true });
        const data = res.data;
        if (box) {
            if (data.online) {
                box.innerHTML = `✅ ${t('it.assets.printer_test.online', { address: escapeHTML(ip) + ':9100', ms: escapeHTML(data.latency_ms) })}`;
                box.style.color = 'var(--fg-emerald-600)';
            } else {
                box.innerHTML = `❌ ${t('it.assets.printer_test.unreachable', { reason: escapeHTML(data.message || t('it.assets.printer_test.port_closed')) })}`;
                box.style.color = 'var(--fg-red-600)';
            }
        }
    } catch (e) {
        if (box) {
            box.innerHTML = `❌ ${t('it.assets.printer_test.error', { error: escapeHTML(e.message) })}`;
            box.style.color = 'var(--fg-red-600)';
        }
    }
};

window.saveAssetEdit = async function(e, mac) {
    e.preventDefault();
    const payload = {
        Nome: document.getElementById('edit-asset-nome').value.trim(),
        Ultimo_MAC_AP: document.getElementById('edit-asset-ap').value,
        Stato_Manutenzione: document.getElementById('edit-asset-manutenzione').value,
        Stato_Connessione: document.getElementById('edit-asset-connessione').value,
        Stampante_Associata: (document.getElementById('edit-asset-printer-name')?.value || '').trim() || null,
        Stampante_IP: (document.getElementById('edit-asset-printer-ip')?.value || '').trim() || null,
        Stampante_Porta: 9100,
        Note: document.getElementById('edit-asset-note').value.trim()
    };

    try {
        const res = await Omnia.api.put(`/api/it-assets/devices/${encodeURIComponent(mac)}`, payload, { withStatus: true });
        if (!res.ok) throw new Error(t('it_error_update_asset'));
        closeModal();
        await loadITAssetsData(false);
    } catch (err) {
        window.showAlertDialog({ message: `${t('error')}: ` + err.message, variant: 'error' });
    }
};

window.deleteAsset = async function(mac) {
    const confirmed = await window.showConfirmDialog({
        title: t('it.assets.delete.title'),
        message: t('it.assets.delete.message', { mac }),
        confirmText: t('it.assets.delete.confirm'),
        cancelText: t('it.assets.delete.cancel')
    });
    if (!confirmed) return;
    try {
        const res = await Omnia.api.delete(`/api/it-assets/devices/${encodeURIComponent(mac)}`, undefined, { withStatus: true });
        if (!res.ok) throw new Error(t('it_error_delete_asset'));
        closeModal();
        await loadITAssetsData(false);
    } catch (err) {
        window.showAlertDialog({ message: `${t('it_error_delete_asset')}: ` + err.message, variant: 'error' });
    }
};
