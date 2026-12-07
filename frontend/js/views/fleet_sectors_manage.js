// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Structure Monitor: Sector Categories & Sector Create/Edit/Delete Modals
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

// File scope: only the explicit window.* assignments below are global.
(function() {
// Helper per gestione categorie settori dinamiche (Standard + Create dall'Utente + Eliminabili)
function getCustomSectorCategories() {
    const defaultCats = [
        { id: 'general', legacy: 'Bereich / Abteilung', label: t('fleet.sectors.category_default.general'), icon: '📍' },
        { id: 'office', legacy: 'Büro & Verwaltung', label: t('fleet.sectors.category_default.office'), icon: '🏢' },
        { id: 'production', legacy: 'Produktion & Fertigungslinie', label: t('fleet.sectors.category_default.production'), icon: '🏭' },
        { id: 'logistics', legacy: 'Logistik & Versand', label: t('fleet.sectors.category_default.logistics'), icon: '📦' },
        { id: 'clinic', legacy: 'Klinik & Station', label: t('fleet.sectors.category_default.clinic'), icon: '🏥' },
        { id: 'it_room', legacy: 'IT-Werkstatt & Serverraum', label: t('fleet.sectors.category_default.it_room'), icon: '🛠️' },
        { id: 'forklift_aisle', legacy: 'Staplergang', label: t('fleet.sectors.category_default.forklift_aisle'), icon: '🚜' },
        { id: 'other', legacy: 'Anderer operativer Bereich', label: t('fleet.sectors.category_default.other'), icon: '⚙️' }
    ];

    let custom = [];
    try {
        const stored = localStorage.getItem('omnia_custom_sector_categories');
        if (stored) custom = JSON.parse(stored);
    } catch(e) {}

    let deleted = [];
    try {
        const storedDel = localStorage.getItem('omnia_deleted_sector_categories');
        if (storedDel) deleted = JSON.parse(storedDel);
    } catch(e) {}

    // Rimuove automaticamente anche le vecchie categorie italiane predefinite
    const legacyItalianIds = ['Corsia Muletti', 'Uffici', 'Logistica', 'Officina', 'Produzione', 'Altro'];

    const all = [...defaultCats, ...custom];
    return all.filter(c => {
        if (deleted.includes(c.id) || deleted.includes(c.label) || deleted.includes(c.name) || (c.legacy && deleted.includes(c.legacy))) return false;
        if (legacyItalianIds.includes(c.id) && !custom.some(cust => cust.id === c.id)) return false;
        return true;
    });
};

function saveCustomSectorCategory(name, icon) {
    if (!name || !name.trim()) return;
    const cleanName = name.trim();
    const cleanIcon = (icon || '🏢').trim();
    let custom = [];
    try {
        const stored = localStorage.getItem('omnia_custom_sector_categories');
        if (stored) custom = JSON.parse(stored);
    } catch(e) {}
    if (!custom.some(c => c.id.toLowerCase() === cleanName.toLowerCase())) {
        custom.push({
            id: cleanName,
            label: `${cleanIcon} ${cleanName}`,
            de: cleanName,
            it: cleanName,
            icon: cleanIcon
        });
        localStorage.setItem('omnia_custom_sector_categories', JSON.stringify(custom));
    }
};

window.deleteSectorCategory = async function(catId) {
    if (!catId || catId === '__NEW_CATEGORY__') {
        const msg = t('fleet.sectors.category.select_first');
        window.showAlertDialog({ message: msg, variant: 'warning' });
        return;
    }
    const categories = getCustomSectorCategories();
    const target = categories.find(c => c.id === catId);
    const catName = target ? (target.label || target.name || target.id) : catId;

    const confirmMsg = t('fleet.sectors.category.delete_confirm', { name: catName });
    const confirmed = await window.showConfirmDialog({
        title: t('fleet.sectors.category.delete_title'),
        message: confirmMsg,
        danger: true,
        icon: '🗑️',
        confirmText: t('fleet.sectors.category.delete_button'),
        cancelText: t('fleet.sectors.cancel')
    });

    if (!confirmed) return;

    // Rimuovi da custom se presente
    try {
        let custom = JSON.parse(localStorage.getItem('omnia_custom_sector_categories') || '[]');
        custom = custom.filter(c => c.id !== catId && c.label !== catId && c.name !== catId);
        localStorage.setItem('omnia_custom_sector_categories', JSON.stringify(custom));
    } catch(e) {}

    // Aggiungi alla lista di esclusione definitiva
    try {
        let deleted = JSON.parse(localStorage.getItem('omnia_deleted_sector_categories') || '[]');
        if (!deleted.includes(catId)) deleted.push(catId);
        localStorage.setItem('omnia_deleted_sector_categories', JSON.stringify(deleted));
    } catch(e) {}

    refreshSectorCategoriesUI();
};

// Delete button next to the type select (data-on-click): deletes the category selected when clicked
window.deleteSelectedSectorCategory = function() {
    window.deleteSectorCategory(document.getElementById('sec-tipo').value);
};

// Sector name field (data-on-invalid / data-on-input): localized "required" message
window.setSectorFieldValidity = function(field, message) {
    field.setCustomValidity(message);
};

// The element's data-args belong to the invalid handler, so the field comes in as `this`
window.clearSectorFieldValidity = function() {
    this.setCustomValidity('');
};

function refreshSectorCategoriesUI() {
    const sel = document.getElementById('sec-tipo');
    if (!sel) return;
    const currentVal = sel.value;
    const categories = getCustomSectorCategories();
    sel.innerHTML = `
        ${categories.map(c => `
            <option value="${escapeHTML(c.id)}" ${c.id === currentVal ? 'selected' : ''}>${escapeHTML(c.label || c.name || c.id)}</option>
        `).join('')}
        <option value="__NEW_CATEGORY__" class="us-c-fg-sky-600 us-fw-700">➕ ${t('fleet.sectors.category.create_option')}</option>
    `;

    const chipsList = document.getElementById('category-chips-list');
    if (chipsList) {
        chipsList.innerHTML = categories.map(c => `
            <span class="us-d-inline-flex us-ai-center us-gap-6px us-bg-bg-white us-b-1px-solid-ln-slate-300 us-p-4px-8px us-r-4px us-fs-0_78rem">
                <span>${escapeHTML(c.label || c.name || c.id)}</span>
                <button class="btn btn-ghost" type="button" data-on-click="deleteSectorCategory" data-args="${escapeHTML(JSON.stringify([c.id]))}" title="${t('fleet.sectors.category.delete_title')}">${Omnia.icons.get('trash', 14)}</button>
            </span>
        `).join('');
    }
};

window.toggleCategoryManager = function() {
    const panel = document.getElementById('category-manager-panel');
    if (!panel) return;
    const isHidden = panel.style.display === 'none' || !panel.style.display;
    panel.style.display = isHidden ? 'block' : 'none';
    if (isHidden) refreshSectorCategoriesUI();
};

window.handleSectorTypeChange = function(val) {
    const wrap = document.getElementById('new-category-wrapper');
    if (wrap) {
        wrap.style.display = (val === '__NEW_CATEGORY__') ? 'block' : 'none';
        if (val === '__NEW_CATEGORY__') {
            const input = document.getElementById('sec-new-cat-name');
            if (input) input.focus();
        }
    }
};

window.openCreateSectorModal = function() {
    const modalArea = document.getElementById('modal-content-area');
    const categories = getCustomSectorCategories();

    modalArea.innerHTML = `
        <div class="us-bb-1px-solid-ln-slate-300 us-pb-8px us-mb-14px">
            <h2 class="us-m-0 us-fs-1_25rem us-c-fg-slate-900">${t('fleet.sectors.create.title')}</h2>
            <p class="us-m-3px-0-0-0 us-c-fg-slate-500 us-fs-0_84rem">${t('fleet.sectors.create.subtitle')}</p>
        </div>
        <form data-on-submit="saveNewSector" data-args='["$event"]'>
            <div class="us-d-grid us-gtc-1fr-1fr us-gap-12px us-mb-14px">
                <div class="us-grid-column-1-1">
                    <label class="us-d-block us-fw-700 us-mb-4px us-fs-0_82rem">${t('fleet.sectors.create.name_label')} *</label>
                    <input type="text" id="sec-nome" class="panel-search-input us-w-100pc" placeholder="${t('fleet.sectors.create.name_placeholder')}" required data-on-invalid="setSectorFieldValidity" data-args="${escapeHTML(JSON.stringify(['$el', t('fleet.sectors.create.field_required')]))}" data-on-input="clearSectorFieldValidity">
                </div>
                <div>
                    <label class="us-d-block us-fw-700 us-mb-4px us-fs-0_82rem">${t('fleet.sectors.form.code_label')}</label>
                    <input type="text" id="sec-codice" class="panel-search-input us-w-100pc" placeholder="SET-COR-D">
                </div>
                <div>
                    <label class="us-d-block us-fw-700 us-mb-4px us-fs-0_82rem">${t('fleet.sectors.form.type_label')}</label>
                    <div class="us-d-flex us-gap-6px us-ai-center">
                        <select id="sec-tipo" class="panel-select us-f-1" data-on-change="handleSectorTypeChange" data-args='["$value"]'>
                            ${categories.map(c => `
                                <option value="${escapeHTML(c.id)}">${escapeHTML(c.label || c.name || c.id)}</option>
                            `).join('')}
                            <option value="__NEW_CATEGORY__" class="us-c-fg-sky-600 us-fw-700">➕ ${t('fleet.sectors.category.create_option')}</option>
                        </select>
                        <button type="button" class="btn btn-danger" title="${t('fleet.sectors.category.delete_selected')}" data-on-click="deleteSelectedSectorCategory">
                            ${Omnia.icons.get('trash', 14)}
                        </button>
                    </div>
                    <div class="us-d-flex us-jc-flex-end us-mt-4px">
                        <a href="#" data-prevent="1" data-on-click="toggleCategoryManager" class="us-fs-0_76rem us-c-fg-sky-600 us-td-underline">
                            ⚙️ ${t('fleet.sectors.category.manage')}
                        </a>
                    </div>

                    <!-- Pannello gestione categorie inline per eliminare le vecchie voci con 1 click -->
                    <div id="category-manager-panel" class="us-d-none us-mt-8px us-p-10px us-bg-bg-slate-50 us-b-1px-solid-ln-slate-300 us-r-6px">
                        <div class="us-fw-700 us-fs-0_78rem us-c-fg-slate-700 us-mb-6px">
                            ${t('fleet.sectors.category.available_types')}
                        </div>
                        <div id="category-chips-list" class="us-d-flex us-fwr-wrap us-gap-6px">
                            ${categories.map(c => `
                                <span class="us-d-inline-flex us-ai-center us-gap-6px us-bg-bg-white us-b-1px-solid-ln-slate-300 us-p-4px-8px us-r-4px us-fs-0_78rem">
                                    <span>${escapeHTML(c.label || c.name || c.id)}</span>
                                    <button class="btn btn-ghost" type="button" data-on-click="deleteSectorCategory" data-args="${escapeHTML(JSON.stringify([c.id]))}" title="${t('fleet.sectors.category.delete_title')}">${Omnia.icons.get('trash', 14)}</button>
                                </span>
                            `).join('')}
                        </div>
                    </div>

                    <!-- Sezione contestuale per inserire nuova categoria -->
                    <div id="new-category-wrapper" class="us-d-none us-mt-8px us-p-10px us-bg-bg-sky-50 us-b-1px-dashed-ln-sky-600 us-r-6px">
                        <label class="us-d-block us-fw-700 us-mb-4px us-fs-0_78rem us-c-fg-sky-700">${t('fleet.sectors.category.new_name_label')}</label>
                        <div class="us-d-flex us-gap-8px">
                            <input type="text" id="sec-new-cat-name" class="panel-search-input us-f-1" placeholder="${t('fleet.sectors.category.new_name_placeholder')}">
                            <select id="sec-new-cat-icon" class="panel-select us-w-70px">
                                ${['🏢', '🚜', '📦', '🛠️', '🏭', '🔬', '🔋', '🏷️', '⚙️'].map(i => `<option value="${i}">${i}</option>`).join('')}
                            </select>
                        </div>
                    </div>
                </div>
                <div class="us-grid-column-1-1">
                    <label class="us-d-block us-fw-700 us-mb-4px us-fs-0_82rem">${t('fleet.sectors.form.description_label')}</label>
                    <textarea id="sec-desc" class="panel-search-input us-w-100pc us-h-60px" placeholder="${t('fleet.sectors.create.description_placeholder')}"></textarea>
                </div>
            </div>
            <div class="us-d-flex us-jc-flex-end us-gap-8px us-bt-1px-solid-ln-slate-200 us-pt-10px">
                <button type="button" class="panel-btn" data-on-click="hideModalOverlay">${t('fleet.sectors.cancel')}</button>
                <button type="submit" class="panel-btn primary">${t('fleet.sectors.create.save_button')}</button>
            </div>
        </form>
    `;
    document.getElementById('modal-overlay').style.display = 'flex';
};

window.saveNewSector = async function(e) {
    e.preventDefault();
    const nome = document.getElementById('sec-nome').value.trim();
    const codice = document.getElementById('sec-codice').value.trim();
    let tipo = document.getElementById('sec-tipo').value;
    const desc = document.getElementById('sec-desc').value.trim();

    let icon = '🏢';
    if (tipo === '__NEW_CATEGORY__') {
        const newCatName = (document.getElementById('sec-new-cat-name').value || '').trim();
        const newCatIcon = document.getElementById('sec-new-cat-icon').value || '🏢';
        if (!newCatName) {
            window.showAlertDialog({ message: t('fleet.sectors.category.name_required'), variant: 'warning' });
            return;
        }
        saveCustomSectorCategory(newCatName, newCatIcon);
        tipo = newCatName;
        icon = newCatIcon;
    } else {
        const categories = getCustomSectorCategories();
        const matched = categories.find(c => c.id === tipo);
        if (matched) icon = matched.icon || '🏢';
        else icon = tipo.includes('Muletti') ? '🚜' : (tipo.includes('Uffici') ? '🏢' : (tipo.includes('Logistica') ? '📦' : (tipo.includes('Produzione') ? '🏭' : '🛠️')));
    }

    try {
        const res = await Omnia.api.post('/api/fleet/sectors', { Nome: nome, Codice: codice, Tipo: tipo, Descrizione: desc, Icona: icon }, { withStatus: true });
        const result = res.data;
        if (result.status === 'success') {
            document.getElementById('modal-overlay').style.display = 'none';
            renderMonitorStrutturaView();
        } else {
            window.showAlertDialog({ message: result.detail || result.message || t('fleet.sectors.create.save_error'), variant: 'error' });
        }
    } catch (err) {
        window.showAlertDialog({ message: t('fleet.sectors.error_detail', { error: err.message }), variant: 'error' });
    }
};

window.deleteSector = async function(id, name) {
    const confirmed = await window.showConfirmDialog({
        title: t('fleet.sectors.delete_title'),
        message: t('fleet.sectors.delete_confirm', { name }),
        confirmText: t('delete'),
        cancelText: t('cancel')
    });
    if (!confirmed) return;
    try {
        await Omnia.api.delete(`/api/fleet/sectors/${id}`, undefined, { withStatus: true });
        renderMonitorStrutturaView();
    } catch (err) {
        window.showAlertDialog({ message: t('fleet.sectors.delete_error', { error: err.message }), variant: 'error' });
    }
};

window.openEditSectorModal = function(id, currentName, code, type, desc, icon) {
    const modalArea = document.getElementById('modal-content-area');
    const categories = getCustomSectorCategories();

    modalArea.innerHTML = `
        <div class="us-bb-1px-solid-ln-slate-300 us-pb-8px us-mb-14px">
            <h2 class="us-m-0 us-fs-1_25rem us-c-fg-slate-900">
                <span>✏️</span> ${t('fleet.sectors.edit.title', { name: escapeHTML(currentName) })}
            </h2>
            <p class="us-m-3px-0-0-0 us-c-fg-slate-500 us-fs-0_84rem">
                ${t('fleet.sectors.edit.subtitle')}
            </p>
        </div>
        <form data-on-submit="saveEditSector" data-args="${escapeHTML(JSON.stringify(['$event', id]))}">
            <div class="us-d-grid us-gtc-1fr-1fr us-gap-12px us-mb-14px">
                <div class="us-grid-column-1-1">
                    <label class="us-d-block us-fw-700 us-mb-4px us-fs-0_82rem">${t('fleet.sectors.edit.name_label')} *</label>
                    <input type="text" id="edit-sec-nome" class="panel-search-input us-w-100pc us-fw-600" value="${escapeHTML(currentName)}" required>
                </div>
                <div>
                    <label class="us-d-block us-fw-700 us-mb-4px us-fs-0_82rem">${t('fleet.sectors.form.code_label')}</label>
                    <input type="text" id="edit-sec-codice" class="panel-search-input us-w-100pc" value="${escapeHTML(code || '')}">
                </div>
                <div>
                    <label class="us-d-block us-fw-700 us-mb-4px us-fs-0_82rem">${t('fleet.sectors.form.type_label')}</label>
                    <select id="edit-sec-tipo" class="panel-select us-w-100pc">
                        ${categories.map(c => `
                            <option value="${escapeHTML(c.id)}" ${c.id === type || (c.legacy && c.legacy === type) ? 'selected' : ''}>${escapeHTML(c.label || c.name || c.id)}</option>
                        `).join('')}
                    </select>
                </div>
                <div class="us-grid-column-1-1">
                    <label class="us-d-block us-fw-700 us-mb-4px us-fs-0_82rem">${t('fleet.sectors.edit.icon_label')}</label>
                    <select id="edit-sec-icon" class="panel-select us-w-120px">
                        ${['office', 'forklift', 'logistics', 'workshop', 'production', 'lab', 'battery', 'technical'].map(name => t('fleet.sectors.icon.' + name)).map(opt => {
                            const val = opt.split(' ')[0];
                            return `<option value="${val}" ${icon === val ? 'selected' : ''}>${opt}</option>`;
                        }).join('')}
                    </select>
                </div>
                <div class="us-grid-column-1-1">
                    <label class="us-d-block us-fw-700 us-mb-4px us-fs-0_82rem">${t('fleet.sectors.form.description_label')}</label>
                    <textarea id="edit-sec-desc" class="panel-search-input us-w-100pc us-h-60px">${escapeHTML(desc || '')}</textarea>
                </div>
            </div>
            <div class="us-d-flex us-jc-flex-end us-gap-8px us-bt-1px-solid-ln-slate-200 us-pt-10px">
                <button type="button" class="panel-btn" data-on-click="hideModalOverlay">${t('fleet.sectors.cancel')}</button>
                <button type="submit" class="panel-btn primary">${t('fleet.sectors.edit.save_button')}</button>
            </div>
        </form>
    `;
    document.getElementById('modal-overlay').style.display = 'flex';
};

window.saveEditSector = async function(e, id) {
    e.preventDefault();
    const nome = document.getElementById('edit-sec-nome').value.trim();
    const codice = document.getElementById('edit-sec-codice').value.trim();
    const tipo = document.getElementById('edit-sec-tipo').value;
    const icon = document.getElementById('edit-sec-icon').value;
    const desc = document.getElementById('edit-sec-desc').value.trim();

    try {
        const res = await Omnia.api.put(`/api/fleet/sectors/${id}`, { Nome: nome, Codice: codice, Tipo: tipo, Descrizione: desc, Icona: icon }, { withStatus: true });
        const result = res.data;
        if (result.status === 'success') {
            document.getElementById('modal-overlay').style.display = 'none';
            if (typeof window.showToast === 'function') {
                window.showToast(t('fleet.sectors.edit.updated', { name: nome }), 'success');
            }
            renderMonitorStrutturaView();
        } else {
            window.showAlertDialog({ message: result.detail || result.message || t('fleet.sectors.edit.save_error'), variant: 'error' });
        }
    } catch (err) {
        window.showAlertDialog({ message: t('fleet.sectors.error_detail', { error: err.message }), variant: 'error' });
    }
};
})();
